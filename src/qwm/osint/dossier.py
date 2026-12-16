"""OSINT dossier and graph export (Markdown with Chain-of-Custody verification, JSON, GraphML)."""
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from .collect import _is_boilerplate_domain, _is_generic_pgp_query, _is_public_platform_domain
from .evidence import verify_evidence
from .graph import OsintGraph, case_slug


def _safe_out(out_dir: Path, name: str) -> Path:
    base = out_dir.resolve()
    dest = (base / name).resolve()
    if not dest.is_relative_to(base):
        raise ValueError(f"output path escapes directory: {dest}")
    return dest


_CLUSTER_BASE_EDGES = frozenset({"same_actor", "alias_of", "same_avatar", "has_profile", "pgp_uid"})
_CLUSTER_VERIFIED_EDGES = _CLUSTER_BASE_EDGES | frozenset({"links_to_handle"})
_LEAD_CLUSTER_EDGES = frozenset({"has_profile", "same_avatar", "pgp_uid"})
_IDENTITY_EDGES = _CLUSTER_VERIFIED_EDGES
_STATUS_RANK = {"REFUTED": 0, "LEAD": 1, "HYPOTHESIS": 2, "VERIFIED": 3}

_SERP_DIRECTORY_DOMAINS = frozenset(
    {
        "duckduckgo.com", "google.com", "bing.com", "yahoo.com", "yandex.ru", "yandex.com",
        "wikipedia.org", "wikidata.org", "facebook.com", "instagram.com", "tiktok.com",
        "pinterest.com", "x.com", "twitter.com", "amazon.com", "yelp.com", "yellowpages.com",
        "whitepages.com", "spokeo.com", "beenverified.com", "radaris.com", "truepeoplesearch.com",
        "zoominfo.com", "rocketreach.co", "apollo.io", "crunchbase.com", "dnb.com",
        "opencorporates.com", "similarweb.com", "semrush.com", "whois.com",
        "scamadviser.com", "trustpilot.com",
    }
)


def _is_platform_or_noise_domain(dom: str) -> bool:
    return _is_public_platform_domain(dom) or _is_boilerplate_domain(dom)


def _is_serp_directory_domain(dom: str) -> bool:
    low = (dom or "").strip().lower().rstrip(".")
    return _is_platform_or_noise_domain(low) or any(
        low == d or low.endswith(f".{d}") for d in _SERP_DIRECTORY_DOMAINS
    )


_BARRIER_KINDS = frozenset({"username", "query", "domain", "tracker_id"})
_DIRECT_PROFILE_MERGE_EDGES = frozenset({"same_actor", "alias_of", "same_avatar"})
_VERIFIED_SHARED_ANCHOR_EDGES = frozenset({"uses_email", "has_pgp_key", "pgp_uid", "pgp_uid_email"})


def build_actor_clusters(
    graph: OsintGraph,
    entities: list[dict] | None = None,
    rels: list[dict] | None = None,
) -> list[dict]:
    """Aggregate direct corroborated profile components into Actor clusters without transitive hub merging."""
    ents = entities if entities is not None else graph.list_entities(limit=500)
    rlist = rels if rels is not None else graph.list_relations(limit=500)
    ent_by_id: dict[int, dict] = {int(e["id"]): e for e in ents}

    excluded_ids: set[int] = set()
    generic_pgp_seeds: set[int] = set()
    for eid, e in ent_by_id.items():
        k, v = str(e["kind"]), str(e["value"])
        if e.get("noise_reason") or k == "query" or (k == "domain" and _is_platform_or_noise_domain(v)):
            excluded_ids.add(eid)
        if k == "username" and _is_generic_pgp_query(v):
            generic_pgp_seeds.add(eid)

    adj_rels: dict[int, list[dict]] = {}
    refuted_pairs: set[tuple[int, int]] = set()
    verified_node_ids: set[int] = set()
    pgp_uid_counts: dict[int, int] = {}
    has_verified_id_edge: set[int] = set()
    for r in rlist:
        s_id, d_id = int(r["src_id"]), int(r["dst_id"])
        adj_rels.setdefault(s_id, []).append(r)
        adj_rels.setdefault(d_id, []).append(r)
        st = str(r.get("status") or "")
        rt = str(r.get("rel_type") or "")
        if st == "REFUTED":
            refuted_pairs.add((min(s_id, d_id), max(s_id, d_id)))
        elif st == "VERIFIED" and rt in _IDENTITY_EDGES:
            verified_node_ids.update((s_id, d_id))
            has_verified_id_edge.update((s_id, d_id))
        if rt in ("pgp_uid", "pgp_uid_email"):
            pgp_uid_counts[s_id] = pgp_uid_counts.get(s_id, 0) + 1
            pgp_uid_counts[d_id] = pgp_uid_counts.get(d_id, 0) + 1

    bulk_pgp_nodes: set[int] = set()
    for r in rlist:
        s_id, d_id = int(r["src_id"]), int(r["dst_id"])
        if r.get("rel_type") == "has_pgp_key" and s_id in generic_pgp_seeds:
            if (de := ent_by_id.get(d_id)) and de["kind"] == "pgp_key":
                bulk_pgp_nodes.add(d_id)
    for eid, cnt in pgp_uid_counts.items():
        if cnt > 10 and eid not in has_verified_id_edge:
            bulk_pgp_nodes.add(eid)
    for r in rlist:
        s_id, d_id = int(r["src_id"]), int(r["dst_id"])
        if r.get("rel_type") in ("pgp_uid", "pgp_uid_email") and (s_id in bulk_pgp_nodes or d_id in bulk_pgp_nodes):
            other = d_id if s_id in bulk_pgp_nodes else s_id
            if (oe := ent_by_id.get(other)) and oe["kind"] == "email" and other not in verified_node_ids:
                bulk_pgp_nodes.add(other)

    refuted_only_ids: set[int] = set()
    for r in rlist:
        if r.get("status") != "REFUTED" or r.get("rel_type") not in _IDENTITY_EDGES:
            continue
        for nid in (int(r["src_id"]), int(r["dst_id"])):
            ne = ent_by_id.get(nid)
            if ne and int(ne["hop"]) != 0 and nid not in verified_node_ids:
                refuted_only_ids.add(nid)

    blocked_ids = excluded_ids | bulk_pgp_nodes | refuted_only_ids
    parent: dict[int, int] = {eid: eid for eid in ent_by_id}
    comp_members: dict[int, set[int]] = {eid: {eid} for eid in ent_by_id}

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def can_union(a: int, b: int) -> bool:
        ra, rb = find(a), find(b)
        if ra == rb:
            return False
        ca, cb = comp_members[ra], comp_members[rb]
        small, large = (ca, cb) if len(ca) <= len(cb) else (cb, ca)
        for u in small:
            for v in large:
                if (min(u, v), max(u, v)) in refuted_pairs:
                    return False
        return True

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            if len(comp_members[ra]) < len(comp_members[rb]):
                ra, rb = rb, ra
            parent[rb] = ra
            comp_members[ra].update(comp_members.pop(rb))

    # Phase 1: Merge ONLY non-barrier identity nodes via HYPOTHESIS/VERIFIED direct links or VERIFIED shared anchors.
    for r in rlist:
        st = str(r.get("status") or "")
        rt = str(r.get("rel_type") or "")
        s_id, d_id = int(r["src_id"]), int(r["dst_id"])
        se, de = ent_by_id.get(s_id), ent_by_id.get(d_id)
        if not se or not de or s_id in blocked_ids or d_id in blocked_ids:
            continue
        if str(se["kind"]) in _BARRIER_KINDS or str(de["kind"]) in _BARRIER_KINDS:
            continue
        ok_direct = rt in _DIRECT_PROFILE_MERGE_EDGES and st in ("HYPOTHESIS", "VERIFIED")
        ok_anchor = rt in _VERIFIED_SHARED_ANCHOR_EDGES and st == "VERIFIED"
        if (ok_direct or ok_anchor) and can_union(s_id, d_id):
            union(s_id, d_id)

    non_barrier_groups: dict[int, list[dict]] = {}
    for eid, ent in ent_by_id.items():
        if eid in blocked_ids or str(ent["kind"]) in _BARRIER_KINDS:
            continue
        non_barrier_groups.setdefault(find(eid), []).append(ent)

    raw_target = graph.get_meta("target", "").strip().lstrip("@")
    raw_target_low = raw_target.lower()
    clusters: list[dict] = []
    attached_all_users: set[int] = set()

    def _collect_group(members: list[dict], *, root_id: int) -> dict | None:
        member_ids = {int(m["id"]) for m in members}
        handles: set[str] = set()
        profiles: set[str] = set()
        names: set[str] = set()
        name_candidates: list[tuple[int, int, str]] = []
        locations: set[str] = set()
        timezones: set[str] = set()
        emails: set[str] = set()
        domains: set[str] = set()
        best_status = "LEAD"

        for m in members:
            mid_e = int(m["id"])
            k, v = str(m["kind"]), str(m["value"])
            attrs = m.get("attrs") or {}
            if k == "username":
                handles.add(v)
            elif k == "profile":
                profiles.add(v)
                if ":" in v:
                    handles.add(v.split(":", 1)[1].lower())
            elif k == "email":
                emails.add(v)
            elif k == "domain" and not _is_platform_or_noise_domain(v):
                domains.add(v)
            if nm := str(attrs.get("name") or attrs.get("display_name") or "").strip():
                names.add(nm)
                name_candidates.append((int(mid_e in verified_node_ids), -int(m["hop"]), nm))
            if loc := str(attrs.get("location") or "").strip():
                locations.add(loc)
            if isinstance(attrs.get("tz_histogram"), dict):
                timezones.update(str(t) for t in attrs["tz_histogram"] if t)
            for rel in adj_rels.get(mid_e, []):
                if rel.get("status") == "REFUTED":
                    continue
                st = str(rel.get("status") or "LEAD")
                rt = str(rel.get("rel_type") or "")
                other_id = int(rel["dst_id"]) if int(rel["src_id"]) == mid_e else int(rel["src_id"])
                other = ent_by_id.get(other_id)
                if rt in _IDENTITY_EDGES and other_id not in blocked_ids:
                    if rt != "links_to_handle" or st == "VERIFIED":
                        if _STATUS_RANK.get(st, 0) > _STATUS_RANK.get(best_status, 0):
                            best_status = st
                if not other or other_id in blocked_ids:
                    continue
                okind, oval = str(other["kind"]), str(other["value"])
                if okind == "email" and rt in ("uses_email", "contains_email", "soa_contact_for", "pgp_uid", "pgp_uid_email"):
                    if rt in ("pgp_uid", "pgp_uid_email") and (
                        mid_e in generic_pgp_seeds or (pgp_uid_counts.get(mid_e, 0) > 10 and mid_e not in has_verified_id_edge)
                    ):
                        continue
                    emails.add(oval)
                elif okind == "domain" and rt in ("owns_domain", "links_to_domain", "subdomain_of"):
                    if not _is_platform_or_noise_domain(oval):
                        domains.add(oval)

        if not (len(member_ids) >= 2 or emails or domains or names or locations or timezones):
            return None
        members_sorted = sorted(members, key=lambda x: (int(x["hop"]), int(x["id"])))

        primary_handle = ""
        if raw_target_low and (
            raw_target_low in handles
            or any(p.endswith(f":{raw_target_low}") for p in profiles)
            or any(m["kind"] == "username" and int(m["hop"]) == 0 and m["value"] == raw_target_low for m in members)
        ):
            primary_handle = raw_target
        else:
            user_nodes = sorted(
                (m for m in members if m["kind"] == "username"),
                key=lambda x: (int(x["id"] not in verified_node_ids), int(x["hop"]), int(x["id"])),
            )
            if user_nodes:
                aliases = (user_nodes[0].get("attrs") or {}).get("aliases") or []
                primary_handle = str(aliases[0]).lstrip("@") if aliases else str(user_nodes[0]["value"])
            elif handles:
                primary_handle = sorted(handles)[0]

        best_name = ""
        filtered_names = [nc for nc in name_candidates if nc[2].lower() != primary_handle.lower()]
        if filtered_names:
            filtered_names.sort(key=lambda x: (-x[0], -x[1], -int(" " in x[2]), x[2]))
            best_name = filtered_names[0][2]
        if primary_handle and best_name:
            label = f"{primary_handle} / {best_name}"
        elif primary_handle or best_name:
            label = primary_handle or best_name
        else:
            label = f"{members_sorted[0]['kind']}:{members_sorted[0]['value']}"

        return {
            "cluster_id": root_id,
            "label": label,
            "status": best_status,
            "member_count": len(member_ids),
            "handles": sorted(handles),
            "profiles": sorted(profiles),
            "names": sorted(names),
            "locations": sorted(locations),
            "timezones": sorted(timezones),
            "emails": sorted(emails),
            "domains": sorted(domains),
        }

    # Phase 2: Build profile components and attach only corroborated username nodes (never merge separate profile components).
    for root_id, comp_ents in non_barrier_groups.items():
        if not (any(e["kind"] == "profile" for e in comp_ents) or len(comp_ents) >= 2):
            continue
        comp_ids = {int(e["id"]) for e in comp_ents}
        attached_users: set[int] = set()
        for mid_e in list(comp_ids):
            for rel in adj_rels.get(mid_e, []):
                st = str(rel.get("status") or "")
                rt = str(rel.get("rel_type") or "")
                if st not in ("HYPOTHESIS", "VERIFIED") or rt not in ("same_actor", "alias_of", "has_profile"):
                    continue
                other_id = int(rel["dst_id"]) if int(rel["src_id"]) == mid_e else int(rel["src_id"])
                oe = ent_by_id.get(other_id)
                if not oe or oe["kind"] != "username" or other_id in blocked_ids:
                    continue
                if any((min(other_id, c), max(other_id, c)) in refuted_pairs for c in comp_ids):
                    continue
                attached_users.add(other_id)

        frontier = list(attached_users)
        while frontier:
            uid = frontier.pop()
            for rel in adj_rels.get(uid, []):
                if str(rel.get("status") or "") != "VERIFIED" or str(rel.get("rel_type") or "") not in ("links_to_handle", "same_actor", "alias_of"):
                    continue
                other_id = int(rel["dst_id"]) if int(rel["src_id"]) == uid else int(rel["src_id"])
                oe = ent_by_id.get(other_id)
                if not oe or oe["kind"] != "username" or other_id in blocked_ids or other_id in attached_users:
                    continue
                if any((min(other_id, c), max(other_id, c)) in refuted_pairs for c in comp_ids):
                    continue
                attached_users.add(other_id)
                frontier.append(other_id)

        attached_all_users.update(attached_users)
        combined = comp_ents + [ent_by_id[u] for u in attached_users]
        if cl := _collect_group(combined, root_id=root_id):
            clusters.append(cl)

    # Emit standalone hop=0 target cluster (e.g., domain or unattached handle) only if it has direct attributes.
    for eid, ent in ent_by_id.items():
        if eid in blocked_ids or eid in attached_all_users or int(ent["hop"]) != 0:
            continue
        if str(ent["kind"]) not in ("domain", "username"):
            continue
        if cl := _collect_group([ent], root_id=eid):
            clusters.append(cl)

    clusters.sort(key=lambda c: (-_STATUS_RANK.get(c["status"], 0), -c["member_count"], c["label"]))
    return clusters


_HIGH_REL_TYPES = frozenset(
    {"same_actor", "alias_of", "same_avatar", "links_to_handle", "mentions_handle", "has_profile", "has_avatar", "dangling_cname"}
)
_MED_REL_TYPES = frozenset(
    {"uses_email", "contains_email", "has_pgp_key", "pgp_uid", "soa_contact_for", "owns_repo", "contributed_to", "uses_tracker", "owns_domain"}
)


def _rank_unverified_leads(
    leads: list[dict],
    entities: list[dict],
    all_rels: list[dict],
    clusters: list[dict],
) -> tuple[list[dict], int]:
    """Filter boilerplate LEAD relations and sort remaining leads by investigative signal strength."""
    profile_hit_nodes: set[int] = set()
    for r in all_rels:
        if r.get("status") != "REFUTED" and r.get("rel_type") in ("has_profile", "same_actor", "alias_of", "same_avatar", "has_pgp_key"):
            profile_hit_nodes.add(int(r["src_id"]))
            profile_hit_nodes.add(int(r["dst_id"]))

    verified_cluster_keys: set[str] = set()
    for cl in clusters:
        if cl.get("status") == "VERIFIED":
            verified_cluster_keys.update(f"username:{h}" for h in cl.get("handles") or ())
            verified_cluster_keys.update(f"profile:{p}" for p in cl.get("profiles") or ())
            verified_cluster_keys.update(f"email:{e}" for e in cl.get("emails") or ())
            verified_cluster_keys.update(f"domain:{d}" for d in cl.get("domains") or ())

    verified_cluster_nodes: set[int] = {
        int(e["id"]) for e in entities if f"{e['kind']}:{e['value']}" in verified_cluster_keys
    }

    kept: list[tuple[int, dict]] = []
    dropped = 0
    for r in leads:
        rt = str(r.get("rel_type") or "")
        sk, sv = str(r.get("src_kind") or ""), str(r.get("src_value") or "")
        dk, dv = str(r.get("dst_kind") or ""), str(r.get("dst_value") or "")
        sid, did = int(r["src_id"]), int(r["dst_id"])

        is_noise = False
        if rt == "variant_of" and sid not in profile_hit_nodes:
            is_noise = True
        elif sk == "query" and dk == "domain" and _is_serp_directory_domain(dv):
            is_noise = True
        elif sk == "domain" and dk == "domain" and (
            (_is_platform_or_noise_domain(sv) and _is_platform_or_noise_domain(dv)) or _is_boilerplate_domain(dv)
        ):
            is_noise = True
        elif rt == "links_to_domain" and _is_boilerplate_domain(dv):
            is_noise = True

        if is_noise:
            dropped += 1
            continue

        score = 0
        if rt in _HIGH_REL_TYPES:
            score += 50
        elif rt in _MED_REL_TYPES:
            score += 40
        if sid in verified_cluster_nodes or did in verified_cluster_nodes:
            score += 25
        if dk in ("profile", "email", "pgp_key", "repo") or (dk == "domain" and not _is_platform_or_noise_domain(dv)):
            score += 15
        score += 10 * int(r.get("distinct_primary") or 0)
        score += 5 * int(r.get("distinct_families") or 0)
        score += int(float(r.get("confidence") or 0.0) * 10)
        if sk == "query":
            score -= 20
        kept.append((score, r))

    kept.sort(key=lambda item: (-item[0], -float(item[1].get("confidence") or 0.0), int(item[1]["id"])))
    return [r for _, r in kept], dropped


def _resolve_analyst_fields(
    meta: dict[str, str],
    assessment: str = "",
    next_pivots: list[str] | None = None,
) -> tuple[str, list[str]]:
    final_assessment = (assessment or "").strip() or (meta.get("analyst_assessment") or "").strip()
    if next_pivots:
        final_pivots = [str(p).strip() for p in next_pivots if str(p).strip()]
    else:
        final_pivots = []
        if raw := (meta.get("next_pivots") or "").strip():
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, list):
                    final_pivots = [str(p).strip() for p in parsed if str(p).strip()]
            except ValueError:
                final_pivots = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    return final_assessment, final_pivots


def export_markdown(
    graph: OsintGraph,
    out_path: Path,
    *,
    root: Path | None = None,
    verify_hashes: bool = True,
    assessment: str = "",
    next_pivots: list[str] | None = None,
) -> dict:
    """Export an investigation dossier in Markdown and verify SHA-256 integrity of evidence artifacts."""
    base = (root or Path.cwd()).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    meta = graph.all_meta()
    summ = graph.summary()
    verified = graph.list_relations(status="VERIFIED", limit=1000)
    hyps = graph.list_relations(status="HYPOTHESIS", limit=1000)
    leads = graph.list_relations(status="LEAD", limit=1000)
    refuted = graph.list_relations(status="REFUTED", limit=1000)
    rels = verified + hyps + leads + refuted
    entities = graph.list_entities(limit=500)
    ev_rows = graph.list_evidence(limit=10000)

    ev_by_rel: dict[int, list[dict]] = {}
    unique_ev: dict[str, dict] = {}
    for e in ev_rows:
        if e.get("relation_id") is not None:
            ev_by_rel.setdefault(int(e["relation_id"]), []).append(e)
        unique_ev.setdefault(str(e["sha256"]), e)

    noisy = [e for e in entities if e.get("noise_reason")]

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# OSINT Investigation Dossier",
        "",
        f"- **Generated (UTC):** `{now_utc}`",
        f"- **Case:** `{graph.case}`",
        f"- **Target:** `{meta.get('target', '-')}`",
        f"- **Scope:** `{meta.get('scope', '-') or 'unset'}`",
        f"- **OPSEC Mode:** `{meta.get('opsec_mode', 'passive')}`",
        f"- **Max Hops:** `{meta.get('max_hops', '2')}`",
    ]
    if brief := (meta.get("operator_brief") or "").strip():
        brief_lines = [ln.strip() for ln in brief.splitlines() if ln.strip()]
        if len(brief_lines) == 1:
            lines.append(f"- **Operator Brief (unverified hints):** {brief_lines[0]}")
        elif brief_lines:
            lines.append("- **Operator Brief (unverified hints):**")
            lines.extend(f"  - {ln}" for ln in brief_lines)
    lines += [
        "",
        "## Executive Summary",
        "",
        f"- **Entities:** {summ['entities_total']} ({summ['entities_by_kind']})",
        f"- **Filtered Noise Entities:** {summ['noise_entities']}",
        f"- **Relations:** {summ['relations_total']} ({summ['relations_by_status']})",
        f"- **Evidence Artifacts:** {summ['evidence_artifacts']}",
        "",
    ]
    final_assessment, final_pivots = _resolve_analyst_fields(meta, assessment, next_pivots)
    if final_assessment:
        lines += ["## Analyst Assessment", "", final_assessment, ""]
    lines += ["## Resolved Actor / Target Clusters", ""]
    clusters = build_actor_clusters(graph, entities=entities, rels=rels)
    if clusters:
        for idx, cl in enumerate(clusters, 1):
            lines.append(f"### Cluster {idx}: `{cl['label']}` [{cl['status']}] ({cl['member_count']} nodes)")
            if cl["handles"]:
                lines.append(f"- **Handles:** {', '.join(f'`{h}`' for h in cl['handles'])}")
            if cl["profiles"]:
                lines.append(f"- **Profiles:** {', '.join(f'`{p}`' for p in cl['profiles'][:15])}")
            if cl["names"]:
                lines.append(f"- **Names:** {', '.join(cl['names'][:10])}")
            if cl["locations"]:
                lines.append(f"- **Locations:** {', '.join(cl['locations'][:10])}")
            if cl["timezones"]:
                lines.append(f"- **Observed Timezones:** {', '.join(f'`{t}`' for t in cl['timezones'])}")
            if cl["emails"]:
                lines.append(f"- **Emails:** {', '.join(f'`{e}`' for e in cl['emails'][:15])}")
            if cl["domains"]:
                lines.append(f"- **Domains:** {', '.join(f'`{d}`' for d in cl['domains'][:15])}")
            lines.append("")
    else:
        lines += ["_No multi-node actor/target clusters resolved._", ""]

    def _rel_line(r: dict) -> str:
        evs = ev_by_rel.get(int(r["id"]), [])
        fams = ", ".join(sorted({str(e["source_family"]) for e in evs})) or "-"
        shas = ", ".join(f"`{str(e['sha256'])[:12]}`" for e in evs[:4]) or "-"
        critic = f" · critic: {r['critic_decision']} ({r['critic_reason']})" if r.get("critic_decision") else ""
        return (
            f"- **#{r['id']}** `{r['src_kind']}:{r['src_value']}` --`{r['rel_type']}`--> "
            f"`{r['dst_kind']}:{r['dst_value']}` | conf={r['confidence']:.2f} | "
            f"sources=[{fams}] | sha256=[{shas}]{critic}"
        )

    lines += ["## Verified Facts", ""]
    lines += [_rel_line(r) for r in verified] if verified else ["_None._"]
    lines += ["", "## Working Hypotheses", ""]
    lines += [_rel_line(r) for r in hyps] if hyps else ["_None._"]
    lines += ["", "## Unverified Leads", ""]
    ranked_leads, dropped_leads = _rank_unverified_leads(leads, entities, rels, clusters)
    lines += [_rel_line(r) for r in ranked_leads[:50]] if ranked_leads else ["_None._"]
    if len(ranked_leads) > 50 or dropped_leads:
        extra = max(0, len(ranked_leads) - 50)
        lines.append(
            f"_... {extra} lower-ranked leads and {dropped_leads} filtered boilerplate leads omitted._"
        )
    lines += ["", "## Refuted & Filtered Noise", ""]
    if refuted:
        lines.extend(_rel_line(r) for r in refuted)
    if noisy:
        lines.extend(f"- noise `{e['kind']}:{e['value']}` ({e['noise_reason']})" for e in noisy[:50])
    if not refuted and not noisy:
        lines.append("_None._")

    ok_cnt = bad_cnt = 0
    lines += [
        "",
        "## Chain of Custody",
        "",
        "| SHA-256 (12) | Family | Tier | Captured (UTC) | URL | Path | Integrity |",
        "|---|---|---|---|---|---|---|",
    ]
    for sha, e in sorted(unique_ev.items()):
        rel_p = str(e["path"])
        abs_p = (base / rel_p).resolve()
        if not verify_hashes:
            status = "UNCHECKED"
        elif not abs_p.is_relative_to(base) or not abs_p.exists():
            status = "MISSING"
            bad_cnt += 1
        elif verify_evidence(abs_p, sha):
            status = "OK"
            ok_cnt += 1
        else:
            status = "MISMATCH"
            bad_cnt += 1
        url_cell = str(e["url"]).replace("|", "%7C")
        lines.append(
            f"| `{sha[:12]}` | {e['source_family']} | {e['tier']} | `{e['captured_utc']}` | "
            f"`{url_cell}` | `{rel_p}` | **{status}** |"
        )
    if not unique_ev:
        lines.append("| - | - | - | - | - | - | - |")
    if final_pivots:
        lines += ["", "## Recommended Next Pivots", ""]
        lines.extend(f"{i}. {p}" for i, p in enumerate(final_pivots, 1))

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    by_status = summ["relations_by_status"]
    return {
        "path": str(out_path),
        "verified": int(by_status.get("VERIFIED", 0)),
        "hypotheses": int(by_status.get("HYPOTHESIS", 0)),
        "leads": int(by_status.get("LEAD", 0)),
        "refuted": int(by_status.get("REFUTED", 0)),
        "evidence_ok": ok_cnt,
        "evidence_bad": bad_cnt,
    }


def export_json(
    graph: OsintGraph,
    out_path: Path,
    *,
    assessment: str = "",
    next_pivots: list[str] | None = None,
) -> Path:
    """Export full graph snapshot (meta, summary, actor_clusters, entities, relations, evidence) as JSON."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    meta = graph.all_meta()
    final_assessment, final_pivots = _resolve_analyst_fields(meta, assessment, next_pivots)
    entities = graph.list_entities(limit=5000)
    rels = graph.list_relations(limit=5000)
    payload = {
        "meta": meta,
        "summary": graph.summary(),
        "actor_clusters": build_actor_clusters(graph, entities=entities, rels=rels),
        "entities": entities,
        "relations": rels,
        "evidence": graph.list_evidence(limit=10000),
    }
    if final_assessment:
        payload["analyst_assessment"] = final_assessment
    if final_pivots:
        payload["next_pivots"] = final_pivots
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out_path


def export_graphml(graph: OsintGraph, out_path: Path) -> Path:
    """Export entity/relation graph as valid GraphML 1.0 XML for Gephi/Maltego/Obsidian."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    ns = "http://graphml.graphdrawing.org/xmlns"
    root = ET.Element("graphml", xmlns=ns)
    keys = (
        ("k_kind", "node", "kind", "string"),
        ("k_value", "node", "value", "string"),
        ("k_hop", "node", "hop", "int"),
        ("k_noise", "node", "noise_reason", "string"),
        ("e_rel", "edge", "rel_type", "string"),
        ("e_status", "edge", "status", "string"),
        ("e_conf", "edge", "confidence", "double"),
        ("e_critic", "edge", "critic_decision", "string"),
    )
    for kid, domain, name, ktype in keys:
        ET.SubElement(root, "key", {"id": kid, "for": domain, "attr.name": name, "attr.type": ktype})

    g = ET.SubElement(root, "graph", {"id": "osint", "edgedefault": "directed"})
    for ent in graph.list_entities(limit=5000):
        node = ET.SubElement(g, "node", {"id": f"e{ent['id']}"})
        for kid, val in (
            ("k_kind", ent["kind"]),
            ("k_value", ent["value"]),
            ("k_hop", str(ent["hop"])),
            ("k_noise", ent["noise_reason"]),
        ):
            ET.SubElement(node, "data", {"key": kid}).text = str(val)

    for rel in graph.list_relations(limit=5000):
        edge = ET.SubElement(
            g,
            "edge",
            {"id": f"r{rel['id']}", "source": f"e{rel['src_id']}", "target": f"e{rel['dst_id']}"},
        )
        for kid, val in (
            ("e_rel", rel["rel_type"]),
            ("e_status", rel["status"]),
            ("e_conf", f"{float(rel['confidence']):.2f}"),
            ("e_critic", rel["critic_decision"]),
        ):
            ET.SubElement(edge, "data", {"key": kid}).text = str(val)

    tree = ET.ElementTree(root)
    ET.indent(tree, space="  ")
    tree.write(out_path, encoding="utf-8", xml_declaration=True)
    return out_path


def export_all(
    graph: OsintGraph,
    out_dir: Path,
    *,
    root: Path | None = None,
    slug: str | None = None,
    assessment: str = "",
    next_pivots: list[str] | None = None,
) -> dict:
    """Export per-case Markdown dossier, JSON snapshot, and GraphML into out_dir."""
    base_out = out_dir.resolve()
    base_out.mkdir(parents=True, exist_ok=True)
    cslug = case_slug(slug or graph.case or graph.get_meta("target") or "default")
    md_path = _safe_out(base_out, f"osint_dossier_{cslug}.md")
    json_path = _safe_out(base_out, f"osint_graph_{cslug}.json")
    graphml_path = _safe_out(base_out, f"osint_graph_{cslug}.graphml")
    md_stats = export_markdown(
        graph, md_path, root=root, verify_hashes=True, assessment=assessment, next_pivots=next_pivots,
    )
    export_json(graph, json_path, assessment=assessment, next_pivots=next_pivots)
    export_graphml(graph, graphml_path)
    return {
        **md_stats,
        "case": cslug,
        "md": str(md_path),
        "json": str(json_path),
        "graphml": str(graphml_path),
    }
