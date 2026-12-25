"""OSINT dossier and graph export (Markdown with Chain-of-Custody verification, JSON, GraphML)."""
import contextlib
import html as _html
import json
import sqlite3
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

from osint_recon import is_dummy_phone

from .collect import (
    _is_boilerplate_domain,
    _is_generic_pgp_query,
    _is_noise_bio_link,
    _is_person_blocked_infra_domain,
    _is_public_platform_domain,
)
from .evidence import verify_evidence
from .graph import OsintGraph, case_slug


def _safe_out(out_dir: Path, name: str) -> Path:
    base = out_dir.resolve()
    dest = (base / name).resolve()
    if not dest.is_relative_to(base):
        raise ValueError(f"output path escapes directory: {dest}")
    return dest


_CLUSTER_BASE_EDGES = frozenset(
    {"same_actor", "alias_of", "same_avatar", "same_channel_owner", "has_profile", "pgp_uid"}
)
_CLUSTER_VERIFIED_EDGES = _CLUSTER_BASE_EDGES | frozenset({"links_to_handle"})
_IDENTITY_EDGES = _CLUSTER_VERIFIED_EDGES
_STATUS_RANK = {"REFUTED": 0, "LEAD": 1, "HYPOTHESIS": 2, "VERIFIED": 3}

_SERP_DIRECTORY_DOMAINS = frozenset(
    {
        "duckduckgo.com", "google.com", "bing.com", "mojeek.com", "yahoo.com", "yandex.ru", "yandex.com",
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


_NON_ACTOR_KINDS = frozenset({"domain", "query", "cidr", "ip", "service", "tracker_id", "geo", "device"})
_GENERIC_STUB_NAMES = frozenset(
    {"bluesky", "telegram", "instagram", "threads", "tiktok", "twitter", "x", "null", "login", "sign up", "signup"}
)
_IMAGE_EXTS = (".jpg", ".jpeg", ".png", ".webp", ".gif", ".avif")
_IMAGE_CDN_HINTS = (
    "avatars.githubusercontent.com",
    "cdn4.telesco.pe",
    "telesco.pe",
    "cdninstagram.com",
    "fbcdn.net",
    "pbs.twimg.com",
    "gravatar.com",
    "yt3.ggpht.com",
    "avatars.steamstatic.com",
    "cdn.bsky.app",
    "i.pinimg.com",
)
_PLACEHOLDER_IMAGE_MARKERS = (
    "logo", "slogan", "og-default", "og_", "meta-image", "banner",
    "share-explore", "favicon", "default_profile", "t_logo",
    "telegram.jpg", "default_avatar", "identicon", "blank.png",
)


def _is_real_image_url(url: str) -> bool:
    """Return True only for real image/avatar asset URLs, excluding HTML profile pages and generic placeholders."""
    u = (url or "").strip()
    if not u.startswith(("http://", "https://")):
        return False
    low = u.lower()
    if any(m in low for m in _PLACEHOLDER_IMAGE_MARKERS):
        return False
    parts = urlsplit(u)
    host = (parts.hostname or "").lower().removeprefix("www.")
    path_low = (parts.path or "").lower()
    if path_low.endswith(".pdf"):
        return False
    if path_low.endswith(_IMAGE_EXTS):
        return True
    return any(host == cdn or host.endswith(f".{cdn}") or cdn in host for cdn in _IMAGE_CDN_HINTS)


def _reverse_image_links(image_url: str) -> dict[str, str]:
    """Build one-click Yandex Images, Google Lens, and TinEye reverse-search URLs for a public image URL."""
    enc = quote(image_url.strip(), safe="")
    return {
        "yandex": f"https://yandex.com/images/search?rpt=imageview&url={enc}",
        "google_lens": f"https://lens.google.com/uploadbyurl?url={enc}",
        "tineye": f"https://tineye.com/search?url={enc}",
    }
_BARRIER_KINDS = _NON_ACTOR_KINDS | frozenset({"username"})
_DIRECT_PROFILE_MERGE_EDGES = frozenset({"same_actor", "alias_of", "same_avatar", "same_channel_owner"})
_VERIFIED_SHARED_ANCHOR_EDGES = frozenset({"uses_email", "has_pgp_key", "pgp_uid", "pgp_uid_email"})
_PROFILE_ATTACH_EDGES = frozenset({"same_actor", "alias_of", "same_channel_owner"})
_SOCIAL_CIRCLE_RELS = frozenset({"associate_of", "friend_of", "co_admin_of", "replied_to", "links_to_handle", "mentions_handle"})
_INFRA_NOISE_RELS = frozenset(
    {"subdomain_of", "ns_for", "mx_for", "caa_allows", "spf_includes", "spf_allows", "resolves_to", "ptr_for", "srv_target"}
)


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
        if e.get("noise_reason") or k in _NON_ACTOR_KINDS or (k == "domain" and _is_platform_or_noise_domain(v)):
            excluded_ids.add(eid)
        if k == "username" and _is_generic_pgp_query(v):
            generic_pgp_seeds.add(eid)

    adj_rels: dict[int, list[dict]] = {}
    refuted_pairs: set[tuple[int, int]] = set()
    verified_node_ids: set[int] = set()
    corroborated_node_ids: set[int] = set()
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
        elif st in ("HYPOTHESIS", "VERIFIED") and rt in _IDENTITY_EDGES:
            corroborated_node_ids.update((s_id, d_id))
            if st == "VERIFIED":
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
        rt = str(r.get("rel_type") or "")
        if r.get("status") != "REFUTED" or rt not in _IDENTITY_EDGES:
            continue
        for nid in (int(r["src_id"]), int(r["dst_id"])):
            ne = ent_by_id.get(nid)
            if not ne:
                continue
            if rt == "has_profile" and nid == int(r["dst_id"]) and nid not in verified_node_ids:
                refuted_only_ids.add(nid)
            elif ne["kind"] == "profile" and nid not in corroborated_node_ids:
                refuted_only_ids.add(nid)
            elif int(ne["hop"]) != 0 and nid not in corroborated_node_ids:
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

    has_any_hop0 = any(int(e["hop"]) == 0 for e in ents)
    raw_target = graph.get_meta("target", "").strip().lstrip("@")
    raw_target_low = raw_target.lower()
    primary_targets = (
        {raw_target_low}
        if raw_target_low
        else {
            str(e["value"]).strip().lstrip("@").lower()
            for e in ents
            if int(e["hop"]) == 0 and str(e["kind"]) in ("username", "person", "email")
        }
    )
    clusters: list[dict] = []
    claimed_users: set[int] = set()

    def _collect_group(members: list[dict], *, root_id: int) -> dict | None:
        member_ids = {int(m["id"]) for m in members}
        handles: set[str] = set()
        profiles: set[str] = set()
        names: set[str] = set()
        name_candidates: list[tuple[int, int, str]] = []
        bios: list[str] = []
        locations: set[str] = set()
        past_locations: set[str] = set()
        education_work: set[str] = set()
        timezones: set[str] = set()
        hour_counts: dict[str, int] = {}
        emails: set[str] = set()
        phones: set[str] = set()
        bio_links: set[str] = set()
        pgp_keys: set[str] = set()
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
            elif k == "phone":
                phones.add(v)
            elif k == "pgp_key":
                pgp_keys.add(v)
            if nm := str(attrs.get("name") or attrs.get("display_name") or "").strip():
                names.add(nm)
                name_candidates.append((int(mid_e in verified_node_ids), -int(m["hop"]), nm))
            if bio_s := str(attrs.get("bio") or "").strip():
                if bio_s not in bios:
                    bios.append(bio_s)
            if loc := str(attrs.get("location") or "").strip():
                locations.add(loc)
            if ploc := str(attrs.get("past_location") or "").strip():
                past_locations.add(ploc)
            for org_k in ("company", "organization", "education"):
                if ov := str(attrs.get(org_k) or "").strip():
                    education_work.add(ov)
            for bl in (attrs.get("bio_links") or []):
                if isinstance(bl, str) and bl.strip() and not _is_noise_bio_link(bl):
                    bio_links.add(bl.strip())
            if blog_u := str(attrs.get("blog") or attrs.get("website_url") or "").strip():
                if not _is_noise_bio_link(blog_u):
                    bio_links.add(blog_u)
            for ph_v in (attrs.get("phones") or []):
                if isinstance(ph_v, str) and ph_v.strip() and not is_dummy_phone(ph_v):
                    phones.add(ph_v.strip())
            if isinstance(gc := attrs.get("geo_clues"), dict):
                past_locations.update(str(x).strip() for x in (gc.get("past") or ()) if str(x).strip())
                locations.update(str(x).strip() for x in (gc.get("current") or ()) if str(x).strip())
                education_work.update(str(x).strip() for x in (gc.get("education_work") or ()) if str(x).strip())
            if isinstance(attrs.get("tz_histogram"), dict):
                timezones.update(str(t) for t in attrs["tz_histogram"] if t)
            if isinstance(attrs.get("hour_histogram"), dict):
                for hr, cnt in attrs["hour_histogram"].items():
                    with contextlib.suppress(TypeError, ValueError):
                        hour_counts[str(hr)] = hour_counts.get(str(hr), 0) + int(cnt)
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
                if not other or other_id in bulk_pgp_nodes or other_id in refuted_only_ids or other.get("noise_reason"):
                    continue
                okind, oval = str(other["kind"]), str(other["value"])
                if okind == "email" and rt in ("uses_email", "contains_email", "soa_contact_for", "pgp_uid", "pgp_uid_email"):
                    if rt in ("pgp_uid", "pgp_uid_email") and (
                        mid_e in generic_pgp_seeds or (pgp_uid_counts.get(mid_e, 0) > 10 and mid_e not in has_verified_id_edge)
                    ):
                        continue
                    emails.add(oval)
                elif okind == "phone" and rt in ("uses_phone", "contains_phone"):
                    if not is_dummy_phone(oval):
                        phones.add(oval)
                elif okind == "pgp_key" and rt == "has_pgp_key":
                    pgp_keys.add(oval)
                elif okind == "org" and rt == "affiliated_with":
                    education_work.add(oval)
                elif okind == "domain" and rt == "owns_domain":
                    if not _is_platform_or_noise_domain(oval) and not _is_person_blocked_infra_domain(oval):
                        domains.add(oval)

        if not (len(member_ids) >= 2 or emails or phones or domains or names or locations or past_locations or timezones):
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
        filtered_names = [
            nc
            for nc in name_candidates
            if nc[2].lower() != primary_handle.lower() and nc[2].strip().lower() not in _GENERIC_STUB_NAMES
        ]
        if filtered_names:
            filtered_names.sort(key=lambda x: (-x[0], -x[1], -int(" " in x[2]), x[2]))
            best_name = filtered_names[0][2]
        if primary_handle and best_name:
            label = f"{primary_handle} / {best_name}"
        elif primary_handle or best_name:
            label = primary_handle or best_name
        else:
            label = f"{members_sorted[0]['kind']}:{members_sorted[0]['value']}"

        non_stub_names = [n for n in names if n.strip().lower() not in _GENERIC_STUB_NAMES]
        is_stub = bool(
            best_status == "LEAD"
            and not non_stub_names
            and not emails
            and not phones
            and not bio_links
            and not domains
            and not locations
            and not past_locations
        )
        is_primary_target = bool(
            primary_targets
            and (
                any(h.lower() in primary_targets for h in handles)
                or any(any(p.endswith(f":{pt}") for pt in primary_targets) for p in profiles)
                or any(int(m["hop"]) == 0 and str(m["value"]).lower() in primary_targets for m in members)
            )
        )
        has_hop0_seed = any(int(m["hop"]) == 0 for m in members)
        if best_status not in ("VERIFIED", "HYPOTHESIS") and not (has_hop0_seed if has_any_hop0 else is_primary_target):
            return None
        if is_stub and len(profiles) <= 1 and best_status == "LEAD":
            return None

        return {
            "cluster_id": root_id,
            "label": label,
            "status": best_status,
            "is_stub": is_stub,
            "is_primary_target": is_primary_target,
            "member_count": len(member_ids),
            "handles": sorted(handles),
            "profiles": sorted(profiles),
            "names": sorted(names),
            "bios": bios[:8],
            "locations": sorted(locations),
            "past_locations": sorted(past_locations),
            "education_work": sorted(education_work),
            "timezones": sorted(timezones),
            "hours": dict(sorted(hour_counts.items())),
            "emails": sorted(emails),
            "phones": sorted(phones),
            "bio_links": sorted(bio_links),
            "pgp_keys": sorted(pgp_keys),
            "domains": sorted(domains),
        }

    def _comp_rank(item: tuple[int, list[dict]]) -> tuple[int, int, int, int]:
        rid, cents = item
        cids = {int(c["id"]) for c in cents}
        best_r = 0
        for cid in cids:
            for rel in adj_rels.get(cid, []):
                if rel.get("status") != "REFUTED" and rel.get("rel_type") in _IDENTITY_EDGES:
                    best_r = max(best_r, _STATUS_RANK.get(str(rel.get("status") or ""), 0))
        has_target = int(any(raw_target_low and str(c["value"]).endswith(f":{raw_target_low}") for c in cents))
        return (-best_r, -has_target, -len(cents), rid)

    # Phase 2: Build profile components sorted by verified rank so corroborated primary component claims bare username first.
    for root_id, comp_ents in sorted(non_barrier_groups.items(), key=_comp_rank):
        if not (any(e["kind"] == "profile" for e in comp_ents) or len(comp_ents) >= 2):
            continue
        comp_ids = {int(e["id"]) for e in comp_ents}
        attached_users: set[int] = set()
        for mid_e in list(comp_ids):
            for rel in adj_rels.get(mid_e, []):
                st = str(rel.get("status") or "")
                rt = str(rel.get("rel_type") or "")
                ok_attach = (rt in _PROFILE_ATTACH_EDGES and st in ("HYPOTHESIS", "VERIFIED")) or (
                    rt == "has_profile" and st == "VERIFIED"
                )
                if not ok_attach:
                    continue
                other_id = int(rel["dst_id"]) if int(rel["src_id"]) == mid_e else int(rel["src_id"])
                oe = ent_by_id.get(other_id)
                if not oe or oe["kind"] != "username" or other_id in blocked_ids or other_id in claimed_users:
                    continue
                if any((min(other_id, c), max(other_id, c)) in refuted_pairs for c in comp_ids):
                    continue
                attached_users.add(other_id)

        frontier = list(attached_users)
        while frontier:
            uid = frontier.pop()
            for rel in adj_rels.get(uid, []):
                if str(rel.get("status") or "") != "VERIFIED" or str(rel.get("rel_type") or "") not in (
                    "links_to_handle", "same_actor", "alias_of", "same_channel_owner"
                ):
                    continue
                other_id = int(rel["dst_id"]) if int(rel["src_id"]) == uid else int(rel["src_id"])
                oe = ent_by_id.get(other_id)
                if not oe or oe["kind"] != "username" or other_id in blocked_ids or other_id in attached_users or other_id in claimed_users:
                    continue
                if any((min(other_id, c), max(other_id, c)) in refuted_pairs for c in comp_ids):
                    continue
                attached_users.add(other_id)
                frontier.append(other_id)

        claimed_users.update(attached_users)
        combined = comp_ents + [ent_by_id[u] for u in attached_users]
        if cl := _collect_group(combined, root_id=root_id):
            clusters.append(cl)

    # Emit standalone hop=0 person/username cluster ONLY when not claimed by a profile cluster.
    for eid, ent in ent_by_id.items():
        if eid in blocked_ids or eid in claimed_users or int(ent["hop"]) != 0:
            continue
        if str(ent["kind"]) not in ("username", "person"):
            continue
        if cl := _collect_group([ent], root_id=eid):
            clusters.append(cl)

    clusters.sort(
        key=lambda c: (
            int(bool(c.get("is_stub"))),
            -_STATUS_RANK.get(c["status"], 0),
            -int(bool(c.get("is_primary_target"))),
            -c["member_count"],
            c["label"],
        )
    )
    return clusters


_HIGH_REL_TYPES = frozenset(
    {"same_actor", "alias_of", "same_avatar", "same_channel_owner", "links_to_handle", "associate_of", "friend_of", "co_admin_of", "has_profile", "has_avatar"}
)
_MED_REL_TYPES = frozenset(
    {"uses_email", "uses_phone", "contains_email", "contains_phone", "has_pgp_key", "pgp_uid", "located_in", "lived_in", "affiliated_with", "owns_domain", "uses_tracker"}
)


def _rank_unverified_leads(
    leads: list[dict],
    entities: list[dict],
    all_rels: list[dict],
    clusters: list[dict],
    *,
    target_mode: str = "person",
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
        if rt == "owns_repo":
            is_noise = True
        elif sk == "domain" and rt == "mentions_handle":
            is_noise = True
        elif sk == "domain" and _is_platform_or_noise_domain(sv) and rt in ("links_to_domain", "contains_email", "uses_tracker"):
            is_noise = True
        elif rt == "variant_of" and sid not in profile_hit_nodes:
            is_noise = True
        elif sk == "query" and dk == "domain" and _is_serp_directory_domain(dv):
            is_noise = True
        elif sk == "domain" and dk == "domain" and (
            (_is_platform_or_noise_domain(sv) and _is_platform_or_noise_domain(dv)) or _is_boilerplate_domain(dv)
        ):
            is_noise = True
        elif rt == "links_to_domain" and (_is_boilerplate_domain(dv) or _is_platform_or_noise_domain(dv)):
            is_noise = True
        elif target_mode == "person" and rt in _INFRA_NOISE_RELS:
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
        if dk in ("profile", "email", "phone", "pgp_key") or (dk == "domain" and not _is_platform_or_noise_domain(dv)):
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
    """Export a clean 9-section intelligence dossier in Markdown with SHA-256 Chain-of-Custody verification."""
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
    target_mode = (meta.get("target_mode") or "").strip() or "person"

    ev_by_rel: dict[int, list[dict]] = {}
    ev_by_ent: dict[int, list[dict]] = {}
    unique_ev: dict[str, dict] = {}
    for e in ev_rows:
        if e.get("relation_id") is not None:
            ev_by_rel.setdefault(int(e["relation_id"]), []).append(e)
        if e.get("entity_id") is not None:
            ev_by_ent.setdefault(int(e["entity_id"]), []).append(e)
        unique_ev.setdefault(str(e["sha256"]), e)

    clusters = build_actor_clusters(graph, entities=entities, rels=rels)
    non_stub_clusters = [cl for cl in clusters if not cl.get("is_stub")]
    primary_cl = non_stub_clusters[0] if non_stub_clusters else (clusters[0] if clusters else None)
    target_clusters = [
        cl
        for cl in non_stub_clusters
        if cl.get("status") in ("VERIFIED", "HYPOTHESIS") or cl.get("is_primary_target")
    ] or (non_stub_clusters[:1] if non_stub_clusters else [])
    final_assessment, final_pivots = _resolve_analyst_fields(meta, assessment, next_pivots)
    noisy = [e for e in entities if e.get("noise_reason")]

    def _rel_line(r: dict) -> str:
        evs = ev_by_rel.get(int(r["id"]), [])
        fams = ", ".join(sorted({str(e["source_family"]) for e in evs})) or "-"
        shas = ", ".join(f"`{str(e['sha256'])[:12]}`" for e in evs[:4]) or "-"
        critic = f" | critic: {r['critic_decision']} ({r['critic_reason']})" if r.get("critic_decision") else ""
        return (
            f"- **#{r['id']}** `{r['src_kind']}:{r['src_value']}` --`{r['rel_type']}`--> "
            f"`{r['dst_kind']}:{r['dst_value']}` | conf={r['confidence']:.2f} | "
            f"sources=[{fams}] | sha256=[{shas}]{critic}"
        )

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# OSINT Investigation Dossier",
        "",
        f"- **Generated (UTC):** `{now_utc}`",
        f"- **Case:** `{graph.case}`",
        f"- **Target:** `{meta.get('target', '-')}` (`{target_mode}`)",
        f"- **Scope:** `{meta.get('scope', '-') or 'unset'}`",
        f"- **OPSEC Mode:** `{meta.get('opsec_mode', 'passive')}` (max_hops=`{meta.get('max_hops', '2')}`)",
    ]
    if charter := graph.get_charter():
        lines.append("- **Case Charter:** " + " | ".join(f"{k}=`{v}`" for k, v in charter.items()))
    if brief := (meta.get("operator_brief") or "").strip():
        brief_lines = [ln.strip() for ln in brief.splitlines() if ln.strip()]
        if len(brief_lines) == 1:
            lines.append(f"- **Operator Brief (unverified hints):** {brief_lines[0]}")
        elif brief_lines:
            lines.append("- **Operator Brief (unverified hints):**")
            lines.extend(f"  - {ln}" for ln in brief_lines)

    # 1. Subject Summary & Assessment
    lines += ["", "## Subject Summary & Assessment", ""]
    if final_assessment:
        lines += [final_assessment, ""]
    if primary_cl and not primary_cl.get("is_stub"):
        lines.append(
            f"- **Primary Subject Cluster:** `{primary_cl['label']}` [{primary_cl['status']}] "
            f"({primary_cl['member_count']} linked nodes, {len(primary_cl['profiles'])} profiles)"
        )
    lines += [
        f"- **Graph Coverage:** {summ['entities_total']} entities, {summ['relations_total']} relations "
        f"({summ['relations_by_status']}), {summ['evidence_artifacts']} evidence artifacts, "
        f"{summ['noise_entities']} filtered noise nodes",
    ]
    if verified:
        lines += ["", "## Confirmed Facts", ""]
        lines.extend(_rel_line(r) for r in verified)
    else:
        lines += ["", "## Confirmed Facts", "", "_None yet._"]
    if hyps:
        lines += ["", "## Open Questions & Unverified Hypotheses", ""]
        lines.extend(_rel_line(r) for r in hyps[:25])

    conflict_ents = [e for e in entities if e["kind"] == "conflict"]
    conflict_rels = [r for r in rels if r.get("rel_type") == "conflicts_with"]
    lines += ["", "## Contradictions & Conflicts", ""]
    if conflict_ents or conflict_rels:
        for ce in conflict_ents[:20]:
            ca = ce.get("attrs") or {}
            lines.append(f"- `{ca.get('conflict_reason', 'conflict')}`: {ca.get('summary') or ce['value']}")
        for cr in conflict_rels[:20]:
            if not any(ce["value"] == cr["dst_value"] for ce in conflict_ents):
                lines.append(_rel_line(cr))
    else:
        lines.append("_None observed._")

    # 2. Identity & Aliases
    lines += ["", "## Identity & Aliases", ""]
    if clusters:
        for idx, cl in enumerate(clusters, 1):
            lines.append(f"### Cluster {idx}: `{cl['label']}` [{cl['status']}]")
            if cl["names"]:
                lines.append(f"- **Resolved Names:** {', '.join(cl['names'][:10])}")
            if cl["handles"]:
                lines.append(f"- **Handles & Aliases:** {', '.join(f'`{h}`' for h in cl['handles'][:15])}")
            if cl["bios"]:
                lines.append(f"- **Bio Quotes:** {' ; '.join(repr(b[:180]) for b in cl['bios'][:4])}")
            lines.append("")
    else:
        lines += [f"- **Target Selector:** `{meta.get('target', '-')}`", ""]

    # 3. Contacts & Identifiers
    lines += ["## Contacts & Identifiers", ""]
    phones_all = sorted(
        p
        for p in (
            {p for cl in target_clusters for p in cl.get("phones", [])}
            | {str(e["value"]) for e in entities if e["kind"] == "phone" and not e.get("noise_reason")}
        )
        if not is_dummy_phone(p)
    )
    emails_all = sorted({em for cl in target_clusters for em in cl.get("emails", [])})
    if not emails_all:
        raw_t_low = (meta.get("target") or "").strip().lower()
        emails_all = sorted(
            str(e["value"])
            for e in entities
            if e["kind"] == "email"
            and not e.get("noise_reason")
            and (int(e["hop"]) == 0 or str(e["value"]).lower() == raw_t_low)
        )[:15]
    bio_links_all = sorted(
        u
        for cl in target_clusters
        for u in cl.get("bio_links", [])
        if not _is_noise_bio_link(u)
    )
    domains_all = sorted({d for cl in target_clusters for d in cl.get("domains", [])})
    pgp_all = sorted({k for cl in target_clusters for k in cl.get("pgp_keys", [])})
    corroborated_ids = {
        int(nid)
        for r in (verified + hyps)
        for nid in (int(r["src_id"]), int(r["dst_id"]))
    }
    cluster_profile_vals = {p for cl in target_clusters for p in cl.get("profiles", [])}
    messengers = sorted(
        {
            str((e.get("attrs") or {}).get("url") or "")
            for e in entities
            if e["kind"] == "profile"
            and str(e["value"]).startswith(("telegram:", "vk:"))
            and (int(e["id"]) in corroborated_ids or str(e["value"]) in cluster_profile_vals)
            and "/t.me/s/" not in str((e.get("attrs") or {}).get("url") or "")
        }
        | {u for u in bio_links_all if ("t.me/" in u or "wa.me/" in u) and "/t.me/s/" not in u}
    )

    phone_meta_by_val = {
        str(e["value"]): (e.get("attrs") or {})
        for e in entities
        if e["kind"] == "phone" and not e.get("noise_reason")
    }
    phone_items: list[str] = []
    for p in phones_all:
        pa = phone_meta_by_val.get(p) or {}
        tags = [str(x) for x in (pa.get("region"), pa.get("carrier"), pa.get("line_type")) if x]
        pv = pa.get("pivot_urls") if isinstance(pa.get("pivot_urls"), dict) else {}
        pv_str = ", ".join(f"{k}: `{u}`" for k, u in sorted(pv.items()) if u)
        meta_s = " / ".join(tags)
        phone_items.append(f"`{p}`" + (f" ({meta_s})" if meta_s else "") + (f" [{pv_str}]" if pv_str else ""))
    lines.append(f"- **Phone Numbers:** {', '.join(phone_items) if phone_items else '_None observed._'}")
    lines.append(f"- **Emails:** {', '.join(f'`{em}`' for em in emails_all) if emails_all else '_None observed._'}")
    lines.append(f"- **Messengers:** {', '.join(f'`{m}`' for m in messengers if m) if any(messengers) else '_None observed._'}")
    lines.append(
        f"- **Bio-Aggregators & Websites:** {', '.join(f'`{u}`' for u in bio_links_all[:15]) if bio_links_all else '_None observed._'}"
    )
    lines.append(f"- **Owned Personal Domains:** {', '.join(f'`{d}`' for d in domains_all) if domains_all else '_None observed._'}")
    lines.append(f"- **PGP Keys:** {', '.join(f'`{k}`' for k in pgp_all[:10]) if pgp_all else '_None observed._'}")

    # 4. Social Media & Platform Accounts
    lines += [
        "",
        "## Social Media & Platform Accounts",
        "",
        "| Platform | Handle | URL | Status | Evidence SHA-256 |",
        "|---|---|---|---|---|",
    ]
    corroborated_profile_ids = {
        int(nid)
        for r in (verified + hyps)
        for nid in (int(r["src_id"]), int(r["dst_id"]))
        if r.get("rel_type") in _IDENTITY_EDGES
    }
    verified_profile_ids = {
        int(nid)
        for r in verified
        for nid in (int(r["src_id"]), int(r["dst_id"]))
        if r.get("rel_type") in _IDENTITY_EDGES
    }
    refuted_profiles = {
        int(nid)
        for r in refuted
        if r.get("rel_type") in _IDENTITY_EDGES
        for nid in (int(r["src_id"]), int(r["dst_id"]))
        if (
            (r.get("rel_type") == "has_profile" and nid == int(r["dst_id"]) and nid not in verified_profile_ids)
            or (nid not in corroborated_profile_ids)
        )
    }
    profile_rows: list[tuple[int, str, str, str, str, str]] = []
    for e in entities:
        if e["kind"] != "profile":
            continue
        eid = int(e["id"])
        if eid in refuted_profiles:
            continue
        val = str(e["value"])
        plat, handle = val.split(":", 1) if ":" in val else ("profile", val)
        pattrs = e.get("attrs") or {}
        url = str(pattrs.get("url") or "-").replace("|", "%7C")
        best_st = "LEAD"
        shas: set[str] = {str(ev["sha256"])[:12] for ev in ev_by_ent.get(eid, [])}
        for r in rels:
            if int(r["src_id"]) == eid or int(r["dst_id"]) == eid:
                st = str(r.get("status") or "LEAD")
                if st != "REFUTED" and _STATUS_RANK.get(st, 0) > _STATUS_RANK.get(best_st, 0):
                    best_st = st
                for ev in ev_by_rel.get(int(r["id"]), []):
                    shas.add(str(ev["sha256"])[:12])
        sha_cell = ", ".join(f"`{s}`" for s in sorted(shas)[:3]) or "-"
        profile_rows.append((-_STATUS_RANK.get(best_st, 0), plat, handle, url, best_st, sha_cell))

    if profile_rows:
        for _, plat, handle, url, st, sha_cell in sorted(profile_rows):
            lines.append(f"| {plat} | `{handle}` | `{url}` | **{st}** | {sha_cell} |")
    else:
        lines.append("| - | - | - | - | - |")

    # 5. Geography, Timeline & Activity
    lines += ["", "## Geography, Timeline & Activity", ""]
    known_person_names = {
        str(nm).strip().lower()
        for cl in clusters
        for nm in cl.get("names", [])
        if str(nm).strip()
    } | {
        str((e.get("attrs") or {}).get("display_name") or (e.get("attrs") or {}).get("name") or "").strip().lower()
        for e in entities
        if e["kind"] in ("profile", "person", "username")
    }
    known_person_names.discard("")

    def _is_valid_loc(loc: str) -> bool:
        low = loc.strip().lower()
        if not low or low in known_person_names:
            return False
        return not any(s in low for s in (" on medium", " on instagram", " on twitter", " on threads"))

    past_locs = sorted({x for cl in target_clusters for x in cl.get("past_locations", []) if _is_valid_loc(x)})
    cur_locs = sorted({x for cl in target_clusters for x in cl.get("locations", []) if _is_valid_loc(x)})
    edu_work = sorted({x for cl in target_clusters for x in cl.get("education_work", [])})
    tzs = sorted({x for cl in target_clusters for x in cl.get("timezones", [])})
    hrs_agg: dict[str, int] = {}
    for cl in target_clusters:
        for hr, cnt in (cl.get("hours") or {}).items():
            hrs_agg[str(hr)] = hrs_agg.get(str(hr), 0) + int(cnt)
    lines.append(f"- **Past Locations (Origin / Lived):** {', '.join(past_locs) if past_locs else '_None observed._'}")
    lines.append(f"- **Current Locations:** {', '.join(cur_locs) if cur_locs else '_None observed._'}")
    lines.append(f"- **Education & Workplace:** {', '.join(edu_work[:15]) if edu_work else '_None observed._'}")
    lines.append(f"- **Observed UTC Timezones:** {', '.join(f'`{t}`' for t in tzs) if tzs else '_None observed._'}")
    if hrs_agg:
        top_hrs = ", ".join(f"{h}:00 ({c})" for h, c in sorted(hrs_agg.items(), key=lambda kv: (-kv[1], kv[0]))[:8])
        lines.append(f"- **Peak Activity Hours (UTC):** {top_hrs}")

    geo_ents = [e for e in entities if e["kind"] == "geo"]
    dev_ents = [e for e in entities if e["kind"] == "device"]
    if geo_ents or dev_ents:
        lines += ["", "### Media EXIF & GEOINT", ""]
        for ge in geo_ents[:20]:
            ga = ge.get("attrs") or {}
            coords = str(ga.get("coords") or ge["value"])
            osm = str(ga.get("osm_url") or "")
            created = str(ga.get("created") or "-")
            murl = str(ga.get("media_url") or "-")
            link_part = f" ([Map]({osm}))" if osm else ""
            lines.append(f"- **GPS Coordinates:** `{coords}`{link_part} | captured=`{created}` | source=`{murl}`")
        for de in dev_ents[:20]:
            da = de.get("attrs") or {}
            soft = str(da.get("software") or "-")
            created = str(da.get("created") or "-")
            tz_off = str(da.get("tz_offset") or "-")
            lines.append(f"- **Camera / Device:** `{de['value']}` | software=`{soft}` | created=`{created}` | offset=`{tz_off}`")

    # 6. Social Circle, Associates & Friends
    lines += ["", "## Social Circle, Associates & Friends", ""]
    self_handles = {meta.get("target", "").strip().lstrip("@").lower()} | {
        h.lower() for cl in clusters for h in cl.get("handles", [])
    }
    assoc_lines: list[str] = []
    seen_assoc: set[tuple[str, str, str]] = set()
    for r in verified + hyps + leads:
        rt = str(r.get("rel_type") or "")
        if rt not in _SOCIAL_CIRCLE_RELS:
            continue
        sk = str(r["src_kind"])
        dk, dv = str(r["dst_kind"]), str(r["dst_value"])
        if sk == "domain":
            continue
        if rt == "mentions_handle" and dv.lower() in self_handles:
            continue
        if dk == "username" and dv.lower() in self_handles and rt != "links_to_handle":
            continue
        key = (rt, dv, str(r["status"]))
        if key in seen_assoc:
            continue
        seen_assoc.add(key)
        assoc_lines.append(_rel_line(r))
    if assoc_lines:
        lines.extend(assoc_lines[:30])
    else:
        lines.append("_No corroborated associates or social-circle accounts recorded._")

    ranked_leads, dropped_leads = _rank_unverified_leads(
        leads, entities, rels, clusters, target_mode=target_mode,
    )
    lines += ["", "### Unverified Leads", ""]
    lines += [_rel_line(r) for r in ranked_leads[:25]] if ranked_leads else ["_None._"]
    if len(ranked_leads) > 25 or dropped_leads:
        extra = max(0, len(ranked_leads) - 25)
        lines.append(f"_... {extra} lower-ranked leads and {dropped_leads} filtered boilerplate leads omitted._")

    # 7. Disambiguated Homonyms & Ruled-Out Noise
    lines += ["", "## Disambiguated Homonyms & Ruled-Out Noise", ""]
    if refuted:
        lines.extend(_rel_line(r) for r in refuted)
    if noisy:
        lines.extend(f"- noise `{e['kind']}:{e['value']}` ({e['noise_reason']})" for e in noisy[:30])
    if not refuted and not noisy:
        lines.append("_None._")

    # 7.5 Connectors & Reddit Findings
    conn_rels = [r for r in rels if r.get("rel_type") in ("breach_exposure", "associated_org", "resolves_to") or str(r.get("dst_value") or "").startswith("reddit_post:")]
    if conn_rels:
        lines += ["", "## Connectors & Direct Searches", ""]
        lines.extend(_rel_line(r) for r in conn_rels[:20])

    # 8. Recommended Next Pivots
    lines += ["", "## Recommended Next Pivots", ""]
    if final_pivots:
        lines.extend(f"{i}. {p}" for i, p in enumerate(final_pivots, 1))
    else:
        lines.append("_None specified._")

    media_pivot_items: list[tuple[str, str]] = []
    seen_media_urls: set[str] = set()
    for e in entities:
        if e["kind"] == "media":
            u = str((e.get("attrs") or {}).get("url") or "").strip()
            if _is_real_image_url(u) and u not in seen_media_urls:
                seen_media_urls.add(u)
                media_pivot_items.append((str(e["value"]), u))
    for sha, ev in sorted(unique_ev.items()):
        if ev.get("source_family") == "media_artifact":
            u = str(ev.get("url") or "").strip()
            if _is_real_image_url(u) and u not in seen_media_urls:
                seen_media_urls.add(u)
                media_pivot_items.append((f"`{sha[:12]}`", u))
    if media_pivot_items:
        lines += [
            "",
            "### Visual / Avatar Reverse-Image Pivots",
            "",
            "| Media / SHA-256 | Image URL | Reverse Search Links |",
            "|---|---|---|",
        ]
        for mid_label, murl in media_pivot_items[:20]:
            links_map = _reverse_image_links(murl)
            u_cell = murl.replace("|", "%7C")
            rev_cell = (
                f"[Yandex Images]({links_map['yandex']}) | "
                f"[Google Lens]({links_map['google_lens']}) | "
                f"[TinEye]({links_map['tineye']})"
            )
            lines.append(f"| {mid_label} | `{u_cell}` | {rev_cell} |")

    # 9. Investigation Log (chronological audit of collector_runs and evidence captures)
    log_entries: list[tuple[str, str, str, str]] = []
    for e in sorted(unique_ev.values(), key=lambda x: str(x.get("captured_utc") or "")):
        log_entries.append((str(e.get("captured_utc") or "-"), str(e.get("source_family") or "-"), str(e.get("url") or "-"), str(e.get("sha256") or "")[:12]))
    with contextlib.suppress(Exception):
        for r in graph.conn.execute("SELECT collector, target, ts, summary FROM collector_runs ORDER BY ts").fetchall():
            tgt_s = str(r["target"] or "-")
            sum_s = str(r["summary"] or "").strip()
            log_entries.append((str(r["ts"] or "-"), f"collector:{r['collector']}", f"{tgt_s} ({sum_s[:60]})" if sum_s else tgt_s, "-"))
    log_entries.sort(key=lambda item: item[0])
    lines += [
        "",
        "## Investigation Log",
        "",
        "| Timestamp (UTC) | Action / Source | Target / URL | SHA-256 (12) |",
        "|---|---|---|---|",
    ]
    for ts_u, act_s, tgt_u, sha_s in log_entries[:60]:
        lines.append(f"| `{ts_u}` | {act_s} | `{tgt_u.replace('|', '%7C')}` | `{sha_s}` |")
    if not log_entries:
        lines.append("| - | - | - | - |")

    # 10. Chain of Custody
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


def parse_synthesis_output(raw_text: str) -> tuple[str, list[str]]:
    """Split LLM synthesis text into (assessment, pivots), keeping sub-blocks inside assessment."""
    lines = (raw_text or "").splitlines()
    assessment_lines: list[str] = []
    pivots: list[str] = []
    in_pivots = False
    for ln in lines:
        stripped = ln.strip()
        upper = stripped.upper().rstrip(":")
        if upper == "RECOMMENDED NEXT PIVOTS":
            in_pivots = True
            continue
        if in_pivots:
            if stripped.startswith(("- ", "* ")) and len(stripped) > 3:
                pivots.append(stripped[2:].strip())
            elif stripped and not stripped.startswith(("-", "*")) and stripped.isupper():
                in_pivots = False
                assessment_lines.append(ln)
        else:
            assessment_lines.append(ln)
    return "\n".join(assessment_lines).strip(), pivots


def build_llm_digest(
    graph: OsintGraph,
    *,
    case_data: dict | None = None,
    max_chars: int = 10000,
) -> str:
    """Build a structured Investigation Digest (<= 10 KB) for single-call LLM synthesis."""
    meta = graph.all_meta()
    entities = graph.list_entities(limit=2000)
    rels = graph.list_relations(limit=4000)
    ev_rows = graph.list_evidence(limit=2000)
    sha_by_rel: dict[int, list[str]] = {}
    for ev in ev_rows:
        if ev.get("relation_id") is not None:
            sha_by_rel.setdefault(int(ev["relation_id"]), []).append(str(ev["sha256"])[:12])

    lines: list[str] = [
        f"TARGET: {meta.get('target', '-')} (mode={meta.get('target_mode', '-')}, opsec={meta.get('opsec_mode', 'passive')})",
        f"BRIEF: {meta.get('operator_brief', '').strip() or '(none)'}",
    ]
    if charter := graph.get_charter():
        lines.append("CHARTER: " + " | ".join(f"{k}={v}" for k, v in charter.items()))
    sb_status = str((case_data or {}).get("search_backend_status") or "")
    if sb_status == "html_fallback_rate_limited":
        lines.append("SEARCH_BACKEND_WARNING: HTML search fallback rate-limited; configure QWM_SEARXNG_URL or BRAVE_API_KEY.")
    elif sb_status:
        lines.append(f"SEARCH_BACKEND: {sb_status}")

    lines.append("")
    lines.append("## Confirmed Facts")
    verified = [
        r for r in rels
        if r.get("status") == "VERIFIED" and int(r.get("distinct_families") or 0) >= 2 and r.get("hypothesis_status", "open") == "confirmed"
    ]
    for r in verified[:25]:
        shas = ",".join(sha_by_rel.get(int(r["id"]), [])[:2]) or "-"
        lines.append(
            f"- [VERIFIED] {r['src_kind']}:{r['src_value']} --{r['rel_type']}--> {r['dst_kind']}:{r['dst_value']} (sha={shas})"
        )
    if not verified:
        lines.append("- (none)")

    lines.append("")
    lines.append("## Open Questions & Unverified Hypotheses")
    open_items = [
        r for r in rels
        if r.get("status") in ("HYPOTHESIS", "LEAD") and r.get("hypothesis_status", "open") == "open"
    ]
    for r in open_items[:18]:
        shas = ",".join(sha_by_rel.get(int(r["id"]), [])[:2]) or "-"
        lines.append(
            f"- [{r['status']}] {r['src_kind']}:{r['src_value']} --{r['rel_type']}--> {r['dst_kind']}:{r['dst_value']} (sha={shas})"
        )
    if not open_items:
        lines.append("- (none)")

    prof_ents = [e for e in entities if e["kind"] == "profile" and not e.get("noise_reason")]
    if prof_ents:
        lines.append("")
        lines.append("PROFILES & CONTEXT:")
        for pe in prof_ents[:20]:
            pa = pe.get("attrs") or {}
            dn = str(pa.get("display_name") or "-")[:50]
            bio = " ".join(str(pa.get("bio") or pa.get("next_bio") or "").split())[:160]
            ol = [str(x) for x in (pa.get("outbound_links") or pa.get("bio_links") or [])][:4]
            tgs = [f"@{str(x).lstrip('@')}" for x in (pa.get("tags") or [])][:6]
            parts = [f"- {pe['value']} | name={dn}"]
            if bio:
                parts.append(f"bio={bio}")
            if ol:
                parts.append(f"links={','.join(ol)}")
            if tgs:
                parts.append(f"tags={','.join(tgs)}")
            lines.append(" | ".join(parts))

    search_hits: list[tuple[str, str, str]] = []
    seen_hit_urls: set[str] = set()
    for dr in (case_data or {}).get("dorks") or []:
        ex = dr.get("extracted") if isinstance(dr, dict) else getattr(dr, "extracted", {}) or {}
        for h in ex.get("hits") or []:
            if not isinstance(h, dict):
                continue
            u = str(h.get("url") or "").strip()
            if u and u not in seen_hit_urls:
                seen_hit_urls.add(u)
                snip = " ".join(str(h.get("snippet") or "").split())[:160]
                search_hits.append((str(h.get("title") or "-")[:90], u, snip))
    if search_hits:
        lines.append("")
        lines.append("TOP SEARCH HITS:")
        for t, u, snip in search_hits[:20]:
            lines.append(f"- {t} | {u}" + (f" | {snip}" if snip else ""))

    fetched_pages = [p for p in ((case_data or {}).get("fetched_pages") or []) if isinstance(p, dict)]
    if fetched_pages:
        lines.append("")
        lines.append("WAVE-2 FETCHED PAGES:")
        for fp in fetched_pages[:10]:
            f_url = str(fp.get("url") or "-")
            f_dn = str(fp.get("display_name") or fp.get("title") or "-")[:60]
            f_bio = " ".join(str(fp.get("bio") or fp.get("text") or "").split())[:160]
            f_parts = [f"- {f_dn} | {f_url}"]
            if f_bio:
                f_parts.append(f"bio={f_bio}")
            if fp.get("emails"):
                f_parts.append(f"emails={','.join(str(x) for x in fp['emails'][:4])}")
            lines.append(" | ".join(f_parts))

    conns = (case_data or {}).get("connectors") or {}
    conn_lines: list[str] = []
    hr = conns.get("hudsonrock") or {}
    if hr.get("status") == "ok" or hr.get("emails") or hr.get("domains") or hr.get("records"):
        conn_lines.append(
            f"- hudsonrock: emails={','.join(str(x) for x in (hr.get('emails') or [])[:6]) or '-'} "
            f"| domains={','.join(str(x) for x in (hr.get('domains') or [])[:6]) or '-'} "
            f"| records={len(hr.get('records') or [])}"
        )
    for cname in ("intelx", "opencorporates", "passive_dns"):
        cval = conns.get(cname) or {}
        if cval.get("status") == "ok" and cval.get("records"):
            conn_lines.append(f"- {cname}: {len(cval['records'])} records")
    if r_hits := ((case_data or {}).get("reddit_hits") or []):
        conn_lines.append(f"- reddit: {len(r_hits)} public hits")
    if conn_lines:
        lines.append("")
        lines.append("BREACH & CONNECTOR FINDINGS:")
        lines += conn_lines

    tech_lines: list[str] = []
    for e in entities:
        if e.get("noise_reason"):
            continue
        ek = e["kind"]
        ea = e.get("attrs") or {}
        if ek == "domain" and (ea.get("trackers") or ea.get("api_paths") or ea.get("subdomains") or ea.get("buckets")):
            tech_lines.append(
                f"- domain:{e['value']} | trackers={ea.get('trackers') or '-'} | "
                f"apis={','.join((ea.get('api_paths') or [])[:4]) or '-'} | "
                f"subs={','.join((ea.get('subdomains') or [])[:4]) or '-'}"
            )
        elif ek == "repo":
            tech_lines.append(f"- repo:{e['value']} | {ea.get('sast_note') or 'public repo'}")
        elif ek == "document" and ea.get("metadata"):
            tech_lines.append(f"- document:{e['value']} | meta={ea['metadata']}")
        elif ek == "crypto_addr":
            tech_lines.append(
                f"- crypto:{e['value']} | dust_filtered={ea.get('filtered_dust_count', 0)}"
                + (f" | sats={ea['sats']}" if "sats" in ea else "")
            )
    if tech_lines:
        lines.append("")
        lines.append("## Technical, Infrastructure & Crypto Surface")
        lines += tech_lines[:15]

    clusters = build_actor_clusters(graph, entities=entities, rels=rels)
    non_stub = [c for c in clusters if not c.get("is_stub")]
    target_clusters = [c for c in non_stub if c.get("is_primary_target")] or non_stub[:1]
    if target_clusters:
        cl = target_clusters[0]
        lines.append("")
        lines.append("TARGET CONTACTS, GEO & ASSOCIATES:")
        lines.append(f"- Names: {', '.join(cl.get('names', [])[:6]) or '-'}")
        lines.append(f"- Emails: {', '.join(cl.get('emails', [])[:6]) or '-'}")
        lines.append(f"- Phones: {', '.join(cl.get('phones', [])[:6]) or '-'}")
        lines.append(f"- Locations: {', '.join((cl.get('locations', []) + cl.get('past_locations', []))[:6]) or '-'}")
        lines.append(f"- Associates: {', '.join(cl.get('associates', [])[:10]) or '-'}")

    lines.append("")
    lines.append("TOP FILTERED LEADS:")
    leads = [r for r in rels if r.get("status") == "LEAD"]
    ranked_leads, _ = _rank_unverified_leads(leads, entities, rels, clusters, target_mode=meta.get("target_mode", ""))
    for r in ranked_leads[:12]:
        lines.append(f"- [LEAD] {r['src_value']} --{r['rel_type']}--> {r['dst_kind']}:{r['dst_value']}")
    if not ranked_leads:
        lines.append("- (none)")

    conn_rels = [
        r for r in rels
        if r.get("rel_type") in ("breach_exposure", "associated_org", "resolves_to")
        or str(r.get("dst_value") or "").startswith("reddit_post:")
    ]
    if conn_rels:
        lines.append("")
        lines.append("CONNECTOR & REDDIT FINDINGS:")
        for r in conn_rels[:10]:
            lines.append(f"- {r['rel_type']}: {r['dst_kind']}:{r['dst_value']}")

    conflicts = [e for e in entities if e["kind"] == "conflict"]
    if conflicts:
        lines.append("")
        lines.append("CONTRADICTIONS & CONFLICTS:")
        for c in conflicts[:8]:
            ca = c.get("attrs") or {}
            lines.append(f"- {ca.get('conflict_reason', 'conflict')}: {ca.get('summary') or c['value']}")

    homonyms = [e for e in entities if e.get("noise_reason") == "homonym"]
    if homonyms:
        lines.append("")
        lines.append("QUARANTINED HOMONYMS:")
        for h in homonyms[:10]:
            lines.append(f"- {h['kind']}:{h['value']} (reason=homonym)")

    digest = "\n".join(lines)
    if len(digest) > max_chars:
        digest = digest[: max_chars - 20].rstrip() + "\n... [truncated]"
    return digest


def export_html(md_path: Path, out_path: Path, *, title: str = "OSINT Investigation Dossier") -> Path:
    """Render a self-contained HTML report with inline CSS from the Markdown dossier."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    md_text = md_path.read_text(encoding="utf-8", errors="replace")
    body_parts: list[str] = []
    for ln in md_text.splitlines():
        esc = _html.escape(ln)
        if ln.startswith("### "):
            body_parts.append(f"<h3>{_html.escape(ln[4:])}</h3>")
        elif ln.startswith("## "):
            body_parts.append(f"<h2>{_html.escape(ln[3:])}</h2>")
        elif ln.startswith("# "):
            body_parts.append(f"<h1>{_html.escape(ln[2:])}</h1>")
        elif ln.startswith("- "):
            body_parts.append(f"<div class='item'>&bull; {_html.escape(ln[2:])}</div>")
        elif ln.startswith("|"):
            body_parts.append(f"<div class='row'>{esc}</div>")
        elif ln.strip():
            body_parts.append(f"<p>{esc}</p>")
    doc = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>{_html.escape(title)}</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;background:#0f1419;color:#e6edf3;line-height:1.5}"
        "h1,h2,h3{color:#79c0ff;border-bottom:1px solid #30363d;padding-bottom:.25rem}"
        ".item{margin:.25rem 0 .25rem 1rem}.row{font-family:monospace;font-size:.85rem;white-space:pre;overflow-x:auto;background:#161b22;padding:.2rem .5rem}"
        "p{margin:.4rem 0}</style></head><body>"
        + "\n".join(body_parts)
        + "</body></html>\n"
    )
    out_path.write_text(doc, encoding="utf-8")
    return out_path


def export_zip(graph: OsintGraph, out_path: Path, *, files: list[Path]) -> Path:
    """Bundle dossier reports, graph exports, WAL-checkpointed graph.db, and evidence/ into a ZIP archive."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for f in files:
            if f.is_file():
                zf.write(f, arcname=f.name)
        if graph.db_path.is_file():
            with contextlib.suppress(sqlite3.Error):
                graph.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            with tempfile.TemporaryDirectory() as tmpd:
                snap_db = Path(tmpd) / "graph.db"
                src_conn = sqlite3.connect(str(graph.db_path))
                dst_conn = sqlite3.connect(str(snap_db))
                try:
                    src_conn.backup(dst_conn)
                finally:
                    dst_conn.close()
                    src_conn.close()
                zf.write(snap_db, arcname="graph.db")
        ev_dir = graph.case_path / "evidence"
        if ev_dir.is_dir():
            for evf in sorted(ev_dir.iterdir()):
                if evf.is_file() and not evf.is_symlink():
                    zf.write(evf, arcname=f"evidence/{evf.name}")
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
    """Export per-case Markdown, HTML, JSON, GraphML, and ZIP bundle into out_dir."""
    base_out = out_dir.resolve()
    base_out.mkdir(parents=True, exist_ok=True)
    cslug = case_slug(slug or graph.case or graph.get_meta("target") or "default")
    md_path = _safe_out(base_out, f"osint_dossier_{cslug}.md")
    html_path = _safe_out(base_out, f"osint_dossier_{cslug}.html")
    json_path = _safe_out(base_out, f"osint_graph_{cslug}.json")
    graphml_path = _safe_out(base_out, f"osint_graph_{cslug}.graphml")
    zip_path = _safe_out(base_out, f"osint_case_{cslug}.zip")
    md_stats = export_markdown(
        graph, md_path, root=root, verify_hashes=True, assessment=assessment, next_pivots=next_pivots,
    )
    export_html(md_path, html_path, title=f"OSINT Dossier: {cslug}")
    export_json(graph, json_path, assessment=assessment, next_pivots=next_pivots)
    export_graphml(graph, graphml_path)
    export_zip(graph, zip_path, files=[md_path, html_path, json_path, graphml_path])
    return {
        **md_stats,
        "case": cslug,
        "md": str(md_path),
        "html": str(html_path),
        "json": str(json_path),
        "graphml": str(graphml_path),
        "zip": str(zip_path),
    }
