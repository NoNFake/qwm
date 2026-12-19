"""OSINT tool schemas and dispatcher for qwm agent turns."""
import contextlib
import json
import os
from pathlib import Path

import aiohttp

from .. import chat as _chat
from ..tools import DELEGATE, SCHEMAS, _audit
from ..triage import default_critic_model
from . import DEFAULT_MAX_HOPS
from .collect import collect
from .correlate import critique_all, critique_relation
from .dossier import export_all
from .evidence import save_evidence
from .graph import OsintGraph, normalize_collector_target


def _ensure_home_env() -> None:
    """Populate missing QWM_API_KEY / QWM_BASE_URL from $QWM_CONFIG or ~/.config/qwm/.env."""
    if os.getenv("QWM_API_KEY", "").strip():
        return
    if cfg := os.getenv("QWM_CONFIG", "").strip():
        p = Path(cfg).expanduser()
    else:
        p = Path(os.getenv("XDG_CONFIG_HOME") or Path.home() / ".config") / "qwm" / ".env"
    if not p.is_file() or p.is_symlink():
        return
    with contextlib.suppress(OSError):
        for raw in p.read_text(encoding="utf-8").splitlines():
            line = raw.removeprefix("export ").strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            if k:
                os.environ.setdefault(k, v.strip().strip("'\""))
    if base := os.getenv("QWM_BASE_URL", "").strip():
        _chat.BASE = base

OSINT_LABELS = {
    "osint_collect": "OSINT",
    "osint_graph": "Graph",
    "osint_critic": "Critic",
    "osint_dossier": "Dossier",
}

OSINT_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "osint_collect",
            "description": "Run a deterministic, OPSEC-checked OSINT collector, save raw evidence by SHA-256, update graph.db, and return a concise summary",
            "parameters": {
                "type": "object",
                "properties": {
                    "collector": {
                        "type": "string",
                        "enum": [
                            "sweep", "handle_variants", "username_enum", "web_search", "social_dork", "fetch_page", "media_probe",
                            "email_intel", "phone_intel", "shodan", "breach_check",
                            "crtsh", "wayback", "github", "gitlab", "pgp",
                            "git_local", "gravatar", "rdap", "dns", "http_trackers",
                        ],
                    },
                    "target": {"type": "string", "description": "handle, domain, IP, email, phone, search query, repo path, or URL"},
                    "kind": {"type": "string", "enum": ["user", "org"], "description": "for github collector"},
                    "platforms": {"type": "array", "items": {"type": "string"}, "description": "optional platform subset for username_enum"},
                    "hints": {"type": "string", "description": "optional city/country/org keywords for social_dork"},
                    "variants": {"type": "array", "items": {"type": "string"}, "description": "optional handle permutations for social_dork"},
                    "max_results": {"type": "integer", "description": "max search results for web_search or social_dork (default 10)"},
                    "default_region": {"type": "string", "description": "optional ISO-2 country code for phone_intel (e.g. UA, US, DE)"},
                    "render_js": {"type": "boolean", "description": "Render JS with Playwright and capture screenshot.png in evidence"},
                    "force": {"type": "boolean", "description": "bypass per-case collector_runs cache and re-run collector"},
                },
                "required": ["collector", "target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "osint_graph",
            "description": "Query or update the OSINT SQLite entity/relation graph (summary, entities, relations, unexpanded pivots, diff, evidence reader, or manual corroborated record)",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "summary",
                            "entities",
                            "relations",
                            "pivots",
                            "search_evidence",
                            "read_evidence",
                            "diff",
                            "add_entity",
                            "add_relation",
                        ],
                    },
                    "query": {
                        "type": "string",
                        "description": "FTS5 search query across stored evidence (for action=search_evidence)",
                    },
                    "sha256": {
                        "type": "string",
                        "description": "SHA-256 or 12-char prefix of stored evidence (for action=read_evidence)",
                    },
                    "offset": {
                        "type": "integer",
                        "description": "character offset for paginated read_evidence (default 0)",
                    },
                    "kind": {"type": "string"},
                    "value": {"type": "string"},
                    "src_kind": {"type": "string"},
                    "src_value": {"type": "string"},
                    "dst_kind": {"type": "string"},
                    "dst_value": {"type": "string"},
                    "rel_type": {"type": "string", "description": "relation label, e.g. same_actor, alias_of, uses_email, owns_repo, subdomain_of"},
                    "status": {"type": "string"},
                    "source_family": {"type": "string"},
                    "tier": {"type": "string", "enum": ["primary", "secondary"]},
                    "url": {"type": "string"},
                    "summary": {"type": "string"},
                    "evidence_sha256": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "list of existing evidence SHA-256 hashes to attach in add_relation",
                    },
                    "source_families": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "optional distinct source_family tags corresponding to evidence_sha256",
                    },
                    "attrs": {
                        "type": "object",
                        "description": "optional structured metadata for add_entity (bio, location, past_location, education, url, phones)",
                    },
                    "limit": {"type": "integer"},
                },
                "required": ["action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "osint_critic",
            "description": "Run the adversarial Defense Counsel critic in a fresh context on candidate graph relations (or one relation_id)",
            "parameters": {
                "type": "object",
                "properties": {
                    "relation_id": {"type": "integer", "description": "specific relation ID, or omit to critique all unreviewed >=2-source relations"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "osint_dossier",
            "description": "Export Markdown dossier (with SHA-256 Chain-of-Custody verification), JSON snapshot, and GraphML into out_dir",
            "parameters": {
                "type": "object",
                "properties": {
                    "out_dir": {"type": "string", "description": "output directory (default: reports)"},
                    "assessment": {"type": "string", "description": "concise plain-text analyst synthesis and homonym disambiguation notes"},
                    "next_pivots": {"type": "array", "items": {"type": "string"}, "description": "recommended next investigation pivots"},
                },
            },
        },
    },
]


def osint_tool_schemas(opsec_mode: str, *, orchestrator: bool = False) -> list[dict]:
    """Return tool schemas allowed in OSINT mode; omit bash/write tools outside active mode."""
    by_name = {t["function"]["name"]: t for t in SCHEMAS}
    read_only = [by_name[n] for n in ("read_file", "search") if n in by_name]
    if orchestrator:
        graph_tool = next(t for t in OSINT_SCHEMAS if t["function"]["name"] == "osint_graph")
        return [*([by_name["read_file"]] if "read_file" in by_name else []), graph_tool, DELEGATE]
    if opsec_mode == "active":
        bash_tool = [by_name["bash"]] if "bash" in by_name else []
        return [*OSINT_SCHEMAS, *read_only, *bash_tool]
    return [*OSINT_SCHEMAS, *read_only]


async def run_osint_tool(
    name: str,
    args: dict,
    confirm=None,
    *,
    opsec_mode: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    case: str | None = None,
    session=None,
    model: str = "",
    effort: str = "",
    critic_model: str | None = None,
    stats: dict | None = None,
    root: Path | None = None,
    fetch_fn=None,
    stream_fn=None,
) -> str:
    """Execute one OSINT tool against isolated case `.qwm/osint/<slug>/graph.db` with OPSEC enforcement."""
    _ = confirm
    if not isinstance(args, dict):
        return "error: tool arguments must be a JSON object"
    base = (root or Path.cwd()).resolve()
    try:
        with OsintGraph(root=base, case=case) as graph:
            if name == "osint_collect":
                collector = str(args.get("collector") or "").strip()
                target = str(args.get("target") or "").strip()
                kind = str(args.get("kind") or "user").strip() or "user"
                platforms = args.get("platforms") if isinstance(args.get("platforms"), list) else None
                hints = str(args.get("hints") or "").strip()
                variants = [str(v).strip() for v in args["variants"] if str(v).strip()] if isinstance(args.get("variants"), list) else None
                max_results = int(args.get("max_results") or 10)
                default_region = str(args.get("default_region") or "").strip()
                if not collector or not target:
                    return "error: 'collector' and 'target' are required"
                force = bool(args.get("force", False))
                run_target = normalize_collector_target(collector, target)
                if collector == "github" and kind != "user":
                    run_target = f"{run_target}|kind={kind}"
                if collector == "phone_intel" and default_region:
                    run_target = f"{run_target}|region={default_region.upper()}"
                if collector == "username_enum" and platforms:
                    run_target = (
                        f"{run_target}|platforms="
                        f"{','.join(sorted(str(p).strip().lower() for p in platforms if str(p).strip()))}"
                    )
                if collector == "social_dork" and (hints or variants):
                    v_key = ",".join(sorted(v.lower() for v in (variants or [])))
                    run_target = f"{run_target}|hints={hints.lower()}|vars={v_key}"
                if not force:
                    prev = graph.get_collector_run(collector, run_target)
                    if prev is not None:
                        cached_out = f"[cached in case] {prev['summary']}"
                        _audit(
                            name,
                            {"collector": collector, "target": target, "opsec": opsec_mode, "case": graph.case, "cached": True},
                            cached_out,
                        )
                        return cached_out
                res = await collect(
                    collector,
                    target,
                    graph,
                    session,
                    kind=kind,
                    platforms=platforms,
                    hints=hints,
                    variants=variants,
                    max_results=max_results,
                    default_region=default_region,
                    opsec=opsec_mode,
                    scope=scope,
                    max_hops=max_hops,
                    root=base,
                    case=case,
                    fetch_fn=fetch_fn,
                    render_js=bool(args.get("render_js")),
                )
                out = res["summary"]
                if res.get("evidence_sha256"):
                    out += f" · sha256={res['evidence_sha256'][:12]}"
                if res.get("detail"):
                    out += "\n" + str(res["detail"])
                if res.get("ok"):
                    saved_summary = res["summary"] + (
                        f" · sha256={res['evidence_sha256'][:12]}" if res.get("evidence_sha256") else ""
                    )
                    graph.record_collector_run(collector, run_target, saved_summary)
                _audit(name, {"collector": collector, "target": target, "opsec": opsec_mode, "case": graph.case}, res["summary"])
                return out

            if name == "osint_graph":
                action = str(args.get("action") or "summary").strip()
                limit = max(1, min(int(args.get("limit") or 50), 200))
                if action == "summary":
                    res = graph.format_summary(limit=limit)
                elif action == "entities":
                    rows = graph.list_entities(kind=args.get("kind"), limit=limit)
                    res = "\n".join(
                        f"{e['kind']}:{e['value']} (hop={e['hop']}"
                        + (f", noise={e['noise_reason']}" if e["noise_reason"] else "")
                        + ")"
                        for e in rows
                    ) or "no entities"
                elif action == "relations":
                    rows = graph.list_relations(
                        status=(str(args.get("status") or "").strip() or None),
                        rel_type=(str(args.get("rel_type") or "").strip() or None),
                        src_kind=(str(args.get("src_kind") or "").strip() or None),
                        src_value=(str(args.get("src_value") or "").strip() or None),
                        dst_kind=(str(args.get("dst_kind") or "").strip() or None),
                        dst_value=(str(args.get("dst_value") or "").strip() or None),
                        limit=limit,
                    )
                    res = "\n".join(
                        f"#{r['id']} [{r['status']}] {r['src_kind']}:{r['src_value']} --{r['rel_type']}--> "
                        f"{r['dst_kind']}:{r['dst_value']} (sources={r['distinct_families']}/primary={r['distinct_primary']})"
                        for r in rows
                    ) or "no relations"
                elif action == "pivots":
                    rows = graph.unexpanded_pivots(max_hops=max_hops, limit=limit)
                    res = "\n".join(f"{e['kind']}:{e['value']} (hop={e['hop']})" for e in rows) or "no eligible pivots"
                elif action == "search_evidence":
                    q = str(args.get("query") or "").strip()
                    if not q:
                        return "error: 'query' is required for search_evidence"
                    hits = graph.search_evidence(q, limit=min(limit, 25))
                    res = (
                        "\n".join(
                            f"- sha256={h['sha256'][:12]} ({h['source_url']}): {h['snippet']}"
                            for h in hits
                        )
                        or f"no evidence matches for {q!r}"
                    )
                elif action == "diff":
                    d = graph.get_diff()
                    if d["initial"] and not d["added"] and not d["removed"]:
                        res = "no snapshot yet; run a sweep to record entity diff baseline"
                    elif not d["added"] and not d["removed"]:
                        res = "no entity changes since previous sweep"
                    else:
                        res = "\n".join(
                            [f"+ {x}" for x in d["added"]] + [f"- {x}" for x in d["removed"]]
                        )
                elif action == "read_evidence":
                    sha = str(args.get("sha256") or "").strip()
                    if not sha:
                        return "error: 'sha256' is required for read_evidence"
                    off = max(0, int(args.get("offset") or 0))
                    read_lim = max(1, min(int(args.get("limit") or 4000), 16000))
                    res = graph.read_evidence(sha, offset=off, limit=read_lim)
                elif action == "add_entity":
                    ek = str(args.get("kind") or "").strip()
                    ev = str(args.get("value") or "").strip()
                    if not ek or not ev:
                        return "error: 'kind' and 'value' required"
                    e_attrs = args.get("attrs") if isinstance(args.get("attrs"), dict) else None
                    eid, created = graph.add_entity(ek, ev, hop=0, attrs=e_attrs)
                    res = f"entity #{eid} {'created' if created else 'updated'}: {ek}:{ev}"
                elif action == "add_relation":
                    sk, sv = str(args.get("src_kind") or "").strip(), str(args.get("src_value") or "").strip()
                    dk, dv = str(args.get("dst_kind") or "").strip(), str(args.get("dst_value") or "").strip()
                    rt = str(args.get("rel_type") or "").strip()
                    if not (sk and sv and dk and dv and rt):
                        return "error: src_kind, src_value, dst_kind, dst_value, rel_type are required"
                    sid_e, _ = graph.add_entity(sk, sv, hop=1)
                    did_e, _ = graph.add_entity(dk, dv, hop=1)
                    summ = str(args.get("summary") or f"{sk}:{sv} {rt} {dk}:{dv}")
                    ev_meta = None
                    attached = 0
                    if fam := str(args.get("source_family") or "").strip():
                        tier = str(args.get("tier") or "secondary")
                        url = str(args.get("url") or "manual://observation")
                        ev_meta = save_evidence(summ, source_family=fam, tier=tier, url=url, ext="txt", root=base, case=case)
                        attached += 1
                    rid = graph.add_relation(sid_e, did_e, rt, evidence_meta=ev_meta, summary=summ)

                    raw_shas = args.get("evidence_sha256")
                    sha_list = (
                        [str(s).strip() for s in raw_shas if str(s).strip()]
                        if isinstance(raw_shas, list)
                        else ([str(raw_shas).strip()] if isinstance(raw_shas, str) and raw_shas.strip() else [])
                    )
                    raw_fams = args.get("source_families")
                    fam_list = [str(f).strip() for f in raw_fams] if isinstance(raw_fams, list) else []
                    for idx, sha in enumerate(sha_list):
                        rec = graph.get_evidence_by_sha(sha)
                        if not rec:
                            continue
                        meta = dict(rec)
                        if idx < len(fam_list) and fam_list[idx]:
                            meta["source_family"] = fam_list[idx]
                        graph.add_evidence(meta, relation_id=rid, summary=summ)
                        attached += 1
                    status = graph.recompute_status(rid)
                    res = f"relation #{rid} [{status}] recorded (evidence={attached})"
                else:
                    return f"error: unknown osint_graph action: {action!r}"
                _audit(name, {"action": action}, res)
                return res

            if name == "osint_critic":
                _ensure_home_env()
                cm = critic_model or default_critic_model(model or os.getenv("QWM_MODEL", ""))
                if stream_fn is None and not os.getenv("QWM_API_KEY", "").strip():
                    return "error: QWM_API_KEY is not set; set it in ~/.config/qwm/.env or via /provider"
                kw: dict = {"stats": stats}
                if stream_fn is not None:
                    kw["stream_fn"] = stream_fn
                rid = args.get("relation_id")

                async def _run_critic(active_session) -> str:
                    if rid is not None and int(rid) > 0:
                        one = await critique_relation(active_session, graph, int(rid), cm, effort, **kw)
                        return (
                            f"relation #{one['relation_id']}: {one['decision']} -> {one['new_status']} ({one['reason']})"
                            if one
                            else f"relation #{rid}: not found or invalid critic reply"
                        )
                    many = await critique_all(active_session, graph, cm, effort, **kw)
                    return (
                        "\n".join(
                            f"relation #{r['relation_id']}: {r['decision']} -> {r['new_status']} ({r['reason']})"
                            for r in many
                        )
                        or "no >=2-source unreviewed relations to critique"
                    )

                if session is None and stream_fn is None:
                    async with aiohttp.ClientSession(trust_env=True) as own_session:
                        res = await _run_critic(own_session)
                else:
                    res = await _run_critic(session)
                _audit(name, {"relation_id": rid}, res)
                return res

            if name == "osint_dossier":
                raw_dir = str(args.get("out_dir") or "reports").strip() or "reports"
                out_dir = (base / raw_dir).resolve()
                if not out_dir.is_relative_to(base):
                    return "error: out_dir must stay inside working directory"
                assessment = str(args.get("assessment") or "").strip()
                raw_p = args.get("next_pivots")
                next_pivots = [str(p).strip() for p in raw_p if str(p).strip()] if isinstance(raw_p, list) else []
                if assessment:
                    graph.set_meta("analyst_assessment", assessment)
                if next_pivots:
                    graph.set_meta("next_pivots", json.dumps(next_pivots, ensure_ascii=False))
                exp = export_all(
                    graph, out_dir, root=base, slug=case or graph.case,
                    assessment=assessment, next_pivots=next_pivots,
                )
                res = (
                    f"exported dossier -> {exp['md']} (verified={exp['verified']}, "
                    f"hypotheses={exp['hypotheses']}, leads={exp['leads']}, refuted={exp['refuted']}, "
                    f"evidence_ok={exp['evidence_ok']}, evidence_bad={exp['evidence_bad']}); "
                    f"graphml -> {exp['graphml']}"
                )
                _audit(name, {"out_dir": raw_dir}, res)
                return res

        return f"unknown OSINT tool: {name}"
    except (OSError, KeyError, ValueError, TypeError) as e:
        return f"error: {e}"
