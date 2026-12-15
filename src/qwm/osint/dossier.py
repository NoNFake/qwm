"""OSINT dossier and graph export (Markdown with Chain-of-Custody verification, JSON, GraphML)."""
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from .evidence import verify_evidence
from .graph import OsintGraph, case_slug


def _safe_out(out_dir: Path, name: str) -> Path:
    base = out_dir.resolve()
    dest = (base / name).resolve()
    if not dest.is_relative_to(base):
        raise ValueError(f"output path escapes directory: {dest}")
    return dest


def export_markdown(
    graph: OsintGraph,
    out_path: Path,
    *,
    root: Path | None = None,
    verify_hashes: bool = True,
) -> dict:
    """Export an investigation dossier in Markdown and verify SHA-256 integrity of evidence artifacts."""
    base = (root or Path.cwd()).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    meta = graph.all_meta()
    summ = graph.summary()
    rels = graph.list_relations(limit=500)
    entities = graph.list_entities(limit=500)
    ev_rows = graph.list_evidence(limit=1000)

    ev_by_rel: dict[int, list[dict]] = {}
    unique_ev: dict[str, dict] = {}
    for e in ev_rows:
        if e.get("relation_id") is not None:
            ev_by_rel.setdefault(int(e["relation_id"]), []).append(e)
        unique_ev.setdefault(str(e["sha256"]), e)

    verified = [r for r in rels if r["status"] == "VERIFIED"]
    hyps = [r for r in rels if r["status"] == "HYPOTHESIS"]
    leads = [r for r in rels if r["status"] == "LEAD"]
    refuted = [r for r in rels if r["status"] == "REFUTED"]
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
        "",
        "## Executive Summary",
        "",
        f"- **Entities:** {summ['entities_total']} ({summ['entities_by_kind']})",
        f"- **Filtered Noise Entities:** {summ['noise_entities']}",
        f"- **Relations:** {summ['relations_total']} ({summ['relations_by_status']})",
        f"- **Evidence Artifacts:** {summ['evidence_artifacts']}",
        "",
    ]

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
    lines += [_rel_line(r) for r in leads[:50]] if leads else ["_None._"]
    if len(leads) > 50:
        lines.append(f"_... {len(leads) - 50} more leads omitted._")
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

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "path": str(out_path),
        "verified": len(verified),
        "hypotheses": len(hyps),
        "leads": len(leads),
        "refuted": len(refuted),
        "evidence_ok": ok_cnt,
        "evidence_bad": bad_cnt,
    }


def export_json(graph: OsintGraph, out_path: Path) -> Path:
    """Export full graph snapshot (meta, summary, entities, relations, evidence) as JSON."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "meta": graph.all_meta(),
        "summary": graph.summary(),
        "entities": graph.list_entities(limit=5000),
        "relations": graph.list_relations(limit=5000),
        "evidence": graph.list_evidence(limit=10000),
    }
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
) -> dict:
    """Export per-case Markdown dossier, JSON snapshot, and GraphML into out_dir."""
    base_out = out_dir.resolve()
    base_out.mkdir(parents=True, exist_ok=True)
    cslug = case_slug(slug or graph.case or graph.get_meta("target") or "default")
    md_path = _safe_out(base_out, f"osint_dossier_{cslug}.md")
    json_path = _safe_out(base_out, f"osint_graph_{cslug}.json")
    graphml_path = _safe_out(base_out, f"osint_graph_{cslug}.graphml")
    md_stats = export_markdown(graph, md_path, root=root, verify_hashes=True)
    export_json(graph, json_path)
    export_graphml(graph, graphml_path)
    return {
        **md_stats,
        "case": cslug,
        "md": str(md_path),
        "json": str(json_path),
        "graphml": str(graphml_path),
    }
