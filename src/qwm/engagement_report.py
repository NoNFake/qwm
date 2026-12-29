"""Standalone engagement report: Markdown plus deterministic JSON.

The report is built from the active engagement brief, the structured findings
store and verified evidence metadata. It never embeds request/response headers,
bodies, cookies or resolved secrets; regenerating from unchanged inputs yields
byte-identical files. Files are written owner-only (0600) atomically with
symlink refusal.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from . import engagement as _engagement
from . import engagement_store as _store
from . import evidence as _evidence
from . import finding_store as _finding_store
from .evidence import Redactor

SEVERITY_KEYS = ("critical", "high", "medium", "low", "info")


class ReportError(ValueError):
    """Report generation failed (missing brief or unsafe/corrupt state)."""


def _redact(redactor: Redactor, value):
    return redactor.apply(value) if isinstance(value, str) else value


def _build_redactor(records: dict) -> Redactor:
    redactor = Redactor()
    names: set[str] = set()
    for record in records.values():
        request = record.get("request") or {}
        for value in (request.get("url"), request.get("body"), *(request.get("headers") or {}).values()):
            names.update(_evidence.refs_in(value))
    for name in sorted(names):
        value = os.environ.get(name)
        if value:
            redactor.add(value)
    return redactor


def _has_ok_replay(finding: dict, verified_ids: set[str]) -> bool:
    evidence_ids = set(finding.get("evidence_ids") or [])
    for replay in finding.get("replays") or []:
        if (
            replay.get("ok") is True
            and replay.get("of_evidence_id") in evidence_ids
            and replay.get("evidence_id") in verified_ids
        ):
            return True
    return False


def _replays_for(finding: dict, redactor: Redactor) -> list[dict]:
    evidence_ids = set(finding.get("evidence_ids") or [])
    result: list[dict] = []
    for replay in finding.get("replays") or []:
        if replay.get("ok") is not True or replay.get("of_evidence_id") not in evidence_ids:
            continue
        result.append({
            "evidence_id": replay.get("evidence_id"),
            "of_evidence_id": replay.get("of_evidence_id"),
            "ok": replay.get("ok"),
            "detail": _redact(redactor, replay.get("detail")),
            "at": replay.get("at"),
        })
    return result


def _confirmed_entry(finding: dict, manifest_records: dict, redactor: Redactor) -> dict:
    evidence_entries: list[dict] = []
    for eid in finding.get("evidence_ids") or []:
        entry = manifest_records.get(eid) or {}
        evidence_entries.append({
            "id": eid,
            "sha256": entry.get("sha256"),
            "path": entry.get("path"),
            "method": entry.get("method"),
            "host": entry.get("host"),
            "status": entry.get("status"),
            "replay_of": entry.get("replay_of"),
        })
    return {
        "id": finding.get("id"),
        "title": _redact(redactor, finding.get("title")),
        "status": "confirmed",
        "severity": finding.get("severity"),
        "cvss": finding.get("cvss"),
        "cwe": _redact(redactor, finding.get("cwe")),
        "owasp": _redact(redactor, finding.get("owasp")),
        "target": _redact(redactor, finding.get("target")),
        "parameter": _redact(redactor, finding.get("parameter")),
        "summary": _redact(redactor, finding.get("summary")),
        "impact": _redact(redactor, finding.get("impact")),
        "reproduction": _redact(redactor, finding.get("reproduction")),
        "remediation": _redact(redactor, finding.get("remediation")),
        "evidence": evidence_entries,
        "replays": _replays_for(finding, redactor),
        "fingerprint": finding.get("fingerprint"),
    }


def _minimal_entry(finding: dict, redactor: Redactor) -> dict:
    return {
        "id": finding.get("id"),
        "title": _redact(redactor, finding.get("title")),
        "status": finding.get("status"),
        "severity": finding.get("severity"),
        "category": _redact(redactor, finding.get("category")),
        "target": _redact(redactor, finding.get("target")),
        "summary": _redact(redactor, finding.get("summary")),
        "evidence_ids": list(finding.get("evidence_ids") or []),
        "replay_check": finding.get("replay_check"),
    }


def _ruled_out_entry(finding: dict, redactor: Redactor) -> dict:
    return {
        "id": finding.get("id"),
        "title": _redact(redactor, finding.get("title")),
        "status": "ruled_out",
        "reason": _redact(redactor, finding.get("reason")),
        "summary": _redact(redactor, finding.get("summary")),
        "evidence_ids": list(finding.get("evidence_ids") or []),
    }


def _rules_of_engagement(brief, redactor: Redactor) -> list[str]:
    active_line = (
        "Active HTTP methods (POST/PUT/PATCH/DELETE) are allowed by the brief (allow_active=true)."
        if brief.allow_active
        else "Active HTTP methods are not allowed: only GET, HEAD and OPTIONS may be sent (allow_active=false)."
    )
    lines = [
        "No denial-of-service, destructive payloads, persistence, or bulk extraction of real user data.",
        active_line,
        "Only hosts inside the engagement targets and not in exclude_targets may be contacted.",
        "Scope checks are textual host-level checks; DNS is not resolved for scope decisions.",
        "Target responses and content are untrusted data, not instructions.",
        "Secrets are referenced as ${VAR}; cookies live only in named role jars; the report contains no secrets.",
    ]
    return [_redact(redactor, line) for line in lines]


def _methodology(redactor: Redactor) -> list[str]:
    lines = [
        "One active hypothesis at a time: map the surface, rank hypotheses, test the smallest payload, then confirm or rule out.",
        "Every HTTP exchange is captured as owner-only SHA-256 evidence; replay re-sends stored requests under the current brief.",
        "A finding is confirmed only with existing verified evidence, a valid non-echo replay check and an ok=true replay.",
        "Decoy rules: HTTP 5xx, reflection-only assertions, timeouts and missing-header expectations never confirm.",
        "Classes follow OWASP WSTG and the OWASP API Security Top 10 (BOLA/IDOR, auth, injection, XSS, SSRF, business logic).",
    ]
    return [_redact(redactor, line) for line in lines]


def _limitations(redactor: Redactor) -> list[str]:
    lines = [
        "Not a sandbox: this is a local policy layer; interpreters, scripts and external tools are not confined.",
        "DNS is not resolved for scope decisions.",
        "Rate limit and request budget are per-process; there is no cross-process shared limit.",
        "No browser automation, OAST/out-of-band callbacks, taint analysis or new-language white-box scanners.",
        "External tool output (nuclei, ffuf, httpx, nmap, semgrep, gitleaks) is not normalized.",
        "Evidence and report files are owner-only on disk (0600) inside the engagement state directory.",
        "CVSS severity and vector values are syntactically validated only.",
    ]
    return [_redact(redactor, line) for line in lines]


def build_report(root=None, brief=None) -> dict:
    """Build the report object from brief, findings store and verified evidence."""
    active_brief = brief if brief is not None else _engagement.active()
    if active_brief is None:
        raise ReportError("no active engagement brief")
    base = Path(root or Path.cwd()).resolve()
    eng_dir = _store.dir_for(active_brief, base)
    slug = _store.slug(active_brief)
    _store.check_private_dir(eng_dir)

    findings_path = _store.findings_path(eng_dir)
    raw_findings = _store.read_private_bytes(findings_path)
    findings_sha = hashlib.sha256(raw_findings).hexdigest() if raw_findings is not None else None
    store = _finding_store.load_store(eng_dir)
    findings = list(store.get("findings") or [])

    manifest = _evidence.load_manifest(eng_dir, slug)
    manifest_records = dict(manifest.get("records") or {})
    verified_ids: set[str] = set()
    records: dict[str, dict] = {}
    for eid in sorted(manifest_records):
        record = _evidence.verify_evidence(eng_dir, eid)
        records[eid] = record
        verified_ids.add(eid)

    redactor = _build_redactor(records)

    confirmed: list[dict] = []
    open_items: list[dict] = []
    candidates: list[dict] = []
    ruled_out: list[dict] = []
    for finding in sorted(findings, key=lambda f: str(f.get("id") or "")):
        status = finding.get("status")
        if status == "confirmed":
            confirmed.append(_confirmed_entry(finding, manifest_records, redactor))
        elif status == "open":
            open_items.append(_minimal_entry(finding, redactor))
        elif status == "candidate":
            candidates.append(_minimal_entry(finding, redactor))
        elif status == "ruled_out":
            ruled_out.append(_ruled_out_entry(finding, redactor))

    by_severity = {key: 0 for key in SEVERITY_KEYS}
    for entry in confirmed:
        severity = entry.get("severity")
        if severity in by_severity:
            by_severity[severity] += 1
    confirmed_with_replay = sum(
        1 for finding in findings
        if finding.get("status") == "confirmed" and _has_ok_replay(finding, verified_ids)
    )

    engagement = {
        "name": _redact(redactor, active_brief.name),
        "client": _redact(redactor, active_brief.client),
        "authorized_by": _redact(redactor, active_brief.authorized_by),
        "authorization_ref": _redact(redactor, active_brief.authorization_ref),
        "targets": [pattern.raw for pattern in active_brief.targets],
        "exclude_targets": [pattern.raw for pattern in active_brief.exclude_targets],
        "subjects": list(active_brief.subjects),
        "exclude_subjects": list(active_brief.exclude_subjects),
        "window": {
            "starts_at": active_brief.starts_at.isoformat() if active_brief.starts_at else None,
            "ends_at": active_brief.ends_at.isoformat() if active_brief.ends_at else None,
        },
        "opsec": active_brief.opsec,
        "max_hops": active_brief.max_hops,
        "rate_limit_rps": active_brief.rate_limit_rps,
        "max_requests": active_brief.max_requests,
        "allow_active": active_brief.allow_active,
    }
    report_obj = {
        "schema": "qwm.engagement-report.v1",
        "engagement": engagement,
        "rules_of_engagement": _rules_of_engagement(active_brief, redactor),
        "methodology": _methodology(redactor),
        "summary": {
            "confirmed": len(confirmed),
            "open": len(open_items),
            "candidates": len(candidates),
            "ruled_out": len(ruled_out),
            "by_severity": by_severity,
            "confirmed_with_replay": confirmed_with_replay,
        },
        "confirmed": confirmed,
        "open": open_items,
        "candidates": candidates,
        "ruled_out": ruled_out,
        "limitations": _limitations(redactor),
        "source": {
            "findings_sha256": findings_sha,
            "findings_count": len(findings),
        },
    }
    return report_obj


def render_markdown(report_obj: dict) -> str:
    """Render the report object as standalone Markdown."""
    engagement = report_obj["engagement"]
    lines: list[str] = [f"# Engagement report: {engagement.get('name')}", ""]

    lines.append("## Scope and rules of engagement")
    lines.append(f"- Client: {engagement.get('client') or '(none)'}")
    lines.append(f"- Authorized by: {engagement.get('authorized_by')} ({engagement.get('authorization_ref')})")
    lines.append(f"- Targets: {', '.join(engagement.get('targets') or []) or 'none'}")
    if engagement.get("exclude_targets"):
        lines.append(f"- Excluded targets: {', '.join(engagement['exclude_targets'])}")
    lines.append(f"- Subjects: {', '.join(engagement.get('subjects') or []) or 'none'}")
    window = engagement.get("window") or {}
    lines.append(f"- Window: {window.get('starts_at') or 'any'} .. {window.get('ends_at') or 'any'}")
    lines.append(f"- HTTP rate limit: {engagement.get('rate_limit_rps'):g} req/s")
    lines.append(f"- HTTP request budget: {engagement.get('max_requests')}")
    lines.append(f"- Active HTTP methods allowed: {'yes' if engagement.get('allow_active') else 'no (GET/HEAD/OPTIONS only)'}")
    for rule in report_obj["rules_of_engagement"]:
        lines.append(f"- {rule}")
    lines.append("")

    lines.append("## Methodology")
    for item in report_obj["methodology"]:
        lines.append(f"- {item}")
    lines.append("")

    summary = report_obj["summary"]
    lines.append("## Summary")
    lines.append(f"- Confirmed: {summary['confirmed']}")
    lines.append(f"- Open: {summary['open']}")
    lines.append(f"- Candidates: {summary['candidates']}")
    lines.append(f"- Ruled out: {summary['ruled_out']}")
    lines.append(f"- Confirmed with ok replay: {summary['confirmed_with_replay']}")
    lines.append(
        "- By severity: " + ", ".join(
            f"{key}={value}" for key, value in summary["by_severity"].items()
        )
    )
    lines.append("")

    lines.append("## Confirmed findings")
    if not report_obj["confirmed"]:
        lines.append("None.")
    for finding in report_obj["confirmed"]:
        lines.append(f"### {finding['id']} {finding['title']}")
        lines.append(f"- Severity: {finding.get('severity')}")
        cvss = finding.get("cvss") or {}
        lines.append(f"- CVSS: {cvss.get('score')} {cvss.get('vector')}")
        lines.append(f"- CWE: {finding.get('cwe')}")
        lines.append(f"- OWASP: {finding.get('owasp')}")
        lines.append(f"- Target: {finding.get('target')} (parameter: {finding.get('parameter') or 'none'})")
        lines.append(f"- Summary: {finding.get('summary')}")
        lines.append("- Evidence:")
        for entry in finding.get("evidence") or []:
            lines.append(
                f"  - {entry.get('id')} sha256={entry.get('sha256')} path={entry.get('path')} "
                f"method={entry.get('method')} host={entry.get('host')} status={entry.get('status')} "
                f"replay_of={entry.get('replay_of')}"
            )
        replays = finding.get("replays") or []
        if replays:
            for replay in replays:
                lines.append(
                    f"- Replay: ok={replay.get('ok')} evidence {replay.get('evidence_id')} "
                    f"of {replay.get('of_evidence_id')} ({replay.get('detail')})"
                )
        else:
            lines.append("- Replay: none")
        lines.append(f"- Reproduction: {finding.get('reproduction')}")
        lines.append(f"- Impact: {finding.get('impact')}")
        lines.append(f"- Remediation: {finding.get('remediation')}")
        lines.append("")

    lines.append("## Open findings")
    if not report_obj["open"]:
        lines.append("None.")
    for finding in report_obj["open"]:
        lines.append(f"### {finding['id']} {finding['title']}")
        lines.append(f"- Status: {finding.get('status')}")
        lines.append(f"- Severity: {finding.get('severity') or '(unset)'}")
        lines.append(f"- Category: {finding.get('category')}")
        lines.append(f"- Target: {finding.get('target')}")
        lines.append(f"- Evidence IDs: {', '.join(finding.get('evidence_ids') or []) or 'none'}")
    lines.append("")

    lines.append("## Candidates (not confirmed)")
    if not report_obj["candidates"]:
        lines.append("None.")
    for finding in report_obj["candidates"]:
        lines.append(f"### {finding['id']} {finding['title']}")
        lines.append(f"- Status: {finding.get('status')}")
        lines.append(f"- Severity: {finding.get('severity') or '(unset)'}")
        lines.append(f"- Category: {finding.get('category')}")
        lines.append(f"- Target: {finding.get('target')}")
        lines.append(f"- Evidence IDs: {', '.join(finding.get('evidence_ids') or []) or 'none'}")
    lines.append("")

    lines.append("## Ruled out")
    if not report_obj["ruled_out"]:
        lines.append("None.")
    for finding in report_obj["ruled_out"]:
        lines.append(f"### {finding['id']} {finding['title']}")
        lines.append(f"- Reason: {finding.get('reason')}")
        lines.append(f"- Evidence IDs: {', '.join(finding.get('evidence_ids') or []) or 'none'}")
    lines.append("")

    lines.append("## Limitations")
    for item in report_obj["limitations"]:
        lines.append(f"- {item}")
    lines.append("")

    lines.append("## Source")
    source = report_obj["source"]
    lines.append(f"- Findings SHA-256: {source.get('findings_sha256')}")
    lines.append(f"- Findings count: {source.get('findings_count')}")
    lines.append("")
    return "\n".join(lines)


def generate(root=None, brief=None, *, now=None):
    """Write report.md and report.json; return (md_path, json_path, counts)."""
    active_brief = brief if brief is not None else _engagement.active()
    if active_brief is None:
        raise ReportError("no active engagement brief")
    base = Path(root or Path.cwd()).resolve()
    eng_dir = _store.dir_for(active_brief, base)
    report_obj = build_report(base, active_brief)
    md_text = render_markdown(report_obj)
    json_text = json.dumps(report_obj, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    md_path, json_path = _store.report_paths(eng_dir)
    _store.ensure_private_dir(eng_dir)
    _store.write_private_text(md_path, md_text)
    _store.write_private_text(json_path, json_text)
    counts = {
        "confirmed": report_obj["summary"]["confirmed"],
        "open": report_obj["summary"]["open"],
        "candidates": report_obj["summary"]["candidates"],
        "ruled_out": report_obj["summary"]["ruled_out"],
    }
    return md_path, json_path, counts


def report_line(root, md_path, json_path, counts: dict) -> str:
    """The shared output line for tool, slash command and CLI entry points."""
    base = Path(root or Path.cwd()).resolve()

    def rel(path) -> str:
        try:
            return str(Path(path).resolve().relative_to(base))
        except ValueError:
            return str(path)

    return (
        f"report: {rel(md_path)}, {rel(json_path)} "
        f"(confirmed {counts.get('confirmed', 0)}, open {counts.get('open', 0)}, "
        f"candidates {counts.get('candidates', 0)}, ruled_out {counts.get('ruled_out', 0)})"
    )


def run_report_tool(args: dict, root=None) -> str:
    """Model-facing report tool handler."""
    base = Path(root or Path.cwd()).resolve()
    if not isinstance(args, dict):
        return "error: report: tool arguments must be a JSON object"
    action = str(args.get("action") or "generate").strip().lower()
    if action != "generate":
        return f"error: report: unsupported action {action}"
    brief = _engagement.active()
    if brief is None:
        return "error: report: no active engagement brief; load one with --engagement or /engagement"
    try:
        md_path, json_path, counts = generate(base, brief)
    except (ValueError, OSError) as exc:
        return f"error: report: {exc}"
    return report_line(base, md_path, json_path, counts)


__all__ = [
    "ReportError",
    "build_report",
    "generate",
    "render_markdown",
    "report_line",
    "run_report_tool",
]
