"""Structured engagement findings store and replay-backed confirmation gate.

Findings live in ``.qwm/engagements/<slug>/findings.json`` (``qwm.findings.v1``)
with stable ``F-NNN`` IDs, fingerprint dedupe, statuses candidate/confirmed/
ruled_out/open and a replay-backed confirmation gate. A finding can be confirmed
only with existing SHA-256-verified evidence, a valid non-echo replay check, an
``ok=true`` replay record whose replay evidence exists, and the report fields.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

from . import engagement as _engagement
from . import engagement_store as _store
from . import evidence as _evidence
from .engagement_store import StoreError
from .evidence import EvidenceError

SEVERITIES = ("info", "low", "medium", "high", "critical")
ADD_STATUSES = ("candidate", "open")
UPDATE_STATUSES = ("open", "candidate", "ruled_out")
TEXT_FIELDS = (
    "title", "category", "target", "parameter", "severity", "cwe", "owasp",
    "summary", "impact", "reproduction", "remediation", "reason",
)
REQUIRED_REPORT_FIELDS = (
    "title", "severity", "cvss", "cwe", "owasp", "impact", "reproduction", "remediation",
)
REPLAY_CHECK_KEYS = frozenset({"status", "headers", "body_contains"})


def _now() -> str:
    return _evidence.now_iso()


def normalize_target(target) -> str:
    """Normalize a finding target for fingerprinting (drop query/fragment)."""
    raw = str(target or "").strip()
    if "://" in raw:
        parts = urlsplit(raw)
        scheme = parts.scheme.lower()
        netloc = parts.netloc.lower()
        path = parts.path or "/"
        return f"{scheme}://{netloc}{path}"
    return raw.lower().strip()


def fingerprint(category, target, parameter) -> str:
    """Stable finding fingerprint over category, normalized target and parameter."""
    key = f"{str(category or '').strip().lower()}|{normalize_target(target)}|{str(parameter or '').strip()}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def default_store(engagement: str) -> dict:
    return {
        "schema": "qwm.findings.v1",
        "engagement": engagement,
        "next_id": 1,
        "findings": [],
    }


def load_store(eng_dir) -> dict:
    """Load the owner-only findings store (missing -> empty store)."""
    eng_path = Path(eng_dir)
    _store.check_private_dir(eng_path)
    p = _store.findings_path(eng_path)
    obj = _store.read_private_json(p)
    if obj is None:
        return default_store(eng_path.name)
    if not isinstance(obj, dict) or obj.get("schema") != "qwm.findings.v1":
        raise StoreError(f"corrupt findings store at {p}")
    if not isinstance(obj.get("next_id"), int) or not isinstance(obj.get("findings"), list):
        raise StoreError(f"corrupt findings store at {p}")
    return obj


def save_store(eng_dir, store: dict) -> None:
    _store.write_private_json(_store.findings_path(eng_dir), store)


def _find(store: dict, finding_id) -> dict | None:
    for finding in store.get("findings", []):
        if finding.get("id") == finding_id:
            return finding
    return None


def _request_texts(eng_dir, evidence_ids) -> list[str]:
    """Request texts of referenced evidence records (for non-echo validation)."""
    texts: list[str] = []
    for eid in evidence_ids:
        record = _evidence.verify_evidence(eng_dir, eid)
        request = record.get("request") or {}
        method = str(request.get("method") or "")
        raw_url = str(request.get("url") or "")
        try:
            url = _evidence.resolve_refs(raw_url)
        except EvidenceError:
            url = raw_url
        header_lines: list[str] = []
        for name, value in (request.get("headers") or {}).items():
            try:
                resolved = _evidence.resolve_refs(str(value))
            except EvidenceError:
                resolved = str(value)
            header_lines.append(f"{name}: {resolved}")
        body = request.get("body")
        if isinstance(body, str):
            try:
                body = _evidence.resolve_refs(body)
            except EvidenceError:
                pass
        texts.append(f"{method} {url}\n" + "\n".join(header_lines) + "\n" + str(body or ""))
    return texts


def validate_replay_check(check, request_texts: list[str] | None = None) -> str | None:
    """Return why a replay check is invalid, or None when valid.

    Only present-status/header/body criteria are expressible; any 5xx status is
    rejected, and status plus reflected-marker-only checks are rejected as
    reflection-only (missing-header assertions cannot be expressed).
    """
    if check is None:
        return None
    if not isinstance(check, dict):
        return "replay check must be an object"
    unknown = sorted(set(check) - REPLAY_CHECK_KEYS)
    if unknown:
        return f"unknown replay check key: {unknown[0]}"
    has_criterion = False
    has_non_echo = False

    if "status" in check:
        status_value = check["status"]
        values = status_value if isinstance(status_value, list) else [status_value]
        if not values:
            return "replay check status must be an int or list of ints"
        for value in values:
            if isinstance(value, bool) or not isinstance(value, int) or value < 100 or value > 599:
                return "replay check status must be an int or list of ints (100-599)"
            if 500 <= value <= 599:
                return "5xx status is not a confirmed impact"
        has_criterion = True

    if "headers" in check:
        headers = check["headers"]
        if not isinstance(headers, dict) or not headers:
            return "replay check headers must be a non-empty object of strings"
        for name, value in headers.items():
            if not isinstance(name, str) or not name.strip() or not isinstance(value, str) or not value:
                return "replay check headers must be a non-empty object of strings"
        has_criterion = True
        has_non_echo = True

    if "body_contains" in check:
        needles = check["body_contains"]
        if not isinstance(needles, list) or not needles:
            return "replay check body_contains must be a non-empty list of strings"
        for needle in needles:
            if not isinstance(needle, str) or not needle:
                return "replay check body_contains must be a non-empty list of strings"
        has_criterion = True
        texts = list(request_texts or [])
        if any(not any(needle in text for text in texts) for needle in needles):
            has_non_echo = True

    if not has_criterion:
        return "replay check has no criteria"
    if not has_non_echo:
        return "reflection-only criterion is not a confirmed impact"
    return None


def match_replay_check(check, response: dict) -> tuple[bool, str]:
    """Evaluate a validated replay check against a response object."""
    if not isinstance(check, dict):
        return False, "no replay check"
    error = response.get("error")
    status = response.get("status")
    if error is not None or status is None:
        return False, str(error or "no response")

    if "status" in check:
        expected = check["status"]
        values = expected if isinstance(expected, list) else [expected]
        if status not in values:
            label = expected if isinstance(expected, int) else ",".join(str(v) for v in values)
            return False, f"expected {label}, got {status}"
    if "headers" in check:
        headers = {str(k).lower(): str(v) for k, v in (response.get("headers") or {}).items()}
        for name, needle in check["headers"].items():
            lower = name.lower()
            value = headers.get(lower)
            if value is None:
                return False, f"missing header {lower}"
            if str(needle) not in value:
                return False, f"header {lower} does not contain {needle!r}"
    if "body_contains" in check:
        body = str(response.get("body") or "")
        for needle in check["body_contains"]:
            if needle not in body:
                return False, f"body does not contain {needle!r}"
    return True, "matched"


def _evidence_exists(eng_dir, evidence_id) -> dict:
    """Require an evidence ID to exist in the manifest and verify its record."""
    manifest = _evidence.load_manifest(eng_dir)
    records = manifest.get("records")
    if not isinstance(records, dict) or evidence_id not in records:
        raise ValueError(f"unknown evidence ID {evidence_id}")
    return _evidence.verify_evidence(eng_dir, evidence_id)


def _check_evidence_ids(eng_dir, evidence_ids) -> list[str]:
    if not isinstance(evidence_ids, list) or any(not isinstance(i, str) for i in evidence_ids):
        raise ValueError("evidence_ids must be a list of evidence IDs")
    for eid in evidence_ids:
        _evidence_exists(eng_dir, eid)
    return list(evidence_ids)


def _validate_check_for(eng_dir, check, evidence_ids) -> None:
    if check is None:
        return
    texts = _request_texts(eng_dir, evidence_ids)
    problem = validate_replay_check(check, texts)
    if problem:
        raise ValueError(problem)


def _detail_from_error(message: str) -> str:
    """Strip the tool error prefix for a secret-free replay detail string."""
    if message.startswith("error: http: "):
        return message[len("error: http: "):]
    if message.startswith("error: "):
        return message[len("error: "):]
    return message


def _append_history(finding: dict, from_status, to_status, note: str, at: str) -> None:
    history = finding.setdefault("history", [])
    history.append({"at": at, "from": from_status, "to": to_status, "note": note})


def _cap_replays(replays: list[dict], per_evidence: int = 5) -> list[dict]:
    kept_rev: list[dict] = []
    counts: dict[str, int] = {}
    for record in reversed(replays):
        key = str(record.get("of_evidence_id"))
        counts[key] = counts.get(key, 0) + 1
        if counts[key] <= per_evidence:
            kept_rev.append(record)
    return list(reversed(kept_rev))


def append_replay(
    eng_dir,
    finding_id: str,
    *,
    evidence_id: str | None = None,
    of_evidence_id: str,
    ok: bool,
    detail: str,
    at: str | None = None,
) -> dict:
    """Append one replay check record to a finding (the only replay producer)."""
    lock = _store.lock_for(_store.findings_path(eng_dir))
    with lock:
        store = load_store(eng_dir)
        finding = _find(store, finding_id)
        if finding is None:
            raise StoreError(f"unknown finding {finding_id}")
        timestamp = at or _now()
        replays = finding.setdefault("replays", [])
        if not isinstance(replays, list):
            replays = []
            finding["replays"] = replays
        replays.append({
            "evidence_id": evidence_id,
            "of_evidence_id": of_evidence_id,
            "ok": bool(ok),
            "detail": str(detail),
            "at": timestamp,
        })
        finding["replays"] = _cap_replays(replays)
        save_store(eng_dir, store)
        return finding


def _confirm(eng_dir, store: dict, finding: dict, at: str) -> str:
    """Run the full confirmation gate; return a result line or an error string."""
    fid = finding.get("id")

    # 1/2. evidence IDs must be non-empty, exist in the manifest and verify SHA-256
    evidence_ids = finding.get("evidence_ids") or []
    if not isinstance(evidence_ids, list) or not evidence_ids:
        return f"error: finding: cannot confirm: no evidence IDs on finding {fid}"
    verified_texts: list[str] = []
    for eid in evidence_ids:
        try:
            _evidence_exists(eng_dir, eid)
        except (EvidenceError, StoreError, ValueError) as exc:
            message = str(exc)
            if not message.startswith("evidence ") and not message.startswith("unknown evidence"):
                message = f"evidence {eid} failed SHA-256 verification"
            return f"error: finding: cannot confirm: {message}"
        verified_texts.extend(_request_texts(eng_dir, [eid]))

    # 3. replay_check must be present and valid (no 5xx, non-echo)
    check = finding.get("replay_check")
    if check is None:
        return f"error: finding: cannot confirm: no replay check on finding {fid}"
    problem = validate_replay_check(check, verified_texts)
    if problem:
        return f"error: finding: cannot confirm: {problem}"

    # 4. at least one ok=true replay whose of_evidence_id is in evidence_ids and
    # whose replay evidence exists and verifies
    chosen: tuple[str, str] | None = None
    for replay in finding.get("replays") or []:
        if replay.get("ok") is not True:
            continue
        of_id = replay.get("of_evidence_id")
        replay_id = replay.get("evidence_id")
        if of_id not in evidence_ids or not isinstance(replay_id, str):
            continue
        try:
            _evidence.verify_evidence(eng_dir, replay_id)
        except (EvidenceError, StoreError):
            continue
        chosen = (of_id, replay_id)
        break
    if chosen is None:
        return (
            f"error: finding: cannot confirm: no successful replay for evidence "
            f"{', '.join(str(e) for e in evidence_ids)}"
        )

    # 5. required report fields
    for field_name in REQUIRED_REPORT_FIELDS:
        if field_name in ("title",):
            value = finding.get(field_name)
            if field_name == "severity" or not isinstance(value, str) or not value.strip():
                return f"error: finding: cannot confirm: missing or invalid {field_name}"
        elif field_name == "severity":
            value = finding.get(field_name)
            if value not in SEVERITIES:
                return "error: finding: cannot confirm: missing or invalid severity"
        elif field_name == "cvss":
            cvss = finding.get("cvss")
            if not isinstance(cvss, dict):
                return "error: finding: cannot confirm: missing or invalid cvss"
            score = cvss.get("score")
            vector = cvss.get("vector")
            if (
                isinstance(score, bool)
                or not isinstance(score, (int, float))
                or score < 0
                or score > 10
                or not isinstance(vector, str)
                or not vector.strip()
            ):
                return "error: finding: cannot confirm: missing or invalid cvss"
        else:
            value = finding.get(field_name)
            if not isinstance(value, str) or not value.strip():
                return f"error: finding: cannot confirm: missing or invalid {field_name}"

    # 6. success: mutate status and record history
    old_status = finding.get("status")
    finding["status"] = "confirmed"
    finding["updated_at"] = at
    evidence_id, replay_id = chosen
    _append_history(
        finding, old_status, "confirmed",
        f"confirmed with evidence {evidence_id}; replay {replay_id}", at,
    )
    save_store(eng_dir, store)
    return f"finding {fid} confirmed (evidence {evidence_id}; replay {replay_id})"


async def run_finding_tool(args: dict, *, root=None, now=None) -> str:
    """Model-facing finding tool handler returning plain text lines."""
    base = Path(root or Path.cwd()).resolve()
    if not isinstance(args, dict):
        return "error: finding: tool arguments must be a JSON object"
    action = str(args.get("action") or "").strip().lower()
    if action not in ("add", "update", "get", "list", "rule_out", "replay", "confirm"):
        return f"error: finding: unsupported action {action}"
    brief = _engagement.active()
    if brief is None:
        return "error: finding: no active engagement brief; load one with --engagement or /engagement"
    eng_dir = _store.dir_for(brief, base)
    timestamp = _now()

    try:
        if action == "get":
            store = load_store(eng_dir)
            fid = args.get("id")
            finding = _find(store, fid)
            if finding is None:
                return f"error: finding: unknown finding {fid}"
            return json.dumps(finding, ensure_ascii=False, sort_keys=True, indent=2)

        if action == "list":
            store = load_store(eng_dir)
            return json.dumps(store, ensure_ascii=False, sort_keys=True, indent=2)

        if action == "add":
            title = args.get("title")
            category = args.get("category")
            target = args.get("target")
            parameter = args.get("parameter", "")
            if not isinstance(title, str) or not title.strip():
                return "error: finding: title must be a non-empty string"
            if not isinstance(category, str) or not category.strip():
                return "error: finding: category must be a non-empty string"
            if not isinstance(target, str) or not target.strip():
                return "error: finding: target must be a non-empty string"
            if not isinstance(parameter, str):
                return "error: finding: parameter must be a string"
            status = str(args.get("status") or "candidate").strip().lower()
            if status == "confirmed":
                return "error: finding: cannot add confirmed; use action=confirm"
            if status not in ADD_STATUSES:
                return "error: finding: status must be candidate or open on add"
            evidence_ids_raw = args.get("evidence_ids", [])
            if evidence_ids_raw is None:
                evidence_ids_raw = []
            if not isinstance(evidence_ids_raw, list) or any(not isinstance(i, str) for i in evidence_ids_raw):
                return "error: finding: evidence_ids must be a list of evidence IDs"
            fp = fingerprint(category, target, parameter)
            lock = _store.lock_for(_store.findings_path(eng_dir))
            with lock:
                store = load_store(eng_dir)
                for existing in store.get("findings", []):
                    if existing.get("fingerprint") == fp:
                        return (
                            f"finding {existing['id']} exists (duplicate fingerprint {fp}); "
                            "no duplicate created"
                        )
                if evidence_ids_raw:
                    _check_evidence_ids(eng_dir, evidence_ids_raw)
                replay_check = args.get("replay_check")
                if replay_check is not None:
                    _validate_check_for(eng_dir, replay_check, evidence_ids_raw)
                cvss = args.get("cvss")
                if cvss is not None and not isinstance(cvss, dict):
                    return "error: finding: cvss must be an object"
                for text_field in ("severity", "cwe", "owasp", "summary", "impact", "reproduction",
                                   "remediation", "reason"):
                    if args.get(text_field) is not None and not isinstance(args.get(text_field), str):
                        return f"error: finding: {text_field} must be a string"
                next_id = int(store.get("next_id", 1))
                fid = f"F-{next_id:03d}"
                finding = {
                    "id": fid,
                    "fingerprint": fp,
                    "title": title.strip(),
                    "category": category.strip(),
                    "target": target.strip(),
                    "parameter": parameter.strip(),
                    "severity": args.get("severity") or "",
                    "cvss": cvss,
                    "cwe": args.get("cwe") or "",
                    "owasp": args.get("owasp") or "",
                    "summary": args.get("summary") or "",
                    "impact": args.get("impact") or "",
                    "reproduction": args.get("reproduction") or "",
                    "remediation": args.get("remediation") or "",
                    "status": status,
                    "evidence_ids": list(evidence_ids_raw),
                    "replay_check": replay_check,
                    "replays": [],
                    "reason": args.get("reason") or "",
                    "created_at": timestamp,
                    "updated_at": timestamp,
                    "history": [{
                        "at": timestamp, "from": None, "to": status, "note": "created",
                    }],
                }
                store.setdefault("findings", []).append(finding)
                store["next_id"] = next_id + 1
                save_store(eng_dir, store)
                return f"finding {fid} {status} (fingerprint {fp})"

        if action in ("update", "rule_out"):
            fid = args.get("id")
            if not isinstance(fid, str) or not fid.strip():
                return "error: finding: id is required"
            lock = _store.lock_for(_store.findings_path(eng_dir))
            with lock:
                store = load_store(eng_dir)
                finding = _find(store, fid)
                if finding is None:
                    return f"error: finding: unknown finding {fid}"
                old_status = finding.get("status")
                changes: list[str] = []
                if action == "rule_out":
                    reason = args.get("reason")
                    if not isinstance(reason, str) or not reason.strip():
                        return "error: finding: rule_out requires a non-empty reason"
                    finding["reason"] = reason.strip()
                    finding["status"] = "ruled_out"
                    finding["updated_at"] = timestamp
                    _append_history(finding, old_status, "ruled_out", f"ruled out: {reason.strip()}", timestamp)
                    save_store(eng_dir, store)
                    return f"finding {fid} ruled_out"
                # update
                new_values = dict(finding)
                if "status" in args:
                    wanted = str(args.get("status") or "").strip().lower()
                    if wanted == "confirmed":
                        return "error: finding: cannot set confirmed via update; use action=confirm"
                    if wanted not in UPDATE_STATUSES:
                        return f"error: finding: invalid status {wanted}"
                    if wanted == "ruled_out":
                        reason = args.get("reason")
                        current_reason = finding.get("reason") or ""
                        if not (isinstance(reason, str) and reason.strip()) and not str(current_reason).strip():
                            return "error: finding: ruled_out requires a non-empty reason"
                        if isinstance(reason, str) and reason.strip():
                            new_values["reason"] = reason.strip()
                    new_values["status"] = wanted
                    changes.append("status")
                for text_field in TEXT_FIELDS:
                    if text_field in args:
                        value = args.get(text_field)
                        if not isinstance(value, str):
                            return f"error: finding: {text_field} must be a string"
                        if text_field in ("title", "category", "target") and not value.strip():
                            return f"error: finding: {text_field} must be a non-empty string"
                        new_values[text_field] = value.strip() if text_field in ("title", "category", "target") else value
                        if text_field not in ("reason", "severity", "cwe", "owasp", "summary", "impact",
                                              "reproduction", "remediation"):
                            changes.append(text_field)
                        else:
                            changes.append(text_field)
                if "cvss" in args:
                    value = args.get("cvss")
                    if value is not None and not isinstance(value, dict):
                        return "error: finding: cvss must be an object"
                    new_values["cvss"] = value
                    changes.append("cvss")
                if "evidence_ids" in args:
                    evidence_ids = args.get("evidence_ids")
                    if not isinstance(evidence_ids, list) or any(not isinstance(i, str) for i in evidence_ids):
                        return "error: finding: evidence_ids must be a list of evidence IDs"
                    _check_evidence_ids(eng_dir, evidence_ids)
                    new_values["evidence_ids"] = list(evidence_ids)
                    changes.append("evidence_ids")
                check_for_texts = new_values.get("evidence_ids") or []
                if "replay_check" in args:
                    replay_check = args.get("replay_check")
                    if replay_check is not None:
                        _validate_check_for(eng_dir, replay_check, check_for_texts)
                    new_values["replay_check"] = replay_check
                    changes.append("replay_check")
                if any(k in args for k in ("category", "target", "parameter")):
                    new_fp = fingerprint(new_values.get("category"), new_values.get("target"),
                                         new_values.get("parameter"))
                    for other in store.get("findings", []):
                        if other.get("id") != fid and other.get("fingerprint") == new_fp:
                            return (
                                f"error: finding: duplicate fingerprint {new_fp} with finding {other['id']}"
                            )
                    new_values["fingerprint"] = new_fp
                    changes.append("fingerprint")
                if not changes:
                    return "error: finding: no fields to update"
                finding.clear()
                finding.update(new_values)
                finding["updated_at"] = timestamp
                _append_history(
                    finding, old_status, finding.get("status"),
                    "updated: " + ", ".join(sorted(dict.fromkeys(changes))), timestamp,
                )
                save_store(eng_dir, store)
                return f"finding {fid} updated (status {finding.get('status')})"

        if action == "confirm":
            fid = args.get("id")
            if not isinstance(fid, str) or not fid.strip():
                return "error: finding: cannot confirm: id is required"
            lock = _store.lock_for(_store.findings_path(eng_dir))
            with lock:
                store = load_store(eng_dir)
                finding = _find(store, fid)
                if finding is None:
                    return f"error: finding: cannot confirm: unknown finding {fid}"
                return _confirm(eng_dir, store, finding, timestamp)

        if action == "replay":
            fid = args.get("id")
            if not isinstance(fid, str) or not fid.strip():
                return "error: finding: replay requires id"
            from . import engagement_http as _http

            try:
                eff_timeout = _http._timeout_arg(args.get("timeout"), _http.env_timeout())
                eff_max_bytes = _http._max_bytes_arg(args.get("max_bytes"), _http.env_max_bytes())
            except EvidenceError as exc:
                return f"error: finding: {exc}"
            snapshot = load_store(eng_dir)
            finding = _find(snapshot, fid)
            if finding is None:
                return f"error: finding: unknown finding {fid}"
            evidence_ids = list(finding.get("evidence_ids") or [])
            if not evidence_ids:
                return f"error: finding: no evidence IDs on finding {fid}"
            check = finding.get("replay_check")
            ok_count = 0
            lines = []
            for of_id in evidence_ids:
                outcome = await _http.replay_evidence(
                    of_id, root=base, brief=brief, timeout=eff_timeout, max_bytes=eff_max_bytes,
                )
                new_id = None
                if outcome.get("ok"):
                    new_id = outcome.get("evidence_id")
                    response = (outcome.get("record") or {}).get("response") or {}
                    matched, detail = match_replay_check(check, response)
                    ok = bool(matched)
                else:
                    ok = False
                    detail = _detail_from_error(str(outcome.get("error") or "replay failed"))
                ok_count += 1 if ok else 0
                append_replay(
                    eng_dir, fid, evidence_id=new_id, of_evidence_id=of_id, ok=ok,
                    detail=detail, at=_now(),
                )
                if ok:
                    lines.append(f"{of_id} -> {new_id}: ok ({detail})")
                elif new_id:
                    lines.append(f"{of_id} -> {new_id}: failed ({detail})")
                else:
                    lines.append(f"{of_id} -> no new evidence: failed ({detail})")
            summary = f"finding {fid} replay: {ok_count}/{len(evidence_ids)} ok"
            return "\n".join([summary, *lines])
    except (StoreError, EvidenceError, ValueError, OSError) as exc:
        return f"error: finding: {exc}"
    return f"error: finding: unsupported action {action}"


__all__ = [
    "ADD_STATUSES",
    "SEVERITIES",
    "append_replay",
    "default_store",
    "fingerprint",
    "load_store",
    "match_replay_check",
    "normalize_target",
    "run_finding_tool",
    "save_store",
    "validate_replay_check",
]
