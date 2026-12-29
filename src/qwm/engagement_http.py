"""The ``http`` tool: brief policy gate, evidence capture, sessions, replay.

Requests are authorized against the active engagement brief before any socket is
opened; each request produces an owner-only evidence record (SHA-256) and is
audited without headers, bodies, resolved secrets or cookies. Replay re-sends a
stored request under the current brief and environment.
"""

from __future__ import annotations

import asyncio
import math
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import aiohttp

from . import engagement as _engagement
from . import engagement_store as _store
from . import evidence as _evidence
from .engagement_store import StoreError
from .evidence import EvidenceError, Redactor

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
DEFAULT_TIMEOUT = 15.0
DEFAULT_MAX_BYTES = 1_000_000
MIN_TIMEOUT = 0.05
MAX_TIMEOUT = 60.0
MIN_BYTES = 1024
MAX_BYTES = 10_000_000
MAX_REDIRECTS = 5
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

_SENDER = None
_LIMITERS: dict[str, dict] = {}
_LIMITERS_GUARD = threading.Lock()


def _limiter_state(eng_dir) -> dict:
    """Per-engagement process-wide limiter/budget state (arithmetic under a lock)."""
    key = str(Path(eng_dir).resolve())
    with _LIMITERS_GUARD:
        state = _LIMITERS.get(key)
        if state is None:
            state = {"lock": threading.Lock(), "next_slot": 0.0, "sent": 0}
            _LIMITERS[key] = state
        return state


def set_sender(fn) -> None:
    """Install an async test sender ``fn(req) -> response dict`` (None resets)."""
    global _SENDER
    _SENDER = fn


def env_timeout() -> float:
    raw = os.getenv("QWM_HTTP_TIMEOUT", "").strip()
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_TIMEOUT
    if not math.isfinite(value) or value < MIN_TIMEOUT or value > MAX_TIMEOUT:
        return DEFAULT_TIMEOUT
    return value


def env_max_bytes() -> int:
    raw = os.getenv("QWM_HTTP_MAX_BYTES", "").strip()
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_MAX_BYTES
    if value < MIN_BYTES or value > MAX_BYTES:
        return DEFAULT_MAX_BYTES
    return value


def _timeout_arg(value, default: float) -> float:
    if value is None or value == "":
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvidenceError("timeout must be a number between 0.05 and 60 seconds")
    result = float(value)
    if not math.isfinite(result) or result < MIN_TIMEOUT or result > MAX_TIMEOUT:
        raise EvidenceError("timeout must be a number between 0.05 and 60 seconds")
    return result


def _max_bytes_arg(value, default: int) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise EvidenceError("max_bytes must be an integer between 1024 and 10000000")
    if value < MIN_BYTES or value > MAX_BYTES:
        raise EvidenceError("max_bytes must be an integer between 1024 and 10000000")
    return value


async def default_send(req: dict) -> dict:
    """Send one request with aiohttp (no proxies, no auto-redirects, capped body)."""
    timeout = aiohttp.ClientTimeout(total=req["timeout"])
    body = req.get("body")
    data = body.encode("utf-8") if isinstance(body, str) else None
    started = time.monotonic()
    async with aiohttp.ClientSession(trust_env=False, timeout=timeout) as session:
        async with session.request(
            req["method"],
            req["url"],
            headers=dict(req.get("headers") or {}),
            data=data,
            allow_redirects=False,
        ) as resp:
            raw_headers: dict[str, str] = {}
            for name, value in resp.headers.items():
                lower = name.lower()
                if lower == "set-cookie":
                    raw_headers[lower] = "[REDACTED]"
                elif lower in raw_headers:
                    raw_headers[lower] = raw_headers[lower] + ", " + value
                else:
                    raw_headers[lower] = value
            set_cookies = list(resp.headers.getall("Set-Cookie", []))
            chunks: list[bytes] = []
            total = 0
            truncated = False
            limit = int(req["max_bytes"])
            async for chunk in resp.content.iter_any():
                if total + len(chunk) > limit:
                    room = limit - total
                    if room > 0:
                        chunks.append(chunk[:room])
                        total += room
                    truncated = True
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw_body = b"".join(chunks).decode("utf-8", errors="replace")
            timing_ms = round((time.monotonic() - started) * 1000.0, 3)
            return {
                "status": resp.status,
                "headers": raw_headers,
                "set_cookies": set_cookies,
                "body": raw_body,
                "truncated": truncated,
                "timing_ms": timing_ms,
                "error": None,
            }


def _norm_host(host: str) -> str:
    value = (host or "").strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    return value.rstrip(".").lower()


def _gate_reason(method: str, raw_url: str, brief, now: datetime | None) -> tuple[str | None, str]:
    """Policy check of one exchange before any socket; returns (category, reason)."""
    parts = urlsplit(raw_url)
    if parts.scheme.lower() not in ("http", "https"):
        return "blocked", "URL scheme must be http or https"
    if parts.username or parts.password:
        return "blocked", "userinfo is not allowed in URLs"
    host = parts.hostname
    if not host:
        return "blocked", "URL has no host"
    normalized = _norm_host(host)
    if any(pattern.matches(normalized) for pattern in brief.exclude_targets):
        return "blocked", f"host '{host}' is excluded by the engagement brief"
    if not brief.allows_host(host):
        return "blocked", f"host '{host}' is outside the engagement targets"
    if error := brief.window_error(now):
        return "blocked", error
    if method not in SAFE_METHODS and not brief.allow_active:
        return "blocked", f"method {method} requires allow_active = true in the engagement brief"
    return None, ""


def _fail(message: str, *, records: list | None = None, hops: list | None = None,
          hops_note: bool = False) -> dict:
    return {
        "ok": False,
        "error": message,
        "evidence_id": records[-1]["id"] if records else None,
        "records": records or [],
        "hops": hops or [],
        "hops_note": hops_note,
        "record": records[-1] if records else None,
        "display_request": None,
    }


def _audit_http(action, method, url, session, outcome: str) -> None:
    from .tools import _audit

    _audit(
        "http",
        {"action": action, "method": method, "url": url, "session": session},
        outcome,
    )


def _prepare_redacted_response(resp: dict, redactor: Redactor, *, session, cookies, eng_dir, slug, host):
    """Parse cookies, register secrets, and return (stored_response, cookie_jar)."""
    set_cookies = resp.get("set_cookies") or []
    raw_headers = resp.get("headers") or {}
    if not isinstance(set_cookies, list):
        set_cookies = []
    if not set_cookies:
        for key, value in raw_headers.items():
            if str(key).lower() == "set-cookie" and isinstance(value, str) and value != "[REDACTED]":
                set_cookies.append(value)
    jar = dict(cookies) if cookies else {}
    if session is not None and set_cookies:
        for raw in set_cookies:
            parsed = _evidence.parse_set_cookie(str(raw), host)
            if parsed is not None:
                name, cookie = parsed
                jar[name] = cookie
                redactor.add(cookie.get("value"))
        try:
            _evidence.save_session(eng_dir, session, slug, jar)
        except StoreError as exc:
            raise EvidenceError(str(exc)) from exc
    elif session is not None and cookies:
        for cookie in cookies.values():
            if isinstance(cookie, dict):
                redactor.add(cookie.get("value"))

    stored_headers: dict[str, str] = {}
    for name, value in raw_headers.items():
        lower = str(name).lower()
        text = str(value)
        if lower == "set-cookie":
            stored_headers[lower] = "[REDACTED]"
        elif lower in _evidence.SENSITIVE_HEADERS:
            redactor.add(text)
            stored_headers[lower] = "[REDACTED]"
        else:
            stored_headers[lower] = redactor.apply(text)
    body_text = str(resp.get("body") or "")
    stored_body = redactor.apply(body_text)
    error = resp.get("error")
    if error is not None:
        error = redactor.apply(str(error))
    response_record = {
        "status": resp.get("status"),
        "headers": stored_headers,
        "body": stored_body,
        "truncated": bool(resp.get("truncated", False)),
        "timing_ms": float(resp.get("timing_ms") or 0.0),
        "error": error,
    }
    return response_record, (jar if session is not None else cookies)


async def _execute_request(
    spec: dict,
    *,
    root: Path,
    brief,
    sender=None,
    now=None,
    replay_of: str | None = None,
    hop: int = 0,
) -> dict:
    """Run the pre-send gate, redirect loop and evidence capture for one request."""
    eng_dir = _store.dir_for(brief, root)
    slug = _store.slug(brief)
    method = str(spec.get("method") or "").strip().upper()
    raw_url = spec.get("url")
    raw_headers = spec.get("headers")
    raw_body = spec.get("body")
    session = spec.get("session")
    follow_redirects = bool(spec.get("follow_redirects", True))
    timeout = float(spec.get("timeout"))
    max_bytes = int(spec.get("max_bytes"))

    if method not in ALLOWED_METHODS:
        return _fail(f"error: http: unsupported method {method}")
    if not isinstance(raw_url, str) or not raw_url.strip():
        return _fail("error: http: blocked: URL is required")
    if session is not None and not _evidence.valid_session_name(session):
        return _fail(f"error: http: invalid session name '{session}'")
    try:
        headers = _evidence.validate_headers(raw_headers)
    except EvidenceError as exc:
        return _fail(f"error: http: {exc}")
    if raw_body is not None and not isinstance(raw_body, str):
        return _fail("error: http: body must be a string")

    redactor = Redactor()
    cookies = None
    if session is not None:
        try:
            cookies = _evidence.load_session(eng_dir, session)
        except (EvidenceError, StoreError) as exc:
            return _fail(f"error: http: {exc}")
        if cookies:
            for cookie in cookies.values():
                if isinstance(cookie, dict):
                    redactor.add(cookie.get("value"))

    current_method = method
    current_url = raw_url
    current_body = raw_body
    current_headers = dict(headers)
    hop_index = hop
    redirects_left = MAX_REDIRECTS
    records: list[dict] = []
    hops: list = []
    clock = now if now is not None else datetime.now(timezone.utc)

    while True:
        category, reason = _gate_reason(current_method, current_url, brief, clock)
        if category == "blocked":
            if records:
                message = f"error: http: blocked redirect hop to '{current_url}': {reason}"
                return _fail(message, records=records, hops=hops, hops_note=True)
            return _fail(f"error: http: blocked: {reason}")

        # ${VAR} resolution at send time (before any network call)
        try:
            resolved_url = _evidence.resolve_refs(current_url, redactor=redactor)
            resolved_headers = {k: _evidence.resolve_refs(v, redactor=redactor) for k, v in current_headers.items()}
            resolved_body = _evidence.resolve_refs(current_body, redactor=redactor) if current_body is not None else None
        except EvidenceError as exc:
            if records:
                return _fail(
                    f"error: http: blocked redirect hop to '{current_url}': {exc}",
                    records=records, hops=hops, hops_note=True,
                )
            return _fail(f"error: http: {exc}")

        # Steps 7-9: process-wide rate slot, window re-check after the wait, budget.
        state = _limiter_state(eng_dir)
        interval = 1.0 / brief.rate_limit_rps
        with state["lock"]:
            now_mono = time.monotonic()
            slot = max(now_mono, state["next_slot"])
            wait = slot - now_mono
            if wait > timeout:
                message = (
                    f"error: http: rate limit wait exceeds timeout ({timeout:g}s); "
                    "no request was sent"
                )
                if records:
                    return _fail(message, records=records, hops=hops, hops_note=True)
                return _fail(message)
            state["next_slot"] = slot + interval
        if wait > 0:
            await asyncio.sleep(wait)
        clock = now if now is not None else datetime.now(timezone.utc)
        if window_error := brief.window_error(clock):
            if records:
                return _fail(
                    f"error: http: blocked redirect hop to '{current_url}': {window_error}",
                    records=records, hops=hops, hops_note=True,
                )
            return _fail(f"error: http: blocked: {window_error}")
        with state["lock"]:
            sent = state["sent"]
            if sent >= brief.max_requests:
                message = (
                    f"error: http: request budget exceeded ({sent}/{brief.max_requests}); "
                    "no request was sent"
                )
                if records:
                    return _fail(message, records=records, hops=hops, hops_note=True)
                return _fail(message)
            state["sent"] = sent + 1

        parts = urlsplit(resolved_url)
        host = parts.hostname or ""
        send_headers = dict(resolved_headers)
        if session is not None and cookies:
            cookie_value = _evidence.cookie_header_for(cookies, host, parts.path or "/")
            if cookie_value:
                send_headers["cookie"] = cookie_value

        request_obj = {
            "method": current_method,
            "url": current_url,
            "headers": dict(current_headers),
            "body": current_body,
            "session": session,
            "follow_redirects": follow_redirects,
        }
        req_payload = {
            "method": current_method,
            "url": resolved_url,
            "headers": send_headers,
            "body": resolved_body,
            "timeout": timeout,
            "max_bytes": max_bytes,
        }
        fn = sender or _SENDER or default_send
        started = time.monotonic()
        try:
            resp = await fn(req_payload)
        except (asyncio.TimeoutError, TimeoutError):
            elapsed_ms = round((time.monotonic() - started) * 1000.0, 3)
            resp = {
                "status": None,
                "headers": {},
                "set_cookies": [],
                "body": "",
                "truncated": False,
                "timing_ms": elapsed_ms,
                "error": f"timeout after {timeout:g}s",
            }
        except Exception as exc:  # transport failure
            elapsed_ms = round((time.monotonic() - started) * 1000.0, 3)
            resp = {
                "status": None,
                "headers": {},
                "set_cookies": [],
                "body": "",
                "truncated": False,
                "timing_ms": elapsed_ms,
                "error": redactor.apply(f"{type(exc).__name__}: {exc}"),
            }
        raw_response_headers = resp.get("headers") or {}
        location_raw = None
        for name, value in raw_response_headers.items():
            if str(name).lower() == "location":
                location_raw = str(value)
                break

        try:
            response_record, cookies = _prepare_redacted_response(
                resp, redactor, session=session, cookies=cookies, eng_dir=eng_dir, slug=slug, host=host,
            )
        except EvidenceError as exc:
            return _fail(f"error: http: {exc}", records=records, hops=hops, hops_note=bool(records))

        try:
            evidence_id, record = _evidence.write_evidence(
                eng_dir, slug, request_obj, response_record, replay_of=replay_of, hop=hop_index,
            )
        except (StoreError, OSError, ValueError) as exc:
            return _fail(f"error: http: cannot store evidence: {exc}")

        records.append(record)
        hops.append((evidence_id, response_record["status"]))

        if response_record.get("error"):
            if str(response_record["error"]).startswith("timeout after"):
                message = f"error: http: request timed out after {timeout:g}s (evidence: {evidence_id})"
            else:
                message = f"error: http: transport error: {response_record['error']} (evidence: {evidence_id})"
            return _fail(message, records=records, hops=hops, hops_note=len(records) > 1)

        status = response_record["status"]
        if follow_redirects and status in _REDIRECT_STATUSES and location_raw:
            if redirects_left <= 0:
                return _fail(
                    f"error: http: too many redirects (max {MAX_REDIRECTS})",
                    records=records, hops=hops, hops_note=True,
                )
            redirects_left -= 1
            next_url = urljoin(current_url, location_raw)
            next_method = current_method
            next_body = current_body
            if status == 303 and current_method != "HEAD":
                next_method = "GET"
                next_body = None
            elif status in (301, 302) and current_method == "POST":
                next_method = "GET"
                next_body = None
            next_headers = dict(current_headers)
            if next_body is None and next_method != current_method:
                for dropped in ("content-length", "content-type"):
                    next_headers.pop(dropped, None)
            old_host = _norm_host(urlsplit(current_url).hostname or "")
            new_host = _norm_host(urlsplit(next_url).hostname or "")
            if old_host != new_host:
                for dropped in ("authorization", "proxy-authorization", "cookie"):
                    next_headers.pop(dropped, None)
            current_method, current_url, current_body, current_headers = next_method, next_url, next_body, next_headers
            hop_index += 1
            continue

        display = {"method": current_method, "url": current_url, "session": session}
        return {
            "ok": True,
            "error": None,
            "evidence_id": evidence_id,
            "records": records,
            "hops": hops,
            "hops_note": False,
            "record": record,
            "display_request": display,
        }


async def replay_evidence(
    evidence_id: str,
    *,
    root=None,
    brief=None,
    timeout: float | None = None,
    max_bytes: int | None = None,
    follow_redirects=None,
    sender=None,
    now=None,
) -> dict:
    """Re-send a stored evidence request under the current brief and environment."""
    base = Path(root or Path.cwd()).resolve()
    active_brief = brief if brief is not None else _engagement.active()
    if active_brief is None:
        return _fail("error: http: no active engagement brief; load one with --engagement or /engagement")
    eng_dir = _store.dir_for(active_brief, base)
    try:
        record = _evidence.verify_evidence(eng_dir, evidence_id)
    except EvidenceError as exc:
        message = str(exc)
        if message.startswith("evidence "):
            return _fail(f"error: {message}")
        return _fail(f"error: http: {message}")
    except StoreError as exc:
        return _fail(f"error: http: {exc}")
    request = record.get("request")
    if not isinstance(request, dict):
        return _fail(f"error: evidence {evidence_id} failed SHA-256 verification")
    session = request.get("session")
    if session is not None:
        if not _evidence.valid_session_name(session):
            return _fail(f"error: http: invalid session name '{session}'")
        try:
            jar = _evidence.load_session(eng_dir, session)
        except (EvidenceError, StoreError) as exc:
            return _fail(f"error: http: {exc}")
        if jar is None:
            return _fail(f"error: http: session role '{session}' has no saved jar")
    spec = {
        "method": request.get("method"),
        "url": request.get("url"),
        "headers": request.get("headers") or {},
        "body": request.get("body"),
        "session": session,
        "follow_redirects": request.get("follow_redirects", True) if follow_redirects is None else bool(follow_redirects),
        "timeout": timeout if timeout is not None else env_timeout(),
        "max_bytes": max_bytes if max_bytes is not None else env_max_bytes(),
    }
    outcome = await _execute_request(
        spec, root=base, brief=active_brief, sender=sender, now=now, replay_of=evidence_id, hop=0,
    )
    if outcome.get("ok") and outcome.get("record") is not None:
        outcome["display_request"] = {
            "method": outcome["record"]["request"]["method"],
            "url": outcome["record"]["request"]["url"],
            "session": outcome["record"]["request"]["session"],
        }
    return outcome


def _format_success(outcome: dict, *, replay_of: str | None = None) -> str:
    record = outcome["record"]
    request = record["request"]
    response = record["response"]
    hops = outcome.get("hops") or [(record["id"], response.get("status"))]
    lines: list[str] = []
    first = f"evidence: {outcome['evidence_id']}"
    if replay_of:
        first += f" (replay_of {replay_of})"
    lines.append(first)
    if len(hops) > 1:
        chain = " -> ".join(str(h[0]) for h in hops)
        statuses = " -> ".join(str(h[1]) for h in hops)
        lines.append(f"hops: {chain} ({statuses})")
    request_line = f"request: {request.get('method')} {request.get('url')}"
    if request.get("session"):
        request_line += f" (session: {request['session']})"
    lines.append(request_line)
    lines.append(f"status: {response.get('status')}")
    headers = {str(k).lower(): v for k, v in (response.get("headers") or {}).items()}
    shown = {k: v for k, v in headers.items() if k != "set-cookie"}
    lines.append("headers:")
    for name in sorted(shown):
        lines.append(f"  {name}: {shown[name]}")
    body = str(response.get("body") or "")
    if len(body) > _evidence.MODEL_BODY_CAP:
        body = body[:_evidence.MODEL_BODY_CAP] + "\n[truncated]"
    lines.append(f"body ({len(body)} chars):")
    lines.append(body)
    if response.get("truncated"):
        lines.append("truncated: true")
    return "\n".join(lines)


def _format_error(outcome: dict) -> str:
    message = outcome.get("error") or "error: http: request failed"
    hops = outcome.get("hops") or []
    if outcome.get("hops_note") and hops:
        ids = " -> ".join(str(h[0]) for h in hops)
        message += f"\nevidence hops sent: {ids}"
    return message


async def run_http_tool(args: dict, *, root=None, sender=None, now=None) -> str:
    """Model-facing http tool handler: ``action=request`` or ``action=replay``."""
    base = Path(root or Path.cwd()).resolve()
    if not isinstance(args, dict):
        return "error: http: tool arguments must be a JSON object"
    action = str(args.get("action") or "request").strip().lower()
    if action not in ("request", "replay"):
        return f"error: http: unsupported action {action}"
    brief = _engagement.active()
    if brief is None:
        message = "error: http: no active engagement brief; load one with --engagement or /engagement"
        _audit_http(action, args.get("method"), args.get("url"), args.get("session"), "blocked: no active engagement brief")
        return message
    try:
        timeout = _timeout_arg(args.get("timeout"), env_timeout())
        max_bytes = _max_bytes_arg(args.get("max_bytes"), env_max_bytes())
    except EvidenceError as exc:
        return f"error: http: {exc}"

    if action == "replay":
        evidence_id = args.get("evidence_id")
        if not isinstance(evidence_id, str) or not evidence_id.strip():
            return "error: http: replay requires evidence_id"
        evidence_id = evidence_id.strip()
        follow = args.get("follow_redirects")
        if follow is not None and not isinstance(follow, bool):
            return "error: http: follow_redirects must be a boolean"
        outcome = await replay_evidence(
            evidence_id, root=base, brief=brief, timeout=timeout, max_bytes=max_bytes,
            follow_redirects=follow, sender=sender, now=now,
        )
        display = outcome.get("display_request") or {}
        if outcome.get("ok"):
            _audit_http(
                "replay", display.get("method"), display.get("url"), display.get("session"),
                f"status {outcome['record']['response'].get('status')} evidence {outcome['evidence_id']}",
            )
            return _format_success(outcome, replay_of=evidence_id)
        message = _format_error(outcome)
        _audit_http("replay", display.get("method"), display.get("url"), display.get("session"), message)
        return message

    method = str(args.get("method") or "").strip().upper()
    url = args.get("url")
    if not isinstance(url, str) or not url.strip() or not method:
        return "error: http: request requires method and url"
    follow = args.get("follow_redirects", True)
    if not isinstance(follow, bool):
        return "error: http: follow_redirects must be a boolean"
    session = args.get("session", None)
    spec = {
        "method": method,
        "url": url,
        "headers": args.get("headers"),
        "body": args.get("body"),
        "session": session,
        "follow_redirects": follow,
        "timeout": timeout,
        "max_bytes": max_bytes,
    }
    outcome = await _execute_request(spec, root=base, brief=brief, sender=sender, now=now)
    if outcome.get("ok"):
        _audit_http(
            "request", method, url, session,
            f"status {outcome['record']['response'].get('status')} evidence {outcome['evidence_id']}",
        )
        return _format_success(outcome)
    message = _format_error(outcome)
    _audit_http("request", method, url, session, message)
    return message


__all__ = [
    "ALLOWED_METHODS",
    "SAFE_METHODS",
    "default_send",
    "env_max_bytes",
    "env_timeout",
    "replay_evidence",
    "run_http_tool",
    "set_sender",
]
