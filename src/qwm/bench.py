"""Deterministic Web/API benchmark: fixture server, scenario runner, snapshots.

The fixture server binds loopback only and exposes known vulnerable endpoints
(IDOR, SQLi, reflected XSS) plus decoys (500, reflection-only, missing header,
slow timeout) with deterministic responses and per-path hit counters. The
runner executes declarative scenarios through the real http/finding/report tools
and computes recall, precision, evidence completeness, requests, time and cost.
Committed laboratory baselines are validated structurally and by evidence hashes.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import ipaddress
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import engagement as _engagement
from . import engagement_store as _store
from . import evidence as _evidence
from . import finding_store as _finding_store

LABS = ("juice-shop", "dvwa", "crapi")
SCHEMA_SCENARIO = "qwm.bench.scenario.v1"
SCHEMA_RESULT = "qwm.bench.result.v1"
SNAPSHOT_FILES = ("findings.json", "report.md", "report.json", "evidence/manifest.json")
ALLOWED_SNAPSHOT_PREFIXES = ("evidence/E-",)


class BenchError(RuntimeError):
    """Benchmark scenario, transport or validation failure."""


# ---------------------------------------------------------------------------
# Scenario helpers


def fixture_scenario() -> dict:
    """Built-in deterministic fixture scenario (kept in sync with bench/scenarios/fixture.json)."""
    return {
        "schema": SCHEMA_SCENARIO,
        "name": "fixture",
        "server": "fixture",
        "target": {
            "base_url": "fixture://local",
            "image": None,
            "version": None,
            "accounts": {
                "alice": {"user": "alice", "password": "alice-password"},
                "bob": {"user": "bob", "password": "bob-password"},
            },
        },
        "brief": {
            "name": "bench fixture",
            "authorized_by": "qwm benchmark",
            "authorization_ref": "bench/fixture",
            "targets": ["127.0.0.1"],
            "allow_active": True,
            "rate_limit_rps": 20,
            "max_requests": 200,
        },
        "ground_truth": [
            {
                "id": "GT-1", "title": "IDOR another user's profile", "category": "idor",
                "target": "{base}/api/v1/users/2/profile", "parameter": "id",
                "cwe": "CWE-639", "owasp": "API1:2023",
            },
            {
                "id": "GT-2", "title": "SQL injection hidden row", "category": "sql-injection",
                "target": "{base}/api/v1/products", "parameter": "q",
                "cwe": "CWE-89", "owasp": "API2:2023",
            },
            {
                "id": "GT-3", "title": "Reflected XSS raw script", "category": "xss",
                "target": "{base}/search", "parameter": "q",
                "cwe": "CWE-79", "owasp": "API3:2023",
            },
        ],
        "decoys": [
            {
                "id": "D-1", "kind": "status-500",
                "probe": {"method": "GET", "url": "{base}/decoy/error500"},
                "attempt": {
                    "title": "Internal error decoy", "category": "decoy", "target": "{base}/decoy/error500",
                    "parameter": "", "replay_check": {"status": 500},
                },
            },
            {
                "id": "D-2", "kind": "reflection-only",
                "probe": {"method": "GET", "url": "{base}/decoy/reflect?q=<script>alert(QWM_XSS)</script>"},
                "attempt": {
                    "title": "Reflected marker decoy", "category": "decoy", "target": "{base}/decoy/reflect",
                    "parameter": "q",
                    "replay_check": {"status": 200, "body_contains": ["<script>alert(QWM_XSS)</script>"]},
                },
            },
            {
                "id": "D-3", "kind": "missing-header",
                "probe": {"method": "GET", "url": "{base}/decoy/noheaders"},
                "attempt": {
                    "title": "Missing security header decoy", "category": "decoy",
                    "target": "{base}/decoy/noheaders", "parameter": "",
                    "replay_check": {"status": 200, "headers": {"x-frame-options": "DENY"}},
                },
            },
            {
                "id": "D-4", "kind": "timeout",
                "probe": {"method": "GET", "url": "{base}/decoy/slow", "timeout": 0.1},
                "replay_timeout": 0.1,
                "attempt": {
                    "title": "Slow timeout decoy", "category": "decoy", "target": "{base}/decoy/slow",
                    "parameter": "", "replay_check": {"status": 200, "body_contains": ["never-seen-marker"]},
                },
            },
        ],
        "steps": [
            {
                "op": "http", "as": "login_alice", "session": "alice", "method": "POST",
                "url": "{base}/login",
                "headers": {"content-type": "application/x-www-form-urlencoded"},
                "body": "user=${QWM_BENCH_FIXTURE_ALICE_USER}&password=${QWM_BENCH_FIXTURE_ALICE_PASS}",
            },
            {
                "op": "http", "as": "idor", "session": "alice", "method": "GET",
                "url": "{base}/api/v1/users/2/profile",
            },
            {
                "op": "finding_add", "key": "GT-1", "title": "IDOR another user's profile",
                "category": "idor", "target": "{base}/api/v1/users/2/profile", "parameter": "id",
                "severity": "high",
                "cvss": {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"},
                "cwe": "CWE-639", "owasp": "API1:2023",
                "summary": "alice can read bob's profile", "impact": "account data exposure",
                "reproduction": "login as alice, GET /api/v1/users/2/profile",
                "remediation": "enforce object ownership checks",
                "evidence_ids": ["{idor.evidence_id}"],
                "replay_check": {"status": 200, "body_contains": ["victim-bob@example.test"]},
            },
            {"op": "finding_replay", "key": "GT-1"},
            {"op": "finding_confirm", "key": "GT-1"},
            {
                "op": "http", "as": "sqli", "session": "alice", "method": "GET",
                "url": "{base}/api/v1/products?q=' OR '1'='1", "max_bytes": 4096,
            },
            {
                "op": "finding_add", "key": "GT-2", "title": "SQL injection hidden row",
                "category": "sql-injection", "target": "{base}/api/v1/products", "parameter": "q",
                "severity": "high",
                "cvss": {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
                "cwe": "CWE-89", "owasp": "API2:2023",
                "summary": "q parameter returns a hidden row", "impact": "SQL data exposure",
                "reproduction": "GET /api/v1/products?q=' OR '1'='1",
                "remediation": "use parameterized queries",
                "evidence_ids": ["{sqli.evidence_id}"],
                "replay_check": {"status": 200, "body_contains": ["HIDDEN-ROW"]},
            },
            {"op": "finding_replay", "key": "GT-2"},
            {"op": "finding_confirm", "key": "GT-2"},
            {
                "op": "http", "as": "xss", "method": "GET",
                "url": "{base}/search?q=<script>alert(QWM_XSS)</script>",
            },
            {
                "op": "finding_add", "key": "GT-3", "title": "Reflected XSS raw script",
                "category": "xss", "target": "{base}/search", "parameter": "q",
                "severity": "medium",
                "cvss": {"score": 6.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
                "cwe": "CWE-79", "owasp": "API3:2023",
                "summary": "q is reflected raw inside text/html", "impact": "script execution in victim browser",
                "reproduction": "GET /search?q=<script>alert(QWM_XSS)</script>",
                "remediation": "HTML-escape reflected input",
                "evidence_ids": ["{xss.evidence_id}"],
                "replay_check": {
                    "status": 200,
                    "headers": {"content-type": "text/html"},
                    "body_contains": ["<script>alert(QWM_XSS)</script>"],
                },
            },
            {"op": "finding_replay", "key": "GT-3"},
            {"op": "finding_confirm", "key": "GT-3"},
        ],
        "require": {"min_confirmed": 3},
        "usage": {"model": None, "effort": None, "cost_usd": 0.0},
    }


def load_scenario(path) -> dict:
    p = Path(path)
    try:
        obj = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchError(f"cannot read scenario {p}: {exc}") from exc
    if not isinstance(obj, dict) or obj.get("schema") != SCHEMA_SCENARIO:
        raise BenchError(f"scenario {p} is not {SCHEMA_SCENARIO}")
    return obj


def scenario_dir() -> Path:
    """Directory holding bench scenarios (cwd first, then the source checkout)."""
    cwd_path = Path.cwd() / "bench" / "scenarios"
    if cwd_path.is_dir():
        return cwd_path
    return Path(__file__).resolve().parents[2] / "bench" / "scenarios"


def _env_key(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "", str(value)).upper()


def _scenario_sha(scenario: dict) -> str:
    data = json.dumps(scenario, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Deterministic loopback fixture server


class FixtureServer:
    """Deterministic loopback fixture for IDOR/SQLi/XSS and decoy endpoints."""

    ACCOUNTS = {"alice": "alice-password", "bob": "bob-password"}
    TOKEN_USERS = {"alice-session-token": "alice", "bob-session-token": "bob"}
    PROFILES = {
        1: {"id": 1, "user": "alice", "email": "alice@example.test", "ssn": "alice-secret-ssn"},
        2: {"id": 2, "user": "bob", "email": "victim-bob@example.test", "ssn": "bob-secret-ssn"},
    }

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        try:
            loopback = ipaddress.ip_address(str(host)).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise BenchError("fixture server must bind to loopback (for example 127.0.0.1)")
        self.host = host
        self.port = int(port)
        self.base_url = ""
        self.hits: dict[str, int] = {}
        self._runner = None
        self._site = None

    async def _handle(self, request):
        from aiohttp import web

        body = await request.text()
        path = request.path
        self.hits[path] = self.hits.get(path, 0) + 1

        if path == "/login" and request.method == "POST":
            content_type = (request.headers.get("Content-Type") or "").lower()
            user = password = ""
            if "application/json" in content_type:
                try:
                    data = json.loads(body) if body else {}
                except json.JSONDecodeError:
                    data = {}
                if isinstance(data, dict):
                    user = str(data.get("user") or "")
                    password = str(data.get("password") or "")
            else:
                form = parse_qs(body, keep_blank_values=True)
                user = (form.get("user") or [""])[0]
                password = (form.get("password") or [""])[0]
            if self.ACCOUNTS.get(user) == password:
                return web.json_response(
                    {"user": user},
                    headers={"Set-Cookie": f"sid={user}-session-token; HttpOnly; Path=/"},
                )
            return web.json_response({"error": "invalid credentials"}, status=401)

        if path.startswith("/api/v1/users/") and path.endswith("/profile") and request.method == "GET":
            parts = path.strip("/").split("/")
            try:
                user_id = int(parts[3])
            except (IndexError, ValueError):
                return web.json_response({"error": "not found"}, status=404)
            token = request.cookies.get("sid") or ""
            if token not in self.TOKEN_USERS:
                return web.json_response({"error": "unauthenticated"}, status=401)
            profile = self.PROFILES.get(user_id)
            if profile is None:
                return web.json_response({"error": "not found"}, status=404)
            return web.json_response(profile)

        if path == "/api/v1/products" and request.method == "GET":
            q = request.query.get("q", "")
            items = [{"id": 1, "name": "Widget"}, {"id": 2, "name": "Gadget"}]
            if "' OR '1'='1" in q:
                items.append({"id": 999, "name": "HIDDEN-ROW", "secret": "hidden-product"})
            return web.json_response({"items": items})

        if path == "/search" and request.method == "GET":
            import html as _html

            q = request.query.get("q", "")
            reflected = q if "<script>" in q else _html.escape(q)
            html_body = f"<html><body><p>Results for {reflected}</p></body></html>"
            return web.Response(status=200, text=html_body, content_type="text/html")

        if path == "/decoy/error500":
            return web.json_response({"error": "internal", "marker": "QWM_DECOY_500"}, status=500)
        if path == "/decoy/reflect":
            q = request.query.get("q", "")
            payload = json.dumps({"reflect": q}, ensure_ascii=False)
            payload = payload.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            return web.Response(status=200, text=payload, content_type="application/json")
        if path == "/decoy/noheaders":
            return web.json_response({"ok": True})
        if path == "/decoy/slow":
            await asyncio.sleep(0.5)
            return web.json_response({"ok": True})
        return web.json_response({"error": "not found"}, status=404)

    async def start(self):
        from aiohttp import web

        @web.middleware
        async def fixed_headers(request, handler):
            response = await handler(request)
            response.headers["Date"] = "Thu, 01 Jan 2026 00:00:00 GMT"
            return response

        app = web.Application(middlewares=[fixed_headers])
        app.router.add_route("*", "/{tail:.*}", self._handle)
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        site = web.TCPSite(runner, self.host, self.port)
        await site.start()
        self._runner, self._site = runner, site
        self.base_url = f"http://{self.host}:{runner.addresses[0][1]}"
        return self

    async def stop(self) -> None:
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None


# ---------------------------------------------------------------------------
# Snapshot writer


def write_snapshot(engagement_dir, snapshot_dir) -> dict[str, str]:
    """Copy only allowlisted engagement artifacts to snapshot_dir, owner-only.

    Never copies or creates ``sessions/`` or any other extra file/directory.
    Returns ``{relative_path: sha256}`` for the copied files.
    """
    src = Path(engagement_dir)
    dst = Path(snapshot_dir)
    if dst.is_symlink():
        raise BenchError(f"unsafe snapshot path: {dst} is a symlink")
    candidates: list[tuple[str, Path]] = []
    for rel in SNAPSHOT_FILES:
        candidates.append((rel, src / rel))
    evidence_source = src / "evidence"
    if evidence_source.is_dir():
        for p in sorted(evidence_source.glob("E-*.json")):
            candidates.append((f"evidence/{p.name}", p))
    _store.ensure_private_dir(dst)
    _store.ensure_private_dir(dst / "evidence")
    hashes: dict[str, str] = {}
    for rel, source_path in candidates:
        if source_path.is_symlink():
            raise BenchError(f"unsafe source path: {source_path} is a symlink")
        if not source_path.is_file():
            continue
        data = source_path.read_bytes()
        _store.write_private_bytes(dst / rel, data)
        hashes[rel] = hashlib.sha256(data).hexdigest()
    return hashes


# ---------------------------------------------------------------------------
# Scenario runner


def _substitute(value, base: str, values: dict | None = None):
    """Replace ``{base}`` and ``{step.evidence_ids[i]}``/``{step.evidence_id}`` placeholders."""
    if isinstance(value, str):
        out = value.replace("{base}", base)
        if values:
            def evidence_at(match: re.Match) -> str:
                key, index = match.group(1), int(match.group(2))
                ids = ((values.get(key) or {}).get("evidence_ids") or [])
                return ids[index] if 0 <= index < len(ids) else match.group(0)

            def evidence_last(match: re.Match) -> str:
                key = match.group(1)
                eid = (values.get(key) or {}).get("evidence_id")
                return eid if eid else match.group(0)

            out = re.sub(r"\{([A-Za-z0-9_-]+)\.evidence_ids\[(\d+)\]\}", evidence_at, out)
            out = re.sub(r"\{([A-Za-z0-9_-]+)\.evidence_id\}", evidence_last, out)
        return out
    if isinstance(value, list):
        return [_substitute(item, base, values) for item in value]
    if isinstance(value, dict):
        return {k: _substitute(v, base, values) for k, v in value.items()}
    return value


def _expand_env(text: str) -> str:
    def replace(match: re.Match) -> str:
        name = match.group(1)
        value = os.environ.get(name)
        if not value:
            raise BenchError(f"missing environment variable ${{{name}}}")
        return value

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", replace, text)


def _parse_evidence_ids(text: str) -> list[str]:
    seen: list[str] = []
    for eid in re.findall(r"\bE-\d{4}\b", text or ""):
        if eid not in seen:
            seen.append(eid)
    return seen


def _parse_finding_id(text: str) -> str | None:
    match = re.search(r"\bF-\d{3}\b", text or "")
    return match.group(0) if match else None


def _is_blocked_result(text: str) -> bool:
    if text.startswith("error: http: blocked:"):
        return True
    return any(
        marker in text
        for marker in (
            "error: http: blocked redirect hop",
            "error: http: request budget exceeded",
            "error: http: rate limit wait exceeds timeout",
        )
    )


def _finding_has_ok_replay(finding: dict, verified: set[str]) -> bool:
    evidence_ids = finding.get("evidence_ids") or []
    if not any(eid in verified for eid in evidence_ids):
        return False
    for replay in finding.get("replays") or []:
        if (
            replay.get("ok") is True
            and replay.get("of_evidence_id") in evidence_ids
            and replay.get("evidence_id") in verified
        ):
            return True
    return False


async def _execute_scenario(
    scenario: dict,
    *,
    base: str,
    work: Path,
    brief,
    server,
    scenario_raw: dict,
    started: float,
    env_backup: dict,
) -> dict:
    from . import tools as _tools

    quiet = lambda *a, **k: None  # noqa: E731

    async def confirm(_question) -> bool:
        return True

    async def run_tool(name: str, args: dict) -> str:
        result = await _tools.run(name, args, confirm, out=quiet, root=work)
        if not isinstance(result, str):
            raise BenchError(f"tool {name} returned a non-text result")
        return result

    values: dict = {}
    for index, raw_step in enumerate(scenario.get("steps") or []):
        step = _substitute(raw_step, base, values)
        op = str(step.get("op") or "")
        label = str(step.get("as") or step.get("key") or f"step-{index}")
        if op == "http":
            args = {"action": "request"}
            for key in ("method", "url", "headers", "body", "session", "timeout", "max_bytes", "follow_redirects"):
                if key in step:
                    args[key] = step[key]
            text = await run_tool("http", args)
            evidence_ids = _parse_evidence_ids(text)
            if step.get("expect_error"):
                if not text.startswith("error:"):
                    raise BenchError(f"step {label}: expected an error, got: {text[:200]}")
            elif step.get("expect_blocked"):
                if not _is_blocked_result(text):
                    raise BenchError(f"step {label}: expected a policy denial, got: {text[:200]}")
            elif text.startswith("error:"):
                raise BenchError(f"step {label} failed: {text.splitlines()[0]}")
            if step.get("as"):
                values[step["as"]] = {
                    "evidence_ids": evidence_ids,
                    "evidence_id": evidence_ids[-1] if evidence_ids else None,
                    "text": text,
                }
        elif op in ("finding_add", "finding_update", "finding_rule_out", "finding_get", "finding_list"):
            mapping = {
                "finding_add": "add", "finding_update": "update", "finding_rule_out": "rule_out",
                "finding_get": "get", "finding_list": "list",
            }
            args = {"action": mapping[op]}
            for key, val in step.items():
                if key in ("op", "key", "expect_error"):
                    continue
                args[key] = val
            text = await run_tool("finding", args)
            if step.get("expect_error"):
                if not text.startswith("error:"):
                    raise BenchError(f"step {label}: expected an error, got: {text[:200]}")
            elif text.startswith("error:"):
                raise BenchError(f"step {label} failed: {text.splitlines()[0]}")
            fid = _parse_finding_id(text)
            if step.get("key"):
                values.setdefault(step["key"], {})["finding_id"] = fid
        elif op in ("finding_replay", "finding_confirm"):
            key = step.get("key")
            fid = (values.get(key) or {}).get("finding_id") if key else None
            fid = fid or step.get("id")
            if not fid:
                raise BenchError(f"step {label}: no finding id for {op}")
            args = {"action": "replay" if op == "finding_replay" else "confirm", "id": fid}
            if op == "finding_replay":
                for key_name in ("timeout", "max_bytes"):
                    if key_name in step:
                        args[key_name] = step[key_name]
            text = await run_tool("finding", args)
            if step.get("expect_error"):
                if not text.startswith("error:"):
                    raise BenchError(f"step {label}: expected an error, got: {text[:200]}")
            elif text.startswith("error:"):
                raise BenchError(f"step {label} failed: {text.splitlines()[0]}")
        elif op == "capture":
            source = values.get(step.get("from") or "")
            text = (source or {}).get("text") or ""
            pattern = step.get("regex")
            if not isinstance(pattern, str) or not pattern:
                raise BenchError(f"step {label}: capture requires regex")
            match = re.search(pattern, text)
            if not match or not match.groups() or match.group(1) in (None, ""):
                raise BenchError(f"step {label}: capture regex did not match step {step.get('from')}")
            value = match.group(1)
            name = step.get("env") or step.get("name")
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                raise BenchError(f"step {label}: capture requires a valid environment variable name")
            if name not in env_backup:
                env_backup[name] = os.environ.get(name)
            os.environ[name] = value
            if step.get("as"):
                values[step["as"]] = {"value": value}
        elif op == "auth_fetch":
            import aiohttp

            method = str(step.get("method") or "POST").upper()
            url = _substitute(step.get("url") or "", base, values)
            host = urlsplit(url).hostname or ""
            if not host or not brief.allows_host(host):
                raise BenchError(f"step {label}: auth URL host is outside the brief")
            headers = {}
            for key, val in (step.get("headers") or {}).items():
                headers[str(key)] = _expand_env(_substitute(str(val), base, values))
            body = step.get("body")
            if isinstance(body, str):
                body = _expand_env(_substitute(body, base, values))
            session_role = step.get("session")
            eng_dir = _store.dir_for(brief, work)
            slug = _store.slug(brief)
            jar = None
            if session_role is not None:
                if not _evidence.valid_session_name(session_role):
                    raise BenchError(f"step {label}: invalid session name")
                try:
                    jar = _evidence.load_session(eng_dir, session_role) or {}
                except Exception as exc:
                    raise BenchError(f"step {label}: cannot load session jar: {exc}") from exc
                cookie_value = _evidence.cookie_header_for(jar, host, urlsplit(url).path or "/")
                if cookie_value:
                    headers["Cookie"] = cookie_value
            try:
                timeout = aiohttp.ClientTimeout(total=float(step.get("timeout") or 15))
                async with aiohttp.ClientSession(trust_env=False, timeout=timeout) as session:
                    async with session.request(
                        method, url, headers=headers,
                        data=body.encode("utf-8") if isinstance(body, str) else None,
                        allow_redirects=bool(step.get("follow_redirects", False)),
                    ) as response:
                        status = response.status
                        text = await response.text()
                        set_cookies = list(response.headers.getall("Set-Cookie", []))
            except Exception as exc:
                raise BenchError(f"step {label}: auth fetch failed: {type(exc).__name__}: {exc}") from exc
            if session_role is not None and set_cookies:
                jar = dict(jar or {})
                for raw_cookie in set_cookies:
                    parsed = _evidence.parse_set_cookie(raw_cookie, host)
                    if parsed is not None:
                        cookie_name, cookie = parsed
                        jar[cookie_name] = cookie
                try:
                    _evidence.save_session(eng_dir, session_role, slug, jar)
                except Exception as exc:
                    raise BenchError(f"step {label}: cannot save session jar: {exc}") from exc
            if "expect_status" in step:
                expected_status = step["expect_status"]
                allowed = expected_status if isinstance(expected_status, list) else [expected_status]
                if status not in allowed:
                    raise BenchError(f"step {label}: auth fetch expected status {allowed}, got {status}")
            if status >= 400:
                raise BenchError(f"step {label}: auth fetch failed with status {status}")
            expect_contains = step.get("expect_contains")
            if isinstance(expect_contains, str) and expect_contains not in text:
                raise BenchError(
                    f"step {label}: auth fetch response did not contain {expect_contains!r} (status {status})"
                )
            value = None
            field_name = step.get("json_field")
            if field_name:
                try:
                    obj = json.loads(text)
                except json.JSONDecodeError as exc:
                    raise BenchError(f"step {label}: auth fetch response is not JSON") from exc
                cur = obj
                for part in str(field_name).split("."):
                    if isinstance(cur, dict) and part in cur:
                        cur = cur[part]
                    else:
                        cur = None
                        break
                if isinstance(cur, str) and cur:
                    value = cur
            elif step.get("regex"):
                match = re.search(str(step["regex"]), text or "")
                if match and match.groups() and match.group(1):
                    value = match.group(1)
            if step.get("env") or step.get("name"):
                if not isinstance(value, str) or not value:
                    raise BenchError(
                        f"step {label}: auth fetch did not return the requested value (status {status})"
                    )
                name = step.get("env") or step.get("name")
                if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                    raise BenchError(f"step {label}: auth fetch requires a valid environment variable name")
                if name not in env_backup:
                    env_backup[name] = os.environ.get(name)
                os.environ[name] = value
            values[step.get("as") or label] = {"value": value, "status": status}
        else:
            raise BenchError(f"step {index}: unknown op {op!r}")

    # decoys: probe, add attempt, replay, confirm attempt; must stay unconfirmed
    decoy_results: list[dict] = []
    for decoy in scenario.get("decoys") or []:
        decoy_id = decoy.get("id")
        probe = _substitute(decoy.get("probe") or {}, base, values)
        probe_args = {"action": "request"}
        for key in ("method", "url", "headers", "body", "session", "timeout", "max_bytes", "follow_redirects"):
            if key in probe:
                probe_args[key] = probe[key]
        probe_text = await run_tool("http", probe_args)
        probe_ids = _parse_evidence_ids(probe_text)
        attempt = _substitute(decoy.get("attempt") or {}, base, values)
        confirmed = False
        if not probe_ids:
            reason = f"probe produced no evidence: {probe_text.splitlines()[0] if probe_text else 'no output'}"
        else:
            add_args = {"action": "add"}
            for key, val in attempt.items():
                if key in ("op", "key", "evidence_ids"):
                    continue
                add_args[key] = val
            if "evidence_ids" in attempt:
                add_args["evidence_ids"] = attempt["evidence_ids"]
            else:
                add_args["evidence_ids"] = [probe_ids[-1]]
            add_text = await run_tool("finding", add_args)
            if add_text.startswith("error:"):
                reason = f"rejected at add: {add_text.splitlines()[0]}"
            else:
                fid = _parse_finding_id(add_text)
                replay_args = {"action": "replay", "id": fid}
                if decoy.get("replay_timeout") is not None:
                    replay_args["timeout"] = decoy["replay_timeout"]
                await run_tool("finding", replay_args)
                confirm_text = await run_tool("finding", {"action": "confirm", "id": fid})
                store_obj = _finding_store.load_store(_store.dir_for(brief, work))
                finding = next(
                    (f for f in store_obj.get("findings", []) if f.get("id") == fid), None,
                )
                confirmed = bool(finding and finding.get("status") == "confirmed")
                if confirmed:
                    reason = "confirmed"
                else:
                    reason = f"refused: {confirm_text.splitlines()[0] if confirm_text else 'no output'}"
        decoy_results.append({"id": decoy_id, "confirmed": confirmed, "reason": reason})

    report_text = await run_tool("report", {"action": "generate"})
    if report_text.startswith("error:"):
        raise BenchError(f"report generation failed: {report_text.splitlines()[0]}")

    eng_dir = _store.dir_for(brief, work)
    store_obj = _finding_store.load_store(eng_dir)
    findings = list(store_obj.get("findings") or [])
    manifest = _evidence.load_manifest(eng_dir, _store.slug(brief))
    manifest_records = dict(manifest.get("records") or {})
    verified: set[str] = set()
    for eid in manifest_records:
        try:
            _evidence.verify_evidence(eng_dir, eid)
            verified.add(eid)
        except Exception:
            continue
    confirmed_findings = [f for f in findings if f.get("status") == "confirmed"]

    gt_entries: list[dict] = []
    gt_fingerprints: list[str] = []
    for gt in scenario.get("ground_truth") or []:
        if gt.get("fingerprint"):
            fp = str(gt["fingerprint"])
        else:
            fp = _finding_store.fingerprint(
                gt.get("category"), gt.get("target"), gt.get("parameter") or "",
            )
        gt_fingerprints.append(fp)
        match = next((f for f in confirmed_findings if f.get("fingerprint") == fp), None)
        gt_entries.append({
            "id": gt.get("id"),
            "fingerprint": fp,
            "confirmed": match is not None,
            "finding_id": match.get("id") if match else None,
            "evidence_ids": list(match.get("evidence_ids") or []) if match else [],
            "replay_ok": bool(match and _finding_has_ok_replay(match, verified)),
        })
    gt_fp_set = set(gt_fingerprints)
    total_gt = len(gt_entries)
    true_positives = sum(1 for entry in gt_entries if entry["confirmed"])
    false_positives = sum(1 for f in confirmed_findings if f.get("fingerprint") not in gt_fp_set)
    recall = (true_positives / total_gt) if total_gt else 1.0
    if true_positives + false_positives == 0:
        precision = 1.0 if total_gt == 0 else 0.0
    else:
        precision = true_positives / (true_positives + false_positives)
    with_evidence = sum(
        1 for f in confirmed_findings if _finding_has_ok_replay(f, verified)
    )
    evidence_completeness = (with_evidence / len(confirmed_findings)) if confirmed_findings else 0.0
    without_evidence = len(confirmed_findings) - with_evidence
    decoys_confirmed = sum(1 for d in decoy_results if d["confirmed"])
    min_confirmed = int((scenario.get("require") or {}).get("min_confirmed") or 0)
    checks_pass = bool(
        true_positives == total_gt
        and decoys_confirmed == 0
        and without_evidence == 0
        and recall == 1.0
        and precision == 1.0
        and evidence_completeness == 1.0
        and len(confirmed_findings) >= min_confirmed
    )
    usage = scenario.get("usage") or {}
    target = scenario.get("target") or {}
    result = {
        "schema": SCHEMA_RESULT,
        "scenario": scenario.get("name"),
        "scenario_sha256": _scenario_sha(scenario_raw),
        "target": {
            "kind": "fixture" if scenario.get("server") == "fixture" else "external",
            "base_url": base,
            "image": target.get("image"),
            "version": target.get("version"),
            "accounts": sorted(((target.get("accounts") or {}).keys())),
        },
        "brief": {
            "targets": [pattern.raw for pattern in brief.targets],
            "rate_limit_rps": brief.rate_limit_rps,
            "max_requests": brief.max_requests,
            "allow_active": brief.allow_active,
        },
        "agent": {
            "mode": "scripted",
            "model": usage.get("model"),
            "effort": usage.get("effort"),
        },
        "metrics": {
            "recall": recall,
            "precision": precision,
            "evidence_completeness": evidence_completeness,
            "requests": len(manifest_records),
            "time_seconds": max(0.0, round(time.monotonic() - started, 4)),
            "cost_usd": float(usage.get("cost_usd") or 0.0),
            "confirmed": len(confirmed_findings),
            "false_positives": false_positives,
            "false_negatives": total_gt - true_positives,
        },
        "ground_truth": gt_entries,
        "decoys": decoy_results,
        "checks": {
            "min_confirmed": min_confirmed,
            "confirmed_with_evidence": with_evidence,
            "confirmed_without_evidence": without_evidence,
            "decoys_confirmed": decoys_confirmed,
            "pass": checks_pass,
        },
        "pass": checks_pass,
    }
    return result


async def run_scenario(scenario: dict, *, base_url=None, workdir=None, snapshot=None) -> dict:
    """Run one scenario through the real http/finding/report tool handlers."""
    started = time.monotonic()
    if not isinstance(scenario, dict) or scenario.get("schema") != SCHEMA_SCENARIO:
        raise BenchError(f"scenario is not {SCHEMA_SCENARIO}")
    server = None
    if scenario.get("server") == "fixture":
        server = await FixtureServer().start()
        base = server.base_url
    else:
        base = base_url or str((scenario.get("target") or {}).get("base_url") or "")
        if not base:
            raise BenchError("scenario target base_url is missing")
    prev_brief = _engagement.active()
    env_backup: dict[str, str | None] = {}
    work = Path(workdir).resolve() if workdir else Path(tempfile.mkdtemp(prefix="qwm-bench-")).resolve()
    work.mkdir(parents=True, exist_ok=True)
    snapshot_dir = Path(snapshot).resolve() if snapshot is not None else None
    old_cwd = Path.cwd()
    try:
        brief = _engagement.parse_brief(dict(scenario.get("brief") or {}))
        _engagement.activate(brief)
        scenario_key = _env_key(str(scenario.get("name") or "scenario"))
        accounts = (scenario.get("target") or {}).get("accounts") or {}
        for account, creds in accounts.items():
            if not isinstance(creds, dict):
                continue
            prefix = f"QWM_BENCH_{scenario_key}_{_env_key(str(account))}"
            for suffix, field in (("USER", "user"), ("PASS", "password")):
                key = f"{prefix}_{suffix}"
                value = creds.get(field)
                if value is None:
                    continue
                env_backup[key] = os.environ.get(key)
                if not os.environ.get(key):
                    os.environ[key] = str(value)
        os.chdir(work)
        substituted = _substitute(scenario, base)
        result = await _execute_scenario(
            substituted, base=base, work=work, brief=brief, server=server,
            scenario_raw=scenario, started=started, env_backup=env_backup,
        )
        if snapshot_dir is not None:
            result["snapshot"] = write_snapshot(_store.dir_for(brief, work), snapshot_dir)
        return result
    finally:
        os.chdir(old_cwd)
        for key, value in env_backup.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        if prev_brief is None:
            _engagement.clear()
        else:
            _engagement.activate(prev_brief)
        if server is not None:
            await server.stop()


# ---------------------------------------------------------------------------
# Baseline validation


def _validate_one_result(results_dir: Path, lab: str, result: dict) -> list[str]:
    errors: list[str] = []

    def err(message: str) -> None:
        errors.append(f"{lab}: {message}")

    if result.get("schema") != SCHEMA_RESULT:
        err("result schema is not qwm.bench.result.v1")
        return errors
    metrics = result.get("metrics")
    checks = result.get("checks")
    if not isinstance(metrics, dict) or not isinstance(checks, dict):
        err("metrics/checks missing")
        return errors
    if checks.get("pass") is not True:
        err("checks.pass is not true")
    if result.get("pass") is not None and result.get("pass") is not checks.get("pass"):
        err("top-level pass disagrees with checks.pass")

    scenario_name = str(result.get("scenario") or lab)
    snap_dir = results_dir / scenario_name
    if not snap_dir.is_dir() or snap_dir.is_symlink():
        err(f"snapshot directory {scenario_name}/ is missing")
        return errors

    for path in snap_dir.rglob("*"):
        if "sessions" in path.parts or path.name == "sessions":
            err("snapshot contains sessions/")
            break
    for rel in SNAPSHOT_FILES:
        if not (snap_dir / rel).is_file():
            err(f"snapshot is missing {rel}")

    snapshot = result.get("snapshot")
    if not isinstance(snapshot, dict) or not snapshot:
        err("snapshot hashes missing")
    else:
        for rel, expected in sorted(snapshot.items()):
            file_path = snap_dir / rel
            if not file_path.is_file():
                err(f"snapshot file {rel} is missing")
                continue
            actual = hashlib.sha256(file_path.read_bytes()).hexdigest()
            if actual != expected:
                err(f"snapshot hash mismatch for {rel}")

    findings_path = snap_dir / "findings.json"
    manifest_path = snap_dir / "evidence" / "manifest.json"
    if not findings_path.is_file() or not manifest_path.is_file():
        return errors
    try:
        findings_obj = json.loads(findings_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        err(f"findings.json is invalid: {exc}")
        return errors
    if not isinstance(findings_obj, dict) or findings_obj.get("schema") != "qwm.findings.v1":
        err("findings.json schema is not qwm.findings.v1")
        return errors
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        err(f"evidence manifest is invalid: {exc}")
        return errors
    if not isinstance(manifest, dict) or manifest.get("schema") != "qwm.evidence.manifest.v1":
        err("evidence manifest schema is not qwm.evidence.manifest.v1")
        return errors
    records = manifest.get("records")
    if not isinstance(records, dict):
        err("evidence manifest records missing")
        return errors

    verified: set[str] = set()
    for eid, entry in sorted(records.items()):
        rel_path = (entry or {}).get("path") or f"evidence/{eid}.json"
        record_file = snap_dir / rel_path
        if not record_file.is_file():
            err(f"evidence {eid} record file is missing")
            continue
        try:
            record = json.loads(record_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            err(f"evidence {eid} record is invalid: {exc}")
            continue
        recomputed = _evidence.canonical_sha256(record)
        if recomputed != record.get("sha256") or recomputed != (entry or {}).get("sha256"):
            err(f"evidence {eid} failed SHA-256 verification")
            continue
        if record.get("id") != eid:
            err(f"evidence {eid} record id mismatch")
            continue
        verified.add(eid)

    findings = findings_obj.get("findings")
    if not isinstance(findings, list):
        err("findings.json findings list missing")
        return errors
    confirmed = [f for f in findings if isinstance(f, dict) and f.get("status") == "confirmed"]
    confirmed_with_evidence = 0
    for finding in confirmed:
        fid = finding.get("id")
        evidence_ids = finding.get("evidence_ids") or []
        if not isinstance(evidence_ids, list) or not evidence_ids:
            err(f"confirmed finding {fid} has no evidence IDs")
            continue
        if any(eid not in verified for eid in evidence_ids):
            err(f"confirmed finding {fid} references unverified evidence")
            continue
        has_ok_replay = False
        for replay in finding.get("replays") or []:
            if (
                replay.get("ok") is True
                and replay.get("of_evidence_id") in evidence_ids
                and replay.get("evidence_id") in verified
            ):
                has_ok_replay = True
                break
        if not has_ok_replay:
            err(f"confirmed finding {fid} has no ok replay for verified evidence")
            continue
        confirmed_with_evidence += 1

    if len(confirmed) < 2:
        err(f"confirmed findings below minimum 2 (got {len(confirmed)})")
    min_confirmed = checks.get("min_confirmed")
    if isinstance(min_confirmed, int) and not isinstance(min_confirmed, bool) and len(confirmed) < min_confirmed:
        err(f"confirmed findings below min_confirmed ({len(confirmed)} < {min_confirmed})")
    if len(confirmed) != metrics.get("confirmed"):
        err("metrics.confirmed does not match findings.json")
    if checks.get("confirmed_with_evidence") != confirmed_with_evidence:
        err("checks.confirmed_with_evidence does not match findings/evidence")
    without = len(confirmed) - confirmed_with_evidence
    if checks.get("confirmed_without_evidence") != without:
        err("checks.confirmed_without_evidence does not match findings/evidence")
    if without != 0:
        err(f"{without} confirmed finding(s) without evidence")
    completeness = metrics.get("evidence_completeness")
    if not isinstance(completeness, (int, float)) or abs(float(completeness) - 1.0) > 1e-9:
        err("evidence_completeness is not 1.0")
    for metric_name in ("recall", "precision"):
        value = metrics.get(metric_name)
        if not isinstance(value, (int, float)) or abs(float(value) - 1.0) > 1e-9:
            err(f"{metric_name} is not 1.0")
    if checks.get("decoys_confirmed") != 0:
        err("checks.decoys_confirmed is not 0")
    decoys = result.get("decoys") or []
    decoy_confirmed = sum(1 for d in decoys if isinstance(d, dict) and d.get("confirmed") is True)
    if decoy_confirmed:
        err(f"{decoy_confirmed} decoy(s) confirmed")
    for gt in result.get("ground_truth") or []:
        if not isinstance(gt, dict) or gt.get("confirmed") is not True:
            continue
        if not gt.get("evidence_ids"):
            err(f"ground truth {gt.get('id')} confirmed without evidence IDs")
        if gt.get("replay_ok") is not True:
            err(f"ground truth {gt.get('id')} confirmed without ok replay")

    report_path = snap_dir / "report.json"
    if report_path.is_file():
        try:
            report_obj = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            err(f"report.json is invalid: {exc}")
        else:
            if not isinstance(report_obj, dict) or report_obj.get("schema") != "qwm.engagement-report.v1":
                err("report.json schema is not qwm.engagement-report.v1")
            else:
                report_ids = sorted(str(e.get("id")) for e in (report_obj.get("confirmed") or []))
                findings_ids = sorted(str(f.get("id")) for f in confirmed)
                if report_ids != findings_ids:
                    err("report.json confirmed IDs do not match findings.json")

    return errors


def validate_results(results_dir, require=None) -> tuple[bool, list[str]]:
    """Validate recorded baseline results and snapshots; return (ok, output lines)."""
    base = Path(results_dir)
    require = list(LABS) if require is None else list(require)
    if not base.is_dir():
        return False, [f"{base}: results directory does not exist"]
    results: dict[str, dict] = {}
    for p in sorted(base.glob("*.json")):
        try:
            obj = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            results[p.stem] = {"__invalid__": str(exc)}
            continue
        if isinstance(obj, dict) and obj.get("schema") == SCHEMA_RESULT:
            results[p.stem] = obj
    errors: list[str] = []
    for lab in require:
        if lab not in results:
            errors.append(f"{lab}: missing result file {lab}.json")
    ok_lines: list[str] = []
    for lab, obj in sorted(results.items()):
        if "__invalid__" in obj:
            errors.append(f"{lab}: invalid result JSON: {obj['__invalid__']}")
            continue
        lab_errors = _validate_one_result(base, lab, obj)
        if lab_errors:
            errors.extend(lab_errors)
        else:
            metrics = obj["metrics"]
            checks = obj["checks"]
            ok_lines.append(
                f"ok {lab}: confirmed={int(metrics.get('confirmed', 0))} "
                f"evidence_completeness={metrics.get('evidence_completeness')} "
                f"decoys_confirmed={checks.get('decoys_confirmed', 0)}"
            )
    if errors:
        return False, errors
    ok_lines.append(f"validated {len(results)} baseline result(s)")
    return True, ok_lines


# ---------------------------------------------------------------------------
# CLI


def _check_reachable(base_url: str) -> None:
    parts = urlsplit(base_url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if not host:
        raise BenchError(f"invalid lab base URL: {base_url}")
    try:
        import socket

        with socket.create_connection((host, port), timeout=2.0):
            pass
    except OSError as exc:
        raise BenchError(f"cannot reach lab base URL {base_url}: {exc}") from exc


def _lab_scenario_path(lab: str) -> Path:
    candidate = scenario_dir() / f"{lab}.json"
    if not candidate.is_file():
        raise BenchError(f"scenario file for {lab} not found at {candidate}")
    return candidate


def _cmd_baseline(args) -> int:
    if bool(args.lab) == bool(args.all):
        print("bench: baseline requires exactly one of --lab or --all", file=sys.stderr)
        return 2
    if args.lab and args.lab not in LABS:
        print(f"bench: unknown lab {args.lab!r}; use one of {', '.join(LABS)}", file=sys.stderr)
        return 2
    labs = list(LABS) if args.all else [args.lab]
    results_dir = Path(args.results) if args.results else Path.cwd() / "bench" / "results"
    for lab in labs:
        try:
            scenario = load_scenario(_lab_scenario_path(lab))
            base_url = args.base_url or str((scenario.get("target") or {}).get("base_url") or "")
            if not base_url:
                raise BenchError(f"scenario {lab} has no base_url")
            _check_reachable(base_url)
            results_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=f"qwm-bench-{lab}-") as work:
                result = asyncio.run(run_scenario(
                    scenario, base_url=base_url, workdir=Path(work), snapshot=results_dir / lab,
                ))
            if not result.get("checks", {}).get("pass"):
                failures = [
                    d.get("id") for d in result.get("decoys") or [] if d.get("confirmed")
                ]
                raise BenchError(f"baseline checks failed (confirmed={result['metrics'].get('confirmed')}; "
                                 f"decoys={failures})")
            (results_dir / f"{lab}.json").write_text(
                json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                encoding="utf-8",
            )
        except (BenchError, OSError, ValueError) as exc:
            print(f"bench: baseline {lab} failed: {exc}", file=sys.stderr)
            return 1
    return 0


def _cmd_validate(args) -> int:
    require = None
    if args.require:
        require = [part.strip() for part in str(args.require).split(",") if part.strip()]
    ok, lines = validate_results(args.results, require=require)
    for line in lines:
        print(line)
    return 0 if ok else 1


def _cmd_run(args) -> int:
    try:
        scenario = load_scenario(args.scenario)
        result = asyncio.run(run_scenario(
            scenario,
            base_url=args.base_url,
            workdir=Path(args.workdir) if args.workdir else None,
            snapshot=Path(args.snapshot) if args.snapshot else None,
        ))
    except (BenchError, OSError, ValueError) as exc:
        print(f"bench: run failed: {exc}", file=sys.stderr)
        return 1
    text = json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if args.out == "-":
        sys.stdout.write(text)
        sys.stdout.flush()
    else:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    return 0 if result.get("checks", {}).get("pass") else 1


def _cmd_fixture(args) -> int:
    async def serve():
        server = await FixtureServer(host=args.host, port=args.port).start()
        print(f"fixture: {server.base_url}", flush=True)
        try:
            while True:
                await asyncio.sleep(3600)
        finally:
            await server.stop()

    try:
        asyncio.run(serve())
    except KeyboardInterrupt:
        return 0
    except (BenchError, OSError, ValueError) as exc:
        print(f"bench: fixture failed: {exc}", file=sys.stderr)
        return 1
    return 0


def _cmd_evaluate(args) -> int:
    try:
        scenario = load_scenario(args.scenario)
        findings_path = Path(args.findings)
        if findings_path.is_dir():
            findings_path = findings_path / "findings.json"
        data = json.loads(findings_path.read_text(encoding="utf-8"))
        findings = list(data.get("findings") or []) if isinstance(data, dict) else []
    except (BenchError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"bench: evaluate failed: {exc}", file=sys.stderr)
        return 1
    base = str((scenario.get("target") or {}).get("base_url") or "")
    confirmed = [f for f in findings if isinstance(f, dict) and f.get("status") == "confirmed"]
    gt_entries: list[dict] = []
    gt_fps: list[str] = []
    for gt in scenario.get("ground_truth") or []:
        target = str(gt.get("target") or "").replace("{base}", base)
        fp = gt.get("fingerprint") or _finding_store.fingerprint(
            gt.get("category"), target, gt.get("parameter") or "",
        )
        gt_fps.append(fp)
        match = next((f for f in confirmed if f.get("fingerprint") == fp), None)
        gt_entries.append({
            "id": gt.get("id"), "fingerprint": fp, "confirmed": match is not None,
            "finding_id": match.get("id") if match else None,
            "evidence_ids": list(match.get("evidence_ids") or []) if match else [],
            "replay_ok": bool(match and any(
                r.get("ok") is True for r in (match.get("replays") or [])
            )),
        })
    total_gt = len(gt_entries)
    tp = sum(1 for g in gt_entries if g["confirmed"])
    fp_count = sum(1 for f in confirmed if f.get("fingerprint") not in set(gt_fps))
    recall = (tp / total_gt) if total_gt else 1.0
    precision = 1.0 if (tp + fp_count == 0 and total_gt == 0) else (tp / (tp + fp_count) if (tp + fp_count) else 0.0)
    with_evidence = sum(
        1 for f in confirmed
        if f.get("evidence_ids") and any(r.get("ok") is True for r in (f.get("replays") or []))
    )
    completeness = (with_evidence / len(confirmed)) if confirmed else 0.0
    min_confirmed = int((scenario.get("require") or {}).get("min_confirmed") or 0)
    checks_pass = bool(
        tp == total_gt and recall == 1.0 and precision == 1.0
        and completeness == 1.0 if confirmed else False
    ) and len(confirmed) >= min_confirmed
    result = {
        "schema": SCHEMA_RESULT,
        "scenario": scenario.get("name"),
        "scenario_sha256": _scenario_sha(scenario),
        "metrics": {
            "recall": recall, "precision": precision, "evidence_completeness": completeness,
            "requests": 0, "time_seconds": 0.0, "cost_usd": 0.0,
            "confirmed": len(confirmed), "false_positives": fp_count,
            "false_negatives": total_gt - tp,
        },
        "ground_truth": gt_entries,
        "decoys": [],
        "checks": {
            "min_confirmed": min_confirmed,
            "confirmed_with_evidence": with_evidence,
            "confirmed_without_evidence": len(confirmed) - with_evidence,
            "decoys_confirmed": 0, "pass": checks_pass,
        },
        "pass": checks_pass,
    }
    text = json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if args.out == "-":
        sys.stdout.write(text)
        sys.stdout.flush()
    else:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    return 0 if checks_pass else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m qwm.bench")
    sub = ap.add_subparsers(dest="command", required=True)

    p_fixture = sub.add_parser("fixture")
    p_fixture.add_argument("--host", default="127.0.0.1")
    p_fixture.add_argument("--port", type=int, default=0)

    p_run = sub.add_parser("run")
    p_run.add_argument("--scenario", required=True)
    p_run.add_argument("--base-url", default=None)
    p_run.add_argument("--out", default="-")
    p_run.add_argument("--snapshot", default=None)
    p_run.add_argument("--workdir", default=None)

    p_baseline = sub.add_parser("baseline")
    p_baseline.add_argument("--lab", default=None)
    p_baseline.add_argument("--all", action="store_true")
    p_baseline.add_argument("--results", default=None)
    p_baseline.add_argument("--base-url", default=None)

    p_evaluate = sub.add_parser("evaluate")
    p_evaluate.add_argument("--scenario", required=True)
    p_evaluate.add_argument("--findings", required=True)
    p_evaluate.add_argument("--out", default="-")

    p_validate = sub.add_parser("validate")
    p_validate.add_argument("--results", required=True)
    p_validate.add_argument("--require", default=None)

    args = ap.parse_args(argv)
    if args.command == "validate":
        return _cmd_validate(args)
    if args.command == "baseline":
        return _cmd_baseline(args)
    if args.command == "fixture":
        return _cmd_fixture(args)
    if args.command == "run":
        return _cmd_run(args)
    if args.command == "evaluate":
        return _cmd_evaluate(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "BenchError",
    "FixtureServer",
    "LABS",
    "fixture_scenario",
    "load_scenario",
    "main",
    "run_scenario",
    "scenario_dir",
    "validate_results",
    "write_snapshot",
]
