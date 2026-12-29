import asyncio, contextlib, difflib, hashlib, ipaddress, json, os, re, signal, subprocess, time
from collections import deque
from pathlib import Path

from .chat import _num_env
from .engagement import active as active_engagement, legacy_scope_allows
from .pentest import findings_path, load_findings
from .repo_map import build_repo_map
from .verify import detect as detect_verify

MAX_FILE = 15_000
MAX_OUT  = 8_000
MAX_TAIL = 2_000
MAX_PRINT = 20_000
MAX_EVIDENCE = 256_000
HEAD_OUT = MAX_OUT - MAX_TAIL
TIMEOUT  = _num_env("QWM_BASH_TIMEOUT", 300)  # None = no limit
_SECRET_ENV = {"QWM_API_KEY", "AA_API_KEY"}
SCAN_SKIP = {".git", ".qwm", ".venv", "venv", "node_modules", "__pycache__"}
MAX_SEARCH_FILE = 2_000_000
MAX_SEARCH_FILES = 5_000

# shortcut: bare hostnames are checked only when the command names a network tool, tokens that
# end in a file extension are skipped, and targets read from a file (-iL, -l) pass unchecked.
# Anything outside the list (python, git, socat, rsync) reaches any host, so this is a guard
# against accidents, not a boundary.
_NET_TOOL = re.compile(
    r"\b(nmap|masscan|naabu|rustscan|ffuf|feroxbuster|gobuster|dirb|nuclei|nikto|sqlmap|httpx|"
    r"httprobe|subfinder|amass|assetfinder|dnsx|katana|gospider|hakrawler|dalfox|jwt_tool|dig|"
    r"nslookup|host|whois|curl|wget|openssl|ssh|scp|sftp|nc|ncat|netcat|telnet|ping|traceroute|"
    r"mtr|smbclient|rpcclient|enum4linux|ldapsearch|redis-cli|mysql|psql|mongo|socat|rsync|sshpass)\b"
)
_FILE_EXT = {
    "txt", "xml", "json", "jsonl", "csv", "log", "js", "ts", "html", "htm", "out",
    "yaml", "yml", "conf", "cfg", "ini", "list", "lst", "tmp", "db", "sqlite", "tar", "gz",
    "pem", "crt", "csr", "nmap", "gnmap", "har", "png", "jpg", "jpeg", "pdf", "toml", "lock",
}
_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sanitize_terminal(text: str) -> str:
    """Escape terminal control/ANSI sequences so confirmation prompts cannot be spoofed."""
    return repr(text) if (_ANSI_RE.search(text) or _CTRL_RE.search(text)) else text


_PASSIVE_ALLOW = frozenset(
    {
        "crt.sh", "web.archive.org", "api.github.com", "gitlab.com",
        "keys.openpgp.org", "keyserver.ubuntu.com", "html.duckduckgo.com", "t.me",
        "gravatar.com", "www.gravatar.com", "localhost", "0.0.0.0",
    }
)


def _extract_hosts(cmd: str) -> set[str]:
    hosts = {h.strip(".,;'\"").strip("[]") for h in re.findall(r"://(?:[^/\s@]+@)?(\[[0-9a-fA-F:]+\]|\w[^/\s:@]*)", cmd)}
    if _NET_TOOL.search(cmd.lower()):
        hosts |= {
            h for h in re.findall(r"(?<![\w.@/])(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+\b", cmd)
            if h.rsplit(".", 1)[-1].lower() not in _FILE_EXT
        }
        # ssh/scp/rsync name the host as user@host; the lookbehind above skips it for dig @8.8.8.8
        hosts |= {
            h for h in re.findall(r"[\w.-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+)", cmd)
            if h.rsplit(".", 1)[-1].lower() not in _FILE_EXT
        }
    return hosts


_OSINT_INTERNAL_PATH_RE = re.compile(
    r"(?:\.qwm[/\\]osint(?:_cache)?\b|\bosint[/\\][^\s;|&]*[/\\](?:evidence|graph\.db)\b)",
    re.I,
)


def osint_evidence_bash_block(cmd: str) -> str | None:
    """Return a redirect hint when bash tries to parse .qwm/osint/ artifacts directly."""
    if _OSINT_INTERNAL_PATH_RE.search(cmd):
        return (
            "blocked: do not parse .qwm/osint/ artifacts via bash; "
            "use osint_list_tools / osint_run instead"
        )
    return None


def passive_block(cmd: str) -> list[str]:
    """Hosts in cmd disallowed in passive OPSEC mode (everything except loopback and passive third-party APIs)."""
    blocked: list[str] = []
    for h in sorted(_extract_hosts(cmd)):
        low = h.lower()
        if low in _PASSIVE_ALLOW:
            continue
        try:
            if ipaddress.ip_address(h).is_loopback:
                continue
        except ValueError:
            pass
        blocked.append(h)
    return blocked


def out_of_scope(cmd: str) -> list[str]:
    """Hosts in cmd outside the active engagement brief, or QWM_SCOPE when no brief is loaded.

    Empty when no scope is set. This is an accident guard, not a boundary: interpreters,
    scripts and target lists passed by file (-iL, -l) are not inspected. See README "Scope".
    """
    hosts = _extract_hosts(cmd)
    brief = active_engagement()
    if brief is not None:
        return sorted(h for h in hosts if not brief.allows_host(h))
    scope = os.getenv("QWM_SCOPE", "")
    if not scope.strip():
        return []
    return sorted(h for h in hosts if not legacy_scope_allows(h, scope))


DELEGATE = {
    "type": "function",
    "function": {
        "name": "delegate",
        "description": "Hand one or more independent tasks to the sub-agent, which runs the other tools and returns the results. Tasks listed in 'tasks' run in parallel. You plan, read files with read_file and delegate; you do not run commands or write files yourself",
        "parameters": {
            "type": "object",
            "properties": {
                "task": {"type": "string", "description": "one task, for the simple case"},
                "tasks": {
                    "type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 5,
                    "description": "independent tasks to run in parallel; use 'task' for a single one",
                },
            },
        },
    },
}

SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a file (optional 1-based line offset and line limit)",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "offset": {"type": "integer"},
                    "limit": {"type": "integer"},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search",
            "description": "Search files for a regex; returns file:line: text (read-only, no confirmation)",
            "parameters": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string"},
                    "path": {"type": "string"},
                    "glob": {"type": "string"},
                    "max_results": {"type": "integer"},
                },
                "required": ["pattern"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "repo_map",
            "description": "Map the repository: files, key configs, tests and top-level symbols. "
                           "Read-only. Call once before exploring unfamiliar code, then search/read targeted files",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "optional subdirectory to map"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "replace",
            "description": "Replace one exact and unique string in a file; the diff is shown before confirmation",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "old": {"type": "string"},
                    "new": {"type": "string"},
                },
                "required": ["path", "old", "new"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Write a whole file",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "bash",
            "description": "Run a shell command in the workspace",
            "parameters": {
                "type": "object",
                "properties": {"cmd": {"type": "string"}},
                "required": ["cmd"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "verify",
            "description": "Run the project's verification checks (tests/lint): QWM_VERIFY_CMD, "
                           "[tool.qwm].verify in pyproject.toml, or auto-detected (package.json, pytest, "
                           "cargo, go, make, ruff). Optional cmd overrides. Failing checks must be fixed "
                           "before reporting the work as done",
            "parameters": {
                "type": "object",
                "properties": {
                    "cmd": {"type": "string", "description": "optional command to run instead of the detected one"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ledger",
            "description": "Read or update the persistent engagement ledger in .qwm/findings.md "
                           "(owner-only, no confirmation). In pentest mode write the full ledger after every test: "
                           "Objective, Done when, Active hypothesis, Queue, Confirmed, Ruled out, Next action",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["read", "write", "append"], "description": "read, replace with write, or add with append"},
                    "text": {"type": "string", "description": "ledger text for write or append"},
                },
                "required": ["action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http",
            "description": (
                "Send or replay an in-scope HTTP request inside the active engagement brief and return "
                "the evidence ID. Requires an active brief; scope, window, active methods, rate and "
                "budget are enforced before any network call and on every redirect hop. Secrets must "
                "be written as ${VAR} references (literal sensitive headers are refused) and cookies "
                "flow only through a named session role. Replay re-sends stored evidence with replay_of"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["request", "replay"], "description": "request or replay"},
                    "method": {"type": "string", "description": "request method (GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE)"},
                    "url": {"type": "string", "description": "http/https URL inside the brief (may contain ${VAR})"},
                    "headers": {"type": "object", "description": "request headers; sensitive headers must use ${VAR}"},
                    "body": {"type": "string", "description": "request body (may contain ${VAR})"},
                    "session": {"type": "string", "description": "named session role whose cookie jar is used"},
                    "timeout": {"type": "number", "description": "seconds, 0.05-60 (default QWM_HTTP_TIMEOUT or 15)"},
                    "max_bytes": {"type": "integer", "description": "response byte cap, 1024-10000000"},
                    "follow_redirects": {"type": "boolean", "description": "follow redirects with per-hop re-check (default true)"},
                    "evidence_id": {"type": "string", "description": "evidence ID for action=replay"},
                },
                "required": ["action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finding",
            "description": (
                "Structured engagement findings in .qwm/engagements/<slug>/findings.json: action add records a "
                "candidate/open finding with a stable F-NNN id and fingerprint dedupe, update edits fields "
                "(confirmed is not allowed via update), rule_out needs a reason, replay re-sends the finding's "
                "evidence and evaluates replay_check, confirm sets confirmed only when existing verified evidence, "
                "a valid non-echo replay check and an ok=true replay record are present. Decoys (5xx, "
                "reflection-only, timeout, missing header) never confirm"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["add", "update", "get", "list", "rule_out", "replay", "confirm"]},
                    "id": {"type": "string", "description": "finding ID (F-NNN)"},
                    "title": {"type": "string"},
                    "category": {"type": "string", "description": "class such as idor, sqli, xss, auth, business-logic"},
                    "target": {"type": "string", "description": "endpoint or location"},
                    "parameter": {"type": "string"},
                    "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                    "cvss": {"type": "object", "description": "score 0-10 and CVSS vector"},
                    "cwe": {"type": "string"},
                    "owasp": {"type": "string"},
                    "summary": {"type": "string"},
                    "impact": {"type": "string"},
                    "reproduction": {"type": "string"},
                    "remediation": {"type": "string"},
                    "status": {"type": "string", "description": "candidate|open|ruled_out (confirm via action=confirm)"},
                    "evidence_ids": {"type": "array", "items": {"type": "string"}},
                    "replay_check": {"type": "object", "description": "status/headers/body_contains criteria; 5xx and reflection-only rejected"},
                    "reason": {"type": "string", "description": "required for rule_out"},
                    "timeout": {"type": "number", "description": "optional replay timeout seconds"},
                    "max_bytes": {"type": "integer", "description": "optional replay byte cap"},
                },
                "required": ["action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report",
            "description": (
                "Generate the standalone engagement report from the active brief, findings store and verified "
                "evidence: writes .qwm/engagements/<slug>/report.md and deterministic report.json (scope/ROE, "
                "methodology, summary, confirmed findings with evidence/replay/reproduction/impact/remediation, "
                "open/candidates/ruled_out and limitations). Secrets never reach the report; no API key or "
                "network is required"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["generate"], "description": "generate the report files"},
                },
                "required": ["action"],
            },
        },
    },
]


def safe(path: str, root: Path | None = None) -> Path:
    base = (root or Path.cwd()).resolve()
    p = (base / path).resolve()

    if not p.is_relative_to(base):
        raise ValueError(f"outside workspace: {path}")
    return p


def _check_writable(path: Path, root: Path) -> str | None:
    if any(path.is_relative_to(root / d) for d in (".qwm", ".git")):
        return "error: .qwm/ and .git/ are qwm/git-owned; use bash if you really must"
    return None


def _search_files(root: Path, base: Path, rx: re.Pattern, glob_pat: str, cap: int) -> str:
    hits: list[str] = []
    seen = 0
    paths = [root] if root.is_file() else root.rglob(glob_pat)
    for p in paths:
        if len(hits) >= cap or seen >= MAX_SEARCH_FILES:
            break
        if p.is_dir() or p.is_symlink() or (SCAN_SKIP & set(p.relative_to(base).parts)):
            continue
        try:
            if p.stat().st_size > MAX_SEARCH_FILE:
                continue
            with p.open("r", encoding="utf-8", errors="replace") as f:
                seen += 1
                for n, line in enumerate(f, 1):
                    if rx.search(line):
                        hits.append(f"{p.relative_to(base)}:{n}: {line.rstrip()[:300]}")
                        if len(hits) >= cap:
                            break
        except OSError:
            continue
    if not hits:
        return "no matches"
    return "\n".join(hits) + (f"\n[{cap} matches, stopped]" if len(hits) >= cap else "")

def _open_private(path: Path, append: bool = False):
    """Open path with 0o600 permissions atomically and without following symlinks."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)
        return os.fdopen(fd, "a" if append else "w", encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise


def _audit(tool: str, args: dict, outcome: str, full: str | None = None) -> str | None:
    """Append one audit record; return the evidence path when full output was saved."""
    qwm_dir = Path.cwd() / ".qwm"
    p = qwm_dir / "audit.jsonl"
    rec: dict[str, object] = {"ts": int(time.time()), "tool": tool, "args": args, "out": outcome[:500]}
    evidence: str | None = None
    try:
        if full is not None and len(full) > 500:
            ev_dir = qwm_dir / "evidence"
            ev_dir.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha1(full.encode("utf-8", errors="replace")).hexdigest()[:8]
            ev = ev_dir / f"{rec['ts']}_{digest}.log"
            with _open_private(ev) as ef:
                ef.write(full)
            rec["evidence"] = f".qwm/evidence/{ev.name}"
            evidence = str(rec["evidence"])
        p.parent.mkdir(parents=True, exist_ok=True)
        with _open_private(p, append=True) as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass
    return evidence


def _kill_group(proc: asyncio.subprocess.Process) -> None:
    """Kill the command and its children: start_new_session makes pgid == pid."""
    if proc.returncode is not None:
        return
    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except OSError:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()


def _iter_lines(f, chunk: int = 65536):
    """Yield (line, was_cut) without holding a huge single line in memory."""
    buf: list[str] = []
    size = 0
    while True:
        s = f.readline(chunk)
        if not s:
            if buf:
                yield "".join(buf), False
            return
        room = MAX_FILE - size
        if len(s) > room:
            buf.append(s[:room])
            while s and not s.endswith("\n"):
                s = f.readline(chunk)
            yield "".join(buf), True
            buf.clear()
            size = 0
        else:
            buf.append(s)
            size += len(s)
            if s.endswith("\n"):
                yield "".join(buf), False
                buf.clear()
                size = 0


def _read_text(path: Path, offset: int, limit: int | None) -> tuple[str, bool]:
    parts: list[str] = []
    total = 0
    truncated = False
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for n, (line, cut) in enumerate(_iter_lines(f), 1):
            if n < offset:
                continue
            if limit is not None and n >= offset + limit:
                break
            room = MAX_FILE - total
            if room <= 0:
                truncated = True
                break
            if len(line) > room:
                parts.append(line[:room])
                truncated = True
                break
            parts.append(line)
            total += len(line)
            if cut:
                truncated = True
                break
    return "".join(parts), truncated


MAX_DIFF = 40


def _show_diff(old: str, new: str, out=print) -> tuple[int, int]:
    """Print a capped unified diff; return the added and removed line counts."""
    diff = list(difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm="", n=2))
    added = sum(1 for row in diff if row.startswith("+") and not row.startswith("+++"))
    removed = sum(1 for row in diff if row.startswith("-") and not row.startswith("---"))
    for row in diff[:MAX_DIFF]:
        color = "\033[32m" if row.startswith("+") else "\033[31m" if row.startswith("-") else "\033[2m"
        out(f"{color}{row}\033[0m")
    if len(diff) > MAX_DIFF:
        out(f"\033[2m  ... {len(diff) - MAX_DIFF} more diff lines\033[0m")
    return added, removed


async def run(
    name: str,
    args: dict,
    confirm,
    out=print,
    root: Path | None = None,
    *,
    session=None,
    model: str = "",
    effort: str = "",
    opsec_mode: str | None = None,
    scope: str | None = None,
    max_hops: int | None = None,
    case: str | None = None,
    stats: dict | None = None,
) -> str:
    if not isinstance(args, dict):
        return "error: tool arguments must be a JSON object"
    if name.startswith("osint_"):
        from .osint.tools import run_osint_tool
        return await run_osint_tool(name, args, confirm, case=case, root=root, opsec_mode=opsec_mode)
    base = (root or Path.cwd()).resolve()
    if name == "http":
        from .engagement_http import run_http_tool
        return await run_http_tool(args, root=base)
    if name == "finding":
        from .finding_store import run_finding_tool
        return await run_finding_tool(args, root=base)
    if name == "report":
        from .engagement_report import run_report_tool
        return run_report_tool(args, root=base)
    try:
        if name == "ledger":
            action = str(args.get("action") or "read").strip().lower()
            if action not in ("read", "write", "append"):
                return "error: action must be read, write or append"
            p = findings_path(base)
            if action == "read":
                if current := load_findings(root=base):
                    return current
                return "(ledger is empty or not owner-only)" if p.exists() else "(ledger is empty)"
            text = args.get("text")
            if not isinstance(text, str) or not text.strip():
                return "error: 'text' must be a non-empty string"
            if p.is_symlink():
                return "error: refusing to write a symlinked ledger"
            try:
                p.parent.mkdir(parents=True, exist_ok=True)
                prefix = "\n" if action == "append" and p.is_file() and p.stat().st_size else ""
                with _open_private(p, append=(action == "append")) as f:
                    f.write(prefix + text.rstrip() + "\n")
            except OSError as e:
                return f"error: {e}"
            current = load_findings(root=base)
            res = f"ledger {action} ({len(text)} chars) -> .qwm/findings.md"
            _audit("ledger", {"action": action}, res)
            return f"{res}\n{current}" if current else res

        if name == "read_file":
            path = safe(args["path"], base)
            offset = max(1, int(args.get("offset") or 1))
            limit = max(0, int(args["limit"])) if args.get("limit") is not None else None
            text, truncated = _read_text(path, offset, limit)
            return text + (f"\n[truncated at {MAX_FILE} chars]" if truncated else "")

        if name == "search":
            pat = str(args.get("pattern") or "")
            if not pat:
                return "error: missing 'pattern'"
            try:
                rx = re.compile(pat)
            except re.error as e:
                return f"error: bad regex: {e}"
            target = safe(args.get("path") or ".", base)
            cap = max(1, min(int(args.get("max_results") or 100), 500))
            return await asyncio.to_thread(_search_files, target, base, rx, str(args.get("glob") or "*"), cap)

        if name == "repo_map":
            target = safe(args.get("path") or ".", base)
            if target.is_file():
                target = target.parent
            return await asyncio.to_thread(build_repo_map, target)

        if name == "replace":
            path = safe(args["path"], base)
            if err := _check_writable(path, base):
                return err
            old, new = args.get("old"), args.get("new")
            if not isinstance(old, str) or not old or not isinstance(new, str):
                return "error: 'old' must be a non-empty string and 'new' a string"
            try:
                text = path.read_text(encoding="utf-8")
            except OSError as e:
                return f"error: {e}"
            count = text.count(old)
            if count == 0:
                return "error: 'old' not found"
            if count > 1:
                return f"error: 'old' occurs {count} times; add context to make it unique"
            changed = text.replace(old, new, 1)
            added, removed = _show_diff(text, changed, out)
            shown = path.relative_to(base)
            if not await confirm(f"replace 1 occurrence in {sanitize_terminal(str(shown))}?"):
                _audit(name, {"path": args["path"]}, "denied")
                return "denied by user"
            path.write_text(changed, encoding="utf-8")
            res = f"replaced 1 occurrence ({len(old)}->{len(new)} chars, +{added} -{removed} lines)"
            _audit(name, {"path": args["path"]}, res)
            return res

        if name == "write_file":
            if not isinstance(args.get("content"), str):
                return "error: content must be a string"
            path = safe(args["path"], base)
            if err := _check_writable(path, base):
                return err
            shown = path.relative_to(base)
            res = f"written {len(args['content'])} chars"
            if path.is_file():
                # show the change before the confirmation, so the user sees what will be overwritten
                with contextlib.suppress(OSError):
                    old = path.read_text(encoding="utf-8", errors="replace")
                    if old != args["content"]:
                        added, removed = _show_diff(old, args["content"], out)
                        res += f" (+{added} -{removed} lines)"
            else:
                res += " (new file)"
            if not await confirm(f"write {sanitize_terminal(str(shown))}?"):
                _audit(name, {"path": args["path"]}, "denied")
                return "denied by user"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(args["content"], encoding="utf-8")
            _audit(name, {"path": args["path"]}, res)
            return res

        if name == "bash":
            cmd = args.get("cmd") or args.get("command") or ""
            if not isinstance(cmd, str) or not cmd.strip():
                return "error: missing 'cmd'"
            cmd = cmd.strip()
            eff_opsec = (opsec_mode if opsec_mode is not None else os.getenv("QWM_OPSEC", "")).strip().lower()
            if eff_opsec or case is not None:
                if hint := osint_evidence_bash_block(cmd):
                    _audit(name, {"cmd": cmd}, hint)
                    return hint
            if eff_opsec == "passive":
                if pbad := passive_block(cmd):
                    res = (
                        f"blocked: {', '.join(pbad)} disallowed in --passive OPSEC mode; "
                        "use osint_run or switch to --active"
                    )
                    _audit(name, {"cmd": cmd}, res)
                    return res
            brief = active_engagement()
            if brief is not None:
                if err := brief.window_error():
                    if _extract_hosts(cmd) or _NET_TOOL.search(cmd.lower()):
                        res = f"blocked: {err}"
                        _audit(name, {"cmd": cmd}, res)
                        return res
            if bad := out_of_scope(cmd):
                hint = "update targets in the engagement brief" if brief is not None else "widen it with /scope"
                res = f"blocked: {', '.join(bad)} is outside the authorized scope; {hint}"
                _audit(name, {"cmd": cmd}, res)
                return res
            if not await confirm(f"run: {sanitize_terminal(cmd)}?"):
                _audit(name, {"cmd": cmd}, "denied")
                return "denied by user"
            proc = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                start_new_session=True,
                # commands run code from the repository under test; it has no use for the API keys
                env={k: v for k, v in os.environ.items() if k not in _SECRET_ENV},
            )
            head: list[str] = []
            tail: deque[str] = deque()
            ev_parts: list[str] = []
            head_len = tail_len = ev_len = total = printed = 0
            print_stopped = False

            def body() -> str:
                if total <= head_len:
                    return "".join(head)
                tail_s = "".join(tail)
                gap = total - head_len - tail_len
                if gap <= 0:
                    return "".join(head) + tail_s[max(0, -gap):]
                return "".join(head) + f"\n[... {gap} chars omitted ...]\n" + tail_s

            async def _read() -> None:
                nonlocal head_len, tail_len, ev_len, total, printed, print_stopped
                assert proc.stdout is not None
                while data := await proc.stdout.read(65536):
                    s = data.decode(errors="replace")
                    total += len(s)
                    if ev_len < MAX_EVIDENCE:
                        ev_piece = s[: MAX_EVIDENCE - ev_len]
                        ev_parts.append(ev_piece)
                        ev_len += len(ev_piece)
                    room = HEAD_OUT - head_len
                    if room > 0:
                        piece = s[:room]
                        head.append(piece)
                        head_len += len(piece)
                    tail.append(s)
                    tail_len += len(s)
                    while tail_len > MAX_TAIL and tail:
                        first = tail[0]
                        excess = tail_len - MAX_TAIL
                        if len(first) <= excess:
                            tail.popleft()
                            tail_len -= len(first)
                        else:
                            tail[0] = first[excess:]
                            tail_len -= excess
                    if not print_stopped:
                        piece = s[: MAX_PRINT - printed]
                        out(f"\033[2m{piece}\033[0m", end="", flush=True)
                        printed += len(piece)
                        if printed >= MAX_PRINT:
                            print_stopped = True
                            out(f"\n\033[2m[... output truncated at {MAX_PRINT} chars ...]\033[0m", flush=True)

            timed_out = False
            try:
                await asyncio.wait_for(_read(), timeout=TIMEOUT)
                await asyncio.wait_for(proc.wait(), timeout=5)
            except asyncio.TimeoutError:
                timed_out = True
            except asyncio.CancelledError:
                _kill_group(proc)
                with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                    await asyncio.wait_for(proc.wait(), timeout=2)
                raise
            if timed_out:
                _kill_group(proc)
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(proc.wait(), timeout=2)
                res = f"timeout after {TIMEOUT:g}s\n{body()}"
            else:
                res = f"exit {proc.returncode}\n{body()}"
            evidence = _audit(name, {"cmd": cmd}, res, full="".join(ev_parts))
            return f"{res}\n[evidence: {evidence}]" if evidence else res

        if name == "verify":
            raw = args.get("cmd")
            if raw is None or raw == "":
                cmd, _ = detect_verify(base)
                if not cmd:
                    return (
                        "error: no verification command detected; pass cmd (for example 'pytest -q') "
                        "or set QWM_VERIFY_CMD / [tool.qwm].verify in pyproject.toml"
                    )
            elif not isinstance(raw, str):
                return "error: 'cmd' must be a string"
            else:
                cmd = raw.strip()
                if not cmd:
                    return "error: 'cmd' must be a non-empty string"
            return await run(
                "bash", {"cmd": cmd}, confirm, out, root=base,
                session=session, model=model, effort=effort, opsec_mode=opsec_mode,
                scope=scope, max_hops=max_hops, case=case, stats=stats,
            )

        return f"unknown tool: {name}"
    except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError) as e:
        return f"error: {e}"