"""Thin subprocess runner for osint-whiteboard style tool plugins (manifest.json + run.py).

Enforcement before a plugin starts:
- engagement brief or legacy QWM_SCOPE target check;
- OPSEC ceiling from the brief/session and optional manifest ``opsec`` tier;
- a sanitized environment: only safe baseline variables, manifest-declared env vars
  (``env_key`` / ``env_keys``) and a small compat set for the sibling plugins are passed;
  qwm/API secrets are not inherited.

This is environment hygiene and policy gating, not a filesystem sandbox: plugins still
run with the user's file rights. Use a disposable VM or container for untrusted plugins.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import signal
from pathlib import Path
from typing import Any

from ..engagement import OPSEC_MODES, OPSEC_RANK, active as active_engagement, target_error

_TIMEOUT = 45
_DEFAULT_SIBLING = Path(__file__).resolve().parents[4] / "osint-whiteboard" / "tools"

_ENV_EXACT = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TERM",
        "TMPDIR",
        "TZ",
        "LANG",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    }
)
_ENV_PREFIXES = ("LC_", "XDG_")
_UV_ENV_KEYS = frozenset(
    {
        "UV_CACHE_DIR",
        "UV_PYTHON",
        "UV_PYTHON_INSTALL_DIR",
        "UV_PYTHON_PREFERENCE",
        "UV_TOOL_DIR",
        "UV_TOOL_BIN_DIR",
        "UV_PROJECT_ENVIRONMENT",
        "UV_OFFLINE",
        "UV_NO_PROGRESS",
        "UV_LINK_MODE",
        "UV_SYSTEM_PYTHON",
    }
)
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# Compatibility for the sibling osint-whiteboard plugins that predate manifest env
# declarations. New plugins should declare env_keys instead of growing this table.
_COMMON_PLUGIN_ENV = ("OSINT_PROXY",)
_PLUGIN_ENV_COMPAT = {
    "github_commits": ("GITHUB_TOKEN",),
    "instagram": ("INSTAGRAM_SESSIONID", "INSTAGRAM_MAX_ACCOUNTS", "CHROME_PATH", "IG_DEBUG"),
    "leaks_byok": ("LEAKS_API_URL",),
    "local_dumps": ("OSINT_DUMPS_DIR",),
}


def case_slug(target: str) -> str:
    """Turn a target string into a safe filesystem slug."""
    s = re.sub(r"[^a-zA-Z0-9._-]+", "_", (target or "").strip().lstrip("@")).strip("._-")
    return (s[:48] or "case").lower()


def resolve_tools_dir(tools_dir: str | Path | None = None) -> Path:
    """Locate the plugin directory: explicit arg > OSINT_TOOLS_DIR > sibling osint-whiteboard/tools."""
    if tools_dir:
        return Path(tools_dir).expanduser()
    if env := os.getenv("OSINT_TOOLS_DIR", "").strip():
        return Path(env).expanduser()
    return _DEFAULT_SIBLING


def declared_env(manifest: dict[str, Any]) -> list[str]:
    """Env vars a plugin is allowed to receive: env_key plus optional env_keys."""
    raw: list[object] = []
    env_key = manifest.get("env_key")
    if isinstance(env_key, str):
        raw.append(env_key)
    extra = manifest.get("env_keys")
    if isinstance(extra, list):
        raw.extend(extra)
    out: list[str] = []
    for item in raw:
        if isinstance(item, str) and _ENV_NAME_RE.match(item.strip()) and item.strip() not in out:
            out.append(item.strip())
    return out


def list_tools(tools_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """Return manifests for all installed plugins, marking BYOK plugins configured/unconfigured."""
    root = resolve_tools_dir(tools_dir)
    if not root.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for manifest_path in sorted(root.glob("*/manifest.json")):
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        data.setdefault("name", manifest_path.parent.name)
        data.setdefault("opsec", "passive")
        keys = declared_env(data)
        data["env_keys_resolved"] = keys
        data["configured"] = data.get("mode") != "byok" or (bool(keys) and all(os.getenv(k) for k in keys))
        out.append(data)
    return out


def get_manifest(tool: str, tools_dir: str | Path | None = None) -> dict[str, Any]:
    if not tool or "/" in tool or "\\" in tool or ".." in tool:
        raise ValueError(f"invalid tool name: {tool!r}")
    manifest_path = resolve_tools_dir(tools_dir) / tool / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"tool manifest not found: {tool} (in {manifest_path.parent.parent})")
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data.setdefault("name", tool)
    data.setdefault("opsec", "passive")
    return data


def _expand_target(target: str) -> str:
    t = (target or "").strip()
    if t.startswith("tg:"):
        return f"https://t.me/{t[3:]}"
    if t.startswith("vk:"):
        slug = t[3:]
        return f"https://vk.com/id{slug}" if slug.isdigit() else f"https://vk.com/{slug}"
    return t


def _err(tool: str, error: str) -> dict[str, Any]:
    return {
        "tool": tool,
        "origin_source": tool,
        "status": "unknown",
        "confidence": "low",
        "evidence": {"error": error},
        "pivots": [],
    }


def _policy_error(target: str, cli_target: str) -> str | None:
    """Check the expanded target and tg: alias; either representation may satisfy scope."""
    candidates = [cli_target]
    if target.strip().startswith("tg:"):
        candidates.append("@" + target.split(":", 1)[1].strip().lstrip("@"))
    errors: list[str] = []
    for candidate in dict.fromkeys(candidates):
        if (error := target_error(candidate)) is None:
            return None
        errors.append(error)
    return errors[0] if errors else None


def _compat_env(tool: str, manifest: dict[str, Any]) -> tuple[str, ...]:
    names = [str(manifest.get("name") or ""), tool]
    keys = list(_COMMON_PLUGIN_ENV)
    for name in names:
        keys.extend(_PLUGIN_ENV_COMPAT.get(name, ()))
    return tuple(dict.fromkeys(keys))


def _plugin_env(tool: str, manifest: dict[str, Any]) -> dict[str, str]:
    """Safe baseline plus manifest-declared and compatibility env vars."""
    env: dict[str, str] = {}
    for key, value in os.environ.items():
        if key in _ENV_EXACT or key.startswith(_ENV_PREFIXES) or key in _UV_ENV_KEYS:
            env[key] = value
    for key in (*declared_env(manifest), *_compat_env(tool, manifest)):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def _resolve_opsec(requested: str | None) -> tuple[str | None, str | None]:
    """Return (effective tier, error). A brief's OPSEC value is a ceiling."""
    tier = (requested or os.getenv("QWM_OPSEC", "") or "passive").strip().lower() or "passive"
    if tier not in OPSEC_MODES:
        return None, f"invalid OPSEC mode {tier!r}; use {', '.join(OPSEC_MODES)}"
    brief = active_engagement()
    if brief is not None and brief.opsec is not None and OPSEC_RANK[tier] > OPSEC_RANK[brief.opsec]:
        return None, f"OPSEC {tier} exceeds engagement ceiling {brief.opsec}"
    return tier, None


def _kill_group(proc: asyncio.subprocess.Process) -> None:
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


async def run_plugin(
    tool: str,
    target: str,
    *,
    vault_dir: str | Path | None = None,
    tools_dir: str | Path | None = None,
    timeout: int | None = None,
    opsec: str | None = None,
) -> dict[str, Any]:
    """Run one plugin via `uv run run.py <target> --vault-dir <dir>` and return its JSON output."""
    try:
        manifest = get_manifest(tool, tools_dir)
    except (ValueError, FileNotFoundError, OSError, json.JSONDecodeError) as exc:
        return _err(tool, str(exc))

    root = resolve_tools_dir(tools_dir)
    script = root / tool / "run.py"
    if not script.is_file():
        return _err(tool, f"plugin script missing: {script}")

    cli_target = _expand_target(target)
    if policy_error := _policy_error(target, cli_target):
        return _err(tool, f"blocked by engagement policy: {policy_error}")

    effective_opsec, opsec_error = _resolve_opsec(opsec)
    if opsec_error is not None:
        return _err(tool, f"blocked: {opsec_error}")
    plugin_opsec = str(manifest.get("opsec") or "passive").strip().lower()
    if plugin_opsec not in OPSEC_RANK:
        return _err(tool, f"invalid manifest opsec {plugin_opsec!r}; use {', '.join(OPSEC_MODES)}")
    if effective_opsec is not None and OPSEC_RANK[plugin_opsec] > OPSEC_RANK[effective_opsec]:
        return _err(tool, f"blocked: plugin requires opsec {plugin_opsec}, session is {effective_opsec}")

    keys = declared_env(manifest)
    if manifest.get("mode") == "byok":
        if not keys:
            return _err(tool, "BYOK manifest declares no env_key")
        missing = [key for key in keys if not os.getenv(key)]
        if missing:
            return _err(tool, f"missing BYOK env var: {', '.join(missing)}")

    vdir = Path(vault_dir) if vault_dir else (Path.cwd() / ".qwm" / "osint" / "vault")
    vdir.mkdir(parents=True, exist_ok=True)
    run_timeout = int(timeout) if timeout is not None else min(int(manifest.get("timeout", _TIMEOUT)), _TIMEOUT)

    try:
        proc = await asyncio.create_subprocess_exec(
            "uv",
            "run",
            str(script),
            cli_target,
            "--vault-dir",
            str(vdir),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
            env=_plugin_env(tool, manifest),
        )
    except OSError as exc:
        return _err(tool, f"cannot start plugin: {exc}")
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=run_timeout)
    except TimeoutError:
        _kill_group(proc)
        with contextlib.suppress(TimeoutError, OSError):
            await asyncio.wait_for(proc.wait(), timeout=2)
        return _err(tool, f"timeout after {run_timeout}s")
    except asyncio.CancelledError:
        _kill_group(proc)
        raise

    if proc.returncode != 0:
        msg = stderr.decode("utf-8", errors="replace").strip() or f"exit {proc.returncode}"
        return _err(tool, msg)

    try:
        result = json.loads(stdout.decode("utf-8"))
    except json.JSONDecodeError as exc:
        return _err(tool, f"invalid plugin JSON: {exc}")
    if not isinstance(result, dict):
        return _err(tool, "plugin returned non-object JSON")
    result.setdefault("tool", tool)
    result.setdefault("status", "unknown")
    result.setdefault("pivots", [])
    return result
