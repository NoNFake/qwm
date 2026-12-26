"""Thin subprocess runner for osint-whiteboard style tool plugins (manifest.json + run.py)."""

from __future__ import annotations

import asyncio
import json
import os
import re
from pathlib import Path
from typing import Any

_DEFAULT_TIMEOUT = 45
_MAX_TIMEOUT = 45
_DEFAULT_SIBLING = Path(__file__).resolve().parents[4] / "osint-whiteboard" / "tools"
_FALLBACK_TOOLS = Path("/home/qurii/py_project/osint-whiteboard/tools")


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
    if _DEFAULT_SIBLING.is_dir():
        return _DEFAULT_SIBLING
    return _FALLBACK_TOOLS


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
        env_key = str(data.get("env_key") or "").strip()
        data["configured"] = data.get("mode") != "byok" or bool(env_key and os.getenv(env_key))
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


async def run_plugin(
    tool: str,
    target: str,
    *,
    vault_dir: str | Path | None = None,
    tools_dir: str | Path | None = None,
    timeout: int | None = None,
) -> dict[str, Any]:
    """Run one plugin via `uv run run.py <target> --vault-dir <dir>` and return its JSON output."""
    try:
        manifest = get_manifest(tool, tools_dir)
    except (ValueError, FileNotFoundError, OSError, json.JSONDecodeError) as exc:
        return _err(tool, str(exc))

    if manifest.get("mode") == "byok":
        env_key = str(manifest.get("env_key") or "").strip()
        if env_key and not os.getenv(env_key):
            return _err(tool, f"missing BYOK env var: {env_key}")

    root = resolve_tools_dir(tools_dir)
    script = root / tool / "run.py"
    if not script.is_file():
        return _err(tool, f"plugin script missing: {script}")

    vdir = Path(vault_dir) if vault_dir else (Path.cwd() / ".qwm" / "osint" / "vault")
    vdir.mkdir(parents=True, exist_ok=True)
    run_timeout = int(timeout) if timeout is not None else min(int(manifest.get("timeout", _DEFAULT_TIMEOUT)), _MAX_TIMEOUT)
    cli_target = _expand_target(target)

    proc = await asyncio.create_subprocess_exec(
        "uv",
        "run",
        str(script),
        cli_target,
        "--vault-dir",
        str(vdir),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=run_timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return _err(tool, f"timeout after {run_timeout}s")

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
