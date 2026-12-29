"""LLM tool schemas and dispatcher for isolated OSINT plugins."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .runner import list_tools, resolve_tools_dir, run_plugin

OSINT_LABELS = {
    "osint_list_tools": "List OSINT plugins",
    "osint_run": "Run OSINT plugin",
}


def osint_tool_schemas(opsec_mode: str = "passive", *, orchestrator: bool = False) -> list[dict[str, Any]]:
    _ = (opsec_mode, orchestrator)
    return [
        {
            "type": "function",
            "function": {
                "name": "osint_list_tools",
                "description": (
                    "List available isolated OSINT plugins (from OSINT_TOOLS_DIR / osint-whiteboard/tools), "
                    "including their input types and BYOK configuration status."
                ),
                "parameters": {"type": "object", "properties": {}, "additionalProperties": False},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "osint_run",
                "description": (
                    "Run one isolated OSINT plugin against one target and return its structured JSON "
                    "({tool, status: found|not_found|unknown, confidence, evidence, pivots}). "
                    "No auto-pivoting is performed; inspect pivots and choose the next plugin explicitly."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "tool": {"type": "string", "description": "Plugin folder name, e.g. crt_sh, tg_web, page_extract, whois_dns"},
                        "target": {"type": "string", "description": "Single target value (domain, URL, handle, email, or phone)"},
                        "timeout": {"type": "integer", "description": "Optional timeout in seconds"},
                    },
                    "required": ["tool", "target"],
                    "additionalProperties": False,
                },
            },
        },
    ]


async def run_osint_tool(
    name: str,
    args: dict[str, Any],
    confirm=None,
    *,
    case: str | None = None,
    root: Path | None = None,
    opsec_mode: str | None = None,
    scope: str | None = None,
    max_hops: int | None = None,
    session=None,
    model: str = "",
    effort: str = "",
    stats: dict | None = None,
) -> str:
    # scope/max_hops/session/model/effort/stats are accepted for the unified tool-call
    # signature; scope is enforced by the runner from the active brief or QWM_SCOPE.
    _ = (scope, max_hops, session, model, effort, stats)
    if name == "osint_list_tools":
        tools_dir = resolve_tools_dir()
        items = list_tools(tools_dir)
        if not items:
            return json.dumps({"tools_dir": str(tools_dir), "tools": [], "error": "no plugins found"}, ensure_ascii=False)
        compact = [
            {
                "name": t.get("name"),
                "mode": t.get("mode", "passive"),
                "opsec": t.get("opsec", "passive"),
                "configured": bool(t.get("configured", True)),
                "inputs": t.get("accepts") or t.get("input_types") or t.get("inputs") or [],
                "description": str(t.get("description") or "")[:140],
            }
            for t in items
        ]
        return json.dumps({"tools_dir": str(tools_dir), "tools": compact}, ensure_ascii=False)

    if name == "osint_run":
        tool = str(args.get("tool") or "").strip()
        target = str(args.get("target") or "").strip()
        if not tool or not target:
            return "error: osint_run requires 'tool' and 'target'"
        if confirm and not await confirm(f"osint_run {tool} {target}"):
            return "denied by user"
        vault_dir = (root or Path.cwd()) / ".qwm" / "osint" / (case or "default") / "vault"
        timeout = int(args["timeout"]) if args.get("timeout") else None
        res = await run_plugin(tool, target, vault_dir=vault_dir, timeout=timeout, opsec=opsec_mode)
        return json.dumps(res, ensure_ascii=False)

    return f"error: unknown osint tool {name!r}"
