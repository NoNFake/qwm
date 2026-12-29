"""Short help guide for qwm plugin-based OSINT mode."""

from __future__ import annotations

from ..engagement import active as active_engagement
from .runner import list_tools, resolve_tools_dir


def format_osint_guide() -> str:
    tools_dir = resolve_tools_dir()
    names = [str(t.get("name")) for t in list_tools(tools_dir)]
    tool_line = ", ".join(names) if names else f"none found in {tools_dir}"
    brief = active_engagement()
    lines = [
        "qwm OSINT (thin plugin runner over osint-whiteboard/tools)",
        "",
        f"tools dir: {tools_dir} (override with OSINT_TOOLS_DIR)",
        f"plugins ({len(names)}): {tool_line}",
    ]
    if brief is not None:
        lines.append(f"engagement: {brief.scope_summary()} (enforced before every plugin run)")
    lines += [
        "",
        "commands:",
        "  /osint tools                list available plugins and BYOK status",
        "  /osint run <tool> <target>  run one plugin and print JSON result",
        "  /osint <target>             enter OSINT mode with target context",
        "  qwm --osint <tool>:<target> headless single-plugin run",
        "",
        "policy: an active engagement brief (or QWM_SCOPE for host targets) blocks out-of-scope",
        "targets and expired windows; plugin manifests may declare opsec and env_key/env_keys.",
        "a plugin receives only safe baseline env plus declared/compat keys, not QWM secrets.",
        "",
        "no auto-pivoting, no fake conflicts, no SERP email scraping.",
        "each plugin returns: {tool, status: found|not_found|unknown, confidence, evidence, pivots}.",
    ]
    return "\n".join(lines)
