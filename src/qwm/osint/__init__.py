"""Minimal plugin-based OSINT interface backed by osint-whiteboard/tools."""

from __future__ import annotations

import re

from .runner import case_slug, list_tools, resolve_tools_dir, run_plugin

OPSEC_MODES = ("passive", "semi-passive", "active")
DEFAULT_MAX_HOPS = 2

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE_RE = re.compile(r"^\+?\d[\d\s().-]{6,}\d$")


def detect_target(raw: str) -> tuple[str, str, str, str]:
    """Return (kind, normalized_value, display_label, case_slug)."""
    val = (raw or "").strip()
    if val.startswith(("http://", "https://")):
        return "url", val, val, case_slug(val)
    if _EMAIL_RE.match(val):
        return "email", val.lower(), val.lower(), case_slug(val)
    if _PHONE_RE.match(val):
        return "phone", val, val, case_slug(val)
    if "." in val and " " not in val and not val.startswith("@"):
        return "domain", val.lower(), val.lower(), case_slug(val)
    handle = val.lstrip("@")
    return "username", handle.lower(), f"@{handle}", case_slug(handle)


__all__ = [
    "DEFAULT_MAX_HOPS",
    "OPSEC_MODES",
    "case_slug",
    "detect_target",
    "list_tools",
    "resolve_tools_dir",
    "run_plugin",
]
