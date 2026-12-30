"""Documentation check for the Web/API pentest cycle (python -m qwm.doccheck).

Verifies required operator documentation markers in README, .env.example,
CHANGELOG, the example engagement brief (parsed with parse_brief) and the two
tracked domain skills. Prints one ``<file>: <token>`` line per missing item and
exits non-zero on failure.
"""

from __future__ import annotations

import argparse
import re
import tomllib
from pathlib import Path

from .engagement import EngagementError, parse_brief

README_TOKENS = (
    "rate_limit_rps",
    "max_requests",
    "allow_active",
    "2",
    "500",
    "false",
    "QWM_HTTP_TIMEOUT",
    "QWM_HTTP_MAX_BYTES",
    "qwm.evidence.v1",
    "qwm.findings.v1",
    "qwm.engagement-report.v1",
    ".qwm/engagements/",
    "python -m qwm.bench run",
    "baseline",
    "validate",
)
ENV_TOKENS = (
    "QWM_HTTP_TIMEOUT",
    "QWM_HTTP_MAX_BYTES",
    "QWM_BENCH_JUICESHOP_",
    "QWM_BENCH_DVWA_",
    "QWM_BENCH_CRAPI_",
)
CHANGELOG_TOKENS = (
    "rate_limit_rps",
    "max_requests",
    "allow_active",
    "http",
    "finding",
    "report",
    "bench",
)
EXAMPLE_BRIEF = "docs/engagement-brief.example.toml"
EXAMPLE_TOKENS = ("rate_limit_rps", "max_requests", "allow_active")
SKILLS = (
    ".agents/skills/engagement-policy/SKILL.md",
    ".agents/skills/pentest-engagement/SKILL.md",
)
SKILL_TOKENS = ("rate_limit_rps", "max_requests", "allow_active", "http", "finding", "report")
_VERSION_LINE_RE = re.compile(r"\n\d+\.\d+\.\d+\b")


def _read(root: Path, rel: str):
    try:
        return (root / rel).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _missing_tokens(root: Path, rel: str, tokens, items: list[str]) -> str | None:
    text = _read(root, rel)
    if text is None:
        items.append(f"{rel}: missing file")
        return None
    for token in tokens:
        if token not in text:
            items.append(f"{rel}: {token}")
    return text


def check_docs(root=None) -> list[str]:
    """Return one ``<file>: <token>`` item per missing documentation requirement."""
    base = Path(root or Path.cwd()).resolve()
    items: list[str] = []

    _missing_tokens(base, "README", README_TOKENS, items)
    _missing_tokens(base, ".env.example", ENV_TOKENS, items)

    changelog = _read(base, "CHANGELOG")
    if changelog is None:
        items.append("CHANGELOG: missing file")
    else:
        start = changelog.find("Unreleased")
        if start < 0:
            first_version = _VERSION_LINE_RE.search(changelog)
            start = first_version.start() + 1 if first_version else -1
        if start < 0:
            items.append("CHANGELOG: Unreleased")
        else:
            section = changelog[start:]
            match = _VERSION_LINE_RE.search(section)
            if match:
                section = section[:match.start()]
            for token in CHANGELOG_TOKENS:
                if token not in section:
                    items.append(f"CHANGELOG: {token}")

    example_text = _read(base, EXAMPLE_BRIEF)
    if example_text is None:
        items.append(f"{EXAMPLE_BRIEF}: missing file")
    else:
        for token in EXAMPLE_TOKENS:
            if token not in example_text:
                items.append(f"{EXAMPLE_BRIEF}: {token}")
        try:
            data = tomllib.loads(example_text)
            brief = parse_brief(data)
        except (tomllib.TOMLDecodeError, EngagementError) as exc:
            items.append(f"{EXAMPLE_BRIEF}: parse_brief ({exc})")
        else:
            if brief.rate_limit_rps != 2.0:
                items.append(f"{EXAMPLE_BRIEF}: rate_limit_rps=2.0")
            if brief.max_requests != 500:
                items.append(f"{EXAMPLE_BRIEF}: max_requests=500")
            if brief.allow_active is not False:
                items.append(f"{EXAMPLE_BRIEF}: allow_active=false")

    for rel in SKILLS:
        _missing_tokens(base, rel, SKILL_TOKENS, items)
    return items


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m qwm.doccheck")
    ap.add_argument("--root", default=".", help="repository root to check (default: current directory)")
    args = ap.parse_args(argv)
    missing = check_docs(args.root)
    if missing:
        for item in missing:
            print(item)
        return 1
    print("doccheck ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["check_docs", "main"]
