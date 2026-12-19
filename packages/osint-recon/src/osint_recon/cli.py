"""CLI entrypoint for `osint-recon` supporting --json and clean ASCII terminal reporting."""

import argparse
import asyncio
import json
import sys
from collections.abc import Sequence

from .manifests import validate_builtin_manifests
from .models import ProbeResult, ProbeStatus
from .search.dorks import ALL_SOURCES, build_full_dorks
from .search.engine import search_dorks
from .transport import AsyncTransport, TransportConfig
from .vectors.email import scan_email
from .vectors.phone import scan_phone
from .vectors.username import scan_username

_STATUS_TAGS = {
    ProbeStatus.FOUND: "[FOUND]",
    ProbeStatus.NOT_FOUND: "[MISS]",
    ProbeStatus.RATE_LIMITED: "[429]",
    ProbeStatus.WAF_BLOCKED: "[WAF]",
    ProbeStatus.ERROR: "[ERR]",
}


def format_results_text(results: list[ProbeResult], *, show_misses: bool = False) -> str:
    """Format ProbeResult entries into clean ASCII terminal output (zero emojis)."""
    lines: list[str] = []
    counts = {st: sum(1 for r in results if r.status == st) for st in ProbeStatus}
    lines.append(
        f"Summary: total={len(results)} found={counts[ProbeStatus.FOUND]} "
        f"waf_blocked={counts[ProbeStatus.WAF_BLOCKED]} rate_limited={counts[ProbeStatus.RATE_LIMITED]} "
        f"errors={counts[ProbeStatus.ERROR]}"
    )
    for res in results:
        if res.status == ProbeStatus.NOT_FOUND and not show_misses:
            continue
        tag = _STATUS_TAGS.get(res.status, "[?]")
        url_part = f" -> {res.url}" if res.url else ""
        line = f"  {tag:7s} [{res.vector}:{res.platform}] {res.selector}{url_part}"
        if res.error:
            line += f" ({res.error})"
        lines.append(line)
        for k, v in res.extracted.items():
            if v in (None, "", [], {}):
                continue
            val_s = json.dumps(v, ensure_ascii=True) if isinstance(v, (dict, list)) else str(v)
            lines.append(f"      {k}: {val_s[:200]}")
    return "\n".join(lines)


def _add_common_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON array to stdout")
    p.add_argument("--all", action="store_true", dest="show_all", help="Show NOT_FOUND entries in text output")
    p.add_argument("--timeout", type=float, default=15.0, help="HTTP request timeout in seconds")
    p.add_argument("--concurrency", type=int, default=16, help="Max concurrent probes")
    p.add_argument("--delay", type=float, default=0.35, help="Per-host minimum delay in seconds")
    p.add_argument("--proxy", default=None, help="HTTP or SOCKS5 proxy URL (e.g. socks5h://127.0.0.1:9050)")
    p.add_argument("--backend", choices=["auto", "curl_cffi", "aiohttp", "httpx"], default="auto")
    p.add_argument("--render-js", action="store_true", help="Retry WAF/challenge responses with Playwright when installed")


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for osint-recon."""
    ap = argparse.ArgumentParser(
        prog="osint-recon",
        description="Unified async OSINT reconnaissance CLI across username, email, phone, and search vectors",
    )
    sub = ap.add_subparsers(dest="command", required=True)

    pu = sub.add_parser("username", help="Probe a username across declarative site manifests")
    pu.add_argument("target", help="Username or @handle")
    pu.add_argument("--tier", choices=["core", "all"], default="core", help="Manifest tier (core or all)")
    pu.add_argument("--platforms", nargs="*", help="Subset of platform names")
    pu.add_argument("--variants", action="store_true", help="Also scan generated handle permutations")
    pu.add_argument("--max-variants", type=int, default=6)
    _add_common_flags(pu)

    pe = sub.add_parser("email", help="Probe an email address (availability, 2-step login, recovery, Gravatar, PGP)")
    pe.add_argument("target", help="Email address")
    pe.add_argument("--platforms", nargs="*", help="Subset of email platform names")
    pe.add_argument("--dorks", action="store_true", help="Also run passive search dorks")
    _add_common_flags(pe)

    pp = sub.add_parser("phone", help="Decompose phone number via phonenumbers and probe messengers/dorks")
    pp.add_argument("target", help="Phone number (E.164 or national format)")
    pp.add_argument("--region", default=None, help="Default ISO-2 region hint (e.g. UA, US, DK)")
    pp.add_argument("--platforms", nargs="*", help="Subset of phone platform names")
    pp.add_argument("--no-dorks", action="store_true", help="Skip search engine phone-variant dorks")
    _add_common_flags(pp)

    pd = sub.add_parser("dork", help="Run migrated multi-backend OSINT dork queries")
    pd.add_argument("query", help="Name, handle, email, phone, or raw search query")
    pd.add_argument("--raw", action="store_true", help="Treat query as a raw search string instead of building dorks")
    pd.add_argument("--platforms", nargs="*", choices=ALL_SOURCES, help="Target source names")
    pd.add_argument("--max-results", type=int, default=10)
    pd.add_argument("--pages", type=int, default=1, help="Search result pages per backend")
    _add_common_flags(pd)

    pv = sub.add_parser("validate", help="Static lint of built-in site manifests")
    pv.add_argument("--json", action="store_true", dest="as_json")

    return ap


async def run_cli(argv: Sequence[str] | None = None, *, transport: AsyncTransport | None = None) -> tuple[int, str]:
    """Execute CLI asynchronously and return `(exit_code, rendered_stdout)`."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "validate":
        rep = validate_builtin_manifests()
        code = 0 if rep["ok"] else 1
        if args.as_json:
            return code, json.dumps(rep, indent=2, ensure_ascii=True)
        lines = [f"manifests: {rep['counts']}"]
        lines += [f"ERROR: {e}" for e in rep["errors"]]
        return code, "\n".join(lines)
    cfg = TransportConfig(
        timeout=args.timeout,
        concurrency=args.concurrency,
        per_host_delay=args.delay,
        proxy=args.proxy,
        backend=args.backend,
        render_js=args.render_js,
    )

    results: list[ProbeResult]
    if args.command == "username":
        results = await scan_username(
            args.target,
            tier=args.tier,
            platforms=args.platforms,
            include_variants=args.variants,
            max_variants=args.max_variants,
            transport=transport,
            config=cfg,
        )
    elif args.command == "email":
        results = await scan_email(
            args.target,
            platforms=args.platforms,
            include_dorks=args.dorks,
            transport=transport,
            config=cfg,
        )
    elif args.command == "phone":
        results = await scan_phone(
            args.target,
            default_region=args.region,
            platforms=args.platforms,
            include_dorks=not args.no_dorks,
            transport=transport,
            config=cfg,
        )
    elif args.command == "dork":
        if args.raw:
            queries: list = [args.query]
        else:
            plats = args.platforms or ["General Web", "Instagram", "Telegram", "Twitter/X", "Pastebin-style code shares"]
            queries = build_full_dorks(nicknames=[args.query], platforms=plats)
        results = await search_dorks(
            queries, transport=transport, max_results=args.max_results, pages=args.pages, config=cfg,
        )

    if args.as_json:
        return 0, json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=True)
    return 0, format_results_text(results, show_misses=args.show_all)


def main(argv: Sequence[str] | None = None) -> int:
    """Console script entrypoint."""
    code, out = asyncio.run(run_cli(argv))
    print(out)
    return code


if __name__ == "__main__":
    sys.exit(main())
