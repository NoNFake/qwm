"""Email discovery vector: availability, 2-step login, recovery lookup, Gravatar, Keybase, PGP, MX."""

import asyncio
import hashlib
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from ..manifests import execute_manifest_probe, load_manifests
from ..models import ProbeResult, ProbeStatus, SiteManifest
from ..search.dorks import build_email_dorks
from ..search.engine import search_dorks
from ..transport import AsyncTransport, TransportConfig


def _build_email_context(email: str) -> dict[str, str]:
    clean = email.strip().lower()
    local, _, domain = clean.partition("@")
    md5_hex = hashlib.md5(clean.encode("utf-8")).hexdigest()
    return {
        "email": clean,
        "email_quoted": quote(clean, safe=""),
        "email_local": quote(local, safe=""),
        "email_domain": domain,
        "email_md5": md5_hex,
    }


async def probe_email(
    email: str,
    manifest: SiteManifest,
    transport: AsyncTransport,
) -> ProbeResult:
    """Execute one non-intrusive email lookup probe without triggering outbound mail."""
    clean = email.strip().lower()
    if "@" not in clean or "." not in clean.split("@", 1)[1]:
        return ProbeResult(
            platform=manifest.platform,
            vector="email",
            selector=email,
            status=ProbeStatus.ERROR,
            error=f"invalid email address: {email!r}",
        )
    ctx = _build_email_context(clean)
    return await execute_manifest_probe(manifest, clean, ctx, transport)


async def scan_email(
    email: str,
    *,
    tier: Literal["core", "all"] = "core",
    platforms: list[str] | None = None,
    include_dorks: bool = False,
    manifest_path: Path | None = None,
    transport: AsyncTransport | None = None,
    config: TransportConfig | None = None,
) -> list[ProbeResult]:
    """Scan an email address across all configured passive and non-intrusive service probes."""
    clean = email.strip().lower()
    manifests = load_manifests("email", tier=tier, platforms=platforms, manifest_path=manifest_path)

    async def _run(active_transport: AsyncTransport) -> list[ProbeResult]:
        results: list[ProbeResult | None] = [None] * len(manifests)

        async def _job(slot: int, man: SiteManifest) -> None:
            results[slot] = await probe_email(clean, man, active_transport)

        async with asyncio.TaskGroup() as tg:
            for slot, man in enumerate(manifests):
                tg.create_task(_job(slot, man))
        out = [r for r in results if r is not None]
        if include_dorks:
            dorks = build_email_dorks(clean, platforms=["General Web", "GitHub", "Pastebin-style code shares"])
            out.extend(await search_dorks(dorks, transport=active_transport, max_results=10))
        return out

    if transport is not None:
        return await _run(transport)
    async with AsyncTransport(config=config) as owned:
        return await _run(owned)
