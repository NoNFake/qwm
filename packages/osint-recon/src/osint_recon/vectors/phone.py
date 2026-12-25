"""Phone discovery vector: phonenumbers decomposition, messenger/lookup probes, and variant dorks."""

import asyncio
import contextlib
import os
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

import phonenumbers
from phonenumbers import PhoneNumberFormat, PhoneNumberType, carrier, geocoder, timezone

from ..manifests import execute_manifest_probe, load_manifests
from ..models import PhoneInfo, ProbeResult, ProbeStatus, SiteManifest
from ..search.dorks import build_phone_variant_dorks
from ..search.engine import search_dorks
from ..transport import AsyncTransport, TransportConfig

_LINE_TYPE_LABELS: dict[int, str] = {
    PhoneNumberType.FIXED_LINE: "fixed_line",
    PhoneNumberType.MOBILE: "mobile",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed_line_or_mobile",
    PhoneNumberType.TOLL_FREE: "toll_free",
    PhoneNumberType.PREMIUM_RATE: "premium_rate",
    PhoneNumberType.SHARED_COST: "shared_cost",
    PhoneNumberType.VOIP: "voip",
    PhoneNumberType.PERSONAL_NUMBER: "personal_number",
    PhoneNumberType.PAGER: "pager",
    PhoneNumberType.UAN: "uan",
    PhoneNumberType.VOICEMAIL: "voicemail",
}


def parse_phone(raw: str, default_region: str | None = None) -> PhoneInfo:
    """Parse and decompose a phone number using `phonenumbers` into E.164, components, carrier, region, and variants."""
    cleaned = raw.strip()
    region_hint = default_region.upper() if default_region else None
    try:
        num = phonenumbers.parse(cleaned, region_hint)
    except phonenumbers.NumberParseException:
        digits = "".join(ch for ch in cleaned if ch.isdigit())
        pivot_urls = (
            {"telegram": f"https://t.me/+{digits}", "whatsapp": f"https://wa.me/{digits}"} if digits else {}
        )
        return PhoneInfo(
            raw=raw,
            e164=f"+{digits}" if digits else cleaned,
            country_code="",
            national_number=digits,
            digits=digits,
            region_code="",
            country="",
            carrier="",
            line_type="unknown",
            timezones=[],
            variants=[v for v in dict.fromkeys([cleaned, digits]) if v],
            pivot_urls=pivot_urls,
            valid=False,
        )

    valid = phonenumbers.is_possible_number(num) and phonenumbers.is_valid_number(num)
    e164 = phonenumbers.format_number(num, PhoneNumberFormat.E164)
    intl = phonenumbers.format_number(num, PhoneNumberFormat.INTERNATIONAL)
    nat_fmt = phonenumbers.format_number(num, PhoneNumberFormat.NATIONAL)
    cc = str(num.country_code or "")
    nsn = phonenumbers.national_significant_number(num)
    digits = e164.lstrip("+")
    reg = phonenumbers.region_code_for_number(num) or ""
    country_name = geocoder.country_name_for_number(num, "en") or ""
    loc_desc = geocoder.description_for_number(num, "en") or country_name
    carrier_name = carrier.name_for_number(num, "en") or ""
    ntype = _LINE_TYPE_LABELS.get(phonenumbers.number_type(num), "unknown")
    tzs = list(timezone.time_zones_for_number(num) or ())

    variants = list(
        dict.fromkeys(
            v
            for v in (
                e164,
                intl,
                nat_fmt,
                nat_fmt.replace(" ", "-"),
                digits,
                f"{cc}{nsn}" if cc and nsn else "",
                nsn,
            )
            if v
        )
    )

    pivot_urls = {"telegram": f"https://t.me/+{digits}", "whatsapp": f"https://wa.me/{digits}"} if digits else {}

    return PhoneInfo(
        raw=raw,
        e164=e164,
        country_code=cc,
        national_number=nsn,
        digits=digits,
        region_code=reg,
        country=loc_desc or country_name,
        carrier=carrier_name,
        line_type=ntype,
        timezones=tzs,
        variants=variants,
        pivot_urls=pivot_urls,
        valid=valid,
    )


async def probe_phone(
    phone: str | PhoneInfo,
    manifest: SiteManifest,
    transport: AsyncTransport,
    *,
    default_region: str | None = None,
) -> ProbeResult:
    """Execute one declarative phone lookup or messenger check."""
    info = phone if isinstance(phone, PhoneInfo) else parse_phone(phone, default_region=default_region)
    if not info.digits:
        return ProbeResult(
            platform=manifest.platform,
            vector="phone",
            selector=info.raw,
            status=ProbeStatus.ERROR,
            error=f"invalid phone number: {info.raw!r}",
        )
    ctx = {
        "e164": info.e164,
        "e164_quoted": quote(info.e164, safe=""),
        "country_code": info.country_code,
        "national_number": info.national_number,
        "digits": info.digits,
        "region_code": info.region_code,
    }
    return await execute_manifest_probe(manifest, info.e164, ctx, transport)


async def scan_phone(
    phone: str,
    *,
    default_region: str | None = None,
    tier: Literal["core", "all"] = "core",
    platforms: list[str] | None = None,
    include_dorks: bool = True,
    manifest_path: Path | None = None,
    transport: AsyncTransport | None = None,
    config: TransportConfig | None = None,
) -> list[ProbeResult]:
    """Decompose phone via `phonenumbers`, probe messenger/lookup endpoints, and run variant dorks."""
    info = parse_phone(phone, default_region=default_region)
    meta_result = ProbeResult(
        platform="phonenumbers",
        vector="phone",
        selector=info.e164,
        status=ProbeStatus.FOUND if info.valid else ProbeStatus.ERROR,
        extracted={
            "valid": info.valid,
            "e164": info.e164,
            "country_code": info.country_code,
            "national_number": info.national_number,
            "digits": info.digits,
            "region": info.region_code,
            "country": info.country,
            "carrier": info.carrier,
            "line_type": info.line_type,
            "timezone": info.timezones[0] if info.timezones else "",
            "timezones": info.timezones,
            "variants": info.variants,
            "pivot_urls": info.pivot_urls,
            "passive_previews": {
                k: {"url": u, "status": "lead_unverified"}
                for k, u in info.pivot_urls.items()
            },
        },
        error=None if info.valid else f"invalid or unparseable phone number: {phone!r}",
    )
    if not info.digits:
        return [meta_result]

    manifests = load_manifests("phone", tier=tier, platforms=platforms, manifest_path=manifest_path)

    async def _run(active_transport: AsyncTransport) -> list[ProbeResult]:
        probe_out: list[ProbeResult | None] = [None] * len(manifests)

        async def _job(slot: int, man: SiteManifest) -> None:
            probe_out[slot] = await probe_phone(info, man, active_transport)

        async with asyncio.TaskGroup() as tg:
            for slot, man in enumerate(manifests):
                tg.create_task(_job(slot, man))

        results: list[ProbeResult] = [meta_result, *(r for r in probe_out if r is not None)]
        if include_dorks:
            dorks = build_phone_variant_dorks(info.variants)
            results.extend(await search_dorks(dorks, transport=active_transport, max_results=10))
        return results

    if transport is not None:
        return await _run(transport)
    async with AsyncTransport(config=config) as owned:
        return await _run(owned)


async def resolve_telegram_contact(phone_e164: str) -> dict[str, Any] | None:
    """Optionally resolve a phone number via Telethon contact-import when TG_API_ID and TG_API_HASH are set."""
    api_id_s = os.environ.get("TG_API_ID", "").strip()
    api_hash = os.environ.get("TG_API_HASH", "").strip()
    if not api_id_s or not api_hash:
        return None
    try:
        api_id = int(api_id_s)
        from telethon import TelegramClient, functions, types
    except (ValueError, ImportError):
        return None

    session_path = os.environ.get("TG_SESSION_PATH", str(Path.home() / ".config" / "qwm" / "tg_osint"))
    client = TelegramClient(session_path, api_id, api_hash)
    imported_users: list[Any] = []
    try:
        await client.connect()
        if not await client.is_user_authorized():
            return None
        contact = types.InputPhoneContact(client_id=0, phone=phone_e164, first_name="osint", last_name="tmp")
        res = await client(functions.contacts.ImportContactsRequest([contact]))
        imported_users = list(getattr(res, "users", None) or [])
        if not imported_users:
            return None
        u = imported_users[0]
        return {
            "user_id": getattr(u, "id", None),
            "username": getattr(u, "username", None) or "",
            "first_name": getattr(u, "first_name", None) or "",
            "last_name": getattr(u, "last_name", None) or "",
            "has_photo": getattr(u, "photo", None) is not None,
        }
    except Exception:  # noqa: BLE001 - optional telethon network/auth failure
        return None
    finally:
        if imported_users:
            with contextlib.suppress(Exception):
                await client(functions.contacts.DeleteContactsRequest(id=[imported_users[0]]))
        with contextlib.suppress(Exception):
            await client.disconnect()
