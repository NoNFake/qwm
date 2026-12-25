"""Two-wave deterministic OSINT/SOCMINT investigation pipeline."""

from __future__ import annotations

import asyncio
import contextlib
import io
import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from .connectors import (
    query_hudsonrock_username,
    query_intelx,
    query_opencorporates,
    query_passive_dns,
    search_reddit_json,
)
from .extractors import HtmlDocument
from .filters import (
    CORP_NOISE_EMAIL_DOMAINS as _CORP_NOISE_EMAIL_DOMAINS,
)
from .filters import (
    PLACEHOLDER_AVATAR_TOKENS as _PLACEHOLDER_AVATAR_TOKENS,
)
from .filters import (
    RESERVED_ROUTE_HANDLES as _RESERVED_ROUTE_HANDLES,
)
from .filters import (
    ROLE_EMAIL_LOCAL_PREFIXES as _ROLE_EMAIL_LOCAL_PREFIXES,
)
from .filters import (
    SOCIAL_OR_BIO_HOSTS as _SOCIAL_OR_BIO_HOSTS,
)
from .filters import (
    is_junk_url,
    is_valid_pivot_url,
)
from .models import DorkQuery, ProbeResult, ProbeStatus
from .search.dorks import build_document_dorks, build_telegram_post_dorks, build_web_dorks
from .search.engine import detect_input_type, search_dorks
from .transport import AsyncTransport
from .vectors.email import scan_email
from .vectors.phone import parse_phone, resolve_telegram_contact, scan_phone
from .vectors.username import generate_handle_variants, scan_username

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")
_PHONE_RE = re.compile(r"\+\d[\d\s().-]{6,18}\d")
_MENTION_RE = re.compile(r"(?<![\w.])@([A-Za-z0-9_]{3,32})\b")
_HIGH_SIGNAL_PLATFORMS: list[str] = [
    "instagram", "threads", "telegram", "tiktok", "x", "vk",
    "github", "pinterest", "spotify", "linktree", "taplink", "beacons",
]
_EXPLICIT_PLATFORM_HANDLE_RE = re.compile(
    r"\b(?:instagram|threads|telegram|tg|x|twitter|tiktok|github|gitlab|vk|youtube|linkedin)\s*:\s*@?([A-Za-z0-9_.-]{3,39})",
    re.IGNORECASE,
)


def is_dummy_phone(raw_or_norm: str) -> bool:
    """Return True for synthetic control/test phone numbers (+380000000000, repeated digits)."""
    digits = re.sub(r"\D+", "", raw_or_norm or "")
    if len(digits) < 7 or "0000000" in digits or len(set(digits[-7:])) == 1:
        return True
    return len(set(digits[3:])) <= 1 if len(digits) >= 9 else False


def compute_dhash(raw: bytes) -> str:
    """Compute a 64-bit perceptual difference hash (dHash) from image bytes using Pillow."""
    try:
        from PIL import Image
    except ImportError:
        return ""
    try:
        with Image.open(io.BytesIO(raw)) as img:
            if img.mode == "P":
                img = img.convert("RGBA")
            gray = img.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
            px = list(gray.getdata())
        bits = 0
        for row in range(8):
            base = row * 9
            for col in range(8):
                bits = (bits << 1) | (1 if px[base + col] > px[base + col + 1] else 0)
        return f"dhash:{bits:016x}"
    except (OSError, ValueError):
        return ""


def dhash_distance(h1: str, h2: str) -> int | None:
    if not (h1.startswith("dhash:") and h2.startswith("dhash:")):
        return None
    try:
        return (int(h1.split(":", 1)[1], 16) ^ int(h2.split(":", 1)[1], 16)).bit_count()
    except ValueError:
        return None


def is_flat_dhash(dhash_hex: str) -> bool:
    """Return True when a 64-bit dHash is near-constant / solid color (e.g. 0x0000..., 0xffff..., 8080808000808080)."""
    raw = (dhash_hex or "").strip().lower()
    if raw.startswith("dhash:"):
        raw = raw.split(":", 1)[1]
    if not raw:
        return False
    try:
        val = int(raw, 16)
        b = bytes.fromhex(raw.zfill(16)) if len(raw) <= 16 else b""
    except ValueError:
        return False
    pc = val.bit_count()
    if pc <= 2 or pc >= 62:
        return True
    return len(b) == 8 and (all(x in (0x00, 0x80) for x in b) or all(x in (0x00, 0x01) for x in b))


def is_placeholder_avatar(url: str) -> bool:
    low = (url or "").lower()
    return any(tok in low for tok in _PLACEHOLDER_AVATAR_TOKENS)


def _clean_emails(blob: str) -> list[str]:
    return sorted(
        {
            em
            for m in _EMAIL_RE.findall(blob)
            if (em := m.lower()).rsplit("@", 1)[-1] not in _CORP_NOISE_EMAIL_DOMAINS
            and em.split("@", 1)[0] not in _ROLE_EMAIL_LOCAL_PREFIXES
        }
    )


def _clean_phones(blob: str) -> list[str]:
    out: set[str] = set()
    for m in _PHONE_RE.findall(blob):
        info = parse_phone(m)
        if info.valid and not is_dummy_phone(info.e164):
            out.add(info.e164)
    return sorted(out)


def _extract_seeds(target: str, brief: str, *, max_variants: int = 8) -> dict[str, Any]:
    clean = target.strip().lstrip("@")
    kind = detect_input_type(clean)
    is_phone = kind == "phone"
    handles: list[str] = []
    explicit_handles = [
        m.strip().lstrip("@").lower()
        for m in _EXPLICIT_PLATFORM_HANDLE_RE.findall(brief)
        if m.strip().lstrip("@").lower() not in _RESERVED_ROUTE_HANDLES
    ]
    if kind == "username" and "/" not in clean and " " not in clean:
        handles = list(
            dict.fromkeys([clean.lower(), *explicit_handles, *generate_handle_variants(clean, max_variants=max_variants)])
        )[:max_variants]
    elif explicit_handles:
        handles = list(dict.fromkeys(explicit_handles))[:max_variants]
    combined = f"{target}\n{brief}"
    emails = _clean_emails(combined)
    phones = _clean_phones(combined)
    if is_phone:
        info = parse_phone(clean)
        if info.digits and not is_dummy_phone(info.e164):
            phones = sorted({*phones, info.e164})
    tokens = [
        t for t in re.findall(r"[A-Za-zА-Яа-яІіЇїЄєҐґ0-9-]{3,}", brief)
        if t.lower() not in {"the", "and", "from", "lives", "live", "probably", "maybe", "currently", "originally"}
    ]
    names = [t for t in tokens if t[0].isupper()][:4]
    locations = list(dict.fromkeys(tokens))[:6]
    return {
        "handles": handles,
        "emails": emails,
        "phones": phones,
        "names": names,
        "locations": locations,
    }


def _compute_search_status(dorks: list[ProbeResult]) -> str:
    if not dorks:
        return "no_dorks"
    total = len(dorks)
    with_hits = 0
    empty = 0
    failed = 0
    sources: set[str] = set()
    api_used: set[str] = set()
    api_blocked = False
    rate_limited = 0
    for dr in dorks:
        hits = (dr.extracted or {}).get("hits") or []
        err_s = str(dr.error or "")
        if "searxng_blocked" in err_s:
            api_blocked = True
        if err_s.startswith("api_ok:"):
            api_used.add(err_s.split(":", 1)[1].strip())
        if dr.status in (ProbeStatus.RATE_LIMITED, ProbeStatus.WAF_BLOCKED):
            rate_limited += 1
            failed += 1
        elif dr.status == ProbeStatus.ERROR:
            failed += 1
        elif hits:
            with_hits += 1
            for h in hits:
                if isinstance(h, dict) and h.get("source"):
                    sources.add(str(h["source"]))
        else:
            empty += 1
    detail = f"({with_hits}/{total} hits, {empty} empty, {failed} failed)"
    prefix = "searxng_blocked -> " if api_blocked else ""
    for api_src in ("serper", "brave", "searxng"):
        if api_src in sources or api_src in api_used:
            return f"{prefix}{api_src}_ok {detail}"
    if sources:
        return f"{prefix}html_fallback_ok {detail}"
    if rate_limited:
        return f"{prefix}html_fallback_rate_limited {detail}"
    return f"{prefix}html_fallback_empty {detail}"


def _build_dorks(seeds: dict[str, Any]) -> list[DorkQuery]:
    """Build exact quoted web-wide, platform, phone, Name+Geo, document, and Telegram dorks."""
    out = build_web_dorks(
        handles=seeds.get("handles"),
        names=seeds.get("names"),
        phones=seeds.get("phones"),
        locations=seeds.get("locations"),
    )
    for em in seeds["emails"][:2]:
        out.append(DorkQuery.from_query("email", f'"{em}"'))
    doc_sels = [*(seeds["handles"][:3]), *(seeds["names"][:2]), *(seeds["emails"][:2]), *(seeds["phones"][:2])]
    out.extend(build_document_dorks(doc_sels))
    out.extend(build_telegram_post_dorks(seeds["handles"][:4] or doc_sels))
    return out


def _is_social_or_bio_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower().removeprefix("www.")
    return any(host == dom or host.endswith(f".{dom}") for dom in _SOCIAL_OR_BIO_HOSTS)


def _host_blocked(url: str, opsec: str, scope: str, target: str) -> bool:
    """Block non-public URLs and (outside active mode) direct contact with target/scope hosts."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.scheme not in ("http", "https") or not host or host in ("localhost", "0.0.0.0"):
        return True
    with contextlib.suppress(ValueError):
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            return True
    if opsec == "active":
        return False
    pats = re.findall(r"(?:\*\.)?(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+", f"{scope} {target}".lower())
    return any(host == p.lstrip("*.") or host.endswith(f".{p.lstrip('*.')}") for p in pats)


async def investigate_case(
    target: str,
    *,
    brief: str = "",
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = 2,
    transport: AsyncTransport | None = None,
    max_variants: int = 8,
    max_dork_results: int = 10,
    tier: str = "core",
    extended: bool = False,
    render_js: bool = False,
    tg_resolver=None,
    progress=None,
) -> dict[str, Any]:
    """Run deterministic 2-wave OSINT/SOCMINT recon with compact batched dorks and public-only auto-pivots."""
    eff_tier = "extended" if (extended or tier == "extended") else "core"
    def _emit(msg: str) -> None:
        if progress is not None:
            progress(msg)

    owns_t = transport is None
    t = transport or AsyncTransport()
    seeds = _extract_seeds(target, brief, max_variants=max_variants)
    handles: list[str] = seeds["handles"]

    username_runs: list[list[ProbeResult]] = []
    dork_runs: list[list[ProbeResult]] = []
    phone_runs: list[list[ProbeResult]] = []
    email_runs: list[list[ProbeResult]] = []
    fetched_pages: list[dict[str, Any]] = []
    screenshots: list[dict[str, Any]] = []
    avatars: list[dict[str, str]] = []

    try:
        # --- Wave 1: Seed Sweep ---
        dork_queries = _build_dorks(seeds)
        _emit(
            f"wave 1: scanning {len(handles[:4])} handles ({', '.join(handles[:4]) or '-'}), "
            f"{len(dork_queries)} dorks, {len(seeds['phones'][:3])} phones, {len(seeds['emails'][:3])} emails..."
        )
        async with asyncio.TaskGroup() as tg:
            u_tasks = [
                tg.create_task(
                    scan_username(h, tier=eff_tier if i < 2 else "core", include_variants=False, transport=t, progress=progress)
                )
                for i, h in enumerate(handles[:4])
            ]
            d_task = tg.create_task(search_dorks(dork_queries, max_results=max_dork_results, transport=t)) if dork_queries else None
            p_tasks = [tg.create_task(scan_phone(p, transport=t, include_dorks=False)) for p in seeds["phones"][:3]]
            e_tasks = [tg.create_task(scan_email(e, transport=t)) for e in seeds["emails"][:3]]
            _tg_fn = tg_resolver or resolve_telegram_contact
            tg_tasks = [tg.create_task(_tg_fn(p)) for p in seeds["phones"][:2]]
            reddit_task = tg.create_task(search_reddit_json(target.strip().lstrip("@"), t))
            hr_task = tg.create_task(query_hudsonrock_username(handles[0] if handles else target.strip().lstrip("@"), t))
            intelx_task = tg.create_task(query_intelx(target.strip().lstrip("@"), t))
            oc_task = tg.create_task(query_opencorporates(" ".join(seeds["names"]) or target.strip(), t))
            pdns_task = tg.create_task(query_passive_dns(target.strip(), t)) if "." in target and "@" not in target else None

        username_runs = [ut.result() for ut in u_tasks]
        if d_task is not None:
            dork_runs.append(d_task.result())
        phone_runs = [pt.result() for pt in p_tasks]
        email_runs = [et.result() for et in e_tasks]
        tg_contacts = [r for r in (tt.result() for tt in tg_tasks) if r]
        reddit_hits = reddit_task.result()
        hr_res = hr_task.result()
        connectors = {
            "hudsonrock": hr_res,
            "intelx": intelx_task.result(),
            "opencorporates": oc_task.result(),
            "passive_dns": pdns_task.result() if pdns_task is not None else {"platform": "passive_dns", "status": "skipped_no_key", "records": []},
        }

        found_profiles = [pr for run in username_runs for pr in run if pr.status == ProbeStatus.FOUND]
        dork_results = [pr for run in dork_runs for pr in run]
        search_backend_status = _compute_search_status(dork_results)
        _emit(
            f"wave 1 done: {len(found_profiles)} profiles, search={search_backend_status}, "
            f"reddit={len(reddit_hits)}, phones={len(seeds['phones'][:3])}, tg_contacts={len(tg_contacts)}"
        )

        # --- Wave 2: Deterministic Auto-Pivot ---
        wave2_urls: list[str] = []
        seen_urls: set[str] = {pr.url.rstrip("/").lower() for pr in found_profiles if pr.url}
        discovered_emails: set[str] = set(seeds["emails"])
        discovered_emails.update(str(e).lower() for e in (hr_res.get("emails") or []) if "@" in str(e))
        discovered_phones: set[str] = set(seeds["phones"])
        discovered_handles: set[str] = set()

        # Keep explicit brief platform:handle pairs as tracked LEAD profiles even on login walls.
        found_keys = {(pr.platform.lower(), pr.selector.lstrip("@").lower()) for pr in found_profiles}
        _explicit_url_tpl = {
            "instagram": "https://www.instagram.com/{h}/",
            "threads": "https://www.threads.net/@{h}",
            "telegram": "https://t.me/{h}",
            "tg": "https://t.me/{h}",
            "x": "https://x.com/{h}",
            "twitter": "https://x.com/{h}",
            "tiktok": "https://www.tiktok.com/@{h}",
            "github": "https://github.com/{h}",
            "gitlab": "https://gitlab.com/{h}",
            "vk": "https://vk.com/{h}",
        }
        for m_plat, m_handle in re.findall(
            r"\b(instagram|threads|telegram|tg|x|twitter|tiktok|github|gitlab|vk)\s*:\s*@?([A-Za-z0-9_.-]{3,39})",
            brief,
            flags=re.IGNORECASE,
        ):
            pl = m_plat.lower()
            hl = m_handle.lower()
            norm_pl = "telegram" if pl == "tg" else ("x" if pl == "twitter" else pl)
            if hl not in _RESERVED_ROUTE_HANDLES and (norm_pl, hl) not in found_keys and norm_pl in _explicit_url_tpl:
                found_keys.add((norm_pl, hl))
                found_profiles.append(
                    ProbeResult(
                        platform=norm_pl,
                        vector="username",
                        selector=hl,
                        status=ProbeStatus.FOUND,
                        url=_explicit_url_tpl[norm_pl].format(h=hl),
                        extracted={"source": "operator_brief", "display_name": f"@{hl} ({norm_pl}, brief lead)"},
                    )
                )

        for pr in found_profiles:
            ex = pr.extracted or {}
            blob = " ".join(str(ex.get(k) or "") for k in ("display_name", "bio", "next_bio", "location"))
            discovered_emails.update(_clean_emails(blob))
            discovered_phones.update(_clean_phones(blob))
            for m in _MENTION_RE.findall(blob):
                mh = m.lower()
                if mh not in _RESERVED_ROUTE_HANDLES and mh not in handles:
                    discovered_handles.add(mh)
            for lk_key in ("links", "blog", "website_url"):
                val = ex.get(lk_key)
                urls_here = val if isinstance(val, list) else ([val] if isinstance(val, str) else [])
                for u in urls_here:
                    su = str(u).strip()
                    if (
                        (not is_junk_url(su) if lk_key in ("blog", "website_url") else is_valid_pivot_url(su))
                        and su.rstrip("/").lower() not in seen_urls
                    ):
                        src_host = (urlsplit(pr.url).hostname or "").lower().removeprefix("www.")
                        src_stem = src_host.split(".", 1)[0]
                        dst_path = (urlsplit(su).path or "").strip("/").split("/", 1)[0].lstrip("@").lower()
                        if src_stem and len(src_stem) >= 4 and dst_path == src_stem:
                            continue
                        seen_urls.add(su.rstrip("/").lower())
                        wave2_urls.append(su)

        for dr in dork_results:
            for hit in (dr.extracted or {}).get("hits") or []:
                if not isinstance(hit, dict):
                    continue
                snippet_blob = f"{hit.get('title') or ''} {hit.get('snippet') or ''}"
                discovered_emails.update(_clean_emails(snippet_blob))
                discovered_phones.update(_clean_phones(snippet_blob))
                for m in _MENTION_RE.findall(snippet_blob):
                    mh = m.lower()
                    if mh not in _RESERVED_ROUTE_HANDLES and mh not in handles:
                        discovered_handles.add(mh)
                hu = str(hit.get("url") or "").strip()
                if hu.startswith(("http://", "https://")) and _is_social_or_bio_url(hu) and hu.rstrip("/").lower() not in seen_urls:
                    seen_urls.add(hu.rstrip("/").lower())
                    wave2_urls.append(hu)

        avatar_urls: list[tuple[str, str, str]] = []
        seen_av: set[str] = set()
        for pr in found_profiles:
            av = str((pr.extracted or {}).get("avatar_url") or "").strip()
            if av.startswith(("http://", "https://")) and av not in seen_av and not is_placeholder_avatar(av):
                seen_av.add(av)
                avatar_urls.append((pr.platform, pr.selector, av))

        for tgc in tg_contacts:
            tg_un = str(tgc.get("username") or "").strip().lstrip("@")
            tg_av = str(tgc.get("avatar_url") or "").strip()
            tg_dn = " ".join(p for p in (str(tgc.get("first_name") or "").strip(), str(tgc.get("last_name") or "").strip()) if p)
            for run in phone_runs:
                for pr in run:
                    if pr.platform == "phonenumbers":
                        pr.extracted = dict(pr.extracted or {})
                        if tg_un:
                            pr.extracted["telegram_username"] = tg_un
                        if tgc.get("user_id"):
                            pr.extracted["telegram_user_id"] = tgc["user_id"]
                        if tg_dn:
                            pr.extracted["telegram_display_name"] = tg_dn
                        if tg_av:
                            pr.extracted["telegram_avatar_url"] = tg_av
            if tg_un:
                discovered_handles.add(tg_un.lower())
                tg_u = f"https://t.me/{tg_un}"
                if tg_u.lower() not in seen_urls:
                    seen_urls.add(tg_u.lower())
                    wave2_urls.append(tg_u)
            if tg_av.startswith(("http://", "https://")) and tg_av not in seen_av and not is_placeholder_avatar(tg_av):
                seen_av.add(tg_av)
                avatar_urls.append(("telegram", tg_un or str(tgc.get("user_id") or "tg"), tg_av))

        if max_hops >= 2:
            w2_total = len(wave2_urls[:10]) + len(avatar_urls[:12])
            w2_done = 0

            async def _fetch_page_w2(u: str) -> None:
                nonlocal w2_done
                if _host_blocked(u, opsec, scope, target):
                    w2_done += 1
                    return
                with contextlib.suppress(Exception):
                    resp = await t.request("GET", u)
                    if resp.status_code == 200 and resp.text:
                        doc = HtmlDocument.parse(resp.text, max_chars=3000)
                        blob = f"{doc.title}\n{doc.visible_text[:3000]}"
                        discovered_emails.update(_clean_emails(blob))
                        discovered_phones.update(_clean_phones(blob))
                        for m in _MENTION_RE.findall(blob):
                            mh = m.lower()
                            if mh not in _RESERVED_ROUTE_HANDLES and mh not in handles:
                                discovered_handles.add(mh)
                        fetched_pages.append(
                            {
                                "url": u,
                                "title": doc.title,
                                "text": doc.visible_text[:2000],
                                "links": doc.links[:15],
                            }
                        )
                w2_done += 1
                _emit(f"wave 2: {w2_done}/{w2_total} · {urlsplit(u).hostname or u}")
                _spa_hosts = ("dot.cards", "linktr.ee", "taplink.cc", "beacons.ai", "instagram.com", "threads.net", "threads.com", "tiktok.com")
                u_host = (urlsplit(u).hostname or "").lower().removeprefix("www.")
                last_fp = fetched_pages[-1] if (fetched_pages and fetched_pages[-1].get("url") == u) else None
                needs_spa_render = (
                    opsec != "strict_offline"
                    and any(u_host == sh or u_host.endswith(f".{sh}") for sh in _spa_hosts)
                    and (not last_fp or (not last_fp.get("links") and len(str(last_fp.get("text") or "")) < 120))
                )
                if render_js or needs_spa_render:
                    with contextlib.suppress(Exception):
                        from playwright.async_api import async_playwright

                        async with async_playwright() as pw:
                            browser = await pw.chromium.launch(headless=True)
                            try:
                                ctx = await browser.new_context()
                                page = await ctx.new_page()
                                await page.goto(u, wait_until="domcontentloaded", timeout=15000)
                                html_r = await page.content()
                                if html_r:
                                    doc_r = HtmlDocument.parse(html_r, max_chars=3000)
                                    blob_r = f"{doc_r.title}\n{doc_r.visible_text[:3000]}"
                                    discovered_emails.update(_clean_emails(blob_r))
                                    discovered_phones.update(_clean_phones(blob_r))
                                    for m in _MENTION_RE.findall(blob_r):
                                        mh = m.lower()
                                        if mh not in _RESERVED_ROUTE_HANDLES and mh not in handles:
                                            discovered_handles.add(mh)
                                    if last_fp:
                                        last_fp["title"] = doc_r.title or last_fp["title"]
                                        last_fp["text"] = doc_r.visible_text[:2000]
                                        last_fp["links"] = doc_r.links[:15]
                                    else:
                                        fetched_pages.append({"url": u, "title": doc_r.title, "text": doc_r.visible_text[:2000], "links": doc_r.links[:15]})
                                if render_js:
                                    shot = await page.screenshot(full_page=True)
                                    screenshots.append({"url": u, "png_bytes": shot})
                            finally:
                                await browser.close()

            async def _fetch_av(plat: str, sel: str, av_url: str) -> None:
                nonlocal w2_done
                if _host_blocked(av_url, opsec, scope, target):
                    w2_done += 1
                    return
                with contextlib.suppress(Exception):
                    parsed_av = urlsplit(av_url)
                    referer = f"{parsed_av.scheme}://{parsed_av.netloc}/" if parsed_av.scheme and parsed_av.netloc else ""
                    hdrs = {
                        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
                    }
                    if referer:
                        hdrs["Referer"] = referer
                    resp = await t.request("GET", av_url, headers=hdrs)
                    if resp.status_code == 200 and resp.content and (dh := compute_dhash(resp.content)):
                        avatars.append({"platform": plat, "selector": sel, "url": av_url, "dhash": dh})
                w2_done += 1
                _emit(f"wave 2: {w2_done}/{w2_total} · avatar {plat}")

            new_emails = sorted(discovered_emails - set(seeds["emails"]))[:2]
            new_phones = sorted(discovered_phones - set(seeds["phones"]))[:2]
            _emit(
                f"wave 2: fetching {len(wave2_urls[:10])} bio/social URLs, {len(avatar_urls[:12])} avatars, "
                f"{len(new_emails)} new emails, {len(new_phones)} new phones..."
            )

            async with asyncio.TaskGroup() as w2_tg:
                for u in wave2_urls[:10]:
                    w2_tg.create_task(_fetch_page_w2(u))
                for plat, sel, av_url in avatar_urls[:12]:
                    w2_tg.create_task(_fetch_av(plat, sel, av_url))
                w2_e = [w2_tg.create_task(scan_email(e, transport=t)) for e in new_emails]
                w2_p = [w2_tg.create_task(scan_phone(p, transport=t, include_dorks=False)) for p in new_phones]

            email_runs.extend(t_.result() for t_ in w2_e)
            phone_runs.extend(t_.result() for t_ in w2_p)

        # --- Wave 3: Recursive @tag Handle Pivot ---
        pivot_handles: list[str] = []
        pivot_profiles: list[ProbeResult] = []
        if max_hops >= 2:
            scanned_low = {h.lower() for h in handles[:4]}
            pivot_handles = [
                h for h in sorted(discovered_handles - scanned_low)
                if h not in _RESERVED_ROUTE_HANDLES and len(h) >= 3
            ][:5]
            if pivot_handles:
                _emit(f"wave 3: recursive pivot on {len(pivot_handles)} handles ({', '.join(pivot_handles)})...")
                piv_dorks: list[DorkQuery] = []
                for nh in pivot_handles:
                    piv_dorks.append(DorkQuery.from_query("pivot_handle", f'"{nh}"'))
                    if seeds["locations"] or seeds["names"]:
                        kw = " OR ".join(f'"{k}"' for k in (seeds["names"][:1] + seeds["locations"][:2]))
                        piv_dorks.append(DorkQuery.from_query("pivot_ctx", f'"{nh}" ({kw})'))
                async with asyncio.TaskGroup() as w3_tg:
                    piv_u_tasks = [
                        w3_tg.create_task(
                            scan_username(
                                nh, tier="core", platforms=_HIGH_SIGNAL_PLATFORMS,
                                include_variants=False, transport=t, progress=progress,
                            )
                        )
                        for nh in pivot_handles
                    ]
                    piv_d_task = w3_tg.create_task(search_dorks(piv_dorks, max_results=6, transport=t)) if piv_dorks else None
                for ut in piv_u_tasks:
                    ur = ut.result()
                    username_runs.append(ur)
                    for pr in ur:
                        if pr.status == ProbeStatus.FOUND:
                            pivot_profiles.append(pr)
                            found_profiles.append(pr)
                if piv_d_task is not None:
                    pd = piv_d_task.result()
                    dork_runs.append(pd)
                    dork_results.extend(pd)

    finally:
        if owns_t:
            await t.close()

    return {
        "target": target,
        "brief": brief,
        "seeds": seeds,
        "search_backend_status": search_backend_status,
        "profiles": found_profiles,
        "all_username_results": [pr for run in username_runs for pr in run],
        "dorks": dork_results,
        "phones": [pr for run in phone_runs for pr in run],
        "emails": [pr for run in email_runs for pr in run],
        "telegram_contacts": tg_contacts,
        "reddit_hits": reddit_hits,
        "connectors": connectors,
        "fetched_pages": fetched_pages,
        "screenshots": screenshots,
        "avatars": avatars,
        "discovered_emails": sorted(discovered_emails),
        "discovered_phones": sorted(discovered_phones),
        "discovered_handles": sorted(discovered_handles),
        "pivot_handles": pivot_handles,
        "pivot_profiles": pivot_profiles,
    }


async def investigate_person(
    target: str,
    *,
    brief: str = "",
    transport: AsyncTransport | None = None,
    max_variants: int = 8,
    max_dork_results: int = 10,
    tier: str = "extended",
    render_js: bool = False,
    tg_resolver=None,
) -> dict[str, Any]:
    """Compatibility wrapper around `investigate_case`."""
    return await investigate_case(
        target,
        brief=brief,
        transport=transport,
        max_variants=max_variants,
        max_dork_results=max_dork_results,
        tier=tier,
    )
