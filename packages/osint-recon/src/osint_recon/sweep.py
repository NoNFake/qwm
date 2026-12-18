"""Two-wave deterministic OSINT/SOCMINT investigation pipeline."""

from __future__ import annotations

import asyncio
import contextlib
import io
import re
from typing import Any

from .extractors import HtmlDocument
from .models import ProbeResult, ProbeStatus
from .search.dorks import build_full_dorks
from .search.engine import search_dorks
from .transport import AsyncTransport
from .vectors.email import scan_email
from .vectors.phone import parse_phone, resolve_telegram_contact, scan_phone
from .vectors.username import generate_handle_variants, scan_username

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")
_PHONE_RE = re.compile(r"\+\d[\d\s().-]{6,18}\d")
_MENTION_RE = re.compile(r"(?<![\w.])@([A-Za-z0-9_]{3,32})\b")
_PLACEHOLDER_AVATAR_TOKENS = ("t_logo_2x.png", "telegram.jpg", "default_avatar", "placeholder", "no_avatar")

_RESERVED_ROUTE_HANDLES = frozenset(
    {
        "share", "intent", "home", "explore", "search", "login", "signup", "register", "watch",
        "reel", "reels", "stories", "status", "privacy", "terms", "tos", "help", "support", "about",
        "blog", "market", "marketplace", "workshop", "discussions", "habr_eng", "tagged",
        "followers", "following", "channel", "media", "replies", "embed",
        "joinchat", "addstickers", "proxy", "iv", "static", "cdn",
    }
)
_CORP_NOISE_EMAIL_DOMAINS = frozenset(
    {
        "duckduckgo.com", "startpage.com", "bing.com", "microsoft.com", "google.com",
        "reddit.com", "instagram.com", "threads.net", "tiktok.com", "x.com", "twitter.com", "vk.com", "telegram.org",
    }
)
_CJK_ARABIC_RE = re.compile(r"[\u3040-\u30ff\u4e00-\u9fff\uac00-\ud7af\u0600-\u06ff\u0e00-\u0e7f]")
_CYRILLIC_RE = re.compile(r"[\u0400-\u04ff]")
_EURO_CYR_TOKENS = frozenset(
    {
        "ukraine", "україна", "украина", "kharkiv", "харків", "харьков", "kyiv", "київ", "киев",
        "denmark", "danmark", "данія", "дания", "copenhagen", "københavn", "копенгаген",
        "poland", "warsaw", "germany", "berlin", "uk", "london", "europe",
    }
)
_CONTRADICT_GEO_TOKENS = frozenset(
    {
        "tokyo", "osaka", "kyoto", "seoul", "busan", "beijing", "shanghai", "taipei",
        "jakarta", "bangkok", "manila", "mumbai", "delhi", "bangalore", "cairo",
        "riyadh", "tehran", "lagos", "nairobi", "são paulo", "sao paulo", "mexico city",
    }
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


def _dhash_dist(h1: str, h2: str) -> int | None:
    if not (h1.startswith("dhash:") and h2.startswith("dhash:")):
        return None
    try:
        return (int(h1.split(":", 1)[1], 16) ^ int(h2.split(":", 1)[1], 16)).bit_count()
    except ValueError:
        return None


def _is_placeholder_avatar(url: str) -> bool:
    low = (url or "").lower()
    return any(tok in low for tok in _PLACEHOLDER_AVATAR_TOKENS)


def _clean_emails(blob: str) -> list[str]:
    return sorted(
        {
            em
            for m in _EMAIL_RE.findall(blob)
            if (em := m.lower()).rsplit("@", 1)[-1] not in _CORP_NOISE_EMAIL_DOMAINS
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
    is_email = bool(_EMAIL_RE.fullmatch(clean))
    is_phone = bool(re.fullmatch(r"\+\d{7,15}", re.sub(r"[\s().-]+", "", clean)))
    handles: list[str] = []
    if not is_email and not is_phone and " " not in clean:
        handles = list(dict.fromkeys([clean.lower(), *generate_handle_variants(clean, max_variants=max_variants)]))[:max_variants]
    combined = f"{target}\n{brief}"
    emails = _clean_emails(combined)
    phones = _clean_phones(combined)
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
    sources: set[str] = set()
    rate_limited = 0
    for dr in dorks:
        if dr.status in (ProbeStatus.RATE_LIMITED, ProbeStatus.WAF_BLOCKED):
            rate_limited += 1
        for h in (dr.extracted or {}).get("hits") or []:
            if isinstance(h, dict) and h.get("source"):
                sources.add(str(h["source"]))
    for api_src in ("searxng", "brave", "serper"):
        if api_src in sources:
            return f"{api_src}_ok"
    if sources:
        return "html_fallback_ok"
    if rate_limited:
        return "html_fallback_rate_limited"
    return "html_fallback_empty"


async def investigate_case(
    target: str,
    *,
    brief: str = "",
    opsec: str = "passive",
    max_hops: int = 2,
    transport: AsyncTransport | None = None,
    max_variants: int = 8,
    max_dork_results: int = 10,
    tier: str = "extended",
) -> dict[str, Any]:
    """Run deterministic 2-wave OSINT/SOCMINT recon with correlation and homonym quarantine."""
    _ = opsec
    owns_t = transport is None
    t = transport or AsyncTransport()
    seeds = _extract_seeds(target, brief, max_variants=max_variants)
    handles: list[str] = seeds["handles"]

    username_runs: list[list[ProbeResult]] = []
    dork_runs: list[list[ProbeResult]] = []
    phone_runs: list[list[ProbeResult]] = []
    email_runs: list[list[ProbeResult]] = []
    tg_contacts: list[dict[str, Any]] = []
    fetched_pages: list[dict[str, Any]] = []
    avatars: list[dict[str, str]] = []

    try:
        # --- Wave 1: Seed Sweep ---
        async with asyncio.TaskGroup() as tg:
            u_tasks = [
                tg.create_task(scan_username(h, tier=tier, include_variants=False, transport=t))
                for h in handles[:3]
            ]
            dork_queries = build_full_dorks(
                names=seeds["names"] or None,
                emails=seeds["emails"] or None,
                phones=seeds["phones"] or None,
                nicknames=handles[:4] or None,
            )
            if handles and seeds["locations"] and dork_queries:
                h_or = " OR ".join(f'"{h}"' for h in handles[:4])
                l_or = " OR ".join(f'"{loc}"' for loc in seeds["locations"][:4])
                dork_queries.append(type(dork_queries[0]).from_query("name_location", f"({h_or}) ({l_or})"))
            d_task = tg.create_task(search_dorks(dork_queries, max_results=max_dork_results, transport=t)) if dork_queries else None
            p_tasks = [tg.create_task(scan_phone(p, transport=t)) for p in seeds["phones"][:3]]
            e_tasks = [tg.create_task(scan_email(e, transport=t)) for e in seeds["emails"][:3]]
            tg_tasks = [tg.create_task(resolve_telegram_contact(p)) for p in seeds["phones"][:2]]

        username_runs = [ut.result() for ut in u_tasks]
        if d_task is not None:
            dork_runs.append(d_task.result())
        phone_runs = [pt.result() for pt in p_tasks]
        email_runs = [et.result() for et in e_tasks]
        tg_contacts = [r for r in (tt.result() for tt in tg_tasks) if r]

        found_profiles = [pr for run in username_runs for pr in run if pr.status == ProbeStatus.FOUND]
        dork_results = [pr for run in dork_runs for pr in run]
        search_backend_status = _compute_search_status(dork_results)

        # --- Wave 2: Deterministic Auto-Pivot ---
        wave2_urls: list[str] = []
        seen_urls: set[str] = {pr.url.rstrip("/").lower() for pr in found_profiles if pr.url}
        discovered_emails: set[str] = set(seeds["emails"])
        discovered_phones: set[str] = set(seeds["phones"])
        discovered_handles: set[str] = set()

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
                    if su.startswith(("http://", "https://")) and su.rstrip("/").lower() not in seen_urls:
                        seen_urls.add(su.rstrip("/").lower())
                        wave2_urls.append(su)

        for dr in dork_results:
            for hit in (dr.extracted or {}).get("hits") or []:
                if isinstance(hit, dict):
                    hu = str(hit.get("url") or "").strip()
                    if hu.startswith(("http://", "https://")) and hu.rstrip("/").lower() not in seen_urls:
                        seen_urls.add(hu.rstrip("/").lower())
                        wave2_urls.append(hu)

        avatar_urls: list[tuple[str, str, str]] = []
        seen_av: set[str] = set()
        for pr in found_profiles:
            av = str((pr.extracted or {}).get("avatar_url") or "").strip()
            if av.startswith(("http://", "https://")) and av not in seen_av and not _is_placeholder_avatar(av):
                seen_av.add(av)
                avatar_urls.append((pr.platform, pr.selector, av))

        if max_hops >= 2:
            async def _fetch_page_w2(u: str) -> None:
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

            async def _fetch_av(plat: str, sel: str, av_url: str) -> None:
                with contextlib.suppress(Exception):
                    resp = await t.request("GET", av_url)
                    if resp.status_code == 200 and resp.content and (dh := compute_dhash(resp.content)):
                        avatars.append({"platform": plat, "selector": sel, "url": av_url, "dhash": dh})

            new_emails = sorted(discovered_emails - set(seeds["emails"]))[:2]
            new_phones = sorted(discovered_phones - set(seeds["phones"]))[:2]

            async with asyncio.TaskGroup() as w2_tg:
                for u in wave2_urls[:8]:
                    w2_tg.create_task(_fetch_page_w2(u))
                for plat, sel, av_url in avatar_urls[:12]:
                    w2_tg.create_task(_fetch_av(plat, sel, av_url))
                w2_e = [w2_tg.create_task(scan_email(e, transport=t)) for e in new_emails]
                w2_p = [w2_tg.create_task(scan_phone(p, transport=t)) for p in new_phones]

            email_runs.extend(t_.result() for t_ in w2_e)
            phone_runs.extend(t_.result() for t_ in w2_p)

        # --- Deterministic Correlation & Homonym Quarantine ---
        verified_links: list[dict[str, Any]] = []
        verified_keys: set[str] = set()
        seen_link_pairs: set[tuple[str, str, str]] = set()

        for i, av1 in enumerate(avatars):
            for av2 in avatars[i + 1 :]:
                k1 = f"{av1['platform']}:{av1['selector']}"
                k2 = f"{av2['platform']}:{av2['selector']}"
                if k1 == k2 or (k1, k2, "same_avatar") in seen_link_pairs or (k2, k1, "same_avatar") in seen_link_pairs:
                    continue
                dist = _dhash_dist(av1["dhash"], av2["dhash"])
                if dist is not None and dist <= 4:
                    seen_link_pairs.add((k1, k2, "same_avatar"))
                    verified_keys.update((k1, k2))
                    verified_links.append(
                        {"src": k1, "dst": k2, "rel_type": "same_avatar", "status": "VERIFIED", "distance": dist}
                    )

        url_to_key: dict[str, ProbeResult] = {pr.url.rstrip("/").lower(): pr for pr in found_profiles if pr.url}
        for pr in found_profiles:
            k1 = f"{pr.platform}:{pr.selector}"
            ex = pr.extracted or {}
            n1 = str(ex.get("display_name") or "").strip().lower()
            out_urls: list[str] = []
            for lk_key in ("links", "blog", "website_url"):
                val = ex.get(lk_key)
                out_urls.extend(val if isinstance(val, list) else ([val] if isinstance(val, str) else []))
            for u in out_urls:
                other = url_to_key.get(str(u).strip().rstrip("/").lower())
                if not other:
                    continue
                k2 = f"{other.platform}:{other.selector}"
                if k1 == k2 or (k1, k2, "same_actor") in seen_link_pairs:
                    continue
                n2 = str((other.extracted or {}).get("display_name") or "").strip().lower()
                if pr.selector.lower() == other.selector.lower() or (n1 and n2 and (n1 in n2 or n2 in n1)) or pr.platform in ("linktree", "taplink", "beacons"):
                    seen_link_pairs.add((k1, k2, "same_actor"))
                    verified_keys.update((k1, k2))
                    verified_links.append(
                        {"src": k1, "dst": k2, "rel_type": "same_actor", "status": "VERIFIED"}
                    )

        quarantined_homonyms: list[dict[str, str]] = []
        brief_low = brief.lower()
        has_euro_or_cyr = bool(_CYRILLIC_RE.search(brief_low)) or any(tok in brief_low for tok in _EURO_CYR_TOKENS)
        if has_euro_or_cyr:
            for pr in found_profiles:
                pk = f"{pr.platform}:{pr.selector}"
                if pk in verified_keys:
                    continue
                ex = pr.extracted or {}
                blob = " ".join(str(ex.get(k) or "") for k in ("display_name", "bio", "next_bio", "location"))
                low_blob = blob.lower()
                if (_CJK_ARABIC_RE.search(blob) and not _CYRILLIC_RE.search(blob)) or any(
                    g in low_blob and g not in brief_low for g in _CONTRADICT_GEO_TOKENS
                ):
                    quarantined_homonyms.append(
                        {"platform": pr.platform, "selector": pr.selector, "url": pr.url, "reason": "contradicts brief region/script"}
                    )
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
        "fetched_pages": fetched_pages,
        "avatars": avatars,
        "discovered_emails": sorted(discovered_emails),
        "discovered_phones": sorted(discovered_phones),
        "discovered_handles": sorted(discovered_handles),
        "verified_links": verified_links,
        "quarantined_homonyms": quarantined_homonyms,
    }


async def investigate_person(
    target: str,
    *,
    brief: str = "",
    transport: AsyncTransport | None = None,
    max_variants: int = 8,
    max_dork_results: int = 10,
    tier: str = "extended",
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
