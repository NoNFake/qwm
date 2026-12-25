"""Dork query builders migrated from OsintWebTool/core/dorks.py and upgraded for phone/social OSINT."""

from ..models import DorkQuery

PLATFORM_MAP: dict[str, str] = {
    "VK": "vk.com",
    "Instagram": "instagram.com",
    "Facebook": "facebook.com",
    "LinkedIn": "linkedin.com",
    "Twitter/X": "twitter.com OR x.com",
    "Telegram": "t.me",
    "OK.ru": "ok.ru",
    "Pinterest": "pinterest.com",
    "TikTok": "tiktok.com",
    "YouTube": "youtube.com",
    "Reddit": "reddit.com",
    "GitHub": "github.com",
    "Twitch": "twitch.tv",
    "Snapchat": "snapchat.com",
    "Medium": "medium.com",
    "Substack": "substack.com",
    "Mastodon": "mastodon.social",
    "Threads": "threads.net",
    "Tumblr": "tumblr.com",
    "Linktree": "linktr.ee",
    "Taplink": "taplink.cc",
    "Beacons": "beacons.ai",
}

EXTRA_SOURCES: dict[str, str] = {
    "General Web": "{q}",
    "Documents (PDF/DOC/XLS)": "{q} (filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx)",
    "News": "{q} (inurl:news OR intitle:news)",
    "Government / Public Records": "{q} (site:gov OR inurl:gov OR site:*.gov.ua OR site:*.gov.uk)",
    "Forums & Blogs": "{q} (inurl:forum OR inurl:board OR intitle:forum OR inurl:blog)",
    "Pastebin-style code shares": "{q} (site:pastebin.com OR site:paste.ee OR site:gist.github.com)",
}

ALL_SOURCES: list[str] = list(PLATFORM_MAP.keys()) + list(EXTRA_SOURCES.keys())


def _dork_for_source(source: str, quoted_value: str) -> str | None:
    if source in PLATFORM_MAP:
        dom = PLATFORM_MAP[source]
        if " OR " in dom:
            parts = " OR ".join(f"site:{d.strip()}" for d in dom.split(" OR "))
            return f"{quoted_value} ({parts})"
        return f"{quoted_value} site:{dom}"
    if source in EXTRA_SOURCES:
        return EXTRA_SOURCES[source].format(q=quoted_value)
    return None


def _build_generic_dorks(value: str, platforms: list[str] | None) -> list[DorkQuery]:
    val = value.strip()
    if not val:
        return []
    targets = platforms if platforms else ALL_SOURCES
    results: list[DorkQuery] = []
    for src in targets:
        query = _dork_for_source(src, f'"{val}"')
        if query is not None:
            results.append(DorkQuery.from_query(src, query))
    return results


def build_name_dorks(full_name: str, platforms: list[str] | None = None) -> list[DorkQuery]:
    """Build search dorks for a person's full name across social and extra web sources."""
    return _build_generic_dorks(full_name, platforms)


def build_email_dorks(email: str, platforms: list[str] | None = None) -> list[DorkQuery]:
    """Build search dorks for an email address."""
    return _build_generic_dorks(email, platforms)


def build_phone_dorks(phone: str, platforms: list[str] | None = None) -> list[DorkQuery]:
    """Build search dorks for a single phone representation."""
    return _build_generic_dorks(phone, platforms)


def build_nickname_dorks(nickname: str, platforms: list[str] | None = None) -> list[DorkQuery]:
    """Build search dorks for a username/nickname."""
    return _build_generic_dorks(nickname, platforms)


def build_combined_dork(
    full_name: str = "",
    location: str = "",
    nickname: str = "",
    platforms: list[str] | None = None,
) -> str | None:
    """Build a combined Google search URL combining name, location, nickname, and platform filters."""
    parts = [p for p in (f'"{full_name}"' if full_name else "", location, nickname) if p]
    if not parts:
        return None
    text_query = " ".join(parts)
    targets = platforms if platforms else list(PLATFORM_MAP.keys())
    site_parts = [f"site:{PLATFORM_MAP[p]}" for p in targets if p in PLATFORM_MAP]
    if not site_parts:
        return DorkQuery.from_query("General Web", text_query).url
    return DorkQuery.from_query("Combined", f"{text_query} ({' OR '.join(site_parts)})").url


def _build_multi_field_dorks(values: list[str], platforms: list[str] | None) -> list[DorkQuery]:
    if not values:
        return []
    targets = platforms if platforms else ALL_SOURCES
    results: list[DorkQuery] = []
    for src in targets:
        for val in values:
            clean = val.strip()
            if not clean:
                continue
            query = _dork_for_source(src, f'"{clean}"')
            if query is not None:
                results.append(DorkQuery.from_query(src, query))
    return results


def build_multi_name_dorks(names: list[str], platforms: list[str] | None = None) -> list[DorkQuery]:
    """Build per-value search dorks for multiple name variants."""
    return _build_multi_field_dorks(names, platforms)


def build_multi_email_dorks(emails: list[str], platforms: list[str] | None = None) -> list[DorkQuery]:
    """Build per-value search dorks for multiple email addresses."""
    return _build_multi_field_dorks(emails, platforms)


def build_multi_phone_dorks(phones: list[str], platforms: list[str] | None = None) -> list[DorkQuery]:
    """Build per-value search dorks for multiple phone strings."""
    return _build_multi_field_dorks(phones, platforms)


def build_multi_nickname_dorks(nicknames: list[str], platforms: list[str] | None = None) -> list[DorkQuery]:
    """Build per-value search dorks for multiple handle/nickname variants."""
    return _build_multi_field_dorks(nicknames, platforms)


def build_context_dorks(values: list[str], platforms: list[str] | None = None) -> list[DorkQuery]:
    """Build OR-joined contextual dorks (location, company, university)."""
    cleaned = [v.strip() for v in values if v.strip()]
    if not cleaned:
        return []
    quoted = f"({' OR '.join(f'\"{v}\"' for v in cleaned)})"
    targets = platforms if platforms else ALL_SOURCES
    results: list[DorkQuery] = []
    for src in targets:
        query = _dork_for_source(src, quoted)
        if query is not None:
            results.append(DorkQuery.from_query(src, query))
    return results


def build_phone_variant_dorks(variants: list[str], *, platforms: list[str] | None = None) -> list[DorkQuery]:
    """Build compact OR-combined search dorks across formatted phone variants."""
    uniq = [v.strip() for v in dict.fromkeys(variants) if v.strip()][:5]
    if not uniq:
        return []
    or_expr = "(" + " OR ".join(f'"{v}"' for v in uniq) + ")"
    default_sources = [
        "General Web",
        "Telegram",
        "Instagram",
        "VK",
        "Pastebin-style code shares",
        "Forums & Blogs",
    ]
    targets = platforms if platforms else default_sources
    out: list[DorkQuery] = []
    for src in targets:
        q = _dork_for_source(src, or_expr)
        if q is not None:
            out.append(DorkQuery.from_query(src, q))
    return out


def build_document_dorks(selectors: list[str]) -> list[DorkQuery]:
    """Build document/spreadsheet and Google Docs dorks targeting public lists and leaked tables."""
    uniq = [s.strip() for s in dict.fromkeys(selectors) if s.strip()][:6]
    if not uniq:
        return []
    or_expr = "(" + " OR ".join(f'"{v}"' for v in uniq) + ")" if len(uniq) > 1 else f'"{uniq[0]}"'
    return [
        DorkQuery.from_query(
            "Documents",
            f"(filetype:pdf OR filetype:xls OR filetype:xlsx OR filetype:doc OR filetype:docx) {or_expr}",
        ),
        DorkQuery.from_query("GoogleDocs", f"site:docs.google.com {or_expr}"),
    ]


def build_telegram_post_dorks(selectors: list[str]) -> list[DorkQuery]:
    """Build Telegram public post/channel dorks (site:t.me/s/)."""
    uniq = [s.strip().lstrip("@") for s in dict.fromkeys(selectors) if s.strip().lstrip("@")][:6]
    if not uniq:
        return []
    or_expr = "(" + " OR ".join(f'"{v}"' for v in uniq) + ")" if len(uniq) > 1 else f'"{uniq[0]}"'
    return [DorkQuery.from_query("TelegramPosts", f"site:t.me/s/ {or_expr}")]


def expand_phone_dork_variants(phone: str) -> list[str]:
    """Generate human-written phone formats (E.164, digits, local, spaced, hyphenated) for web dorks."""
    import re as _re

    raw = (phone or "").strip()
    digits = _re.sub(r"\D+", "", raw)
    if len(digits) < 7:
        return [raw] if raw else []
    variants: list[str] = [f"+{digits}", digits]
    nat = digits[-10:] if len(digits) >= 10 else digits
    if len(nat) == 10:
        variants.extend([
            nat,
            f"0{nat[-9:]}" if len(digits) >= 11 and digits[-10] != "0" else nat,
            f"{nat[:3]} {nat[3:6]} {nat[6:]}",
            f"{nat[:3]}-{nat[3:6]}-{nat[6:]}",
            f"{nat[:3]} {nat[3:6]} {nat[6:8]} {nat[8:]}",
            f"{nat[:3]}-{nat[3:6]}-{nat[6:8]}-{nat[8:]}",
        ])
    elif len(nat) >= 7:
        variants.extend([f"{nat[:3]} {nat[3:]}", f"{nat[:3]}-{nat[3:]}"])
    return list(dict.fromkeys(v for v in variants if v))


def build_web_dorks(
    handles: list[str] | None = None,
    names: list[str] | None = None,
    phones: list[str] | None = None,
    locations: list[str] | None = None,
) -> list[DorkQuery]:
    """Build exact quoted, inurl:/intext:, platform, phone-variant, and Name+Geo dorks."""
    dorks: list[DorkQuery] = []
    seen_q: set[str] = set()

    def _add(source: str, query: str) -> None:
        key = query.strip().lower()
        if key and key not in seen_q:
            seen_q.add(key)
            dorks.append(DorkQuery.from_query(source, query.strip()))

    uniq_handles = [h.strip().lstrip("@") for h in dict.fromkeys(handles or []) if h.strip().lstrip("@")]
    uniq_names = [n.strip() for n in dict.fromkeys(names or []) if n.strip()]
    uniq_phones = [p.strip() for p in dict.fromkeys(phones or []) if p.strip()]
    uniq_locs = [loc.strip() for loc in dict.fromkeys(locations or []) if loc.strip()]

    # 1. Broad web-wide exact quoted handle dorks + inurl:/intext: for _/. handles.
    for h in uniq_handles[:6]:
        _add("General Web", f'"{h}"')
        if "_" in h or "." in h:
            _add("HandleInUrl", f"inurl:{h}")
            _add("HandleInText", f'intext:"{h}"')

    # 2. Platform-targeted exact & inurl: dorks across top handle variants.
    if uniq_handles:
        h0_raw = uniq_handles[0]
        for h_plat in uniq_handles[:2]:
            if "_" in h_plat or "." in h_plat:
                _add("InstagramInUrl", f"site:instagram.com inurl:{h_plat}")
                _add("ThreadsInUrl", f"site:threads.net inurl:{h_plat}")
                _add("TelegramInUrl", f"site:t.me inurl:{h_plat}")
                _add("TikTokInUrl", f"site:tiktok.com inurl:{h_plat}")
        _add("HandleContacts", f'"{h0_raw}" (gmail OR email OR telegram OR instagram)')

        top_h = uniq_handles[:4]
        h_expr = "(" + " OR ".join(f'"{h}"' for h in top_h) + ")" if len(top_h) > 1 else f'"{top_h[0]}"'
        platform_groups = [
            ("Instagram", "site:instagram.com"),
            ("Threads", "(site:threads.net OR site:threads.com)"),
            ("Telegram", "(site:t.me OR site:t.me/s)"),
            ("TikTok", "site:tiktok.com"),
            ("Twitter/X", "(site:x.com OR site:twitter.com)"),
            ("VK", "site:vk.com"),
            ("Pinterest", "site:pinterest.com"),
            ("YouTube", "site:youtube.com"),
            ("SoundCloud", "site:soundcloud.com"),
            ("Steam", "site:steamcommunity.com"),
            ("Reddit", "site:reddit.com"),
            ("BioAggregators", "(site:linktr.ee OR site:taplink.cc OR site:beacons.ai OR site:carrd.co)"),
        ]
        for label, site_expr in platform_groups:
            _add(label, f"{h_expr} {site_expr}")

        # 2b. Dedicated Email & Contact Discovery Dorks (even when no email is in brief).
        primary_h = f'"{h0_raw}"'
        _add(
            "EmailHunt",
            f'{primary_h} ("@gmail.com" OR "@ukr.net" OR "@i.ua" OR "@proton.me" OR "@icloud.com" OR "@yahoo.com" OR "@outlook.com" OR "email" OR "mail" OR "почта")',
        )
        _add(
            "DevPastes",
            f"{primary_h} (site:github.com OR site:gitlab.com OR site:gravatar.com OR site:keybase.io OR site:pastebin.com OR site:telegra.ph)",
        )

    # 3. Phone exact-format dorks (concise OR pairs across human-written variants).
    if uniq_phones:
        expanded: list[str] = []
        for p in uniq_phones[:2]:
            expanded.extend(expand_phone_dork_variants(p))
        expanded = list(dict.fromkeys(expanded))[:6]
        for i in range(0, len(expanded), 2):
            pair = expanded[i : i + 2]
            pair_q = " OR ".join(f'"{v}"' for v in pair)
            _add("Phone Web", pair_q)
        p_expr = "(" + " OR ".join(f'"{p}"' for p in expanded[:4]) + ")"
        _add("Phone Messengers", f"{p_expr} (telegram OR viber OR whatsapp OR marketplace)")

    # 4. Name + Geo exact dorks & handle + location dorks.
    if uniq_names and uniq_locs:
        n_expr = "(" + " OR ".join(f'"{n}"' for n in uniq_names[:4]) + ")"
        l_expr = "(" + " OR ".join(f'"{loc}"' for loc in uniq_locs[:4]) + ")"
        _add("Name+Geo", f"{n_expr} AND {l_expr}")
    if uniq_handles and uniq_locs:
        h0 = f'"{uniq_handles[0]}"'
        l_expr = "(" + " OR ".join(f'"{loc}"' for loc in uniq_locs[:4]) + ")"
        _add("Handle+Geo", f"{h0} {l_expr}")

    return dorks


def build_full_dorks(
    names: list[str] | None = None,
    emails: list[str] | None = None,
    phones: list[str] | None = None,
    nicknames: list[str] | None = None,
    locations: list[str] | None = None,
    companies: list[str] | None = None,
    universities: list[str] | None = None,
    platforms: list[str] | None = None,
    *,
    include_docs: bool = False,
) -> list[DorkQuery]:
    """Master dork builder migrating OsintWebTool/core/dorks.py:build_full_dorks."""
    all_dorks: list[DorkQuery] = []
    all_dorks.extend(build_multi_name_dorks(names or [], platforms))
    all_dorks.extend(build_multi_email_dorks(emails or [], platforms))
    all_dorks.extend(build_multi_phone_dorks(phones or [], platforms))
    all_dorks.extend(build_multi_nickname_dorks(nicknames or [], platforms))
    all_dorks.extend(
        build_context_dorks((locations or []) + (companies or []) + (universities or []), platforms)
    )
    if include_docs:
        sels = [*(nicknames or []), *(names or []), *(emails or []), *(phones or [])]
        all_dorks.extend(build_document_dorks(sels))
        all_dorks.extend(build_telegram_post_dorks(sels))
    return all_dorks
