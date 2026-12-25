"""Deterministic, OPSEC-gated OSINT collectors with disk cache and Chain-of-Custody capture."""
import asyncio
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import uuid
from fnmatch import fnmatch
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlsplit

import aiohttp
from osint_recon import HtmlDocument, compute_dhash, is_dummy_phone

from . import DEFAULT_MAX_HOPS, OPSEC_MODES, OPSEC_RANK
from .evidence import save_evidence
from .graph import OsintGraph, detect_noise, detect_target

COLLECTOR_OPSEC: dict[str, str] = {
    "sweep": "passive",
    "crtsh": "passive",
    "wayback": "passive",
    "archive": "passive",
    "github": "passive",
    "gitlab": "passive",
    "pgp": "passive",
    "git_local": "passive",
    "gravatar": "passive",
    "email_intel": "passive",
    "phone_intel": "passive",
    "shodan": "passive",
    "breach_check": "passive",
    "handle_variants": "passive",
    "username_enum": "passive",
    "web_search": "passive",
    "social_dork": "passive",
    "fetch_page": "passive",
    "media_probe": "passive",
    "rdap": "semi-passive",
    "dns": "semi-passive",
    "http_trackers": "active",
}

PASSIVE_PROVIDER_HOSTS = frozenset(
    {
        "crt.sh",
        "web.archive.org",
        "archive.org",
        "archive.ph",
        "api.github.com",
        "github.com",
        "gitlab.com",
        "keys.openpgp.org",
        "keyserver.ubuntu.com",
        "gravatar.com",
        "www.gravatar.com",
        "en.gravatar.com",
        "internetdb.shodan.io",
        "api.shodan.io",
        "haveibeenpwned.com",
        "cavalier.hudsonrock.com",
        "html.duckduckgo.com",
        "duckduckgo.com",
        "lite.duckduckgo.com",
        "www.bing.com",
        "bing.com",
        "www.mojeek.com",
        "mojeek.com",
        "api.search.brave.com",
        "t.me",
        "www.reddit.com",
        "dev.to",
        "keybase.io",
        "habr.com",
        "steamcommunity.com",
        "medium.com",
        "pypi.org",
        "hacker-news.firebaseio.com",
        "www.instagram.com",
        "instagram.com",
        "www.tiktok.com",
        "tiktok.com",
        "www.threads.net",
        "threads.net",
        "x.com",
        "twitter.com",
        "www.pinterest.com",
        "pinterest.com",
        "open.spotify.com",
        "spotify.com",
        "soundcloud.com",
        "www.twitch.tv",
        "twitch.tv",
        "www.youtube.com",
        "youtube.com",
        "www.npmjs.com",
        "npmjs.com",
        "linktr.ee",
        "taplink.cc",
        "beacons.ai",
        "telegra.ph",
        "vk.com",
        "bsky.app",
        "www.behance.net",
        "behance.net",
        "dribbble.com",
        "www.patreon.com",
        "patreon.com",
        "www.last.fm",
        "last.fm",
        "www.chess.com",
        "chess.com",
        "unpkg.com",
        "jsdelivr.net",
        "cdn.jsdelivr.net",
        "socket.dev",
        "cdnjs.cloudflare.com",
    }
)
SEMI_PASSIVE_PROVIDER_HOSTS = PASSIVE_PROVIDER_HOSTS | frozenset(
    {"rdap.org", "dns.google", "cloudflare-dns.com", "dns9.quad9.net"}
)

_LAST_HIT: dict[str, float] = {}
_CACHE_TTL = 3600
_MIN_INTERVAL = 0.5

_DOMAIN_RE = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")
_ISO_TZ_RE = re.compile(r"T(\d{2}):\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})?$")
_TRACKER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ga_ua", re.compile(r"\b(UA-\d{4,10}-\d{1,4})\b")),
    ("ga4", re.compile(r"\b(G-[A-Z0-9]{8,12})\b")),
    ("gtm", re.compile(r"\b(GTM-[A-Z0-9]{5,10})\b")),
    ("adsense", re.compile(r"\b(pub-\d{10,20})\b")),
    ("ym", re.compile(r"ym\(\s*(\d{5,12})")),
)


def _host_in_scope(host: str, scope: str) -> bool:
    if not scope.strip():
        return False
    low = host.strip().lower().strip("[]").rstrip(".")
    if low in ("localhost", "0.0.0.0"):
        return True
    nets = []
    for tok in re.findall(r"[0-9a-fA-F:.]+/\d{1,3}", scope):
        with contextlib.suppress(ValueError):
            nets.append(ipaddress.ip_network(tok, strict=False))
    host_scope = re.sub(r"[0-9a-fA-F:.]+/\d{1,3}", " ", scope.lower())
    pats = re.findall(r"(?:\*\.)?(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+", host_scope)
    if any(fnmatch(low, p) for p in pats):
        return True
    try:
        ip = ipaddress.ip_address(low)
        return ip.is_loopback or any(ip in net for net in nets)
    except ValueError:
        return False


def check_opsec(collector_name: str, opsec_mode: str, target: str = "", scope: str = "") -> str | None:
    """Return None when collector is allowed under opsec_mode and scope; else an error string."""
    if opsec_mode not in OPSEC_MODES:
        return f"invalid OPSEC mode: {opsec_mode!r}"
    req = COLLECTOR_OPSEC.get(collector_name)
    if not req:
        return f"unknown collector: {collector_name!r}"
    if OPSEC_RANK[req] > OPSEC_RANK[opsec_mode]:
        return (
            f"blocked by OPSEC mode ({opsec_mode}): collector '{collector_name}' requires '{req}'; "
            f"switch with /opsec {req} or --opsec {req}"
        )
    if req == "active":
        host = urlsplit(target).hostname if "://" in target else target.split("/")[0].split(":")[0]
        if not scope.strip():
            return f"blocked: active collector '{collector_name}' requires an authorized --scope"
        if not host or not _host_in_scope(host, scope):
            return f"blocked: target '{host or target}' is outside authorized scope '{scope}'"
    return None


def _fail(msg: str, blocked: str = "") -> dict:
    return {
        "ok": False,
        "summary": msg,
        "detail": "",
        "added_entities": 0,
        "added_relations": 0,
        "evidence_sha256": "",
        "blocked": blocked or msg,
    }


def _ok(summary: str, added_entities: int, added_relations: int, sha256: str, *, detail: str = "") -> dict:
    return {
        "ok": True,
        "summary": summary,
        "detail": detail,
        "added_entities": added_entities,
        "added_relations": added_relations,
        "evidence_sha256": sha256,
        "blocked": "",
    }


async def _cached_fetch(
    url: str,
    session,
    *,
    fetch_fn=None,
    cache_dir: Path | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[bytes, int, dict[str, str]]:
    if fetch_fn is not None:
        return await fetch_fn(url, headers or {})

    key = hashlib.sha256(url.encode("utf-8")).hexdigest()
    cpath = (cache_dir / f"{key}.json") if cache_dir else None
    if cpath and cpath.is_file() and not cpath.is_symlink():
        try:
            cached = json.loads(cpath.read_text(encoding="utf-8"))
            if time.time() - float(cached.get("ts", 0)) <= _CACHE_TTL:
                return (
                    str(cached.get("body", "")).encode("latin1"),
                    int(cached.get("status", 200)),
                    dict(cached.get("headers") or {}),
                )
        except (OSError, ValueError):
            pass

    host = (urlsplit(url).hostname or "").lower()
    now = time.monotonic()
    last = _LAST_HIT.get(host, 0.0)
    if last and now - last < _MIN_INTERVAL:
        await asyncio.sleep(_MIN_INTERVAL - (now - last))
    _LAST_HIT[host] = time.monotonic()

    req_headers = {"User-Agent": "qwm-osint/0.3", **(headers or {})}
    async with session.get(url, headers=req_headers, timeout=aiohttp.ClientTimeout(total=timeout)) as resp:
        data = await resp.read()
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        status = int(resp.status)

    if cpath and status == 200:
        with contextlib.suppress(OSError):
            cpath.parent.mkdir(parents=True, exist_ok=True)
            cpath.write_text(
                json.dumps(
                    {
                        "ts": time.time(),
                        "url": url,
                        "status": status,
                        "headers": resp_headers,
                        "body": data.decode("latin1"),
                    }
                ),
                encoding="utf-8",
            )
    return data, status, resp_headers


def _cache_dir(root: Path | None) -> Path:
    return ((root or Path.cwd()).resolve()) / ".qwm" / "osint_cache"


def _make_recon_transport(fetch_fn=None):
    """Wrap qwm mock/test `fetch_fn(url, headers)` into an `osint_recon.AsyncTransport` when provided."""
    if fetch_fn is None:
        return None
    from osint_recon import AsyncTransport, HttpResponse, TransportConfig

    async def _adapter(method: str, url: str, headers: dict, json_body, form_body, timeout: float) -> HttpResponse:
        _ = (method, json_body, form_body, timeout)
        raw, status, hdrs = await fetch_fn(url, headers or {})
        body_bytes = raw if isinstance(raw, (bytes, bytearray)) else str(raw).encode("utf-8", errors="replace")
        return HttpResponse(
            status_code=int(status),
            url=url,
            headers={str(k).lower(): str(v) for k, v in (hdrs or {}).items()},
            text=body_bytes.decode("utf-8", errors="replace"),
            content=bytes(body_bytes),
        )

    return AsyncTransport(config=TransportConfig(per_host_delay=0.0), request_fn=_adapter)


def _clean_domain(raw: str) -> str:
    dom = raw.strip().lower().rstrip(".")
    if dom.startswith("*."):
        dom = dom[2:]
    return dom if _DOMAIN_RE.fullmatch(dom) else ""


def _seed_and_check(graph: OsintGraph, kind: str, target: str, max_hops: int) -> tuple[int, int, str] | tuple[None, None, str]:
    allowed, reason = graph.can_pivot(kind, target, max_hops=max_hops)
    if not allowed:
        return None, None, f"pivot blocked for {kind}:{target} ({reason})"
    ent = graph.get_entity(kind, target)
    if ent is None:
        seed_id, _ = graph.add_entity(kind, target, hop=0)
        return seed_id, 0, ""
    return int(ent["id"]), int(ent["hop"]), ""


async def collect_crtsh(
    domain: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Query Certificate Transparency logs (crt.sh) for subdomains and issuer organizations."""
    if err := check_opsec("crtsh", opsec, target=domain, scope=scope):
        return _fail(err, err)
    dom = _clean_domain(domain)
    if not dom:
        return _fail(f"invalid domain: {domain!r}")
    if gerr := _check_person_infra_guard(dom, scope, graph):
        return _fail(gerr, blocked="person_mode_infra_guard")
    seed_id, seed_hop, perr = _seed_and_check(graph, "domain", dom, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    url = f"https://crt.sh/?q=%25.{quote(dom)}&output=json"
    try:
        raw, status, _ = await _cached_fetch(url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root))
    except (aiohttp.ClientError, TimeoutError, OSError) as e:
        return _fail(f"crtsh network error: {e}")
    if status >= 400:
        return _fail(f"crtsh HTTP {status}")

    ev = save_evidence(raw, source_family="ct_log", tier="primary", url=url, ext="json", root=root, case=case or graph.case)
    try:
        rows = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError as e:
        return _fail(f"crtsh invalid JSON: {e}")
    if not isinstance(rows, list):
        return _fail("crtsh unexpected payload shape")

    subs: set[str] = set()
    issuers: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        if iss := str(row.get("issuer_name") or "").strip():
            issuers.add(iss[:160])
        for line in str(row.get("name_value") or "").splitlines():
            cand = _clean_domain(line)
            if cand and (cand == dom or cand.endswith(f".{dom}")):
                subs.add(cand)

    added_e = added_r = 0
    for sub in sorted(subs):
        if sub == dom:
            continue
        sub_id, created = graph.add_entity("domain", sub, hop=seed_hop + 1, attrs={"source": "crtsh"})
        if created:
            added_e += 1
        graph.add_relation(
            sub_id,
            seed_id,
            "subdomain_of",
            attrs={"issuers": sorted(issuers)[:5]},
            evidence_meta=ev,
            summary=f"crt.sh CT log certificate SAN for {sub}",
        )
        added_r += 1

    sample = ", ".join(sorted(subs - {dom})[:8])
    return _ok(
        f"crtsh({dom}): {len(subs - {dom})} subdomains (+{added_e} new entities), {len(issuers)} issuers"
        + (f" [{sample}]" if sample else ""),
        added_e,
        added_r,
        ev["sha256"],
    )


_MEMENTO_LINK_RE = re.compile(r'<([^>]+)>\s*;\s*([^,\n]+)')
_MEMENTO_DT_RE = re.compile(r'datetime\s*=\s*"([^"]+)"', re.I)
_MEMENTO_REL_RE = re.compile(r'rel\s*=\s*"([^"]+)"', re.I)


def parse_archive_timemap(text: str) -> list[dict[str, str]]:
    """Parse RFC 7089 Memento Link timemap (or JSON list) from archive.ph / archive.today into snapshot records."""
    raw_s = (text or "").strip()
    if not raw_s:
        return []
    out: list[dict[str, str]] = []
    if raw_s.startswith("["):
        with contextlib.suppress(ValueError):
            parsed = json.loads(raw_s)
            if isinstance(parsed, list):
                for idx, row in enumerate(parsed):
                    if isinstance(row, list) and row:
                        if idx == 0 and str(row[0]).lower() == "original":
                            continue
                        u = str(row[0]).strip()
                        dt = str(row[1]).strip() if len(row) > 1 else ""
                        if u.startswith(("http://", "https://")):
                            out.append({"url": u, "datetime": dt, "rel": "memento"})
                return out
    for m in _MEMENTO_LINK_RE.finditer(raw_s):
        url_s, params = m.group(1).strip(), m.group(2)
        rel_m = _MEMENTO_REL_RE.search(params)
        rel_val = rel_m.group(1).lower() if rel_m else ""
        if "memento" not in rel_val or not url_s.startswith(("http://", "https://")):
            continue
        dt_m = _MEMENTO_DT_RE.search(params)
        out.append({"url": url_s, "datetime": dt_m.group(1).strip() if dt_m else "", "rel": rel_val})
    return out


async def _fetch_archive_ph_timemap(
    target_url: str,
    session,
    *,
    fetch_fn=None,
    cache_dir: Path | None = None,
) -> tuple[list[dict[str, str]], bytes, str]:
    """Query archive.ph timemap passively for snapshots missed by Internet Archive."""
    tm_url = f"https://archive.ph/timemap/{target_url}"
    with contextlib.suppress(aiohttp.ClientError, TimeoutError, OSError):
        raw, status, _ = await _cached_fetch(tm_url, session, fetch_fn=fetch_fn, cache_dir=cache_dir, timeout=12.0)
        if status == 200 and raw:
            txt = raw.decode("utf-8", errors="replace")
            if "captcha" not in txt.lower() and "cf-browser-verification" not in txt.lower():
                snaps = parse_archive_timemap(txt)
                if snaps:
                    return snaps, raw, tm_url
    return [], b"", tm_url


async def collect_wayback(
    domain_or_url: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Query Wayback Machine CDX and archive.ph timemap passively for historical hosts and social snapshots."""
    if err := check_opsec("wayback", opsec, target=domain_or_url, scope=scope):
        return _fail(err, err)
    raw_t = domain_or_url.strip()
    is_url_mode = "://" in raw_t or "/" in raw_t
    cdir = _cache_dir(root)

    if is_url_mode:
        full_u = raw_t if "://" in raw_t else f"https://{raw_t}"
        parts = urlsplit(full_u)
        dom = _clean_domain(parts.hostname or "")
        if parts.scheme not in ("http", "https") or not dom:
            return _fail(f"invalid archive URL: {domain_or_url!r}")
        cdx_url = (
            f"https://web.archive.org/cdx/search/cdx?url={quote(full_u)}"
            "&output=json&fl=original,timestamp,statuscode&collapse=urlkey&limit=50"
        )
        wb_rows: list = []
        wb_ev: dict | None = None
        wb_err = ""
        try:
            raw, status, _ = await _cached_fetch(cdx_url, session, fetch_fn=fetch_fn, cache_dir=cdir)
            if status < 400:
                parsed = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(parsed, list):
                    for idx, row in enumerate(parsed):
                        if not isinstance(row, list) or not row:
                            continue
                        if idx == 0 and str(row[0]).lower() == "original":
                            continue
                        ts = str(row[1]) if len(row) > 1 else ""
                        orig = str(row[0])
                        wb_rows.append(
                            {
                                "archive": "wayback",
                                "url": f"https://web.archive.org/web/{ts}id_/{orig}" if ts else orig,
                                "datetime": ts,
                            }
                        )
                    if wb_rows:
                        wb_ev = save_evidence(
                            raw, source_family="web_archive", tier="primary", url=cdx_url, ext="json", root=root, case=case or graph.case,
                        )
                        graph.add_evidence(wb_ev, summary=f"wayback URL snapshots ({full_u}): {len(wb_rows)}")
            else:
                wb_err = f"wayback HTTP {status}"
        except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as e:
            wb_err = str(e)

        aph_snaps, aph_raw, aph_url = await _fetch_archive_ph_timemap(full_u, session, fetch_fn=fetch_fn, cache_dir=cdir)
        aph_ev: dict | None = None
        if aph_snaps:
            aph_ev = save_evidence(
                aph_raw, source_family="archive_today", tier="primary", url=aph_url, ext="txt", root=root, case=case or graph.case,
            )
            graph.add_evidence(aph_ev, summary=f"archive.ph timemap ({full_u}): {len(aph_snaps)} mementos")

        all_snaps = [*wb_rows, *({"archive": "archive.ph", **s} for s in aph_snaps)]
        if not all_snaps and wb_err and not aph_snaps:
            return _fail(f"archive lookup failed ({wb_err})")

        ev_sha = (aph_ev or wb_ev or {}).get("sha256", "")
        lines = [
            f"- [{s['archive']}] {s['url']}" + (f" ({s['datetime']})" if s.get("datetime") else "")
            for s in all_snaps[:30]
        ]
        return _ok(
            f"wayback({full_u}): {len(wb_rows)} Wayback, {len(aph_snaps)} archive.ph snapshots",
            0,
            0,
            ev_sha,
            detail="\n".join(lines) or "no archived snapshots found",
        )

    dom = _clean_domain(raw_t)
    if not dom:
        return _fail(f"invalid domain: {domain_or_url!r}")
    seed_id, seed_hop, perr = _seed_and_check(graph, "domain", dom, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    url = (
        f"https://web.archive.org/cdx/search/cdx?url=*.{quote(dom)}/*"
        "&output=json&fl=original,timestamp,statuscode&collapse=urlkey&limit=200"
    )
    try:
        raw, status, _ = await _cached_fetch(url, session, fetch_fn=fetch_fn, cache_dir=cdir)
    except (aiohttp.ClientError, TimeoutError, OSError) as e:
        return _fail(f"wayback network error: {e}")
    if status >= 400:
        return _fail(f"wayback HTTP {status}")

    ev = save_evidence(raw, source_family="web_archive", tier="primary", url=url, ext="json", root=root, case=case or graph.case)
    try:
        rows = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError as e:
        return _fail(f"wayback invalid JSON: {e}")
    if not isinstance(rows, list):
        return _fail("wayback unexpected payload shape")

    host_spans: dict[str, list[str]] = {}
    for idx, row in enumerate(rows):
        if not isinstance(row, list) or not row:
            continue
        if idx == 0 and str(row[0]).lower() == "original":
            continue
        host = _clean_domain(urlsplit(str(row[0])).hostname or "")
        if not host or (host != dom and not host.endswith(f".{dom}")):
            continue
        ts = str(row[1]) if len(row) > 1 else ""
        span = host_spans.setdefault(host, [])
        if ts:
            span.append(ts)

    added_e = added_r = 0
    for host, stamps in sorted(host_spans.items()):
        attrs = {"first_seen": min(stamps), "last_seen": max(stamps)} if stamps else {}
        if host == dom:
            graph.add_entity("domain", host, hop=seed_hop, attrs=attrs)
            continue
        sub_id, created = graph.add_entity("domain", host, hop=seed_hop + 1, attrs=attrs)
        if created:
            added_e += 1
        graph.add_relation(
            sub_id,
            seed_id,
            "subdomain_of",
            attrs=attrs,
            evidence_meta=ev,
            summary=f"Wayback CDX archived URLs for {host}",
        )
        added_r += 1

    aph_snaps, aph_raw, aph_url = await _fetch_archive_ph_timemap(f"https://{dom}", session, fetch_fn=fetch_fn, cache_dir=cdir)
    aph_note = ""
    detail_lines: list[str] = []
    if aph_snaps:
        aph_ev = save_evidence(
            aph_raw, source_family="archive_today", tier="primary", url=aph_url, ext="txt", root=root, case=case or graph.case,
        )
        graph.add_evidence(aph_ev, entity_id=seed_id, summary=f"archive.ph timemap ({dom}): {len(aph_snaps)} mementos")
        graph.add_entity("domain", dom, hop=seed_hop, attrs={"archive_today_snapshots": aph_snaps[:15]})
        aph_note = f", {len(aph_snaps)} archive.ph"
        detail_lines.extend(
            f"- [archive.ph] {s['url']}" + (f" ({s['datetime']})" if s.get("datetime") else "")
            for s in aph_snaps[:20]
        )

    sample = ", ".join(sorted(h for h in host_spans if h != dom)[:8])
    return _ok(
        f"wayback({dom}): {len(host_spans)} archived hosts{aph_note} (+{added_e} new entities)"
        + (f" [{sample}]" if sample else ""),
        added_e,
        added_r,
        ev["sha256"],
        detail="\n".join(detail_lines),
    )


async def collect_github(
    query: str,
    graph: OsintGraph,
    session,
    *,
    kind: str = "user",
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Query GitHub API passively for user/org profile, repos, commit emails, and UTC activity hours."""
    if err := check_opsec("github", opsec, target=query, scope=scope):
        return _fail(err, err)
    raw_q = query.strip()
    q = raw_q.lstrip("@").lower()
    if not q or "/" in q:
        return _fail(f"invalid GitHub handle: {query!r}")
    gh_kind = "org" if kind == "org" else "user"
    seed_kind = "org" if gh_kind == "org" else "username"
    seed_id, seed_hop, perr = _seed_and_check(graph, seed_kind, q, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    headers = {"Accept": "application/vnd.github+json"}
    if tok := os.getenv("GITHUB_TOKEN", "").strip():
        headers["Authorization"] = f"Bearer {tok}"
    base_ep = "orgs" if gh_kind == "org" else "users"
    prof_url = f"https://api.github.com/{base_ep}/{quote(q)}"
    repos_url = f"https://api.github.com/{base_ep}/{quote(q)}/repos?per_page=30&sort=updated"
    events_url = f"https://api.github.com/users/{quote(q)}/events/public?per_page=30"

    try:
        p_raw, p_st, _ = await _cached_fetch(prof_url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root), headers=headers)
        if p_st >= 400:
            return _fail(f"github profile HTTP {p_st}")
        r_raw, r_st, _ = await _cached_fetch(repos_url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root), headers=headers)
        repos = json.loads(r_raw.decode("utf-8", errors="replace")) if r_st < 400 else []
        events: list = []
        if gh_kind == "user":
            e_raw, e_st, _ = await _cached_fetch(
                events_url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root), headers=headers
            )
            if e_st < 400:
                events = json.loads(e_raw.decode("utf-8", errors="replace"))
    except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as e:
        return _fail(f"github error: {e}")

    profile = json.loads(p_raw.decode("utf-8", errors="replace"))
    non_fork_repos = [
        rp for rp in (repos if isinstance(repos, list) else [])
        if isinstance(rp, dict) and not rp.get("fork") and isinstance(rp.get("full_name"), str)
    ][:5]
    commit_samples: dict[str, list] = {}
    cdir = _cache_dir(root)
    for rp in non_fork_repos:
        fn = rp["full_name"].strip()
        c_url = f"https://api.github.com/repos/{fn}/commits?per_page=30"
        with contextlib.suppress(aiohttp.ClientError, TimeoutError, OSError, ValueError):
            c_raw, c_st, _ = await _cached_fetch(c_url, session, fetch_fn=fetch_fn, cache_dir=cdir, headers=headers)
            if c_st < 400:
                c_data = json.loads(c_raw.decode("utf-8", errors="replace"))
                if isinstance(c_data, list):
                    commit_samples[fn] = c_data

    combined = json.dumps(
        {"profile": profile, "repos": repos, "events": events, "commit_samples": commit_samples},
        ensure_ascii=False,
    )
    ev = save_evidence(combined, source_family="code_host", tier="primary", url=prof_url, ext="json", root=root, case=case or graph.case)

    hour_hist: dict[str, int] = {}
    tz_hist: dict[str, int] = {}
    emails: set[str] = set()

    def _record_email(raw_em: object) -> None:
        em = str(raw_em or "").strip().lower()
        if _EMAIL_RE.fullmatch(em) and not em.endswith("noreply.github.com"):
            emails.add(em)

    def _record_ts(ts_raw: object) -> None:
        ts = str(ts_raw or "").strip()
        if m := _ISO_TZ_RE.search(ts):
            hour_hist[m.group(1)] = hour_hist.get(m.group(1), 0) + 1
            if tz := m.group(2):
                norm_tz = "+00:00" if tz == "Z" else tz
                tz_hist[norm_tz] = tz_hist.get(norm_tz, 0) + 1

    _record_email(profile.get("email"))

    for item in events if isinstance(events, list) else []:
        if not isinstance(item, dict):
            continue
        _record_ts(item.get("created_at"))
        payload = item.get("payload") or {}
        for c in payload.get("commits") or []:
            if not isinstance(c, dict):
                continue
            _record_email((c.get("author") or {}).get("email"))
            _record_email((c.get("committer") or {}).get("email"))

    for c_list in commit_samples.values():
        for c in c_list:
            if not isinstance(c, dict):
                continue
            cobj = c.get("commit") if isinstance(c.get("commit"), dict) else c
            for role in ("author", "committer"):
                meta = cobj.get(role) or {}
                if isinstance(meta, dict):
                    _record_email(meta.get("email"))
                    _record_ts(meta.get("date"))

    seed_attrs = {
        "name": profile.get("name") or "",
        "company": profile.get("company") or "",
        "location": profile.get("location") or "",
        "blog": profile.get("blog") or "",
        "hour_histogram": hour_hist,
        "tz_histogram": tz_hist,
    }
    if raw_q != q:
        seed_attrs["aliases"] = [raw_q]
    graph.add_entity(seed_kind, q, hop=seed_hop, attrs=seed_attrs)

    added_e = added_r = 0
    prof_id: int | None = None
    if gh_kind == "user":
        prof_attrs: dict = {
            "url": profile.get("html_url") or f"https://github.com/{q}",
            "hour_histogram": hour_hist,
            "tz_histogram": tz_hist,
        }
        for pk, pv in (
            ("display_name", profile.get("name")),
            ("bio", str(profile.get("bio") or "")[:300]),
            ("location", profile.get("location")),
            ("company", profile.get("company")),
            ("blog", profile.get("blog")),
            ("avatar_url", profile.get("avatar_url")),
        ):
            if pv:
                prof_attrs[pk] = pv
        prof_id, p_cr = graph.add_entity("profile", f"github:{q}", hop=min(max_hops, seed_hop + 1), attrs=prof_attrs)
        added_e += int(p_cr)
        graph.add_relation(
            seed_id, prof_id, "has_profile", evidence_meta=ev, summary=f"github profile {prof_attrs['url']}"
        )
        added_r += 1

    owner_id = prof_id if prof_id is not None else seed_id
    if blog := str(profile.get("blog") or "").strip():
        blog_dom = _clean_domain(urlsplit(blog if "://" in blog else f"https://{blog}").hostname or "")
        if blog_dom and not _is_boilerplate_domain(blog_dom):
            bid, created = graph.add_entity("domain", blog_dom, hop=seed_hop + 1)
            added_e += int(created)
            graph.add_relation(owner_id, bid, "links_to_domain", evidence_meta=ev, summary=f"GitHub bio blog {blog_dom}")
            added_r += 1

    if comp := str(profile.get("company") or "").strip().lstrip("@"):
        if gh_kind == "user":
            cid, created = graph.add_entity("org", comp, hop=seed_hop + 1)
            added_e += int(created)
            graph.add_relation(owner_id, cid, "affiliated_with", evidence_meta=ev, summary=f"GitHub profile company {comp}")
            added_r += 1

    for em in sorted(emails):
        eid, created = graph.add_entity("email", em, hop=seed_hop + 1)
        added_e += int(created)
        graph.add_relation(owner_id, eid, "uses_email", evidence_meta=ev, summary=f"GitHub public email {em}")
        if prof_id is not None:
            graph.add_relation(seed_id, eid, "uses_email", evidence_meta=ev, summary=f"GitHub public email {em}")
            added_r += 1
        added_r += 1

    repo_names: list[str] = []
    for rp in (repos if isinstance(repos, list) else [])[:15]:
        if isinstance(rp, dict) and isinstance(rp.get("full_name"), str):
            fn = rp["full_name"].strip()
            repo_names.append(fn)
            rid, created = graph.add_entity(
                "repo", fn, hop=seed_hop + 1, attrs={"url": rp.get("html_url") or "", "fork": bool(rp.get("fork"))}
            )
            added_e += int(created)
            graph.add_relation(seed_id, rid, "owns_repo", evidence_meta=ev, summary=f"GitHub repository {fn}")
            added_r += 1

    tz_note = f", tz={dict(sorted(tz_hist.items()))}" if tz_hist else ""
    return _ok(
        f"github({gh_kind}:{q}): {len(repo_names)} repos, {len(emails)} emails, active UTC hours={dict(sorted(hour_hist.items()))}{tz_note}",
        added_e,
        added_r,
        ev["sha256"],
    )


def collect_git_local(
    repo_path: str,
    graph: OsintGraph,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
) -> dict:
    """Extract author emails, names, and timezone/hour chronolocation from a local git repository."""
    if err := check_opsec("git_local", opsec, target=repo_path, scope=scope):
        return _fail(err, err)
    rpath = Path(repo_path).expanduser().resolve()
    if not (rpath / ".git").exists():
        return _fail(f"not a git repository: {rpath}")

    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    proc = subprocess.run(
        ["git", "-C", str(rpath), "-c", "core.fsmonitor=false", "log", "--format=%ae|%an|%aI", "-n", "500"],
        capture_output=True,
        text=True,
        timeout=15,
        env=env,
    )
    if proc.returncode != 0:
        return _fail(f"git log failed ({proc.returncode}): {proc.stderr.strip()[:200]}")

    ev = save_evidence(
        proc.stdout,
        source_family="git_commit",
        tier="primary",
        url=f"git://{rpath.name}",
        ext="txt",
        root=root,
        case=case or graph.case,
    )
    seed_id, seed_hop, perr = _seed_and_check(graph, "repo", rpath.name, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    authors: dict[str, dict] = {}
    tz_hist: dict[str, int] = {}
    hour_hist: dict[str, int] = {}
    for line in proc.stdout.splitlines():
        parts = line.split("|", 2)
        if len(parts) != 3:
            continue
        email, name, iso = parts[0].strip().lower(), parts[1].strip(), parts[2].strip()
        if not email:
            continue
        info = authors.setdefault(email, {"names": set(), "commits": 0, "tz": {}})
        info["commits"] += 1
        if name:
            info["names"].add(name)
        if m := _ISO_TZ_RE.search(iso):
            hr, tz = m.group(1), (m.group(2) or "Z")
            hour_hist[hr] = hour_hist.get(hr, 0) + 1
            tz_hist[tz] = tz_hist.get(tz, 0) + 1
            info["tz"][tz] = info["tz"].get(tz, 0) + 1

    graph.add_entity("repo", rpath.name, hop=seed_hop, attrs={"tz_histogram": tz_hist, "hour_histogram": hour_hist})
    added_e = added_r = 0
    for em, info in sorted(authors.items()):
        eid, created = graph.add_entity(
            "email",
            em,
            hop=seed_hop + 1,
            attrs={"names": sorted(info["names"]), "commits": info["commits"], "tz": info["tz"]},
        )
        added_e += int(created)
        graph.add_relation(
            eid,
            seed_id,
            "authored_in",
            attrs={"commits": info["commits"], "names": sorted(info["names"])},
            evidence_meta=ev,
            summary=f"{info['commits']} git commit(s) by {em}",
        )
        added_r += 1

    return _ok(
        f"git_local({rpath.name}): {len(authors)} author emails, tz={tz_hist}",
        added_e,
        added_r,
        ev["sha256"],
    )


async def collect_gravatar(
    email: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Query Gravatar profile JSON by email MD5 (secondary source for corroboration/leads)."""
    if err := check_opsec("gravatar", opsec, target=email, scope=scope):
        return _fail(err, err)
    em = email.strip().lower()
    if not _EMAIL_RE.fullmatch(em):
        return _fail(f"invalid email: {email!r}")
    seed_id, seed_hop, perr = _seed_and_check(graph, "email", em, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    digest = hashlib.md5(em.encode("utf-8")).hexdigest()
    url = f"https://gravatar.com/{digest}.json"
    try:
        raw, status, _ = await _cached_fetch(url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root))
    except (aiohttp.ClientError, TimeoutError, OSError) as e:
        return _fail(f"gravatar error: {e}")
    if status == 404:
        return _ok(f"gravatar({em}): no profile (404)", 0, 0, "")
    if status >= 400:
        return _fail(f"gravatar HTTP {status}")

    ev = save_evidence(raw, source_family="gravatar", tier="secondary", url=url, ext="json", root=root, case=case or graph.case)
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError as e:
        return _fail(f"gravatar invalid JSON: {e}")

    added_e = added_r = 0
    for entry in (data.get("entry") or []) if isinstance(data, dict) else []:
        if not isinstance(entry, dict):
            continue
        usernames: list[tuple[str, str]] = []
        if pref := str(entry.get("preferredUsername") or "").strip():
            usernames.append((pref, "gravatar"))
        for acc in entry.get("accounts") or []:
            if isinstance(acc, dict) and isinstance(acc.get("username"), str) and acc["username"].strip():
                usernames.append((acc["username"].strip(), str(acc.get("shortname") or "account")))
        for uname, plat in usernames:
            uid, created = graph.add_entity("username", uname, hop=seed_hop + 1, attrs={"platform": plat})
            added_e += int(created)
            graph.add_relation(
                seed_id,
                uid,
                "gravatar_profile",
                attrs={"platform": plat},
                evidence_meta=ev,
                summary=f"Gravatar linked {plat} username {uname}",
            )
            added_r += 1
        for u in entry.get("urls") or []:
            val = str(u.get("value") or "") if isinstance(u, dict) else ""
            dom = _clean_domain(urlsplit(val if "://" in val else f"https://{val}").hostname or "")
            if dom:
                did, created = graph.add_entity("domain", dom, hop=seed_hop + 1)
                added_e += int(created)
                graph.add_relation(
                    seed_id,
                    did,
                    "links_to_domain",
                    evidence_meta=ev,
                    summary=f"Gravatar profile URL domain {dom}",
                )
                added_r += 1

    return _ok(
        f"gravatar({em}): +{added_e} entities, +{added_r} links (tier=secondary)",
        added_e,
        added_r,
        ev["sha256"],
    )


def _vcard_fn(vcard: list) -> str:
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return ""
    for prop in vcard[1]:
        if isinstance(prop, list) and len(prop) >= 4 and prop[0] in ("fn", "org"):
            return str(prop[3]).strip()
    return ""


async def collect_rdap(
    target: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Query RDAP registry (rdap.org) for domain or IP ownership, org, CIDR, and nameservers."""
    if err := check_opsec("rdap", opsec, target=target, scope=scope):
        return _fail(err, err)
    raw_t = target.strip()
    try:
        ip = ipaddress.ip_address(raw_t)
        t_kind, norm, url = "ip", str(ip), f"https://rdap.org/ip/{quote(str(ip))}"
    except ValueError:
        dom = _clean_domain(raw_t)
        if not dom:
            return _fail(f"invalid RDAP target: {target!r}")
        if gerr := _check_person_infra_guard(dom, scope, graph):
            return _fail(gerr, blocked="person_mode_infra_guard")
        t_kind, norm, url = "domain", dom, f"https://rdap.org/domain/{quote(dom)}"

    seed_id, seed_hop, perr = _seed_and_check(graph, t_kind, norm, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    try:
        raw, status, _ = await _cached_fetch(url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root))
    except (aiohttp.ClientError, TimeoutError, OSError) as e:
        return _fail(f"rdap network error: {e}")
    if status >= 400:
        return _fail(f"rdap HTTP {status}")

    ev = save_evidence(raw, source_family="rdap", tier="primary", url=url, ext="json", root=root, case=case or graph.case)
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError as e:
        return _fail(f"rdap invalid JSON: {e}")

    attrs: dict[str, object] = {}
    for k in ("handle", "name", "country", "startAddress", "endAddress"):
        if data.get(k):
            attrs[k] = data[k]
    if events := data.get("events"):
        ev_list: list[dict[str, object]] = []
        for ev_row in events:
            if not isinstance(ev_row, dict) or not ev_row.get("eventAction"):
                continue
            act = str(ev_row.get("eventAction"))
            dt = str(ev_row.get("eventDate") or "")
            ev_list.append({act: dt})
            low_act = act.lower()
            if low_act == "registration" and dt and "created" not in attrs:
                attrs["created"] = dt
            elif low_act in ("last changed", "last update of rdap database") and dt and "updated" not in attrs:
                attrs["updated"] = dt
            elif low_act == "transfer" and dt:
                attrs["transferred"] = dt
        attrs["events"] = ev_list
    prev_ent = graph.get_entity(t_kind, norm)
    prev_reg = str(((prev_ent or {}).get("attrs") or {}).get("registrant") or "").strip()
    graph.add_entity(t_kind, norm, hop=seed_hop, attrs=attrs)

    added_e = added_r = 0
    for ent in data.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        roles = [str(r) for r in (ent.get("roles") or [])]
        org_name = _vcard_fn(ent.get("vcardArray") or [])
        if org_name:
            if any(r.lower() in ("registrant", "admin", "owner") for r in roles) or not roles:
                reg_upd: dict[str, object] = {"registrant": org_name}
                if prev_reg and prev_reg.lower() != org_name.lower():
                    reg_upd["prev_registrant"] = prev_reg
                graph.add_entity(t_kind, norm, hop=seed_hop, attrs=reg_upd)
            oid, created = graph.add_entity("org", org_name, hop=seed_hop + 1, attrs={"roles": roles})
            added_e += int(created)
            graph.add_relation(
                seed_id,
                oid,
                "registered_to",
                attrs={"roles": roles},
                evidence_meta=ev,
                summary=f"RDAP {', '.join(roles) or 'entity'}: {org_name}",
            )
            added_r += 1

    for ns in data.get("nameservers") or []:
        if not isinstance(ns, dict):
            continue
        ns_dom = _clean_domain(str(ns.get("ldhName") or ""))
        if ns_dom:
            nid, created = graph.add_entity("domain", ns_dom, hop=seed_hop + 1)
            added_e += int(created)
            graph.add_relation(
                nid,
                seed_id,
                "nameserver_of",
                evidence_meta=ev,
                summary=f"RDAP nameserver {ns_dom}",
            )
            added_r += 1

    return _ok(
        f"rdap({norm}): handle={attrs.get('handle') or attrs.get('name') or '-'}, +{added_e} entities, +{added_r} links",
        added_e,
        added_r,
        ev["sha256"],
    )


_DOH_RESOLVERS: tuple[tuple[str, dict[str, str]], ...] = (
    ("https://dns.google/resolve", {"Accept": "application/dns-json"}),
    ("https://cloudflare-dns.com/dns-query", {"Accept": "application/dns-json"}),
    ("https://dns9.quad9.net:5053/dns-query", {"Accept": "application/dns-json"}),
)
_CLOUD_TAKEOVER_SUFFIXES: tuple[str, ...] = (
    ".github.io",
    ".herokuapp.com",
    ".s3.amazonaws.com",
    ".s3-website-",
    ".cloudfront.net",
    ".azurewebsites.net",
    ".cloudapp.net",
    ".trafficmanager.net",
    ".netlify.app",
    ".vercel.app",
    ".pantheonsite.io",
    ".ghost.io",
    ".myshopify.com",
    ".zendesk.com",
    ".unbouncepages.com",
    ".surge.sh",
    ".bitbucket.io",
    ".fastly.net",
)
_SAAS_TXT_MAP: tuple[tuple[str, str], ...] = (
    ("google-site-verification=", "google-workspace"),
    ("atlassian-domain-verification=", "atlassian"),
    ("MS=", "microsoft-365"),
    ("facebook-domain-verification=", "meta"),
    ("apple-domain-verification=", "apple"),
    ("docusign=", "docusign"),
    ("stripe-verification=", "stripe"),
    ("slack-domain-verification=", "slack"),
    ("hubspot-developer-verification=", "hubspot"),
    ("adobe-idp-site-verification=", "adobe"),
    ("openai-domain-verification=", "openai"),
    ("anthropic-domain-verification=", "anthropic"),
    ("ZOOM_verify_", "zoom"),
    ("have-i-been-pwned-verification=", "hibp"),
    ("docker-verification=", "docker"),
    ("miro-verification=", "miro"),
    ("notion-domain-verification=", "notion"),
)
_COMMON_SRV: tuple[str, ...] = (
    "_sip._tls",
    "_sips._tcp",
    "_xmpp-client._tcp",
    "_xmpp-server._tcp",
    "_autodiscover._tcp",
    "_caldavs._tcp",
    "_carddavs._tcp",
    "_imaps._tcp",
    "_submission._tcp",
)


def _join_txt_data(raw_data: str) -> str:
    """Join multi-string quoted TXT segments returned by DoH JSON."""
    s = str(raw_data or "").strip()
    if '"' in s:
        chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', s)
        if chunks:
            return "".join(c.replace('\\"', '"') for c in chunks).strip()
    return s.strip('"').strip()


def _soa_rname_to_email(rname: str) -> str:
    """Convert DNS SOA rname (e.g. hostmaster.acme.example.) into an email address."""
    raw = str(rname or "").strip().rstrip(".")
    if not raw or "." not in raw:
        return ""
    if "@" in raw:
        return raw.lower()
    # Respect backslash-escaped dots in the local part if present
    parts = re.split(r"(?<!\\)\.", raw, maxsplit=1)
    if len(parts) != 2 or not parts[0] or not parts[1] or "." not in parts[1]:
        return ""
    local = parts[0].replace(r"\.", ".")
    candidate = f"{local}@{parts[1]}".lower()
    return candidate if _EMAIL_RE.fullmatch(candidate) else ""


def _is_cloud_takeover_host(host: str) -> bool:
    low = host.lower().rstrip(".")
    return any(low.endswith(sfx) or (sfx == ".s3-website-" and sfx in low) for sfx in _CLOUD_TAKEOVER_SUFFIXES)


async def _doh_query(
    name: str,
    rtype: str,
    session,
    *,
    fetch_fn=None,
    cache_dir: Path | None = None,
) -> tuple[dict, str | None]:
    """Query DoH across fallback resolvers (dns.google -> cloudflare -> quad9) on 429/5xx/timeouts."""
    last_err: str | None = None
    for base_url, headers in _DOH_RESOLVERS:
        url = f"{base_url}?name={quote(name)}&type={rtype}"
        try:
            raw, status, _ = await _cached_fetch(
                url, session, fetch_fn=fetch_fn, cache_dir=cache_dir, headers=headers
            )
        except (aiohttp.ClientError, TimeoutError, OSError) as e:
            last_err = str(e)
            continue
        if status == 429 or status >= 500:
            last_err = f"HTTP {status} from {urlsplit(base_url).hostname}"
            continue
        if status >= 400:
            return {}, None
        try:
            payload = json.loads(raw.decode("utf-8", errors="replace"))
            if isinstance(payload, dict):
                return payload, None
        except ValueError:
            last_err = f"invalid JSON from {urlsplit(base_url).hostname}"
            continue
    return {}, last_err


async def detect_dns_wildcard(
    domain: str,
    session,
    *,
    fetch_fn=None,
    cache_dir: Path | None = None,
) -> frozenset[str]:
    """Probe two random non-existent subdomains to fingerprint wildcard DNS targets."""
    probe_sets: list[set[str]] = []
    for _ in range(2):
        probe_host = f"{uuid.uuid4().hex[:12]}.{domain}"
        vals: set[str] = set()
        for rtype in ("A", "AAAA", "CNAME"):
            payload, _ = await _doh_query(probe_host, rtype, session, fetch_fn=fetch_fn, cache_dir=cache_dir)
            for ans in payload.get("Answer") or []:
                if not isinstance(ans, dict):
                    continue
                val = str(ans.get("data") or "").strip().strip('"')
                if rtype in ("A", "AAAA"):
                    with contextlib.suppress(ValueError):
                        vals.add(str(ipaddress.ip_address(val)))
                else:
                    cn = _clean_domain(val)
                    if cn:
                        vals.add(cn)
        probe_sets.append(vals)
    if len(probe_sets) == 2 and probe_sets[0] and probe_sets[1]:
        return frozenset(probe_sets[0] & probe_sets[1])
    return frozenset()


def _parse_caa_record(val: str) -> tuple[str, str]:
    m = re.match(r'^\d+\s+([A-Za-z0-9_-]+)\s+"?([^"]+)"?$', val.strip())
    if not m:
        return "", ""
    return m.group(1).lower(), m.group(2).strip().rstrip(".").lower()


async def collect_dns(
    domain: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Resolve DNS via multi-DoH fallback with wildcard filtering, CNAME chains, recursive SPF, SOA/CAA/SRV/PTR."""
    if err := check_opsec("dns", opsec, target=domain, scope=scope):
        return _fail(err, err)
    dom = _clean_domain(domain)
    if not dom:
        return _fail(f"invalid domain: {domain!r}")
    if gerr := _check_person_infra_guard(dom, scope, graph):
        return _fail(gerr, blocked="person_mode_infra_guard")
    seed_id, seed_hop, perr = _seed_and_check(graph, "domain", dom, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    cdir = _cache_dir(root)
    wildcard_fp = await detect_dns_wildcard(dom, session, fetch_fn=fetch_fn, cache_dir=cdir)

    rtypes = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA")
    bundles: dict[str, dict] = {}
    for rtype in rtypes:
        payload, derr = await _doh_query(dom, rtype, session, fetch_fn=fetch_fn, cache_dir=cdir)
        if derr and not bundles and rtype == "A":
            return _fail(f"dns network error on {rtype}: {derr}")
        if payload:
            bundles[rtype] = payload

    ev_url = f"https://dns.google/resolve?name={quote(dom)}"
    ev = save_evidence(
        json.dumps(bundles, ensure_ascii=False),
        source_family="dns_resolver",
        tier="primary",
        url=ev_url,
        ext="json",
        root=root,
        case=case or graph.case,
    )

    added_e = added_r = 0
    spf_includes: list[str] = []
    spf_cidrs: list[str] = []
    txt_verifications: list[str] = []
    services_seen: list[str] = []
    ips_seen: list[str] = []
    dangling_cnames: list[str] = []
    soa_emails: list[str] = []
    caa_records: list[str] = []
    srv_records: list[str] = []
    ptr_hosts: list[str] = []
    wildcard_filtered: list[str] = []
    raw_spfs: list[str] = []
    cname_seeds: list[tuple[int, str, str]] = []

    def _add_ip(src_id: int, ip_val: str, rtype: str) -> None:
        nonlocal added_e, added_r
        with contextlib.suppress(ValueError):
            ip_s = str(ipaddress.ip_address(ip_val))
            ips_seen.append(ip_s)
            iid, created = graph.add_entity("ip", ip_s, hop=seed_hop + 1)
            added_e += int(created)
            graph.add_relation(
                src_id, iid, "resolves_to", attrs={"rtype": rtype}, evidence_meta=ev, summary=f"DNS {rtype} -> {ip_s}"
            )
            added_r += 1

    def _process_txt(raw_val: str) -> None:
        nonlocal added_e, added_r
        joined = _join_txt_data(raw_val)
        if not joined:
            return
        if "v=spf1" in joined.lower():
            raw_spfs.append(joined)
        for prefix, svc_name in _SAAS_TXT_MAP:
            if prefix in joined:
                txt_verifications.append(joined[:120])
                services_seen.append(svc_name)
                svcid, created = graph.add_entity(
                    "service", svc_name, hop=seed_hop + 1, attrs={"verification": joined[:120]}
                )
                added_e += int(created)
                graph.add_relation(
                    seed_id,
                    svcid,
                    "uses_service",
                    evidence_meta=ev,
                    summary=f"DNS TXT verification ({svc_name})",
                )
                added_r += 1
                break

    for rtype, payload in bundles.items():
        for ans in payload.get("Answer") or []:
            if not isinstance(ans, dict):
                continue
            raw_val = str(ans.get("data") or "").strip()
            if not raw_val:
                continue
            val = _join_txt_data(raw_val) if rtype == "TXT" else raw_val.strip().strip('"')
            if not val:
                continue
            if rtype in ("A", "AAAA"):
                _add_ip(seed_id, val, rtype)
            elif rtype == "MX":
                mx_host = _clean_domain(val.split()[-1])
                if mx_host:
                    mid, created = graph.add_entity("domain", mx_host, hop=seed_hop + 1)
                    added_e += int(created)
                    graph.add_relation(mid, seed_id, "mx_for", evidence_meta=ev, summary=f"DNS MX {mx_host}")
                    added_r += 1
            elif rtype == "NS":
                ns_host = _clean_domain(val)
                if ns_host:
                    nid, created = graph.add_entity("domain", ns_host, hop=seed_hop + 1)
                    added_e += int(created)
                    graph.add_relation(nid, seed_id, "ns_for", evidence_meta=ev, summary=f"DNS NS {ns_host}")
                    added_r += 1
            elif rtype == "CNAME":
                cn = _clean_domain(val)
                if cn:
                    cid, created = graph.add_entity("domain", cn, hop=seed_hop + 1)
                    added_e += int(created)
                    graph.add_relation(seed_id, cid, "cname_to", evidence_meta=ev, summary=f"DNS CNAME -> {cn}")
                    added_r += 1
                    cname_seeds.append((seed_id, dom, cn))
            elif rtype == "TXT":
                _process_txt(raw_val)
            elif rtype == "SOA":
                parts = val.split()
                if len(parts) >= 2:
                    mname = _clean_domain(parts[0])
                    if mname:
                        mid, created = graph.add_entity("domain", mname, hop=seed_hop + 1)
                        added_e += int(created)
                        graph.add_relation(mid, seed_id, "soa_mname", evidence_meta=ev, summary=f"DNS SOA mname {mname}")
                        added_r += 1
                    soa_email = _soa_rname_to_email(parts[1])
                    if soa_email:
                        soa_emails.append(soa_email)
                        eid, created = graph.add_entity("email", soa_email, hop=seed_hop + 1)
                        added_e += int(created)
                        graph.add_relation(
                            eid, seed_id, "soa_contact_for", evidence_meta=ev, summary=f"DNS SOA contact {soa_email}"
                        )
                        added_r += 1
            elif rtype == "CAA":
                caa_records.append(val[:120])
                tag, ca_val = _parse_caa_record(val)
                if tag in ("issue", "issuewild") and ca_val and ca_val != ";":
                    ca_dom = _clean_domain(ca_val.split(";")[0])
                    if ca_dom:
                        caid, created = graph.add_entity("domain", ca_dom, hop=seed_hop + 1)
                        added_e += int(created)
                        graph.add_relation(
                            seed_id,
                            caid,
                            "caa_allows",
                            attrs={"tag": tag},
                            evidence_meta=ev,
                            summary=f"DNS CAA {tag} {ca_dom}",
                        )
                        added_r += 1

    # Recursive SPF resolution (include: / redirect= up to depth 3, plus ip4:/ip6: CIDRs)
    spf_queue: list[tuple[int, str, str, int]] = [(seed_id, dom, txt, 0) for txt in raw_spfs]
    visited_spf: set[str] = {dom}
    while spf_queue:
        src_id, _cur_dom, spf_txt, depth = spf_queue.pop(0)
        for cidr_raw in re.findall(r"\bip[46]:([^\s]+)", spf_txt, flags=re.I):
            with contextlib.suppress(ValueError):
                net = ipaddress.ip_network(cidr_raw.strip(), strict=False)
                cidr_s = str(net)
                if cidr_s not in spf_cidrs:
                    spf_cidrs.append(cidr_s)
                if net.num_addresses == 1:
                    ip_s = str(net.network_address)
                    iid, created = graph.add_entity("ip", ip_s, hop=seed_hop + 1)
                    added_e += int(created)
                    graph.add_relation(src_id, iid, "spf_allows", evidence_meta=ev, summary=f"SPF allows {ip_s}")
                    added_r += 1
                else:
                    cid_ent, created = graph.add_entity("cidr", cidr_s, hop=seed_hop + 1)
                    added_e += int(created)
                    graph.add_relation(src_id, cid_ent, "spf_allows", evidence_meta=ev, summary=f"SPF CIDR {cidr_s}")
                    added_r += 1

        if depth >= 3:
            continue
        targets = re.findall(r"\b(?:include:|redirect=)([A-Za-z0-9_.-]+)", spf_txt, flags=re.I)
        for inc in targets:
            inc_dom = _clean_domain(inc)
            if not inc_dom:
                continue
            spf_includes.append(inc_dom)
            sid2, created = graph.add_entity("domain", inc_dom, hop=seed_hop + 1)
            added_e += int(created)
            graph.add_relation(
                src_id, sid2, "spf_includes", evidence_meta=ev, summary=f"SPF include/redirect {inc_dom}"
            )
            added_r += 1
            if inc_dom not in visited_spf:
                visited_spf.add(inc_dom)
                sub_txt_payload, _ = await _doh_query(inc_dom, "TXT", session, fetch_fn=fetch_fn, cache_dir=cdir)
                for ans in sub_txt_payload.get("Answer") or []:
                    if isinstance(ans, dict):
                        sub_val = _join_txt_data(str(ans.get("data") or ""))
                        if "v=spf1" in sub_val.lower():
                            spf_queue.append((sid2, inc_dom, sub_val, depth + 1))

    # Candidate subdomains already in graph: apply wildcard DNS filter and gather CNAMEs/IPs
    sub_rows = graph.conn.execute(
        "SELECT id, value, hop FROM entities WHERE kind='domain' AND value LIKE ? LIMIT 20",
        (f"%.{dom}",),
    ).fetchall()
    for srow in sub_rows:
        sub_id, sub_dom, sub_hop = int(srow["id"]), str(srow["value"]), int(srow["hop"])
        sub_vals: set[str] = set()
        sub_ips: list[tuple[str, str]] = []
        sub_cnames: list[str] = []
        for rt in ("A", "AAAA", "CNAME"):
            spay, _ = await _doh_query(sub_dom, rt, session, fetch_fn=fetch_fn, cache_dir=cdir)
            for ans in spay.get("Answer") or []:
                if not isinstance(ans, dict):
                    continue
                val = str(ans.get("data") or "").strip().strip('"')
                if rt in ("A", "AAAA"):
                    with contextlib.suppress(ValueError):
                        ip_s = str(ipaddress.ip_address(val))
                        sub_vals.add(ip_s)
                        sub_ips.append((rt, ip_s))
                else:
                    cn = _clean_domain(val)
                    if cn:
                        sub_vals.add(cn)
                        sub_cnames.append(cn)
        if not sub_vals:
            continue
        if wildcard_fp and sub_vals.issubset(wildcard_fp):
            # Keep only if subdomain has unique MX / TXT / SRV records
            has_unique = False
            for rt in ("MX", "TXT", "SRV"):
                upay, _ = await _doh_query(sub_dom, rt, session, fetch_fn=fetch_fn, cache_dir=cdir)
                if upay.get("Answer"):
                    has_unique = True
                    break
            if not has_unique:
                wildcard_filtered.append(sub_dom)
                graph.add_entity("domain", sub_dom, hop=sub_hop, attrs={"wildcard_filtered": True})
                continue
        for rt, ip_s in sub_ips:
            _add_ip(sub_id, ip_s, rt)
        for cn in sub_cnames:
            cid, created = graph.add_entity("domain", cn, hop=min(max_hops, sub_hop + 1))
            added_e += int(created)
            graph.add_relation(sub_id, cid, "cname_to", evidence_meta=ev, summary=f"DNS CNAME -> {cn}")
            added_r += 1
            cname_seeds.append((sub_id, sub_dom, cn))

    # Follow CNAME chains (up to 5 hops) & flag dangling cloud CNAMEs terminating in NXDOMAIN
    for orig_id, orig_dom, first_cn in cname_seeds:
        cur_id = orig_id
        cur_host = first_cn
        visited_cn = {orig_dom, first_cn}
        leaf_host = first_cn
        # Advance first hop entity id
        first_ent = graph.get_entity("domain", first_cn)
        if first_ent:
            cur_id = int(first_ent["id"])
        for _ in range(4):
            cn_pay, _ = await _doh_query(cur_host, "CNAME", session, fetch_fn=fetch_fn, cache_dir=cdir)
            next_cn = ""
            for ans in cn_pay.get("Answer") or []:
                if isinstance(ans, dict):
                    cand = _clean_domain(str(ans.get("data") or ""))
                    if cand and cand not in visited_cn:
                        next_cn = cand
                        break
            if not next_cn:
                break
            visited_cn.add(next_cn)
            nid, created = graph.add_entity("domain", next_cn, hop=seed_hop + 1)
            added_e += int(created)
            graph.add_relation(cur_id, nid, "cname_to", evidence_meta=ev, summary=f"DNS CNAME chain -> {next_cn}")
            added_r += 1
            cur_id, cur_host, leaf_host = nid, next_cn, next_cn
        a_pay, _ = await _doh_query(leaf_host, "A", session, fetch_fn=fetch_fn, cache_dir=cdir)
        if a_pay and int(a_pay.get("Status", 0)) == 3 and _is_cloud_takeover_host(leaf_host):
            dangling_cnames.append(f"{orig_dom}->{leaf_host}")
            leaf_ent = graph.get_entity("domain", leaf_host)
            leaf_id = int(leaf_ent["id"]) if leaf_ent else cur_id
            graph.add_relation(
                orig_id,
                leaf_id,
                "dangling_cname",
                attrs={"dangling_cname": True, "takeover_surface": leaf_host},
                evidence_meta=ev,
                summary=f"Dangling CNAME NXDOMAIN takeover surface: {orig_dom} -> {leaf_host}",
            )
            added_r += 1

    # Common SRV lookups
    for prefix in _COMMON_SRV:
        srv_name = f"{prefix}.{dom}"
        srv_pay, _ = await _doh_query(srv_name, "SRV", session, fetch_fn=fetch_fn, cache_dir=cdir)
        for ans in srv_pay.get("Answer") or []:
            if not isinstance(ans, dict):
                continue
            parts = str(ans.get("data") or "").strip().split()
            if len(parts) >= 4:
                port = parts[2]
                target_dom = _clean_domain(parts[3])
                if target_dom:
                    srv_records.append(f"{prefix}:{port}->{target_dom}")
                    tid, created = graph.add_entity("domain", target_dom, hop=seed_hop + 1)
                    added_e += int(created)
                    graph.add_relation(
                        seed_id,
                        tid,
                        "srv_target",
                        attrs={"srv": prefix, "port": port},
                        evidence_meta=ev,
                        summary=f"DNS SRV {prefix}:{port} -> {target_dom}",
                    )
                    added_r += 1

    # Reverse PTR lookups on non-CDN public IPs
    for ip_s in sorted(set(ips_seen))[:10]:
        if detect_noise("ip", ip_s):
            continue
        with contextlib.suppress(ValueError):
            rev_name = ipaddress.ip_address(ip_s).reverse_pointer
            ptr_pay, _ = await _doh_query(rev_name, "PTR", session, fetch_fn=fetch_fn, cache_dir=cdir)
            ip_ptrs: list[str] = []
            ip_ent = graph.get_entity("ip", ip_s)
            for ans in ptr_pay.get("Answer") or []:
                if not isinstance(ans, dict):
                    continue
                ptr_dom = _clean_domain(str(ans.get("data") or ""))
                if ptr_dom:
                    ip_ptrs.append(ptr_dom)
                    ptr_hosts.append(f"{ip_s}->{ptr_dom}")
                    pid, created = graph.add_entity("domain", ptr_dom, hop=seed_hop + 1)
                    added_e += int(created)
                    if ip_ent:
                        graph.add_relation(
                            int(ip_ent["id"]), pid, "ptr_for", evidence_meta=ev, summary=f"PTR {ip_s} -> {ptr_dom}"
                        )
                        added_r += 1
            if ip_ptrs:
                graph.add_entity("ip", ip_s, hop=seed_hop + 1, attrs={"ptr_records": sorted(set(ip_ptrs))})

    dom_attrs: dict = {}
    if spf_includes:
        dom_attrs["spf_includes"] = sorted(set(spf_includes))
    if spf_cidrs:
        dom_attrs["spf_cidrs"] = sorted(set(spf_cidrs))
    if txt_verifications:
        dom_attrs["txt_verifications"] = sorted(set(txt_verifications))
    if services_seen:
        dom_attrs["saas_services"] = sorted(set(services_seen))
    if soa_emails:
        dom_attrs["soa_emails"] = sorted(set(soa_emails))
    if caa_records:
        dom_attrs["caa_records"] = sorted(set(caa_records))
    if srv_records:
        dom_attrs["srv_records"] = sorted(set(srv_records))
    if wildcard_fp:
        dom_attrs["wildcard_fingerprint"] = sorted(wildcard_fp)
    if wildcard_filtered:
        dom_attrs["wildcard_filtered"] = sorted(set(wildcard_filtered))
    if dangling_cnames:
        dom_attrs["dangling_cnames"] = sorted(set(dangling_cnames))
    if dom_attrs:
        graph.add_entity("domain", dom, hop=seed_hop, attrs=dom_attrs)

    flags = []
    if dangling_cnames:
        flags.append(f"DANGLING_CNAME={dangling_cnames}")
    if wildcard_filtered:
        flags.append(f"wildcard_filtered={len(wildcard_filtered)}")
    if ptr_hosts:
        flags.append(f"PTR={len(ptr_hosts)}")
    flag_str = f", {'; '.join(flags)}" if flags else ""
    return _ok(
        f"dns({dom}): IPs={ips_seen[:5]}, spf_includes={len(spf_includes)}, txt_verif={len(txt_verifications)}, +{added_e} entities{flag_str}",
        added_e,
        added_r,
        ev["sha256"],
    )


async def collect_http_trackers(
    target: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Actively fetch target HTML/headers (requires --opsec active and scope) to extract tracker IDs."""
    raw_t = target.strip()
    url = raw_t if "://" in raw_t else f"https://{raw_t}"
    host = _clean_domain(urlsplit(url).hostname or "")
    if not host:
        return _fail(f"invalid URL/host: {target!r}")
    if err := check_opsec("http_trackers", opsec, target=host, scope=scope):
        return _fail(err, err)
    seed_id, seed_hop, perr = _seed_and_check(graph, "domain", host, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    try:
        raw, status, resp_headers = await _cached_fetch(url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root))
    except (aiohttp.ClientError, TimeoutError, OSError) as e:
        return _fail(f"http_trackers error: {e}")
    if status >= 500:
        return _fail(f"http_trackers HTTP {status}")

    ev = save_evidence(raw, source_family="http_active", tier="primary", url=url, ext="html", root=root, case=case or graph.case)
    html = raw.decode("utf-8", errors="replace")
    trackers: set[tuple[str, str]] = set()
    for t_kind, rx in _TRACKER_PATTERNS:
        for m in rx.findall(html):
            val = m if isinstance(m, str) else m[0]
            trackers.add((t_kind, f"{t_kind}:{val}" if t_kind == "ym" else val))

    srv_attrs = {k: resp_headers[k] for k in ("server", "x-powered-by") if k in resp_headers}
    if srv_attrs:
        graph.add_entity("domain", host, hop=seed_hop, attrs=srv_attrs)

    added_e = added_r = 0
    for t_kind, tid_val in sorted(trackers):
        tid_id, created = graph.add_entity("tracker_id", tid_val, hop=seed_hop + 1, attrs={"tracker_kind": t_kind})
        added_e += int(created)
        graph.add_relation(
            seed_id,
            tid_id,
            "uses_tracker",
            attrs={"tracker_kind": t_kind},
            evidence_meta=ev,
            summary=f"HTTP HTML embeds tracker {tid_val}",
        )
        added_r += 1

    return _ok(
        f"http_trackers({host}): HTTP {status}, trackers={[v for _, v in sorted(trackers)]}",
        added_e,
        added_r,
        ev["sha256"],
    )


_KEYID_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{8,40}$")


async def collect_pgp(
    query: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Query OpenPGP HKP keyservers (keys.openpgp.org for email/keyid, keyserver.ubuntu.com for handles)."""
    if err := check_opsec("pgp", opsec, target=query, scope=scope):
        return _fail(err, err)
    raw_q = query.strip()
    q = raw_q.lstrip("@")
    if not q:
        return _fail("empty PGP query")
    if _is_generic_pgp_query(q):
        return _ok(f"pgp({q}): skipped generic single-name query (pair with surname, handle, or email)", 0, 0, "")
    is_email = bool(_EMAIL_RE.fullmatch(q))
    is_keyid = bool(_KEYID_RE.fullmatch(q))
    should_ingest = is_email or is_keyid
    seed_kind = "email" if is_email else "username"
    seed_id: int | None = None
    seed_hop = 0
    if should_ingest:
        seed_id, seed_hop, perr = _seed_and_check(graph, seed_kind, q, max_hops)
        if seed_id is None:
            return _fail(perr, perr)
    elif existing := graph.get_entity("username", q):
        if int(existing["hop"]) >= max_hops:
            return _fail(
                f"pivot blocked for username:{q} (hop_budget:{existing['hop']}>={max_hops})",
                "hop_budget",
            )
        seed_hop = int(existing["hop"])

    urls = (
        [
            f"https://keys.openpgp.org/pks/lookup?op=index&options=mr&search={quote(q)}",
            f"https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search={quote(q)}",
        ]
        if should_ingest
        else [f"https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search={quote(q)}"]
    )
    raw = b""
    status = 404
    used_url = urls[-1]
    for url in urls:
        used_url = url
        try:
            raw, status, _ = await _cached_fetch(url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root))
        except (aiohttp.ClientError, TimeoutError, OSError) as e:
            if url == urls[-1]:
                return _fail(f"pgp network error: {e}")
            continue
        if status < 400:
            break
        if status in (400, 404):
            continue
        return _fail(f"pgp HTTP {status}")

    if status in (400, 404):
        return _ok(f"pgp({q}): no key found ({status})", 0, 0, "")

    ev = save_evidence(raw, source_family="pgp_keyserver", tier="primary", url=used_url, ext="txt", root=root, case=case or graph.case)
    text = raw.decode("utf-8", errors="replace")

    keys: list[str] = []
    emails: set[str] = set()
    parsed_lines: list[str] = []
    cur_key_id: int | None = None
    added_e = added_r = 0

    for line in text.splitlines():
        parts = line.split(":")
        tag = parts[0].strip().lower()
        if tag == "pub" and len(parts) >= 2 and parts[1].strip():
            keyid = parts[1].strip().upper()
            flags = parts[6].strip().lower() if len(parts) > 6 else ""
            keys.append(keyid)
            parsed_lines.append(f"pub {keyid} (flags={flags or '-'})")
            if should_ingest and seed_id is not None:
                kid, created = graph.add_entity(
                    "pgp_key",
                    keyid,
                    hop=seed_hop + 1,
                    attrs={"algo": parts[2] if len(parts) > 2 else "", "bits": parts[3] if len(parts) > 3 else "", "flags": flags},
                )
                added_e += int(created)
                cur_key_id = kid
                graph.add_relation(
                    seed_id,
                    kid,
                    "has_pgp_key",
                    attrs={"flags": flags},
                    evidence_meta=ev,
                    summary=f"OpenPGP key {keyid[:16]}",
                )
                added_r += 1
        elif tag == "uid" and len(parts) >= 2 and parts[1].strip():
            uid_text = unquote(parts[1])
            parsed_lines.append(f"  uid {uid_text[:180]}")
            for em in _EMAIL_RE.findall(uid_text):
                em_low = em.lower()
                emails.add(em_low)
                if should_ingest and seed_id is not None:
                    eid, created = graph.add_entity("email", em_low, hop=seed_hop + 1, attrs={"pgp_uid": uid_text[:160]})
                    added_e += int(created)
                    anchor = cur_key_id if cur_key_id is not None else seed_id
                    graph.add_relation(
                        anchor,
                        eid,
                        "pgp_uid_email",
                        evidence_meta=ev,
                        summary=f"OpenPGP UID {uid_text[:120]}",
                    )
                    added_r += 1

    graph.add_evidence(ev, summary=f"pgp({q}): {len(keys)} key(s), {len(emails)} UID email(s)")
    stage_note = "" if should_ingest else " (staged in evidence; query by email/fingerprint or use osint_graph to record verified keys)"
    detail = "\n".join(parsed_lines[:40])
    if detail and stage_note:
        detail += f"\nnote:{stage_note}"
    return _ok(
        f"pgp({q}): {len(keys)} key(s), {len(emails)} UID email(s) (+{added_e} entities){stage_note}",
        added_e,
        added_r,
        ev["sha256"],
        detail=detail,
    )


async def collect_gitlab(
    query: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Query GitLab public REST API v4 passively for user profile, org, email, domain, and repos."""
    if err := check_opsec("gitlab", opsec, target=query, scope=scope):
        return _fail(err, err)
    raw_q = query.strip()
    q = raw_q.lstrip("@").lower()
    if not q or "/" in q:
        return _fail(f"invalid GitLab handle: {query!r}")
    seed_id, seed_hop, perr = _seed_and_check(graph, "username", q, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    user_url = f"https://gitlab.com/api/v4/users?username={quote(q)}"
    try:
        u_raw, u_st, _ = await _cached_fetch(user_url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root))
        if u_st >= 400:
            return _fail(f"gitlab user HTTP {u_st}")
        users = json.loads(u_raw.decode("utf-8", errors="replace"))
    except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as e:
        return _fail(f"gitlab error: {e}")

    if not isinstance(users, list) or not users:
        return _ok(f"gitlab({q}): user not found", 0, 0, "")
    user = next((u for u in users if isinstance(u, dict) and str(u.get("username") or "").lower() == q.lower()), users[0])
    if not isinstance(user, dict) or not user.get("id"):
        return _ok(f"gitlab({q}): user not found", 0, 0, "")

    uid = int(user["id"])
    proj_url = f"https://gitlab.com/api/v4/users/{uid}/projects?per_page=20&order_by=updated_at"
    projects: list = []
    with contextlib.suppress(aiohttp.ClientError, TimeoutError, OSError, ValueError):
        p_raw, p_st, _ = await _cached_fetch(proj_url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root))
        if p_st < 400:
            parsed_p = json.loads(p_raw.decode("utf-8", errors="replace"))
            if isinstance(parsed_p, list):
                projects = parsed_p

    combined = json.dumps({"user": user, "projects": projects}, ensure_ascii=False)
    ev = save_evidence(combined, source_family="gitlab", tier="primary", url=user_url, ext="json", root=root, case=case or graph.case)

    gl_attrs = {
        "gitlab_id": uid,
        "name": user.get("name") or "",
        "web_url": user.get("web_url") or "",
        "organization": user.get("organization") or "",
        "website_url": user.get("website_url") or "",
    }
    if raw_q != q:
        gl_attrs["aliases"] = [raw_q]
    graph.add_entity("username", q, hop=seed_hop, attrs=gl_attrs)

    added_e = added_r = 0
    prof_attrs: dict = {
        "url": user.get("web_url") or f"https://gitlab.com/{q}",
        "display_name": user.get("name") or q,
    }
    for pk, pv in (
        ("bio", str(user.get("bio") or "")[:300]),
        ("organization", user.get("organization")),
        ("website_url", user.get("website_url")),
        ("avatar_url", user.get("avatar_url")),
    ):
        if pv:
            prof_attrs[pk] = pv
    prof_id, p_cr = graph.add_entity("profile", f"gitlab:{q}", hop=min(max_hops, seed_hop + 1), attrs=prof_attrs)
    added_e += int(p_cr)
    graph.add_relation(seed_id, prof_id, "has_profile", evidence_meta=ev, summary=f"gitlab profile {prof_attrs['url']}")
    added_r += 1

    if web := str(user.get("website_url") or "").strip():
        wdom = _clean_domain(urlsplit(web if "://" in web else f"https://{web}").hostname or "")
        if wdom and not _is_boilerplate_domain(wdom):
            did, created = graph.add_entity("domain", wdom, hop=seed_hop + 1)
            added_e += int(created)
            graph.add_relation(prof_id, did, "links_to_domain", evidence_meta=ev, summary=f"GitLab website {wdom}")
            added_r += 1

    if pem := str(user.get("public_email") or "").strip().lower():
        if _EMAIL_RE.fullmatch(pem):
            eid, created = graph.add_entity("email", pem, hop=seed_hop + 1)
            added_e += int(created)
            graph.add_relation(prof_id, eid, "uses_email", evidence_meta=ev, summary=f"GitLab public_email {pem}")
            added_r += 1

    if org := str(user.get("organization") or "").strip().lstrip("@"):
        oid, created = graph.add_entity("org", org, hop=seed_hop + 1)
        added_e += int(created)
        graph.add_relation(prof_id, oid, "affiliated_with", evidence_meta=ev, summary=f"GitLab organization {org}")
        added_r += 1

    proj_names: list[str] = []
    for pr in projects[:15]:
        if isinstance(pr, dict) and isinstance(pr.get("path_with_namespace"), str):
            pwn = pr["path_with_namespace"].strip()
            proj_names.append(pwn)
            rid, created = graph.add_entity("repo", pwn, hop=seed_hop + 1, attrs={"url": pr.get("web_url") or ""})
            added_e += int(created)
            graph.add_relation(seed_id, rid, "owns_repo", evidence_meta=ev, summary=f"GitLab project {pwn}")
            added_r += 1

    return _ok(
        f"gitlab({q}): {len(proj_names)} repos, +{added_e} entities, +{added_r} links",
        added_e,
        added_r,
        ev["sha256"],
    )


_MENTION_RE = re.compile(r"(?<![\w.])@([A-Za-z0-9_]{3,32})\b")
_TG_LINK_RE = re.compile(r"https?://t\.me/(?:s/)?([A-Za-z0-9_]{4,32})\b", re.I)
_TG_FORWARDED_RE = re.compile(r"Forwarded from\s+@?([A-Za-z0-9_]{3,32})", re.I)
_STEAM_FRIEND_RE = re.compile(r"<friend>\s*<steamID64>(\d{17})</steamID64>", re.I)


def _extract_steam_friends_xml(xml_text: str) -> list[str]:
    """Extract friend SteamID64s from Steam community friends/?xml=1 response."""
    return list(dict.fromkeys(_STEAM_FRIEND_RE.findall(xml_text or "")))


def _extract_bsky_follows(json_text: str) -> list[str]:
    """Extract followed handles from Bluesky app.bsky.graph.getFollows XRPC JSON."""
    out: list[str] = []
    try:
        data = json.loads(json_text or "{}")
        for item in (data.get("follows") or []):
            if isinstance(item, dict) and (h := str(item.get("handle") or "").strip()):
                out.append(h.lower())
    except ValueError:
        for m in re.findall(r'"handle"\s*:\s*"([A-Za-z0-9_.-]+)"', json_text or ""):
            out.append(m.lower())
    return list(dict.fromkeys(out))


def generate_handle_variants(handle: str, max_variants: int = 20, *, deep: bool = False) -> list[str]:
    """Generate realistic lowercase username permutations via osint-recon."""
    from osint_recon import generate_handle_variants as _recon_variants

    return _recon_variants(handle, max_variants=max_variants, depth=2, deep=deep)


async def collect_handle_variants(
    handle: str,
    graph: OsintGraph,
    session=None,
    *,
    max_variants: int = 20,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
) -> dict:
    """Generate username permutations for handle and record them as candidate username entities."""
    _ = session
    if err := check_opsec("handle_variants", opsec, target=handle, scope=scope):
        return _fail(err, err)
    raw_q = handle.strip()
    norm = raw_q.lstrip("@").lower()
    if not norm:
        return _fail(f"invalid handle: {handle!r}")
    seed_attrs = {"aliases": [raw_q]} if raw_q != norm else {}
    seed_id, seed_hop, perr = _seed_and_check(graph, "username", norm, max_hops)
    if seed_id is None:
        return _fail(perr, perr)
    if seed_attrs:
        graph.add_entity("username", norm, hop=seed_hop, attrs=seed_attrs)

    variants = generate_handle_variants(raw_q, max_variants=max_variants)
    ev = save_evidence(
        json.dumps({"raw": raw_q, "normalized": norm, "variants": variants}, ensure_ascii=False),
        source_family="handle_variants",
        tier="secondary",
        url=f"osint://handle_variants/{quote(norm)}",
        ext="json",
        root=root,
        case=case or graph.case,
    )
    added_e = added_r = 0
    for v in variants:
        if v == norm:
            continue
        vid, created = graph.add_entity("username", v, hop=seed_hop + 1, attrs={"variant_of": norm})
        added_e += int(created)
        graph.add_relation(
            vid, seed_id, "variant_of", evidence_meta=ev, summary=f"handle permutation of {norm}",
        )
        added_r += 1
    return _ok(
        f"handle_variants({raw_q}): {len(variants)} variants (+{added_e} new)",
        added_e,
        added_r,
        ev["sha256"],
        detail="variants: " + ", ".join(variants),
    )


def _spa_payloads(doc: HtmlDocument) -> list[dict | list]:
    return [p for p in (doc.next_data, *doc.json_ld) if isinstance(p, (dict, list))]


_SPA_INTEREST_KEYS = frozenset(
    {
        "name",
        "alternatename",
        "headline",
        "description",
        "bio",
        "about",
        "summary",
        "location",
        "jobtitle",
        "email",
        "url",
        "sameas",
        "username",
        "handle",
        "screen_name",
    }
)


def _extract_spa_data(payloads: list[dict | list]) -> tuple[list[str], list[str]]:
    """Extract readable profile/schema fields and outbound URLs from __NEXT_DATA__ / ld+json payloads."""
    facts: list[str] = []
    urls: list[str] = []
    seen_facts: set[str] = set()
    seen_urls: set[str] = set()
    nodes = 0

    def _walk(obj, key_hint: str = "", depth: int = 0) -> None:
        nonlocal nodes
        if depth > 10 or nodes > 600:
            return
        nodes += 1
        if isinstance(obj, dict):
            for k, v in obj.items():
                _walk(v, str(k), depth + 1)
        elif isinstance(obj, list):
            for item in obj[:50]:
                _walk(item, key_hint, depth + 1)
        elif isinstance(obj, str):
            val = " ".join(obj.split()).strip()
            if not val:
                return
            if val.startswith(("http://", "https://")) and len(val) < 300 and val not in seen_urls:
                seen_urls.add(val)
                urls.append(val)
            klow = key_hint.lower()
            if klow in _SPA_INTEREST_KEYS and len(val) <= 300:
                line = f"{key_hint}: {val}"
                if line not in seen_facts:
                    seen_facts.add(line)
                    facts.append(line)

    for pl in payloads:
        _walk(pl)
    return facts[:30], urls[:30]


_PHONE_RE = re.compile(r"(?<![A-Za-z0-9+])(\+\d{1,3}[\s().-]?(?:\d[\s().-]?){6,13}\d)\b")
_WA_PHONE_RE = re.compile(r"(?:https?://)?wa\.me/(\d{7,15})\b", re.I)
_TG_PHONE_RE = re.compile(r"https?://t\.me/\+(\d{7,15})\b", re.I)
_SOCIAL_PROFILE_URL_RE = re.compile(
    r"https?://(?:www\.)?(?:instagram\.com|tiktok\.com|threads\.net|x\.com|twitter\.com|pinterest\.com|"
    r"t\.me|wa\.me|open\.spotify\.com|steamcommunity\.com|linkedin\.com|vk\.com)/([^\s/?#\"'<>]+)",
    re.I,
)
_PLATFORM_NOISE_EMAIL_DOMAINS = frozenset(
    {
        "duckduckgo.com", "startpage.com", "bing.com", "microsoft.com", "google.com",
        "reddit.com", "instagram.com", "threads.net", "tiktok.com", "x.com", "twitter.com", "vk.com", "telegram.org",
    }
)
_ROLE_EMAIL_LOCAL_PREFIXES = frozenset(
    {
        "academyonline", "info", "support", "noreply", "no-reply", "admin",
        "contact", "help", "press", "sales", "privacy", "legal", "security", "abuse",
    }
)
_BIO_AGG_HOSTS = (
    "linktr.ee", "taplink.cc", "beacons.ai", "bio.link", "carrd.co", "lnk.bio", "mssg.me", "telegra.ph",
)
_SOCIAL_NOISE_HANDLES = frozenset(
    {
        "share", "intent", "home", "explore", "search", "login", "signup", "register", "watch",
        "reel", "reels", "stories", "status", "privacy", "terms", "tos", "help", "support", "about",
        "blog", "market", "marketplace", "workshop", "discussions", "habr_eng", "tagged",
        "followers", "following", "channel", "media", "replies", "embed",
        "joinchat", "addstickers", "proxy", "iv", "static", "cdn",
    }
)
_GEO_PAST_RE = re.compile(
    r"\b(?:originally from|born in|grew up in|lived in|formerly in|родом из|родом з|жил в|жила в)\s+"
    r"([A-ZА-ЯІЇЄҐ][A-Za-zА-Яа-яІіЇїЄєҐґ' -]{2,40})",
)
_GEO_CUR_RE = re.compile(
    r"\b(?:lives in|living in|based in|currently in|located in|now in|живет в|живёт в|сейчас в|живе в|зараз у|зараз в)\s+"
    r"([A-ZА-ЯІЇЄҐ][A-Za-zА-Яа-яІіЇїЄєҐґ' -]{2,40})",
)
_GEO_EDU_RE = re.compile(
    r"\b(?:student at|studying at|graduated from|studies at|works at|working at|engineer at|developer at|"
    r"учится в|работает в|навчається в|працює в|university of|college of)\s+"
    r"([A-ZА-ЯІЇЄҐ0-9][A-Za-zА-Яа-яІіЇїЄєҐґ0-9'&., -]{2,55})",
)


def _norm_phone(raw: str) -> str:
    s = re.sub(r"[\s().-]+", "", raw.strip())
    if not s.startswith("+"):
        s = "+" + s.lstrip("+")
    digits = s[1:]
    if not digits.isdigit() or not (7 <= len(digits) <= 15):
        return ""
    if re.fullmatch(r"(?:19|20)\d{6,}", digits) or is_dummy_phone(s):
        return ""
    return s


def _is_noise_bio_link(url: str) -> bool:
    parts = urlsplit(url.strip())
    q_low = (parts.query or "").lower()
    p_low = (parts.path or "/").lower()
    if any(tok in q_low for tok in ("utm_source=", "utm_medium=", "utm_campaign=")):
        return True
    return any(seg in p_low for seg in ("/blog/", "/signup", "/marketplace", "/tos", "/privacy", "/legal"))


def _is_bio_or_social_link(url: str) -> bool:
    if _is_noise_bio_link(url):
        return False
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().removeprefix("www.")
    if any(host == b or host.endswith(f".{b}") for b in _BIO_AGG_HOSTS):
        return True
    return bool(_SOCIAL_PROFILE_URL_RE.match(url))


def _extract_rich_clues(
    visible_text: str,
    links: list[str],
    *,
    raw_html: str = "",
    self_handles: set[str] | None = None,
) -> dict:
    """Extract emails, handles, trackers, phones, bio_links, geo_clues, and associates."""
    excluded = {h.lstrip("@").lower() for h in (self_handles or set()) if h} | _SOCIAL_NOISE_HANDLES
    all_blob = "\n".join(p for p in (visible_text, raw_html, "\n".join(links)) if p)
    visible_blob = "\n".join(p for p in (visible_text, "\n".join(links)) if p)

    emails = sorted(
        {
            em
            for m in _EMAIL_RE.findall(all_blob)
            if (em := m.lower()).rsplit("@", 1)[-1] not in _PLATFORM_NOISE_EMAIL_DOMAINS
            and em.split("@", 1)[0] not in _ROLE_EMAIL_LOCAL_PREFIXES
        }
    )
    trackers = sorted(
        {(f"{tk}:{m}" if tk == "ym" else m) for tk, rx in _TRACKER_PATTERNS for m in rx.findall(all_blob)}
    )

    phones_set: set[str] = set()
    for m in _PHONE_RE.findall(visible_blob):
        if np := _norm_phone(m):
            phones_set.add(np)
    for rx in (_WA_PHONE_RE, _TG_PHONE_RE):
        for m in rx.findall(visible_blob):
            if np := _norm_phone("+" + m):
                phones_set.add(np)

    bio_links: list[str] = []
    seen_links: set[str] = set()
    for u in links:
        if u not in seen_links and _is_bio_or_social_link(u):
            seen_links.add(u)
            bio_links.append(u)

    assoc_counts: dict[str, int] = {}
    all_handles: set[str] = set()

    def _bump(raw_h: str) -> None:
        h = raw_h.strip().lstrip("@").lower()
        if len(h) < 3 or h in _SOCIAL_NOISE_HANDLES:
            return
        all_handles.add(h)
        if h not in excluded:
            assoc_counts[h] = assoc_counts.get(h, 0) + 1

    for m in _MENTION_RE.findall(visible_text):
        _bump(m)
    for m in _TG_FORWARDED_RE.findall(visible_text):
        _bump(m)
    for m in _TG_LINK_RE.findall(all_blob):
        _bump(m)
    if "steamcommunity.com" in all_blob and "<friendsList>" in all_blob:
        for sid in _extract_steam_friends_xml(all_blob)[:20]:
            _bump(sid)
    if '"follows"' in all_blob and '"did"' in all_blob:
        for fh in _extract_bsky_follows(all_blob)[:20]:
            _bump(fh)
    for m in _SOCIAL_PROFILE_URL_RE.findall(visible_blob):
        seg = m.lstrip("@").split("/")[0]
        if re.fullmatch(r"[A-Za-z0-9_.-]{3,39}", seg):
            _bump(seg)

    geo_past: list[str] = []
    geo_cur: list[str] = []
    geo_edu: list[str] = []
    for rx, dest in ((_GEO_PAST_RE, geo_past), (_GEO_CUR_RE, geo_cur), (_GEO_EDU_RE, geo_edu)):
        for m in rx.findall(visible_text):
            val = re.split(r"[,.;!?\n|()/]", m)[0].strip()
            if 2 <= len(val) <= 45 and val not in dest:
                dest.append(val)

    associates = [h for h, _ in sorted(assoc_counts.items(), key=lambda kv: (-kv[1], kv[0]))]
    return {
        "emails": emails,
        "handles": sorted(all_handles),
        "trackers": trackers,
        "phones": sorted(phones_set),
        "bio_links": bio_links[:20],
        "geo_clues": {"past": geo_past[:8], "current": geo_cur[:8], "education_work": geo_edu[:8]},
        "associates": associates[:20],
    }


async def _run_enum_cli(h: str, known: set[str]) -> list[dict]:
    """Run local maigret (JSON) or sherlock CLI if present on PATH and parse hits."""
    extra_hits: list[dict] = []
    if maigret_bin := shutil.which("maigret"):
        with tempfile.TemporaryDirectory(prefix="qwm-maigret-") as tmpdir:
            cmd = [maigret_bin, h, "--json", "simple", "--folderoutput", tmpdir, "--no-progressbar"]
            with contextlib.suppress(OSError, asyncio.TimeoutError):
                proc = await asyncio.create_subprocess_exec(
                    *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
                )
                out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
                parsed_json = False
                for jpath in Path(tmpdir).glob("*.json"):
                    with contextlib.suppress(OSError, ValueError):
                        data = json.loads(jpath.read_text(encoding="utf-8", errors="replace"))
                        if isinstance(data, dict):
                            parsed_json = True
                            for site, info in data.items():
                                if not isinstance(info, dict):
                                    continue
                                st = str(info.get("status") or info.get("status_text") or "").lower()
                                u = str(info.get("url_user") or info.get("url") or "").strip()
                                if u.startswith(("http://", "https://")) and ("claim" in st or not st) and u not in known:
                                    known.add(u)
                                    extra_hits.append(
                                        {
                                            "platform": str(site).lower(),
                                            "url": u,
                                            "display_name": h,
                                            "bio": "found via maigret",
                                            "avatar_url": "",
                                            "outbound_links": [],
                                        }
                                    )
                if not parsed_json:
                    for m in re.findall(r"https?://[^\s)\"'>]+", out_b.decode("utf-8", errors="replace")):
                        if m not in known:
                            known.add(m)
                            extra_hits.append(
                                {
                                    "platform": (urlsplit(m).hostname or "maigret").removeprefix("www."),
                                    "url": m,
                                    "display_name": h,
                                    "bio": "found via maigret",
                                    "avatar_url": "",
                                    "outbound_links": [],
                                }
                            )
    elif sherlock_bin := shutil.which("sherlock"):
        cmd = [sherlock_bin, h, "--print-found", "--no-color"]
        with contextlib.suppress(OSError, asyncio.TimeoutError):
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
            )
            out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
            for m in re.findall(r"https?://[^\s)\"'>]+", out_b.decode("utf-8", errors="replace")):
                if m not in known:
                    known.add(m)
                    extra_hits.append(
                        {
                            "platform": (urlsplit(m).hostname or "sherlock").removeprefix("www."),
                            "url": m,
                            "display_name": h,
                            "bio": "found via sherlock",
                            "avatar_url": "",
                            "outbound_links": [],
                        }
                    )
    return extra_hits


async def collect_username_enum(
    handle: str,
    graph: OsintGraph,
    session,
    *,
    platforms: list[str] | None = None,
    tier: str = "auto",
    use_cli: bool = True,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Concurrently probe major public platforms (and optional maigret/sherlock CLI) for handle."""
    if err := check_opsec("username_enum", opsec, target=handle, scope=scope):
        return _fail(err, err)
    raw_q = handle.strip()
    h = raw_q.lstrip("@").lower()
    if not h or "/" in h or " " in h:
        return _fail(f"invalid handle for username_enum: {handle!r}")
    seed_id, seed_hop, perr = _seed_and_check(graph, "username", h, max_hops)
    if seed_id is None:
        return _fail(perr, perr)
    if raw_q != h:
        graph.add_entity("username", h, hop=seed_hop, attrs={"aliases": [raw_q]})

    wanted = {p.lower() for p in platforms} if platforms else None
    from osint_recon import ProbeStatus, load_manifests, scan_username

    recon_t = _make_recon_transport(fetch_fn)
    plat_arg = list(wanted) if wanted is not None else None
    is_person = graph.get_meta("target_mode", "").strip().lower() == "person"
    if tier in ("core", "extended"):
        use_tier = tier
    elif wanted is None and is_person:
        use_tier = "extended"
    else:
        use_tier = "core"

    selected_mans = load_manifests("username", tier=use_tier, platforms=plat_arg)
    probe_results = await scan_username(
        h,
        tier=use_tier,
        platforms=plat_arg,
        include_variants=False,
        transport=recon_t,
    )
    if tier == "auto" and wanted is None and use_tier == "core":
        found_n = sum(1 for pr in probe_results if pr.status == ProbeStatus.FOUND)
        if found_n < 3:
            use_tier = "extended"
            selected_mans = load_manifests("username", tier="extended", platforms=None)
            probe_results = await scan_username(
                h,
                tier="extended",
                platforms=None,
                include_variants=False,
                transport=recon_t,
            )

    hits: list[dict] = []
    not_found_plats: list[str] = []
    waf_plats: list[str] = []
    rl_plats: list[str] = []
    err_plats: list[str] = []
    seen_nf: set[str] = set()
    seen_waf: set[str] = set()
    seen_rl: set[str] = set()
    seen_err: set[str] = set()
    for pr in probe_results:
        if pr.status == ProbeStatus.NOT_FOUND:
            if pr.platform not in seen_nf:
                seen_nf.add(pr.platform)
                not_found_plats.append(pr.platform)
            continue
        if pr.status == ProbeStatus.WAF_BLOCKED:
            if pr.platform not in seen_waf:
                seen_waf.add(pr.platform)
                waf_plats.append(pr.platform)
            continue
        if pr.status == ProbeStatus.RATE_LIMITED:
            if pr.platform not in seen_rl:
                seen_rl.add(pr.platform)
                rl_plats.append(pr.platform)
            continue
        if pr.status == ProbeStatus.ERROR:
            if pr.platform not in seen_err:
                seen_err.add(pr.platform)
                err_plats.append(pr.platform)
            continue
        if pr.status != ProbeStatus.FOUND:
            continue
        ex = dict(pr.extracted or {})
        out_links: list[str] = []
        for lk in ("links", "blog", "website_url"):
            val = ex.get(lk)
            if isinstance(val, list):
                out_links.extend(str(u).strip() for u in val if str(u).strip())
            elif isinstance(val, str) and val.strip():
                out_links.append(val.strip())
        bio_val = str(ex.get("bio") or ex.get("next_bio") or "").strip()
        hits.append(
            {
                "platform": pr.platform,
                "url": pr.url or "",
                "display_name": str(ex.get("display_name") or h),
                "bio": bio_val,
                "avatar_url": str(ex.get("avatar_url") or ""),
                "outbound_links": out_links[:15],
            }
        )

    # Optional local maigret/sherlock CLI supplement when installed and not mocked
    if use_cli and fetch_fn is None:
        known = {hit["url"] for hit in hits}
        hits.extend(await _run_enum_cli(h, known))

    ev = save_evidence(
        json.dumps(
            {
                "handle": h,
                "checked_count": len(selected_mans),
                "hits": hits,
                "not_found": sorted(not_found_plats),
                "waf_blocked": sorted(waf_plats),
                "rate_limited": sorted(rl_plats),
                "errors": sorted(err_plats),
            },
            ensure_ascii=False,
        ),
        source_family="profile_enum",
        tier="primary",
        url=f"osint://username_enum/{quote(h)}",
        ext="json",
        root=root,
        case=case or graph.case,
    )
    if not hits:
        graph.add_evidence(ev, entity_id=seed_id, summary=f"username_enum({h}): 0/{len(selected_mans)} hits")

    added_e = added_r = 0
    lines: list[str] = []
    for hit in hits:
        plat = str(hit["platform"])
        prof_val = f"{plat}:{h.lower()}"
        bio_text = str(hit.get("bio") or "")[:300]
        clues = _extract_rich_clues(bio_text, list(hit.get("outbound_links") or []), self_handles={h.lower()})
        prof_attrs: dict = {
            "url": hit["url"],
            "display_name": hit.get("display_name", ""),
            "bio": bio_text,
            "avatar_url": hit.get("avatar_url", ""),
        }
        if clues["phones"]:
            prof_attrs["phones"] = clues["phones"]
        if clues["bio_links"]:
            prof_attrs["bio_links"] = clues["bio_links"]
        if any(clues["geo_clues"].values()):
            prof_attrs["geo_clues"] = clues["geo_clues"]
        pid, created = graph.add_entity("profile", prof_val, hop=seed_hop + 1, attrs=prof_attrs)
        added_e += int(created)
        graph.add_relation(
            seed_id, pid, "has_profile", evidence_meta=ev, summary=f"{plat} profile {hit['url']}",
        )
        added_r += 1
        for link in list(hit.get("outbound_links") or [])[:10]:
            dom = _clean_domain(urlsplit(link if "://" in link else f"https://{link}").hostname or "")
            if not dom or _is_boilerplate_domain(dom):
                continue
            did, d_cr = graph.add_entity("domain", dom, hop=seed_hop + 1)
            added_e += int(d_cr)
            graph.add_relation(pid, did, "links_to_domain", evidence_meta=ev, summary=f"{plat} link {dom}")
            added_r += 1
        for em in clues["emails"]:
            eid, e_cr = graph.add_entity("email", em, hop=seed_hop + 1)
            added_e += int(e_cr)
            graph.add_relation(pid, eid, "uses_email", evidence_meta=ev, summary=f"{plat} bio email {em}")
            added_r += 1
        for ph in clues["phones"]:
            phid, ph_cr = graph.add_entity("phone", ph, hop=seed_hop + 1)
            added_e += int(ph_cr)
            graph.add_relation(pid, phid, "uses_phone", evidence_meta=ev, summary=f"{plat} bio phone {ph}")
            added_r += 1
        for mh in clues["handles"]:
            if mh != h.lower():
                hid, h_cr = graph.add_entity("username", mh, hop=seed_hop + 1)
                added_e += int(h_cr)
                graph.add_relation(pid, hid, "mentions_handle", evidence_meta=ev, summary=f"{plat} mentions @{mh}")
                added_r += 1
        bio_s = " ".join(str(hit.get("bio") or "").split())[:140]
        lines.append(
            f"- [{plat}] {hit['url']} | name={hit.get('display_name') or '-'}"
            + (f" | bio={bio_s}" if bio_s else "")
            + (f" | links={hit['outbound_links'][:4]}" if hit.get("outbound_links") else "")
        )

    if not lines:
        lines.append("no matching public profiles found")

    def _fmt_bucket(label: str, items: list[str]) -> str:
        s = sorted(items)
        shown = ", ".join(s[:20])
        more = f" (+{len(s) - 20} more)" if len(s) > 20 else ""
        return f"{label} ({len(s)}): {shown}{more}"

    if not_found_plats:
        lines.append(_fmt_bucket("not_found", not_found_plats))
    if waf_plats:
        lines.append(_fmt_bucket("waf_blocked", waf_plats))
    if rl_plats:
        lines.append(_fmt_bucket("rate_limited", rl_plats))
    if err_plats:
        lines.append(_fmt_bucket("errors", err_plats))

    block_notes = []
    if waf_plats:
        block_notes.append(f"waf_blocked={len(waf_plats)}")
    if rl_plats:
        block_notes.append(f"rate_limited={len(rl_plats)}")
    if err_plats:
        block_notes.append(f"errors={len(err_plats)}")
    note_str = f", {', '.join(block_notes)}" if block_notes else ""
    return _ok(
        f"username_enum({h}): {len(hits)}/{len(selected_mans)} hits{note_str} (+{added_e} entities)",
        added_e,
        added_r,
        ev["sha256"],
        detail="\n".join(lines),
    )


_SEO_NOISE_DOMAINS = frozenset(
    {
        "namegeneratorcentral.com", "usersniper.com", "idcrawl.com",
        "usernamegenerator.com", "usernamesearcher.com", "instantusername.com",
        "wikihow.com", "lingojam.com",
    }
)


def _is_seo_noise_domain(dom: str) -> bool:
    """Return True for SEO username-generator or aggregator directory domains."""
    low = (dom or "").strip().lower().rstrip(".")
    return bool(low) and any(low == d or low.endswith(f".{d}") for d in _SEO_NOISE_DOMAINS)


async def collect_web_search(
    query: str,
    graph: OsintGraph,
    session,
    *,
    max_results: int = 10,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Run passive web search (osint-recon DDG/Bing/Mojeek + SearXNG/Brave fallback), index in FTS5, return ranked hits."""
    _ = max_hops
    if err := check_opsec("web_search", opsec, target=query, scope=scope):
        return _fail(err, err)
    q = query.strip()
    if not q:
        return _fail("empty search query")

    limit = max(1, min(int(max_results), 25))
    url = f"https://html.duckduckgo.com/html/?q={quote(q)}"
    hits: list[dict] = []
    ev_raw: bytes = b""
    ev_url = url
    ev_ext = "json"
    provider = "duckduckgo"

    from osint_recon import ProbeStatus, search_dorks

    res_list = await search_dorks([q], max_results=limit * 2, transport=_make_recon_transport(fetch_fn))
    sr = res_list[0] if res_list else None
    raw_hits = list((sr.extracted or {}).get("hits") or []) if sr else []

    if raw_hits:
        hits = raw_hits
        provider = str(raw_hits[0].get("source") or "duckduckgo")
        ev_raw = json.dumps({"query": q, "provider": provider, "hits": raw_hits}, ensure_ascii=False).encode("utf-8")
    elif sr and sr.status in (ProbeStatus.WAF_BLOCKED, ProbeStatus.RATE_LIMITED):
        save_evidence(
            json.dumps({"query": q, "error": sr.error or str(sr.status)}, ensure_ascii=False),
            source_family="web_search",
            tier="secondary",
            url=url,
            ext="json",
            root=root,
            case=case or graph.case,
        )
        res = _fail(
            f"web_search({q!r}): rate_limited (HTML search fallback blocked); configure QWM_SEARXNG_URL or BRAVE_API_KEY",
            blocked="rate_limited",
        )
        res["status"] = "rate_limited"
        return res
    elif sr and sr.status == ProbeStatus.ERROR and sr.error:
        return _fail(f"web_search error: {sr.error}")
    else:
        ev_raw = json.dumps({"query": q, "provider": "none", "hits": []}, ensure_ascii=False).encode("utf-8")

    filtered_hits: list[dict] = []
    dropped_seo = 0
    for hit in hits:
        dom = _clean_domain(urlsplit(hit["url"]).hostname or "")
        if _is_seo_noise_domain(dom):
            dropped_seo += 1
            continue
        filtered_hits.append(hit)
        if len(filtered_hits) >= limit:
            break

    ev = save_evidence(
        ev_raw, source_family="web_search", tier="secondary", url=ev_url, ext=ev_ext, root=root, case=case or graph.case
    )
    graph.add_evidence(ev, summary=f"web_search({q!r}, {provider}): {len(filtered_hits)} results")

    lines = [
        f"[{idx}] {hit['title'] or '(no title)'}\n    {hit['url']}\n    {hit['snippet']}"
        for idx, hit in enumerate(filtered_hits, 1)
    ]

    return _ok(
        f"web_search({q!r}, {provider}): {len(filtered_hits)} results (staged in evidence, {dropped_seo} SEO filtered)",
        0,
        0,
        ev["sha256"],
        detail="\n".join(lines) or "no search results parsed",
    )


async def _run_search_query(
    q: str, max_results: int, *, fetch_fn=None
) -> tuple[list[dict], str, str]:
    """Run one dork query via osint-recon (API cascade first, then HTML backend fallback)."""
    from osint_recon import search_dorks

    res_list = await search_dorks([q], max_results=max_results, transport=_make_recon_transport(fetch_fn))
    if res_list and (hits := list((res_list[0].extracted or {}).get("hits") or [])):
        prov = str(hits[0].get("source") or "duckduckgo")
        return hits[:max_results], prov, ""
    err_msg = (res_list[0].error or str(res_list[0].status)) if res_list else "rate_limited_or_empty"
    return [], "none", err_msg


def _build_social_dorks(target: str, variants: list[str], hints: str) -> list[tuple[str, str]]:
    """Build batched multi-variant, broad-category, contact, and location dork queries."""
    clean = target.strip().lstrip("@")
    extra_vars = [v.strip().lstrip("@") for v in variants if v.strip().lstrip("@").lower() != clean.lower()]
    all_vars = list(dict.fromkeys([clean, *extra_vars]))[:10]
    h_or = " OR ".join(f'"{v}"' for v in all_vars)
    h_group = f"({h_or})" if len(all_vars) > 1 else h_or

    dorks: list[tuple[str, str]] = [
        (
            "bio_aggregators",
            f"(site:linktr.ee OR site:taplink.cc OR site:beacons.ai OR site:carrd.co OR site:allmylinks.com OR site:telegra.ph) {h_group}",
        ),
        (
            "lifestyle_gaming",
            f"(site:pinterest.com OR site:open.spotify.com OR site:soundcloud.com OR site:steamcommunity.com OR site:tiktok.com OR site:twitch.tv OR site:last.fm) {h_group}",
        ),
        (
            "forums_communities",
            f"(site:reddit.com OR site:vk.com OR inurl:forum OR inurl:user OR inurl:profile) {h_group}",
        ),
        (
            "ig_threads_x_tg",
            f"(site:instagram.com OR site:threads.net OR site:x.com OR site:t.me) {h_group}",
        ),
        (
            "contact_emails",
            f'{h_group} ("@gmail.com" OR "@icloud.com" OR "@ukr.net" OR "@proton.me" OR "@outlook.com" OR "@mail.ru")',
        ),
        (
            "contact_phones",
            f'{h_group} ("+380" OR "+45" OR "+48" OR "+7" OR "+1" OR "wa.me" OR "t.me/")',
        ),
    ]
    hint_tokens = [
        tok for tok in re.findall(r"[A-Za-zА-Яа-яІіЇїЄєҐґ0-9-]{3,}", hints)
        if tok.lower() not in {"the", "and", "from", "lives", "live", "probably", "maybe", "currently", "originally"}
    ]
    uniq_hints = list(dict.fromkeys(hint_tokens))[:6]
    if uniq_hints:
        h_loc = " OR ".join(f'"{t}"' for t in uniq_hints)
        dorks.append(("hint_context", f"{h_group} ({h_loc})" if len(uniq_hints) > 1 else f'{h_group} "{uniq_hints[0]}"'))
    return dorks


def _sanitize_social_dork_target(raw: str) -> str:
    """Strip accidental search operators (`site:...`, `OR`, quotes) if an LLM passes a raw dork as target."""
    s = raw.strip()
    if not re.search(r"\b(?:site|inurl|intitle|filetype):", s, flags=re.I):
        return s.strip('"').strip()
    cleaned = re.sub(r"\b(?:site|inurl|intitle|filetype):[^\s()]+", " ", s, flags=re.I)
    cleaned = re.sub(r"\b(?:OR|AND)\b", " ", cleaned)
    quoted = [q.strip() for q in re.findall(r'"([^"]+)"', cleaned) if q.strip()]
    if quoted:
        return list(dict.fromkeys(quoted))[0]
    cleaned = re.sub(r'[()"]+', " ", cleaned)
    cleaned = " ".join(cleaned.split()).strip()
    return cleaned or s


async def collect_social_dork(
    target: str,
    graph: OsintGraph,
    session,
    *,
    hints: str = "",
    variants: list[str] | None = None,
    max_results: int = 10,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Run targeted social, contact, and bio-aggregator dorks across DDG/Bing/Mojeek and extract structured clues."""
    _ = max_hops
    if err := check_opsec("social_dork", opsec, target=target, scope=scope):
        return _fail(err, err)
    raw_t = _sanitize_social_dork_target(target)
    clean = raw_t.lstrip("@")
    if not clean:
        return _fail("empty social_dork target")

    limit = max(1, min(int(max_results), 25))
    merged_hints = " ".join(p for p in (hints.strip(), graph.get_meta("operator_brief").strip()) if p)
    var_list = list(variants or [])
    if not var_list and " " not in clean:
        var_list = generate_handle_variants(clean, max_variants=10)

    dorks = _build_social_dorks(clean, var_list, merged_hints)
    results = await asyncio.gather(
        *(_run_search_query(q, limit, fetch_fn=fetch_fn) for _, q in dorks)
    )

    all_hits: list[dict] = []
    seen_urls: set[str] = set()
    providers_used: set[str] = set()
    snippet_chunks: list[str] = []
    dork_reports: list[dict] = []
    dropped_seo = 0

    for (label, query_s), (hits, prov, derr) in zip(dorks, results, strict=False):
        if prov != "none":
            providers_used.add(prov)
        kept_here = 0
        for h in hits:
            u = str(h.get("url") or "").strip()
            dom = _clean_domain(urlsplit(u).hostname or "")
            if _is_seo_noise_domain(dom):
                dropped_seo += 1
                continue
            if u and u not in seen_urls:
                seen_urls.add(u)
                entry = {**h, "dork": label, "provider": prov}
                all_hits.append(entry)
                snippet_chunks.append(f"{h.get('title', '')}\n{h.get('snippet', '')}")
                kept_here += 1
        dork_reports.append({"label": label, "query": query_s, "provider": prov, "hits": kept_here, "error": derr})

    self_handles = {clean.lower()} | {v.lstrip("@").lower() for v in var_list}
    clues = _extract_rich_clues(
        "\n".join(snippet_chunks),
        [h["url"] for h in all_hits],
        self_handles=self_handles,
    )

    bundle = {
        "target": raw_t,
        "dorks": dork_reports,
        "hits": all_hits,
        "clues": clues,
        "providers": sorted(providers_used),
    }
    ev = save_evidence(
        json.dumps(bundle, ensure_ascii=False),
        source_family="social_dork",
        tier="secondary",
        url=f"osint://social_dork/{quote(clean.lower())}",
        ext="json",
        root=root,
        case=case or graph.case,
    )
    graph.add_evidence(
        ev,
        summary=f"social_dork({raw_t}): {len(all_hits)} hits across {len(dorks)} dorks ({','.join(sorted(providers_used)) or 'none'})",
    )

    lines = [
        f"[{idx}] ({h['dork']}/{h['provider']}) {h['title'] or '(no title)'}\n    {h['url']}\n    {h['snippet']}"
        for idx, h in enumerate(all_hits[:limit * 2], 1)
    ]
    lines += [
        f"phones: {clues['phones']}",
        f"emails: {clues['emails']}",
        f"bio_links: {clues['bio_links']}",
        f"geo_clues: {clues['geo_clues']}",
        f"associates: {clues['associates']}",
    ]

    prov_str = ",".join(sorted(providers_used)) or "none"
    return _ok(
        f"social_dork({raw_t}, {prov_str}): {len(all_hits)} hits across {len(dorks)} dorks (staged in evidence, {dropped_seo} SEO filtered)",
        0,
        0,
        ev["sha256"],
        detail="\n".join(lines),
    )


_PUBLIC_PLATFORM_HOSTS = frozenset(
    {
        "t.me", "telegram.org", "cdn4.telesco.pe", "telesco.pe",
        "github.com", "raw.githubusercontent.com", "gitlab.com",
        "youtube.com", "youtu.be", "reddit.com", "medium.com",
        "linkedin.com", "leetcode.com", "keybase.io", "pypi.org",
        "habr.com", "steamcommunity.com", "dev.to",
        "news.ycombinator.com", "web.archive.org", "archive.org", "archive.ph", "archive.today",
        "instagram.com", "tiktok.com", "threads.net", "x.com", "twitter.com",
        "pinterest.com", "spotify.com", "open.spotify.com", "soundcloud.com",
        "twitch.tv", "npmjs.com", "linktr.ee", "taplink.cc", "beacons.ai",
        "telegra.ph", "vk.com", "bsky.app", "behance.net", "dribbble.com",
        "patreon.com", "last.fm", "chess.com",
        "duckduckgo.com", "lite.duckduckgo.com", "bing.com", "mojeek.com",
        "unpkg.com", "jsdelivr.net", "socket.dev",
    }
)
_INFRA_PACKAGE_ARCHIVE_HOSTS = frozenset(
    {
        "unpkg.com", "jsdelivr.net", "npmjs.com", "socket.dev", "pypi.org",
        "archive.org", "web.archive.org", "archive.ph", "archive.today",
        "duckduckgo.com", "lite.duckduckgo.com", "bing.com", "mojeek.com",
        "cloudflare.com", "cdnjs.cloudflare.com", "amazonaws.com", "cloudfront.net",
        "vercel.app", "netlify.app", "herokuapp.com", "github.io",
    }
)
_BOILERPLATE_DOMAINS = frozenset(
    {
        "blog.medium.com", "help.medium.com", "policy.medium.com", "status.medium.com",
        "docs.github.com", "learn.github.com", "support.github.com", "status.github.com",
        "githubstatus.com", "schema.org", "w3.org", "creativecommons.org", "ogp.me", "opengraph.org",
    }
)
_COMMON_GIVEN_NAMES = frozenset(
    {
        "yurii", "yuri", "yuriy", "ivan", "john", "alex", "alexander", "oleksandr",
        "andrii", "andrey", "andrew", "sergey", "serhii", "dmitry", "dmytro", "max",
        "maxim", "maksym", "nikita", "mykyta", "artem", "roman", "denis", "denys",
        "vlad", "vladislav", "michael", "mikhail", "mykhailo", "david", "daniel",
        "james", "robert", "chris", "paul", "mark", "peter", "anna", "maria",
        "elena", "olga", "kate", "emma", "sarah", "liam", "noah", "lucas",
        "adam", "eric", "kevin", "brian", "jason", "ryan", "sam", "ben",
        "tom", "dan", "joe", "bob", "tim", "leo", "ali", "omar",
        "mohammed", "ahmed", "hassan", "mustafa",
    }
)


def _is_boilerplate_domain(dom: str) -> bool:
    """Return True for known platform-help/schema boilerplate domains."""
    low = (dom or "").strip().lower().rstrip(".")
    return bool(low) and any(low == b or low.endswith(f".{b}") for b in _BOILERPLATE_DOMAINS)


def _is_public_platform_domain(dom: str) -> bool:
    """Return True if dom matches a public platform/archive host."""
    low = (dom or "").strip().lower().rstrip(".")
    return bool(low) and any(low == p or low.endswith(f".{p}") for p in _PUBLIC_PLATFORM_HOSTS)


def _is_academic_domain(dom: str) -> bool:
    """Return True for university/academic domains (.edu, .ac.uk, .edu.<cc>, .ac.<cc>)."""
    low = (dom or "").strip().lower().rstrip(".")
    return bool(low) and (low.endswith(".edu") or ".edu." in low or low.endswith(".ac") or ".ac." in low)


def _is_person_blocked_infra_domain(dom: str) -> bool:
    """Return True for academic, platform, CDN, package-registry, or search domains skipped in person mode."""
    low = (dom or "").strip().lower().rstrip(".")
    if not low:
        return False
    return (
        _is_academic_domain(low)
        or _is_public_platform_domain(low)
        or _is_boilerplate_domain(low)
        or any(low == h or low.endswith(f".{h}") for h in _INFRA_PACKAGE_ARCHIVE_HOSTS)
    )


def _check_person_infra_guard(dom: str, scope: str, graph: OsintGraph) -> str | None:
    """Block crtsh/dns/rdap on universities, platforms, or CDNs during person investigations unless scoped."""
    if graph.get_meta("target_mode", "") != "person":
        return None
    if scope.strip() and _host_in_scope(dom, scope):
        return None
    if _is_person_blocked_infra_domain(dom):
        return (
            f"blocked: target_mode=person skips infra collector on university/platform/CDN domain '{dom}'; "
            "pass explicit --scope to override"
        )
    return None


def _is_generic_pgp_query(query: str) -> bool:
    """Return True for bare single-token common/short given names that yield bulk keyserver noise."""
    q = (query or "").strip().lstrip("@")
    if not q or _EMAIL_RE.fullmatch(q) or _KEYID_RE.fullmatch(q):
        return False
    return " " not in q and "." not in q and q.isalpha() and (len(q) < 6 or q.lower() in _COMMON_GIVEN_NAMES)


def _is_target_host(host: str, scope: str, graph: OsintGraph) -> bool:
    """Return True if host belongs to the authorized target scope or a target domain/IP in the graph."""
    low = host.lower().rstrip(".")
    if scope.strip() and _host_in_scope(low, scope):
        return True
    if any(low == p or low.endswith(f".{p}") for p in _PUBLIC_PLATFORM_HOSTS):
        return False
    target_meta = graph.get_meta("target", "").strip()
    if target_meta:
        thost = (
            urlsplit(target_meta).hostname if "://" in target_meta else target_meta.split("/")[0].split(":")[0]
        ) or ""
        tclean = _clean_domain(thost)
        if tclean and (low == tclean or low.endswith(f".{tclean}")):
            return True
    rows = graph.conn.execute("SELECT kind, value FROM entities WHERE hop = 0 AND kind IN ('domain', 'ip')").fetchall()
    for row in rows:
        kind, val = str(row["kind"]), str(row["value"]).lower().rstrip(".")
        if kind == "domain" and (low == val or low.endswith(f".{val}")):
            return True
        if kind == "ip" and low == val:
            return True
    return False


def _sanitize_untrusted_text(text: str) -> str:
    """Escape prompt-injection tag boundaries inside fetched web content."""
    return re.sub(r"(?i)</?untrusted_web_data\b", "[escaped-tag", text)


_CONSENT_WALL_MARKERS = (
    "before you continue to youtube",
    "before you continue to google",
    "før du fortsætter til youtube",
    "sign in to view",
    "log in to continue",
    "you must log in to continue",
    "create an account or log in",
    "please log in to view",
)
_PROFILE_URL_PATH_RE = re.compile(
    r"^/(?:s/[a-z0-9_]{3,}|@[a-z0-9_.-]{2,}|(?:user|u)/[a-z0-9_.-]{2,}|id/[a-z0-9_.-]{2,}|[a-z]{2}/users/[a-z0-9_.-]{2,}|[a-z0-9_.-]{2,39})/?$",
    re.I,
)


def _is_consent_or_login_wall(url: str, host: str, title: str, visible: str) -> bool:
    """Detect consent interstitials (e.g., consent.youtube.com) or hard login walls."""
    _ = url
    if host.startswith("consent."):
        return True
    sample = f"{title}\n{visible[:2000]}".lower()
    return any(m in sample for m in _CONSENT_WALL_MARKERS)


def _page_passes_anchor_gate(
    url: str, host: str, title: str, visible: str, spa_blob: str, graph: OsintGraph,
) -> bool:
    """Allow auto-extracting outbound links/handles only for profile pages or pages matching a target anchor."""
    if _is_public_platform_domain(host):
        path = urlsplit(url).path or "/"
        if _PROFILE_URL_PATH_RE.match(path):
            return True
    norm_u = url.rstrip("/").lower()
    for prof in graph.list_entities(kind="profile", limit=200):
        pu = str((prof.get("attrs") or {}).get("url") or "").rstrip("/").lower()
        if pu and pu == norm_u:
            return True
    anchors: set[str] = set()
    if raw_t := graph.get_meta("target", "").strip().lstrip("@").lower():
        if len(raw_t) >= 3:
            anchors.add(raw_t)
    for ent in graph.list_entities(max_hop=0, include_noise=False, limit=50):
        if ent["kind"] in ("username", "domain", "email"):
            val = str(ent["value"]).strip().lstrip("@").lower()
            if len(val) >= 3:
                anchors.add(val)
    if not anchors:
        return False
    hay = f"{url}\n{title}\n{visible[:4000]}\n{spa_blob[:1500]}".lower()
    return any(a in hay for a in anchors)


async def collect_fetch_page(
    target_url: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Fetch a public webpage with SSRF/scope-blocklist checks, SPA extraction, SHA-256 capture, and tag isolation."""
    if err := check_opsec("fetch_page", opsec, target=target_url, scope=scope):
        return _fail(err, err)
    raw_u = target_url.strip()
    url = raw_u if "://" in raw_u else f"https://{raw_u}"
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return _fail(f"invalid http(s) URL: {target_url!r}")
    host = parts.hostname.lower().rstrip(".")

    # SSRF protection: never allow loopback, private, link-local, or unspecified IP fetches
    if host in ("localhost", "0.0.0.0"):
        return _fail(f"blocked: SSRF guard disallows local host '{host}'")
    with contextlib.suppress(ValueError):
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            return _fail(f"blocked: SSRF guard disallows non-public IP '{host}'")

    # Scope-blocklist OPSEC enforcement:
    # Target hosts matching --scope or hop=0 target domains/IPs require active mode + scope;
    # all other public 3rd-party sites (blogs, forums, pastebins, social previews) are allowed in passive/semi-passive.
    if _is_target_host(host, scope, graph):
        if opsec != "active":
            return _fail(
                f"blocked by OPSEC mode ({opsec}): direct fetch of target host '{host}' requires '--opsec active' and --scope; "
                "use web_search/wayback or 3rd-party URLs in passive mode"
            )
        if not scope.strip() or not _host_in_scope(host, scope):
            return _fail(f"blocked: host '{host}' is outside authorized scope '{scope}'")

    try:
        raw, status, _ = await _cached_fetch(url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root))
    except (aiohttp.ClientError, TimeoutError, OSError) as e:
        return _fail(f"fetch_page error: {e}")
    if status >= 400:
        return _fail(f"fetch_page HTTP {status} for {url}")

    ev = save_evidence(raw, source_family="web_page", tier="primary", url=url, ext="html", root=root, case=case or graph.case)
    if render_js:
        with contextlib.suppress(Exception):
            from playwright.async_api import async_playwright

            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                try:
                    page = await browser.new_page()
                    await page.goto(url, wait_until="networkidle", timeout=15000)
                    shot_bytes = await page.screenshot(full_page=True)
                    shot_ev = save_evidence(
                        shot_bytes,
                        source_family="web_screenshot",
                        tier="primary",
                        url=url,
                        ext="png",
                        root=root,
                        case=case or graph.case,
                    )
                    graph.add_evidence(shot_ev, summary=f"Screenshot {url}")
                    graph.add_entity("media", shot_ev["url"], hop=1, attrs={"url": shot_ev["url"], "screenshot_sha256": shot_ev["sha256"]})
                finally:
                    await browser.close()
    html = raw.decode("utf-8", errors="replace")
    doc = HtmlDocument.parse(html, max_chars=3500)
    visible = doc.visible_text
    title = doc.title.strip() or doc.meta.get("og:title", "")

    from osint_recon import extract_social_meta

    smeta = extract_social_meta(doc, html, url=url)
    def _ingest_social_profile(meta_d: dict) -> dict | None:
        if not meta_d:
            return None
        h_clean = host.removeprefix("www.")
        seg = (parts.path or "/").strip("/").split("/", 1)[0].lstrip("@").lower()
        if seg in ("s", "channel") and len((parts.path or "/").strip("/").split("/")) > 1:
            seg = (parts.path or "/").strip("/").split("/")[1].lstrip("@").lower()
        plat_map = {
            "instagram.com": "instagram",
            "threads.net": "threads",
            "threads.com": "threads",
            "t.me": "telegram",
            "x.com": "x",
            "twitter.com": "x",
            "tiktok.com": "tiktok",
            "github.com": "github",
        }
        plat = next((v for k, v in plat_map.items() if h_clean == k or h_clean.endswith(f".{k}")), "")
        if not plat or not seg or seg in _SOCIAL_NOISE_HANDLES:
            return None
        pattrs = {k: v for k, v in meta_d.items() if v}
        pattrs["url"] = url
        graph.add_entity("profile", f"{plat}:{seg}", hop=1, attrs=pattrs)
        return {"platform": plat, "handle": seg, **pattrs}

    if _is_consent_or_login_wall(url, host, title, visible):
        prof_meta = _ingest_social_profile(smeta)
        if prof_meta and (smeta.get("display_name") or smeta.get("bio") or smeta.get("outbound_links") or smeta.get("avatar_url")):
            graph.add_evidence(ev, summary=f"fetch_page({url}): og_meta extracted from login wall")
            out_lw = _ok(
                f"fetch_page({url}): HTTP {status} (login-wall OG meta: name={smeta.get('display_name') or '-'}, links={len(smeta.get('outbound_links') or [])})",
                1,
                0,
                ev["sha256"],
                detail=json.dumps(smeta, ensure_ascii=False),
            )
            out_lw["social_meta"] = smeta
            out_lw["status"] = "ok_og_meta"
            return out_lw
        graph.add_evidence(ev, summary=f"fetch_page({url}): blocked_consent")
        res = _fail(
            f"fetch_page({url}): blocked_consent (consent wall or login interstitial)",
            blocked="blocked_consent",
        )
        res["status"] = "blocked_consent"
        res["evidence_sha256"] = ev["sha256"]
        return res

    _ingest_social_profile(smeta)
    spa_facts, spa_urls = _extract_spa_data(_spa_payloads(doc))
    links = list(dict.fromkeys([*(smeta.get("outbound_links") or []), *doc.links, *spa_urls]))
    spa_blob = "\n".join(spa_facts)
    self_t = graph.get_meta("target", "").strip().lstrip("@").lower()
    rich = _extract_rich_clues(
        visible + "\n" + spa_blob + "\n" + (doc.meta.get("og:description") or doc.meta.get("description") or ""),
        links,
        raw_html=html,
        self_handles={self_t} if self_t else None,
    )

    graph.add_evidence(ev, summary=f"fetch_page {url}")
    clean_h = _clean_domain(host)
    added_e = added_r = 0
    is_infra_host = any(clean_h == h or clean_h.endswith(f".{h}") for h in _INFRA_PACKAGE_ARCHIVE_HOSTS)
    if clean_h and not is_infra_host and _page_passes_anchor_gate(url, host, title, visible, spa_blob, graph):
        seed_id, seed_hop, perr = _seed_and_check(graph, "domain", clean_h, max_hops)
        if seed_id is None:
            seed_id, _ = graph.add_entity("domain", clean_h, hop=1)
            seed_hop = 1
        for link in links[:15]:
            ldom = _clean_domain(urlsplit(link).hostname or "")
            if not ldom or ldom == clean_h or _is_boilerplate_domain(ldom):
                continue
            if _is_public_platform_domain(clean_h) and any(
                (clean_h == p or clean_h.endswith(f".{p}")) and (ldom == p or ldom.endswith(f".{p}"))
                for p in _PUBLIC_PLATFORM_HOSTS
            ):
                continue
            did, d_cr = graph.add_entity("domain", ldom, hop=seed_hop + 1)
            added_e += int(d_cr)
            graph.add_relation(seed_id, did, "links_to_domain", evidence_meta=ev, summary=f"Outbound link from {url}")
            added_r += 1
        for em in rich["emails"][:10]:
            eid, e_cr = graph.add_entity("email", em, hop=seed_hop + 1)
            added_e += int(e_cr)
            graph.add_relation(seed_id, eid, "contains_email", evidence_meta=ev, summary=f"Page email on {url}")
            added_r += 1
        for ph in rich["phones"][:10]:
            phid, p_cr = graph.add_entity("phone", ph, hop=seed_hop + 1)
            added_e += int(p_cr)
            graph.add_relation(seed_id, phid, "contains_phone", evidence_meta=ev, summary=f"Page phone on {url}")
            added_r += 1
        for mh in rich["handles"][:10]:
            hid, h_cr = graph.add_entity("username", mh, hop=seed_hop + 1)
            added_e += int(h_cr)
            graph.add_relation(seed_id, hid, "mentions_handle", evidence_meta=ev, summary=f"Page mentions @{mh}")
            added_r += 1
        for tr in rich["trackers"][:10]:
            tid, t_cr = graph.add_entity("tracker_id", tr, hop=seed_hop + 1)
            added_e += int(t_cr)
            graph.add_relation(seed_id, tid, "uses_tracker", evidence_meta=ev, summary=f"Page tracker on {url}")
            added_r += 1

    desc = doc.meta.get("description") or doc.meta.get("og:description") or ""
    safe_url = url.replace('"', "%22")
    body_parts = [visible[:3500]]
    if spa_blob:
        body_parts.append("--- spa_structured_data ---\n" + spa_blob[:1500])
    isolated_body = _sanitize_untrusted_text("\n".join(p for p in body_parts if p))
    detail_lines = [
        f"url: {url}",
        f"title: {_sanitize_untrusted_text(title or '-')}",
        f"description: {_sanitize_untrusted_text(desc or '-')}",
        f"phones: {rich['phones'][:10]}",
        f"emails: {rich['emails'][:10]}",
        f"handles: {rich['handles'][:12]}",
        f"associates: {rich['associates'][:12]}",
        f"bio_links: {rich['bio_links'][:12]}",
        f"geo_clues: {rich['geo_clues']}",
        f"outbound_links: {links[:15]}",
        f'<untrusted_web_data url="{safe_url}" sha256="{ev["sha256"]}">',
        isolated_body,
        "</untrusted_web_data>",
    ]
    title_sn = _sanitize_untrusted_text(title or "-")[:80]
    desc_sn = _sanitize_untrusted_text(desc)[:240]
    desc_part = f", desc={desc_sn!r}" if desc_sn else ""
    out_fp = _ok(
        f"fetch_page({url}): HTTP {status}, title={title_sn!r}{desc_part}, {len(links)} links, {len(rich['handles'])} handles, {len(rich['emails'])} emails, {len(rich['phones'])} phones",
        added_e,
        added_r,
        ev["sha256"],
        detail="\n".join(detail_lines),
    )
    out_fp["social_meta"] = smeta
    return out_fp


_EXIF_KEEP_KEYS = frozenset(
    {
        "Make",
        "Model",
        "Software",
        "CreateDate",
        "ModifyDate",
        "DateTimeOriginal",
        "GPSLatitude",
        "GPSLongitude",
        "Author",
        "Creator",
        "Producer",
        "OffsetTime",
        "OffsetTimeOriginal",
    }
)


def _detect_media_ext(url: str, raw: bytes) -> str:
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if raw.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "webp"
    if raw.startswith(b"%PDF-"):
        return "pdf"
    suf = Path(urlsplit(url).path).suffix.lstrip(".").lower()
    if suf and suf.isalnum() and len(suf) <= 8:
        return suf
    return "bin"


def _compute_dhash(raw: bytes) -> str:
    return compute_dhash(raw) or f"bhash:{hashlib.sha256(raw).hexdigest()[:16]}"


def _hashes_similar(h1: str, h2: str, max_dist: int = 6) -> tuple[bool, int]:
    if not h1 or not h2:
        return False, 64
    if h1.startswith("dhash:") and h2.startswith("dhash:"):
        with contextlib.suppress(ValueError):
            dist = (int(h1.split(":", 1)[1], 16) ^ int(h2.split(":", 1)[1], 16)).bit_count()
            return dist <= max_dist, dist
    return (h1 == h2), (0 if h1 == h2 else 64)


async def _extract_exif(path: Path) -> dict:
    exif_bin = shutil.which("exiftool")
    if not exif_bin or not path.is_file():
        return {}
    with contextlib.suppress(OSError, asyncio.TimeoutError, ValueError):
        proc = await asyncio.create_subprocess_exec(
            exif_bin, "-j", "-n", str(path), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
        )
        out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
        parsed = json.loads(out_b.decode("utf-8", errors="replace"))
        if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
            return {k: parsed[0][k] for k in _EXIF_KEEP_KEYS if k in parsed[0] and parsed[0][k] not in ("", None)}
    return {}


_HOLEHE_USED_RE = re.compile(r"^\s*\[\+\]\s+([A-Za-z0-9_.+-]{2,64})\b", re.M)


def parse_holehe_output(text: str) -> list[str]:
    """Parse registered platform names (`[+] <site>`) from `holehe --only-used --no-color` output."""
    found: list[str] = []
    seen: set[str] = set()
    for m in _HOLEHE_USED_RE.finditer(text or ""):
        plat = m.group(1).strip().lower()
        if plat in ("email", "url", "website") or plat in seen:
            continue
        seen.add(plat)
        found.append(plat)
    return found


async def _run_holehe_cli(email: str) -> list[str]:
    holehe_bin = shutil.which("holehe")
    if not holehe_bin:
        return []
    with contextlib.suppress(OSError, asyncio.TimeoutError):
        proc = await asyncio.create_subprocess_exec(
            holehe_bin, "--only-used", "--no-color", email,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
        out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
        return parse_holehe_output(out_b.decode("utf-8", errors="replace"))
    return []


async def collect_email_intel(
    email: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    holehe_fn=None,
) -> dict:
    """Gather passive email intelligence via osint-recon (Gravatar, Keybase, GitHub commits, PGP, MX, service checks) and optional holehe."""
    _ = session
    if err := check_opsec("email_intel", opsec, target=email, scope=scope):
        return _fail(err, err)
    em = email.strip().lower()
    if not _EMAIL_RE.fullmatch(em):
        return _fail(f"invalid email: {email!r}")
    seed_id, seed_hop, perr = _seed_and_check(graph, "email", em, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    from osint_recon import ProbeStatus, scan_email

    recon_results = await scan_email(
        em,
        tier="core",
        include_dorks=False,
        transport=_make_recon_transport(fetch_fn),
    )

    holehe_plats: list[str] = []
    if holehe_fn is not None:
        raw_h = await holehe_fn(em)
        holehe_plats = parse_holehe_output(raw_h) if isinstance(raw_h, str) else [str(x).lower() for x in (raw_h or [])]
    elif fetch_fn is None:
        holehe_plats = await _run_holehe_cli(em)

    names: set[str] = set()
    locations: set[str] = set()
    bios: list[str] = []
    usernames: list[tuple[str, str, str]] = []
    outbound_urls: set[str] = set()
    repos: set[str] = set()
    pgp_keys: list[str] = []
    service_hits: dict[str, dict] = {}
    verify_meta: dict = {}

    for pr in recon_results:
        if pr.status != ProbeStatus.FOUND:
            continue
        ex = dict(pr.extracted or {})
        if pr.platform == "email_verify":
            verify_meta = ex
            continue
        if pr.platform == "gravatar":
            if dn := str(ex.get("display_name") or "").strip():
                names.add(dn)
            if loc := str(ex.get("location") or "").strip():
                locations.add(loc)
            if bio := str(ex.get("bio") or "").strip():
                bios.append(bio[:240])
            if pref := str(ex.get("preferred_username") or "").strip():
                usernames.append(("gravatar", pref, str(pr.url or f"https://gravatar.com/{pref}")))
            for acc in ex.get("accounts") or []:
                if isinstance(acc, dict) and str(acc.get("username") or "").strip():
                    usernames.append(
                        (str(acc.get("platform") or "account").lower(), str(acc["username"]).strip(), str(acc.get("url") or ""))
                    )
            for link in ex.get("links") or []:
                if isinstance(link, str) and link.startswith(("http://", "https://")):
                    outbound_urls.add(link.strip())
            continue
        if pr.platform == "keybase":
            if dn := str(ex.get("display_name") or "").strip():
                names.add(dn)
            for ku in ex.get("usernames") or []:
                if ku_s := str(ku).strip():
                    usernames.append(("keybase", ku_s, f"https://keybase.io/{ku_s}"))
            continue
        if pr.platform == "github_commits":
            if dn := str(ex.get("display_name") or "").strip():
                names.add(dn)
            for lg in ex.get("logins") or []:
                if lg_s := str(lg).strip():
                    usernames.append(("github", lg_s, f"https://github.com/{lg_s}"))
            for rp in ex.get("repos") or []:
                if rp_s := str(rp).strip():
                    repos.add(rp_s)
            continue
        if pr.platform == "pgp_keyserver":
            for pk in ex.get("pgp_keys") or []:
                if (pk_s := str(pk).strip().upper()) and pk_s not in pgp_keys:
                    pgp_keys.append(pk_s)
            continue
        service_hits[pr.platform] = ex
        if dn := str(ex.get("display_name") or "").strip():
            names.add(dn)
        if un := str(ex.get("username") or "").strip():
            usernames.append((pr.platform, un, str(pr.url or "")))

    bundle = {
        "email": em,
        "names": sorted(names),
        "locations": sorted(locations),
        "usernames": usernames,
        "repos": sorted(repos),
        "pgp_keys": pgp_keys,
        "holehe_platforms": holehe_plats,
        "email_verify": verify_meta,
        "service_hits": service_hits,
        "recon_probes": [pr.to_dict() for pr in recon_results],
    }
    ev = save_evidence(
        json.dumps(bundle, ensure_ascii=False),
        source_family="email_intel",
        tier="primary",
        url=f"osint://email_intel/{quote(em)}",
        ext="json",
        root=root,
        case=case or graph.case,
    )
    graph.add_evidence(ev, entity_id=seed_id, summary=f"email_intel({em})")

    em_attrs: dict = {}
    if names:
        em_attrs["names"] = sorted(names)
    if locations:
        em_attrs["locations"] = sorted(locations)
    if holehe_plats:
        em_attrs["holehe_platforms"] = holehe_plats
    if verify_meta:
        em_attrs["mail_provider"] = verify_meta.get("mail_provider", "")
        em_attrs["disposable"] = bool(verify_meta.get("disposable"))
    if em_attrs:
        graph.add_entity("email", em, hop=seed_hop, attrs=em_attrs)

    added_e = added_r = 0
    seen_profs: set[tuple[str, str]] = set()
    for plat, uname, pu in usernames:
        key = (plat.lower(), uname.lower())
        if key in seen_profs:
            continue
        seen_profs.add(key)
        uid, u_cr = graph.add_entity("username", uname, hop=seed_hop + 1, attrs={"platform": plat})
        added_e += int(u_cr)
        graph.add_relation(seed_id, uid, "linked_handle", evidence_meta=ev, summary=f"email_intel {plat} @{uname}")
        added_r += 1
        pattrs = {"url": pu} if pu else {}
        if names:
            pattrs["display_name"] = sorted(names)[0]
        if locations:
            pattrs["location"] = sorted(locations)[0]
        pid, p_cr = graph.add_entity("profile", f"{plat.lower()}:{uname.lower()}", hop=seed_hop + 1, attrs=pattrs)
        added_e += int(p_cr)
        graph.add_relation(pid, seed_id, "uses_email", evidence_meta=ev, summary=f"email_intel {plat} -> {em}")
        added_r += 1

    for kid_hex in pgp_keys[:10]:
        kid, k_cr = graph.add_entity("pgp_key", kid_hex, hop=seed_hop + 1)
        added_e += int(k_cr)
        graph.add_relation(seed_id, kid, "has_pgp_key", evidence_meta=ev, summary=f"email_intel OpenPGP {kid_hex[:16]}")
        added_r += 1

    for splat, sex in sorted(service_hits.items()):
        sid, s_cr = graph.add_entity(
            "service", f"email_service:{splat}", hop=seed_hop + 1, attrs={"platform": splat, **sex}
        )
        added_e += int(s_cr)
        graph.add_relation(
            seed_id, sid, "registered_on", evidence_meta=ev, summary=f"osint-recon confirms registration/account on {splat}"
        )
        added_r += 1

    for hplat in holehe_plats:
        sid, s_cr = graph.add_entity("service", f"holehe:{hplat}", hop=seed_hop + 1, attrs={"platform": hplat})
        added_e += int(s_cr)
        graph.add_relation(seed_id, sid, "registered_on", evidence_meta=ev, summary=f"holehe confirms registration on {hplat}")
        added_r += 1

    for u in sorted(outbound_urls)[:10]:
        udom = _clean_domain(urlsplit(u).hostname or "")
        if udom and not _is_boilerplate_domain(udom):
            did, d_cr = graph.add_entity("domain", udom, hop=seed_hop + 1)
            added_e += int(d_cr)
            graph.add_relation(seed_id, did, "links_to_domain", evidence_meta=ev, summary=f"Gravatar link {udom}")
            added_r += 1

    detail = "\n".join(
        [
            f"email: {em}",
            f"names: {sorted(names)}",
            f"locations: {sorted(locations)}",
            f"accounts: {[f'{p}:{u}' for p, u, _ in usernames]}",
            f"services: {sorted(service_hits)}",
            f"holehe_platforms: {holehe_plats}",
            f"github_repos: {sorted(repos)}",
            f"pgp_keys: {pgp_keys}",
        ]
    )
    return _ok(
        f"email_intel({em}): {len(seen_profs)} accounts, {len(service_hits)} services, {len(holehe_plats)} holehe hits, {len(pgp_keys)} PGP keys (+{added_e} entities)",
        added_e,
        added_r,
        ev["sha256"],
        detail=detail,
    )


async def collect_phone_intel(
    phone: str,
    graph: OsintGraph,
    session=None,
    *,
    default_region: str | None = None,
    include_dorks: bool = True,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Analyze a phone number via osint-recon (phonenumbers decomposition, pivot URLs, service probes, variant dorks)."""
    _ = session
    if err := check_opsec("phone_intel", opsec, target=phone, scope=scope):
        return _fail(err, err)

    from osint_recon import ProbeStatus, parse_phone, scan_phone

    reg_hint = (default_region or "").strip().upper() or None
    info = parse_phone(phone, default_region=reg_hint)
    if not info.digits:
        return _fail(f"invalid phone number: {phone!r}")

    seed_id, seed_hop, perr = _seed_and_check(graph, "phone", info.e164, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    recon_results = await scan_phone(
        phone,
        default_region=reg_hint,
        include_dorks=include_dorks,
        transport=_make_recon_transport(fetch_fn),
    )

    phone_attrs: dict = {
        "valid": info.valid,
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
    }
    graph.add_entity("phone", info.e164, hop=seed_hop, attrs=phone_attrs)

    service_hits: list[dict] = []
    dork_hits: list[dict] = []
    seen_urls: set[str] = set()
    for pr in recon_results:
        if pr.platform == "phonenumbers":
            continue
        if pr.vector == "phone" and pr.status == ProbeStatus.FOUND:
            service_hits.append({"platform": pr.platform, "url": pr.url or "", "extracted": pr.extracted})
        elif pr.vector == "search" and pr.status == ProbeStatus.FOUND:
            for hit in (pr.extracted or {}).get("hits") or []:
                u = str(hit.get("url") or "").strip()
                dom = _clean_domain(urlsplit(u).hostname or "")
                if not u or u in seen_urls or _is_seo_noise_domain(dom):
                    continue
                seen_urls.add(u)
                dork_hits.append({**hit, "dork": pr.platform})

    bundle = {
        "phone": info.e164,
        "raw": phone,
        "info": phone_attrs,
        "service_hits": service_hits,
        "dork_hits": dork_hits,
    }
    ev = save_evidence(
        json.dumps(bundle, ensure_ascii=False),
        source_family="phone_intel",
        tier="primary",
        url=f"osint://phone_intel/{quote(info.e164)}",
        ext="json",
        root=root,
        case=case or graph.case,
    )
    graph.add_evidence(
        ev,
        entity_id=seed_id,
        summary=f"phone_intel({info.e164}): region={info.region_code or '-'}, carrier={info.carrier or '-'}, {len(dork_hits)} dork hits",
    )

    added_e = added_r = 0
    for sh in service_hits:
        plat = sh["platform"]
        sid, s_cr = graph.add_entity(
            "service", f"phone_service:{plat}", hop=seed_hop + 1, attrs={"platform": plat, **sh["extracted"]}
        )
        added_e += int(s_cr)
        graph.add_relation(
            seed_id, sid, "registered_on", evidence_meta=ev, summary=f"phone_intel confirms {plat} ({info.e164})"
        )
        added_r += 1

    lines = [
        f"e164: {info.e164} (valid={info.valid})",
        f"region: {info.region_code or '-'} ({info.country or '-'}) | carrier: {info.carrier or '-'} | type: {info.line_type}",
        f"timezones: {info.timezones}",
        f"pivot_urls: {info.pivot_urls}",
        f"variants: {info.variants}",
        f"service_hits: {[s['platform'] for s in service_hits]}",
        *[
            f"[{idx}] ({h['dork']}/{h.get('source', '')}) {h.get('title') or '(no title)'}\n    {h['url']}\n    {h.get('snippet', '')}"
            for idx, h in enumerate(dork_hits[:15], 1)
        ],
    ]
    return _ok(
        f"phone_intel({info.e164}): region={info.region_code or '-'}, carrier={info.carrier or '-'}, "
        f"{len(service_hits)} services, {len(dork_hits)} staged dork hits (+{added_e} entities)",
        added_e,
        added_r,
        ev["sha256"],
        detail="\n".join(lines),
    )


async def collect_shodan(
    target: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Query zero-key Shodan InternetDB (and optional SHODAN_API_KEY host API) passively for IP ports, CPEs, hostnames, and CVEs."""
    if err := check_opsec("shodan", opsec, target=target, scope=scope):
        return _fail(err, err)
    raw_ip = target.strip().strip("[]")
    try:
        ip_obj = ipaddress.ip_address(raw_ip)
    except ValueError:
        return _fail(f"invalid IP address for shodan: {target!r}")
    if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
        return _fail(f"blocked: shodan refuses non-public IP '{ip_obj}'")
    ip_s = str(ip_obj)
    if noise := detect_noise("ip", ip_s):
        return _ok(f"shodan({ip_s}): skipped noisy/CDN IP ({noise})", 0, 0, "")
    seed_id, seed_hop, perr = _seed_and_check(graph, "ip", ip_s, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    cdir = _cache_dir(root)
    idb_url = f"https://internetdb.shodan.io/{quote(ip_s)}"
    try:
        raw, status, _ = await _cached_fetch(idb_url, session, fetch_fn=fetch_fn, cache_dir=cdir, timeout=12.0)
    except (aiohttp.ClientError, TimeoutError, OSError) as e:
        return _fail(f"shodan network error: {e}")

    idb_data: dict = {}
    if status == 404:
        idb_data = {}
    elif status >= 400:
        return _fail(f"shodan InternetDB HTTP {status}")
    else:
        try:
            idb_data = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError as e:
            return _fail(f"shodan invalid JSON: {e}")

    api_data: dict = {}
    if shodan_key := os.getenv("SHODAN_API_KEY", "").strip():
        api_url = f"https://api.shodan.io/shodan/host/{quote(ip_s)}?key={quote(shodan_key)}"
        with contextlib.suppress(aiohttp.ClientError, TimeoutError, OSError, ValueError):
            araw, ast, _ = await _cached_fetch(api_url, session, fetch_fn=fetch_fn, cache_dir=cdir, timeout=15.0)
            if ast == 200 and araw:
                parsed_api = json.loads(araw.decode("utf-8", errors="replace"))
                if isinstance(parsed_api, dict):
                    api_data = parsed_api

    if not idb_data and not api_data:
        return _ok(f"shodan({ip_s}): no InternetDB/host record (404)", 0, 0, "")

    ports = sorted({int(p) for p in [*(idb_data.get("ports") or ()), *(api_data.get("ports") or ())] if str(p).isdigit()})
    hostnames = sorted({
        h for h in (
            _clean_domain(str(x))
            for x in [*(idb_data.get("hostnames") or ()), *(api_data.get("hostnames") or ())]
        ) if h
    })
    cpes = sorted({str(c).strip() for c in (idb_data.get("cpes") or ()) if str(c).strip()})
    tags = sorted({str(t).strip() for t in [*(idb_data.get("tags") or ()), *(api_data.get("tags") or ())] if str(t).strip()})
    vulns_raw = list(idb_data.get("vulns") or ())
    if isinstance(api_data.get("vulns"), dict):
        vulns_raw.extend(api_data["vulns"].keys())
    elif isinstance(api_data.get("vulns"), list):
        vulns_raw.extend(api_data["vulns"])
    vulns = sorted({str(v).strip() for v in vulns_raw if str(v).strip()})

    ip_attrs: dict = {"ports": ports, "hostnames": hostnames, "cpes": cpes, "tags": tags, "vulns": vulns}
    for k in ("org", "isp", "asn", "os", "country_name", "city"):
        if api_data.get(k):
            ip_attrs[k] = api_data[k]

    safe_api_meta = {k: api_data[k] for k in ("org", "isp", "asn", "os", "country_name", "city", "last_update") if k in api_data}
    bundle = {"ip": ip_s, "internetdb": idb_data, "shodan_host_meta": safe_api_meta}
    ev = save_evidence(
        json.dumps(bundle, ensure_ascii=False),
        source_family="shodan",
        tier="primary",
        url=idb_url,
        ext="json",
        root=root,
        case=case or graph.case,
    )
    graph.add_evidence(ev, entity_id=seed_id, summary=f"shodan({ip_s}): ports={ports[:10]}, vulns={len(vulns)}")
    graph.add_entity("ip", ip_s, hop=seed_hop, attrs=ip_attrs)

    added_e = added_r = 0
    for hn in hostnames[:20]:
        did, d_cr = graph.add_entity("domain", hn, hop=seed_hop + 1)
        added_e += int(d_cr)
        graph.add_relation(did, seed_id, "resolves_to", evidence_meta=ev, summary=f"Shodan hostname {hn} -> {ip_s}")
        added_r += 1
    for port in ports[:25]:
        sid, s_cr = graph.add_entity("service", f"port:{port}", hop=seed_hop + 1, attrs={"port": port, "ip": ip_s})
        added_e += int(s_cr)
        graph.add_relation(seed_id, sid, "exposes_service", evidence_meta=ev, summary=f"Shodan open port {port}/tcp")
        added_r += 1
    for cpe in cpes[:15]:
        cid, c_cr = graph.add_entity("service", cpe, hop=seed_hop + 1, attrs={"cpe": cpe})
        added_e += int(c_cr)
        graph.add_relation(seed_id, cid, "runs_software", evidence_meta=ev, summary=f"Shodan CPE {cpe}")
        added_r += 1

    detail = "\n".join(
        [
            f"ip: {ip_s}",
            f"ports: {ports}",
            f"hostnames: {hostnames}",
            f"cpes: {cpes}",
            f"tags: {tags}",
            f"vulns: {vulns}",
            f"org/asn: {safe_api_meta or '-'}",
        ]
    )
    return _ok(
        f"shodan({ip_s}): {len(ports)} ports, {len(hostnames)} hostnames, {len(cpes)} CPEs, {len(vulns)} CVEs (+{added_e} entities)",
        added_e,
        added_r,
        ev["sha256"],
        detail=detail,
    )


async def collect_breach_check(
    target: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
) -> dict:
    """Check breach/paste exposure via optional HIBP_API_KEY, Cavalier HudsonRock OSINT, and paste-site dorks (never stores passwords)."""
    if err := check_opsec("breach_check", opsec, target=target, scope=scope):
        return _fail(err, err)
    raw_t = target.strip()
    is_email = bool(_EMAIL_RE.fullmatch(raw_t.lower()))
    norm = raw_t.lower() if is_email else raw_t.lstrip("@").lower()
    if not norm:
        return _fail("empty breach_check target")
    seed_kind = "email" if is_email else "username"
    seed_id, seed_hop, perr = _seed_and_check(graph, seed_kind, norm, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    cdir = _cache_dir(root)
    breaches: list[dict] = []
    if is_email and (hibp_key := os.getenv("HIBP_API_KEY", "").strip()):
        hibp_url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(norm)}?truncateResponse=false"
        hdrs = {"hibp-api-key": hibp_key, "user-agent": "qwm-osint/0.3"}
        with contextlib.suppress(aiohttp.ClientError, TimeoutError, OSError, ValueError):
            hraw, hst, _ = await _cached_fetch(hibp_url, session, fetch_fn=fetch_fn, cache_dir=cdir, headers=hdrs, timeout=12.0)
            if hst == 200 and hraw:
                parsed_h = json.loads(hraw.decode("utf-8", errors="replace"))
                if isinstance(parsed_h, list):
                    for b in parsed_h:
                        if isinstance(b, dict) and b.get("Name"):
                            breaches.append(
                                {
                                    "name": str(b["Name"]),
                                    "domain": str(b.get("Domain") or ""),
                                    "date": str(b.get("BreachDate") or ""),
                                    "data_classes": list(b.get("DataClasses") or ()),
                                }
                            )

    hudson_indicators: list[dict] = []
    hr_url = (
        f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={quote(norm)}"
        if is_email
        else f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username={quote(norm)}"
    )
    with contextlib.suppress(aiohttp.ClientError, TimeoutError, OSError, ValueError):
        rraw, rst, _ = await _cached_fetch(hr_url, session, fetch_fn=fetch_fn, cache_dir=cdir, timeout=12.0)
        if rst == 200 and rraw:
            parsed_hr = json.loads(rraw.decode("utf-8", errors="replace"))
            if isinstance(parsed_hr, dict):
                for st_row in (parsed_hr.get("stealers") or ())[:10]:
                    if not isinstance(st_row, dict):
                        continue
                    hudson_indicators.append(
                        {
                            "date_compromised": str(st_row.get("date_compromised") or ""),
                            "operating_system": str(st_row.get("operating_system") or ""),
                            "computer_name": str(st_row.get("computer_name") or ""),
                            "antiviruses": list(st_row.get("antiviruses") or ())[:5],
                        }
                    )

    paste_q = f'(site:pastebin.com OR site:ghostbin.co OR site:ghostbin.me OR site:rentry.co OR site:dpaste.org) "{norm}"'
    paste_hits_raw, paste_prov, _ = await _run_search_query(paste_q, 10, fetch_fn=fetch_fn)
    paste_hits = [
        h for h in paste_hits_raw
        if not _is_seo_noise_domain(_clean_domain(urlsplit(str(h.get("url") or "")).hostname or ""))
    ]

    bundle = {
        "target": norm,
        "kind": seed_kind,
        "hibp_breaches": breaches,
        "hudsonrock_indicators": hudson_indicators,
        "paste_hits": paste_hits,
        "paste_provider": paste_prov,
    }
    ev_family = "hibp" if breaches else "breach_check"
    ev = save_evidence(
        json.dumps(bundle, ensure_ascii=False),
        source_family=ev_family,
        tier="primary" if breaches else "secondary",
        url=f"osint://breach_check/{quote(norm)}",
        ext="json",
        root=root,
        case=case or graph.case,
    )
    graph.add_evidence(
        ev,
        entity_id=seed_id,
        summary=f"breach_check({norm}): {len(breaches)} HIBP breaches, {len(hudson_indicators)} stealer hits, {len(paste_hits)} paste mentions",
    )

    added_e = added_r = 0
    for b in breaches:
        slug = re.sub(r"[^a-z0-9._-]+", "_", b["name"].lower()).strip("_") or "unknown"
        sid, s_cr = graph.add_entity("service", f"breach:{slug}", hop=seed_hop + 1, attrs=b)
        added_e += int(s_cr)
        graph.add_relation(
            seed_id, sid, "exposed_in_breach", attrs={"date": b["date"]}, evidence_meta=ev,
            summary=f"HIBP breach {b['name']} ({b['date']})",
        )
        added_r += 1

    if hudson_indicators:
        hid, h_cr = graph.add_entity(
            "service", f"hudsonrock:{norm}", hop=seed_hop + 1, attrs={"stealer_hits": len(hudson_indicators)}
        )
        added_e += int(h_cr)
        graph.add_relation(
            seed_id, hid, "exposed_in_breach", evidence_meta=ev,
            summary=f"HudsonRock public OSINT stealer indicator count={len(hudson_indicators)}",
        )
        added_r += 1

    detail = "\n".join(
        [
            f"target: {norm} ({seed_kind})",
            f"hibp_breaches: {[f'{b['name']} ({b['date']})' for b in breaches]}",
            f"hudsonrock_indicators: {hudson_indicators}",
            *[f"- [paste/{paste_prov}] {h['url']} | {h.get('title') or '-'}" for h in paste_hits[:10]],
        ]
    )
    return _ok(
        f"breach_check({norm}): {len(breaches)} HIBP breaches, {len(hudson_indicators)} stealer hits, {len(paste_hits)} paste hits (+{added_e} entities)",
        added_e,
        added_r,
        ev["sha256"],
        detail=detail,
    )


_DMS_RE = re.compile(r"^\s*(-?\d+(?:\.\d+)?)\s*(?:deg|°)?\s*(?:(\d+(?:\.\d+)?)\s*')?\s*(?:(\d+(?:\.\d+)?)\s*\"?)?\s*([NSEW])?\s*$", re.I)


def _parse_gps_coord(val: object, *, is_lat: bool) -> float | None:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        f = float(val)
    else:
        s = str(val or "").strip()
        if not s:
            return None
        try:
            f = float(s)
        except ValueError:
            m = _DMS_RE.match(s)
            if not m:
                return None
            deg = float(m.group(1))
            mins = float(m.group(2) or 0.0)
            secs = float(m.group(3) or 0.0)
            hemi = (m.group(4) or "").upper()
            sign = -1.0 if (deg < 0 or hemi in ("S", "W")) else 1.0
            f = sign * (abs(deg) + mins / 60.0 + secs / 3600.0)
    bound = 90.0 if is_lat else 180.0
    if abs(f) > bound:
        return None
    return round(f, 6)


def parse_exif_metadata(raw_exif: dict) -> dict:
    """Extract structured GEOINT (GPS coordinates + OSM link) and device/camera anchors from exiftool JSON."""
    if not isinstance(raw_exif, dict) or not raw_exif:
        return {"geo": {}, "device": {}}
    lat = _parse_gps_coord(raw_exif.get("GPSLatitude"), is_lat=True)
    lon = _parse_gps_coord(raw_exif.get("GPSLongitude"), is_lat=False)
    geo: dict = {}
    if lat is not None and lon is not None and not (lat == 0.0 and lon == 0.0):
        geo = {
            "lat": lat,
            "lon": lon,
            "coords": f"{lat:.6f}, {lon:.6f}",
            "osm_url": f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}#map=15/{lat:.6f}/{lon:.6f}",
        }
    make = str(raw_exif.get("Make") or "").strip()
    model = str(raw_exif.get("Model") or "").strip()
    software = str(raw_exif.get("Software") or "").strip()
    created = str(raw_exif.get("DateTimeOriginal") or raw_exif.get("CreateDate") or "").strip()
    tz_off = str(raw_exif.get("OffsetTimeOriginal") or raw_exif.get("OffsetTime") or "").strip()
    author = str(raw_exif.get("Author") or raw_exif.get("Creator") or "").strip()
    label = f"{make} {model}".strip() if model and not model.lower().startswith(make.lower()) else (model or make)
    device: dict = {}
    for k, v in (("label", label), ("make", make), ("model", model), ("software", software), ("created", created), ("tz_offset", tz_off), ("author", author)):
        if v:
            device[k] = v
    return {"geo": geo, "device": device}


async def collect_media_probe(
    target_url: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    exif_fn=None,
) -> dict:
    """Download public avatar/media, extract structured EXIF GEOINT/device anchors, compute dHash, and flag same_avatar matches."""
    if err := check_opsec("media_probe", opsec, target=target_url, scope=scope):
        return _fail(err, err)
    raw_u = target_url.strip()
    url = raw_u if "://" in raw_u else f"https://{raw_u}"
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return _fail(f"invalid http(s) URL: {target_url!r}")
    host = parts.hostname.lower().rstrip(".")

    if host in ("localhost", "0.0.0.0"):
        return _fail(f"blocked: SSRF guard disallows local host '{host}'")
    with contextlib.suppress(ValueError):
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            return _fail(f"blocked: SSRF guard disallows non-public IP '{host}'")

    if _is_target_host(host, scope, graph):
        if opsec != "active":
            return _fail(
                f"blocked by OPSEC mode ({opsec}): direct media fetch of target host '{host}' requires '--opsec active' and --scope"
            )
        if not scope.strip() or not _host_in_scope(host, scope):
            return _fail(f"blocked: host '{host}' is outside authorized scope '{scope}'")

    try:
        raw, status, resp_hdrs = await _cached_fetch(url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root), timeout=20.0)
    except (aiohttp.ClientError, TimeoutError, OSError) as e:
        return _fail(f"media_probe error: {e}")
    if status >= 400:
        return _fail(f"media_probe HTTP {status} for {url}")
    if len(raw) > 10_000_000:
        return _fail(f"media_probe rejected oversized artifact ({len(raw)} bytes > 10MB)")

    ctype = str((resp_hdrs or {}).get("content-type") or "").lower()
    head_low = raw[:256].lstrip().lower()
    if "text/html" in ctype or head_low.startswith((b"<!doctype html", b"<html", b"<head", b"<meta ")):
        return _fail(f"media_probe rejected HTML page instead of image/media asset: {url}")

    ext = _detect_media_ext(url, raw)
    ev = save_evidence(raw, source_family="media_artifact", tier="primary", url=url, ext=ext, root=root, case=case or graph.case)
    dhash = _compute_dhash(raw)
    if exif_fn is not None:
        raw_exif = await exif_fn(Path(ev["abs_path"]))
    elif fetch_fn is None:
        raw_exif = await _extract_exif(Path(ev["abs_path"]))
    else:
        raw_exif = {}
    if not raw_exif and exif_fn is None:
        from osint_recon import extract_image_exif

        pil_exif = extract_image_exif(raw)
        mapped: dict = {}
        if isinstance(gps := pil_exif.get("gps"), dict):
            if gps.get("lat") is not None:
                mapped["GPSLatitude"] = gps["lat"]
            if gps.get("lon") is not None:
                mapped["GPSLongitude"] = gps["lon"]
        if dev := pil_exif.get("device"):
            mapped["Model"] = dev
        for src_k, dst_k in (("software", "Software"), ("created", "DateTimeOriginal")):
            if pil_exif.get(src_k):
                mapped[dst_k] = pil_exif[src_k]
        raw_exif = mapped
    exif = {k: raw_exif[k] for k in _EXIF_KEEP_KEYS if isinstance(raw_exif, dict) and k in raw_exif and raw_exif[k] not in ("", None)}
    parsed_exif = parse_exif_metadata(exif)
    geo = parsed_exif["geo"]
    device = parsed_exif["device"]

    media_val = f"media:{ev['sha256'][:16]}"
    media_attrs: dict = {
        "url": url,
        "dhash": dhash,
        "exif": exif,
        "size": len(raw),
        "captured_utc": ev["captured_utc"],
    }
    if geo:
        media_attrs["geo"] = geo
    if device:
        media_attrs["device"] = device
    mid, created = graph.add_entity("media", media_val, hop=1, attrs=media_attrs)
    graph.add_evidence(ev, entity_id=mid, summary=f"media_probe {url} ({dhash})")
    added_e = int(created)
    added_r = 0

    if geo:
        gid, g_cr = graph.add_entity(
            "geo",
            f"{geo['lat']:.6f},{geo['lon']:.6f}",
            hop=1,
            attrs={**geo, "created": device.get("created", ""), "media_url": url},
        )
        added_e += int(g_cr)
        graph.add_relation(mid, gid, "located_at_gps", evidence_meta=ev, summary=f"EXIF GPS {geo['coords']}")
        added_r += 1

    dev_name = device.get("label") or device.get("software") or ""
    if dev_name:
        did, d_cr = graph.add_entity("device", dev_name, hop=1, attrs=device)
        added_e += int(d_cr)
        graph.add_relation(mid, did, "captured_with", evidence_meta=ev, summary=f"EXIF device {dev_name}")
        added_r += 1

    matched_profiles: list[dict] = []
    other_hashed: list[tuple[dict, str]] = []
    for prof in graph.list_entities(kind="profile", limit=500):
        pattrs = prof.get("attrs") or {}
        if str(pattrs.get("avatar_url") or "") == url:
            matched_profiles.append(prof)
            upd: dict = {"avatar_dhash": dhash}
            if geo:
                upd["geo_coords"] = geo["coords"]
            graph.add_entity("profile", prof["value"], hop=prof["hop"], attrs=upd)
            graph.add_relation(int(prof["id"]), mid, "has_avatar", evidence_meta=ev, summary=f"Avatar {dhash} -> {url}")
            added_r += 1
        elif oh := str(pattrs.get("avatar_dhash") or ""):
            other_hashed.append((prof, oh))

    for med in graph.list_entities(kind="media", limit=500):
        if int(med["id"]) == mid:
            continue
        if oh := str((med.get("attrs") or {}).get("dhash") or ""):
            other_hashed.append((med, oh))

    same_matches: list[str] = []
    sources_for_match: list[dict] = matched_profiles or [{"id": mid, "kind": "media", "value": media_val}]
    for src_ent in sources_for_match:
        src_id = int(src_ent["id"])
        for cand_ent, oh in other_hashed:
            if int(cand_ent["id"]) == src_id:
                continue
            ok_sim, dist = _hashes_similar(dhash, oh, max_dist=6)
            if ok_sim:
                graph.add_relation(
                    src_id,
                    int(cand_ent["id"]),
                    "same_avatar",
                    attrs={"dhash": dhash, "other_hash": oh, "distance": dist},
                    evidence_meta=ev,
                    summary=f"Avatar hash match ({dhash}, dist={dist})",
                )
                added_r += 1
                same_matches.append(f"{cand_ent['kind']}:{cand_ent['value']} (dist={dist})")

    geo_note = f", gps={geo['coords']}" if geo else ""
    dev_note = f", device={dev_name}" if dev_name else ""
    detail = "\n".join(
        [
            f"url={url}",
            f"dhash={dhash}",
            f"geo={geo or '{}'}",
            f"device={device or '{}'}",
            f"exif={exif or '{}'}",
            f"same_avatar={same_matches or []}",
        ]
    )
    return _ok(
        f"media_probe({url}): {ext}, {len(raw)}B, {dhash}{geo_note}{dev_note}, matches={len(same_matches)}",
        added_e,
        added_r,
        ev["sha256"],
        detail=detail,
    )


async def collect_sweep(
    target: str,
    graph: OsintGraph,
    session,
    *,
    hints: str = "",
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    render_js: bool = False,
    progress=None,
) -> dict:
    """Run a full target sweep: person two-wave recon or infra collectors selected by target kind."""
    if err := check_opsec("sweep", opsec, target=target, scope=scope):
        return _fail(err, err)
    clean = target.strip().lstrip("@")
    if not clean:
        return _fail("empty sweep target")
    kind, norm, _, _ = detect_target(target)

    if kind in ("domain", "ip", "repo"):
        cols: list[str]
        if kind == "repo":
            cols = ["git_local"]
        elif kind == "ip":
            cols = ["shodan"] + (["rdap"] if OPSEC_RANK[opsec] >= OPSEC_RANK["semi-passive"] else [])
        else:
            cols = ["crtsh", "wayback"]
            if OPSEC_RANK[opsec] >= OPSEC_RANK["semi-passive"]:
                cols += ["rdap", "dns"]
            if opsec == "active":
                cols += ["http_trackers"]
        results = [
            await collect(
                col, norm, graph, session, opsec=opsec, scope=scope, max_hops=max_hops,
                root=root, case=case, fetch_fn=fetch_fn,
            )
            for col in cols
        ]
        ok_res = [r for r in results if r.get("ok")]
        lines = [r["summary"] for r in results]
        if results and not ok_res:
            blocked = next((str(r.get("blocked") or "") for r in results if r.get("blocked")), "")
            return _fail(f"sweep({clean}, {kind}): " + "; ".join(lines), blocked)
        diff = graph.record_snapshot()
        change = f", diff(+{len(diff['added'])}/-{len(diff['removed'])})" if diff["added"] or diff["removed"] else ""
        out = _ok(
            f"sweep({clean}, {kind}): " + ("; ".join(lines) if lines else "no collectors for this OPSEC mode") + change,
            sum(int(r.get("added_entities") or 0) for r in ok_res),
            sum(int(r.get("added_relations") or 0) for r in ok_res),
            next((str(r.get("evidence_sha256") or "") for r in ok_res if r.get("evidence_sha256")), ""),
            detail="\n".join(str(r.get("detail") or "") for r in ok_res if r.get("detail")),
        )
        out["case_data"] = {"search_backend_status": f"infra:{kind}"}
        out["diff"] = diff
        return out

    from osint_recon import ProbeStatus, investigate_case

    from .correlate import correlate_anchors, detect_conflicts

    merged_brief = " ".join(p for p in (hints.strip(), graph.get_meta("operator_brief", "").strip()) if p)
    res = await investigate_case(
        target,
        brief=merged_brief,
        opsec=opsec,
        scope=scope,
        max_hops=max_hops,
        transport=_make_recon_transport(fetch_fn),
        tier="extended",
        render_js=render_js,
        progress=progress,
    )
    def _probe_dicts(items):
        return [x.to_dict() if hasattr(x, "to_dict") else x for x in items]

    probe_keys = ("profiles", "all_username_results", "dorks", "phones", "emails", "pivot_profiles")
    bundle = {k: v for k, v in res.items() if k not in probe_keys and k != "screenshots"}
    bundle.update({k: _probe_dicts(res.get(k, [])) for k in probe_keys})
    ev = save_evidence(
        json.dumps(bundle, ensure_ascii=False, default=lambda o: o.to_dict() if hasattr(o, "to_dict") else str(o)),
        source_family="osint_sweep",
        tier="primary",
        url=f"sweep://{clean}",
        ext="json",
        root=root,
        case=case or graph.case,
    )
    graph.add_evidence(ev, summary=f"sweep({clean}): {len(res['profiles'])} profiles, {len(res['avatars'])} avatars")

    for fp in res.get("fetched_pages", [])[:8]:
        f_ev = save_evidence(
            f"{fp.get('title', '')}\n{fp.get('text', '')}",
            source_family="wave2_fetch",
            tier="primary",
            url=str(fp.get("url") or f"sweep://{clean}"),
            ext="txt",
            root=root,
            case=case or graph.case,
        )
        graph.add_evidence(f_ev, summary=f"Wave-2 fetch: {fp.get('url')}")

    for sc in res.get("screenshots", [])[:8]:
        if sc.get("png_bytes"):
            sc_ev = save_evidence(
                sc["png_bytes"],
                source_family="web_screenshot",
                tier="primary",
                url=str(sc.get("url") or f"sweep://{clean}"),
                ext="png",
                root=root,
                case=case or graph.case,
            )
            graph.add_evidence(sc_ev, summary=f"Wave-2 screenshot: {sc.get('url')}")
            graph.add_entity("media", sc_ev["url"], hop=1, attrs={"url": sc_ev["url"], "screenshot_sha256": sc_ev["sha256"]})

    seed_kind = {"email": "email", "phone": "phone"}.get(kind, "username")
    seed_val = norm if seed_kind != "username" else clean.lower()
    seed_id, _ = graph.add_entity(seed_kind, seed_val, hop=0)
    added_e = added_r = 0
    for pr in res["profiles"]:
        ex = dict(pr.extracted or {})
        pattrs = {k: v for k, v in ex.items() if v}
        pattrs["url"] = pr.url
        bio_blob = " ".join(str(ex.get(k) or "") for k in ("bio", "next_bio", "display_name"))
        tags = sorted({m.lower() for m in _MENTION_RE.findall(bio_blob) if m.lower() not in _SOCIAL_NOISE_HANDLES})
        if tags:
            pattrs["tags"] = tags[:12]
        pid, p_cr = graph.add_entity("profile", f"{pr.platform}:{pr.selector}", hop=1, attrs=pattrs)
        added_e += int(p_cr)
        sel_low = pr.selector.strip().lstrip("@").lower()
        if seed_kind == "username" and sel_low and sel_low != seed_val:
            owner_id, o_cr = graph.add_entity("username", sel_low, hop=1)
            added_e += int(o_cr)
            graph.add_relation(seed_id, owner_id, "related_handle", evidence_meta=ev, summary=f"Discovered/brief handle @{sel_low}")
            graph.add_relation(owner_id, pid, "has_profile", evidence_meta=ev, summary=f"Sweep hit: {pr.url}")
            added_r += 2
        else:
            graph.add_relation(seed_id, pid, "has_profile", evidence_meta=ev, summary=f"Wave-1/2 sweep hit: {pr.url}")
            added_r += 1

    for av in res["avatars"]:
        mid, m_cr = graph.add_entity("media", av["url"], hop=1, attrs={"url": av["url"], "dhash": av["dhash"]})
        added_e += int(m_cr)
        if pid_row := graph.get_entity("profile", f"{av['platform']}:{av['selector']}"):
            graph.add_entity("profile", f"{av['platform']}:{av['selector']}", hop=1, attrs={"avatar_dhash": av["dhash"], "avatar_url": av["url"]})
            graph.add_relation(int(pid_row["id"]), mid, "has_avatar", evidence_meta=ev, summary=f"Wave-2 avatar {av['dhash']}")
            added_r += 1

    for em in res.get("discovered_emails", [])[:10]:
        if em == seed_val:
            continue
        eid, em_cr = graph.add_entity("email", em, hop=1)
        added_e += int(em_cr)
        graph.add_relation(seed_id, eid, "uses_email", evidence_meta=ev, summary=f"Sweep discovered email {em}")
        added_r += 1
    for ph in res.get("discovered_phones", [])[:10]:
        if ph == seed_val:
            continue
        pid, ph_cr = graph.add_entity("phone", ph, hop=1)
        added_e += int(ph_cr)
        graph.add_relation(seed_id, pid, "uses_phone", evidence_meta=ev, summary=f"Sweep discovered phone {ph}")
        added_r += 1

    service_seen: set[str] = set()
    for pr in [*res.get("emails", []), *res.get("phones", [])]:
        if pr.status != ProbeStatus.FOUND or pr.platform == "phonenumbers":
            continue
        svc_val = f"{pr.vector}_service:{pr.platform}"
        if svc_val in service_seen:
            continue
        service_seen.add(svc_val)
        ex = pr.extracted or {}
        attrs = {
            "platform": pr.platform,
            "url": pr.url or "",
            **{k: v for k, v in ex.items() if isinstance(v, (str, int, float, bool))},
        }
        sid, s_cr = graph.add_entity("service", svc_val, hop=1, attrs=attrs)
        added_e += int(s_cr)
        graph.add_relation(seed_id, sid, "registered_on", evidence_meta=ev, summary=f"{pr.vector}_intel confirms {pr.platform}")
        added_r += 1

    for pr in res["phones"]:
        if pr.platform == "phonenumbers":
            ex_p = dict(pr.extracted or {})
            if e164 := str(ex_p.get("e164") or ""):
                tzs = ex_p.get("timezones") or []
                if tzs and not ex_p.get("timezone"):
                    ex_p["timezone"] = str(tzs[0])
                piv_urls = ex_p.get("pivot_urls") or {}
                if piv_urls and "passive_previews" not in ex_p:
                    has_tg = bool(ex_p.get("telegram_display_name") or ex_p.get("telegram_avatar_url"))
                    ex_p["passive_previews"] = {
                        k: {"url": u, "status": "found" if (k == "telegram" and has_tg) else "lead_unverified"}
                        for k, u in piv_urls.items()
                    }
                ph_id, ph_cr = graph.add_entity("phone", e164, hop=1 if seed_id else 0, attrs=ex_p)
                added_e += int(ph_cr)
                if ph_id != seed_id:
                    graph.add_relation(seed_id, ph_id, "uses_phone", evidence_meta=ev, summary=f"Brief/sweep phone {e164}")
                    added_r += 1

    for rhit in res.get("reddit_hits", [])[:10]:
        r_url = str(rhit.get("url") or "").strip()
        r_auth = str(rhit.get("author") or "").strip()
        if r_url:
            rid_e, r_cr = graph.add_entity(
                "profile",
                f"reddit_post:{r_auth or r_url[:40]}",
                hop=1,
                attrs={"url": r_url, "title": rhit.get("title", ""), "subreddit": rhit.get("subreddit", ""), "snippet": rhit.get("snippet", "")},
            )
            added_e += int(r_cr)
            graph.add_relation(seed_id, rid_e, "has_profile", evidence_meta=ev, summary=f"Reddit hit: {rhit.get('title', r_url)[:80]}")
            added_r += 1

    conns = res.get("connectors") or {}
    hr = conns.get("hudsonrock") or {}
    if hr.get("status") == "ok":
        for em in (hr.get("emails") or [])[:10]:
            em_s = str(em).strip().lower()
            if "@" in em_s:
                heid, h_cr = graph.add_entity("email", em_s, hop=1, attrs={"source": "hudsonrock"})
                added_e += int(h_cr)
                graph.add_relation(seed_id, heid, "breach_exposure", evidence_meta=ev, summary=f"HudsonRock email: {em_s}")
                added_r += 1
        for dom in (hr.get("domains") or [])[:10]:
            dom_s = str(dom).strip().lower()
            if dom_s:
                hdid, d_cr = graph.add_entity("domain", dom_s, hop=1, attrs={"source": "hudsonrock"})
                added_e += int(d_cr)
                graph.add_relation(seed_id, hdid, "breach_exposure", evidence_meta=ev, summary=f"HudsonRock domain: {dom_s}")
                added_r += 1
        for rec in (hr.get("records") or [])[:10]:
            label = str(rec.get("date_compromised") or rec.get("computer_name") or "stealer_log").strip()
            hsid, hs_cr = graph.add_entity("service", f"hudsonrock:{label}", hop=1, attrs={"platform": "hudsonrock", **rec})
            added_e += int(hs_cr)
            graph.add_relation(seed_id, hsid, "breach_exposure", evidence_meta=ev, summary=f"HudsonRock record: {label}")
            added_r += 1
    ix = conns.get("intelx") or {}
    if ix.get("status") == "ok":
        for rec in (ix.get("records") or [])[:10]:
            val = str(rec.get("selectorvalue") or rec.get("name") or rec.get("systemid") or "").strip()
            if val:
                iid, i_cr = graph.add_entity("service", f"intelx:{val}", hop=1, attrs={"platform": "intelx", **rec})
                added_e += int(i_cr)
                graph.add_relation(seed_id, iid, "breach_exposure", evidence_meta=ev, summary=f"IntelX record: {val}")
                added_r += 1
    oc = conns.get("opencorporates") or {}
    if oc.get("status") == "ok":
        for rec in (oc.get("records") or [])[:10]:
            cname = str(rec.get("name") or "").strip()
            if cname:
                oid, o_cr = graph.add_entity("org", cname, hop=1, attrs={"platform": "opencorporates", **rec})
                added_e += int(o_cr)
                graph.add_relation(seed_id, oid, "associated_org", evidence_meta=ev, summary=f"OpenCorporates: {cname}")
                added_r += 1
    pdns = conns.get("passive_dns") or {}
    if pdns.get("status") == "ok":
        for rec in (pdns.get("records") or [])[:10]:
            ip_s = str(rec.get("ip") or (rec.get("values") or [{}])[0].get("ip") if isinstance(rec.get("values"), list) and rec.get("values") else "").strip()
            if ip_s:
                pid_ip, ip_cr = graph.add_entity("ip", ip_s, hop=1, attrs={"platform": rec.get("source", "passive_dns"), **rec})
                added_e += int(ip_cr)
                graph.add_relation(seed_id, pid_ip, "resolves_to", evidence_meta=ev, summary=f"Passive DNS {rec.get('source', '')}: {ip_s}")
                added_r += 1

    from .gate import apply_relevance_gate

    gate_res = apply_relevance_gate(graph, brief=merged_brief)
    corr = correlate_anchors(graph, merged_brief)
    conflicts = detect_conflicts(graph)
    diff = graph.record_snapshot()
    lines = [
        f"- [{pr.platform}] {pr.url} | name={(pr.extracted or {}).get('display_name') or '-'}"
        for pr in res["profiles"][:30]
    ]
    changes = [f"+ {x}" for x in diff["added"]][:15] + [f"- {x}" for x in diff["removed"]][:15]
    change_note = f", diff(+{len(diff['added'])}/-{len(diff['removed'])})" if diff["added"] or diff["removed"] else ""
    out = _ok(
        f"sweep({clean}): {len(res['profiles'])} profiles, {len(res['avatars'])} avatars, "
        f"search={res['search_backend_status']}, "
        f"gate(pass={gate_res['passed']}, quar={gate_res['quarantined']}), "
        f"corr(avatar={corr['avatar_matches']}, linked={corr['linked_promotions']}, quarantined={corr['quarantined']}, conflicts={len(conflicts)})"
        + change_note,
        added_e,
        added_r,
        ev["sha256"],
        detail="\n".join([*(lines or ["no public profiles found in Wave-1/2 sweep"]), *changes]),
    )
    out["case_data"] = res
    out["diff"] = diff
    return out


async def collect(
    collector: str,
    target: str,
    graph: OsintGraph,
    session,
    *,
    kind: str = "user",
    platforms: list[str] | None = None,
    hints: str = "",
    variants: list[str] | None = None,
    max_results: int = 10,
    default_region: str = "",
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
    exif_fn=None,
    holehe_fn=None,
    render_js: bool = False,
) -> dict:
    """Dispatch an OSINT collector by name under OPSEC and hop-budget controls."""
    common = dict(opsec=opsec, scope=scope, max_hops=max_hops, root=root, case=case)
    if collector == "sweep":
        return await collect_sweep(target, graph, session, hints=hints, fetch_fn=fetch_fn, render_js=render_js, **common)
    if collector == "handle_variants":
        return await collect_handle_variants(target, graph, session, **common)
    if collector == "username_enum":
        return await collect_username_enum(target, graph, session, platforms=platforms, fetch_fn=fetch_fn, **common)
    if collector == "web_search":
        return await collect_web_search(target, graph, session, max_results=max_results, fetch_fn=fetch_fn, **common)
    if collector == "social_dork":
        return await collect_social_dork(
            target, graph, session, hints=hints, variants=variants, max_results=max_results, fetch_fn=fetch_fn, **common
        )
    if collector == "fetch_page":
        return await collect_fetch_page(target, graph, session, fetch_fn=fetch_fn, render_js=render_js, **common)
    if collector == "media_probe":
        return await collect_media_probe(target, graph, session, fetch_fn=fetch_fn, exif_fn=exif_fn, **common)
    if collector == "email_intel":
        return await collect_email_intel(target, graph, session, fetch_fn=fetch_fn, holehe_fn=holehe_fn, **common)
    if collector == "phone_intel":
        return await collect_phone_intel(
            target, graph, session, default_region=default_region or None, fetch_fn=fetch_fn, **common
        )
    if collector == "shodan":
        return await collect_shodan(target, graph, session, fetch_fn=fetch_fn, **common)
    if collector == "breach_check":
        return await collect_breach_check(target, graph, session, fetch_fn=fetch_fn, **common)
    if collector == "crtsh":
        return await collect_crtsh(target, graph, session, fetch_fn=fetch_fn, **common)
    if collector in ("wayback", "archive"):
        return await collect_wayback(target, graph, session, fetch_fn=fetch_fn, **common)
    if collector == "github":
        return await collect_github(target, graph, session, kind=kind, fetch_fn=fetch_fn, **common)
    if collector == "gitlab":
        return await collect_gitlab(target, graph, session, fetch_fn=fetch_fn, **common)
    if collector == "pgp":
        return await collect_pgp(target, graph, session, fetch_fn=fetch_fn, **common)
    if collector == "git_local":
        return collect_git_local(target, graph, **common)
    if collector == "gravatar":
        return await collect_gravatar(target, graph, session, fetch_fn=fetch_fn, **common)
    if collector == "rdap":
        return await collect_rdap(target, graph, session, fetch_fn=fetch_fn, **common)
    if collector == "dns":
        return await collect_dns(target, graph, session, fetch_fn=fetch_fn, **common)
    if collector == "http_trackers":
        return await collect_http_trackers(target, graph, session, fetch_fn=fetch_fn, **common)
    return _fail(f"unknown collector: {collector!r}")


from osint_recon.filters import BIO_AGGREGATOR_HOSTS as _AUTO_PIVOT_BIO_HOSTS
from osint_recon.filters import RESERVED_ROUTE_HANDLES as _AUTO_PIVOT_RESERVED


_AUTO_PIVOT_SOCIAL_PLATFORMS = frozenset({"instagram", "threads", "telegram", "tiktok", "x", "github"})


def select_auto_pivots(
    graph: OsintGraph,
    seed_handles: set[str],
    already_fetched_urls: set[str],
    limit: int = 6,
) -> list[dict[str, str]]:
    """Select up to `limit` highest-signal explicit brief social profiles, bio-card URLs, and @handles."""
    if limit <= 0:
        return []
    seeds_low = {h.strip().lstrip("@").lower() for h in seed_handles if h and h.strip()}
    fetched_low = {u.strip().rstrip("/").lower() for u in already_fetched_urls if u and u.strip()}
    with contextlib.suppress(Exception):
        for (ev_url,) in graph.conn.execute(
            "SELECT url FROM evidence WHERE url IS NOT NULL AND url != '' AND source_family IN ('web_page', 'wave2_fetch')"
        ):
            fetched_low.add(str(ev_url).strip().rstrip("/").lower())

    ents = graph.list_entities(limit=2000)
    rels = graph.list_relations(limit=4000)
    noise_handles: set[str] = set()
    for e in ents:
        if e.get("noise_reason"):
            noise_handles.add(str(e.get("value") or "").strip().lstrip("@").lower())

    social_cands: list[dict[str, str]] = []
    url_cands: list[dict[str, str]] = []
    seen_urls: set[str] = set()
    for e in ents:
        if e.get("noise_reason"):
            continue
        attrs = e.get("attrs") or {}
        if e.get("kind") == "profile":
            pv = str(e.get("value") or "").strip().lower()
            plat = pv.split(":", 1)[0] if ":" in pv else ""
            hdl = pv.split(":", 1)[1].lstrip("@") if ":" in pv else ""
            pu = str(attrs.get("url") or "").strip()
            pnorm = pu.rstrip("/").lower()
            if (
                plat in _AUTO_PIVOT_SOCIAL_PLATFORMS
                and pu.startswith(("http://", "https://"))
                and pnorm not in fetched_low
                and pnorm not in seen_urls
                and (attrs.get("source") == "operator_brief" or hdl in seeds_low)
            ):
                seen_urls.add(pnorm)
                social_cands.append({"kind": "url", "value": pu, "reason": f"brief_social:{plat}"})
        raw_urls: list[str] = []
        for k in ("url", "outbound_links", "bio_links", "links"):
            v = attrs.get(k)
            if isinstance(v, str):
                raw_urls.append(v)
            elif isinstance(v, list):
                raw_urls.extend(str(x) for x in v if isinstance(x, str))
        for raw_u in raw_urls:
            u = raw_u.strip()
            norm = u.rstrip("/").lower()
            if not u.startswith(("http://", "https://")) or norm in fetched_low or norm in seen_urls:
                continue
            host = (urlsplit(u).hostname or "").lower().removeprefix("www.")
            if any(host == bh or host.endswith(f".{bh}") for bh in _AUTO_PIVOT_BIO_HOSTS):
                seen_urls.add(norm)
                url_cands.append({"kind": "url", "value": u, "reason": f"bio_aggregator:{host}"})

    handle_cands: list[dict[str, str]] = []
    seen_handles: set[str] = set()
    for r in rels:
        if r.get("rel_type") not in ("mentions_handle", "related_handle"):
            continue
        val = str(r.get("dst_value") or "").strip().lstrip("@").lower()
        if (
            len(val) < 3
            or val in seeds_low
            or val in _AUTO_PIVOT_RESERVED
            or val in noise_handles
            or val in seen_handles
        ):
            continue
        seen_handles.add(val)
        handle_cands.append({"kind": "handle", "value": val, "reason": f"rel:{r['rel_type']}"})

    for e in ents:
        if e.get("noise_reason"):
            continue
        attrs = e.get("attrs") or {}
        for tag in attrs.get("tags") or []:
            val = str(tag).strip().lstrip("@").lower()
            if (
                len(val) < 3
                or val in seeds_low
                or val in _AUTO_PIVOT_RESERVED
                or val in noise_handles
                or val in seen_handles
            ):
                continue
            seen_handles.add(val)
            handle_cands.append({"kind": "handle", "value": val, "reason": "profile_tag"})

    return (social_cands + url_cands + handle_cands)[:limit]


def _social_fallback_urls(url: str) -> list[str]:
    """Return public metadata fallback URLs for Instagram/Threads/Telegram profile URLs."""
    sp = urlsplit(url.strip())
    host = (sp.hostname or "").lower().removeprefix("www.")
    seg = (sp.path or "/").strip("/").split("/", 1)[0].lstrip("@")
    if not seg or seg.lower() in _AUTO_PIVOT_RESERVED:
        return []
    if host == "instagram.com":
        return [
            f"https://www.instagram.com/{seg}/embed/",
            f"https://www.instagram.com/{seg}/channel/",
        ]
    if host in ("threads.net", "threads.com"):
        return [f"https://www.threads.net/@{seg}/embed"]
    if host == "t.me":
        return [f"https://t.me/s/{seg}"]
    return []


async def run_auto_pivots(
    graph: OsintGraph,
    candidates: list[dict[str, str]],
    opsec: str,
    render_js: bool = False,
    *,
    session: Any = None,
    scope: str = "",
    max_hops: int = 2,
    case: str | None = None,
    fetch_fn=None,
) -> list[str]:
    """Execute a single bounded pass (max 6 items) over selected URL/handle auto-pivot candidates."""
    summaries: list[str] = []
    case_name = case or graph.case
    seed_val = (graph.get_meta("target") or "").strip().lstrip("@").lower()
    seed_id, _ = graph.add_entity("username", seed_val, hop=0) if seed_val else (None, False)

    for item in candidates[:6]:
        kind = str(item.get("kind") or "").strip().lower()
        val = str(item.get("value") or "").strip()
        if not val:
            continue
        if kind == "url":
            res = await collect_fetch_page(
                val, graph, session, opsec=opsec, scope=scope, max_hops=max_hops,
                case=case_name, render_js=render_js, fetch_fn=fetch_fn,
            )
            summaries.append(f"url({val}): {res.get('summary', '')}")
            smeta = res.get("social_meta") or {}
            host = (urlsplit(val).hostname or "").lower().removeprefix("www.")
            need_fb = (host == "t.me") or (
                host in ("instagram.com", "threads.net", "threads.com")
                and (not smeta.get("display_name") or not smeta.get("outbound_links"))
            )
            if need_fb:
                for fb_url in _social_fallback_urls(val):
                    if fb_url.rstrip("/").lower() == val.rstrip("/").lower():
                        continue
                    fb_res = await collect_fetch_page(
                        fb_url, graph, session, opsec=opsec, scope=scope, max_hops=max_hops,
                        case=case_name, render_js=render_js, fetch_fn=fetch_fn,
                    )
                    summaries.append(f"url_fb({fb_url}): {fb_res.get('summary', '')}")
        elif kind == "handle":
            hdl = val.lstrip("@").lower()
            h_id, _ = graph.add_entity("username", hdl, hop=1)
            if seed_id and h_id != seed_id:
                ev = save_evidence(f"auto_pivot handle {hdl}", source_family="auto_pivot", tier="secondary", url=f"pivot://{hdl}", ext="txt", root=graph.root, case=case_name)
                graph.add_relation(seed_id, h_id, "related_handle", evidence_meta=ev, summary=f"Auto-pivot handle @{hdl}")
            p_enum = await collect(
                "username_enum", hdl, graph, session, opsec=opsec, scope=scope, max_hops=max_hops,
                case=case_name, fetch_fn=fetch_fn,
            )
            p_dork = await collect(
                "social_dork", f'"{hdl}"', graph, session, opsec=opsec, scope=scope, max_hops=max_hops,
                case=case_name, fetch_fn=fetch_fn,
            )
            summaries.append(f"handle({hdl}): {p_enum.get('summary', '')}; {p_dork.get('summary', '')}")
    return summaries
