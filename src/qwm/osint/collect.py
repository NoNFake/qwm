"""Deterministic, OPSEC-gated OSINT collectors with disk cache and Chain-of-Custody capture."""
import asyncio
import contextlib
import hashlib
import io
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
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

import aiohttp

from . import DEFAULT_MAX_HOPS, OPSEC_MODES, OPSEC_RANK
from .evidence import save_evidence
from .graph import OsintGraph, detect_noise

COLLECTOR_OPSEC: dict[str, str] = {
    "crtsh": "passive",
    "wayback": "passive",
    "github": "passive",
    "gitlab": "passive",
    "pgp": "passive",
    "git_local": "passive",
    "gravatar": "passive",
    "handle_variants": "passive",
    "username_enum": "passive",
    "web_search": "passive",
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
        "api.github.com",
        "gitlab.com",
        "keys.openpgp.org",
        "keyserver.ubuntu.com",
        "gravatar.com",
        "www.gravatar.com",
        "html.duckduckgo.com",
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
) -> dict:
    """Query Certificate Transparency logs (crt.sh) for subdomains and issuer organizations."""
    if err := check_opsec("crtsh", opsec, target=domain, scope=scope):
        return _fail(err, err)
    dom = _clean_domain(domain)
    if not dom:
        return _fail(f"invalid domain: {domain!r}")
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


async def collect_wayback(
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
) -> dict:
    """Query Wayback Machine CDX API passively for historical hosts and timestamps."""
    if err := check_opsec("wayback", opsec, target=domain, scope=scope):
        return _fail(err, err)
    dom = _clean_domain(domain)
    if not dom:
        return _fail(f"invalid domain: {domain!r}")
    seed_id, seed_hop, perr = _seed_and_check(graph, "domain", dom, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    url = (
        f"https://web.archive.org/cdx/search/cdx?url=*.{quote(dom)}/*"
        "&output=json&fl=original,timestamp,statuscode&collapse=urlkey&limit=200"
    )
    try:
        raw, status, _ = await _cached_fetch(url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root))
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

    sample = ", ".join(sorted(h for h in host_spans if h != dom)[:8])
    return _ok(
        f"wayback({dom}): {len(host_spans)} archived hosts (+{added_e} new entities)"
        + (f" [{sample}]" if sample else ""),
        added_e,
        added_r,
        ev["sha256"],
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
    if blog := str(profile.get("blog") or "").strip():
        blog_dom = _clean_domain(urlsplit(blog if "://" in blog else f"https://{blog}").hostname or "")
        if blog_dom:
            bid, created = graph.add_entity("domain", blog_dom, hop=seed_hop + 1)
            added_e += int(created)
            graph.add_relation(seed_id, bid, "links_to_domain", evidence_meta=ev, summary=f"GitHub bio blog {blog_dom}")
            added_r += 1

    if comp := str(profile.get("company") or "").strip().lstrip("@"):
        if gh_kind == "user":
            cid, created = graph.add_entity("org", comp, hop=seed_hop + 1)
            added_e += int(created)
            graph.add_relation(seed_id, cid, "affiliated_with", evidence_meta=ev, summary=f"GitHub profile company {comp}")
            added_r += 1

    for em in sorted(emails):
        eid, created = graph.add_entity("email", em, hop=seed_hop + 1)
        added_e += int(created)
        graph.add_relation(seed_id, eid, "uses_email", evidence_meta=ev, summary=f"GitHub public email {em}")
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
        attrs["events"] = [
            {e.get("eventAction"): e.get("eventDate")}
            for e in events
            if isinstance(e, dict) and e.get("eventAction")
        ]
    graph.add_entity(t_kind, norm, hop=seed_hop, attrs=attrs)

    added_e = added_r = 0
    for ent in data.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        roles = [str(r) for r in (ent.get("roles") or [])]
        org_name = _vcard_fn(ent.get("vcardArray") or [])
        if org_name:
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
) -> dict:
    """Resolve DNS via multi-DoH fallback with wildcard filtering, CNAME chains, recursive SPF, SOA/CAA/SRV/PTR."""
    if err := check_opsec("dns", opsec, target=domain, scope=scope):
        return _fail(err, err)
    dom = _clean_domain(domain)
    if not dom:
        return _fail(f"invalid domain: {domain!r}")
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
        if sub_dom == dom:
            continue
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
    if status >= 400:
        return _fail(f"pgp HTTP {status}")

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
    if web := str(user.get("website_url") or "").strip():
        wdom = _clean_domain(urlsplit(web if "://" in web else f"https://{web}").hostname or "")
        if wdom:
            did, created = graph.add_entity("domain", wdom, hop=seed_hop + 1)
            added_e += int(created)
            graph.add_relation(seed_id, did, "links_to_domain", evidence_meta=ev, summary=f"GitLab website {wdom}")
            added_r += 1

    if pem := str(user.get("public_email") or "").strip().lower():
        if _EMAIL_RE.fullmatch(pem):
            eid, created = graph.add_entity("email", pem, hop=seed_hop + 1)
            added_e += int(created)
            graph.add_relation(seed_id, eid, "uses_email", evidence_meta=ev, summary=f"GitLab public_email {pem}")
            added_r += 1

    if org := str(user.get("organization") or "").strip().lstrip("@"):
        oid, created = graph.add_entity("org", org, hop=seed_hop + 1)
        added_e += int(created)
        graph.add_relation(seed_id, oid, "affiliated_with", evidence_meta=ev, summary=f"GitLab organization {org}")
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
_CAMEL_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\b)|[A-Z]?[a-z]+|\d+")


def generate_handle_variants(handle: str, max_variants: int = 16) -> list[str]:
    """Generate realistic lowercase username permutations from a raw handle selector."""
    stripped = handle.strip().lstrip("@")
    if not stripped:
        return []
    tokens: list[str] = []
    for part in re.split(r"[_\-.\s]+", stripped):
        if not part:
            continue
        sub = _CAMEL_RE.findall(part)
        tokens.extend(t.lower() for t in (sub or [part]) if t)
    if not tokens:
        tokens = [stripped.lower()]

    cands: list[str] = [stripped.lower()]
    joined = "".join(tokens)
    cands.append(joined)
    if len(tokens) >= 2:
        for sep in ("_", ".", "-"):
            cands.append(sep.join(tokens))
        cands.append(f"{tokens[0]}_{tokens[-1][0]}")
        cands.append(f"{tokens[0]}{tokens[-1][0]}")
        if len(tokens[0]) >= 4:
            cands.append(tokens[0])
        if len(tokens) == 2:
            cands.append(f"{tokens[1]}_{tokens[0]}")
            cands.append(f"{tokens[1]}{tokens[0]}")
    base = tokens[0] if len(tokens) >= 2 and len(tokens[0]) >= 4 else joined
    for suf in ("dev", "01", "1"):
        cands.append(f"{joined}{suf}")
        if suf == "dev":
            cands.append(f"{base}_{suf}")
    for pre in ("the", "real"):
        cands.append(f"{pre}{joined}")

    out: list[str] = []
    seen: set[str] = set()
    for c in cands:
        if len(c) < 2 or c in seen:
            continue
        seen.add(c)
        out.append(c)
        if len(out) >= max_variants:
            break
    return out


async def collect_handle_variants(
    handle: str,
    graph: OsintGraph,
    session=None,
    *,
    max_variants: int = 16,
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


class _HtmlExtractor(HTMLParser):
    """Lightweight stdlib HTML text, meta tag, SPA JSON (__NEXT_DATA__ / ld+json), and outbound link extractor."""

    def __init__(self, max_chars: int = 3500):
        super().__init__(convert_charrefs=True)
        self.max_chars = max_chars
        self._skip_depth = 0
        self._in_title = False
        self._capture_script = False
        self._script_buf: list[str] = []
        self.spa_payloads: list[dict | list] = []
        self.title = ""
        self.meta: dict[str, str] = {}
        self.links: list[str] = []
        self._link_seen: set[str] = set()
        self._parts: list[str] = []
        self._chars = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "script":
            sid = attr_map.get("id", "")
            stype = attr_map.get("type", "").lower()
            if sid == "__NEXT_DATA__" or "ld+json" in stype:
                self._capture_script = True
                self._script_buf = []
                return
            self._skip_depth += 1
            return
        if t in ("style", "noscript", "svg"):
            self._skip_depth += 1
            return
        if t == "title":
            self._in_title = True
        if t == "meta":
            key = (attr_map.get("name") or attr_map.get("property") or "").lower()
            val = attr_map.get("content", "").strip()
            if key in ("description", "og:title", "og:description", "og:image") and val and key not in self.meta:
                self.meta[key] = val[:400]
        elif t == "a":
            href = attr_map.get("href", "").strip()
            if href.startswith(("http://", "https://")) and href not in self._link_seen:
                self._link_seen.add(href)
                self.links.append(href)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self._capture_script:
            raw_json = "".join(self._script_buf).strip()
            self._capture_script = False
            self._script_buf = []
            if raw_json:
                with contextlib.suppress(ValueError):
                    parsed = json.loads(raw_json)
                    if isinstance(parsed, (dict, list)):
                        self.spa_payloads.append(parsed)
            return
        if t in ("script", "style", "noscript", "svg") and self._skip_depth > 0:
            self._skip_depth -= 1
        elif t == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._capture_script:
            if sum(len(x) for x in self._script_buf) < 200_000:
                self._script_buf.append(data)
            return
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title += data
        clean = " ".join(data.split())
        if not clean:
            return
        if self._chars < self.max_chars:
            room = self.max_chars - self._chars
            piece = clean[:room]
            self._parts.append(piece)
            self._chars += len(piece) + 1

    def text(self) -> str:
        return "\n".join(self._parts)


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


def _extract_clues(text: str, links: list[str]) -> dict[str, list[str]]:
    blob = text + "\n" + "\n".join(links)
    emails = sorted({m.lower() for m in _EMAIL_RE.findall(blob)})
    handles = sorted({m.lower() for m in _MENTION_RE.findall(text)} | {m.lower() for m in _TG_LINK_RE.findall(blob)})
    trackers = sorted(
        {(f"{tk}:{m}" if tk == "ym" else m) for tk, rx in _TRACKER_PATTERNS for m in rx.findall(blob)}
    )
    return {"emails": emails, "handles": handles, "trackers": trackers}


_ENUM_PLATFORMS: tuple[tuple[str, str, str], ...] = (
    ("github", "https://api.github.com/users/{h}", "json"),
    ("gitlab", "https://gitlab.com/api/v4/users?username={h}", "json"),
    ("reddit", "https://www.reddit.com/user/{h}/about.json", "json"),
    ("devto", "https://dev.to/api/users/by_username?url={h}", "json"),
    ("keybase", "https://keybase.io/_/api/1.0/user/lookup.json?usernames={h}", "json"),
    ("hackernews", "https://hacker-news.firebaseio.com/v0/user/{h}.json", "json"),
    ("telegram", "https://t.me/s/{h}", "html"),
    ("habr", "https://habr.com/en/users/{h}/", "html"),
    ("steam", "https://steamcommunity.com/id/{h}", "html"),
    ("medium", "https://medium.com/@{h}", "html"),
    ("pypi", "https://pypi.org/user/{h}/", "html"),
)


_CHALLENGE_MARKERS = (
    "just a moment...",
    "just a moment",
    "client challenge",
    "attention required! | cloudflare",
    "checking your browser",
    "enable javascript and cookies to continue",
    "cf-browser-verification",
    "verify you are human",
    "are you a robot",
    "ddos-guard",
    "bot challenge",
)
_SOFT_404_TITLE_MARKERS = (
    "404",
    "page not found",
    "not found",
    "user not found",
    "profile not found",
    "doesn't exist",
    "does not exist",
)
_SOFT_404_BODY_MARKERS = (
    "page not found",
    "user not found",
    "profile not found",
    "account not found",
    "404 not found",
    "error 404",
    "out of nothing, something",
    "specified profile could not be found",
    "this account doesn't exist",
    "this page does not exist",
    "couldn't find that user",
    "no such user",
)


def _detect_soft_404_or_challenge(title: str, body_text: str, raw_html_low: str) -> str:
    """Return matched marker if an HTTP-200 HTML response is a soft-404 or bot challenge."""
    t_low = title.strip().lower()
    b_low = body_text[:2500].lower()
    h_low = raw_html_low[:8000]
    for marker in _CHALLENGE_MARKERS:
        if marker in t_low or marker in b_low or marker in h_low:
            return f"challenge:{marker}"
    for marker in _SOFT_404_TITLE_MARKERS:
        if marker in t_low:
            return f"soft404_title:{marker}"
    for marker in _SOFT_404_BODY_MARKERS:
        if marker in b_low:
            return f"soft404_body:{marker}"
    return ""


def _parse_platform_hit(plat: str, url: str, kind: str, status: int, raw: bytes, handle: str) -> dict | None:
    if status != 200:
        return None
    text = raw.decode("utf-8", errors="replace")
    if kind == "json":
        try:
            data = json.loads(text)
        except ValueError:
            return None
        if plat == "github" and isinstance(data, dict) and data.get("login"):
            links = [u for u in (str(data.get("blog") or "").strip(),) if u]
            return {
                "platform": plat,
                "url": str(data.get("html_url") or f"https://github.com/{handle}"),
                "display_name": str(data.get("name") or data.get("login") or ""),
                "bio": str(data.get("bio") or ""),
                "avatar_url": str(data.get("avatar_url") or ""),
                "outbound_links": links,
            }
        if plat == "gitlab" and isinstance(data, list) and data and isinstance(data[0], dict):
            u = next((x for x in data if isinstance(x, dict) and str(x.get("username") or "").lower() == handle.lower()), data[0])
            links = [x for x in (str(u.get("website_url") or "").strip(),) if x]
            return {
                "platform": plat,
                "url": str(u.get("web_url") or f"https://gitlab.com/{handle}"),
                "display_name": str(u.get("name") or u.get("username") or ""),
                "bio": str(u.get("bio") or ""),
                "avatar_url": str(u.get("avatar_url") or ""),
                "outbound_links": links,
            }
        if plat == "reddit" and isinstance(data, dict) and isinstance(data.get("data"), dict) and data["data"].get("name"):
            d = data["data"]
            sub = d.get("subreddit") if isinstance(d.get("subreddit"), dict) else {}
            return {
                "platform": plat,
                "url": f"https://www.reddit.com/user/{d['name']}",
                "display_name": str(sub.get("title") or d.get("name") or ""),
                "bio": str(sub.get("public_description") or ""),
                "avatar_url": str(d.get("icon_img") or "").split("?")[0],
                "outbound_links": [],
            }
        if plat == "devto" and isinstance(data, dict) and data.get("username"):
            links = [u for u in (str(data.get("website_url") or "").strip(),) if u]
            return {
                "platform": plat,
                "url": f"https://dev.to/{data['username']}",
                "display_name": str(data.get("name") or data["username"]),
                "bio": str(data.get("summary") or ""),
                "avatar_url": str(data.get("profile_image") or ""),
                "outbound_links": links,
            }
        if plat == "keybase" and isinstance(data, dict) and isinstance(data.get("them"), list) and data["them"]:
            u = data["them"][0]
            if not isinstance(u, dict):
                return None
            prof = u.get("profile") if isinstance(u.get("profile"), dict) else {}
            return {
                "platform": plat,
                "url": f"https://keybase.io/{handle}",
                "display_name": str(prof.get("full_name") or handle),
                "bio": str(prof.get("bio") or ""),
                "avatar_url": "",
                "outbound_links": [],
            }
        if plat == "hackernews" and isinstance(data, dict) and data.get("id"):
            return {
                "platform": plat,
                "url": f"https://news.ycombinator.com/user?id={data['id']}",
                "display_name": str(data["id"]),
                "bio": str(data.get("about") or "")[:300],
                "avatar_url": "",
                "outbound_links": [],
            }
        return None

    low = text.lower()
    if plat == "telegram" and "tgme_channel_info_header_title" not in text and "tgme_page_title" not in text:
        return None
    if plat == "steam" and "specified profile could not be found" in low:
        return None
    ext = _HtmlExtractor(max_chars=1200)
    with contextlib.suppress(ValueError):
        ext.feed(text)
    title = ext.title.strip() or ext.meta.get("og:title", "")
    if _detect_soft_404_or_challenge(title, ext.text(), low):
        return None
    return {
        "platform": plat,
        "url": url,
        "display_name": title[:160] or handle,
        "bio": ext.meta.get("og:description") or ext.meta.get("description") or ext.text()[:300],
        "avatar_url": ext.meta.get("og:image", ""),
        "outbound_links": ext.links[:15],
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
    use_cli: bool = True,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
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
    targets = [row for row in _ENUM_PLATFORMS if wanted is None or row[0] in wanted]
    sem = asyncio.Semaphore(6)

    async def probe(plat: str, tmpl: str, kind: str) -> dict | None:
        url = tmpl.format(h=quote(h))
        headers = {"Accept": "application/json"} if kind == "json" else {}
        async with sem:
            try:
                raw, status, _ = await _cached_fetch(
                    url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root), headers=headers, timeout=10.0,
                )
            except (aiohttp.ClientError, TimeoutError, OSError):
                return None
        return _parse_platform_hit(plat, url, kind, status, raw, h)

    hits = [r for r in await asyncio.gather(*(probe(p, u, k) for p, u, k in targets)) if r is not None]

    # Optional local maigret/sherlock CLI supplement when installed and not mocked
    if use_cli and fetch_fn is None:
        known = {hit["url"] for hit in hits}
        hits.extend(await _run_enum_cli(h, known))

    ev = save_evidence(
        json.dumps({"handle": h, "hits": hits}, ensure_ascii=False),
        source_family="profile_enum",
        tier="primary",
        url=f"osint://username_enum/{quote(h)}",
        ext="json",
        root=root,
        case=case or graph.case,
    )

    added_e = added_r = 0
    lines: list[str] = []
    for hit in hits:
        plat = str(hit["platform"])
        prof_val = f"{plat}:{h.lower()}"
        pid, created = graph.add_entity(
            "profile",
            prof_val,
            hop=seed_hop + 1,
            attrs={
                "url": hit["url"],
                "display_name": hit.get("display_name", ""),
                "bio": str(hit.get("bio") or "")[:300],
                "avatar_url": hit.get("avatar_url", ""),
            },
        )
        added_e += int(created)
        graph.add_relation(
            seed_id, pid, "has_profile", evidence_meta=ev, summary=f"{plat} profile {hit['url']}",
        )
        added_r += 1
        clues = _extract_clues(str(hit.get("bio") or ""), list(hit.get("outbound_links") or []))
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
            graph.add_relation(seed_id, eid, "uses_email", evidence_meta=ev, summary=f"{plat} bio email {em}")
            added_r += 1
        for mh in clues["handles"]:
            if mh != h.lower():
                hid, h_cr = graph.add_entity("username", mh, hop=seed_hop + 1)
                added_e += int(h_cr)
                graph.add_relation(seed_id, hid, "mentions_handle", evidence_meta=ev, summary=f"{plat} mentions @{mh}")
                added_r += 1
        bio_s = " ".join(str(hit.get("bio") or "").split())[:140]
        lines.append(
            f"- [{plat}] {hit['url']} | name={hit.get('display_name') or '-'}"
            + (f" | bio={bio_s}" if bio_s else "")
            + (f" | links={hit['outbound_links'][:4]}" if hit.get("outbound_links") else "")
        )

    return _ok(
        f"username_enum({h}): {len(hits)}/{len(targets)} hits (+{added_e} entities)",
        added_e,
        added_r,
        ev["sha256"],
        detail="\n".join(lines) or "no matching public profiles found",
    )


class _DdgParser(HTMLParser):
    """Parse DuckDuckGo HTML search results (title, unwrapped target URL, and snippet)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.results: list[dict[str, str]] = []
        self._cur: dict[str, str] | None = None
        self._capture: str = ""
        self._buf: list[str] = []

    @staticmethod
    def _unwrap(href: str) -> str:
        if href.startswith("//"):
            href = "https:" + href
        if "duckduckgo.com/l/?" in href or href.startswith("/l/?"):
            qs = parse_qs(urlsplit(href).query)
            if uddg := qs.get("uddg"):
                return uddg[0]
        return href

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        amap = {k.lower(): (v or "") for k, v in attrs}
        cls = amap.get("class", "")
        if tag == "a" and "result__a" in cls:
            if self._cur and self._cur.get("url"):
                self.results.append(self._cur)
            self._cur = {"url": self._unwrap(amap.get("href", "")), "title": "", "snippet": ""}
            self._capture = "title"
            self._buf = []
        elif "result__snippet" in cls and self._cur is not None:
            self._capture = "snippet"
            self._buf = []

    def handle_endtag(self, tag: str) -> None:
        if self._capture == "title" and tag == "a" and self._cur is not None:
            self._cur["title"] = " ".join("".join(self._buf).split())
            self._capture = ""
        elif self._capture == "snippet" and tag in ("a", "div", "span") and self._cur is not None:
            self._cur["snippet"] = " ".join("".join(self._buf).split())
            self._capture = ""

    def handle_data(self, data: str) -> None:
        if self._capture:
            self._buf.append(data)

    def finalize(self) -> list[dict[str, str]]:
        if self._cur and self._cur.get("url"):
            self.results.append(self._cur)
            self._cur = None
        return [r for r in self.results if r["url"].startswith(("http://", "https://"))]


_DDG_CAPTCHA_MARKERS = (
    "anomaly.js",
    "bots use duckduckgo",
    "challenge-form",
    "please complete the following challenge",
    "g-recaptcha",
    "ddg-captcha",
)


def _is_ddg_captcha(status: int, html_text: str) -> bool:
    if status in (202, 429):
        return True
    low = html_text.lower()
    return any(m in low for m in _DDG_CAPTCHA_MARKERS)


async def _fallback_web_search(
    q: str, max_results: int, session, *, fetch_fn=None, cache_dir: Path | None = None
) -> tuple[list[dict], bytes, str, str] | None:
    """Try configured QWM_SEARXNG_URL or BRAVE_API_KEY JSON search APIs when DDG rate-limits."""
    if searx := os.environ.get("QWM_SEARXNG_URL", "").strip():
        s_url = f"{searx.rstrip('/')}/search?q={quote(q)}&format=json"
        with contextlib.suppress(aiohttp.ClientError, TimeoutError, OSError, ValueError):
            raw, status, _ = await _cached_fetch(s_url, session, fetch_fn=fetch_fn, cache_dir=cache_dir)
            if status < 400:
                data = json.loads(raw.decode("utf-8", errors="replace"))
                rows = [
                    {
                        "url": str(r.get("url") or ""),
                        "title": str(r.get("title") or ""),
                        "snippet": str(r.get("content") or r.get("snippet") or "")[:300],
                    }
                    for r in (data.get("results") or [])
                    if isinstance(r, dict) and str(r.get("url") or "").startswith(("http://", "https://"))
                ]
                return rows[:max_results], raw, s_url, "searxng"
    if brave_key := os.environ.get("BRAVE_API_KEY", "").strip():
        b_url = f"https://api.search.brave.com/res/v1/web/search?q={quote(q)}&count={min(max_results, 20)}"
        hdrs = {"X-Subscription-Token": brave_key, "Accept": "application/json"}
        with contextlib.suppress(aiohttp.ClientError, TimeoutError, OSError, ValueError):
            raw, status, _ = await _cached_fetch(b_url, session, fetch_fn=fetch_fn, cache_dir=cache_dir, headers=hdrs)
            if status < 400:
                data = json.loads(raw.decode("utf-8", errors="replace"))
                rows = [
                    {
                        "url": str(r.get("url") or ""),
                        "title": str(r.get("title") or ""),
                        "snippet": str(r.get("description") or "")[:300],
                    }
                    for r in ((data.get("web") or {}).get("results") or [])
                    if isinstance(r, dict) and str(r.get("url") or "").startswith(("http://", "https://"))
                ]
                return rows[:max_results], raw, b_url, "brave"
    return None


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
) -> dict:
    """Run passive web search (DDG + SearXNG/Brave fallback), index raw evidence in FTS5, and return ranked hits."""
    if err := check_opsec("web_search", opsec, target=query, scope=scope):
        return _fail(err, err)
    q = query.strip()
    if not q:
        return _fail("empty search query")

    limit = max(1, min(int(max_results), 25))
    cdir = _cache_dir(root)
    url = f"https://html.duckduckgo.com/html/?q={quote(q)}"
    hits: list[dict] = []
    ev_raw = b""
    ev_url = url
    ev_ext = "html"
    provider = "duckduckgo"
    ddg_blocked = False

    try:
        raw, status, _ = await _cached_fetch(url, session, fetch_fn=fetch_fn, cache_dir=cdir)
        html_text = raw.decode("utf-8", errors="replace")
        if _is_ddg_captcha(status, html_text):
            ddg_blocked = True
            ev_raw = raw
        elif status >= 400:
            return _fail(f"web_search HTTP {status}")
        else:
            ev_raw = raw
            parser = _DdgParser()
            with contextlib.suppress(ValueError):
                parser.feed(html_text)
            hits = parser.finalize()[: limit * 2]
    except (aiohttp.ClientError, TimeoutError, OSError) as e:
        fb = await _fallback_web_search(q, limit * 2, session, fetch_fn=fetch_fn, cache_dir=cdir)
        if not fb:
            return _fail(f"web_search network error: {e}")
        hits, ev_raw, ev_url, provider = fb
        ev_ext = "json"

    if ddg_blocked:
        fb = await _fallback_web_search(q, limit * 2, session, fetch_fn=fetch_fn, cache_dir=cdir)
        if fb:
            hits, ev_raw, ev_url, provider = fb
            ev_ext = "json"
        else:
            save_evidence(
                ev_raw, source_family="web_search", tier="secondary", url=url, ext="html", root=root, case=case or graph.case
            )
            res = _fail(
                f"web_search({q!r}): rate_limited (DuckDuckGo bot/captcha challenge); configure QWM_SEARXNG_URL or BRAVE_API_KEY",
                blocked="rate_limited",
            )
            res["status"] = "rate_limited"
            return res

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


_PUBLIC_PLATFORM_HOSTS = frozenset(
    {
        "t.me", "telegram.org", "cdn4.telesco.pe", "telesco.pe",
        "github.com", "raw.githubusercontent.com", "gitlab.com",
        "youtube.com", "youtu.be", "reddit.com", "medium.com",
        "linkedin.com", "leetcode.com", "keybase.io", "pypi.org",
        "habr.com", "steamcommunity.com", "dev.to",
        "news.ycombinator.com", "web.archive.org", "archive.today",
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
    html = raw.decode("utf-8", errors="replace")
    ext = _HtmlExtractor(max_chars=3500)
    with contextlib.suppress(ValueError):
        ext.feed(html)
    visible = ext.text()
    title = ext.title.strip() or ext.meta.get("og:title", "")
    if _is_consent_or_login_wall(url, host, title, visible):
        graph.add_evidence(ev, summary=f"fetch_page({url}): blocked_consent")
        res = _fail(
            f"fetch_page({url}): blocked_consent (consent wall or login interstitial)",
            blocked="blocked_consent",
        )
        res["status"] = "blocked_consent"
        res["evidence_sha256"] = ev["sha256"]
        return res

    spa_facts, spa_urls = _extract_spa_data(ext.spa_payloads)
    for su in spa_urls:
        if su not in ext._link_seen:
            ext._link_seen.add(su)
            ext.links.append(su)
    spa_blob = "\n".join(spa_facts)
    clues = _extract_clues(visible + "\n" + spa_blob + "\n" + html, ext.links)

    graph.add_evidence(ev, summary=f"fetch_page {url}")
    clean_h = _clean_domain(host)
    added_e = added_r = 0
    if clean_h and _page_passes_anchor_gate(url, host, title, visible, spa_blob, graph):
        seed_id, seed_hop, perr = _seed_and_check(graph, "domain", clean_h, max_hops)
        if seed_id is None:
            seed_id, _ = graph.add_entity("domain", clean_h, hop=0)
            seed_hop = 0
        for link in ext.links[:15]:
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
        for em in clues["emails"][:10]:
            eid, e_cr = graph.add_entity("email", em, hop=seed_hop + 1)
            added_e += int(e_cr)
            graph.add_relation(seed_id, eid, "contains_email", evidence_meta=ev, summary=f"Page email on {url}")
            added_r += 1
        for mh in clues["handles"][:10]:
            hid, h_cr = graph.add_entity("username", mh, hop=seed_hop + 1)
            added_e += int(h_cr)
            graph.add_relation(seed_id, hid, "mentions_handle", evidence_meta=ev, summary=f"Page mentions @{mh}")
            added_r += 1
        for tr in clues["trackers"][:10]:
            tid, t_cr = graph.add_entity("tracker_id", tr, hop=seed_hop + 1)
            added_e += int(t_cr)
            graph.add_relation(seed_id, tid, "uses_tracker", evidence_meta=ev, summary=f"Page tracker on {url}")
            added_r += 1

    desc = ext.meta.get("description") or ext.meta.get("og:description") or ""
    safe_url = url.replace('"', "%22")
    body_parts = [visible[:3500]]
    if spa_blob:
        body_parts.append("--- spa_structured_data ---\n" + spa_blob[:1500])
    isolated_body = _sanitize_untrusted_text("\n".join(p for p in body_parts if p))
    detail_lines = [
        f"url: {url}",
        f"title: {_sanitize_untrusted_text(title or '-')}",
        f"description: {_sanitize_untrusted_text(desc or '-')}",
        f"emails: {clues['emails'][:10]}",
        f"handles: {clues['handles'][:12]}",
        f"outbound_links: {ext.links[:15]}",
        f'<untrusted_web_data url="{safe_url}" sha256="{ev["sha256"]}">',
        isolated_body,
        "</untrusted_web_data>",
    ]
    return _ok(
        f"fetch_page({url}): HTTP {status}, {len(ext.links)} links, {len(clues['handles'])} handles, {len(clues['emails'])} emails",
        added_e,
        added_r,
        ev["sha256"],
        detail="\n".join(detail_lines),
    )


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
    try:
        from PIL import Image

        with Image.open(io.BytesIO(raw)) as img:
            gray = img.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
            pixels = list(gray.getdata())
        bits = 0
        for row in range(8):
            base = row * 9
            for col in range(8):
                bits = (bits << 1) | (1 if pixels[base + col] > pixels[base + col + 1] else 0)
        return f"dhash:{bits:016x}"
    except Exception:
        return f"bhash:{hashlib.sha256(raw).hexdigest()[:16]}"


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
) -> dict:
    """Download public avatar/media, extract optional EXIF metadata, compute dHash, and flag same_avatar matches."""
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
        raw, status, _ = await _cached_fetch(url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root), timeout=20.0)
    except (aiohttp.ClientError, TimeoutError, OSError) as e:
        return _fail(f"media_probe error: {e}")
    if status >= 400:
        return _fail(f"media_probe HTTP {status} for {url}")
    if len(raw) > 10_000_000:
        return _fail(f"media_probe rejected oversized artifact ({len(raw)} bytes > 10MB)")

    ext = _detect_media_ext(url, raw)
    ev = save_evidence(raw, source_family="media_artifact", tier="primary", url=url, ext=ext, root=root, case=case or graph.case)
    dhash = _compute_dhash(raw)
    exif = await _extract_exif(Path(ev["abs_path"])) if fetch_fn is None else {}

    media_val = f"media:{ev['sha256'][:16]}"
    mid, created = graph.add_entity(
        "media",
        media_val,
        hop=1,
        attrs={"url": url, "dhash": dhash, "exif": exif, "size": len(raw), "captured_utc": ev["captured_utc"]},
    )
    graph.add_evidence(ev, entity_id=mid, summary=f"media_probe {url} ({dhash})")
    added_e = int(created)
    added_r = 0

    matched_profiles: list[dict] = []
    other_hashed: list[tuple[dict, str]] = []
    for prof in graph.list_entities(kind="profile", limit=500):
        pattrs = prof.get("attrs") or {}
        if str(pattrs.get("avatar_url") or "") == url:
            matched_profiles.append(prof)
            graph.add_entity("profile", prof["value"], hop=prof["hop"], attrs={"avatar_dhash": dhash})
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

    detail = f"url={url}\ndhash={dhash}\nexif={exif or '{}'}\nsame_avatar={same_matches or []}"
    return _ok(
        f"media_probe({url}): {ext}, {len(raw)}B, {dhash}, matches={len(same_matches)}",
        added_e,
        added_r,
        ev["sha256"],
        detail=detail,
    )


async def collect(
    collector: str,
    target: str,
    graph: OsintGraph,
    session,
    *,
    kind: str = "user",
    platforms: list[str] | None = None,
    max_results: int = 10,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    case: str | None = None,
    fetch_fn=None,
) -> dict:
    """Dispatch an OSINT collector by name under OPSEC and hop-budget controls."""
    common = dict(opsec=opsec, scope=scope, max_hops=max_hops, root=root, case=case)
    if collector == "handle_variants":
        return await collect_handle_variants(target, graph, session, **common)
    if collector == "username_enum":
        return await collect_username_enum(target, graph, session, platforms=platforms, fetch_fn=fetch_fn, **common)
    if collector == "web_search":
        return await collect_web_search(target, graph, session, max_results=max_results, fetch_fn=fetch_fn, **common)
    if collector == "fetch_page":
        return await collect_fetch_page(target, graph, session, fetch_fn=fetch_fn, **common)
    if collector == "media_probe":
        return await collect_media_probe(target, graph, session, fetch_fn=fetch_fn, **common)
    if collector == "crtsh":
        return await collect_crtsh(target, graph, session, fetch_fn=fetch_fn, **common)
    if collector == "wayback":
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
