"""Deterministic, OPSEC-gated OSINT collectors with disk cache and Chain-of-Custody capture."""
import asyncio
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import time
from fnmatch import fnmatch
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

import aiohttp

from . import DEFAULT_MAX_HOPS, OPSEC_MODES, OPSEC_RANK
from .evidence import save_evidence
from .graph import OsintGraph

COLLECTOR_OPSEC: dict[str, str] = {
    "crtsh": "passive",
    "wayback": "passive",
    "github": "passive",
    "gitlab": "passive",
    "pgp": "passive",
    "git_local": "passive",
    "gravatar": "passive",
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
        "gravatar.com",
        "www.gravatar.com",
    }
)
SEMI_PASSIVE_PROVIDER_HOSTS = PASSIVE_PROVIDER_HOSTS | frozenset(
    {"rdap.org", "dns.google", "cloudflare-dns.com"}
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
        "added_entities": 0,
        "added_relations": 0,
        "evidence_sha256": "",
        "blocked": blocked or msg,
    }


def _ok(summary: str, added_entities: int, added_relations: int, sha256: str) -> dict:
    return {
        "ok": True,
        "summary": summary,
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

    ev = save_evidence(raw, source_family="ct_log", tier="primary", url=url, ext="json", root=root)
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

    ev = save_evidence(raw, source_family="web_archive", tier="primary", url=url, ext="json", root=root)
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
    fetch_fn=None,
) -> dict:
    """Query GitHub API passively for user/org profile, repos, commit emails, and UTC activity hours."""
    if err := check_opsec("github", opsec, target=query, scope=scope):
        return _fail(err, err)
    q = query.strip().lstrip("@")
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
    combined = json.dumps({"profile": profile, "repos": repos, "events": events}, ensure_ascii=False)
    ev = save_evidence(combined, source_family="code_host", tier="primary", url=prof_url, ext="json", root=root)

    hour_hist: dict[str, int] = {}
    emails: set[str] = set()
    if isinstance(profile.get("email"), str) and _EMAIL_RE.fullmatch(profile["email"].strip()):
        emails.add(profile["email"].strip().lower())

    for item in events if isinstance(events, list) else []:
        if not isinstance(item, dict):
            continue
        ts = str(item.get("created_at") or "")
        if m := _ISO_TZ_RE.search(ts):
            hour_hist[m.group(1)] = hour_hist.get(m.group(1), 0) + 1
        payload = item.get("payload") or {}
        for c in payload.get("commits") or []:
            if not isinstance(c, dict):
                continue
            em = str((c.get("author") or {}).get("email") or "").strip().lower()
            if _EMAIL_RE.fullmatch(em):
                emails.add(em)

    seed_attrs = {
        "name": profile.get("name") or "",
        "company": profile.get("company") or "",
        "location": profile.get("location") or "",
        "blog": profile.get("blog") or "",
        "hour_histogram": hour_hist,
    }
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

    return _ok(
        f"github({gh_kind}:{q}): {len(repo_names)} repos, {len(emails)} emails, active UTC hours={dict(sorted(hour_hist.items()))}",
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

    ev = save_evidence(raw, source_family="gravatar", tier="secondary", url=url, ext="json", root=root)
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

    ev = save_evidence(raw, source_family="rdap", tier="primary", url=url, ext="json", root=root)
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


async def collect_dns(
    domain: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    fetch_fn=None,
) -> dict:
    """Resolve A/AAAA/MX/NS/TXT/CNAME records via dns.google DoH and parse SPF/verification TXT records."""
    if err := check_opsec("dns", opsec, target=domain, scope=scope):
        return _fail(err, err)
    dom = _clean_domain(domain)
    if not dom:
        return _fail(f"invalid domain: {domain!r}")
    seed_id, seed_hop, perr = _seed_and_check(graph, "domain", dom, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    rtypes = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")
    bundles: dict[str, dict] = {}
    for rtype in rtypes:
        url = f"https://dns.google/resolve?name={quote(dom)}&type={rtype}"
        try:
            raw, status, _ = await _cached_fetch(url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root))
        except (aiohttp.ClientError, TimeoutError, OSError) as e:
            return _fail(f"dns network error on {rtype}: {e}")
        if status >= 400:
            continue
        with contextlib.suppress(ValueError):
            bundles[rtype] = json.loads(raw.decode("utf-8", errors="replace"))

    ev_url = f"https://dns.google/resolve?name={quote(dom)}"
    ev = save_evidence(
        json.dumps(bundles, ensure_ascii=False),
        source_family="dns_resolver",
        tier="primary",
        url=ev_url,
        ext="json",
        root=root,
    )

    added_e = added_r = 0
    spf_includes: list[str] = []
    txt_verifications: list[str] = []
    ips_seen: list[str] = []

    for rtype, payload in bundles.items():
        for ans in payload.get("Answer") or []:
            if not isinstance(ans, dict):
                continue
            val = str(ans.get("data") or "").strip().strip('"')
            if not val:
                continue
            if rtype in ("A", "AAAA"):
                with contextlib.suppress(ValueError):
                    ip_s = str(ipaddress.ip_address(val))
                    ips_seen.append(ip_s)
                    iid, created = graph.add_entity("ip", ip_s, hop=seed_hop + 1)
                    added_e += int(created)
                    graph.add_relation(
                        seed_id, iid, "resolves_to", attrs={"rtype": rtype}, evidence_meta=ev, summary=f"DNS {rtype} -> {ip_s}"
                    )
                    added_r += 1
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
            elif rtype == "TXT":
                if "v=spf1" in val.lower():
                    for inc in re.findall(r"\binclude:([A-Za-z0-9_.-]+)", val, flags=re.I):
                        inc_dom = _clean_domain(inc)
                        if inc_dom:
                            spf_includes.append(inc_dom)
                            sid2, created = graph.add_entity("domain", inc_dom, hop=seed_hop + 1)
                            added_e += int(created)
                            graph.add_relation(
                                seed_id,
                                sid2,
                                "spf_includes",
                                evidence_meta=ev,
                                summary=f"SPF include:{inc_dom}",
                            )
                            added_r += 1
                if any(
                    prefix in val
                    for prefix in (
                        "google-site-verification=",
                        "atlassian-domain-verification=",
                        "MS=",
                        "facebook-domain-verification=",
                        "apple-domain-verification=",
                    )
                ):
                    txt_verifications.append(val[:120])

    if spf_includes or txt_verifications:
        graph.add_entity(
            "domain",
            dom,
            hop=seed_hop,
            attrs={"spf_includes": sorted(set(spf_includes)), "txt_verifications": sorted(set(txt_verifications))},
        )

    return _ok(
        f"dns({dom}): IPs={ips_seen[:5]}, spf_includes={len(spf_includes)}, txt_verif={len(txt_verifications)}, +{added_e} entities",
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

    ev = save_evidence(raw, source_family="http_active", tier="primary", url=url, ext="html", root=root)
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


async def collect_pgp(
    query: str,
    graph: OsintGraph,
    session,
    *,
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    fetch_fn=None,
) -> dict:
    """Query keys.openpgp.org HKP machine-readable index for PGP keys and UID emails."""
    if err := check_opsec("pgp", opsec, target=query, scope=scope):
        return _fail(err, err)
    q = query.strip()
    if not q:
        return _fail("empty PGP query")
    seed_kind = "email" if _EMAIL_RE.fullmatch(q) else "username"
    seed_id, seed_hop, perr = _seed_and_check(graph, seed_kind, q, max_hops)
    if seed_id is None:
        return _fail(perr, perr)

    url = f"https://keys.openpgp.org/pks/lookup?op=index&options=mr&search={quote(q)}"
    try:
        raw, status, _ = await _cached_fetch(url, session, fetch_fn=fetch_fn, cache_dir=_cache_dir(root))
    except (aiohttp.ClientError, TimeoutError, OSError) as e:
        return _fail(f"pgp network error: {e}")
    if status == 404:
        return _ok(f"pgp({q}): no key found (404)", 0, 0, "")
    if status >= 400:
        return _fail(f"pgp HTTP {status}")

    ev = save_evidence(raw, source_family="pgp_keyserver", tier="primary", url=url, ext="txt", root=root)
    text = raw.decode("utf-8", errors="replace")

    keys: list[str] = []
    emails: set[str] = set()
    cur_key_id: int | None = None
    added_e = added_r = 0

    for line in text.splitlines():
        parts = line.split(":")
        tag = parts[0].strip().lower()
        if tag == "pub" and len(parts) >= 2 and parts[1].strip():
            keyid = parts[1].strip().upper()
            flags = parts[6].strip().lower() if len(parts) > 6 else ""
            keys.append(keyid)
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
            for em in _EMAIL_RE.findall(uid_text):
                em_low = em.lower()
                emails.add(em_low)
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
                if seed_kind == "username":
                    graph.add_relation(
                        seed_id,
                        eid,
                        "uses_email",
                        evidence_meta=ev,
                        summary=f"OpenPGP UID email {em_low}",
                    )
                    added_r += 1

    return _ok(
        f"pgp({q}): {len(keys)} key(s), {len(emails)} UID email(s) (+{added_e} entities)",
        added_e,
        added_r,
        ev["sha256"],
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
    fetch_fn=None,
) -> dict:
    """Query GitLab public REST API v4 passively for user profile, org, email, domain, and repos."""
    if err := check_opsec("gitlab", opsec, target=query, scope=scope):
        return _fail(err, err)
    q = query.strip().lstrip("@")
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
    ev = save_evidence(combined, source_family="gitlab", tier="primary", url=user_url, ext="json", root=root)

    graph.add_entity(
        "username",
        q,
        hop=seed_hop,
        attrs={
            "gitlab_id": uid,
            "name": user.get("name") or "",
            "web_url": user.get("web_url") or "",
            "organization": user.get("organization") or "",
            "website_url": user.get("website_url") or "",
        },
    )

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


async def collect(
    collector: str,
    target: str,
    graph: OsintGraph,
    session,
    *,
    kind: str = "user",
    opsec: str = "passive",
    scope: str = "",
    max_hops: int = DEFAULT_MAX_HOPS,
    root: Path | None = None,
    fetch_fn=None,
) -> dict:
    """Dispatch an OSINT collector by name under OPSEC and hop-budget controls."""
    common = dict(opsec=opsec, scope=scope, max_hops=max_hops, root=root)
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
