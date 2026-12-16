"""Built-in custom probe handlers for CSRF flows, Steam XML, Gravatar, Keybase, PGP, GitHub commits, 2-step login, and recovery lookups."""

import os
import re
import xml.etree.ElementTree as ET
from contextlib import suppress
from urllib.parse import quote

from ..extractors import evaluate_json_checks, resolve_json_path, run_extractors
from ..models import ProbeResult, ProbeStatus, SiteManifest
from ..transport import AsyncTransport, classify_transport_block
from . import register_handler

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$")
_DISPOSABLE_DOMAINS = frozenset(
    {
        "guerrillamail.com",
        "tempmail.com",
        "throwaway.email",
        "temp-mail.org",
        "10minutemail.com",
        "mailinator.com",
        "yopmail.com",
        "guerrillamailblock.com",
        "sharklasers.com",
        "grr.la",
        "dispostable.com",
        "maildrop.cc",
    }
)


@register_handler("csrf_probe")
async def handle_csrf_probe(
    manifest: SiteManifest,
    selector: str,
    ctx: dict[str, str],
    transport: AsyncTransport,
) -> ProbeResult:
    """Two-step CSRF flow: GET bootstrap page/cookie for token, then execute manifest check."""
    from ..manifests import evaluate_manifest_response, render_template

    cfg = manifest.handler_config or {}
    csrf_url = str(render_template(cfg.get("csrf_url") or manifest.profile_url or manifest.url, ctx))
    boot_resp = await transport.request("GET", csrf_url)
    if blk := classify_transport_block(boot_resp):
        return ProbeResult(
            platform=manifest.platform,
            vector=manifest.vector,
            selector=selector,
            status=blk,
            url=csrf_url,
            http_status=boot_resp.status_code,
        )

    token = ""
    if rx := cfg.get("csrf_regex"):
        with suppress(re.error):
            if m := re.search(str(rx), boot_resp.text or "", flags=re.DOTALL):
                token = m.group(1) if m.lastindex else m.group(0)
    set_cookie = boot_resp.headers.get("set-cookie", "")
    if not token and (cname := cfg.get("csrf_cookie")) and (
        m := re.search(rf"(?:^|[,\s;]){re.escape(str(cname))}=([^;\s,]+)", set_cookie)
    ):
        token = m.group(1)

    if not token:
        return ProbeResult(
            platform=manifest.platform,
            vector=manifest.vector,
            selector=selector,
            status=ProbeStatus.ERROR,
            url=csrf_url,
            http_status=boot_resp.status_code,
            error="missing CSRF token in bootstrap response",
        )

    step_ctx = {**ctx, "csrf_token": token}
    req_url = str(render_template(manifest.url, step_ctx))
    headers = dict(render_template(manifest.headers, step_ctx))
    if set_cookie and "Cookie" not in headers and "cookie" not in headers:
        cookie_pairs = [part.split(";", 1)[0].strip() for part in set_cookie.split(",") if "=" in part.split(";", 1)[0]]
        if cookie_pairs:
            headers["Cookie"] = "; ".join(cookie_pairs)
    json_body = render_template(manifest.json_body, step_ctx)
    form_body = render_template(manifest.form_body, step_ctx)

    resp = await transport.request(
        manifest.method,
        req_url,
        headers=headers,
        json_body=json_body,
        form_body=form_body,
    )
    out_url = str(render_template(manifest.profile_url or manifest.url, step_ctx))
    return evaluate_manifest_response(manifest, selector, out_url, resp)


@register_handler("steam_xml")
async def handle_steam_xml(
    manifest: SiteManifest,
    selector: str,
    ctx: dict[str, str],
    transport: AsyncTransport,
) -> ProbeResult:
    """Parse Steam community public `?xml=1` profile XML safely."""
    from ..manifests import render_template

    req_url = str(render_template(manifest.url, ctx))
    profile_url = str(render_template(manifest.profile_url or req_url, ctx))
    resp = await transport.request("GET", req_url)
    if blk := classify_transport_block(resp):
        return ProbeResult(manifest.platform, manifest.vector, selector, blk, profile_url, http_status=resp.status_code)
    if resp.status_code >= 400:
        st = ProbeStatus.NOT_FOUND if resp.status_code == 404 else ProbeStatus.ERROR
        return ProbeResult(manifest.platform, manifest.vector, selector, st, profile_url, http_status=resp.status_code)
    if "could not be found" in (resp.text or "").lower() or "<error>" in (resp.text or "").lower():
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, profile_url, http_status=resp.status_code)

    extracted: dict[str, object] = {}
    with suppress(ET.ParseError):
        root = ET.fromstring(resp.text)
        for xml_tag, field in (
            ("steamID", "display_name"),
            ("steamID64", "steam_id64"),
            ("avatarFull", "avatar_url"),
            ("location", "location"),
            ("summary", "bio"),
            ("memberSince", "member_since"),
        ):
            elem = root.find(f".//{xml_tag}")
            if elem is not None and elem.text and elem.text.strip():
                extracted[field] = elem.text.strip()
    if not extracted.get("steam_id64") and not extracted.get("display_name"):
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, profile_url, http_status=resp.status_code)
    return ProbeResult(
        platform=manifest.platform,
        vector=manifest.vector,
        selector=selector,
        status=ProbeStatus.FOUND,
        url=profile_url,
        extracted=extracted,
        http_status=resp.status_code,
    )


@register_handler("gravatar")
async def handle_gravatar(
    manifest: SiteManifest,
    selector: str,
    ctx: dict[str, str],
    transport: AsyncTransport,
) -> ProbeResult:
    """Query Gravatar JSON profile by MD5 hash of normalized email."""
    from ..manifests import render_template

    req_url = str(render_template(manifest.url, ctx))
    resp = await transport.request("GET", req_url)
    if blk := classify_transport_block(resp):
        return ProbeResult(manifest.platform, manifest.vector, selector, blk, req_url, http_status=resp.status_code)
    if resp.status_code == 404:
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, req_url, http_status=404)
    if resp.status_code >= 400:
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.ERROR, req_url, http_status=resp.status_code)

    data = resp.json()
    entries = data.get("entry") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries or not isinstance(entries[0], dict):
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, req_url, http_status=resp.status_code)

    entry = entries[0]
    accounts = [
        {
            "platform": str(a.get("shortname") or "account"),
            "username": str(a.get("username") or ""),
            "url": str(a.get("url") or ""),
        }
        for a in (entry.get("accounts") or ())
        if isinstance(a, dict) and a.get("username")
    ]
    links = [str(u.get("value")) for u in (entry.get("urls") or ()) if isinstance(u, dict) and u.get("value")]
    extracted = {
        k: v
        for k, v in (
            ("display_name", entry.get("displayName")),
            ("preferred_username", entry.get("preferredUsername")),
            ("bio", entry.get("aboutMe")),
            ("location", entry.get("currentLocation")),
            ("avatar_url", entry.get("thumbnailUrl")),
            ("accounts", accounts),
            ("links", links),
        )
        if v
    }
    prof_url = str(entry.get("profileUrl") or req_url)
    return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.FOUND, prof_url, extracted, resp.status_code)


@register_handler("keybase_email")
async def handle_keybase_email(
    manifest: SiteManifest,
    selector: str,
    ctx: dict[str, str],
    transport: AsyncTransport,
) -> ProbeResult:
    """Query Keybase user autocomplete endpoint for an email address."""
    from ..manifests import render_template

    req_url = str(render_template(manifest.url, ctx))
    resp = await transport.request("GET", req_url)
    if blk := classify_transport_block(resp):
        return ProbeResult(manifest.platform, manifest.vector, selector, blk, req_url, http_status=resp.status_code)
    data = resp.json()
    completions = (data.get("completions") or ()) if isinstance(data, dict) else ()
    usernames: list[str] = []
    names: list[str] = []
    for item in completions:
        if not isinstance(item, dict):
            continue
        comps = item.get("components") if isinstance(item.get("components"), dict) else {}
        if u := str((comps.get("username") or {}).get("val") or "").strip():
            usernames.append(u)
        if fn := str((comps.get("full_name") or {}).get("val") or "").strip():
            names.append(fn)
    if not usernames:
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, req_url, http_status=resp.status_code)
    extracted: dict[str, object] = {"usernames": usernames}
    if names:
        extracted["display_name"] = names[0]
    return ProbeResult(
        manifest.platform,
        manifest.vector,
        selector,
        ProbeStatus.FOUND,
        f"https://keybase.io/{usernames[0]}",
        extracted,
        resp.status_code,
    )


@register_handler("pgp_keyserver")
async def handle_pgp_keyserver(
    manifest: SiteManifest,
    selector: str,
    ctx: dict[str, str],
    transport: AsyncTransport,
) -> ProbeResult:
    """Query OpenPGP HKP keyservers (`keys.openpgp.org` -> `keyserver.ubuntu.com`) for an email."""
    q = ctx.get("email_quoted") or quote(selector)
    urls = (
        f"https://keys.openpgp.org/pks/lookup?op=index&options=mr&search={q}",
        f"https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search={q}",
    )
    last_status = 404
    for u in urls:
        resp = await transport.request("GET", u)
        last_status = resp.status_code
        if blk := classify_transport_block(resp):
            return ProbeResult(manifest.platform, manifest.vector, selector, blk, u, http_status=resp.status_code)
        if resp.status_code == 200 and "pub:" in (resp.text or ""):
            keys = [p.split(":")[1].strip().upper() for p in resp.text.splitlines() if p.startswith("pub:") and len(p.split(":")) >= 2]
            if keys:
                return ProbeResult(
                    manifest.platform,
                    manifest.vector,
                    selector,
                    ProbeStatus.FOUND,
                    u,
                    {"pgp_keys": keys},
                    resp.status_code,
                )
    return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, urls[0], http_status=last_status)


@register_handler("github_commits")
async def handle_github_commits(
    manifest: SiteManifest,
    selector: str,
    ctx: dict[str, str],
    transport: AsyncTransport,
) -> ProbeResult:
    """Search GitHub public commits by commit author email."""
    from ..manifests import render_template

    req_url = str(render_template(manifest.url, ctx))
    headers = {"Accept": "application/vnd.github.cloak-preview+json"}
    if tok := os.getenv("GITHUB_TOKEN", "").strip():
        headers["Authorization"] = f"Bearer {tok}"
    resp = await transport.request("GET", req_url, headers=headers)
    if blk := classify_transport_block(resp):
        return ProbeResult(manifest.platform, manifest.vector, selector, blk, req_url, http_status=resp.status_code)
    if resp.status_code >= 400:
        st = ProbeStatus.NOT_FOUND if resp.status_code == 404 else ProbeStatus.ERROR
        return ProbeResult(manifest.platform, manifest.vector, selector, st, req_url, http_status=resp.status_code)
    data = resp.json()
    items = (data.get("items") or ()) if isinstance(data, dict) else ()
    if not items:
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, req_url, http_status=resp.status_code)
    logins: list[str] = []
    repos: list[str] = []
    names: list[str] = []
    for it in items[:10]:
        if not isinstance(it, dict):
            continue
        if (lg := str((it.get("author") or {}).get("login") or "").strip()) and lg not in logins:
            logins.append(lg)
        if (rp := str((it.get("repository") or {}).get("full_name") or "").strip()) and rp not in repos:
            repos.append(rp)
        if (an := str(((it.get("commit") or {}).get("author") or {}).get("name") or "").strip()) and an not in names:
            names.append(an)
    extracted: dict[str, object] = {"repos": repos}
    if logins:
        extracted["logins"] = logins
    if names:
        extracted["display_name"] = names[0]
    prof_url = f"https://github.com/{logins[0]}" if logins else req_url
    return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.FOUND, prof_url, extracted, resp.status_code)


@register_handler("email_verify")
async def handle_email_verify(
    manifest: SiteManifest,
    selector: str,
    ctx: dict[str, str],
    transport: AsyncTransport,
) -> ProbeResult:
    """Validate email syntax, disposable status, and MX provider passively via DoH (migrated from OsintWebTool)."""
    email = selector.strip().lower()
    if not _EMAIL_RE.fullmatch(email):
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, None, {"syntax_valid": False})

    domain = email.split("@", 1)[1]
    disposable = domain in _DISPOSABLE_DOMAINS
    mx_hosts: list[str] = []
    for doh_url in (
        f"https://dns.google/resolve?name={quote(domain)}&type=MX",
        f"https://cloudflare-dns.com/dns-query?name={quote(domain)}&type=MX",
    ):
        resp = await transport.request("GET", doh_url, headers={"Accept": "application/dns-json"})
        if resp.status_code == 200 and (data := resp.json()) and isinstance(data, dict):
            for ans in data.get("Answer") or ():
                if isinstance(ans, dict) and ans.get("data"):
                    host = str(ans["data"]).split()[-1].rstrip(".").lower()
                    if host and host not in mx_hosts:
                        mx_hosts.append(host)
            if mx_hosts:
                break

    mx_str = " ".join(mx_hosts)
    provider = "unknown"
    if "google" in mx_str or "gmail" in mx_str:
        provider = "google"
    elif "outlook" in mx_str or "microsoft" in mx_str:
        provider = "microsoft"
    elif "protonmail" in mx_str or "proton" in mx_str:
        provider = "proton"
    elif mx_hosts:
        provider = mx_hosts[0]

    extracted = {
        "syntax_valid": True,
        "domain": domain,
        "disposable": disposable,
        "mx_hosts": mx_hosts,
        "mail_provider": provider,
    }
    status = ProbeStatus.FOUND if mx_hosts else ProbeStatus.NOT_FOUND
    return ProbeResult(manifest.platform, manifest.vector, selector, status, None, extracted, 200)


@register_handler("two_step_login")
async def handle_two_step_login(
    manifest: SiteManifest,
    selector: str,
    ctx: dict[str, str],
    transport: AsyncTransport,
) -> ProbeResult:
    """Inspect a 2-step login identifier lookup endpoint and extract available authentication factors."""
    from ..manifests import render_template

    req_url = str(render_template(manifest.url, ctx))
    headers = dict(render_template(manifest.headers, ctx))
    json_body = render_template(manifest.json_body, ctx)
    form_body = render_template(manifest.form_body, ctx)
    resp = await transport.request(manifest.method, req_url, headers=headers, json_body=json_body, form_body=form_body)
    if blk := classify_transport_block(resp):
        return ProbeResult(manifest.platform, manifest.vector, selector, blk, req_url, http_status=resp.status_code)
    if resp.status_code in manifest.invalid_statuses:
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, req_url, http_status=resp.status_code)
    if resp.status_code not in manifest.valid_statuses:
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.ERROR, req_url, http_status=resp.status_code)

    data = resp.json()
    if data is not None and manifest.json_not_found_checks and evaluate_json_checks(data, manifest.json_not_found_checks):
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, req_url, http_status=resp.status_code)
    if data is not None and manifest.json_found_checks and not evaluate_json_checks(data, manifest.json_found_checks):
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, req_url, http_status=resp.status_code)

    extracted = run_extractors(manifest.extractors, resp=resp, json_data=data)
    cfg = manifest.handler_config or {}
    raw_methods = extracted.get("auth_methods")
    methods: list[str] = []
    if isinstance(raw_methods, list):
        methods = [str(m) for m in raw_methods if m]
    elif isinstance(raw_methods, str) and raw_methods:
        methods = [raw_methods]
    if data is not None:
        if isinstance(mpaths := cfg.get("auth_method_paths"), list):
            for p in mpaths:
                val = resolve_json_path(data, str(p))
                if isinstance(val, list):
                    methods.extend(str(x) for x in val if x)
                elif val not in (None, False, ""):
                    methods.append(str(val) if not isinstance(val, bool) else str(p).split(".")[-1])
        if isinstance(flag_map := cfg.get("auth_flag_map"), dict):
            for path, label in flag_map.items():
                if resolve_json_path(data, str(path)):
                    methods.append(str(label))
    if methods:
        extracted["auth_methods"] = sorted(set(methods))
    if not extracted:
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, req_url, http_status=resp.status_code)
    return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.FOUND, req_url, extracted, resp.status_code)


@register_handler("recovery_lookup")
async def handle_recovery_lookup(
    manifest: SiteManifest,
    selector: str,
    ctx: dict[str, str],
    transport: AsyncTransport,
) -> ProbeResult:
    """Inspect a read-only recovery lookup endpoint (before OTP dispatch) for masked email/phone hints."""
    from ..manifests import render_template

    req_url = str(render_template(manifest.url, ctx))
    headers = dict(render_template(manifest.headers, ctx))
    json_body = render_template(manifest.json_body, ctx)
    form_body = render_template(manifest.form_body, ctx)
    resp = await transport.request(manifest.method, req_url, headers=headers, json_body=json_body, form_body=form_body)
    if blk := classify_transport_block(resp):
        return ProbeResult(manifest.platform, manifest.vector, selector, blk, req_url, http_status=resp.status_code)
    if resp.status_code in manifest.invalid_statuses:
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, req_url, http_status=resp.status_code)
    if resp.status_code not in manifest.valid_statuses:
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.ERROR, req_url, http_status=resp.status_code)

    data = resp.json()
    if data is not None and manifest.json_not_found_checks and evaluate_json_checks(data, manifest.json_not_found_checks):
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, req_url, http_status=resp.status_code)

    extracted = run_extractors(manifest.extractors, resp=resp, json_data=data)
    text = resp.text or ""
    if "masked_email" not in extracted and (
        m := re.search(r"[A-Za-z0-9][A-Za-z0-9*._+-]*@[A-Za-z0-9*.-]+\.[A-Za-z]{2,}", text)
    ):
        extracted["masked_email"] = m.group(0)
    if "masked_phone" not in extracted and (
        m := re.search(r"(?:\+?\d{1,3}[\s-]*)?(?:\*{2,}|x{2,}|•{2,})[\s*-]*\d{2,4}\b", text, flags=re.IGNORECASE)
    ):
        extracted["masked_phone"] = m.group(0).strip()
    if not extracted:
        return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.NOT_FOUND, req_url, http_status=resp.status_code)
    return ProbeResult(manifest.platform, manifest.vector, selector, ProbeStatus.FOUND, req_url, extracted, resp.status_code)
