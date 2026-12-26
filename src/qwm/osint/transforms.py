"""Entity-typed transform registry unifying OSINT and passive technical/cybersecurity recon."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from osint_recon import (
    AsyncTransport,
    extract_doc_metadata,
    extract_github_commit_emails,
    extract_web_surface,
    query_hudsonrock_username,
    trace_btc_address,
)

from .evidence import save_evidence
from .graph import OsintGraph

_FREEMAIL_DOMAINS = frozenset(
    {
        "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
        "yahoo.com", "icloud.com", "me.com", "proton.me", "protonmail.com",
        "ukr.net", "i.ua", "mail.ru", "yandex.ru", "yandex.com", "gmx.com", "gmx.net",
    }
)
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$")
_PHONE_RE = re.compile(r"^\+?[\d\s().-]{7,18}\d$")
_BTC_RE = re.compile(r"^(?:bc1[a-zA-HJ-NP-Z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")
_ETH_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_REPO_URL_RE = re.compile(r"^https?://(?:www\.)?(?:github\.com|gitlab\.com)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$")
_DOC_EXTS = (".pdf", ".docx", ".xlsx", ".pptx")


from osint_recon.filters import BIO_AGGREGATOR_HOSTS, SOCIAL_OR_BIO_HOSTS

_SHARED_SAAS_HOSTS = frozenset(
    {
        *BIO_AGGREGATOR_HOSTS,
        *SOCIAL_OR_BIO_HOSTS,
        "poe.com",
        "bereal.com",
        "minecraftlist.com",
        "tracker.network",
        "tracker.gg",
    }
)


def is_freemail_domain(domain: str) -> bool:
    return domain.strip().lower().removeprefix("www.") in _FREEMAIL_DOMAINS


def is_shared_platform_domain(domain: str) -> bool:
    host = domain.strip().lower().removeprefix("www.")
    return any(host == p or host.endswith(f".{p}") for p in _SHARED_SAAS_HOSTS)


def classify_entity(value: str) -> str:
    """Deterministically classify a raw OSINT selector into a typed entity kind."""
    v = (value or "").strip()
    if not v:
        return "username"
    if _EMAIL_RE.match(v):
        return "email"
    if _BTC_RE.match(v) or _ETH_RE.match(v):
        return "crypto_addr"
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if _REPO_URL_RE.match(v):
        return "repo"
    if v.startswith(("http://", "https://")):
        return "url"
    if _PHONE_RE.match(v) and sum(ch.isdigit() for ch in v) >= 7:
        return "phone"
    if _DOMAIN_RE.match(v) and not v.startswith("@"):
        return "domain"
    return "username"


def _store_ev(graph: OsintGraph, text: str, family: str, url: str, case_name: str) -> dict[str, Any]:
    return save_evidence(text, source_family=family, tier="primary", url=url, ext="json", root=graph.root, case=case_name)


async def run_typed_transforms(
    graph: OsintGraph,
    value: str,
    kind: str | None = None,
    *,
    opsec: str = "passive",
    render_js: bool = False,
    transport: AsyncTransport | None = None,
    session: Any = None,
    scope: str = "",
    max_hops: int = 2,
    case: str | None = None,
) -> dict[str, Any]:
    """Dispatch passive OSINT and technical recon transforms based on entity kind."""
    import json

    from .collect import collect, collect_fetch_page

    clean = value.strip()
    ekind = (kind or classify_entity(clean)).strip().lower()
    case_name = case or graph.case
    owns_t = transport is None
    t = transport or AsyncTransport()
    actions: list[str] = []
    summaries: list[str] = []

    try:
        if ekind == "username":
            hdl = clean.lstrip("@").lower()
            uid, _ = graph.add_entity("username", hdl, hop=0)
            p_enum = await collect("username_enum", hdl, graph, session, opsec=opsec, scope=scope, max_hops=max_hops, case=case_name)
            p_dork = await collect("social_dork", f'"{hdl}"', graph, session, opsec=opsec, scope=scope, max_hops=max_hops, case=case_name)
            actions.extend(["username_enum", "social_dork"])
            summaries.extend([p_enum.get("summary", ""), p_dork.get("summary", "")])

            hr = await query_hudsonrock_username(hdl, t)
            if hr.get("status") == "ok":
                ev = _store_ev(graph, json.dumps(hr), "hudsonrock", f"hudsonrock://{hdl}", case_name)
                for em in hr.get("emails") or []:
                    eid, _ = graph.add_entity("email", em, hop=1, attrs={"source": "hudsonrock"})
                    graph.add_relation(uid, eid, "breach_exposure", evidence_meta=ev, summary=f"HudsonRock email: {em}")
                actions.append("hudsonrock")
                summaries.append(f"hudsonrock: {len(hr.get('emails') or [])} emails, {len(hr.get('domains') or [])} domains")

            gh = await extract_github_commit_emails(hdl, t)
            if gh.get("authors") or gh.get("repos"):
                ev = _store_ev(graph, json.dumps(gh), "github_commits", f"https://api.github.com/users/{hdl}/events/public", case_name)
                for auth in gh.get("authors") or []:
                    eid, _ = graph.add_entity("email", auth["email"], hop=1, attrs={"author_name": auth.get("name", ""), "source": "github_commit"})
                    graph.add_relation(uid, eid, "uses_email", evidence_meta=ev, summary=f"GitHub commit email: {auth['email']}")
                for rurl in gh.get("repos") or []:
                    rid, _ = graph.add_entity("repo", rurl, hop=1, attrs={"url": rurl, "sast_note": "qwm --scan available if cloned locally in scope"})
                    graph.add_relation(uid, rid, "owns_repo", evidence_meta=ev, summary=f"GitHub repo: {rurl}")
                actions.append("github_commits")
                summaries.append(f"github_commits: {len(gh.get('authors') or [])} emails, {len(gh.get('repos') or [])} repos")

        elif ekind == "email":
            em = clean.lower()
            eid, _ = graph.add_entity("email", em, hop=0)
            for col in ("email_intel", "gravatar", "breach_check"):
                res = await collect(col, em, graph, session, opsec=opsec, scope=scope, max_hops=max_hops, case=case_name)
                actions.append(col)
                summaries.append(res.get("summary", ""))
            dom = em.rsplit("@", 1)[-1] if "@" in em else ""
            if dom and not is_freemail_domain(dom):
                did, _ = graph.add_entity("domain", dom, hop=1, attrs={"source": "email_domain"})
                ev = _store_ev(graph, json.dumps({"email": em, "domain": dom}), "email_domain", f"domain://{dom}", case_name)
                graph.add_relation(eid, did, "custom_domain", evidence_meta=ev, summary=f"Non-freemail domain: {dom}")
                sub_res = await run_typed_transforms(
                    graph, dom, kind="domain", opsec=opsec, render_js=render_js, transport=t, session=session, scope=scope, max_hops=max_hops, case=case_name,
                )
                actions.extend(f"domain:{a}" for a in sub_res["actions"])
                summaries.extend(sub_res["summaries"])

        elif ekind == "phone":
            res = await collect("phone_intel", clean, graph, session, opsec=opsec, scope=scope, max_hops=max_hops, case=case_name)
            actions.append("phone_intel")
            summaries.append(res.get("summary", ""))

        elif ekind in ("domain", "url"):
            from .collect import _host_in_scope

            url_val = clean if ekind == "url" else f"https://{clean}"
            dom = (urlsplit(url_val).hostname or clean).lower().removeprefix("www.")
            if graph.get_meta("target_mode", "") == "person" and not (scope.strip() and _host_in_scope(dom, scope)):
                summaries.append(f"skipped infra/web_surface on '{dom}' in person mode (pass --scope to override)")
            else:
                did, _ = graph.add_entity("domain", dom, hop=0)
                for col in ("rdap", "dns", "crtsh", "wayback"):
                    res = await collect(col, dom, graph, session, opsec=opsec, scope=scope, max_hops=max_hops, case=case_name)
                    actions.append(col)
                    summaries.append(res.get("summary", ""))
                if ekind == "url":
                    fp = await collect_fetch_page(url_val, graph, session, opsec=opsec, scope=scope, max_hops=max_hops, case=case_name, render_js=render_js)
                    actions.append("fetch_page")
                    summaries.append(fp.get("summary", ""))

                ws = await extract_web_surface(url_val, t)
                if not ws.get("error"):
                    ev = _store_ev(graph, json.dumps(ws), "web_surface", url_val, case_name)
                    did, _ = graph.add_entity("domain", dom, hop=0, attrs={"trackers": ws.get("trackers"), "generator": ws.get("generator"), "api_paths": ws.get("api_paths"), "subdomains": ws.get("subdomains"), "buckets": ws.get("buckets")})
                    for em in ws.get("emails") or []:
                        em_id, _ = graph.add_entity("email", em, hop=1, attrs={"source": "js_bundle"})
                        graph.add_relation(did, em_id, "exposes_email", evidence_meta=ev, summary=f"Web/JS exposed email: {em}")
                    for sub in ws.get("subdomains") or []:
                        sid, _ = graph.add_entity("domain", sub, hop=1, attrs={"source": "js_bundle"})
                        graph.add_relation(did, sid, "has_subdomain", evidence_meta=ev, summary=f"Web/JS subdomain: {sub}")
                    actions.append("web_surface")
                    summaries.append(
                        f"web_surface({dom}): trackers={len(ws.get('trackers') or {})}, "
                        f"emails={len(ws.get('emails') or [])}, apis={len(ws.get('api_paths') or [])}, "
                        f"subs={len(ws.get('subdomains') or [])}"
                    )

                if ekind == "url" and urlsplit(url_val).path.lower().endswith(_DOC_EXTS):
                    try:
                        dresp = await t.request("GET", url_val)
                        if dresp.status_code == 200 and dresp.content:
                            dmeta = extract_doc_metadata(dresp.content, urlsplit(url_val).path)
                            if dmeta:
                                ev = _store_ev(graph, json.dumps(dmeta), "doc_metadata", url_val, case_name)
                                mid, _ = graph.add_entity("document", url_val, hop=1, attrs={"metadata": dmeta})
                                graph.add_relation(did, mid, "has_document", evidence_meta=ev, summary=f"Doc metadata: {dmeta}")
                                actions.append("doc_metadata")
                                summaries.append(f"doc_metadata: {dmeta}")
                    except Exception:  # noqa: BLE001 - best-effort passive document metadata
                        pass

        elif ekind == "repo":
            m = _REPO_URL_RE.match(clean)
            owner = m.group(1) if m else clean.split("/", 1)[0]
            rid, _ = graph.add_entity("repo", clean, hop=0, attrs={"url": clean, "sast_note": "qwm --scan available if cloned locally within authorized scope"})
            gh = await extract_github_commit_emails(owner, t)
            if gh.get("authors"):
                ev = _store_ev(graph, json.dumps(gh), "github_commits", clean, case_name)
                for auth in gh["authors"]:
                    eid, _ = graph.add_entity("email", auth["email"], hop=1, attrs={"author_name": auth.get("name", ""), "source": "github_commit"})
                    graph.add_relation(rid, eid, "commit_author", evidence_meta=ev, summary=f"Commit author: {auth['email']}")
            actions.append("repo_commits")
            summaries.append(f"repo({clean}): {len(gh.get('authors') or [])} commit emails (qwm --scan available locally)")

        elif ekind == "crypto_addr":
            cid, _ = graph.add_entity("crypto_addr", clean, hop=0)
            if _BTC_RE.match(clean):
                btc = await trace_btc_address(clean, t)
                if not btc.get("error"):
                    ev = _store_ev(graph, json.dumps(btc), "mempool_space", f"https://mempool.space/address/{clean}", case_name)
                    graph.add_entity("crypto_addr", clean, hop=0, attrs={"filtered_dust_count": btc.get("filtered_dust_count", 0)})
                    for cp in btc.get("incoming") or []:
                        aid, _ = graph.add_entity("crypto_addr", cp["address"], hop=1, attrs={"sats": cp["sats"], "tx_count": cp["tx_count"]})
                        graph.add_relation(aid, cid, "tx_from", evidence_meta=ev, summary=f"{cp['sats']} sats ({cp['tx_count']} tx)")
                    for cp in btc.get("outgoing") or []:
                        aid, _ = graph.add_entity("crypto_addr", cp["address"], hop=1, attrs={"sats": cp["sats"], "tx_count": cp["tx_count"]})
                        graph.add_relation(cid, aid, "tx_to", evidence_meta=ev, summary=f"{cp['sats']} sats ({cp['tx_count']} tx)")
                    actions.append("btc_trace")
                    summaries.append(
                        f"btc_trace({clean[:12]}...): in={len(btc.get('incoming') or [])}, "
                        f"out={len(btc.get('outgoing') or [])}, dust_filtered={btc.get('filtered_dust_count', 0)}"
                    )
            else:
                actions.append("crypto_recorded")
                summaries.append(f"crypto_addr({clean[:12]}...): recorded")

        elif ekind == "ip":
            res = await collect("shodan", clean, graph, session, opsec=opsec, scope=scope, max_hops=max_hops, case=case_name)
            actions.append("shodan")
            summaries.append(res.get("summary", ""))

        else:
            summaries.append(f"unsupported entity kind: {ekind}")
    finally:
        if owns_t:
            await t.close()

    return {"kind": ekind, "value": clean, "actions": actions, "summaries": summaries}
