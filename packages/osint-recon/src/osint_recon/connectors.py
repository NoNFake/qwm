"""Optional key-gated OSINT connectors and zero-key Reddit public JSON search."""

from __future__ import annotations

import contextlib
import json
import os
from typing import Any
from urllib.parse import quote

from .transport import AsyncTransport


async def query_intelx(selector: str, transport: AsyncTransport) -> dict[str, Any]:
    """Query Intelligence X API when INTELX_API_KEY is configured."""
    key = os.environ.get("INTELX_API_KEY", "").strip()
    if not key:
        return {"platform": "intelx", "status": "skipped_no_key", "records": []}
    base = os.environ.get("INTELX_API_URL", "https://2.intelx.io").rstrip("/")
    try:
        resp = await transport.request(
            "POST",
            f"{base}/intelligent/search",
            headers={"x-key": key, "Content-Type": "application/json"},
            json_body={"term": selector, "maxresults": 20, "media": 0, "sort": 2, "terminate": []},
        )
        if resp.status_code >= 400:
            return {"platform": "intelx", "status": "error", "records": [], "error": f"HTTP {resp.status_code}"}
        init_data = json.loads(resp.text or "{}")
        search_id = str(init_data.get("id") or "").strip()
        records = list(init_data.get("selectors") or init_data.get("records") or [])
        if search_id:
            res_resp = await transport.request(
                "GET",
                f"{base}/intelligent/search/result?id={quote(search_id)}&limit=20",
                headers={"x-key": key},
            )
            if res_resp.status_code < 400:
                res_data = json.loads(res_resp.text or "{}")
                if fetched := res_data.get("records"):
                    records = list(fetched)
        return {"platform": "intelx", "status": "ok", "records": records[:20], "id": search_id}
    except Exception as exc:  # noqa: BLE001 - isolate optional connector failure
        return {"platform": "intelx", "status": "error", "records": [], "error": str(exc)}


async def query_opencorporates(query: str, transport: AsyncTransport) -> dict[str, Any]:
    """Query OpenCorporates companies/officers when OPENCORPORATES_API_KEY is configured."""
    key = os.environ.get("OPENCORPORATES_API_KEY", "").strip()
    if not key:
        return {"platform": "opencorporates", "status": "skipped_no_key", "records": []}
    try:
        url = f"https://api.opencorporates.com/v0.4/companies/search?q={quote(query)}&api_token={quote(key)}"
        resp = await transport.request("GET", url)
        if resp.status_code >= 400:
            return {"platform": "opencorporates", "status": "error", "records": [], "error": f"HTTP {resp.status_code}"}
        data = json.loads(resp.text or "{}")
        comps = [
            {
                "name": str((c.get("company") or {}).get("name") or ""),
                "jurisdiction": str((c.get("company") or {}).get("jurisdiction_code") or ""),
                "company_number": str((c.get("company") or {}).get("company_number") or ""),
                "url": str((c.get("company") or {}).get("opencorporates_url") or ""),
            }
            for c in ((data.get("results") or {}).get("companies") or [])[:10]
            if isinstance(c, dict)
        ]
        return {"platform": "opencorporates", "status": "ok", "records": comps}
    except Exception as exc:  # noqa: BLE001 - isolate optional connector failure
        return {"platform": "opencorporates", "status": "error", "records": [], "error": str(exc)}


async def query_passive_dns(domain: str, transport: AsyncTransport) -> dict[str, Any]:
    """Query SecurityTrails or VirusTotal passive DNS when SECURITYTRAILS_API_KEY or VT_API_KEY is set."""
    st_key = os.environ.get("SECURITYTRAILS_API_KEY", "").strip()
    vt_key = os.environ.get("VT_API_KEY", "").strip()
    if not st_key and not vt_key:
        return {"platform": "passive_dns", "status": "skipped_no_key", "records": []}
    records: list[dict[str, Any]] = []
    if st_key:
        with contextlib.suppress(Exception):
            resp = await transport.request(
                "GET",
                f"https://api.securitytrails.com/v1/history/{quote(domain)}/dns/a",
                headers={"APIKEY": st_key, "Accept": "application/json"},
            )
            if resp.status_code < 400:
                data = json.loads(resp.text or "{}")
                for r in (data.get("records") or [])[:10]:
                    records.append({"source": "securitytrails", "first_seen": r.get("first_seen", ""), "last_seen": r.get("last_seen", ""), "values": r.get("values", [])})
    if vt_key:
        with contextlib.suppress(Exception):
            resp = await transport.request(
                "GET",
                f"https://www.virustotal.com/api/v3/domains/{quote(domain)}/resolutions",
                headers={"x-apikey": vt_key},
            )
            if resp.status_code < 400:
                data = json.loads(resp.text or "{}")
                for r in (data.get("data") or [])[:10]:
                    attrs = r.get("attributes") or {}
                    records.append({"source": "virustotal", "ip": attrs.get("ip_address", ""), "date": attrs.get("date", "")})
    return {"platform": "passive_dns", "status": "ok" if records else "empty", "records": records}


async def query_hudsonrock_username(handle: str, transport: AsyncTransport) -> dict[str, Any]:
    """Zero-key HudsonRock Cavalier OSINT lookup for username exposure signals."""
    h = handle.strip().lstrip("@")
    if not h:
        return {"platform": "hudsonrock", "status": "empty", "records": [], "emails": [], "domains": []}
    try:
        url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username={quote(h)}"
        resp = await transport.request("GET", url, headers={"Accept": "application/json"})
        if resp.status_code >= 400:
            return {"platform": "hudsonrock", "status": "error", "records": [], "emails": [], "domains": [], "error": f"HTTP {resp.status_code}"}
        data = json.loads(resp.text or "{}")
        stealers = list(data.get("stealers") or []) if isinstance(data, dict) else []
        emails: list[str] = []
        domains: list[str] = []
        records: list[dict[str, Any]] = []
        for row in stealers[:15]:
            if not isinstance(row, dict):
                continue
            for key in ("email", "username"):
                val = str(row.get(key) or "").strip().lower()
                if "@" in val and val not in emails:
                    emails.append(val)
            for dom in row.get("top_logins") or []:
                d = str(dom).strip().lower()
                if d and d not in domains:
                    domains.append(d)
            records.append(
                {
                    "date_compromised": str(row.get("date_compromised") or ""),
                    "computer_name": str(row.get("computer_name") or ""),
                    "operating_system": str(row.get("operating_system") or ""),
                    "total_corporate_services": row.get("total_corporate_services", 0),
                    "total_user_services": row.get("total_user_services", 0),
                }
            )
        return {
            "platform": "hudsonrock",
            "status": "ok" if records else "empty",
            "records": records,
            "emails": emails[:20],
            "domains": domains[:20],
        }
    except Exception as exc:  # noqa: BLE001 - isolate optional connector failure
        return {"platform": "hudsonrock", "status": "error", "records": [], "emails": [], "domains": [], "error": str(exc)}


async def search_reddit_json(query: str, transport: AsyncTransport, *, limit: int = 10) -> list[dict[str, str]]:
    """Zero-key direct public Reddit JSON search."""
    q = query.strip()
    if not q:
        return []
    with contextlib.suppress(Exception):
        resp = await transport.request("GET", f"https://www.reddit.com/search.json?q={quote(q)}&limit={min(limit, 25)}")
        if resp.status_code == 200:
            data = json.loads(resp.text or "{}")
            hits: list[dict[str, str]] = []
            for child in ((data.get("data") or {}).get("children") or [])[:limit]:
                d = (child or {}).get("data") or {}
                perm = str(d.get("permalink") or "")
                hits.append(
                    {
                        "title": str(d.get("title") or ""),
                        "author": str(d.get("author") or ""),
                        "subreddit": str(d.get("subreddit") or ""),
                        "url": f"https://www.reddit.com{perm}" if perm.startswith("/") else str(d.get("url") or ""),
                        "snippet": str(d.get("selftext") or "")[:240],
                    }
                )
            return hits
    return []
