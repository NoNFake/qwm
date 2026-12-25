"""Purely passive technical/cybersecurity recon helpers (zero extra dependencies)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import xml.etree.ElementTree as ET
import zipfile
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

from .transport import AsyncTransport

_GA4_RE = re.compile(r"\bG-[A-Z0-9]{6,12}\b")
_UA_RE = re.compile(r"\bUA-\d{4,10}-\d{1,4}\b")
_GTM_RE = re.compile(r"\bGTM-[A-Z0-9]{4,10}\b")
_ADSENSE_RE = re.compile(r"\bca-pub-\d{10,20}\b")
_METRIKA_RE = re.compile(r"ym\(\s*(\d{5,12})")
_FB_PIXEL_RE = re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{8,20})['\"]")
_SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.IGNORECASE)
_META_GEN_RE = re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", re.IGNORECASE
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")
_TG_RE = re.compile(r"https?://t\.me/[A-Za-z0-9_+/]{3,64}")
_API_PATH_RE = re.compile(r"/api/v\d+/[A-Za-z0-9_/-]+")
_BUCKET_RE = re.compile(
    r"(?:[A-Za-z0-9.-]+\.s3\.amazonaws\.com|storage\.googleapis\.com/[A-Za-z0-9._-]+)"
)
_MAX_JS_BYTES = 512 * 1024


def _registrable_domain(host: str) -> str:
    parts = [p for p in host.lower().removeprefix("www.").split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def _extract_trackers(text: str) -> dict[str, list[str]]:
    return {
        "ga4": sorted(set(_GA4_RE.findall(text))),
        "ua": sorted(set(_UA_RE.findall(text))),
        "gtm": sorted(set(_GTM_RE.findall(text))),
        "adsense": sorted(set(_ADSENSE_RE.findall(text))),
        "metrika": sorted(set(_METRIKA_RE.findall(text))),
        "fb_pixel": sorted(set(_FB_PIXEL_RE.findall(text))),
    }


async def extract_web_surface(
    url: str,
    transport: AsyncTransport,
    *,
    max_scripts: int = 3,
) -> dict[str, Any]:
    """Passively inspect HTML, robots.txt, sitemap.xml, and up to 3 same-origin JS bundles."""
    clean_url = url.strip()
    if not clean_url.startswith(("http://", "https://")):
        clean_url = f"https://{clean_url}"
    parsed = urlsplit(clean_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    base_host = (parsed.hostname or "").lower()
    reg_dom = _registrable_domain(base_host)

    out: dict[str, Any] = {
        "url": clean_url,
        "headers": {},
        "generator": "",
        "trackers": {},
        "robots_txt": False,
        "sitemap_xml": False,
        "emails": [],
        "telegram_links": [],
        "api_paths": [],
        "buckets": [],
        "subdomains": [],
        "scripts_inspected": 0,
    }

    try:
        resp = await transport.request("GET", clean_url)
    except Exception as exc:  # noqa: BLE001 - passive recon best-effort
        out["error"] = str(exc)
        return out

    html = resp.text or ""
    low_hdrs = {k.lower(): str(v) for k, v in (resp.headers or {}).items()}
    for hk in ("server", "x-powered-by"):
        if hk in low_hdrs:
            out["headers"][hk] = low_hdrs[hk][:120]
    if gm := _META_GEN_RE.search(html):
        out["generator"] = gm.group(1).strip()[:120]

    combined_text = [html]
    with contextlib.suppress(Exception):
        rb = await transport.request("GET", f"{origin}/robots.txt")
        if rb.status_code == 200 and rb.text:
            out["robots_txt"] = True
            combined_text.append(rb.text[:65536])
    with contextlib.suppress(Exception):
        sm = await transport.request("GET", f"{origin}/sitemap.xml")
        if sm.status_code == 200 and sm.text:
            out["sitemap_xml"] = True
            combined_text.append(sm.text[:65536])

    script_urls: list[str] = []
    for raw_src in _SCRIPT_SRC_RE.findall(html):
        full = urljoin(clean_url, raw_src.strip())
        sp = urlsplit(full)
        if (sp.hostname or "").lower() == base_host and full not in script_urls:
            script_urls.append(full)
    for su in script_urls[:max_scripts]:
        with contextlib.suppress(Exception):
            js_resp = await transport.request("GET", su)
            if js_resp.status_code == 200 and js_resp.text:
                combined_text.append(js_resp.text[:_MAX_JS_BYTES])
                out["scripts_inspected"] += 1

    blob = "\n".join(combined_text)
    trackers = _extract_trackers(blob)
    out["trackers"] = {k: v for k, v in trackers.items() if v}
    out["emails"] = sorted({m.lower() for m in _EMAIL_RE.findall(blob)})[:20]
    out["telegram_links"] = sorted(set(_TG_RE.findall(blob)))[:15]
    out["api_paths"] = sorted(set(_API_PATH_RE.findall(blob)))[:20]
    out["buckets"] = sorted(set(_BUCKET_RE.findall(blob)))[:15]

    sub_re = re.compile(rf"\b([A-Za-z0-9-]+\.{re.escape(reg_dom)})\b", re.IGNORECASE)
    subs = {
        m.lower()
        for m in sub_re.findall(blob)
        if m.lower() != base_host and m.lower() != reg_dom
    }
    out["subdomains"] = sorted(subs)[:20]
    return out


async def extract_github_commit_emails(username: str, transport: AsyncTransport) -> dict[str, Any]:
    """Single passive GET of GitHub public events to extract non-noreply commit author emails."""
    clean = username.strip().lstrip("@")
    out: dict[str, Any] = {"username": clean, "authors": [], "repos": []}
    if not clean:
        return out
    headers = {"Accept": "application/vnd.github+json"}
    if tok := os.environ.get("GITHUB_TOKEN", "").strip():
        headers["Authorization"] = f"Bearer {tok}"
    try:
        resp = await transport.request(
            "GET",
            f"https://api.github.com/users/{quote(clean)}/events/public?per_page=30",
            headers=headers,
        )
        if resp.status_code >= 400:
            out["error"] = f"HTTP {resp.status_code}"
            return out
        events = json.loads(resp.text or "[]")
    except Exception as exc:  # noqa: BLE001 - isolate passive API errors
        out["error"] = str(exc)
        return out

    authors: dict[str, str] = {}
    repos: set[str] = set()
    for ev in events if isinstance(events, list) else []:
        if not isinstance(ev, dict):
            continue
        repo_name = str((ev.get("repo") or {}).get("name") or "").strip()
        if repo_name:
            repos.add(f"https://github.com/{repo_name}")
        if ev.get("type") != "PushEvent":
            continue
        for commit in (ev.get("payload") or {}).get("commits") or []:
            if not isinstance(commit, dict):
                continue
            auth = commit.get("author") or {}
            em = str(auth.get("email") or "").strip().lower()
            nm = str(auth.get("name") or "").strip()
            if em and "@" in em and not em.endswith("@users.noreply.github.com"):
                authors.setdefault(em, nm)

    out["authors"] = [{"email": em, "name": nm} for em, nm in sorted(authors.items())]
    out["repos"] = sorted(repos)[:20]
    return out


def extract_doc_metadata(raw_bytes: bytes, filename: str) -> dict[str, str]:
    """Pure stdlib metadata extractor for .docx/.xlsx/.pptx (OOXML) and .pdf."""
    ext = os.path.splitext((filename or "").lower())[1]
    meta: dict[str, str] = {}
    if ext in (".docx", ".xlsx", ".pptx"):
        with (
            contextlib.suppress(zipfile.BadZipFile, ET.ParseError, KeyError, OSError),
            zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf,
        ):
                if "docProps/core.xml" in zf.namelist():
                    root = ET.fromstring(zf.read("docProps/core.xml"))
                    for elem in root:
                        tag = elem.tag.split("}", 1)[-1]
                        if tag in ("creator", "lastModifiedBy", "created", "modified", "title") and elem.text:
                            meta[tag] = elem.text.strip()[:200]
    elif ext == ".pdf":
        text = raw_bytes[:524288].decode("latin-1", errors="ignore")
        for key in ("Author", "Creator", "Producer", "CreationDate", "ModDate"):
            if m := re.search(rf"/{key}\s*\(([^)]*)\)", text):
                val = m.group(1).strip()
                if val:
                    meta[key.lower()] = val[:200]
    return meta


async def trace_btc_address(
    address: str,
    transport: AsyncTransport,
    *,
    min_sats: int = 1000,
    limit: int = 10,
) -> dict[str, Any]:
    """Passive mempool.space lookup aggregating counterparties while filtering dust (< min_sats)."""
    addr = address.strip()
    out: dict[str, Any] = {
        "address": addr,
        "incoming": [],
        "outgoing": [],
        "filtered_dust_count": 0,
    }
    if not addr:
        return out
    try:
        resp = await transport.request("GET", f"https://mempool.space/api/address/{quote(addr)}/txs")
        if resp.status_code >= 400:
            out["error"] = f"HTTP {resp.status_code}"
            return out
        txs = json.loads(resp.text or "[]")
    except Exception as exc:  # noqa: BLE001 - graceful skip on network/rate limit
        out["error"] = str(exc)
        return out

    inc: dict[str, dict[str, int]] = {}
    outg: dict[str, dict[str, int]] = {}
    dust = 0

    for tx in txs if isinstance(txs, list) else []:
        if not isinstance(tx, dict):
            continue
        vin_addrs: list[tuple[str, int]] = []
        for vin in tx.get("vin") or []:
            prev = (vin or {}).get("prevout") or {}
            a = str(prev.get("scriptpubkey_address") or "").strip()
            v = int(prev.get("value") or 0)
            if a:
                vin_addrs.append((a, v))
        vout_addrs: list[tuple[str, int]] = []
        for vout in tx.get("vout") or []:
            a = str((vout or {}).get("scriptpubkey_address") or "").strip()
            v = int((vout or {}).get("value") or 0)
            if a:
                vout_addrs.append((a, v))

        is_sender = any(a == addr for a, _ in vin_addrs)
        is_receiver = any(a == addr for a, _ in vout_addrs)

        if is_sender:
            for a, v in vout_addrs:
                if a == addr:
                    continue
                if v < min_sats:
                    dust += 1
                    continue
                slot = outg.setdefault(a, {"sats": 0, "tx_count": 0})
                slot["sats"] += v
                slot["tx_count"] += 1
        elif is_receiver:
            received_val = sum(v for a, v in vout_addrs if a == addr)
            if received_val < min_sats:
                dust += 1
                continue
            for a, _ in vin_addrs:
                if a == addr:
                    continue
                slot = inc.setdefault(a, {"sats": 0, "tx_count": 0})
                slot["sats"] += received_val
                slot["tx_count"] += 1

    out["filtered_dust_count"] = dust
    out["incoming"] = [
        {"address": a, "sats": d["sats"], "tx_count": d["tx_count"]}
        for a, d in sorted(inc.items(), key=lambda kv: (-kv[1]["sats"], kv[0]))[:limit]
    ]
    out["outgoing"] = [
        {"address": a, "sats": d["sats"], "tx_count": d["tx_count"]}
        for a, d in sorted(outg.items(), key=lambda kv: (-kv[1]["sats"], kv[0]))[:limit]
    ]
    return out
