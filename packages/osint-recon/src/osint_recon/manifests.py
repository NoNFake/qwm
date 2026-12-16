"""Declarative manifest loader and probe evaluator."""

import json
import re
from contextlib import suppress
from importlib import resources
from pathlib import Path
from typing import Any, Literal

from .extractors import HtmlDocument, evaluate_json_checks, is_soft_404, run_extractors
from .handlers import get_handler
from .models import HttpResponse, ProbeResult, ProbeStatus, SiteManifest
from .transport import AsyncTransport, classify_transport_block

_MANIFEST_FILES: dict[str, str] = {
    "username": "username_sites.json",
    "email": "email_sites.json",
    "phone": "phone_sites.json",
}

_LOGIN_REQUIRED_PLATFORMS = frozenset(
    {"instagram", "tiktok", "threads", "x", "pinterest", "vk", "spotify", "twitch", "youtube", "linktree", "taplink", "beacons"}
)


def render_template(value: Any, ctx: dict[str, str]) -> Any:
    """Recursively substitute `{key}` placeholders using ctx without failing on literal braces."""
    if isinstance(value, str):
        out = value
        for k, v in ctx.items():
            out = out.replace("{" + k + "}", str(v))
        return out
    if isinstance(value, list):
        return [render_template(item, ctx) for item in value]
    if isinstance(value, dict):
        return {k: render_template(v, ctx) for k, v in value.items()}
    return value


def _to_manifest(raw: dict[str, Any], default_vector: Literal["username", "email", "phone"]) -> SiteManifest:
    return SiteManifest(
        platform=str(raw["platform"]),
        vector=raw.get("vector") or default_vector,
        url=str(raw["url"]),
        tier=str(raw.get("tier") or "core"),
        category=str(raw.get("category") or "other"),
        method=str(raw.get("method") or "GET").upper(),
        profile_url=raw.get("profile_url"),
        headers=dict(raw.get("headers") or {}),
        json_body=raw.get("json_body"),
        form_body=dict(raw["form_body"]) if raw.get("form_body") is not None else None,
        valid_statuses=[int(s) for s in (raw.get("valid_statuses") or [200])],
        invalid_statuses=[int(s) for s in (raw.get("invalid_statuses") or [404, 410])],
        response_type=str(raw.get("response_type") or "auto"),  # type: ignore[arg-type]
        json_found_checks=list(raw.get("json_found_checks") or []),
        json_not_found_checks=list(raw.get("json_not_found_checks") or []),
        found_regexes=list(raw.get("found_regexes") or []),
        not_found_regexes=list(raw.get("not_found_regexes") or []),
        require_selector_in_html=bool(raw.get("require_selector_in_html", False)),
        extractors=dict(raw.get("extractors") or {}),
        handler=raw.get("handler"),
        handler_config=dict(raw.get("handler_config") or {}),
    )


def load_manifests(
    vector: Literal["username", "email", "phone"],
    *,
    tier: Literal["core", "all"] = "core",
    platforms: list[str] | None = None,
    manifest_path: Path | None = None,
) -> list[SiteManifest]:
    """Load declarative SiteManifest entries from package data JSON or a custom file path."""
    if manifest_path is not None:
        raw_items = json.loads(manifest_path.read_text(encoding="utf-8"))
    else:
        fname = _MANIFEST_FILES[vector]
        raw_text = resources.files("osint_recon.data").joinpath(fname).read_text(encoding="utf-8")
        raw_items = json.loads(raw_text)

    wanted = {p.strip().lower() for p in platforms if p.strip()} if platforms else None
    out: list[SiteManifest] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        m = _to_manifest(item, vector)
        if wanted is not None:
            if m.platform.lower() not in wanted:
                continue
        elif tier == "core" and m.tier != "core":
            continue
        out.append(m)
    return out


def evaluate_manifest_response(
    manifest: SiteManifest,
    selector: str,
    target_url: str,
    resp: HttpResponse,
) -> ProbeResult:
    """Evaluate an HttpResponse against a SiteManifest into a typed ProbeResult."""
    if block_status := classify_transport_block(resp):
        return ProbeResult(
            platform=manifest.platform,
            vector=manifest.vector,
            selector=selector,
            status=block_status,
            url=target_url,
            http_status=resp.status_code,
        )

    if resp.status_code in manifest.invalid_statuses:
        return ProbeResult(
            platform=manifest.platform,
            vector=manifest.vector,
            selector=selector,
            status=ProbeStatus.NOT_FOUND,
            url=target_url,
            http_status=resp.status_code,
        )

    if resp.status_code not in manifest.valid_statuses:
        status = ProbeStatus.NOT_FOUND if resp.status_code == 404 else ProbeStatus.ERROR
        return ProbeResult(
            platform=manifest.platform,
            vector=manifest.vector,
            selector=selector,
            status=status,
            url=target_url,
            http_status=resp.status_code,
            error=f"unexpected HTTP {resp.status_code}" if status == ProbeStatus.ERROR else None,
        )

    raw_text = resp.text or ""
    low_text = raw_text.lower()
    ctype = resp.headers.get("content-type", "").lower()
    is_json = manifest.response_type == "json" or (
        manifest.response_type == "auto" and ("json" in ctype or raw_text.lstrip().startswith(("{", "[")))
    )

    json_data = resp.json() if is_json else None
    if is_json:
        if json_data is None:
            if manifest.json_found_checks:
                return ProbeResult(
                    platform=manifest.platform,
                    vector=manifest.vector,
                    selector=selector,
                    status=ProbeStatus.NOT_FOUND,
                    url=target_url,
                    http_status=resp.status_code,
                )
        else:
            if manifest.json_not_found_checks and evaluate_json_checks(json_data, manifest.json_not_found_checks):
                return ProbeResult(
                    platform=manifest.platform,
                    vector=manifest.vector,
                    selector=selector,
                    status=ProbeStatus.NOT_FOUND,
                    url=target_url,
                    http_status=resp.status_code,
                )
            if manifest.json_found_checks and not evaluate_json_checks(json_data, manifest.json_found_checks):
                return ProbeResult(
                    platform=manifest.platform,
                    vector=manifest.vector,
                    selector=selector,
                    status=ProbeStatus.NOT_FOUND,
                    url=target_url,
                    http_status=resp.status_code,
                )

    for ind in manifest.not_found_regexes:
        if ind.startswith("re:"):
            with suppress(re.error):
                if re.search(ind[3:], raw_text, flags=re.IGNORECASE | re.DOTALL):
                    return ProbeResult(
                        platform=manifest.platform,
                        vector=manifest.vector,
                        selector=selector,
                        status=ProbeStatus.NOT_FOUND,
                        url=target_url,
                        http_status=resp.status_code,
                    )
        elif ind.lower() in low_text:
            return ProbeResult(
                platform=manifest.platform,
                vector=manifest.vector,
                selector=selector,
                status=ProbeStatus.NOT_FOUND,
                url=target_url,
                http_status=resp.status_code,
            )

    if manifest.found_regexes:
        matched_any = False
        for pat in manifest.found_regexes:
            with suppress(re.error):
                if re.search(pat, raw_text, flags=re.IGNORECASE | re.DOTALL):
                    matched_any = True
                    break
        if not matched_any:
            return ProbeResult(
                platform=manifest.platform,
                vector=manifest.vector,
                selector=selector,
                status=ProbeStatus.NOT_FOUND,
                url=target_url,
                http_status=resp.status_code,
            )

    doc: HtmlDocument | None = None
    is_html = manifest.response_type == "html" or (
        manifest.response_type == "auto" and not is_json and ("<html" in low_text or "<title" in low_text or "html" in ctype)
    )
    if is_html:
        doc = HtmlDocument.parse(raw_text)
        if is_soft_404(doc, raw_text, manifest.not_found_regexes):
            return ProbeResult(
                platform=manifest.platform,
                vector=manifest.vector,
                selector=selector,
                status=ProbeStatus.NOT_FOUND,
                url=target_url,
                http_status=resp.status_code,
            )
        if manifest.require_selector_in_html or manifest.platform.lower() in _LOGIN_REQUIRED_PLATFORMS:
            hay = " ".join(
                [
                    doc.title,
                    doc.meta.get("og:title", ""),
                    doc.meta.get("og:description", ""),
                    doc.meta.get("description", ""),
                    json.dumps(doc.next_data or {}, ensure_ascii=False),
                    json.dumps(doc.json_ld or [], ensure_ascii=False),
                ]
            ).lower()
            clean_sel = selector.lstrip("@").lower()
            if clean_sel and clean_sel not in hay:
                return ProbeResult(
                    platform=manifest.platform,
                    vector=manifest.vector,
                    selector=selector,
                    status=ProbeStatus.NOT_FOUND,
                    url=target_url,
                    http_status=resp.status_code,
                )

    extracted = run_extractors(manifest.extractors, resp=resp, doc=doc, json_data=json_data)
    return ProbeResult(
        platform=manifest.platform,
        vector=manifest.vector,
        selector=selector,
        status=ProbeStatus.FOUND,
        url=target_url,
        extracted=extracted,
        http_status=resp.status_code,
    )


async def execute_manifest_probe(
    manifest: SiteManifest,
    selector: str,
    ctx: dict[str, str],
    transport: AsyncTransport,
) -> ProbeResult:
    """Execute one declarative or custom-handler SiteManifest probe safely."""
    if manifest.handler:
        fn = get_handler(manifest.handler)
        if fn is None:
            return ProbeResult(
                platform=manifest.platform,
                vector=manifest.vector,
                selector=selector,
                status=ProbeStatus.ERROR,
                url=render_template(manifest.profile_url or manifest.url, ctx),
                error=f"unknown handler: {manifest.handler!r}",
            )
        try:
            return await fn(manifest, selector, ctx, transport)
        except Exception as exc:  # noqa: BLE001 - isolate third-party/plugin handler failures per platform
            return ProbeResult(
                platform=manifest.platform,
                vector=manifest.vector,
                selector=selector,
                status=ProbeStatus.ERROR,
                url=render_template(manifest.profile_url or manifest.url, ctx),
                error=f"{type(exc).__name__}: {exc}",
            )

    req_url = str(render_template(manifest.url, ctx))
    out_url = str(render_template(manifest.profile_url, ctx)) if manifest.profile_url else req_url
    headers = dict(render_template(manifest.headers, ctx))
    json_body = render_template(manifest.json_body, ctx)
    form_body = render_template(manifest.form_body, ctx)

    try:
        resp = await transport.request(
            manifest.method,
            req_url,
            headers=headers,
            json_body=json_body,
            form_body=form_body,
        )
    except Exception as exc:  # noqa: BLE001 - normalize curl_cffi/aiohttp/httpx/OS transport errors
        return ProbeResult(
            platform=manifest.platform,
            vector=manifest.vector,
            selector=selector,
            status=ProbeStatus.ERROR,
            url=out_url,
            error=f"{type(exc).__name__}: {exc}",
        )

    res = evaluate_manifest_response(manifest, selector, out_url, resp)
    if res.status == ProbeStatus.FOUND and not res.url:
        res.url = resp.url or out_url
    return res
