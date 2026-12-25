"""Declarative manifest loader and probe evaluator."""

import json
import re
from contextlib import suppress
from importlib import resources
from pathlib import Path
from typing import Any, Literal

from .extractors import HtmlDocument, evaluate_json_checks, is_soft_404, run_extractors
from .handlers import get_handler, list_handlers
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


_NON_PROFILE_URL_SUBSTRINGS = (
    "username-available",
    "validate/username",
    "usernames/validate",
    "nickavailability",
    "advancedsearch.php",
    "/search/query",
)
_WILDCARD_TITLE_TEMPLATES = (
    "minecraft player profile",
    "siege stats",
    "dot.profile",
    "on bereal",
)


def _is_empty_or_available_json(platform: str, data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    if data.get("isAvailable") is True or data.get("isValid") is True:
        return True
    if data.get("numFound") == 0 or data.get("total") == 0:
        return True
    return platform.lower() == "roblox" and data.get("code") == 0


def evaluate_manifest_response(
    manifest: SiteManifest,
    selector: str,
    target_url: str,
    resp: HttpResponse,
) -> ProbeResult:
    """Evaluate an HttpResponse against a SiteManifest into a typed ProbeResult."""
    url_low = (target_url or "").lower()
    if any(bad in url_low for bad in _NON_PROFILE_URL_SUBSTRINGS):
        return ProbeResult(
            platform=manifest.platform,
            vector=manifest.vector,
            selector=selector,
            status=ProbeStatus.NOT_FOUND,
            url=target_url,
            http_status=resp.status_code,
        )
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
            if _is_empty_or_available_json(manifest.platform, json_data):
                return ProbeResult(
                    platform=manifest.platform,
                    vector=manifest.vector,
                    selector=selector,
                    status=ProbeStatus.NOT_FOUND,
                    url=target_url,
                    http_status=resp.status_code,
                )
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
        if manifest.require_selector_in_html or manifest.platform.lower() in _LOGIN_REQUIRED_PLATFORMS or manifest.tier == "extended":
            hay = " ".join(
                [
                    doc.title,
                    doc.meta.get("og:title", ""),
                    doc.meta.get("og:description", ""),
                    doc.meta.get("description", ""),
                    doc.canonical,
                    " ".join(doc.headings),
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
    if manifest.tier == "extended":
        has_user_field = bool(
            extracted.get("bio")
            or extracted.get("next_bio")
            or extracted.get("avatar_url")
            or extracted.get("links")
            or extracted.get("outbound_links")
        )
        if not has_user_field:
            return ProbeResult(
                platform=manifest.platform,
                vector=manifest.vector,
                selector=selector,
                status=ProbeStatus.NOT_FOUND,
                url=target_url,
                http_status=resp.status_code,
            )
    if doc is not None:
        from .filters import is_template_bio

        title_low = doc.title.strip().lower()
        og_title_low = doc.meta.get("og:title", "").strip().lower()
        bio_val = str(extracted.get("bio") or extracted.get("next_bio") or "").strip()
        is_wc = any(tpl in title_low or tpl in og_title_low for tpl in _WILDCARD_TITLE_TEMPLATES)
        is_tpl_bio = is_template_bio(bio_val) or is_template_bio(doc.meta.get("og:description", ""))
        if is_wc or is_tpl_bio:
            real_bio = bool(bio_val and not is_template_bio(bio_val))
            has_user_data = bool(
                real_bio
                or extracted.get("avatar_url")
                or extracted.get("links")
                or extracted.get("outbound_links")
                or extracted.get("emails")
                or extracted.get("phones")
            )
            if not has_user_data:
                return ProbeResult(
                    platform=manifest.platform,
                    vector=manifest.vector,
                    selector=selector,
                    status=ProbeStatus.NOT_FOUND,
                    url=target_url,
                    http_status=resp.status_code,
                )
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


_VECTOR_PLACEHOLDERS: dict[str, frozenset[str]] = {
    "username": frozenset({"username", "username_lower", "username_quoted"}),
    "email": frozenset({"email", "email_quoted", "email_local", "email_domain", "email_md5"}),
    "phone": frozenset({"e164", "e164_quoted", "country_code", "national_number", "digits", "region_code"}),
}
_VALID_RESPONSE_TYPES = frozenset({"auto", "html", "json", "xml", "text"})
_VALID_CHECK_OPS = frozenset({"exists", "non_empty", "equals", "not_equals", "in", "contains"})
_VALID_EXTRACTOR_SCHEMES = frozenset({"json", "next_data", "jsonld", "meta", "regex", "xml"})
_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z0-9_]+)\}")


def validate_manifest_entries(raw_items: object, vector: str) -> tuple[int, list[str]]:
    """Static lint of one manifest file; returns (valid_count, error lines)."""
    errors: list[str] = []
    if not isinstance(raw_items, list):
        return 0, [f"{vector}: manifest file must be a JSON list"]
    handlers = set(list_handlers())
    allowed_placeholders = _VECTOR_PLACEHOLDERS.get(vector, frozenset())
    seen_platforms: set[str] = set()
    valid = 0
    for idx, item in enumerate(raw_items):
        before = len(errors)
        tag = f"{vector}[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{tag}: entry must be an object")
            continue
        platform = str(item.get("platform") or "").strip()
        if not platform:
            errors.append(f"{tag}: missing 'platform'")
        else:
            tag = f"{vector}:{platform}"
            if platform.lower() in seen_platforms:
                errors.append(f"{tag}: duplicate platform")
            seen_platforms.add(platform.lower())
        url = str(item.get("url") or "").strip()
        if not url:
            errors.append(f"{tag}: missing 'url'")
        for field in ("url", "profile_url"):
            val = item.get(field)
            if isinstance(val, str):
                unknown = set(_PLACEHOLDER_RE.findall(val)) - allowed_placeholders
                if unknown:
                    errors.append(f"{tag}: {field} has unknown placeholders {sorted(unknown)}")
        for field in ("json_body", "form_body", "headers"):
            blob = json.dumps(item.get(field) or {}, ensure_ascii=False)
            unknown = set(_PLACEHOLDER_RE.findall(blob)) - allowed_placeholders
            if unknown:
                errors.append(f"{tag}: {field} has unknown placeholders {sorted(unknown)}")
        if item.get("response_type") is not None and str(item["response_type"]) not in _VALID_RESPONSE_TYPES:
            errors.append(f"{tag}: invalid response_type {item['response_type']!r}")
        if (handler := item.get("handler")) and handler not in handlers:
            errors.append(f"{tag}: unknown handler {handler!r}")
        for check_field in ("json_found_checks", "json_not_found_checks"):
            checks = item.get(check_field) or []
            if not isinstance(checks, list):
                errors.append(f"{tag}: {check_field} must be a list")
                continue
            for chk in checks:
                if not isinstance(chk, dict) or str(chk.get("op") or "non_empty") not in _VALID_CHECK_OPS:
                    errors.append(f"{tag}: bad check in {check_field}: {chk!r}")
        for rx in item.get("found_regexes") or []:
            try:
                re.compile(str(rx))
            except re.error as exc:
                errors.append(f"{tag}: bad regex in found_regexes: {exc}")
        for ind in item.get("not_found_regexes") or []:
            if isinstance(ind, str) and ind.startswith("re:"):
                try:
                    re.compile(ind[3:])
                except re.error as exc:
                    errors.append(f"{tag}: bad regex in not_found_regexes: {exc}")
        for name, spec in (item.get("extractors") or {}).items():
            if not isinstance(spec, str) or ":" not in spec or spec.split(":", 1)[0] not in _VALID_EXTRACTOR_SCHEMES:
                errors.append(f"{tag}: bad extractor {name}={spec!r}")
        if len(errors) == before and platform:
            valid += 1
    return valid, errors


def validate_builtin_manifests() -> dict[str, object]:
    """Validate all built-in manifest files and return counts plus error list."""
    counts: dict[str, int] = {}
    all_errors: list[str] = []
    for vector, fname in _MANIFEST_FILES.items():
        raw_text = resources.files("osint_recon.data").joinpath(fname).read_text(encoding="utf-8")
        raw_items = json.loads(raw_text)
        counts[vector] = len(raw_items) if isinstance(raw_items, list) else 0
        valid, errors = validate_manifest_entries(raw_items, vector)
        counts[f"{vector}_valid"] = valid
        all_errors.extend(errors)
    return {"ok": not all_errors, "counts": counts, "errors": all_errors}
