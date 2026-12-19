"""Offline tests for manifest linting and optional browser fallback on WAF responses."""

import json

from osint_recon import (
    AsyncTransport,
    HttpResponse,
    TransportConfig,
    validate_builtin_manifests,
    validate_manifest_entries,
)
from osint_recon.cli import run_cli


def test_builtin_manifests_validate_clean_and_linter_reports_errors() -> None:
    rep = validate_builtin_manifests()
    assert rep["ok"] is True and not rep["errors"], rep
    assert rep["counts"]["username_valid"] == rep["counts"]["username"]

    bad = [
        {
            "platform": "dup",
            "vector": "username",
            "url": "https://example.org/{bad_placeholder}",
            "handler": "does_not_exist",
            "response_type": "nonsense",
            "found_regexes": ["("],
            "not_found_regexes": ["re:["],
            "json_found_checks": [{"path": "x", "op": "bogus"}],
            "extractors": {"bio": "unknown:value"},
        },
        {"platform": "dup", "vector": "username", "url": "https://example.org/{username}"},
        {"platform": "good", "vector": "username", "url": "https://example.org/{username}"},
    ]
    valid, errors = validate_manifest_entries(bad, "username")
    assert valid == 1 and len(errors) >= 8, errors
    assert any("unknown placeholders" in e for e in errors)
    assert any("unknown handler" in e for e in errors)
    assert any("duplicate platform" in e for e in errors)


async def test_cli_validate_command() -> None:
    code, out = await run_cli(["validate", "--json"])
    assert code == 0
    parsed = json.loads(out)
    assert parsed["ok"] is True and parsed["counts"]["username"] >= 500


async def test_browser_fallback_only_on_waf_when_enabled() -> None:
    calls: list[str] = []

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        if url.endswith("/blocked"):
            return HttpResponse(403, url, {"content-type": "text/html"}, "<html><title>Just a moment...</title>cf-browser-verification</html>")
        return HttpResponse(200, url, {"content-type": "text/html"}, "<html><body>plain ok</body></html>")

    async def browser_fn(url: str, timeout: float) -> HttpResponse:
        _ = timeout
        calls.append(url)
        return HttpResponse(200, url, {"content-type": "text/html"}, "<html><body>rendered profile</body></html>")

    off = AsyncTransport(TransportConfig(render_js=False), request_fn=mock_req, browser_fn=browser_fn)
    res_off = await off.request("GET", "https://example.org/blocked")
    assert res_off.status_code == 403 and not calls

    on = AsyncTransport(TransportConfig(render_js=True), request_fn=mock_req, browser_fn=browser_fn)
    res_on = await on.request("GET", "https://example.org/blocked")
    assert res_on.status_code == 200 and "rendered profile" in res_on.text and calls == ["https://example.org/blocked"]
    res_plain = await on.request("GET", "https://example.org/open")
    assert res_plain.status_code == 200 and "plain ok" in res_plain.text and len(calls) == 1


def test_proxy_candidates_and_round_robin_selection() -> None:
    cfg = TransportConfig(proxy="http://a.example:8080, http://b.example:8080")
    assert cfg.proxy_candidates() == ["http://a.example:8080", "http://b.example:8080"]
    assert cfg.resolved_proxy() == "http://a.example:8080"
    tr = AsyncTransport(cfg)
    assert [tr._next_proxy() for _ in range(4)] == [
        "http://a.example:8080",
        "http://b.example:8080",
        "http://a.example:8080",
        "http://b.example:8080",
    ]
