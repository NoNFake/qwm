"""Offline tests for phonenumbers decomposition, messenger/lookup probes, and phone-variant dorks."""

import json
import tempfile
from pathlib import Path

from osint_recon import AsyncTransport, HttpResponse, ProbeStatus, load_manifests, parse_phone, scan_phone


def test_parse_phone_decomposition_and_variants() -> None:
    info = parse_phone("+380665521451")
    assert info.valid is True
    assert info.e164 == "+380665521451"
    assert info.country_code == "380"
    assert info.national_number == "665521451"
    assert info.digits == "380665521451"
    assert info.region_code == "UA"
    assert info.line_type == "mobile"
    assert any("Kyiv" in tz for tz in info.timezones)
    assert "+380665521451" in info.variants
    assert "665521451" in info.variants
    assert info.pivot_urls == {
        "telegram": "https://t.me/+380665521451",
        "whatsapp": "https://wa.me/380665521451",
    }

    nat = parse_phone("066-552-14-51", default_region="UA")
    assert nat.valid is True and nat.e164 == "+380665521451"

    phone_plats = {m.platform for m in load_manifests("phone", tier="all")}
    assert "telegram_phone" not in phone_plats and "whatsapp_phone" not in phone_plats


async def test_scan_phone_with_custom_cc_nsn_probe_pivot_urls_and_dorks() -> None:
    seen_payloads: list[object] = []

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, form_body, timeout)
        if url == "https://invite.viber.com/?number=%2B380665521451":
            return HttpResponse(200, url, {"content-type": "text/html"}, "<html><body>page not found</body></html>")
        if url == "https://lookup.example/v1/phone":
            seen_payloads.append(json_body)
            return HttpResponse(
                200,
                url,
                {"content-type": "application/json"},
                json.dumps({"registered": True, "masked_email": "a***@ukr.net"}),
            )
        if "html.duckduckgo.com/html/" in url:
            return HttpResponse(
                200,
                url,
                {"content-type": "text/html"},
                '<div class="result"><a class="result__a" href="https://forum.example/u/1">Phone mention</a>'
                '<a class="result__snippet">call +380665521451</a></div>',
            )
        return HttpResponse(404, url, {}, "{}")

    transport = AsyncTransport(request_fn=mock_req)
    with tempfile.TemporaryDirectory() as d:
        mp = Path(d) / "phone.json"
        mp.write_text(
            json.dumps([
                {
                    "platform": "cc_nsn_service",
                    "vector": "phone",
                    "tier": "core",
                    "method": "POST",
                    "url": "https://lookup.example/v1/phone",
                    "json_body": {"country_code": "{country_code}", "national_number": "{national_number}"},
                    "response_type": "json",
                    "json_found_checks": [{"path": "registered", "op": "equals", "value": True}],
                    "extractors": {"masked_email": "json:masked_email"},
                }
            ]),
            encoding="utf-8",
        )
        custom_res = await scan_phone("+380665521451", manifest_path=mp, include_dorks=False, transport=transport)
        by_p = {r.platform: r for r in custom_res}
        assert by_p["phonenumbers"].status == ProbeStatus.FOUND
        assert by_p["phonenumbers"].extracted["country_code"] == "380"
        assert by_p["phonenumbers"].extracted["pivot_urls"] == {
            "telegram": "https://t.me/+380665521451",
            "whatsapp": "https://wa.me/380665521451",
        }
        assert by_p["cc_nsn_service"].status == ProbeStatus.FOUND
        assert by_p["cc_nsn_service"].extracted["masked_email"] == "a***@ukr.net"
        assert seen_payloads == [{"country_code": "380", "national_number": "665521451"}]

    default_res = await scan_phone("+380665521451", include_dorks=True, transport=transport)
    by_def = {r.platform: r for r in default_res if r.vector == "phone"}
    assert "telegram_phone" not in by_def and "whatsapp_phone" not in by_def
    assert by_def["phonenumbers"].extracted["pivot_urls"]["whatsapp"] == "https://wa.me/380665521451"
    assert by_def["viber_link"].status == ProbeStatus.NOT_FOUND
    search_res = [r for r in default_res if r.vector == "search"]
    assert search_res and any(r.status == ProbeStatus.FOUND for r in search_res)
