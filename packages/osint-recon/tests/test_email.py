"""Offline tests for email vector: signup conflict, 2-step login, recovery hints, Gravatar/PGP/Keybase, and CSRF plugin."""

import json
import tempfile
from pathlib import Path

from osint_recon import AsyncTransport, HttpResponse, ProbeStatus, SiteManifest, execute_manifest_probe, scan_email


async def test_email_probes_conflict_twostep_recovery_and_passive() -> None:
    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (headers, form_body, timeout)
        if "spclient.wg.spotify.com" in url:
            return HttpResponse(200, url, {"content-type": "application/json"}, json.dumps({"status": 20}))
        if "login.microsoftonline.com/common/GetCredentialType" in url:
            assert json_body["username"] == "alice@corp.example"
            return HttpResponse(
                200,
                url,
                {"content-type": "application/json"},
                json.dumps({
                    "IfExistsResult": 0,
                    "Credentials": {"HasPassword": True, "HasFido": True, "FederationProtocol": "SAML"},
                }),
            )
        if "auth.services.adobe.com" in url:
            return HttpResponse(
                200,
                url,
                {"content-type": "application/json"},
                json.dumps([{"accountType": "type1", "authenticationMethods": ["password", "google_oauth"]}]),
            )
        if "api.accounts.firefox.com" in url:
            return HttpResponse(200, url, {"content-type": "application/json"}, json.dumps({"exists": False}))
        if "en.gravatar.com" in url:
            return HttpResponse(
                200,
                url,
                {"content-type": "application/json"},
                json.dumps({"entry": [{"displayName": "Alice Corp", "preferredUsername": "alice_c"}]}),
            )
        if "keybase.io" in url:
            return HttpResponse(
                200,
                url,
                {"content-type": "application/json"},
                json.dumps({"completions": [{"components": {"username": {"val": "alice_kb"}, "full_name": {"val": "Alice KB"}}}]}),
            )
        if "keys.openpgp.org" in url:
            return HttpResponse(200, url, {"content-type": "text/plain"}, "info:1:1\npub:CAFEBABE12345678:1:4096:1700::\n")
        if "dns.google/resolve?name=corp.example&type=MX" in url:
            return HttpResponse(200, url, {"content-type": "application/json"}, json.dumps({"Answer": [{"data": "10 aspmx.l.google.com."}]}))
        return HttpResponse(404, url, {}, "{}")

    transport = AsyncTransport(request_fn=mock_req)
    results = await scan_email(
        "Alice@corp.example",
        platforms=["email_verify", "gravatar", "keybase", "pgp_keyserver", "spotify_signup", "office365_credtype", "adobe_ims", "firefox_accounts"],
        transport=transport,
    )
    by_p = {r.platform: r for r in results}

    assert by_p["email_verify"].status == ProbeStatus.FOUND
    assert by_p["email_verify"].extracted["mail_provider"] == "google"
    assert by_p["spotify_signup"].status == ProbeStatus.FOUND
    assert by_p["office365_credtype"].status == ProbeStatus.FOUND
    assert set(by_p["office365_credtype"].extracted["auth_methods"]) == {"password", "passkey", "sso"}
    assert by_p["adobe_ims"].status == ProbeStatus.FOUND
    assert "google_oauth" in by_p["adobe_ims"].extracted["auth_methods"]
    assert by_p["firefox_accounts"].status == ProbeStatus.NOT_FOUND
    assert by_p["gravatar"].extracted["preferred_username"] == "alice_c"
    assert by_p["keybase"].extracted["usernames"] == ["alice_kb"]
    assert by_p["pgp_keyserver"].extracted["pgp_keys"] == ["CAFEBABE12345678"]


async def test_recovery_lookup_and_csrf_plugin_manifest() -> None:
    calls: list[tuple[str, str, dict[str, str], object]] = []

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (form_body, timeout)
        calls.append((method, url, headers, json_body))
        if url == "https://auth.example/login":
            return HttpResponse(
                200,
                url,
                {"set-cookie": "csrf_tok=tok123; Path=/; HttpOnly"},
                '<input type="hidden" name="csrf" value="tok123">',
            )
        if url == "https://auth.example/api/recover":
            assert headers.get("X-CSRF-Token") == "tok123"
            return HttpResponse(
                200,
                url,
                {"content-type": "application/json"},
                json.dumps({"masked_email": "a***e@gmail.com", "masked_phone": "+380 ** *** ** 51"}),
            )
        return HttpResponse(404, url, {}, "{}")

    transport = AsyncTransport(request_fn=mock_req)
    csrf_man = SiteManifest(
        platform="custom_csrf",
        vector="email",
        method="POST",
        url="https://auth.example/api/recover",
        headers={"X-CSRF-Token": "{csrf_token}"},
        json_body={"email": "{email}"},
        response_type="json",
        extractors={"masked_email": "json:masked_email", "masked_phone": "json:masked_phone"},
        handler="csrf_probe",
        handler_config={"csrf_url": "https://auth.example/login", "csrf_cookie": "csrf_tok"},
    )
    res_csrf = await execute_manifest_probe(csrf_man, "alice@example.com", {"email": "alice@example.com"}, transport)
    assert res_csrf.status == ProbeStatus.FOUND
    assert res_csrf.extracted["masked_email"] == "a***e@gmail.com"
    assert res_csrf.extracted["masked_phone"] == "+380 ** *** ** 51"

    with tempfile.TemporaryDirectory() as d:
        mp = Path(d) / "custom_recovery.json"
        mp.write_text(
            json.dumps([
                {
                    "platform": "sample_recovery",
                    "vector": "email",
                    "tier": "core",
                    "method": "POST",
                    "url": "https://auth.example/api/recover",
                    "headers": {"X-CSRF-Token": "tok123"},
                    "json_body": {"identifier": "{email}"},
                    "handler": "recovery_lookup",
                }
            ]),
            encoding="utf-8",
        )
        res_rec = await scan_email("alice@example.com", manifest_path=mp, transport=transport)
        assert len(res_rec) == 1 and res_rec[0].status == ProbeStatus.FOUND
        assert res_rec[0].extracted["masked_email"] == "a***e@gmail.com"
        assert res_rec[0].extracted["masked_phone"] == "+380 ** *** ** 51"
