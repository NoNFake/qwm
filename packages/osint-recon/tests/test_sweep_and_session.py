"""Offline tests for 2-wave investigate_case sweep and session cookie vault."""

import json

from osint_recon import AsyncTransport, HttpResponse, TransportConfig, investigate_case


async def test_session_cookie_injection_and_investigate_case(tmp_path, monkeypatch) -> None:
    sess_file = tmp_path / "sessions.json"
    sess_file.write_text(json.dumps({"instagram_sessionid": "ig_secret_123", "x_auth_token": "x_tok_456"}), encoding="utf-8")
    monkeypatch.setenv("QWM_OSINT_SESSIONS", str(sess_file))
    monkeypatch.setenv("QWM_SEARXNG_URL", "https://searx.local")

    seen_cookies: dict[str, str] = {}

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, json_body, form_body, timeout)
        if "Cookie" in headers:
            seen_cookies[url] = headers["Cookie"]
        if "searx.local/search" in url:
            return HttpResponse(200, url, {}, json.dumps({"results": [{"title": "GitHub", "url": "https://github.com/alice_sec", "content": "alice_sec"}]}))
        if "instagram.com" in url:
            return HttpResponse(200, url, {"content-type": "text/html"}, "<html><title>Alice (@alice_sec)</title><meta property='og:description' content='bio'></html>")
        if "api.github.com/users/alice_sec" in url:
            return HttpResponse(
                200,
                url,
                {"content-type": "application/json"},
                json.dumps({"login": "alice_sec", "name": "Alice Sec", "blog": "https://bio.example/alice_sec", "avatar_url": "https://avatars.example/a.png"}),
            )
        if "x.com/homonym_jp" in url:
            return HttpResponse(200, url, {"content-type": "text/html"}, "<html><title>田中</title><meta property='og:description' content='Tokyo'></html>")
        if url == "https://bio.example/alice_sec":
            return HttpResponse(200, url, {"content-type": "text/html"}, "<html><title>Alice Bio</title><body>Contact alice.w2@example.org</body></html>")
        if url == "https://avatars.example/a.png":
            return HttpResponse(200, url, {"content-type": "image/png"}, b"not-an-image")
        return HttpResponse(404, url, {}, "Not Found")

    transport = AsyncTransport(config=TransportConfig(per_host_delay=0.0, concurrency=64), request_fn=mock_req)
    res = await investigate_case(
        "alice_sec",
        brief="Alice in Kharkiv +380665521451",
        transport=transport,
        max_variants=1,
        tier="core",
    )
    assert any("sessionid=ig_secret_123" in ck for ck in seen_cookies.values()), seen_cookies
    assert res["search_backend_status"] == "searxng_ok"
    assert any(p.platform == "github" for p in res["profiles"])
    assert "+380665521451" in res["seeds"]["phones"]
    assert "alice.w2@example.org" in res["discovered_emails"]
