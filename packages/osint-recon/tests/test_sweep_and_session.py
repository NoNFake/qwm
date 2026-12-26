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
            return HttpResponse(200, url, {}, json.dumps({"results": [{"title": "GitHub", "url": "https://github.com/alice_sec", "content": "alice_sec contact alice.snippet@example.org"}]}))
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

    async def fake_tg_resolve(ph: str):
        _ = ph
        return {"user_id": 4242, "username": "alice_tg_resolved", "first_name": "Alice", "last_name": "Ex", "has_photo": False}

    res = await investigate_case(
        "alice_sec",
        brief="Alice in Kharkiv +12025550147",
        transport=transport,
        max_variants=1,
        tier="core",
        tg_resolver=fake_tg_resolve,
    )
    assert any("sessionid=ig_secret_123" in ck for ck in seen_cookies.values()), seen_cookies
    assert res["search_backend_status"].startswith("searxng_ok ("), res["search_backend_status"]
    assert any(p.platform == "github" for p in res["profiles"])
    assert "+12025550147" in res["seeds"]["phones"]
    assert "alice.w2@example.org" in res["discovered_emails"]
    assert "alice.snippet@example.org" not in res["discovered_emails"]
    assert "alice_tg_resolved" in res["discovered_handles"]
    assert any((p.extracted or {}).get("telegram_username") == "alice_tg_resolved" for p in res["phones"])


def test_seed_detection_bounded_dorks_and_passive_host_guard() -> None:
    from osint_recon.sweep import _build_dorks, _extract_seeds, _host_blocked

    seeds = _extract_seeds("12025550147", "")
    assert seeds["phones"] == ["+12025550147"] and seeds["handles"] == []
    assert _extract_seeds("example.com", "")["handles"] == []
    dorks = _build_dorks(_extract_seeds("alice_example", "Alice Berlin alice@example.org"))
    assert len(dorks) >= 15
    assert any(d.query == '"alice_example"' for d in dorks)
    assert any("site:instagram.com" in d.query for d in dorks)
    assert any("site:linktr.ee" in d.query for d in dorks)
    assert _host_blocked("https://example.com/bio", "passive", "*.example.com", "alice") is True
    assert _host_blocked("https://example.com/bio", "active", "*.example.com", "alice") is False
    assert _host_blocked("https://bio.example.org/x", "passive", "*.example.com", "alice") is False
    assert _host_blocked("http://127.0.0.1/x", "active", "", "alice") is True


async def test_brief_explicit_handles_wave2_nav_and_logo_email_filtering() -> None:
    import os

    from osint_recon.sweep import _extract_seeds, is_placeholder_avatar

    seeds = _extract_seeds("Demo_User", "instagram: demo_alt, threads: demo_alt, telegram: @Demo_User, +12025550147")
    assert "demo_alt" in seeds["handles"][:3], seeds["handles"]
    assert "+12025550147" in seeds["phones"], seeds["phones"]
    assert is_placeholder_avatar("https://cdn.example.org/assets/cc-logo.png")
    assert is_placeholder_avatar("https://cdn.example.org/og_fatsecret.png")
    assert not is_placeholder_avatar("https://cdn4.telesco.pe/file/real_avatar.jpg")

    fetched_urls: list[str] = []

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        fetched_urls.append(url)
        if "searx.local/search" in url:
            return HttpResponse(200, url, {}, json.dumps({
                "results": [
                    {"title": "Appian", "url": "https://community.appian.com/discussion-categories-61", "content": "Contact academyonline@appian.com"},
                    {"title": "TG", "url": "https://t.me/s/demo_user", "content": "Channel"},
                ]
            }))
        if "t.me/s/demo_user" in url:
            return HttpResponse(200, url, {"content-type": "text/html"}, "<html><title>Demo_User</title><body>bio</body></html>")
        return HttpResponse(404, url, {}, "")

    t = AsyncTransport(config=TransportConfig(per_host_delay=0.0, concurrency=32), request_fn=mock_req)
    old_sx = os.environ.get("QWM_SEARXNG_URL")
    os.environ["QWM_SEARXNG_URL"] = "https://searx.local"
    try:
        res = await investigate_case("Demo_User", brief="instagram: demo_alt", transport=t, max_variants=2, tier="core")
    finally:
        if old_sx is None:
            os.environ.pop("QWM_SEARXNG_URL", None)
        else:
            os.environ["QWM_SEARXNG_URL"] = old_sx
    assert all("discussion-categories-61" not in u for u in fetched_urls if "searx.local" not in u), fetched_urls
    assert "academyonline@appian.com" not in res["discovered_emails"], res["discovered_emails"]


async def test_recursive_wave3_handle_pivot() -> None:
    import os

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        if "searx.local/search" in url:
            return HttpResponse(200, url, {}, json.dumps({"results": [{"title": "TG", "url": "https://t.me/s/alice_ex", "content": "See @tag_friend_ex"}]}))
        if "t.me/s/alice_ex" in url:
            return HttpResponse(200, url, {"content-type": "text/html"}, "<html><title>Alice</title><body>Check @tag_friend_ex</body></html>")
        if "api.github.com/users/tag_friend_ex" in url:
            return HttpResponse(200, url, {"content-type": "application/json"}, json.dumps({"login": "tag_friend_ex", "name": "Tag Friend"}))
        return HttpResponse(404, url, {}, "")

    t = AsyncTransport(config=TransportConfig(per_host_delay=0.0, concurrency=32), request_fn=mock_req)
    old_sx = os.environ.get("QWM_SEARXNG_URL")
    os.environ["QWM_SEARXNG_URL"] = "https://searx.local"
    try:
        res = await investigate_case("alice_ex", transport=t, max_variants=1, tier="core", max_hops=2)
    finally:
        if old_sx is None:
            os.environ.pop("QWM_SEARXNG_URL", None)
        else:
            os.environ["QWM_SEARXNG_URL"] = old_sx
    assert "tag_friend_ex" in res["pivot_handles"], res["pivot_handles"]
    assert any(p.selector == "tag_friend_ex" and p.platform == "github" for p in res["pivot_profiles"]), res["pivot_profiles"]
