"""Offline tests for username vector probes, permutations, Steam XML, NextData, soft-404, WAF, and 429."""

import json

from osint_recon import (
    AsyncTransport,
    HttpResponse,
    ProbeStatus,
    generate_handle_variants,
    load_manifests,
    scan_username,
)


def test_generate_handle_variants_and_extended_manifests() -> None:
    v_en = generate_handle_variants("Demo_User", max_variants=20, depth=2, deep=True)
    for expected in (
        "demo_user",
        "demouser",
        "demo.user",
        "demo-user",
        "user_demo",
        "userdemo",
        "user.demo",
        "demo",
        "_demo_user_",
        "_user_demo_",
    ):
        assert expected in v_en, (expected, v_en)

    v_ua = generate_handle_variants("Диана Иванова", max_variants=12, depth=1, deep=True)
    assert any("diana" in x for x in v_ua) and any("diyana" in x for x in v_ua)

    core = load_manifests("username", tier="core")
    assert any(m.platform == "threads" for m in core)
    all_mans = load_manifests("username", tier="all")
    assert len(core) >= 35
    assert len(all_mans) > 500


async def test_scan_username_platforms_and_classification() -> None:
    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        if url == "https://api.github.com/users/alice_sec":
            return HttpResponse(
                200,
                url,
                {"content-type": "application/json"},
                json.dumps({"login": "alice_sec", "name": "Alice Sec", "bio": "Researcher", "location": "Kyiv"}),
            )
        if url == "https://linktr.ee/alice_sec":
            html = (
                "<html><head><title>alice_sec | Linktree</title>"
                '<meta property="og:title" content="alice_sec">'
                '<script id="__NEXT_DATA__" type="application/json">'
                '{"props":{"pageProps":{"account":{"description":"All links for alice_sec"}}}}'
                "</script></head><body>alice_sec</body></html>"
            )
            return HttpResponse(200, url, {"content-type": "text/html"}, html)
        if url == "https://steamcommunity.com/id/alice_sec/?xml=1":
            xml = (
                "<profile><steamID64>76561198000000001</steamID64>"
                "<steamID><![CDATA[AliceSteam]]></steamID>"
                "<location>Ukraine</location><summary>FPS player</summary></profile>"
            )
            return HttpResponse(200, url, {"content-type": "application/xml"}, xml)
        if url == "https://medium.com/@alice_sec":
            return HttpResponse(
                200,
                url,
                {"content-type": "text/html"},
                "<html><title>404</title><body>Out of nothing, something. Page not found</body></html>",
            )
        if url.startswith("https://www.instagram.com/alice_sec"):
            return HttpResponse(429, url, {"content-type": "text/html"}, "Too Many Requests")
        if url == "https://x.com/alice_sec":
            return HttpResponse(
                403,
                url,
                {"cf-mitigated": "challenge", "content-type": "text/html"},
                "<html><title>Just a moment...</title><body>cf-browser-verification</body></html>",
            )
        return HttpResponse(404, url, {}, "Not Found")

    transport = AsyncTransport(request_fn=mock_req)
    results = await scan_username(
        "@alice_sec",
        platforms=["github", "linktree", "steam", "medium", "instagram", "x", "gitlab"],
        transport=transport,
    )
    by_plat = {r.platform: r for r in results}

    assert by_plat["github"].status == ProbeStatus.FOUND
    assert by_plat["github"].extracted["display_name"] == "Alice Sec"
    assert by_plat["github"].extracted["location"] == "Kyiv"

    assert by_plat["linktree"].status == ProbeStatus.FOUND
    assert by_plat["linktree"].extracted["next_bio"] == "All links for alice_sec"

    assert by_plat["steam"].status == ProbeStatus.FOUND
    assert by_plat["steam"].extracted["steam_id64"] == "76561198000000001"
    assert by_plat["steam"].extracted["display_name"] == "AliceSteam"

    assert by_plat["medium"].status == ProbeStatus.NOT_FOUND
    assert by_plat["gitlab"].status == ProbeStatus.NOT_FOUND
    assert by_plat["instagram"].status == ProbeStatus.RATE_LIMITED
    assert by_plat["x"].status == ProbeStatus.WAF_BLOCKED


async def test_live_false_positives_and_case_dedupe() -> None:
    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        if url == "https://t.me/alice_ok":
            return HttpResponse(
                200,
                url,
                {"content-type": "text/html"},
                '<html><meta property="og:title" content="Alice OK"><div class="tgme_page_title">Alice OK</div></html>',
            )
        if url == "https://t.me/ghost_logo":
            return HttpResponse(
                200,
                url,
                {"content-type": "text/html"},
                '<html><img src="https://telegram.org/img/t_logo_2x.png"><div class="tgme_page_title">Telegram</div></html>',
            )
        if url == "https://t.me/ghost_contact":
            return HttpResponse(
                200,
                url,
                {"content-type": "text/html"},
                '<html><div class="tgme_page_description">If you have Telegram, you can contact @ghost_contact right away.</div></html>',
            )
        if url == "https://hacker-news.firebaseio.com/v0/user/ghost_logo.json":
            return HttpResponse(200, url, {"content-type": "application/json"}, "null")
        if url == "https://hacker-news.firebaseio.com/v0/user/ghost_text.json":
            return HttpResponse(200, url, {"content-type": "text/html"}, "No such user.")
        if "public.api.bsky.app" in url or "codeforces.com/api/user.info" in url:
            return HttpResponse(400, url, {"content-type": "application/json"}, json.dumps({"error": "InvalidRequest"}))
        if url in ("https://pypi.org/user/ghost_logo/", "https://www.npmjs.com/~ghost_logo"):
            return HttpResponse(404, url, {"content-type": "text/html"}, "<html><title>404 Client Challenge?</title></html>")
        if url.lower() == "https://t.me/demo_user":
            return HttpResponse(
                200,
                "https://t.me/Demo_User",
                {"content-type": "text/html"},
                '<html><meta property="og:title" content="Demo"><div class="tgme_page_title">Demo</div></html>',
            )
        return HttpResponse(404, url, {}, "Not Found")

    transport = AsyncTransport(request_fn=mock_req)
    ok_tg = await scan_username("alice_ok", platforms=["telegram"], transport=transport)
    assert ok_tg[0].status == ProbeStatus.FOUND

    logo_res = {
        r.platform: r
        for r in await scan_username(
            "ghost_logo",
            platforms=["telegram", "hackernews", "bluesky", "codeforces", "pypi", "npm"],
            transport=transport,
        )
    }
    assert logo_res["telegram"].status == ProbeStatus.NOT_FOUND
    assert logo_res["hackernews"].status == ProbeStatus.NOT_FOUND
    assert logo_res["bluesky"].status == ProbeStatus.NOT_FOUND
    assert logo_res["codeforces"].status == ProbeStatus.NOT_FOUND
    assert logo_res["pypi"].status == ProbeStatus.NOT_FOUND
    assert logo_res["npm"].status == ProbeStatus.NOT_FOUND

    c_tg = await scan_username("ghost_contact", platforms=["telegram"], transport=transport)
    assert c_tg[0].status == ProbeStatus.NOT_FOUND

    c_hn = await scan_username("ghost_text", platforms=["hackernews"], transport=transport)
    assert c_hn[0].status == ProbeStatus.NOT_FOUND

    # Case-insensitive duplicate URL collapse across variants (`demo_user` vs `demouser` or mocked same URL)
    from osint_recon.models import ProbeResult
    from osint_recon.vectors.username import _dedupe_probe_results

    mans = load_manifests("username", platforms=["telegram"])
    dup_list = [
        ProbeResult("telegram", "username", "Demo_User", ProbeStatus.FOUND, "https://t.me/Demo_User/", {"display_name": "S"}),
        ProbeResult("telegram", "username", "demo_user", ProbeStatus.FOUND, "https://t.me/demo_user", {"display_name": "S"}),
    ]
    deduped = _dedupe_probe_results(dup_list)
    assert len(deduped) == 1 and mans[0].url == "https://t.me/{username}"

    var_tg = await scan_username("Demo_User", platforms=["telegram"], include_variants=True, transport=transport)
    assert sum(1 for r in var_tg if r.status == ProbeStatus.FOUND) == 1


async def test_extended_tier_requires_username_and_rejects_generic_pages() -> None:
    from osint_recon import SiteManifest, execute_manifest_probe

    ext_man = SiteManifest(
        platform="kitchen_ext",
        vector="username",
        tier="extended",
        category="other",
        url="https://example.org/u/{username}",
        response_type="html",
    )

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        if "bot_check" in url:
            return HttpResponse(200, url, {"content-type": "text/html"}, "<html><title>Making sure you're not a bot!</title><body>Verifying your browser</body></html>")
        if "generic" in url:
            return HttpResponse(200, url, {"content-type": "text/html"}, "<html><title>All recipes | KitchenAid US</title><body>Welcome</body></html>")
        return HttpResponse(
            200,
            url,
            {"content-type": "text/html"},
            '<html><title>Site</title><meta property="og:description" content="Alice bio in Berlin"><body><h1>alice_example</h1></body></html>',
        )

    t = AsyncTransport(request_fn=mock_req)
    assert (await execute_manifest_probe(ext_man, "bot_check", {"username": "bot_check"}, t)).status == ProbeStatus.NOT_FOUND
    assert (await execute_manifest_probe(ext_man, "generic", {"username": "generic"}, t)).status == ProbeStatus.NOT_FOUND
    assert (await execute_manifest_probe(ext_man, "alice_example", {"username": "alice_example"}, t)).status == ProbeStatus.FOUND

    core_wc = SiteManifest(platform="mc_core", vector="username", tier="core", category="gaming", url="https://example.org/mc/{username}", response_type="html")

    async def mock_wc(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        return HttpResponse(200, url, {"content-type": "text/html"}, "<html><title>alice_example - Minecraft Player Profile</title><body></body></html>")

    assert (await execute_manifest_probe(core_wc, "alice_example", {"username": "alice_example"}, AsyncTransport(request_fn=mock_wc))).status == ProbeStatus.NOT_FOUND
