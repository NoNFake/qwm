"""Offline tests for migrated OsintWebTool search/dork engine, parsers, CircuitBreaker, and enrichment."""

import base64

from osint_recon import (
    AsyncTransport,
    CircuitBreaker,
    HttpResponse,
    ProbeStatus,
    SearchHit,
    build_email_dorks,
    build_full_dorks,
    build_nickname_dorks,
    dedupe_hits,
    detect_input_type,
    extract_domains_from_hits,
    extract_emails_from_hits,
    extract_usernames_from_email,
    search_dorks,
)


def test_migrated_dork_builders_and_enrichment() -> None:
    dorks = build_full_dorks(
        names=["Alice Doe"],
        emails=["alice@corp.example"],
        nicknames=["alice_dev"],
        platforms=["Instagram", "Telegram", "Twitter/X"],
    )
    assert len(dorks) == 9
    assert any("site:instagram.com" in d.query for d in dorks)
    assert any("site:twitter.com OR site:x.com" in d.query for d in dorks)
    assert any("site:t.me" in d.query for d in dorks)

    assert len(build_email_dorks("a@b.com", platforms=["GitHub"])) == 1
    assert len(build_nickname_dorks("alice_dev", platforms=["Linktree"])) == 1

    hits = [
        SearchHit("Post 1", "https://example.org/post/", "Contact alice@corp.example"),
        SearchHit("Dup", "https://example.org/post", "dup"),
    ]
    uniq = dedupe_hits(hits)
    assert len(uniq) == 1
    assert extract_emails_from_hits(uniq) == ["alice@corp.example"]
    assert "example.org" in extract_domains_from_hits(uniq)
    assert "alice" in extract_usernames_from_email("alice.dev@corp.example")
    assert detect_input_type("alice@corp.example") == "email"
    assert detect_input_type("+380665521451") == "phone"
    assert detect_input_type("192.0.2.1") == "ip"
    assert detect_input_type("corp.example") == "domain"
    assert detect_input_type("alice_dev") == "username"


def test_circuit_breaker() -> None:
    cb = CircuitBreaker(threshold=2, cooldown=60.0)
    assert cb.is_open() is False
    assert cb.record(success=False) is False
    assert cb.record(success=False) is True
    assert cb.is_open() is True
    cb.record(success=True)
    assert cb.is_open() is False


async def test_search_dorks_ddg_and_bing_fallback() -> None:
    u_enc = "a1" + base64.urlsafe_b64encode(b"https://www.instagram.com/alice_dev/").decode().rstrip("=")

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        if "html.duckduckgo.com" in url:
            return HttpResponse(202, url, {}, "<html><script src='anomaly.js'></script>bots use DuckDuckGo</html>")
        if "www.bing.com/search" in url:
            html_b = (
                f'<ol id="b_results"><li class="b_algo"><h2><a href="https://www.bing.com/ck/a?!&&u={u_enc}">Alice IG</a></h2>'
                '<div class="b_caption"><p>Profile alice_dev</p></div></li></ol>'
            )
            return HttpResponse(200, url, {"content-type": "text/html"}, html_b)
        return HttpResponse(404, url, {}, "")

    transport = AsyncTransport(request_fn=mock_req)
    res = await search_dorks(['"alice_dev" site:instagram.com'], transport=transport)
    assert len(res) == 1
    assert res[0].status == ProbeStatus.FOUND
    assert res[0].url == "https://www.instagram.com/alice_dev/"
    assert res[0].extracted["hits"][0]["source"] == "bing"


async def test_search_dorks_drops_unmatched_bing_fallback_noise() -> None:
    noise_urls = [
        ("https://chatgpt.com/overview", "ChatGPT", "Try ChatGPT online"),
        ("https://www.zhihu.com/question/1", "Zhihu Q&A", "Unrelated answer"),
        ("https://www.dhl.com/tracking", "DHL Express", "Track your parcel"),
    ]

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        if "www.bing.com/search" in url:
            items = []
            for target_u, title, snip in noise_urls:
                u_enc = "a1" + base64.urlsafe_b64encode(target_u.encode()).decode().rstrip("=")
                items.append(
                    f'<li class="b_algo"><h2><a href="https://www.bing.com/ck/a?!&&u={u_enc}">{title}</a></h2>'
                    f'<div class="b_caption"><p>{snip}</p></div></li>'
                )
            return HttpResponse(200, url, {"content-type": "text/html"}, f'<ol id="b_results">{"".join(items)}</ol>')
        return HttpResponse(404, url, {}, "")

    transport = AsyncTransport(request_fn=mock_req)
    res = await search_dorks(['"<redacted>" site:instagram.com', '"+380665521451"'], transport=transport)
    assert len(res) == 2
    assert all(r.status == ProbeStatus.NOT_FOUND for r in res)
    assert all(r.extracted["hits"] == [] for r in res)


async def test_search_engine_ddg_403_and_breaker_fallthrough() -> None:
    from osint_recon.search.engine import SearchEngine

    calls: list[str] = []

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        calls.append(url)
        if "html.duckduckgo.com" in url:
            return HttpResponse(403, url, {}, "<html><title>Attention Required</title>cf-browser-verification</html>")
        if "lite.duckduckgo.com" in url:
            lite_html = (
                '<table><tr><td><a class="result-link" href="https://github.com/alice_dev">alice_dev GitHub</a></td></tr>'
                '<tr><td class="result-snippet">Python developer alice_dev</td></tr></table>'
            )
            return HttpResponse(200, url, {"content-type": "text/html"}, lite_html)
        return HttpResponse(404, url, {}, "")

    transport = AsyncTransport(request_fn=mock_req)
    engine = SearchEngine(transport, min_interval=0.0, breaker=CircuitBreaker(threshold=1, cooldown=60.0))

    hits1, st1, err1 = await engine.execute_search('"alice_dev" site:github.com')
    assert st1 == ProbeStatus.FOUND and err1 is None and len(hits1) == 1
    assert hits1[0].url == "https://github.com/alice_dev"

    # Second call: ddg_html breaker is now open, must still fall through to ddg_lite without calling ddg_html
    calls.clear()
    hits2, st2, _ = await engine.execute_search('"alice_dev" site:github.com')
    assert st2 == ProbeStatus.FOUND and len(hits2) == 1
    assert all("html.duckduckgo.com" not in u for u in calls), calls

    # Startpage fallback when DDG/Bing/Mojeek all return 403/404
    async def mock_sp(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        if "startpage.com" in url:
            sp_html = (
                '<a class="w-gl__result-title" href="https://github.com/alice_dev">alice_dev Startpage</a>'
                '<p class="w-gl__description">Python dev alice_dev</p>'
            )
            return HttpResponse(200, url, {"content-type": "text/html"}, sp_html)
        return HttpResponse(403, url, {}, "blocked")

    sp_engine = SearchEngine(AsyncTransport(request_fn=mock_sp), min_interval=0.0)
    sp_hits, sp_st, _ = await sp_engine.execute_search('"alice_dev" site:github.com')
    assert sp_st == ProbeStatus.FOUND and len(sp_hits) == 1 and sp_hits[0].source == "startpage"


async def test_search_engine_api_cascade_searxng_and_serper(monkeypatch) -> None:
    import json

    from osint_recon.search.engine import SearchEngine

    seen_urls: list[str] = []

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        seen_urls.append(url)
        if "searx.local/search" in url:
            return HttpResponse(200, url, {}, json.dumps({"results": [{"title": "SX", "url": "https://github.com/sx_user", "content": "bio"}]}))
        if "google.serper.dev/search" in url:
            return HttpResponse(200, url, {}, json.dumps({"organic": [{"title": "SP", "link": "https://github.com/sp_user", "snippet": "bio"}]}))
        return HttpResponse(500, url, {}, "")

    monkeypatch.setenv("QWM_SEARXNG_URL", "https://searx.local")
    eng = SearchEngine(AsyncTransport(request_fn=mock_req), min_interval=0.0)
    hits, st, _ = await eng.execute_search("sx_user")
    assert st == ProbeStatus.FOUND and hits[0].source == "searxng"
    assert all("duckduckgo.com" not in u for u in seen_urls)

    monkeypatch.delenv("QWM_SEARXNG_URL")
    monkeypatch.setenv("SERPER_API_KEY", "test-key")
    seen_urls.clear()
    hits2, st2, _ = await eng.execute_search("sp_user")
    assert st2 == ProbeStatus.FOUND and hits2[0].source == "serper"
    assert all("duckduckgo.com" not in u for u in seen_urls)
