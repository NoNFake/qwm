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
    assert detect_input_type("+12025550147") == "phone"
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
    res = await search_dorks(['"demo_user" site:instagram.com', '"+12025550147"'], transport=transport)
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

    # Bing fallback when ddg_lite returns 403
    async def mock_bing(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        if "bing.com/search" in url:
            b_html = (
                '<ol><li class="b_algo"><h2><a href="https://github.com/alice_dev">alice_dev Bing</a></h2>'
                '<div class="b_caption"><p>Python dev alice_dev</p></div></li></ol>'
            )
            return HttpResponse(200, url, {"content-type": "text/html"}, b_html)
        return HttpResponse(403, url, {}, "blocked")

    b_engine = SearchEngine(AsyncTransport(request_fn=mock_bing), min_interval=0.0)
    b_hits, b_st, _ = await b_engine.execute_search('"alice_dev" site:github.com')
    assert b_st == ProbeStatus.FOUND and len(b_hits) == 1 and b_hits[0].source == "bing"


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


def test_document_and_telegram_dorks() -> None:
    from osint_recon import build_document_dorks, build_telegram_post_dorks

    docs = build_document_dorks(["alice_example", "alice@example.org"])
    assert len(docs) == 2
    assert "filetype:pdf OR filetype:xls OR filetype:xlsx OR filetype:doc OR filetype:docx" in docs[0].query
    assert "site:docs.google.com" in docs[1].query
    tg = build_telegram_post_dorks(["@alice_example"])
    assert len(tg) == 1 and "site:t.me/s/" in tg[0].query


async def test_browser_search_fallback_when_http_blocked(monkeypatch) -> None:
    from osint_recon.search import engine as eng_mod

    called_queries: list[str] = []

    async def fake_browser(queries: list[str], *, max_results: int = 10):
        called_queries.extend(queries)
        return {
            queries[0]: [SearchHit("Alice Browser", "https://github.com/alice_example", "alice_example dev", source="browser")]
        }

    async def always_403(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        return HttpResponse(403, url, {}, "<html><title>Attention Required</title>cf-browser-verification</html>")

    monkeypatch.setattr(eng_mod, "_browser_search_fn", fake_browser)
    monkeypatch.setenv("QWM_BROWSER_SEARCH", "1")
    res = await search_dorks(['"alice_example" site:github.com'], transport=AsyncTransport(request_fn=always_403))
    assert called_queries == ['"alice_example" site:github.com']
    assert res[0].status == ProbeStatus.FOUND and res[0].extracted["hits"][0]["source"] == "browser"


async def test_relevance_rank_and_pagination() -> None:
    from osint_recon.search.engine import SearchEngine, rank_hits

    # Relevance ranking puts title matches above snippet-only echoes.
    ranked = rank_hits(
        '"alice_dev"',
        [
            SearchHit("Other page", "https://example.org/x", "mentions alice_dev once"),
            SearchHit("alice_dev profile", "https://example.org/y", "bio"),
        ],
    )
    assert ranked[0].url == "https://example.org/y"

    page_urls: list[str] = []

    async def mock_pages(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        page_urls.append(url)
        n = "first=11" in url and "11" or "0"
        href = "https://example.org/page-two" if n == "11" else "https://example.org/page-one"
        html = f'<ol><li class="b_algo"><h2><a href="{href}">alice_dev result {n}</a></h2>' \
               '<div class="b_caption"><p>alice_dev snippet</p></div></li></ol>'
        return HttpResponse(200, url, {"content-type": "text/html"}, html)

    p_engine = SearchEngine(AsyncTransport(request_fn=mock_pages), backends=("bing",), min_interval=0.0)
    p_hits, p_st, _ = await p_engine.execute_search('"alice_dev"', pages=2, max_results=5)
    assert p_st == ProbeStatus.FOUND and {h.url for h in p_hits} == {
        "https://example.org/page-one",
        "https://example.org/page-two",
    }
    assert any("first=11" in u for u in page_urls), page_urls


def test_exact_handle_filter_and_email_hunt_dorks() -> None:
    from osint_recon.search.dorks import build_web_dorks
    from osint_recon.search.engine import filter_relevant_hits

    dorks = build_web_dorks(handles=["_example_alice_"], names=["Alice"], locations=["Berlin"])
    assert any('"@gmail.com"' in d.query for d in dorks)
    assert any("site:keybase.io" in d.query for d in dorks)

    hits = [
        SearchHit("Profile _example_alice_", "https://example.org/u/_example_alice_", "Berlin bio", "searxng"),
        SearchHit("Generic alice page", "https://example.org/alice", "unrelated example", "searxng"),
    ]
    kept = filter_relevant_hits('"_example_alice_"', hits)
    assert [h.url for h in kept] == ["https://example.org/u/_example_alice_"]


async def test_phase1_searxng_empty_no_fallback_and_filters(monkeypatch) -> None:
    from osint_recon.extractors import _extract_from_embedded_json
    from osint_recon.search.engine import SearchEngine
    from osint_recon.vectors.username import generate_handle_variants

    calls: list[str] = []

    async def mock_empty(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        calls.append(url)
        return HttpResponse(200, url, {"content-type": "application/json"}, '{"results": []}')

    monkeypatch.setenv("QWM_SEARXNG_URL", "http://127.0.0.1:8888")
    eng = SearchEngine(AsyncTransport(request_fn=mock_empty), min_interval=0.0)
    hits, st, err = await eng.execute_search('"alice_example"')
    assert hits == [] and st == ProbeStatus.NOT_FOUND and err == "api_ok:searxng"
    assert len(calls) == 1 and "127.0.0.1:8888" in calls[0] and "engines=" not in calls[0], calls

    from osint_recon.models import ProbeResult
    from osint_recon.sweep import _compute_search_status
    empty_dr = ProbeResult(platform="General Web", vector="search", selector='"alice_example"', status=ProbeStatus.NOT_FOUND, url="", extracted={"hits": []}, error="api_ok:searxng")
    assert _compute_search_status([empty_dr] * 5) == "searxng_ok (0/5 hits, 5 empty, 0 failed)"

    cons = generate_handle_variants("alice_example", deep=False)
    assert "alice" not in cons and "example_alice" not in cons and "aliceexample" not in cons, cons

    emb = _extract_from_embedded_json({
        "search": "https://example.org/search?q={search_term_string}",
        "img": "https://example.org/pic.png",
        "cdn": "https://cdn.example.org/app",
        "bio": "https://alice.example.org/profile",
    })
    assert emb["links"] == ["https://alice.example.org/profile"], emb


async def test_searxng_blocked_falls_through_to_serper_and_inurl_phone_dorks(monkeypatch) -> None:
    from osint_recon.filters import is_template_bio
    from osint_recon.models import ProbeResult
    from osint_recon.search.dorks import build_web_dorks, expand_phone_dork_variants
    from osint_recon.search.engine import SearchEngine, filter_relevant_hits
    from osint_recon.sweep import _compute_search_status

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        if "127.0.0.1:8888" in url:
            return HttpResponse(200, url, {"content-type": "application/json"}, '{"results": [], "unresponsive_engines": [["duckduckgo", "CAPTCHA"]]}')
        if "google.serper.dev" in url:
            return HttpResponse(200, url, {"content-type": "application/json"}, '{"organic": [{"title": "alice_example", "link": "https://example.org/alice_example", "snippet": "Berlin"}]}')
        return HttpResponse(404, url, {}, "")

    monkeypatch.setenv("QWM_SEARXNG_URL", "http://127.0.0.1:8888")
    monkeypatch.setenv("SERPER_API_KEY", "test-serper")
    eng = SearchEngine(AsyncTransport(request_fn=mock_req), min_interval=0.0)
    hits, st, err = await eng.execute_search('"alice_example"')
    assert st == ProbeStatus.FOUND and hits and hits[0].source == "serper" and err == "searxng_blocked->serper"
    dr = ProbeResult(platform="General Web", vector="search", selector='"alice_example"', status=st, url="", extracted={"hits": [{"source": "serper"}]}, error=err)
    assert _compute_search_status([dr]) == "searxng_blocked -> serper_ok (1/1 hits, 0 empty, 0 failed)"

    dorks = build_web_dorks(handles=["alice_example"], phones=["+15550100200"])
    assert any(d.query == "inurl:alice_example" for d in dorks)
    assert not filter_relevant_hits("inurl:alice_example", [SearchHit("alice example", "https://example.org/other", "space split")])

    pvars = expand_phone_dork_variants("+15550100200")
    assert "+15550100200" in pvars and "555-010-0200" in pvars and "555 010 0200" in pvars, pvars

    assert is_template_bio("dot.profile - start networking in seconds")
    assert is_template_bio("Minecraft server history for user")
    assert is_template_bio("Rainbow Six Siege stats overview")
