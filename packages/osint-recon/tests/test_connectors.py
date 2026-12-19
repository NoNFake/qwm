"""Offline tests for optional key-gated connectors and zero-key Reddit JSON search."""

import json

from osint_recon import (
    AsyncTransport,
    HttpResponse,
    query_intelx,
    query_opencorporates,
    query_passive_dns,
    search_reddit_json,
)


async def test_connectors_skip_without_keys(monkeypatch) -> None:
    for var in ("INTELX_API_KEY", "OPENCORPORATES_API_KEY", "SECURITYTRAILS_API_KEY", "VT_API_KEY"):
        monkeypatch.delenv(var, raising=False)

    async def fail_if_called(method, url, headers, json_body, form_body, timeout):
        raise AssertionError(f"unexpected network call: {url}")

    t = AsyncTransport(request_fn=fail_if_called)
    assert (await query_intelx("alice_example", t))["status"] == "skipped_no_key"
    assert (await query_opencorporates("Alice Example", t))["status"] == "skipped_no_key"
    assert (await query_passive_dns("example.org", t))["status"] == "skipped_no_key"


async def test_connectors_with_keys_and_reddit_json(monkeypatch) -> None:
    monkeypatch.setenv("INTELX_API_KEY", "ix-key")
    monkeypatch.setenv("OPENCORPORATES_API_KEY", "oc-key")
    monkeypatch.setenv("SECURITYTRAILS_API_KEY", "st-key")

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        if "intelx.io/intelligent/search/result" in url:
            return HttpResponse(200, url, {}, json.dumps({"records": [{"name": "leak.txt", "bucket": "pastes", "date": "2024-01-01", "selectorvalue": "alice@example.org"}]}))
        if "intelx.io/intelligent/search" in url:
            return HttpResponse(200, url, {}, json.dumps({"id": "job1"}))
        if "opencorporates.com" in url:
            return HttpResponse(200, url, {}, json.dumps({"results": {"companies": [{"company": {"name": "Example GmbH", "jurisdiction_code": "de", "company_number": "HRB1", "opencorporates_url": "https://opencorporates.com/companies/de/HRB1"}}]}}))
        if "securitytrails.com" in url:
            return HttpResponse(200, url, {}, json.dumps({"records": [{"first_seen": "2020-01-01", "last_seen": "2024-01-01", "values": [{"ip": "192.0.2.10"}]}]}))
        if "reddit.com/search.json" in url:
            return HttpResponse(200, url, {}, json.dumps({"data": {"children": [{"data": {"title": "Alice post", "author": "alice_example", "subreddit": "netsec", "permalink": "/r/netsec/comments/1/alice/", "selftext": "Berlin notes"}}]}}))
        return HttpResponse(404, url, {}, "")

    t = AsyncTransport(request_fn=mock_req)
    ix = await query_intelx("alice@example.org", t)
    oc = await query_opencorporates("Example GmbH", t)
    pdns = await query_passive_dns("example.org", t)
    rd = await search_reddit_json("alice_example", t)

    assert ix["status"] == "ok" and ix["records"][0]["selectorvalue"] == "alice@example.org"
    assert oc["status"] == "ok" and oc["records"][0]["name"] == "Example GmbH"
    assert pdns["status"] == "ok" and pdns["records"][0]["source"] == "securitytrails"
    assert len(rd) == 1 and rd[0]["author"] == "alice_example"
