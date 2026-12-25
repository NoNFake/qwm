"""Offline unit tests for passive technical/cybersecurity recon helpers (strictly synthetic data)."""

from __future__ import annotations

import io
import json
import zipfile

from osint_recon import (
    AsyncTransport,
    HttpResponse,
    extract_doc_metadata,
    extract_github_commit_emails,
    extract_web_surface,
    trace_btc_address,
)


async def test_extract_web_surface_trackers_and_js() -> None:
    html = (
        '<html><head><meta name="generator" content="Astro 4.0">'
        '<script src="/app.js"></script></head><body>'
        "<!-- G-ABC12345 GTM-WXYZ99 ym(12345678, 'init') --></body></html>"
    )
    js = (
        'const mail="alice@example.org"; const tg="https://t.me/alice_bot";'
        'fetch("/api/v1/profile"); const sub="https://api.example.org/health";'
    )

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        if url == "https://example.org":
            return HttpResponse(200, url, {"server": "nginx"}, html)
        if url == "https://example.org/app.js":
            return HttpResponse(200, url, {"content-type": "application/javascript"}, js)
        return HttpResponse(404, url, {}, "")

    res = await extract_web_surface("https://example.org", AsyncTransport(request_fn=mock_req))
    assert res["generator"] == "Astro 4.0"
    assert res["trackers"]["ga4"] == ["G-ABC12345"]
    assert res["trackers"]["gtm"] == ["GTM-WXYZ99"]
    assert res["trackers"]["metrika"] == ["12345678"]
    assert "alice@example.org" in res["emails"]
    assert "https://t.me/alice_bot" in res["telegram_links"]
    assert "/api/v1/profile" in res["api_paths"]
    assert "api.example.org" in res["subdomains"]


async def test_extract_github_commit_emails_filters_noreply() -> None:
    payload = [
        {
            "type": "PushEvent",
            "repo": {"name": "alice_example/tool"},
            "payload": {
                "commits": [
                    {"author": {"email": "123+alice@users.noreply.github.com", "name": "Alice"}},
                    {"author": {"email": "alice@example.org", "name": "Alice Example"}},
                ]
            },
        }
    ]

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        return HttpResponse(200, url, {"content-type": "application/json"}, json.dumps(payload))

    res = await extract_github_commit_emails("alice_example", AsyncTransport(request_fn=mock_req))
    assert res["authors"] == [{"email": "alice@example.org", "name": "Alice Example"}]
    assert res["repos"] == ["https://github.com/alice_example/tool"]


def test_extract_doc_metadata_docx_and_pdf() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "docProps/core.xml",
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            "<dc:creator>Alice Example</dc:creator><dc:title>Report</dc:title></cp:coreProperties>",
        )
    dm = extract_doc_metadata(buf.getvalue(), "notes.docx")
    assert dm["creator"] == "Alice Example" and dm["title"] == "Report"

    pdf = b"%PDF-1.4\n<< /Author (Alice Example) /Creator (SyntheticTool) >>\n%%EOF"
    pm = extract_doc_metadata(pdf, "brief.pdf")
    assert pm["author"] == "Alice Example" and pm["creator"] == "SyntheticTool"


async def test_trace_btc_address_filters_dust() -> None:
    target = "bc1qexample0000000000000000000000000000000"
    txs = [
        {
            "vin": [{"prevout": {"scriptpubkey_address": target, "value": 50000}}],
            "vout": [
                {"scriptpubkey_address": "bc1qdest0000000000000000000000000000000000", "value": 40000},
                {"scriptpubkey_address": "bc1qdust0000000000000000000000000000000000", "value": 546},
            ],
        },
        {
            "vin": [{"prevout": {"scriptpubkey_address": "bc1qsrc00000000000000000000000000000000000", "value": 10000}}],
            "vout": [{"scriptpubkey_address": target, "value": 9000}],
        },
    ]

    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        return HttpResponse(200, url, {"content-type": "application/json"}, json.dumps(txs))

    res = await trace_btc_address(target, AsyncTransport(request_fn=mock_req), min_sats=1000, limit=10)
    assert res["filtered_dust_count"] == 1
    assert res["outgoing"] == [{"address": "bc1qdest0000000000000000000000000000000000", "sats": 40000, "tx_count": 1}]
    assert res["incoming"] == [{"address": "bc1qsrc00000000000000000000000000000000000", "sats": 9000, "tx_count": 1}]
