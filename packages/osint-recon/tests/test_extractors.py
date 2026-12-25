"""Offline tests for HTML/SPA/JSON extractors, soft-404s, WAF blocks, and EXIF extraction."""

from osint_recon.extractors import (
    HtmlDocument,
    evaluate_json_checks,
    extract_image_exif,
    is_soft_404,
    is_waf_challenge,
    resolve_json_path,
    run_extractors,
)
from osint_recon.models import HttpResponse, ProbeStatus
from osint_recon.transport import classify_transport_block


def test_html_document_extracts_meta_next_data_and_jsonld() -> None:
    html = (
        "<html><head><title>Alice Profile</title>"
        '<meta property="og:title" content="Alice (@alice_dev)">'
        '<meta property="og:description" content="Security engineer">'
        '<meta property="og:image" content="https://cdn.example/a.jpg">'
        '<script id="__NEXT_DATA__" type="application/json">'
        '{"props":{"pageProps":{"account":{"description":"Linktree bio"}}}}'
        "</script>"
        '<script type="application/ld+json">{"@type":"Person","name":"Alice L."}</script>'
        '</head><body>'
        '<a href="https://x.com/tos">TOS</a>'
        '<a href="https://x.com/privacy">Privacy</a>'
        '<a href="https://www.whatsapp.com/legal/privacy-policy">WA</a>'
        '<a href="https://linktr.ee/blog/news?utm_source=footer">Blog</a>'
        '<a href="https://account.beacons.ai/signup">Signup</a>'
        '<a href="https://t.me/alice_dev">Telegram</a>'
        "Hello world</body></html>"
    )
    doc = HtmlDocument.parse(html)
    assert doc.title == "Alice Profile"
    assert doc.meta["og:title"] == "Alice (@alice_dev)"
    assert resolve_json_path(doc.next_data, "props.pageProps.account.description") == "Linktree bio"
    resp = HttpResponse(status_code=200, url="https://linktr.ee/alice_dev", text=html)
    out = run_extractors(
        {"next_bio": "next_data:props.pageProps.account.description", "ld_name": "jsonld:name"},
        resp=resp,
        doc=doc,
    )
    assert out["next_bio"] == "Linktree bio"
    assert out["ld_name"] == "Alice L."
    assert out["avatar_url"] == "https://cdn.example/a.jpg"
    assert out["links"] == ["https://t.me/alice_dev"]

    assert is_waf_challenge(404, {}, "<html><title>Client Challenge</title><body>access denied</body></html>") is False


def test_soft_404_and_waf_and_rate_limit_classification() -> None:
    soft_html = "<html><title>Page not found</title><body>Sorry, this page isn't available.</body></html>"
    doc = HtmlDocument.parse(soft_html)
    assert is_soft_404(doc, soft_html) is True

    bsky_stub = "<html><head><title>Bluesky</title></head><body>Bluesky</body></html>"
    assert is_soft_404(HtmlDocument.parse(bsky_stub), bsky_stub) is True

    cf_resp = HttpResponse(
        status_code=403,
        url="https://example.com/u",
        headers={"cf-mitigated": "challenge", "content-type": "text/html"},
        text="<html><title>Just a moment...</title><body>cf-browser-verification</body></html>",
    )
    assert is_waf_challenge(cf_resp.status_code, cf_resp.headers, cf_resp.text) is True
    assert classify_transport_block(cf_resp) == ProbeStatus.WAF_BLOCKED

    dd_resp = HttpResponse(
        status_code=403,
        url="https://example.com/u",
        headers={"server": "DataDome"},
        text="<html><title>Client Challenge</title><body>datadome</body></html>",
    )
    assert classify_transport_block(dd_resp) == ProbeStatus.WAF_BLOCKED

    rl_resp = HttpResponse(status_code=429, url="https://api.example.com/u", text="Too Many Requests")
    assert classify_transport_block(rl_resp) == ProbeStatus.RATE_LIMITED

    ok_resp = HttpResponse(status_code=404, url="https://example.com/missing", text="Not Found")
    assert classify_transport_block(ok_resp) is None


def test_json_path_and_checks_and_exif() -> None:
    data = {"users": [{"username": "alice", "flags": ["a", "b"]}], "status": 20}
    assert resolve_json_path(data, "users[0].username") == "alice"
    assert evaluate_json_checks(data, [{"path": "users.0.username", "op": "equals", "value": "alice"}, {"path": "status", "op": "in", "value": [20, 21]}])
    assert not evaluate_json_checks(data, [{"path": "missing", "op": "exists"}])

    png_1x1 = (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02"
        b"\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00"
        b"\x18\xdd\x8d\xb0\x00\x00\x00\x00IEND\xaeB`\x82"
    )
    exif = extract_image_exif(png_1x1)
    assert exif["size_bytes"] == len(png_1x1)
    assert len(exif["sha256"]) == 64 and len(exif["md5"]) == 32


def test_next_data_footer_exclusion_bad_avatar_and_availability_reject() -> None:
    from osint_recon.extractors import HtmlDocument, run_extractors
    from osint_recon.manifests import evaluate_manifest_response
    from osint_recon.models import HttpResponse, ProbeStatus, SiteManifest

    html = (
        '<html><head><title>Alice Card</title>'
        '<meta property="og:image" content="https://s.pinimg.com/images/default_open_graph_1200.png">'
        '<script id="__NEXT_DATA__" type="application/json">'
        '{"props":{"email":"alice@example.org","link":"https://github.com/alice_example"}}'
        "</script></head><body>"
        "<nav><a href='https://tracker.gg/footer'>Nav</a></nav>"
        "<footer><a href='https://x.com/site_brand'>Foot</a></footer>"
        "<main><a href='https://alice.example.org/bio'>Bio</a></main></body></html>"
    )
    doc = HtmlDocument.parse(html)
    assert "https://tracker.gg/footer" not in doc.links
    assert "https://x.com/site_brand" not in doc.links
    ex = run_extractors({}, resp=HttpResponse(200, "https://example.org/alice_example", {}, html), doc=doc)
    assert "avatar_url" not in ex
    assert "alice@example.org" in ex["emails"]
    assert "https://github.com/alice_example" in ex["links"]

    m = SiteManifest(platform="test", vector="username", url="https://example.org/username-available?u={username}")
    res = evaluate_manifest_response(m, "alice_example", m.url, HttpResponse(200, m.url, {}, '{"isAvailable":true}'))
    assert res.status == ProbeStatus.NOT_FOUND


def test_social_meta_login_wall_and_flat_dhash() -> None:
    from osint_recon.extractors import HtmlDocument, extract_social_meta
    from osint_recon.sweep import is_flat_dhash

    threads_html = (
        "<html><head>"
        '<title>Threads • Log in</title>'
        '<meta property="og:title" content="Alice Example (@_example_alice_) on Threads">'
        '<meta property="og:description" content="1,234 Followers, 56 Following, 12 Threads - Berlin">'
        '<meta property="og:image" content="https://cdn.example.org/avatar_alice.jpg">'
        "</head><body>"
        '<script>{"profile_url":"https:\\/\\/www.instagram.com\\/_example_alice_\\/"}</script>'
        "Log in to see posts</body></html>"
    )
    doc = HtmlDocument.parse(threads_html)
    meta = extract_social_meta(doc, threads_html, url="https://www.threads.net/@_example_alice_")
    assert meta["display_name"] == "Alice Example", meta
    assert meta["metrics"]["followers"] == "1,234", meta
    assert meta["metrics"]["following"] == "56", meta
    assert meta["avatar_url"] == "https://cdn.example.org/avatar_alice.jpg", meta
    assert "https://www.instagram.com/_example_alice_/" in meta["outbound_links"], meta

    ig_html = (
        "<html><head>"
        '<meta property="og:title" content="Alice Example (@_example_alice_) • Instagram photos and videos">'
        '<meta property="og:description" content="500 Followers, 100 Following, 20 Posts">'
        "</head><body>Log in</body></html>"
    )
    ig_meta = extract_social_meta(HtmlDocument.parse(ig_html), ig_html, url="https://www.instagram.com/_example_alice_/")
    assert ig_meta["display_name"] == "Alice Example", ig_meta
    assert ig_meta["metrics"]["posts"] == "20", ig_meta

    assert is_flat_dhash("8080808000808080") is True
    assert is_flat_dhash("dhash:0000000000000000") is True
    assert is_flat_dhash("dhash:ffffffffffffffff") is True
    assert is_flat_dhash("dhash:a55a3c3c9966f00f") is False
