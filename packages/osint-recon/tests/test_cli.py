"""Offline CLI tests verifying `--json` and plain-text output across subcommands."""

import json

from osint_recon import AsyncTransport, HttpResponse
from osint_recon.cli import run_cli


async def test_cli_json_and_text_modes() -> None:
    async def mock_req(method, url, headers, json_body, form_body, timeout):
        _ = (method, headers, json_body, form_body, timeout)
        if url == "https://api.github.com/users/alice_cli":
            return HttpResponse(
                200,
                url,
                {"content-type": "application/json"},
                json.dumps({"login": "alice_cli", "name": "Alice CLI"}),
            )
        if url == "https://t.me/+380665521451":
            return HttpResponse(
                200,
                url,
                {"content-type": "text/html"},
                '<html><meta property="og:title" content="Alice"><div class="tgme_page_title">Alice</div></html>',
            )
        if "html.duckduckgo.com" in url:
            return HttpResponse(
                200,
                url,
                {"content-type": "text/html"},
                '<a class="result__a" href="https://github.com/alice_cli">Alice</a><a class="result__snippet">hit</a>',
            )
        return HttpResponse(404, url, {}, "{}")

    transport = AsyncTransport(request_fn=mock_req)

    code_u, out_u = await run_cli(["username", "alice_cli", "--platforms", "github", "--json"], transport=transport)
    assert code_u == 0
    parsed_u = json.loads(out_u)
    assert isinstance(parsed_u, list) and parsed_u[0]["status"] == "found"
    assert parsed_u[0]["extracted"]["display_name"] == "Alice CLI"

    code_p, out_p = await run_cli(
        ["phone", "+380665521451", "--no-dorks", "--json"],
        transport=transport,
    )
    assert code_p == 0
    parsed_p = json.loads(out_p)
    pn_row = next(item for item in parsed_p if item["platform"] == "phonenumbers")
    assert pn_row["extracted"]["country_code"] == "380"
    assert pn_row["extracted"]["pivot_urls"] == {
        "telegram": "https://t.me/+380665521451",
        "whatsapp": "https://wa.me/380665521451",
    }
    assert all(item["platform"] not in ("telegram_phone", "whatsapp_phone") for item in parsed_p)

    code_d, out_d = await run_cli(["dork", "alice_cli", "--raw"], transport=transport)
    assert code_d == 0
    assert "[FOUND]" in out_d and "https://github.com/alice_cli" in out_d
