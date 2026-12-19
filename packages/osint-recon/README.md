# osint-recon

Standalone Python 3.13+ OSINT reconnaissance library and CLI managed with `uv`, unifying account, service, web, document, and multi-wave investigation vectors.

## Features

- **Anti-WAF async HTTP transport** (`curl_cffi` with `aiohttp`/`httpx` fallback), per-host rate limiting, concurrency control, proxy rotation, and optional cookie injection from `~/.config/qwm/osint_sessions.json`.
- **Two/three-wave `investigate_case()` pipeline**: Wave 1 (extended 677-site username sweep with soft-404/login/captcha gating, explicit brief handle priority, batched social/document/Telegram dorks, phone/email checks, Reddit JSON, optional connectors), Wave 2 (bio/social link fetch, genuine avatar `dHash`), and Wave 3 (recursive `@tag` handle pivot across high-signal platforms).
- **Document & Telegram dorks**: `build_document_dorks()` (`filetype:pdf/xls/xlsx/doc/docx`, `site:docs.google.com`) and `build_telegram_post_dorks()` (`site:t.me/s/`).
- **Search cascade**: `QWM_SEARXNG_URL` -> `BRAVE_API_KEY` / `SERPER_API_KEY` -> HTTP fallbacks (`ddg_html`, `ddg_lite`, `bing`, `mojeek`, `startpage`, `yandex`) -> headless Playwright fallback (disable with `QWM_BROWSER_SEARCH=0`).
- **Optional key-gated connectors**: `INTELX_API_KEY` (2-step Intelligence X), `OPENCORPORATES_API_KEY`, `SECURITYTRAILS_API_KEY`, `VT_API_KEY`, and `TG_API_ID` / `TG_API_HASH`.

## Quick Start

```bash
uv sync
uv run osint-recon username @handle --variants --json
uv run osint-recon email user@example.org --json
uv run osint-recon phone +12025550147 --json
uv run osint-recon dork '"target_handle"' --json
uv run osint-recon validate
```
