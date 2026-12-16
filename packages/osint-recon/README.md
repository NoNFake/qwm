# osint-recon

Standalone Python 3.13+ OSINT reconnaissance library and CLI managed with `uv`, unifying account, service, and web discovery across `username`, `email`, `phone`, and `search` vectors.

## Features

- Anti-WAF async HTTP transport using `curl_cffi` (`impersonate="chrome"`) with graceful `aiohttp`/`httpx` fallback, per-host rate limiting, concurrency control, and HTTP/SOCKS5 proxy support.
- Declarative JSON site manifests (`data/username_sites.json`, `data/email_sites.json`, `data/phone_sites.json`) plus a lightweight custom handler hook (`handlers/`) for multi-step CSRF and XML/API lookups.
- Three selector vectors (`scan_username`, `scan_email`, `scan_phone`) and migrated async dork/search engine (`search_dorks`).
- Unified `ProbeResult` dataclass and `--json` CLI output for seamless integration with tools such as `qwm`.

## Quick Start

```bash
uv sync
uv run osint-recon username @handle --variants --json
uv run osint-recon email user@example.com --json
uv run osint-recon phone +380665521451 --json
uv run osint-recon dork '"target_handle"' --json
```
