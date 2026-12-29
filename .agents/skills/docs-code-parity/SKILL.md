---
name: docs-code-parity
description: Prevents drift between README, .env.example, in-app slash command help, and static secret snippets.
---

# Docs and Code Parity

Run after adding slash commands, environment variables, or setup snippets.

## Checklist
1. Every key in `COMMANDS` / `USAGE` (`src/qwm/__init__.py`) is documented in `README` under `Chat commands`.
2. Every active `QWM_*` / `OSINT_*` env var read in `src/` is documented in `README` and `.env.example`.
3. Never document removed `osint-recon` features (SearXNG, SQLite graph, Wave 1/2/3, Playwright, legacy API keys) — OSINT is the thin `osint-whiteboard/tools` plugin runner.
4. Never reference deleted tools (`osint_graph`, `osint_collect`) in `src/qwm/tools.py` or `selftest.py`.
5. CI behavior described in `README` matches `.github/workflows/ci.yml`.
6. Engagement-brief fields and rules in `README`, `.env.example` (`QWM_ENGAGEMENT`), `/help engagement`, and `docs/engagement-brief.example.toml` match `src/qwm/engagement.py` (`parse_brief` rejects unknown fields; `--scope` and a brief are mutually exclusive).

## Verification
- `uv run qwm --selftest` exits `0`.
