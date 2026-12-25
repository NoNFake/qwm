---
name: docs-code-parity
description: Prevents drift between README, .env.example, in-app slash command help, and static secret snippets.
---

# Docs and Code Parity

Run after adding slash commands, environment variables, or setup snippets.

## Checklist
1. Every key in `COMMANDS` / `USAGE` (`src/qwm/__init__.py`) is documented in `README` under `Chat commands`.
2. Every active `QWM_*` env var read in `src/` or `packages/osint-recon/src/` is documented in `README` and `.env.example`.
3. Setup snippets generate random secrets (`$(openssl rand -hex 32)`) instead of hardcoded literal keys.
4. CI behavior described in `README` matches `.github/workflows/ci.yml`.

## Verification
- `grep -n "qwm-local-searxng-key" README src/qwm/__init__.py src/qwm/osint/guide.py` returns `0` matches.
- `uv run qwm --selftest` exits `0`.
