---
name: structured-logging
description: Configures qwm structured stderr logging via QWM_LOG_LEVEL and avoids silent exception swallowing in runtime modules.
---

# Structured Logging

Use when adding error handling, background tasks, or security fallbacks in `src/qwm/`.

## Checklist
1. Import `get_logger` from `qwm.log` instead of adding ad-hoc `print` calls for diagnostics.
2. Log security/isolation degradations (such as sandbox fallback in `src/qwm/poc.py`) at `WARNING`.
3. Replace bare `except Exception: return` / `pass` in host runtime code with `except Exception as exc:` and a `.debug(...)` or `.warning(...)` log call.
4. Respect `QWM_LOG_LEVEL` (default `WARNING`) so interactive CLI output stays clean.

## Verification
- `uv run python -c "from qwm.log import get_logger; get_logger('qwm.test').debug('ok')"` exits `0`.
- `uv run qwm --selftest` and `uv run python -m qwm.poc --selftest` exit `0`.
