---
name: verify-loop
description: Project verification command detection, the verify tool, and the auto-verify gate that runs after code edits.
---

# Verify Loop

Apply when changing verification command detection, the `verify` tool, or post-edit gating in `turn()`.

## Command detection (`src/qwm/verify.py`)
Precedence is fixed and tested:
1. `QWM_VERIFY_CMD` (trusted config or environment; **not** in `_SAFE_CWD_KEYS`, so a workdir `.env` cannot inject a command)
2. `[tool.qwm].verify` in `pyproject.toml` (string, or list joined with ` && `)
3. `package.json` scripts: `test`, then `lint`, then `typecheck`, then `check` (npm/pnpm/yarn/bun from lockfile; `shutil.which` must find the manager, and npm's "no test specified" stub is skipped)
4. `pytest` when `test_*.py` / `*_test.py` exists anywhere outside `SKIP_DIRS` and a runner looks available (`.venv/bin/pytest`, `uv run pytest`, `pytest`, or `sys.executable -m pytest`)
5. `cargo test --quiet`, `go test ./...`
6. `make test` when a `Makefile` has a `test:` target
7. `ruff check .` only when ruff is configured in pyproject/ruff.toml and a runner is available

`detect()` returns `(cmd, source)`; `("", "")` means nothing was found. Do not return a command whose runner is clearly unavailable, because auto-verify would fail every edited turn. `_pyproject` must catch `ValueError` (not just `TOMLDecodeError`): invalid UTF-8 raises `UnicodeDecodeError` and a broken project file must never abort a turn.

## Tool and auto gate (`src/qwm/tools.py`, `src/qwm/__init__.py`)
- `verify [cmd]` runs through the `bash` tool, so timeout, scope, confirmations, OPSEC and the audit log apply unchanged. A `cmd` argument overrides detection; no detection result returns an actionable error.
- Auto-verify is main-agent only (`out is None`). It is gated by `QWM_AUTO_VERIFY` (default on) and `QWM_AUTO_VERIFY_TRIES` (default 3).
- A successful `replace`/`write_file` marks the turn `unverified`. Sub-agents set `stats["dirty"]`; `_delegate` propagates it and the main turn consumes it with `stats.pop("dirty", False)` after `delegate`. `/swarm` clears it after reporting results.
- Only a **passing** `verify` (`exit 0`) or an explicit denial clears the flag; a failed/timeout/blocked verify keeps the edit unverified (and keeps sub-agent `dirty` set) so the parent or next gate attempts it again. Malformed verify calls do not clear anything.
- When the model would end an edited turn and checks are still unverified, `auto_check()` runs `detect_verify(Path.cwd())` (guarded against `OSError`/`ValueError`), asks confirmation, appends a `[auto-verify]` user note, and:
  - passes: sets unverified false and ends the turn with the note (no extra model round);
  - fails: keeps unverified true and continues the loop so the agent fixes it;
  - denied: clears unverified and ends without a note;
  - no command: prints a dim skip hint and ends.
- The gate also runs on the tools-free summary round (`final`, before the summary call) and on a `dsml_loop` abort, so `QWM_MAX_ROUNDS` cannot silently skip verification of an edit already made. `QWM_AUTO_VERIFY_TRIES` caps attempts; after the cap a skip is printed and the turn may end.
- `_drop_oldest` ignores `[auto-verify]` user notes when choosing a cut, so harness notes never replace real user turns.
- Edits made with `bash` are not tracked. This is documented; do not pretend otherwise.

## Config and docs
- `pyproject.toml` in this repo sets `[tool.qwm] verify = ".venv/bin/python -m qwm --selftest"` so editing qwm itself triggers the selftest as its check.
- `QWM_VERIFY_CMD`, `QWM_AUTO_VERIFY`, `QWM_AUTO_VERIFY_TRIES` must stay documented in `README` and `.env.example`.
- `prompt/tools` requires verifying after code changes and fixing `[auto-verify]` failures.

## Verification
- `uv run qwm --selftest` covers detection precedence, verify tool execution/denial, and auto-verify pass/fail/off plus orchestrator propagation.
- Auto-verify runs project-declared commands with the same confirmation as bash; `-y` auto-approves them.
