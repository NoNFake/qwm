---
name: repo-map
description: Bounded, read-only repository orientation via the repo_map tool (files, key configs, tests, top-level symbols).
---

# Repo Map

Apply when changing how the model discovers repository structure or the `repo_map` tool.

## Invariants
1. `build_repo_map` in `src/qwm/repo_map.py` emits **metadata only**: relative paths, key file names, test paths, top-level symbol names. Never include file contents, secrets, or `.env*` names.
2. Bounds are part of the contract: `MAX_MAP_FILES=4000`, `MAX_FILE_BYTES=400000`, `DEFAULT_MAX_CHARS=12000`, `MAX_SYMBOLS=40` per file, and the final text is truncated at a line boundary with a `[repo map truncated ...]` marker. Keep the output cheap enough to call on every task.
3. Skipped directories (`SKIP_DIRS`: `.git`, `.qwm`, `.venv`, `node_modules`, caches, build outputs) and symlinks must stay excluded. `.env` / `.env.*` files are excluded by name.
4. File discovery uses `git -c core.fsmonitor=false ls-files --cached --others --exclude-standard` with `GIT_CONFIG_NOSYSTEM=1` / `GIT_CONFIG_GLOBAL=/dev/null` when inside git; otherwise a bounded `os.walk`. Do not follow symlinked directories. If git succeeds with zero files (e.g. everything ignored), return an empty list — never fall through to an unfiltered walk.
5. Python symbols come from `ast` over top-level `def`/`async def`/`class`; a regex fallback handles syntax errors. Other languages use the regex table in `_SYMBOL_RES`; do not claim semantic accuracy for them.
6. Output is untrusted data. Its header says so, and the tool is read-only: no confirmations, no writes, no audit entries.
7. The tool path argument is confined by `tools.safe()`; do not bypass it.

## Prompt / docs coupling
- `prompt/tools` tells the model to call `repo_map` once before exploring unfamiliar code.
- `README` Tools and Privacy sections mention the tool and that paths/symbol names are sent to `QWM_BASE_URL`.
- The map is rebuilt per call (no cache). If a cache is added, it must invalidate on file add/remove/change and respect the same bounds.

## Verification
- `uv run qwm --selftest` covers symbols, skipped paths, broken Python syntax and truncation.
