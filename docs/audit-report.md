# Technical Repository Audit

## Summary

**Project status and production readiness:** `qwm` `0.3.6` (HEAD `4ffa978`, tag `v0.3.6`) is **not production-ready** for commercial service operation. It is a single-developer Linux/macOS terminal agent with a 4-stage white-box scanner and an embedded OSINT pipeline (`README:1-2` explicitly marks it experimental). All 6 built-in `qwm` selftests pass, `osint-recon` passes 40/40 `pytest` tests, and `ruff@0.17.7` reports 0 errors under the narrow rule set `E4,E7,E9,F`. However, packaging breaks outside an editable checkout, `reports/` containing untracked OSINT case exports is not in `.gitignore`, CI omits `packages/osint-recon` tests and linting, observability is absent across `src/qwm/`, and the working tree carries 28 modified files (`+2099 / -308` lines) plus 4 new untracked source/test files uncommitted since `v0.3.6`.

**Applied skills (`Byndyusoft/sociotech-ai-skills`):** Cloned from `https://github.com/Byndyusoft/sociotech-ai-skills.git` (`main` branch) to `/tmp/sociotech-ai-skills`. All 7 skills in `skills/` were read and their applicable audit criteria were mapped to this repository:
- `strategy-maturity-assessment`: evidence over declarations; weakest mandatory link caps overall readiness; read-only diagnosis; separate unavailable checks (`unverified:`) from absent components.
- `strategy-execution-control`: two-way reconciliation between stated documentation/goals (`README`, `.github/workflows/ci.yml`, `pyproject.toml`) and actual implemented code.
- `experience-process-mapping`: trace real as-is execution paths, handoffs, barriers, and failure modes across build, CLI, scanner, and OSINT flows rather than relying on `README` descriptions.
- `linked-swot`: separate internal repository defects from external/environment dependencies and record source freshness (`git log -n 20`, tag `v0.3.6`, artifact timestamps).
- `sociotech-project-operations`: explicit scope boundaries, read-only posture, and runtime verification of actual available checks before claiming coverage.
- `hypothesis-mapping`: state what concrete fact or command would disprove each risk or estimate.
- `story-implementation-map`: connect gaps directly to concrete Sprint 1 implementation tasks with binary Definition of Done (DoD).

**Project map (25,173 Python LOC across 43 files):**

| Component | Path | Version / Runtime | Role |
| --- | --- | --- | --- |
| Root package | `pyproject.toml` | `qwm` `0.3.6`, Python `>=3.13` (`.python-version`: `3.13`; venv `3.13.8`; system `3.14.10`; `uv 0.13.13`) | Terminal chat agent, white-box scanner, OSINT CLI (`qwm = "qwm:main"`) |
| Workspace sub-package | `packages/osint-recon/pyproject.toml` | `osint-recon` `0.1.0`, Python `>=3.13` | Reusable async OSINT library and CLI (`osint-recon = "osint_recon.cli:main"`), editable local path source in `pyproject.toml:27` |
| Runtime dependencies (`qwm`) | `pyproject.toml:19-24` | `aiohttp[speedups]>=3.14.5`, `osint-recon` (local editable), `pillow>=10.0`, `prompt-toolkit>=3.0` | HTTP client, OSINT engine, image `dHash`, interactive prompt UI |
| Runtime dependencies (`osint-recon`) | `packages/osint-recon/pyproject.toml:7-15` | `curl-cffi>=0.10.0`, `aiohttp>=3.10.0`, `phonenumbers>=8.13.0`; optional `pillow>=10.0`, `ddgs>=7.0.0` | Anti-WAF transport, async HTTP, phone parsing, optional EXIF/DDG |
| Dev dependencies (`osint-recon`) | `packages/osint-recon/pyproject.toml:20-25` | `pytest>=8.0`, `pytest-asyncio>=0.24`, `ruff>=0.8` | Unit/async tests and linting (not declared in root `pyproject.toml`) |
| Lockfiles | `uv.lock`, `packages/osint-recon/uv.lock` | `uv` lock format (duplicate lockfile in sub-package) | Dependency resolution (CI runs `uv sync` without `--frozen`) |
| CI/CD | `.github/workflows/ci.yml` | GitHub Actions (`ubuntu-latest` 3.13/3.14, `macos-latest` 3.13) | 6 `qwm` selftests, `uvx ruff@0.17.7 check src`, `uv build`, wheel smoke test |
| Entry points | `src/qwm/__main__.py`, `src/qwm/__init__.py` (2,572 LOC), `src/qwm/osint/__main__.py` (2,094 LOC), `packages/osint-recon/src/osint_recon/cli.py` | CLI and `python -m` | Interactive REPL, `--scan`, `--osint`, `--eval`, `--selftest` |
| Scanner pipeline | `src/qwm/slice.py`, `src/qwm/triage.py`, `src/qwm/poc.py`, `src/qwm/report.py` | AST/regex + LLM + `bwrap` PoC | 4-stage white-box SAST pipeline |
| OSINT core | `src/qwm/osint/collect.py` (4,823 LOC), `dossier.py` (1,503 LOC), `graph.py` (1,003 LOC), `correlate.py` (597 LOC), `tools.py` (455 LOC), `transforms.py` (260 LOC, untracked), `gate.py` (177 LOC, untracked), `guide.py` (120 LOC), `geo.py` (105 LOC), `evidence.py` (79 LOC) | SQLite WAL + FTS5 + SHA-256 store | Multi-wave collection, correlation, dossier export |
| Config and prompts | `.env.example`, `.gitignore`, `prompt/system`, `prompt/modes/osint`, `prompt/modes/fuck`, `prompt/playbooks`, `prompt/tools` | Plain text / env | Agent configuration and system prompts bundled via `hatchling` `force-include` |
| Documentation | `README` (398 lines), `CHANGELOG` (147 lines), `packages/osint-recon/README.md` (22 lines), `evals.json` | Plain text / Markdown / JSON | User docs, release notes, eval dataset |

**Audit parameters and thresholds:**

| Parameter | Value | Basis |
| --- | --- | --- |
| Quality bar | Production-ready commercial service | Audit specification |
| Planning horizon | 10 working days (2 weeks, 1 developer) | Sprint 1 specification |
| Oversized module threshold | `> 1,000` LOC per Python file | Maintainability and reviewability |
| Minimum CI test coverage scope | Both `src/qwm` and `packages/osint-recon` | Full workspace verification |
| Ruff rule baseline check | Observed `E4,E7,E9,F` (`ignore = E401,E402`) | `pyproject.toml:48-51` |

## Critical Issues

### Contradictions between documentation and code

1. **Undocumented slash commands (`README:240-264` vs `src/qwm/__init__.py:883-922`).**
   Code registers `/pivot`, `/brief`, `/case`, `/searxng`, `/reconnect`, and `/tasks` in the command registry (`src/qwm/__init__.py:884-894,915-925`). None of those 6 commands appear in the `Chat commands` section of `README:240-264`.
   *Disproof check:* `grep -E '/(pivot|brief|case|searxng|reconnect|tasks)' README` (returns 0 matches under `Chat commands`).

2. **Undocumented environment variables (`README:211-235`, `.env.example:1-25` vs code).**
   Five active environment variables are read in code without entries in `README:211-235` or `.env.example`:
   - `QWM_CRITIC_MODEL` (`src/qwm/triage.py:86`)
   - `QWM_OPSEC` (`src/qwm/tools.py:413,501,506`, `src/qwm/__init__.py:1436,1477,1971,2426`)
   - `QWM_OSINT_SESSIONS` (`packages/osint-recon/src/osint_recon/transport.py:66`)
   - `QWM_RENDER_JS` (`packages/osint-recon/src/osint_recon/transport.py:223`)
   - `QWM_RESPONSES` (`src/qwm/chat.py:271`, `src/qwm/__init__.py:16`)

3. **Wave count mismatch in `/osint` help (`src/qwm/__init__.py:883,914` vs `README:147-159`, `packages/osint-recon/README.md:8`).**
   In-app help strings still label `/osint` as `"run 2-wave OSINT sweep"`, while `README:147-159`, `CHANGELOG:10`, and `packages/osint-recon/README.md:8` document a 2/3-wave pipeline with Wave 3 recursive `@tag` handle pivoting.

4. **CI coverage claim gap (`README:392-394` vs `.github/workflows/ci.yml:28-54`).**
   `README:392-394` documents CI running the 6 `qwm` selftests, ruff, and a wheel smoke test. That matches `.github/workflows/ci.yml`, but `.github/workflows/ci.yml` never runs the 40 `pytest` tests in `packages/osint-recon/tests/` (which passed in `9.11s` locally) and never runs `ruff` on `packages/osint-recon/src/`.

5. **Python version classifier lag (`pyproject.toml:16` vs `.github/workflows/ci.yml:15-16`).**
   CI tests Python `3.14` (`ubuntu-latest`), whereas `pyproject.toml:16` classifies only `Programming Language :: Python :: 3.13`.

6. **Stale release artifacts in `dist/` (`pyproject.toml:3` vs `dist/`).**
   `pyproject.toml:3` declares version `0.3.6`, while `dist/qwm-0.3.0-py3-none-any.whl` and `dist/qwm-0.3.0.tar.gz` (dated Dec 14) remain on disk from `0.3.0`.

7. **Hardcoded static SearXNG `secret_key` in docs and CLI (`README:168`, `src/qwm/osint/guide.py:78`, `src/qwm/__init__.py:2383`).**
   All three locations emit the literal `secret_key: "qwm-local-searxng-key"` with `limiter: false` instead of generating a random key per machine.

### Top 5 risks

| # | Category | Risk & File Path(s) | Failure Scenario | Mitigation | Disproof Check |
| --- | --- | --- | --- | --- | --- |
| 1 | **Dependencies / Packaging** | Editable local path dependency breaks non-repo installs (`pyproject.toml:21,27`, `.github/workflows/ci.yml:46-54`, `README:22`) | Installing `qwm` from a built wheel (`dist/*.whl`) or `uv tool install git+...` fails to resolve `osint-recon` because `pyproject.toml:27` uses `{ path = "packages/osint-recon", editable = true }` rather than a published package or vendored subpackage. CI's wheel smoke test only executes `qwm --version` and `qwm --selftest` without verifying `import osint_recon` inside `/tmp/venv`. | Move `osint_recon` into `src/osint_recon` (single wheel), publish `osint-recon` to PyPI with a pinned version, or build a workspace wheel bundle; add `/tmp/venv/bin/python -c "import osint_recon"` and `qwm.osint` smoke test to `.github/workflows/ci.yml:50-54`. | `uv venv /tmp/v && uv pip install --python /tmp/v/bin/python dist/*.whl && /tmp/v/bin/python -c "import osint_recon"` (`unverified:` in this audit because `dist/` only holds `0.3.0`, not `0.3.6`). |
| 2 | **Security / Data Exposure** | Untracked OSINT case exports risk accidental commit (`.gitignore:1-15`, `reports/`) | `.gitignore` ignores `.qwm/`, `.env`, and `dist/`, but omits `reports/`. Five untracked OSINT case files (`reports/osint_case_<redacted>.zip`, `osint_dossier_<redacted>.html`, `osint_dossier_<redacted>.md`, `osint_graph_<redacted>.graphml`, `osint_graph_<redacted>.json`) sit in the working tree; a single `git add -A` commits collected PII/investigation artifacts and ZIP bundles to git history. | Add `reports/` to `.gitignore` immediately (or store exports under `.qwm/reports/`), and consider encrypting or defaulting exports outside the repo directory. | `git check-ignore -v reports/osint_case_<redacted>.zip` (currently exits `1`, not ignored). |
| 3 | **Security / Runtime Isolation** | Advisory-only scope guard & model-written PoC execution (`README:77-80,105-110`, `src/qwm/poc.py:77-78,93-94,177-178,215-216`, `src/qwm/tools.py`) | When `bwrap` is unavailable and `QWM_SANDBOX` is `auto` (default), `qwm.poc` degrades to `unshare -n` (network-only) or no sandbox, while `src/qwm/tools.py` scope checks explicitly ignore interpreters (`python -c`, `bash scan.sh`, shell variables). Prompt injection inside an untrusted repo or fetched web page combined with `-y` auto-approve or PoC execution can execute arbitrary host commands or read sensitive files. | Default `QWM_SANDBOX=require` in production/CI profiles, fail closed when `bwrap` is absent, and log sandbox degradation as a hard warning/metric rather than swallowing exceptions silently. | Check runtime sandbox probe on target host: `command -v bwrap && bwrap --version` (`unverified:` for end-user machines). |
| 4 | **Dependencies / Supply Chain** | Unpinned dependency ranges & unlocked CI sync (`pyproject.toml:20-23`, `packages/osint-recon/pyproject.toml:8-10`, `.github/workflows/ci.yml:27`) | Both manifests specify open lower bounds (`>=`) with no upper caps. CI runs `uv sync` without `--frozen`, allowing transitive upgrades to silently alter behavior or introduce CVEs, and no `pip-audit` / `osv-scanner` gate runs in CI. | Pass `--frozen` to `uv sync` in `.github/workflows/ci.yml:27`, remove the duplicate `packages/osint-recon/uv.lock` (use one uv workspace root lockfile), and add a dependency vulnerability scan job. | `grep -n 'uv sync' .github/workflows/ci.yml` confirms `--frozen` is absent. |
| 5 | **Schedule / Maintainability** | Monolithic modules & large uncommitted diff (`src/qwm/osint/collect.py`, `src/qwm/__init__.py`, `src/qwm/osint/__main__.py`, `git diff --stat`) | Five files exceed 1,000 LOC (`collect.py`: 4,823; `__init__.py`: 2,572; `osint/__main__.py`: 2,094; `dossier.py`: 1,503; `selftest.py`: 1,425), totaling 12,417 of 25,173 LOC (49.3%). Combined with 28 uncommitted modified files (`+2099 / -308` lines) and 4 untracked modules (`gate.py`, `transforms.py`, `filters.py`, `tech_recon.py`), regressions during review or refactoring carry high blast radius and slow onboarding. | Freeze new features until the uncommitted diff is split into reviewed PRs with `pytest` coverage; decompose `collect.py` and `src/qwm/__init__.py` by domain (collectors, REPL commands, provider client). | `wc -l src/qwm/osint/collect.py src/qwm/__init__.py src/qwm/osint/__main__.py src/qwm/osint/dossier.py src/qwm/selftest.py` reproduces the 12,417-line total. |

## Technical Debt

### Missing items for production readiness

| Subsystem | Missing Item | Evidence (File Path / Check) | Impact |
| --- | --- | --- | --- |
| CI/CD | `packages/osint-recon` tests (40 `pytest` tests) not run in CI | `.github/workflows/ci.yml:28-37` | Regressions in `osint-recon` (`sweep.py`, `engine.py`, `extractors.py`, `tech_recon.py`) can merge undetected. |
| CI/CD | `ruff` skips `packages/osint-recon/src/` and tests | `.github/workflows/ci.yml:37` runs `uvx ruff@0.17.7 check src` only | Lint issues in 18 files under `packages/osint-recon/src/` go unchecked. |
| CI/CD | Narrow lint rules & no type checker | `pyproject.toml:49-51` (`E4,E7,E9,F` only); no `mypy`/`pyright` config | Bug-prone patterns (broad `except`, missing error handling, type mismatches across dicts/async calls) are missed. |
| CI/CD | No dependency CVE scan or SAST job | `.github/workflows/ci.yml:1-54` | Vulnerable transitive packages (`aiohttp`, `curl-cffi`, `pillow`) are not flagged automatically. |
| Observability | No structured logging in `src/qwm/` | Only `packages/osint-recon/src/osint_recon/search/engine.py:7,19` imports `logging` | Silent `except Exception: pass` blocks in `src/qwm/poc.py:77-78,93-94,177-178,215-216`, `src/qwm/__init__.py:404`, and `src/qwm/chat.py:699,712,762,773,787,813` hide operational failures. |
| Observability | No metrics, tracing, or health-check endpoints | `grep` across `src/` and `packages/osint-recon/src/` found 0 references to `prometheus`, `opentelemetry`, `/health`, or `/metrics` | Cannot monitor latency, error rate, token spend, or search-backend circuit-breaker trips in commercial operation. |
| Resilience | No `SIGTERM` / graceful shutdown handler | `grep` across `src/` and `packages/osint-recon/src/` found 0 `signal.signal` or `SIGTERM` handlers | Killing a running batch `--scan` or `--osint` job relies solely on atomic file writes rather than flushing/canceling active async tasks cleanly. |
| Deployment | No `Dockerfile` or reproducible container spec | Root listing shows 0 `Dockerfile` / `docker-compose*` files | Operators have no standard sandboxed container image for running `qwm` with `bwrap` and pinned OS tools. |
| Configuration | Incomplete `.env.example` & static SearXNG secret | `.env.example:1-25`, `src/qwm/osint/guide.py:78`, `src/qwm/__init__.py:2383` | Operators miss `QWM_CRITIC_MODEL`, `QWM_OPSEC`, `QWM_OSINT_SESSIONS`, `QWM_RENDER_JS`, and `QWM_RESPONSES` and copy a hardcoded `secret_key`. |
| Git Hygiene | Missing `.gitignore` entries | `.gitignore:1-15` omits `reports/`, `packages/osint-recon/.venv/`, `.agents/` | Local OSINT reports and sub-package venvs risk accidental commits or noisy `git status`. |
| Release Verification | Wheel build does not verify `osint-recon` runtime import | `.github/workflows/ci.yml:46-54` | Broken wheel packaging can pass CI silently. |
| Security Audit | `unverified:` live CVE status of installed lockfile | Run `uvx pip-audit -r <(uv export --frozen --no-hashes)` to verify dependencies in `uv.lock` | Unknown whether pinned versions in `uv.lock` have open CVEs. |

### Unnecessary items, harm, and recommended actions

| Item | File Path(s) | Harm | Action |
| --- | --- | --- | --- |
| Stale build artifacts (`0.3.0`) | `dist/qwm-0.3.0-py3-none-any.whl`, `dist/qwm-0.3.0.tar.gz` | Outdated artifacts (0.3.0 vs `pyproject.toml:3` `0.3.6`) can be uploaded or installed by mistake. | **Delete** stale files in `dist/` and regenerate only in CI release jobs. |
| Duplicate lockfile | `packages/osint-recon/uv.lock` | Duplicates root `uv.lock` and risks version drift between standalone `osint-recon` tests and `qwm` runtime. | **Refactor** into a single `uv` workspace (`[tool.uv.workspace]` in `pyproject.toml`) and **delete** `packages/osint-recon/uv.lock`. |
| Untracked local OSINT exports in repo root | `reports/osint_case_<redacted>.zip`, `reports/osint_dossier_<redacted>.html`, `reports/osint_dossier_<redacted>.md`, `reports/osint_graph_<redacted>.graphml`, `reports/osint_graph_<redacted>.json` | Clutters working tree and risks committing investigation artifacts/PII. | **Delete** or move out of the repository tree and add `reports/` to `.gitignore`. |
| Broad silent exception handlers | `src/qwm/poc.py:77-78,93-94,177-178,215-216`, `src/qwm/__init__.py:404`, `src/qwm/chat.py:699,712,762,773,787,813` | Masks root causes during PoC sandboxing, session persistence, and terminal rendering. | **Refactor** to catch specific exception types and emit structured debug/warning logs. |
| Hardcoded SearXNG secret example | `README:168`, `src/qwm/osint/guide.py:78`, `src/qwm/__init__.py:2383` | Encourages copy-pasting the same static `secret_key` across deployments. | **Refactor** snippet to generate a secret dynamically via `openssl rand -hex 32`. |
| Unused / redundant `about` file in repo root | `about` (ignored in `.gitignore:11`) | Leftover local metadata file sitting beside manifests. | **Delete** locally if unneeded, and remove the stray entry from `.gitignore:11` once confirmed unused. |
| Hardcoded test canary string inside production module | `src/qwm/poc.py:873,878,885` (`QWM_CANARY_READ_123`) | Embeds selftest fixtures directly inside runtime module `src/qwm/poc.py` (same pattern inflates `src/qwm/osint/__main__.py` to 2,094 LOC). | **Refactor** embedded selftests into `tests/` executed by `pytest` so runtime modules shrink and avoid shipping test code. |
| Monolithic `collect.py` & `__init__.py` | `src/qwm/osint/collect.py` (4,823 LOC), `src/qwm/__init__.py` (2,572 LOC) | High merge-conflict probability, slow review, and difficult unit testing of individual collectors or slash commands. | **Refactor** incrementally into cohesive submodules (for example, `collectors/*.py` and `commands.py`). |

## Sprint 1 Plan

**Capacity:** 10.0 working days (2 weeks, 1 developer). Estimates assume existing `uv`, Python `3.13`, and local `pytest`/`ruff` tooling.
*Estimate disproof check:* If workspace packaging requires publishing `osint-recon` to an external index rather than bundling under `src/`, Task 2 grows by `+1.5` days and displaces Task 9.

| Priority | Task | Linked Finding(s) | Files | Estimate (days) | Depends On | Definition of Done |
| --- | --- | --- | --- | --- | --- | --- |
| P0 | Update `.gitignore` (`reports/`, `packages/osint-recon/.venv/`), clean stale `dist/qwm-0.3.0*`, and remove untracked exports from repo tree | Risk #2, Contradiction #6 | `.gitignore`, `dist/`, `reports/` | 0.5 | None | `git check-ignore reports/x.zip` exits `0`; `dist/` contains no `0.3.0` files; `git status --porcelain` shows 0 untracked OSINT case files. |
| P0 | Fix `osint-recon` packaging for non-editable wheel installs and verify import inside isolated venv | Risk #1 | `pyproject.toml`, `packages/osint-recon/pyproject.toml`, `.github/workflows/ci.yml` | 2.0 | None | `uv build` produces `0.3.6` wheel; installing `dist/*.whl` into a fresh `/tmp/venv` passes `python -c "import qwm, osint_recon"` and `qwm --osint-guide` with exit code `0`. |
| P0 | Expand CI pipeline: `--frozen`, `packages/osint-recon` `pytest` (40 tests), `ruff` over `packages/osint-recon/src`, and Python `3.14` classifier sync | Risk #4, Contradiction #4, #5 | `.github/workflows/ci.yml`, `pyproject.toml` | 1.0 | Task 2 | CI workflow runs `uv sync --frozen`, `pytest` on `packages/osint-recon/tests` (exit `0`), `ruff check src packages/osint-recon/src` (exit `0`), and `pyproject.toml` lists Python `3.14` classifier. |
| P0 | Consolidate to a single root `uv` workspace lockfile and add `pip-audit` dependency scan to CI | Risk #4, Duplicate lockfile | `pyproject.toml`, `uv.lock`, `packages/osint-recon/uv.lock`, `.github/workflows/ci.yml` | 0.5 | Task 3 | `packages/osint-recon/uv.lock` is removed; `uv lock --check` exits `0`; CI executes `pip-audit` and fails on high/critical unpatched advisories. |
| P0 | Triage, split, and commit the 28 modified files and 4 untracked modules into clean tested commits | Risk #5 | `src/qwm/osint/gate.py`, `src/qwm/osint/transforms.py`, `packages/osint-recon/src/osint_recon/filters.py`, `packages/osint-recon/src/osint_recon/tech_recon.py`, `packages/osint-recon/tests/test_tech_recon.py` | 1.5 | Task 1 | All working-tree changes are committed in logical PRs; `git diff` is empty on `main`; all 6 `qwm` selftests and 40 `osint-recon` tests pass. |
| P1 | Reconcile `README`, `.env.example`, and in-app help strings; replace static SearXNG `secret_key` with `openssl rand -hex 32` | Contradictions #1, #2, #3, #7 | `README`, `.env.example`, `src/qwm/__init__.py`, `src/qwm/osint/guide.py` | 1.0 | Task 5 | All 6 missing slash commands and 5 missing env vars are documented in `README` and `.env.example`; `/osint` help matches 2/3-wave docs; `grep "qwm-local-searxng-key"` returns `0` matches. |
| P1 | Add structured `logging` across `src/qwm/` and replace silent `except Exception: pass` blocks in `poc.py`, `chat.py`, and `__init__.py` | Missing observability, Risk #3 | `src/qwm/poc.py`, `src/qwm/chat.py`, `src/qwm/__init__.py` | 1.5 | Task 5 | `src/qwm/` configures a central logger (`QWM_LOG_LEVEL`); 0 bare `except Exception: pass` remain in `src/qwm/poc.py` and `src/qwm/__init__.py`; sandbox fallback logs a `WARNING` event. |
| P1 | Add `SIGTERM` graceful shutdown handler for active async OSINT/scanner jobs and add `Dockerfile` template for sandboxed runs | Missing resilience & deployment | `src/qwm/__init__.py`, `src/qwm/osint/__main__.py`, `Dockerfile` | 1.0 | Task 7 | Sending `SIGTERM` during a mocked async run cancels tasks cleanly and exits without leaving partial lock files; `docker build .` succeeds and runs `qwm --version` (exit `0`). |
| P1 | Expand `ruff` lint rules (`B`, `S`, `I`) and extract embedded selftest fixtures from `src/qwm/poc.py` into `tests/` | Narrow lint rules, embedded canary string | `pyproject.toml`, `src/qwm/poc.py`, `tests/` | 1.0 | Task 3, Task 7 | `uvx ruff check src packages/osint-recon/src` passes with `B,E4,E7,E9,F,I` enabled; `grep QWM_CANARY_READ_123 src/qwm/poc.py` returns `0` matches while `pytest` passes. |

**Total estimated effort:** `0.5 + 2.0 + 1.0 + 0.5 + 1.5 + 1.0 + 1.5 + 1.0 + 1.0 = 10.0` working days.
