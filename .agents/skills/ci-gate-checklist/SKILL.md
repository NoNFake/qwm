---
name: ci-gate-checklist
description: Enforces frozen lockfile sync, full workspace pytest and ruff coverage, dependency CVE scanning, and wheel smoke tests in CI.
---

# CI Gate Checklist

Use whenever modifying `.github/workflows/ci.yml`, `pyproject.toml`, or sub-packages.

## Checklist
1. Always sync dependencies with `uv sync --frozen` in CI so builds match `uv.lock`.
2. Keep a single root `uv.lock` (do not commit duplicate `packages/*/uv.lock`).
3. Run tests and `ruff` against every package tree (`src` and `packages/osint-recon/src` + `packages/osint-recon/tests`).
4. Run `pip-audit` against `uv export --frozen --no-hashes`.
5. In the wheel build job, assert bundled assets/subpackages exist and execute selftests from an isolated venv.

## Verification
- `uv lock --check` exits `0`
- `uv run --with pytest --with pytest-asyncio pytest -q packages/osint-recon/tests` exits `0`
- `uvx ruff@0.17.7 check src packages/osint-recon/src` exits `0`
