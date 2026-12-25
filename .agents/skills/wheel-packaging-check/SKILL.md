---
name: wheel-packaging-check
description: Verifies Python wheels bundle all local sub-packages and prompt assets with zero unresolved local editable path dependencies.
---

# Wheel Packaging Check

Use when changing `pyproject.toml`, `[tool.hatch.build]`, or local sub-packages.

## Checklist
1. Never leave `{ path = "...", editable = true }` in `[project.dependencies]` for code that must ship in a wheel or `git+https` install.
2. Bundle local packages via `[tool.hatch.build.targets.wheel]` (`packages` + `sources`) and declare their PyPI runtime deps in `[project.dependencies]`.
3. Resolve bundled data files (like `qwm/prompt/`) relative to the installed package first (`parents[1]`), falling back to repo layout (`parents[3]`).
4. Build and smoke-test in a fresh isolated venv outside the repo:
   ```bash
   uv build
   uv venv /tmp/wheel-test --python 3.13
   uv pip install --python /tmp/wheel-test/bin/python dist/*.whl
   /tmp/wheel-test/bin/python -c "import qwm, osint_recon"
   /tmp/wheel-test/bin/qwm --version
   /tmp/wheel-test/bin/python -m qwm.osint --selftest
   rm -rf /tmp/wheel-test dist/*
   ```

## Verification
- Wheel zip listing contains both `qwm/prompt/system` and `osint_recon/__init__.py`.
- All imports and selftests pass in the isolated venv with exit code `0`.
