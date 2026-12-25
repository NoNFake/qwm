---
name: git-hygiene-guard
description: Ensures generated OSINT reports, sub-package virtualenvs, and stale dist artifacts are excluded from git and never committed.
---

# Git Hygiene Guard

Apply this check before committing changes in a Python monorepo with local report exports or sub-packages.

## Checklist
1. Verify `.gitignore` covers runtime/export directories (`reports/`, `.qwm/`, `.env`, `dist/`, `.venv`, `packages/*/.venv/`).
2. Confirm no untracked sensitive/export files are staged before commit:
   `git check-ignore -v reports/example.zip` must exit `0`.
3. Remove stale build artifacts in `dist/` whose version does not match `pyproject.toml`:
   `ls -lh dist/` and confirm no old `.whl`/`.tar.gz` remain.
4. Before creating fix branches, ensure `git status --short` is clean so feature/fix diffs stay isolated.

## Verification
- `git check-ignore reports/osint_case_test.zip` exits `0`
- `git status --porcelain` shows no untracked report bundles or stale `dist/` wheels
