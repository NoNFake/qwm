---
name: ruff-quality-gate
description: Enables and verifies ruff bugbear (B) lint checks alongside E4/E7/E9/F across src and packages/osint-recon/src.
---

# Ruff Quality Gate

Run after edits to Python modules to catch closure bugs (`B023`), duplicate literals (`B033`), exception chaining issues (`B904`), and implicit `zip()` truncation (`B905`).

## Checklist
1. Keep `select = ["B", "E4", "E7", "E9", "F"]` in `pyproject.toml`.
2. Bind loop variables explicitly in nested closures (`_x=x`).
3. Use explicit `strict=False` or `strict=True` on `zip()`.
4. Use `raise ... from None` or `raise ... from exc` inside `except` blocks.

## Verification
- `uvx ruff@0.17.7 check src packages/osint-recon/src` exits `0`.
