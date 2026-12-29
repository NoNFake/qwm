---
name: terminal-ui-style
description: Keeps qwm terminal output minimal, zero-emoji, with dim reasoning gutter bars, compact prompt, and non-duplicated turn footers.
---

# Terminal UI Style (Variant A)

Apply when modifying banner, prompt, reasoning stream, or per-turn footer output in `src/qwm/`.

## Rules
1. **Banner**: show `qwm {VER} · {model}{eff_tag} · {mode}` on line 1, only the endpoint host (`urlsplit(BASE).netloc`) on line 2, and concise key hints on line 3.
2. **Prompt**: keep it minimal (`> `, or combinations of `orch`, `osint`, `pentest`, `fuck` -> up to `orch osint pentest fuck >`) so model and effort are not duplicated three times per screen. `osint` replaces the base prompt, `pentest` appends its brief and `prompt/modes/pentest` overlay to the base, and all mode flags are independent (`_system()` appends `prompt/modes/fuck` on top of base/osint/pentest instead of replacing it); `_mascot()` supports `osint`, `fuck`, and `osint+fuck`, pentest keeps the default cat. Mode toggles (`Shift+Tab` / `/orch off`, `/fuck`, bare `/osint`, bare `/pentest`) are silent and shown only via the prompt tag.
3. **Reasoning**: prefix dim reasoning lines with `  │ ` and leave one blank line before the answer.
4. **Footer**: use `reply.line(..., compact=True)` indented by 2 spaces (`  1.1s · 37 out (28r) · 198 t/s · ctx <1% · $0.0003`) without repeating the model name.

## Verification
- `uv run qwm --selftest` exits `0`.
- `uvx ruff@0.17.7 check src packages/osint-recon/src` exits `0`.
