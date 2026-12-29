---
name: engagement-policy
description: Structured TOML engagement brief (RoE), host/identity scope matching, time window, OPSEC ceilings, and OSINT plugin isolation.
---

# Engagement Policy

Apply when changing `src/qwm/engagement.py`, `--engagement` / `/engagement`, `out_of_scope`, bash/OSINT scope checks, or OSINT plugin env isolation.

## Invariants
1. `src/qwm/engagement.py` owns the structured brief: authorization metadata (`name`, `authorized_by`, `authorization_ref`), hosts (`targets`/`exclude_targets`), identities (`subjects`/`exclude_subjects`), window (`starts_at`/`ends_at`), and optional ceilings (`opsec`, `max_hops`). Unknown fields are rejected; at least one target or subject is required.
2. Host matching is textual and host-level: exact host, `*.subdomain` (apex excluded), IP or CIDR; URL entries are reduced to the host and only accept empty/`/`/`/*` paths; ports are rejected. Exclusions win over includes and over loopback; loopback and `0.0.0.0` stay allowed unless explicitly excluded. The policy never resolves DNS.
3. Identity matching is strict: email patterns must contain `@`; handles match `@handle` or `handle`; phones compare digits with formatting stripped. A username/email/phone target needs a matching subject; network targets never authorize identity lookups. Local file targets are allowed only inside the workspace.
4. A brief is authoritative while active: `out_of_scope` and OSINT target checks use it instead of `QWM_SCOPE`; `--scope` cannot be combined with it; `/scope` is read-only and `/opsec` is capped; `--opsec`/`--max-hops` cannot exceed brief ceilings. `QWM_ENGAGEMENT` is trusted config/environment only (not `_SAFE_CWD_KEYS`), so a workdir `.env` cannot load a scope.
5. `/engagement <path>` loads a brief mid-session (`/engagement` shows it, `/engagement clear` drops it); loading sets `scope`/`stats["scope"]` to `brief.scope_summary()`, applies stricter OPSEC/max-hop ceilings, syncs the prompt, and audits load/replace/clear in `.qwm/audit.jsonl`. `_system()` appends `brief.prompt_block()`; the pentest brief and `/swarm`/delegate prompts receive the scope summary and block.
6. Bash enforcement: `out_of_scope(cmd)` checks extracted hosts; an active brief also blocks commands with hosts or a network tool outside its window. Time-window blocking must not stop local commands. Scope stays an accident guard: interpreters, scripts, `-iL` lists and shell variables are not inspected.
7. OSINT enforcement happens in `run_plugin` before spawn: `target_error()` checks brief (or legacy `QWM_SCOPE` for URL/domain/email) and the window; identifiers are checked against subjects. Manifest `opsec` defaults to `passive`; a plugin above the session tier is refused. If `QWM_SCOPE` is set with no brief, URL/domain targets and email domains are checked; handles/phones are allowed.
8. OSINT plugins do not inherit the qwm environment. `_plugin_env` passes only an allowlisted baseline (`PATH`, `HOME`, XDG/LC, proxy/TLS, selected UV vars) plus manifest-declared `env_key`/`env_keys` and a small compat table for the sibling plugins (`OSINT_PROXY`; `GITHUB_TOKEN` only for `github_commits`; `INSTAGRAM_SESSIONID`/`CHROME_PATH`/`IG_DEBUG`/`INSTAGRAM_MAX_ACCOUNTS` only for `instagram`; `LEAKS_API_URL` for `leaks_byok`; `OSINT_DUMPS_DIR` for `local_dumps`). `QWM_API_KEY` and unrelated secrets are stripped. New plugins declare `env_keys`; do not widen the compat table without a plugin-specific reason. BYOK plugins must declare a key and have it set. Plugins run in their own process group with stdin closed; timeout/cancel kills the group. This is env hygiene, not filesystem isolation.
9. `.qwm/osint/<slug>/vault` is plugin state; no SQLite graph/dossier exists in current qwm. Do not re-document removed graph features.
10. `parse_brief` rejects naive timestamps, `starts_at >= ends_at`, bare `*`, path/port entries, invalid OPSEC, negative hops, and malformed hostnames. Keep the example at `docs/engagement-brief.example.toml` valid and the README rules in sync.

## Verification
- `uv run qwm --selftest` exits 0 (brief parsing/matching, bash/window blocks, `/engagement`, OSINT scope/opsec/env tests).
- `uvx ruff@0.17.7 check src` exits 0.
- Manual CLI: `qwm --engagement <brief> --osint-guide` shows the active brief; `--opsec`/`--max-hops` above ceilings fail; `--scope` with a brief fails.
