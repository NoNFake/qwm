---
name: command-groups
description: Organizes slash commands into groups/subgroups, keeps /osint subcommands unified with Tab completion, and preserves legacy top-level aliases.
---

# Command Groups & Subcommands

Apply when adding or modifying slash commands in `src/qwm/__init__.py`.

## Rules
1. Register new root commands in both `COMMANDS` and `COMMAND_GROUPS` (groups: `model & agent`, `osint`, `security`, `session`, `system` — e.g. `/swarm` in `model & agent`, reusing `_delegate_many` + `/tasks` with a single-call `_swarm_plan` JSON splitter instead of a separate worker runtime).
2. Put OSINT-specific commands under `OSINT_SUBCOMMANDS` and `_OSINT_SUB_ALIAS` so they appear under `/osint <run|pivot|case|brief|opsec|dossier|searxng|guide>` with Tab completion.
3. Preserve existing top-level aliases (`/pivot`, `/brief`, `/case`, `/opsec`, `/dossier`, `/searxng`, `/osint-guide`, `/new`, `/q`) in `command()` and `USAGE` without cluttering the root `/` menu.
4. Ensure `/help <group>` displays just that group and `/help <cmd>` displays command usage.

## Verification
- `uv run qwm --selftest` exits `0`.
- `uvx ruff@0.17.7 check src packages/osint-recon/src` exits `0`.
