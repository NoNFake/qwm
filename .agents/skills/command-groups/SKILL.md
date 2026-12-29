---
name: command-groups
description: Organizes slash commands into groups/subgroups, keeps /osint subcommands unified with Tab completion, and preserves legacy top-level aliases.
---

# Command Groups & Subcommands

Apply when adding or modifying slash commands in `src/qwm/__init__.py`.

## Rules
1. Register new root commands in both `COMMANDS` and `COMMAND_GROUPS` (groups: `model & agent`, `osint`, `security`, `session`, `system` — e.g. `/swarm` in `model & agent` reusing `_delegate_many` + `/tasks` with uncapped `_swarm_plan` throttled by `QWM_CONCURRENCY`; `/cd` and `/ls` in `system`, `/cd` using `_pick()` with `.`, `..`, `~` + subdir Tab completion, `/ls` using stdlib `stat.filemode` + human size; security holds `/engagement`, `/scope`, `/pentest`, `/findings`; `/engagement` completes `clear`).
2. Put OSINT-specific commands under `OSINT_SUBCOMMANDS` and `_OSINT_SUB_ALIAS` so they appear under `/osint <run|tools|opsec|guide>` with Tab completion.
3. Preserve active top-level aliases (`/opsec`, `/osint-guide`, `/new`, `/q`) in `command()` and `USAGE` without cluttering the root `/` menu. Deleted stubs (`/pivot`, `/brief`, `/case`, `/dossier`, `/searxng`) stay removed.
4. Ensure `/help <group>` displays just that group and `/help <cmd>` displays command usage.

## Verification
- `uv run qwm --selftest` exits `0`.
- `uvx ruff check src` exits `0`.
