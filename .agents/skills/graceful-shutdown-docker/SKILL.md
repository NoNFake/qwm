---
name: graceful-shutdown-docker
description: Ensures CLI async entry points handle SIGTERM cleanly and container builds run non-root with bubblewrap.
---

# Graceful Shutdown & Docker

Use when adding long-running async CLI commands or container deployment manifests.

## Checklist
1. Wrap `asyncio.run(...)` entry points with a `SIGTERM` handler that converts termination into `KeyboardInterrupt` so active tasks cancel cleanly and `finally:` blocks run.
2. Restore the previous `SIGTERM` handler in a `finally:` block.
3. Return exit code `143` for headless batch commands (`--osint`, `--scan`) interrupted by `SIGTERM`.
4. Keep `Dockerfile` multi-stage, install only the built wheel, include `bubblewrap`, and run as a non-root user. Do not `COPY packages/osint-recon/src` (removed).

## Verification
- `uv run qwm --selftest` exits `0`.
- `uvx ruff@0.17.7 check src` exits `0`.
- `docker build .` (`unverified:` if Docker daemon is unavailable in this environment).
