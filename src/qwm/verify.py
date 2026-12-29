"""Detect a project's verification command (tests/lint) for the verify tool and auto-verify."""
import importlib.util
import json
import os
import re
import shlex
import shutil
import sys
import tomllib
from pathlib import Path

from .repo_map import SKIP_DIRS

ENV_CMD = "QWM_VERIFY_CMD"


def _pyproject(root: Path) -> dict:
    try:
        with (root / "pyproject.toml").open("rb") as f:
            data = tomllib.load(f)
    except (OSError, ValueError):  # includes TOMLDecodeError and invalid UTF-8
        return {}
    return data if isinstance(data, dict) else {}


def _configured(root: Path) -> str:
    tool = _pyproject(root).get("tool")
    cfg = tool.get("qwm") if isinstance(tool, dict) else None
    verify = cfg.get("verify") if isinstance(cfg, dict) else None
    if isinstance(verify, str):
        return verify.strip()
    if isinstance(verify, list) and verify and all(isinstance(x, str) and x.strip() for x in verify):
        return " && ".join(x.strip() for x in verify)
    return ""


def _has_python_tests(root: Path) -> bool:
    """True when any test_*.py or *_test.py exists anywhere outside skipped directories."""
    for _dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py")):
                return True
    return False


def _pytest_cmd(root: Path) -> str | None:
    if not _has_python_tests(root):
        return None
    venv_pytest = root / ".venv" / "bin" / "pytest"
    if venv_pytest.is_file() and os.access(venv_pytest, os.X_OK):
        return ".venv/bin/pytest -q"
    if (root / "uv.lock").is_file() and shutil.which("uv"):
        return "uv run pytest -q"
    if shutil.which("pytest"):
        return "pytest -q"
    if importlib.util.find_spec("pytest"):
        return f"{shlex.quote(sys.executable)} -m pytest -q"
    return None


def _package_json_cmd(root: Path) -> tuple[str, str]:
    try:
        data = json.loads((root / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "", ""
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return "", ""
    if (root / "pnpm-lock.yaml").is_file():
        pm = "pnpm"
    elif (root / "yarn.lock").is_file():
        pm = "yarn"
    elif (root / "bun.lockb").is_file() or (root / "bun.lock").is_file():
        pm = "bun"
    else:
        pm = "npm"
    if not shutil.which(pm):
        return "", ""
    for key in ("test", "lint", "typecheck", "check"):
        val = scripts.get(key)
        if not isinstance(val, str) or not val.strip() or "no test specified" in val:
            continue
        if pm == "npm":
            cmd = "npm test" if key == "test" else f"npm run {key}"
        elif pm == "yarn":
            cmd = f"yarn {key}"
        else:
            cmd = f"{pm} test" if key == "test" else f"{pm} run {key}"
        return cmd, f"package.json scripts.{key}"
    return "", ""


def _makefile_cmd(root: Path) -> str:
    try:
        text = (root / "Makefile").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    if not re.search(r"(?m)^test\s*:", text) or not shutil.which("make"):
        return ""
    return "make test"


def _ruff_cmd(root: Path) -> str:
    tool = _pyproject(root).get("tool")
    configured = isinstance(tool, dict) and isinstance(tool.get("ruff"), dict)
    configured = configured or any((root / name).is_file() for name in ("ruff.toml", ".ruff.toml"))
    if not configured:
        return ""
    venv_ruff = root / ".venv" / "bin" / "ruff"
    if venv_ruff.is_file() and os.access(venv_ruff, os.X_OK):
        return ".venv/bin/ruff check ."
    if shutil.which("ruff"):
        return "ruff check ."
    if (root / "uv.lock").is_file() and shutil.which("uv"):
        return "uv run ruff check ."
    return ""


def detect(root: Path | None = None) -> tuple[str, str]:
    """Return (command, source) for the project's checks, or ("", "") when nothing is found.

    Precedence: QWM_VERIFY_CMD, pyproject [tool.qwm].verify, package.json scripts, pytest,
    cargo test, go test, Makefile test, ruff. Only commands whose runner looks available are
    returned, so a detected command is expected to run.
    """
    base = (root or Path.cwd()).resolve()
    env_cmd = os.getenv(ENV_CMD, "").strip()
    if env_cmd:
        return env_cmd, ENV_CMD
    if cmd := _configured(base):
        return cmd, "pyproject [tool.qwm]"
    pkg_cmd, pkg_src = _package_json_cmd(base)
    if pkg_cmd:
        return pkg_cmd, pkg_src
    if cmd := _pytest_cmd(base):
        return cmd, "pytest"
    if (base / "Cargo.toml").is_file() and shutil.which("cargo"):
        return "cargo test --quiet", "cargo"
    if (base / "go.mod").is_file() and shutil.which("go"):
        return "go test ./...", "go"
    if cmd := _makefile_cmd(base):
        return cmd, "Makefile"
    if cmd := _ruff_cmd(base):
        return cmd, "ruff"
    return "", ""
