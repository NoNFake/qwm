"""Owner-only engagement state storage helpers.

The engagement state lives under ``<workspace>/.qwm/engagements/<slug>/``.
Directories are created owner-only (0700), files are written owner-only (0600)
atomically, symlinks are refused, and existing files with group/world permissions
are rejected instead of being rewritten. This module is used by evidence,
findings, reports and benchmark snapshots.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import threading
import time
from pathlib import Path


class StoreError(ValueError):
    """Unsafe, missing or corrupt engagement state storage."""


_LOADS_GUARD = threading.Lock()
_LOCKS: dict[str, threading.Lock] = {}
_TMP_COUNTER = 0


def slug(brief) -> str:
    """Stable directory slug for an engagement brief (or a name string)."""
    name = getattr(brief, "name", brief)
    clean = re.sub(r"[^a-z0-9]+", "-", str(name).lower()).strip("-")[:60]
    return clean or "engagement"


def dir_for(brief, root=None) -> Path:
    """Engagement state directory under the workspace root."""
    base = Path(root or Path.cwd()).resolve()
    return base / ".qwm" / "engagements" / slug(brief)


def evidence_dir(eng_dir) -> Path:
    return Path(eng_dir) / "evidence"


def sessions_dir(eng_dir) -> Path:
    return Path(eng_dir) / "sessions"


def findings_path(eng_dir) -> Path:
    return Path(eng_dir) / "findings.json"


def report_paths(eng_dir) -> tuple[Path, Path]:
    base = Path(eng_dir)
    return base / "report.md", base / "report.json"


def manifest_path(eng_dir) -> Path:
    return evidence_dir(eng_dir) / "manifest.json"


def lock_for(path) -> threading.Lock:
    """Process-wide lock registry keyed by resolved path."""
    key = str(Path(path).resolve())
    with _LOADS_GUARD:
        lock = _LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _LOCKS[key] = lock
        return lock


def _check_dir(path: Path) -> None:
    if path.is_symlink():
        raise StoreError(f"unsafe path: {path} is a symlink")
    if not path.exists():
        return
    if not path.is_dir():
        raise StoreError(f"unsafe path: {path} is not a directory")
    if path.stat().st_mode & 0o077:
        raise StoreError(f"unsafe path: {path} has group/world permissions")


def check_private_dir(path) -> Path:
    """Validate an existing private directory (missing is allowed for reads)."""
    p = Path(path)
    if p.is_symlink():
        raise StoreError(f"unsafe path: {p} is a symlink")
    if p.exists():
        if not p.is_dir():
            raise StoreError(f"unsafe path: {p} is not a directory")
        if p.stat().st_mode & 0o077:
            raise StoreError(f"unsafe path: {p} has group/world permissions")
    return p


def ensure_private_dir(path) -> Path:
    """Create a directory chain owner-only (0700) and refuse unsafe existing paths."""
    p = Path(path)
    missing: list[Path] = []
    cur = p
    while not cur.exists():
        if cur.is_symlink():
            raise StoreError(f"unsafe path: {cur} is a symlink")
        missing.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    if cur.is_symlink():
        raise StoreError(f"unsafe path: {cur} is a symlink")
    if not cur.is_dir():
        raise StoreError(f"unsafe path: {cur} is not a directory")
    _check_dir(p)
    for d in reversed(missing):
        if d.is_symlink():
            raise StoreError(f"unsafe path: {d} is a symlink")
        d.mkdir(mode=0o700)
        with contextlib.suppress(OSError):
            os.chmod(d, 0o700)
    _check_dir(p)
    return p


def _check_file(path: Path) -> None:
    if path.is_symlink():
        raise StoreError(f"unsafe path: {path} is a symlink")
    if not path.exists():
        return
    if not path.is_file():
        raise StoreError(f"unsafe path: {path} is not a regular file")
    if path.stat().st_mode & 0o077:
        raise StoreError(f"unsafe path: {path} has group/world permissions")


def _tmp_path(parent: Path) -> Path:
    global _TMP_COUNTER
    with _LOADS_GUARD:
        _TMP_COUNTER += 1
        n = _TMP_COUNTER
    return parent / f".tmp-{os.getpid()}-{threading.get_ident()}-{time.monotonic_ns()}-{n}"


def write_private_bytes(path, data: bytes) -> None:
    """Atomically replace a file with owner-only 0600 content, refusing symlinks."""
    p = Path(path)
    if p.is_symlink():
        raise StoreError(f"unsafe path: {p} is a symlink")
    ensure_private_dir(p.parent)
    _check_file(p)
    tmp = _tmp_path(p.parent)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            with contextlib.suppress(OSError):
                os.fsync(handle.fileno())
        os.replace(tmp, p)
        with contextlib.suppress(OSError):
            os.chmod(p, 0o600)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def read_private_bytes(path) -> bytes | None:
    p = Path(path)
    _check_file(p)
    if not p.exists():
        return None
    try:
        return p.read_bytes()
    except OSError as exc:
        raise StoreError(f"cannot read {p}: {exc}") from exc


def read_private_text(path) -> str | None:
    p = Path(path)
    data = read_private_bytes(p)
    if data is None:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StoreError(f"corrupt text file {p}: {exc}") from exc


def read_private_json(path) -> object | None:
    p = Path(path)
    text = read_private_text(p)
    if text is None:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise StoreError(f"corrupt JSON in {p}: {exc}") from exc


def write_private_json(path, obj) -> None:
    """Write a JSON document atomically with sorted keys and owner-only permissions."""
    payload = (json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    write_private_bytes(Path(path), payload)


def write_private_text(path, text: str) -> None:
    write_private_bytes(Path(path), text.encode("utf-8"))


__all__ = [
    "StoreError",
    "check_private_dir",
    "dir_for",
    "ensure_private_dir",
    "evidence_dir",
    "findings_path",
    "lock_for",
    "manifest_path",
    "read_private_bytes",
    "read_private_json",
    "read_private_text",
    "report_paths",
    "sessions_dir",
    "slug",
    "write_private_bytes",
    "write_private_json",
    "write_private_text",
]
