"""Chain-of-Custody evidence storage for the qwm OSINT profile."""
import contextlib
import hashlib
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from .graph import case_dir, case_slug

_EXT_RE = re.compile(r"^[a-z0-9]{1,8}$")


def _open_private_bin(path: Path):
    """Open binary path with 0o600 permissions atomically and without following symlinks."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)
        return os.fdopen(fd, "wb")
    except BaseException:
        os.close(fd)
        raise


def save_evidence(
    raw: bytes | str,
    *,
    source_family: str,
    tier: str,
    url: str,
    ext: str = "json",
    root: Path | None = None,
    case: str | None = None,
) -> dict:
    """Persist immutable raw evidence by SHA-256 with 0o600 permissions and UTC metadata."""
    if tier not in ("primary", "secondary"):
        raise ValueError(f"invalid evidence tier: {tier!r}")
    family = source_family.strip()
    if not family:
        raise ValueError("source_family must be non-empty")
    clean_ext = ext.strip().lower().lstrip(".")
    if not _EXT_RE.fullmatch(clean_ext):
        clean_ext = "json"
    data = raw.encode("utf-8", errors="replace") if isinstance(raw, str) else bytes(raw)
    sha256 = hashlib.sha256(data).hexdigest()

    slug = case_slug(case) if case else "default"
    ev_dir = case_dir(slug, root=root) / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    dest = ev_dir / f"{sha256}.{clean_ext}"
    if dest.is_symlink():
        raise OSError(f"refusing symlink evidence path: {dest}")
    if not (dest.is_file() and dest.stat().st_size == len(data)):
        with _open_private_bin(dest) as f:
            f.write(data)
    rel_path = f".qwm/osint/{slug}/evidence/{sha256}.{clean_ext}"
    return {
        "sha256": sha256,
        "path": rel_path,
        "abs_path": str(dest),
        "source_family": family,
        "tier": tier,
        "url": url,
        "captured_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "size": len(data),
    }


def verify_evidence(path: Path, expected_sha256: str) -> bool:
    """Verify that path is a regular non-symlink file whose SHA-256 matches expected_sha256."""
    if not expected_sha256 or path.is_symlink() or not path.is_file():
        return False
    try:
        data = path.read_bytes()
    except OSError:
        return False
    return hashlib.sha256(data).hexdigest() == expected_sha256.strip().lower()
