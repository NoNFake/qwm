"""Owner-only HTTP evidence, session role jars, ${VAR} references and redaction.

Evidence records live in ``.qwm/engagements/<slug>/evidence/E-NNNN.json`` with
an owner-only manifest that repeats each record SHA-256. Session cookies live
only in ``sessions/<role>.json``; resolved secret values and cookie values are
masked with ``[REDACTED]`` in model-visible output, stored evidence, audit and
derived text.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .engagement_store import (
    StoreError,
    ensure_private_dir,
    evidence_dir,
    lock_for,
    manifest_path,
    read_private_json,
    sessions_dir,
    write_private_json,
)

REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
SENSITIVE_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "token",
})
MODEL_BODY_CAP = 20_000

_MASK_RE = re.compile(
    r'("?(?:password|passwd|pwd|secret|token|api_key|apikey|authorization)"?\s*[:=]\s*)([^&\s"\']+)',
    re.IGNORECASE,
)
_SESSION_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


class EvidenceError(ValueError):
    """Invalid evidence, session, header or environment reference."""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def mask_secret_fields(text: str) -> str:
    """Mask ``password=...``/``token: ...`` style secret fields in free text."""
    if not isinstance(text, str):
        return text
    return _MASK_RE.sub(lambda m: m.group(1) + "[REDACTED]", text)


class Redactor:
    """Replace known secret values in text with ``[REDACTED]``."""

    def __init__(self) -> None:
        self._secrets: set[str] = set()

    def add(self, value) -> None:
        if isinstance(value, str) and len(value) >= 3:
            self._secrets.add(value)

    def redact(self, text: str) -> str:
        if not isinstance(text, str) or not self._secrets:
            return text if isinstance(text, str) else text
        out = text
        for secret in sorted(self._secrets, key=len, reverse=True):
            if secret and secret in out:
                out = out.replace(secret, "[REDACTED]")
        return out

    def apply(self, text: str) -> str:
        """Redact known secret values and mask secret-looking fields."""
        if not isinstance(text, str):
            return text
        return mask_secret_fields(self.redact(text))


def resolve_refs(value, env=None, redactor: Redactor | None = None):
    """Resolve ``${VAR}`` references from the environment (at send time).

    Unknown or empty variables fail closed with a message naming only the
    variable. Every resolved value is registered with the redactor.
    """
    if value is None or not isinstance(value, str):
        return value
    environ = os.environ if env is None else env

    def replace(match: re.Match) -> str:
        name = match.group(1)
        val = environ.get(name)
        if val is None or val == "":
            raise EvidenceError(f"missing environment variable ${{{name}}}")
        if redactor is not None:
            redactor.add(val)
        return val

    return REF_RE.sub(replace, value)


def refs_in(value) -> list[str]:
    if not isinstance(value, str):
        return []
    return REF_RE.findall(value)


def validate_headers(headers) -> dict[str, str]:
    """Validate request headers and return them lowercased (refs kept intact)."""
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        raise EvidenceError("headers must be an object of strings")
    result: dict[str, str] = {}
    for name, value in headers.items():
        if not isinstance(name, str) or not name.strip() or not isinstance(value, str):
            raise EvidenceError("headers must be an object of strings")
        lower = name.strip().lower()
        if lower == "cookie":
            raise EvidenceError("header 'cookie' is not allowed; use a named session role")
        if lower in SENSITIVE_HEADERS and not REF_RE.search(value):
            raise EvidenceError(
                f"header '{lower}' must use a ${{VAR}} reference "
                "(literal secrets are not stored or replayed)"
            )
        result[lower] = value
    return result


def valid_session_name(name) -> bool:
    return isinstance(name, str) and bool(_SESSION_RE.fullmatch(name))


def validate_session_name(name) -> None:
    if not valid_session_name(name):
        raise EvidenceError(f"invalid session name '{name}'")


def session_path(eng_dir, role: str) -> Path:
    return sessions_dir(eng_dir) / f"{role}.json"


def load_session(eng_dir, role: str) -> dict | None:
    """Load a role cookie jar, or None when the jar has not been created yet."""
    p = session_path(eng_dir, role)
    obj = read_private_json(p)
    if obj is None:
        return None
    if not isinstance(obj, dict) or obj.get("schema") != "qwm.session.v1" or obj.get("role") != role:
        raise EvidenceError(f"corrupt session jar for role '{role}'")
    cookies = obj.get("cookies")
    if not isinstance(cookies, dict):
        raise EvidenceError(f"corrupt session jar for role '{role}'")
    return cookies


def save_session(eng_dir, role: str, engagement: str, cookies: dict) -> None:
    obj = {
        "schema": "qwm.session.v1",
        "engagement": engagement,
        "role": role,
        "cookies": cookies,
    }
    write_private_json(session_path(eng_dir, role), obj)


def parse_set_cookie(value: str, host: str):
    """Parse one Set-Cookie header into ``(name, cookie_dict)``."""
    parts = [part.strip() for part in (value or "").split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name, raw_value = parts[0].split("=", 1)
    name = name.strip()
    raw_value = raw_value.strip()
    if not name:
        return None
    cookie = {
        "value": raw_value,
        "domain": (host or "").lower(),
        "path": "/",
        "secure": False,
        "httponly": False,
        "expires": None,
    }
    for part in parts[1:]:
        low = part.lower()
        if low == "httponly":
            cookie["httponly"] = True
        elif low == "secure":
            cookie["secure"] = True
        elif low.startswith("path="):
            cookie["path"] = part.split("=", 1)[1].strip() or "/"
        elif low.startswith("domain="):
            domain = part.split("=", 1)[1].strip().lower()
            cookie["domain"] = domain.lstrip(".")
        elif low.startswith(("expires=", "max-age=")):
            cookie["expires"] = part.split("=", 1)[1].strip()
    return name, cookie


def cookie_header_for(cookies: dict, host: str, path: str = "/") -> str:
    """Build a Cookie header value from role jar cookies matching host/path."""
    host = (host or "").lower()
    path = path or "/"
    chunks: list[str] = []
    for name, cookie in cookies.items():
        if not isinstance(cookie, dict):
            continue
        domain = (cookie.get("domain") or "").lower()
        if domain and not (host == domain or host.endswith("." + domain)):
            continue
        cookie_path = cookie.get("path") or "/"
        if not path.startswith(cookie_path):
            continue
        chunks.append(f"{name}={cookie.get('value', '')}")
    return "; ".join(chunks)


def canonical_sha256(record: dict) -> str:
    """SHA-256 over the canonical JSON of a record without its sha256 key."""
    body = {k: v for k, v in record.items() if k != "sha256"}
    data = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def default_manifest(engagement: str) -> dict:
    return {
        "schema": "qwm.evidence.manifest.v1",
        "engagement": engagement,
        "next_id": 1,
        "records": {},
    }


def load_manifest(eng_dir, engagement: str | None = None) -> dict:
    p = manifest_path(eng_dir)
    obj = read_private_json(p)
    if obj is None:
        return default_manifest(engagement or Path(eng_dir).name)
    if not isinstance(obj, dict) or obj.get("schema") != "qwm.evidence.manifest.v1":
        raise EvidenceError(f"corrupt evidence manifest at {p}")
    if not isinstance(obj.get("records"), dict) or not isinstance(obj.get("next_id"), int):
        raise EvidenceError(f"corrupt evidence manifest at {p}")
    return obj


def record_path(eng_dir, evidence_id: str) -> Path:
    return evidence_dir(eng_dir) / f"{evidence_id}.json"


def write_evidence(
    eng_dir,
    engagement: str,
    request: dict,
    response: dict,
    *,
    replay_of: str | None = None,
    hop: int = 0,
    created_at: str | None = None,
) -> tuple[str, dict]:
    """Allocate the next E-NNNN id and write the owner-only record plus manifest."""
    lock = lock_for(manifest_path(eng_dir))
    with lock:
        manifest = load_manifest(eng_dir, engagement)
        next_id = int(manifest.get("next_id", 1))
        evidence_id = f"E-{next_id:04d}"
        created = created_at or now_iso()
        record: dict = {
            "schema": "qwm.evidence.v1",
            "id": evidence_id,
            "engagement": engagement,
            "created_at": created,
            "replay_of": replay_of,
            "hop": hop,
            "request": request,
            "response": response,
        }
        digest = canonical_sha256(record)
        record["sha256"] = digest
        ensure_private_dir(evidence_dir(eng_dir))
        write_private_json(record_path(eng_dir, evidence_id), record)
        host = ""
        with contextlib.suppress(ValueError):
            host = urlsplit(str(request.get("url") or "")).hostname or ""
        manifest.setdefault("records", {})[evidence_id] = {
            "path": f"evidence/{evidence_id}.json",
            "sha256": digest,
            "created_at": created,
            "method": request.get("method"),
            "host": host,
            "status": response.get("status"),
            "replay_of": replay_of,
        }
        manifest["next_id"] = next_id + 1
        write_private_json(manifest_path(eng_dir), manifest)
        return evidence_id, record


def verify_evidence(eng_dir, evidence_id: str) -> dict:
    """Load an evidence record and verify it against its own and manifest SHA-256."""
    manifest = load_manifest(eng_dir)
    records = manifest.get("records")
    entry = records.get(evidence_id) if isinstance(records, dict) else None
    if entry is None:
        raise EvidenceError(f"evidence {evidence_id} does not exist")
    try:
        record = read_private_json(record_path(eng_dir, evidence_id))
    except StoreError:
        raise
    if record is None:
        raise EvidenceError(f"evidence {evidence_id} does not exist")
    if not isinstance(record, dict) or record.get("id") != evidence_id:
        raise EvidenceError(f"evidence {evidence_id} failed SHA-256 verification")
    recomputed = canonical_sha256(record)
    if recomputed != record.get("sha256") or recomputed != entry.get("sha256"):
        raise EvidenceError(f"evidence {evidence_id} failed SHA-256 verification")
    return record


def evidence_entries(eng_dir, engagement: str | None = None) -> dict:
    """Verified manifest + records for report generation."""
    manifest = load_manifest(eng_dir, engagement)
    verified: dict[str, dict] = {}
    for evidence_id in sorted(manifest.get("records", {})):
        verified[evidence_id] = verify_evidence(eng_dir, evidence_id)
    return {"manifest": manifest, "records": verified}


__all__ = [
    "MODEL_BODY_CAP",
    "REF_RE",
    "SENSITIVE_HEADERS",
    "EvidenceError",
    "Redactor",
    "canonical_sha256",
    "cookie_header_for",
    "default_manifest",
    "evidence_entries",
    "load_manifest",
    "load_session",
    "mask_secret_fields",
    "now_iso",
    "parse_set_cookie",
    "record_path",
    "refs_in",
    "resolve_refs",
    "save_session",
    "session_path",
    "validate_headers",
    "validate_session_name",
    "valid_session_name",
    "verify_evidence",
    "write_evidence",
]
