"""SQLite WAL entity/relation graph with hop budget, noise filtering, FTS5 search, and 3-source proof rules."""
import contextlib
import hashlib
import html as _html
import ipaddress
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

DEFAULT_MAX_HOPS = 2
_PERSON_KINDS = frozenset({"username", "email", "person", "pgp_key", "profile", "phone"})
_SAFE_SLUG_RE = re.compile(r"[^a-z0-9._-]+")


def normalize_handle(raw: str) -> str:
    """Normalize a username/handle selector by stripping whitespace and leading '@'."""
    return raw.strip().lstrip("@").lower()


def normalize_collector_target(collector: str, target: str) -> str:
    """Normalize a collector target for consistent per-case deduplication."""
    t = (target or "").strip()
    col = (collector or "").strip().lower()
    if col in ("handle_variants", "username_enum", "github", "gitlab", "pgp", "gravatar", "email_intel", "breach_check"):
        return t.lstrip("@").lower()
    if col == "phone_intel":
        clean_p = re.sub(r"[\s().-]+", "", t)
        return ("+" + clean_p.lstrip("+")) if clean_p.startswith("+") else clean_p
    if col in ("crtsh", "wayback", "archive", "dns", "rdap"):
        return t.lower().rstrip(".")
    if col == "shodan":
        return t.lower()
    if col in ("web_search", "social_dork"):
        return " ".join(t.split()).lower()
    if col in ("fetch_page", "media_probe", "http_trackers"):
        return t.rstrip("/")
    if col == "git_local":
        return t
    return t.lower()


def case_slug(target: str) -> str:
    """Return a filesystem-safe, traversal-free lowercase slug for an OSINT case target."""
    s = target.strip()
    for prefix in ("https://", "http://"):
        if s.lower().startswith(prefix):
            s = s[len(prefix):]
    s = s.lstrip("@").rstrip("/").lower()
    s = _SAFE_SLUG_RE.sub("_", s)
    while ".." in s:
        s = s.replace("..", "_")
    s = s.strip("._-")[:64].strip("._-")
    if not s:
        s = "case_" + hashlib.sha256(target.strip().lower().encode("utf-8")).hexdigest()[:12]
    return s if s not in (".", "..") else "default"


def detect_target(target: str) -> tuple[str, str, str, str]:
    """Classify a target into (kind, normalized_value, raw_target, case_slug)."""
    raw_t = target.strip()
    slug = case_slug(raw_t)
    try:
        return "ip", str(ipaddress.ip_address(raw_t)), raw_t, slug
    except ValueError:
        pass
    if raw_t.startswith(("http://", "https://")):
        host = (urlsplit(raw_t).hostname or "").lower().rstrip(".")
        if host:
            return "domain", host, raw_t, slug
    if "@" in raw_t and "." in raw_t.split("@", 1)[-1] and not raw_t.startswith("@"):
        return "email", raw_t.lower(), raw_t, slug
    if re.fullmatch(r"\+?[\d\s\-()]{7,18}", raw_t):
        from osint_recon import parse_phone

        pinfo = parse_phone(raw_t)
        if pinfo.digits and len(pinfo.digits) >= 7:
            return "phone", pinfo.e164, raw_t, slug
    p = Path(raw_t).expanduser()
    if p.is_dir() and (p / ".git").exists():
        return "repo", str(p.resolve()), raw_t, slug
    if "." in raw_t and not raw_t.startswith("@") and "/" not in raw_t:
        return "domain", raw_t.lower().rstrip("."), raw_t, slug
    return "username", raw_t.lstrip("@").lower() or slug, raw_t, slug


def case_dir(case: str | None = None, root: Path | None = None) -> Path:
    """Resolve the isolated case directory `.qwm/osint/<slug>` strictly inside `.qwm/osint`."""
    base = (root or Path.cwd()).resolve()
    slug = case_slug(case) if case else "default"
    osint_root = (base / ".qwm" / "osint").resolve()
    dest = (osint_root / slug).resolve()
    if not dest.is_relative_to(osint_root):
        raise ValueError(f"case path escapes .qwm/osint: {dest}")
    return dest

_PUBLIC_DNS = frozenset({"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"})
_CLOUDFLARE_NETS = tuple(
    ipaddress.ip_network(c)
    for c in (
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "108.162.192.0/18",
        "131.0.72.0/22",
        "141.101.64.0/18",
        "162.158.0.0/15",
        "172.64.0.0/13",
        "173.245.48.0/20",
        "188.114.96.0/20",
        "190.93.240.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
    )
)
_FASTLY_NETS = tuple(ipaddress.ip_network(c) for c in ("151.101.0.0/16", "199.232.0.0/16"))
_PUBLIC_MAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "outlook.com",
        "hotmail.com",
        "icloud.com",
        "proton.me",
        "protonmail.com",
        "mail.ru",
        "yandex.ru",
    }
)
_SHARED_INFRA_DOMAINS = frozenset(
    {
        "cloudflare.com",
        "google.com",
        "googlemail.com",
        "amazonaws.com",
        "cloudfront.net",
        "fastly.net",
        "akamaiedge.net",
        "akamai.net",
        "azurewebsites.net",
        "github.io",
        "googleusercontent.com",
        "protection.outlook.com",
        "secureserver.net",
        "registrar-servers.com",
    }
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    hop INTEGER NOT NULL,
    noise_reason TEXT NOT NULL DEFAULT '',
    attrs_json TEXT NOT NULL DEFAULT '{}',
    first_seen_utc TEXT NOT NULL,
    UNIQUE(kind, value)
);
CREATE TABLE IF NOT EXISTS relations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src_id INTEGER NOT NULL REFERENCES entities(id),
    dst_id INTEGER NOT NULL REFERENCES entities(id),
    rel_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'LEAD',
    confidence REAL NOT NULL DEFAULT 0.0,
    critic_decision TEXT NOT NULL DEFAULT '',
    critic_reason TEXT NOT NULL DEFAULT '',
    hypothesis_status TEXT NOT NULL DEFAULT 'open',
    attrs_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE(src_id, dst_id, rel_type)
);
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256 TEXT NOT NULL,
    path TEXT NOT NULL,
    source_family TEXT NOT NULL,
    tier TEXT NOT NULL,
    url TEXT NOT NULL,
    captured_utc TEXT NOT NULL,
    relation_id INTEGER REFERENCES relations(id),
    entity_id INTEGER REFERENCES entities(id),
    summary TEXT NOT NULL DEFAULT ''
);
CREATE VIRTUAL TABLE IF NOT EXISTS evidence_fts USING fts5(
    sha256 UNINDEXED,
    source_url UNINDEXED,
    content,
    tokenize='unicode61'
);
CREATE TABLE IF NOT EXISTS collector_runs (
    collector TEXT NOT NULL,
    target TEXT NOT NULL,
    ts TEXT NOT NULL,
    summary TEXT NOT NULL,
    PRIMARY KEY (collector, target)
);
"""


_TEXT_EVIDENCE_EXTS = frozenset({".json", ".html", ".htm", ".txt", ".xml", ".md", ".csv"})
_SCRIPT_STYLE_RE = re.compile(r"(?is)<(?:script|style|noscript)[^>]*>.*?</(?:script|style|noscript)>")
_TAG_RE = re.compile(r"<[^>]+>")


def _clean_for_fts(raw_text: str, ext: str = "") -> str:
    txt = raw_text
    if ext.lower() in (".html", ".htm"):
        txt = _SCRIPT_STYLE_RE.sub(" ", txt)
        txt = _TAG_RE.sub(" ", txt)
        txt = _html.unescape(txt)
    return " ".join(txt.split())[:200_000]


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def detect_noise(kind: str, value: str, attrs: dict | None = None) -> str:
    """Return a non-empty noise reason when pivoting on this entity would produce false positives."""
    _ = attrs
    val = value.strip().lower().rstrip(".")
    if kind == "ip":
        try:
            ip = ipaddress.ip_address(val)
        except ValueError:
            return ""
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified:
            return "non_public_ip"
        if str(ip) in _PUBLIC_DNS:
            return "public_dns"
        if ip.version == 4:
            if any(ip in net for net in _CLOUDFLARE_NETS):
                return "cdn:cloudflare"
            if any(ip in net for net in _FASTLY_NETS):
                return "cdn:fastly"
        return ""
    if kind == "email":
        if val.endswith(("noreply.github.com", "users.noreply.github.com", "noreply.gitlab.com")):
            return "noreply_email"
        return ""
    if kind == "domain":
        if any(val == root or val.endswith(f".{root}") for root in _SHARED_INFRA_DOMAINS):
            return "shared_infra"
        if val in _PUBLIC_MAIL_DOMAINS:
            return "public_mail_provider"
    return ""


class OsintGraph:
    """SQLite WAL graph for OSINT entities, relations, and Chain-of-Custody evidence."""

    def __init__(self, db_path: Path | None = None, root: Path | None = None, case: str | None = None):
        self.root = (root or Path.cwd()).resolve()
        self.case = case_slug(case) if case else "default"
        self.case_path = case_dir(self.case, root=self.root)
        self.db_path = (db_path or (self.case_path / "graph.db")).resolve()
        if self.db_path.is_symlink():
            raise OSError(f"refusing symlink database path: {self.db_path}")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        created = not self.db_path.exists()
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        if created:
            with contextlib.suppress(OSError):
                os.chmod(self.db_path, 0o600)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.conn.executescript(_SCHEMA)
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(relations)").fetchall()}
        if "hypothesis_status" not in cols:
            self.conn.execute("ALTER TABLE relations ADD COLUMN hypothesis_status TEXT NOT NULL DEFAULT 'open'")
        self.conn.execute(
            "UPDATE relations SET hypothesis_status = 'confirmed' WHERE status = 'VERIFIED' AND (hypothesis_status IS NULL OR hypothesis_status = 'open')"
        )
        self.conn.execute(
            "UPDATE relations SET hypothesis_status = 'refuted' WHERE status = 'REFUTED' AND (hypothesis_status IS NULL OR hypothesis_status = 'open')"
        )
        self.conn.commit()

    def __enter__(self) -> "OsintGraph":
        return self

    def __exit__(self, *args) -> None:
        self.close()

    def close(self) -> None:
        with contextlib.suppress(sqlite3.Error):
            self.conn.close()

    @staticmethod
    def normalize(kind: str, value: str) -> str:
        val = value.strip()
        if kind == "domain":
            return val.lower().rstrip(".")
        if kind == "username":
            return normalize_handle(val)
        if kind == "phone":
            lead = "+" if val.startswith("+") else ""
            digits = re.sub(r"[\s().-]+", "", val.lstrip("+"))
            return f"{lead}{digits}"
        if kind in ("email", "ip", "asn", "tracker_id", "repo", "profile"):
            return val.lower()
        return val

    def set_meta(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )
        self.conn.commit()

    def get_meta(self, key: str, default: str = "") -> str:
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return str(row["value"]) if row else default

    def all_meta(self) -> dict[str, str]:
        return {str(r["key"]): str(r["value"]) for r in self.conn.execute("SELECT key, value FROM meta ORDER BY key")}

    def append_operator_brief(self, text: str) -> str:
        """Append unverified operator hints to case meta['operator_brief'], avoiding duplicate lines."""
        clean = text.strip()
        existing = self.get_meta("operator_brief").strip()
        if not clean:
            return existing
        if clean not in [ln.strip() for ln in existing.splitlines()]:
            merged = f"{existing}\n{clean}" if existing else clean
            self.set_meta("operator_brief", merged)
            return merged
        return existing

    def clear_operator_brief(self) -> None:
        """Remove meta['operator_brief'] from the current case database."""
        self.conn.execute("DELETE FROM meta WHERE key='operator_brief'")
        self.conn.commit()

    def get_collector_run(self, collector: str, target: str) -> dict | None:
        """Return a prior collector_runs row for (collector, target) in this case, or None."""
        row = self.conn.execute(
            "SELECT collector, target, ts, summary FROM collector_runs WHERE collector=? AND target=?",
            (collector, target),
        ).fetchone()
        return dict(row) if row else None

    def record_collector_run(self, collector: str, target: str, summary: str) -> None:
        """Record a completed collector run in collector_runs for this case."""
        self.conn.execute(
            "INSERT INTO collector_runs(collector, target, ts, summary) VALUES(?, ?, ?, ?) "
            "ON CONFLICT(collector, target) DO UPDATE SET ts=excluded.ts, summary=excluded.summary",
            (collector, target, _utc_now(), summary),
        )
        self.conn.commit()

    @staticmethod
    def _row_to_entity(row: sqlite3.Row) -> dict:
        d = dict(row)
        try:
            d["attrs"] = json.loads(d.pop("attrs_json") or "{}")
        except ValueError:
            d["attrs"] = {}
        return d

    def get_entity(self, kind: str, value: str) -> dict | None:
        norm = self.normalize(kind, value)
        row = self.conn.execute("SELECT * FROM entities WHERE kind=? AND value=?", (kind, norm)).fetchone()
        return self._row_to_entity(row) if row else None

    def get_entity_by_id(self, entity_id: int) -> dict | None:
        row = self.conn.execute("SELECT * FROM entities WHERE id=?", (entity_id,)).fetchone()
        return self._row_to_entity(row) if row else None

    def add_entity(
        self,
        kind: str,
        value: str,
        hop: int = 0,
        *,
        attrs: dict | None = None,
        noise_reason: str | None = None,
    ) -> tuple[int, bool]:
        norm = self.normalize(kind, value)
        if not norm:
            raise ValueError(f"empty {kind} entity value")
        new_attrs = dict(attrs or {})
        reason = detect_noise(kind, norm, new_attrs) if noise_reason is None else noise_reason
        existing = self.conn.execute(
            "SELECT id, hop, noise_reason, attrs_json FROM entities WHERE kind=? AND value=?",
            (kind, norm),
        ).fetchone()
        if existing:
            try:
                merged = json.loads(existing["attrs_json"] or "{}")
            except ValueError:
                merged = {}
            if not isinstance(merged, dict):
                merged = {}
            merged.update(new_attrs)
            kept_hop = min(int(existing["hop"]), int(hop))
            kept_noise = str(existing["noise_reason"] or "") or reason
            self.conn.execute(
                "UPDATE entities SET hop=?, noise_reason=?, attrs_json=? WHERE id=?",
                (kept_hop, kept_noise, json.dumps(merged, ensure_ascii=False), existing["id"]),
            )
            self.conn.commit()
            return int(existing["id"]), False

        cur = self.conn.execute(
            "INSERT INTO entities(kind, value, hop, noise_reason, attrs_json, first_seen_utc) VALUES(?, ?, ?, ?, ?, ?)",
            (kind, norm, int(hop), reason, json.dumps(new_attrs, ensure_ascii=False), _utc_now()),
        )
        self.conn.commit()
        return int(cur.lastrowid), True

    def can_pivot(self, kind: str, value: str, max_hops: int = DEFAULT_MAX_HOPS) -> tuple[bool, str]:
        ent = self.get_entity(kind, value)
        if ent is None:
            return True, "seed"
        if ent["noise_reason"]:
            return False, f"noise:{ent['noise_reason']}"
        if int(ent["hop"]) >= int(max_hops):
            return False, f"hop_budget:{ent['hop']}>={max_hops}"
        return True, f"hop:{ent['hop']}"

    def add_evidence(
        self,
        ev_meta: dict,
        *,
        relation_id: int | None = None,
        entity_id: int | None = None,
        summary: str = "",
    ) -> int:
        row = self.conn.execute(
            "SELECT id FROM evidence WHERE sha256=? AND relation_id IS ? AND entity_id IS ?",
            (ev_meta["sha256"], relation_id, entity_id),
        ).fetchone()
        if row:
            return int(row["id"])
        cur = self.conn.execute(
            """
            INSERT INTO evidence(sha256, path, source_family, tier, url, captured_utc, relation_id, entity_id, summary)
            VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ev_meta["sha256"],
                ev_meta["path"],
                ev_meta["source_family"],
                ev_meta["tier"],
                ev_meta["url"],
                str(ev_meta.get("captured_utc") or "").strip() or _utc_now(),
                relation_id,
                entity_id,
                summary,
            ),
        )
        self.conn.commit()
        self._auto_index_evidence(ev_meta, summary=summary)
        return int(cur.lastrowid)

    def _auto_index_evidence(self, ev_meta: dict, *, summary: str = "") -> None:
        sha = str(ev_meta.get("sha256") or "")
        if not sha:
            return
        if self.conn.execute("SELECT 1 FROM evidence_fts WHERE sha256=? LIMIT 1", (sha,)).fetchone():
            return
        url = str(ev_meta.get("url") or "")
        text = ""
        cand_paths: list[Path] = []
        if ap := ev_meta.get("abs_path"):
            cand_paths.append(Path(str(ap)))
        if rp := ev_meta.get("path"):
            p = Path(str(rp))
            cand_paths.append(self.root / p if not p.is_absolute() else p)
            cand_paths.append(self.case_path / "evidence" / p.name)
        for path in cand_paths:
            if path.is_file() and not path.is_symlink():
                ext = path.suffix.lower()
                if ext in _TEXT_EVIDENCE_EXTS:
                    with contextlib.suppress(OSError):
                        if path.stat().st_size <= 524_288:
                            text = _clean_for_fts(path.read_text(encoding="utf-8", errors="replace"), ext)
                break
        if not text:
            text = _clean_for_fts(summary or url)
        if text:
            self.index_evidence(sha, url, text)

    def index_evidence(self, sha256: str, source_url: str, content: str) -> None:
        if not sha256 or not content.strip():
            return
        if self.conn.execute("SELECT 1 FROM evidence_fts WHERE sha256=? LIMIT 1", (sha256,)).fetchone():
            return
        self.conn.execute(
            "INSERT INTO evidence_fts(sha256, source_url, content) VALUES(?, ?, ?)",
            (sha256, source_url, content[:200_000]),
        )
        self.conn.commit()

    def search_evidence(self, query: str, limit: int = 10) -> list[dict]:
        q = query.strip()
        if not q:
            return []
        lim = max(1, min(int(limit), 50))
        sql = (
            "SELECT sha256, source_url, snippet(evidence_fts, 2, '[', ']', '...', 24) AS snippet "
            "FROM evidence_fts WHERE evidence_fts MATCH ? LIMIT ?"
        )
        try:
            rows = self.conn.execute(sql, (q, lim)).fetchall()
        except sqlite3.OperationalError:
            tokens = [t.replace('"', "") for t in q.split() if t.replace('"', "")]
            if not tokens:
                return []
            safe_q = " AND ".join(f'"{t}"' for t in tokens)
            try:
                rows = self.conn.execute(sql, (safe_q, lim)).fetchall()
            except sqlite3.OperationalError:
                return []
        return [dict(r) for r in rows]

    def get_evidence_by_sha(self, sha256: str) -> dict | None:
        s = sha256.strip().lower()
        if not s:
            return None
        row = self.conn.execute(
            "SELECT * FROM evidence WHERE sha256=? OR sha256 LIKE ? ORDER BY id DESC LIMIT 1",
            (s, f"{s}%"),
        ).fetchone()
        return dict(row) if row else None

    def read_evidence(self, sha256_prefix: str, offset: int = 0, limit: int = 4000) -> str:
        """Read paginated clean text for stored evidence matching `sha256_prefix`."""
        rec = self.get_evidence_by_sha(sha256_prefix)
        if not rec:
            return f"error: evidence not found for sha256={sha256_prefix!r}"
        text = ""
        if rp := rec.get("path"):
            p = Path(str(rp))
            for cand in (self.root / p if not p.is_absolute() else p, self.case_path / "evidence" / p.name):
                if cand.is_file() and not cand.is_symlink():
                    ext = cand.suffix.lower()
                    if ext in _TEXT_EVIDENCE_EXTS:
                        with contextlib.suppress(OSError):
                            raw = cand.read_text(encoding="utf-8", errors="replace")
                            if ext == ".json":
                                try:
                                    text = json.dumps(json.loads(raw), indent=2, ensure_ascii=False)
                                except ValueError:
                                    text = raw
                            elif ext in (".html", ".htm"):
                                text = _clean_for_fts(raw, ext)
                            else:
                                text = raw
                    break
        if not text:
            text = str(rec.get("summary") or rec.get("url") or "")
        off = max(0, int(offset))
        lim = max(1, min(int(limit), 16000))
        chunk = text[off : off + lim]
        return (
            f"sha256={str(rec['sha256'])[:12]} url={rec.get('url') or ''} "
            f"total_chars={len(text)} offset={off} shown={len(chunk)}\n{chunk}"
        )

    def add_relation(
        self,
        src_id: int,
        dst_id: int,
        rel_type: str,
        *,
        attrs: dict | None = None,
        evidence_meta: dict | None = None,
        summary: str = "",
    ) -> int:
        new_attrs = dict(attrs or {})
        existing = self.conn.execute(
            "SELECT id, attrs_json FROM relations WHERE src_id=? AND dst_id=? AND rel_type=?",
            (src_id, dst_id, rel_type),
        ).fetchone()
        if existing:
            rel_id = int(existing["id"])
            if new_attrs:
                try:
                    merged = json.loads(existing["attrs_json"] or "{}")
                except ValueError:
                    merged = {}
                if not isinstance(merged, dict):
                    merged = {}
                merged.update(new_attrs)
                self.conn.execute(
                    "UPDATE relations SET attrs_json=? WHERE id=?",
                    (json.dumps(merged, ensure_ascii=False), rel_id),
                )
        else:
            cur = self.conn.execute(
                "INSERT INTO relations(src_id, dst_id, rel_type, attrs_json) VALUES(?, ?, ?, ?)",
                (src_id, dst_id, rel_type, json.dumps(new_attrs, ensure_ascii=False)),
            )
            rel_id = int(cur.lastrowid)
        self.conn.commit()
        if evidence_meta:
            self.add_evidence(evidence_meta, relation_id=rel_id, summary=summary)
        self.recompute_status(rel_id)
        return rel_id

    def recompute_status(self, rel_id: int) -> str:
        rel = self.conn.execute(
            """
            SELECT r.rel_type, r.critic_decision, r.confidence, s.kind AS src_kind, d.kind AS dst_kind
            FROM relations r
            JOIN entities s ON s.id = r.src_id
            JOIN entities d ON d.id = r.dst_id
            WHERE r.id=?
            """,
            (rel_id,),
        ).fetchone()
        if rel is None:
            raise ValueError(f"unknown relation id: {rel_id}")
        rows = self.conn.execute(
            "SELECT source_family, tier FROM evidence WHERE relation_id=?",
            (rel_id,),
        ).fetchall()
        fams = {str(r["source_family"]) for r in rows}
        distinct_total = len(fams)
        distinct_primary = len({str(r["source_family"]) for r in rows if r["tier"] == "primary"})
        is_person_rel = str(rel["src_kind"]) in _PERSON_KINDS or str(rel["dst_kind"]) in _PERSON_KINDS
        is_correlated_anchor = (
            str(rel["rel_type"]) in ("same_actor", "same_avatar", "alias_of")
            and any(sf.startswith("correlate_") for sf in fams)
        )
        critic = str(rel["critic_decision"] or "")
        conf = float(rel["confidence"] or 0.0)

        if critic == "REFUTE":
            status = "REFUTED"
            conf = min(conf, 0.1) if conf > 0 else 0.1
        elif (is_correlated_anchor and distinct_primary >= 2) or (
            critic == "PROMOTE" and (distinct_primary >= 3 or (is_person_rel and distinct_primary >= 2 and distinct_total >= 3))
        ):
            status = "VERIFIED"
            conf = max(conf, 0.9)
        elif distinct_total >= 2:
            status = "HYPOTHESIS"
            conf = max(conf, 0.6 if distinct_primary >= 2 else 0.45)
        else:
            status = "LEAD"
            conf = max(conf, 0.25 if distinct_total == 1 else 0.1)

        self.conn.execute(
            "UPDATE relations SET status=?, confidence=?, hypothesis_status=? WHERE id=?",
            (status, conf, "confirmed" if status == "VERIFIED" else ("refuted" if status == "REFUTED" else "open"), rel_id),
        )
        self.conn.commit()
        return status

    CHARTER_KEYS = ("goal", "object", "hypothesis", "time_range", "data_types", "source")

    def set_charter(
        self,
        goal: str | None = None,
        obj: str | None = None,
        hypothesis: str | None = None,
        time_range: str | None = None,
        data_types: str | None = None,
        source: str = "manual",
        **extra: str,
    ) -> dict[str, str]:
        vals: dict[str, str | None] = {
            "goal": goal,
            "object": obj if obj is not None else extra.get("object"),
            "hypothesis": hypothesis,
            "time_range": time_range,
            "data_types": data_types,
            "source": source,
        }
        for k, v in vals.items():
            if v is not None:
                self.set_meta(f"charter_{k}", str(v).strip())
        return self.get_charter()

    def get_charter(self) -> dict[str, str]:
        return {k: v for k in self.CHARTER_KEYS if (v := self.get_meta(f"charter_{k}").strip())}

    def set_hypothesis_status(self, rel_id: int, status: str) -> str:
        if status not in ("open", "confirmed", "refuted"):
            raise ValueError(f"invalid hypothesis_status: {status!r}")
        self.conn.execute("UPDATE relations SET hypothesis_status=? WHERE id=?", (status, rel_id))
        self.conn.commit()
        return status

    def record_critic(self, rel_id: int, decision: str, reason: str, confidence: float | None = None) -> str:
        if decision not in ("REFUTE", "PROMOTE"):
            raise ValueError(f"invalid critic decision: {decision!r}")
        if confidence is None:
            self.conn.execute(
                "UPDATE relations SET critic_decision=?, critic_reason=? WHERE id=?",
                (decision, reason, rel_id),
            )
        else:
            self.conn.execute(
                "UPDATE relations SET critic_decision=?, critic_reason=?, confidence=? WHERE id=?",
                (decision, reason, float(confidence), rel_id),
            )
        self.conn.commit()
        return self.recompute_status(rel_id)

    def get_relation_bundle(self, rel_id: int) -> dict | None:
        rel = self.conn.execute("SELECT * FROM relations WHERE id=?", (rel_id,)).fetchone()
        if rel is None:
            return None
        d = dict(rel)
        try:
            d["attrs"] = json.loads(d.pop("attrs_json") or "{}")
        except ValueError:
            d["attrs"] = {}
        src = self.get_entity_by_id(int(d["src_id"]))
        dst = self.get_entity_by_id(int(d["dst_id"]))
        ev = [dict(r) for r in self.conn.execute("SELECT * FROM evidence WHERE relation_id=? ORDER BY id", (rel_id,))]
        families = sorted({e["source_family"] for e in ev})
        primary = sorted({e["source_family"] for e in ev if e["tier"] == "primary"})
        return {
            "relation": d,
            "src": src,
            "dst": dst,
            "evidence": ev,
            "distinct_source_families": families,
            "distinct_primary_families": primary,
        }

    def list_entities(
        self,
        *,
        kind: str | None = None,
        max_hop: int | None = None,
        include_noise: bool = True,
        limit: int = 100,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[object] = []
        if kind:
            clauses.append("kind=?")
            params.append(kind)
        if max_hop is not None:
            clauses.append("hop<=?")
            params.append(int(max_hop))
        if not include_noise:
            clauses.append("noise_reason=''")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(limit))
        rows = self.conn.execute(f"SELECT * FROM entities {where} ORDER BY hop, id LIMIT ?", params).fetchall()
        return [self._row_to_entity(r) for r in rows]

    def list_relations(
        self,
        *,
        status: str | None = None,
        rel_type: str | None = None,
        src_kind: str | None = None,
        src_value: str | None = None,
        dst_kind: str | None = None,
        dst_value: str | None = None,
        limit: int = 100,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[object] = []
        if status and status.strip():
            clauses.append("UPPER(r.status)=UPPER(?)")
            params.append(status.strip())
        if rel_type and rel_type.strip():
            clauses.append("LOWER(r.rel_type)=LOWER(?)")
            params.append(rel_type.strip())
        for alias, kind_arg, val_arg in (("s", src_kind, src_value), ("d", dst_kind, dst_value)):
            k_clean = (kind_arg or "").strip()
            v_clean = (val_arg or "").strip()
            if k_clean:
                clauses.append(f"LOWER({alias}.kind)=LOWER(?)")
                params.append(k_clean)
            if v_clean:
                if k_clean:
                    v_norm = self.normalize(k_clean, v_clean)
                    clauses.append(f"LOWER({alias}.value)=LOWER(?)")
                    params.append(v_norm)
                else:
                    v_bare = v_clean.lstrip("@")
                    clauses.append(
                        f"(LOWER({alias}.value)=LOWER(?) OR LOWER({alias}.value)=LOWER(?) "
                        f"OR LOWER({alias}.kind || ':' || {alias}.value)=LOWER(?))"
                    )
                    params.extend([v_clean, v_bare, v_clean])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(limit))
        sql = f"""
            SELECT r.*, s.kind AS src_kind, s.value AS src_value, s.noise_reason AS src_noise,
                   d.kind AS dst_kind, d.value AS dst_value, d.noise_reason AS dst_noise
            FROM relations r
            JOIN entities s ON s.id = r.src_id
            JOIN entities d ON d.id = r.dst_id
            {where}
            ORDER BY r.confidence DESC, r.id
            LIMIT ?
        """
        out: list[dict] = []
        for row in self.conn.execute(sql, params).fetchall():
            item = dict(row)
            try:
                item["attrs"] = json.loads(item.pop("attrs_json") or "{}")
            except ValueError:
                item["attrs"] = {}
            ev = self.conn.execute("SELECT source_family, tier FROM evidence WHERE relation_id=?", (item["id"],)).fetchall()
            item["distinct_families"] = len({str(e["source_family"]) for e in ev})
            item["distinct_primary"] = len({str(e["source_family"]) for e in ev if e["tier"] == "primary"})
            out.append(item)
        return out

    def list_evidence(self, *, limit: int = 200) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM evidence ORDER BY id LIMIT ?", (int(limit),)).fetchall()
        return [dict(r) for r in rows]

    def unexpanded_pivots(self, max_hops: int = DEFAULT_MAX_HOPS, limit: int = 25) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM entities WHERE noise_reason='' AND hop < ? ORDER BY hop, id LIMIT ?",
            (int(max_hops), int(limit)),
        ).fetchall()
        return [self._row_to_entity(r) for r in rows]

    def summary(self) -> dict:
        ent_rows = self.conn.execute("SELECT kind, COUNT(*) AS n FROM entities GROUP BY kind ORDER BY kind").fetchall()
        rel_rows = self.conn.execute("SELECT status, COUNT(*) AS n FROM relations GROUP BY status ORDER BY status").fetchall()
        hyp_rows = self.conn.execute(
            "SELECT hypothesis_status, COUNT(*) AS n FROM relations GROUP BY hypothesis_status ORDER BY hypothesis_status"
        ).fetchall()
        noise_n = self.conn.execute("SELECT COUNT(*) AS n FROM entities WHERE noise_reason!=''").fetchone()["n"]
        ev_n = self.conn.execute("SELECT COUNT(DISTINCT sha256) AS n FROM evidence").fetchone()["n"]
        hyp_map = {"open": 0, "confirmed": 0, "refuted": 0}
        for r in hyp_rows:
            hyp_map[str(r["hypothesis_status"])] = int(r["n"])
        return {
            "entities_total": sum(int(r["n"]) for r in ent_rows),
            "entities_by_kind": {str(r["kind"]): int(r["n"]) for r in ent_rows},
            "noise_entities": int(noise_n),
            "relations_total": sum(int(r["n"]) for r in rel_rows),
            "relations_by_status": {str(r["status"]): int(r["n"]) for r in rel_rows},
            "hypothesis_by_status": hyp_map,
            "evidence_artifacts": int(ev_n),
        }

    def record_snapshot(self) -> dict:
        """Persist current entity set and return added/removed entities vs the previous snapshot."""
        current = sorted({f"{e['kind']}:{e['value']}" for e in self.list_entities(limit=10000)})
        prev_raw = self.get_meta("snapshot")
        prev: set[str] = set()
        if prev_raw:
            try:
                loaded = json.loads(prev_raw)
                if isinstance(loaded, list):
                    prev = {str(x) for x in loaded}
            except ValueError:
                prev = set()
        added = sorted(set(current) - prev) if prev_raw else []
        removed = sorted(prev - set(current)) if prev_raw else []
        diff = {"initial": not bool(prev_raw), "added": added, "removed": removed}
        self.set_meta("snapshot", json.dumps(current, ensure_ascii=False))
        self.set_meta("last_diff", json.dumps(diff, ensure_ascii=False))
        return diff

    def get_diff(self) -> dict:
        raw = self.get_meta("last_diff")
        if raw:
            try:
                loaded = json.loads(raw)
                if isinstance(loaded, dict):
                    return {
                        "initial": bool(loaded.get("initial")),
                        "added": [str(x) for x in loaded.get("added") or []],
                        "removed": [str(x) for x in loaded.get("removed") or []],
                    }
            except ValueError:
                pass
        return {"initial": True, "added": [], "removed": []}

    def format_summary(self, limit: int = 20) -> str:
        s = self.summary()
        lines = [
            f"entities={s['entities_total']} (noise={s['noise_entities']}) {s['entities_by_kind']}",
            f"relations={s['relations_total']} {s['relations_by_status']} · hypotheses={s['hypothesis_by_status']} · evidence_files={s['evidence_artifacts']}",
        ]
        if charter := self.get_charter():
            c_txt = " | ".join(f"{k}={v}" for k, v in charter.items())
            lines.append(f"Case Charter: {c_txt}")
        if brief := self.get_meta("operator_brief").strip():
            flat = " ; ".join(ln.strip() for ln in brief.splitlines() if ln.strip())
            lines.append(
                f"Operator Brief (unverified hints - use to prioritize pivots, NOT as confirmed proof): {flat}"
            )
        for r in self.list_relations(limit=limit):
            lines.append(
                f"#{r['id']} [{r['status']}] {r['src_kind']}:{r['src_value']} --{r['rel_type']}--> "
                f"{r['dst_kind']}:{r['dst_value']} (sources={r['distinct_families']}/primary={r['distinct_primary']})"
            )
        return "\n".join(lines)


_CHARTER_PLAT_HANDLE_RE = re.compile(
    r"\b(?:instagram|threads|telegram|tg|x|twitter|tiktok|github|gitlab|vk|youtube|linkedin)\s*:\s*@?([A-Za-z0-9_.-]{3,39})",
    re.IGNORECASE,
)
_CHARTER_MENTION_RE = re.compile(r"(?<![\w.])@([A-Za-z0-9_.-]{3,39})")
_CHARTER_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")
_CHARTER_PHONE_RE = re.compile(r"(?<!\d)\+?\d[\d\s().-]{7,18}\d(?!\d)")
_CHARTER_YEAR_RANGE_RE = re.compile(r"\b((?:19|20)\d{2})\s*(?:\.\.|-|–|to|по)\s*((?:19|20)\d{2})\b", re.IGNORECASE)
_CHARTER_LOC_HINT_RE = re.compile(
    r"\b(?:city|location|loc|lives|from|based|город|локация|родом|живет)\s*[:=]\s*([A-Za-zА-Яа-яІіЇїЄєҐґ0-9 ,./-]+)",
    re.IGNORECASE,
)


async def auto_build_charter(
    target: str,
    brief: str,
    target_mode: str,
    llm_client: Any | None = None,
    model: str | None = None,
) -> dict[str, str]:
    """Build a structured Case Charter deterministically, with optional single-shot LLM JSON refinement."""
    clean_target = target.strip().rstrip(",")
    raw_brief = (brief or "").strip()
    combined = f"{clean_target} {raw_brief}".strip()

    handles: list[str] = []
    for m in _CHARTER_PLAT_HANDLE_RE.findall(raw_brief):
        h = m.strip().lstrip("@")
        if h and h.lower() not in {x.lower() for x in handles} and h.lower() != clean_target.lstrip("@").lower():
            handles.append(h)
    for m in _CHARTER_MENTION_RE.findall(raw_brief):
        h = m.strip().lstrip("@")
        if h and h.lower() not in {x.lower() for x in handles} and h.lower() != clean_target.lstrip("@").lower():
            handles.append(h)

    emails = _CHARTER_EMAIL_RE.findall(combined)
    phones = [p.strip() for p in _CHARTER_PHONE_RE.findall(combined)]
    locs = [m.strip().split(";")[0].strip() for m in _CHARTER_LOC_HINT_RE.findall(raw_brief) if m.strip()]

    yr_m = _CHARTER_YEAR_RANGE_RE.search(raw_brief)
    time_range = f"{yr_m.group(1)}..{yr_m.group(2)}" if yr_m else "2020..2026"

    dtype_list: list[str] = []
    is_infra = target_mode == "infra" or ("." in clean_target and "@" not in clean_target and " " not in clean_target)
    if is_infra:
        dtype_list.append("infra")
    if handles or target_mode == "person" or not is_infra:
        dtype_list.append("social")
    if phones or emails:
        dtype_list.append("contacts")
    if locs:
        dtype_list.append("geo")
    if not is_infra:
        for extra in ("docs", "media"):
            if extra not in dtype_list:
                dtype_list.append(extra)
    data_types = ",".join(dtype_list)

    obj_parts = [clean_target, *handles[:2]]
    obj = " / ".join(p for p in obj_parts if p)

    if is_infra:
        goal = "Map infrastructure ownership, DNS/TLS history, and exposed services"
        hypothesis = f"Assess infrastructure control, historical records, and exposure for {obj}"
    else:
        goal = "Verify social footprint, contacts, and linked accounts"
        claims: list[str] = []
        if handles:
            claims.append(f"linked handles ({', '.join(handles[:2])})")
        if phones:
            claims.append(f"phone ({phones[0]})")
        if emails:
            claims.append(f"email ({emails[0]})")
        if locs:
            claims.append(f"location ({locs[0]})")
        hypothesis = (
            f"Target {clean_target} correlates with " + ", ".join(claims)
            if claims
            else f"Single operator or primary identity controls accounts matching {clean_target}"
        )

    return {
        "goal": goal,
        "object": obj,
        "hypothesis": hypothesis,
        "time_range": time_range,
        "data_types": data_types,
        "source": "auto",
    }
