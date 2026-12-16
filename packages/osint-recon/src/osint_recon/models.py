"""Typed data contracts and manifest models for osint-recon."""

import json
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any, Literal

VectorType = Literal["username", "email", "phone", "search"]


class ProbeStatus(StrEnum):
    """Normalized outcome across all reconnaissance probes."""

    FOUND = "found"
    NOT_FOUND = "not_found"
    RATE_LIMITED = "rate_limited"
    WAF_BLOCKED = "waf_blocked"
    ERROR = "error"


@dataclass(slots=True)
class ProbeResult:
    """Unified typed reconnaissance output returned by every probe and vector scanner."""

    platform: str
    vector: VectorType
    selector: str
    status: ProbeStatus
    url: str | None = None
    extracted: dict[str, Any] = field(default_factory=dict)
    http_status: int | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize ProbeResult to a JSON-compatible dictionary."""
        out = asdict(self)
        out["status"] = str(self.status)
        return out


@dataclass(slots=True)
class HttpResponse:
    """Normalized HTTP response returned by AsyncTransport backends and test mocks."""

    status_code: int
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    content: bytes = b""

    def json(self) -> Any | None:
        """Decode response body as JSON, returning None when invalid."""
        raw = self.text or (self.content.decode("utf-8", errors="replace") if self.content else "")
        if not raw.strip():
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return None


@dataclass(slots=True)
class DorkQuery:
    """Search dork entry pairing a target source name with raw query text and Google URL."""

    platform: str
    query: str
    url: str

    @classmethod
    def from_query(cls, platform: str, query: str) -> "DorkQuery":
        """Construct a DorkQuery with a URL-encoded Google search URL."""
        import urllib.parse

        return cls(
            platform=platform,
            query=query,
            url=f"https://www.google.com/search?q={urllib.parse.quote_plus(query)}",
        )


@dataclass(slots=True)
class SearchHit:
    """Normalized web search hit produced by SearchEngine."""

    title: str
    url: str
    snippet: str
    source: str = ""
    platform: str = ""


@dataclass(slots=True)
class PhoneInfo:
    """Structured phone decomposition produced by phonenumbers."""

    raw: str
    e164: str
    country_code: str
    national_number: str
    digits: str
    region_code: str
    country: str
    carrier: str
    line_type: str
    timezones: list[str] = field(default_factory=list)
    variants: list[str] = field(default_factory=list)
    pivot_urls: dict[str, str] = field(default_factory=dict)
    valid: bool = False


@dataclass(slots=True)
class SiteManifest:
    """Declarative HTTP/API probe schema loaded from JSON manifests."""

    platform: str
    vector: Literal["username", "email", "phone"]
    url: str
    tier: str = "core"
    category: str = "other"
    method: str = "GET"
    profile_url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    json_body: Any = None
    form_body: dict[str, str] | None = None
    valid_statuses: list[int] = field(default_factory=lambda: [200])
    invalid_statuses: list[int] = field(default_factory=lambda: [404, 410])
    response_type: Literal["auto", "html", "json", "xml", "text"] = "auto"
    json_found_checks: list[dict[str, Any]] = field(default_factory=list)
    json_not_found_checks: list[dict[str, Any]] = field(default_factory=list)
    found_regexes: list[str] = field(default_factory=list)
    not_found_regexes: list[str] = field(default_factory=list)
    require_selector_in_html: bool = False
    extractors: dict[str, str] = field(default_factory=dict)
    handler: str | None = None
    handler_config: dict[str, Any] = field(default_factory=dict)
