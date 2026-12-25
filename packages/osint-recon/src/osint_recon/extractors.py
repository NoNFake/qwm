"""HTML/SPA/JSON/XML/EXIF extractors and soft-404 / WAF-challenge classifiers."""

import contextlib
import hashlib
import io
import json
import re
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

from .models import HttpResponse

_WAF_TITLE_MARKERS = (
    "just a moment...",
    "just a moment",
    "attention required! | cloudflare",
    "client challenge",
    "verify you are human",
    "are you a robot",
    "access denied",
    "bot challenge",
)
_WAF_BODY_MARKERS = (
    "cf-browser-verification",
    "cf_chl_opt",
    "challenge-platform",
    "turnstile",
    "hcaptcha",
    "g-recaptcha",
    "datadome",
    "px-captcha",
    "_abck",
    "ddos-guard",
    "checking your browser before accessing",
    "enable javascript and cookies to continue",
    "please verify you are a human",
    "pardon our interruption",
)

_SOFT_404_TITLE_MARKERS = (
    "404",
    "page not found",
    "not found",
    "user not found",
    "profile not found",
    "doesn't exist",
    "does not exist",
    "page no longer exists",
    "sign in",
    "log in",
    "spotify – web player",
    "spotify - web player",
    "kwai-nuxt-pwa-pc",
    "fanpop - sign in or register",
)
_SOFT_404_BODY_MARKERS = (
    "page not found",
    "user not found",
    "profile not found",
    "account not found",
    "404 not found",
    "error 404",
    "out of nothing, something",
    "specified profile could not be found",
    "this account doesn't exist",
    "this page does not exist",
    "couldn't find that user",
    "no such user",
    "sorry, this page isn't available",
    "couldn't find this account",
    "the page you're looking for doesn't exist",
    "page isn't available",
    "content isn't available",
    "no such account",
)


class HtmlDocument(HTMLParser):
    """Stdlib HTML extractor for title, meta tags, __NEXT_DATA__, JSON-LD, links, and visible text."""

    def __init__(self, max_chars: int = 8000) -> None:
        super().__init__(convert_charrefs=True)
        self.max_chars = max_chars
        self.title: str = ""
        self.meta: dict[str, str] = {}
        self.next_data: dict[str, Any] | list[Any] | None = None
        self.json_ld: list[dict[str, Any] | list[Any]] = []
        self.links: list[str] = []
        self.headings: list[str] = []
        self.canonical: str = ""
        self._in_heading = False
        self._heading_buf: list[str] = []
        self._link_seen: set[str] = set()
        self._skip_depth = 0
        self._nav_footer_depth = 0
        self._in_title = False
        self._script_kind = ""
        self._script_buf: list[str] = []
        self._text_parts: list[str] = []
        self._chars = 0

    @classmethod
    def parse(cls, html_text: str, *, max_chars: int = 8000) -> "HtmlDocument":
        """Parse an HTML string safely into an HtmlDocument."""
        doc = cls(max_chars=max_chars)
        with contextlib.suppress(ValueError):
            doc.feed(html_text)
        doc.title = " ".join(doc.title.split()).strip()
        return doc

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "script":
            sid = attr_map.get("id", "")
            stype = attr_map.get("type", "").lower()
            if sid == "__NEXT_DATA__":
                self._script_kind = "next_data"
                self._script_buf = []
                return
            if "ld+json" in stype:
                self._script_kind = "json_ld"
                self._script_buf = []
                return
            self._skip_depth += 1
            return
        if t in ("style", "noscript", "svg"):
            self._skip_depth += 1
            return
        if t in ("nav", "footer"):
            self._nav_footer_depth += 1
            return
        if t == "title":
            self._in_title = True
        elif t in ("h1", "h2"):
            self._in_heading = True
            self._heading_buf = []
        elif t == "link":
            if "canonical" in attr_map.get("rel", "").lower() and attr_map.get("href"):
                self.canonical = attr_map["href"].strip()
        elif t == "meta":
            key = (attr_map.get("property") or attr_map.get("name") or "").strip().lower()
            val = attr_map.get("content", "").strip()
            if key and val and key not in self.meta:
                self.meta[key] = val[:500]
        elif t == "a" and self._nav_footer_depth == 0:
            href = attr_map.get("href", "").strip()
            if href.startswith(("http://", "https://")) and href not in self._link_seen:
                self._link_seen.add(href)
                self.links.append(href)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self._script_kind:
            raw_json = "".join(self._script_buf).strip()
            kind = self._script_kind
            self._script_kind = ""
            self._script_buf = []
            if raw_json:
                with contextlib.suppress(ValueError):
                    parsed = json.loads(raw_json)
                    if kind == "next_data" and isinstance(parsed, (dict, list)) and self.next_data is None:
                        self.next_data = parsed
                    elif kind == "json_ld" and isinstance(parsed, (dict, list)):
                        self.json_ld.append(parsed)
            return
        if t in ("nav", "footer") and self._nav_footer_depth > 0:
            self._nav_footer_depth -= 1
            return
        if t in ("script", "style", "noscript", "svg") and self._skip_depth > 0:
            self._skip_depth -= 1
        elif t == "title":
            self._in_title = False
        elif t in ("h1", "h2") and self._in_heading:
            self._in_heading = False
            h_txt = " ".join("".join(self._heading_buf).split()).strip()
            if h_txt:
                self.headings.append(h_txt)

    def handle_data(self, data: str) -> None:
        if self._script_kind:
            if sum(len(x) for x in self._script_buf) < 400_000:
                self._script_buf.append(data)
            return
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title += data
        if self._in_heading:
            self._heading_buf.append(data)
        clean = " ".join(data.split())
        if clean and self._chars < self.max_chars:
            piece = clean[: self.max_chars - self._chars]
            self._text_parts.append(piece)
            self._chars += len(piece) + 1

    @property
    def visible_text(self) -> str:
        return "\n".join(self._text_parts)


def is_waf_challenge(status_code: int, headers: dict[str, str], body: str) -> bool:
    """Detect WAF interstitials or bot challenges (Cloudflare, Akamai, DataDome, CAPTCHAs)."""
    if status_code in (404, 410):
        return False
    hdrs = {k.lower(): v.lower() for k, v in headers.items()}
    low = body[:16000].lower()
    if hdrs.get("cf-mitigated") == "challenge":
        return True
    if status_code in (403, 503, 429) and any(m in low for m in _WAF_BODY_MARKERS + _WAF_TITLE_MARKERS):
        return True
    if "datadome" in hdrs.get("server", "") and status_code in (403, 429):
        return True
    if status_code == 200:
        title_m = re.search(r"<title[^>]*>(.*?)</title>", low, flags=re.DOTALL)
        t_low = title_m.group(1) if title_m else ""
        if any(m in t_low for m in ("just a moment", "client challenge", "attention required", "verify you are human")):
            return True
        if any(m in low for m in ("cf-browser-verification", "cf_chl_opt", "datadome", "px-captcha")):
            return True
    return False


def is_soft_404(doc: HtmlDocument, raw_text: str, extra_patterns: list[str] | None = None) -> bool:
    """Return True if an HTTP 200 HTML response matches a missing profile / soft-404 signature."""
    t_low = doc.title.strip().lower()
    og_low = doc.meta.get("og:title", "").strip().lower()
    vis_low = doc.visible_text[:3000].lower()
    raw_low = raw_text[:12000].lower()
    if t_low in {"bluesky", "twitch", "spotify – web player", "spotify - web player", "kwai-nuxt-pwa-pc"}:
        return True
    if og_low in {"bluesky", "twitch", "spotify – web player", "spotify - web player", "kwai-nuxt-pwa-pc"}:
        return True
    if any(m in t_low or m in og_low for m in _SOFT_404_TITLE_MARKERS):
        return True
    if any(m in vis_low for m in _SOFT_404_BODY_MARKERS):
        return True
    for pat in extra_patterns or ():
        if not pat:
            continue
        if pat.startswith("re:"):
            with contextlib.suppress(re.error):
                if re.search(pat[3:], raw_text, flags=re.IGNORECASE):
                    return True
        elif pat.lower() in raw_low:
            return True
    return False


_TOKEN_RE = re.compile(r"[^.\[\]]+")


def resolve_json_path(data: Any, path: str) -> Any:
    """Resolve dot/bracket paths like `props.pageProps.user.bio` or `items[0].login`."""
    if data is None or not path:
        return None
    cur = data
    for tok in _TOKEN_RE.findall(path):
        if isinstance(cur, dict):
            if tok not in cur:
                return None
            cur = cur[tok]
        elif isinstance(cur, list):
            if not tok.isdigit():
                return None
            idx = int(tok)
            if idx < 0 or idx >= len(cur):
                return None
            cur = cur[idx]
        else:
            return None
    return cur


def evaluate_json_checks(data: Any, checks: list[dict[str, Any]]) -> bool:
    """Evaluate declarative JSON-path predicate checks; all checks must pass."""
    for chk in checks:
        path = str(chk.get("path") or "")
        op = str(chk.get("op") or "non_empty")
        val = resolve_json_path(data, path) if path else data
        target = chk.get("value")
        if op == "exists":
            if val is None:
                return False
        elif op == "non_empty":
            if val is None or val == "" or val == [] or val == {}:
                return False
        elif op == "equals":
            if val != target:
                return False
        elif op == "not_equals":
            if val == target:
                return False
        elif op == "in":
            if not isinstance(target, (list, tuple, set)) or val not in target:
                return False
        elif op == "contains":
            if val is None or str(target) not in str(val):
                return False
        else:
            return False
    return True


_BOILERPLATE_HOSTS = frozenset(
    {
        "whatsapp.com",
        "faq.whatsapp.com",
        "policies.google.com",
        "accounts.google.com",
        "support.google.com",
        "help.instagram.com",
        "about.instagram.com",
        "about.meta.com",
        "legal.twitter.com",
        "help.x.com",
        "help.twitter.com",
        "help.medium.com",
        "policy.medium.com",
        "status.medium.com",
        "blog.medium.com",
        "docs.github.com",
        "support.github.com",
        "githubstatus.com",
        "schema.org",
        "w3.org",
        "creativecommons.org",
        "play.google.com",
        "apps.apple.com",
        "itunes.apple.com",
        "telegram.org",
        "desktop.telegram.org",
        "macos.telegram.org",
    }
)
_FOOTER_PATH_HOSTS = frozenset(
    {
        "x.com",
        "twitter.com",
        "instagram.com",
        "threads.net",
        "tiktok.com",
        "facebook.com",
        "meta.com",
        "github.com",
        "medium.com",
        "reddit.com",
        "youtube.com",
        "pinterest.com",
        "linkedin.com",
        "spotify.com",
        "twitch.tv",
        "vk.com",
    }
)
_FOOTER_PATH_RE = re.compile(
    r"^/(?:tos|terms|privacy|cookies|cookie-policy|legal|help|support|about|accessibility|imprint|"
    r"safety|guidelines|download|apps|status|developers|business|ads|advertising|careers|jobs|"
    r"press|brand|security|contact)(?:/|$)",
    re.IGNORECASE,
)


def _is_generic_footer_link(url: str) -> bool:
    parts = urlsplit(url.strip())
    host = (parts.hostname or "").lower().removeprefix("www.")
    if not host:
        return True
    if "utm_source=" in (parts.query or "").lower():
        return True
    path_low = (parts.path or "/").lower()
    if any(seg in path_low for seg in ("/blog/", "/signup", "/marketplace")):
        return True
    if host in _BOILERPLATE_HOSTS or host.endswith(".whatsapp.com"):
        return True
    return host in _FOOTER_PATH_HOSTS and bool(_FOOTER_PATH_RE.match(parts.path or "/"))


from .filters import PLACEHOLDER_AVATAR_TOKENS, is_junk_url

_BAD_AVATAR_TOKENS = PLACEHOLDER_AVATAR_TOKENS
_EMB_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")
_EMB_URL_RE = re.compile(r"https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s\"'<>\\)]*)?")
_EMB_PHONE_RE = re.compile(r"(?<!\d)\+\d[\d\s().-]{7,18}\d(?!\d)")


def _extract_from_embedded_json(payload: Any) -> dict[str, list[str]]:
    """Extract emails, phones, and non-junk outbound links from __NEXT_DATA__ / JSON-LD payloads."""
    blob = json.dumps(payload, ensure_ascii=False)
    emails = sorted({m.lower() for m in _EMB_EMAIL_RE.findall(blob)})[:10]
    phones = sorted({m.strip() for m in _EMB_PHONE_RE.findall(blob)})[:6]
    links = [
        u for u in dict.fromkeys(_EMB_URL_RE.findall(blob))
        if not is_junk_url(u)
        and not _is_generic_footer_link(u)
        and not any(tok in u.lower() for tok in _BAD_AVATAR_TOKENS)
    ][:15]
    return {"emails": emails, "phones": phones, "links": links}


_SOCIAL_TITLE_PATTERNS = (
    re.compile(r"^\s*(.+?)\s*\(@([A-Za-z0-9_.-]{2,39})\)\s*(?:•|\||-|/|on\s+Threads|Instagram|TikTok|X|Twitter)", re.IGNORECASE),
    re.compile(r"^\s*(.+?)\s*\|\s*(?:Instagram|Threads|TikTok|X|Twitter)\s*$", re.IGNORECASE),
)
_GENERIC_SOCIAL_TITLES = frozenset(
    {
        "instagram", "threads", "threads • log in", "threads - log in", "x", "twitter",
        "tiktok", "log in", "sign in", "telegram", "null",
    }
)
_METRIC_RE = {
    "followers": re.compile(r"([\d.,]+[KMBkmb]?)\s+followers?\b", re.IGNORECASE),
    "following": re.compile(r"([\d.,]+[KMBkmb]?)\s+following\b", re.IGNORECASE),
    "posts": re.compile(r"([\d.,]+[KMBkmb]?)\s+(?:posts?|threads?|videos?)\b", re.IGNORECASE),
}
_CROSS_SOCIAL_URL_RE = re.compile(
    r"https?://(?:www\.)?(?:instagram\.com|threads\.net|threads\.com|t\.me|tiktok\.com|x\.com|twitter\.com|github\.com|linktr\.ee|taplink\.cc|beacons\.ai|carrd\.co|dot\.cards)/@?[A-Za-z0-9_.+-]{2,64}/?",
    re.IGNORECASE,
)
_CROSS_SKIP_SEGMENTS = frozenset(
    {
        "accounts", "login", "signup", "explore", "search", "about", "privacy", "terms",
        "tos", "help", "support", "static", "legal", "p", "reel", "reels", "stories",
        "popular", "share", "intent", "home", "download", "apps", "press", "blog",
        "developers", "business", "ads", "safety", "guidelines", "rsrc.php", "graphql",
    }
)


def _clean_social_display_name(raw_title: str) -> str:
    t = " ".join((raw_title or "").split()).strip()
    if not t:
        return ""
    low = t.lower()
    if low in _GENERIC_SOCIAL_TITLES or low.startswith(("telegram: contact ", "log in to ", "sign in to ")):
        return ""
    for pat in _SOCIAL_TITLE_PATTERNS:
        m = pat.match(t)
        if m:
            cand = m.group(1).strip(" •|-–—")
            if cand and cand.lower() not in _GENERIC_SOCIAL_TITLES:
                return cand[:120]
    return ""


def extract_social_meta(doc: HtmlDocument, raw_html: str = "", url: str = "") -> dict[str, Any]:
    """Extract display_name, bio, metrics, avatar_url, and cross-platform outbound_links from social OG/HTML meta."""
    out: dict[str, Any] = {}
    og_title = doc.meta.get("og:title") or doc.meta.get("twitter:title") or ""
    raw_title = og_title or doc.title
    dn = _clean_social_display_name(raw_title)
    if dn:
        out["display_name"] = dn

    desc = (doc.meta.get("og:description") or doc.meta.get("description") or doc.meta.get("twitter:description") or "").strip()
    if desc:
        metrics: dict[str, str] = {}
        for mk, mre in _METRIC_RE.items():
            mm = mre.search(desc)
            if mm:
                metrics[mk] = mm.group(1)
        if metrics:
            out["metrics"] = metrics
        out["bio"] = desc[:400]

    og_img = (doc.meta.get("og:image") or doc.meta.get("twitter:image") or "").strip()
    if og_img.startswith(("http://", "https://")) and not any(tok in og_img.lower() for tok in _BAD_AVATAR_TOKENS):
        out["avatar_url"] = og_img

    src_norm = url.strip().lower().split("?", 1)[0].split("#", 1)[0].rstrip("/")
    src_norm = src_norm.replace("://www.", "://").replace("://threads.com/", "://threads.net/")
    src_norm = src_norm.removesuffix("/embed")

    scan_parts = [
        raw_html.replace(r"\/", "/") if raw_html else "",
        doc.meta.get("og:description", ""),
        doc.meta.get("description", ""),
        doc.meta.get("og:see_also", ""),
        *doc.links,
    ]
    found_links: list[str] = []
    seen_norm: set[str] = set()
    for part in scan_parts:
        if not part:
            continue
        for cand in _CROSS_SOCIAL_URL_RE.findall(part):
            u = cand.strip()
            if is_junk_url(u) or _is_generic_footer_link(u):
                continue
            sp = urlsplit(u)
            first_seg = (sp.path or "/").strip("/").split("/", 1)[0].lstrip("@").lower()
            if not first_seg or first_seg in _CROSS_SKIP_SEGMENTS or len(first_seg) < 2:
                continue
            cnorm = u.lower().split("?", 1)[0].split("#", 1)[0].rstrip("/")
            cnorm = cnorm.replace("://www.", "://").replace("://threads.com/", "://threads.net/")
            if cnorm == src_norm or cnorm in seen_norm:
                continue
            seen_norm.add(cnorm)
            found_links.append(u)
            if len(found_links) >= 15:
                break
        if len(found_links) >= 15:
            break
    if found_links:
        out["outbound_links"] = found_links
    return out


def run_extractors(
    extractors: dict[str, str],
    *,
    resp: HttpResponse,
    doc: HtmlDocument | None = None,
    json_data: Any = None,
) -> dict[str, Any]:
    """Run declarative field extractors (`json:`, `next_data:`, `jsonld:`, `meta:`, `regex:`, `xml:`)."""
    out: dict[str, Any] = {}
    parsed_xml: ET.Element | None = None

    for field_name, spec in extractors.items():
        if ":" not in spec:
            continue
        scheme, expr = spec.split(":", 1)
        val: Any = None
        if scheme == "json":
            val = resolve_json_path(json_data, expr)
        elif scheme == "next_data" and doc is not None and doc.next_data is not None:
            val = resolve_json_path(doc.next_data, expr)
        elif scheme == "jsonld" and doc is not None and doc.json_ld:
            for item in doc.json_ld:
                cand = resolve_json_path(item, expr)
                if cand is not None:
                    val = cand
                    break
        elif scheme == "meta" and doc is not None:
            val = doc.meta.get(expr.lower())
        elif scheme == "regex":
            with contextlib.suppress(re.error):
                m = re.search(expr, resp.text or "", flags=re.DOTALL)
                if m:
                    val = m.group(1) if m.lastindex else m.group(0)
        elif scheme == "xml":
            if parsed_xml is None and (resp.text or "").strip().startswith("<"):
                with contextlib.suppress(ET.ParseError):
                    parsed_xml = ET.fromstring(resp.text)
            if parsed_xml is not None:
                elem = parsed_xml.find(f".//{expr}")
                if elem is not None and elem.text:
                    val = elem.text.strip()
        if val not in (None, "", [], {}):
            out[field_name] = val

    if isinstance(out.get("links"), list):
        cleaned = [u for u in out["links"] if isinstance(u, str) and not _is_generic_footer_link(u)]
        if cleaned:
            out["links"] = cleaned[:15]
        else:
            out.pop("links", None)

    if doc is not None:
        smeta = extract_social_meta(doc, resp.text or "", url=resp.url or "")
        if "display_name" not in out:
            dn = smeta.get("display_name") or doc.meta.get("og:title") or doc.title
            if dn:
                out["display_name"] = dn[:160]
        elif smeta.get("display_name"):
            cleaned_dn = _clean_social_display_name(str(out["display_name"]))
            if cleaned_dn:
                out["display_name"] = cleaned_dn
        if "bio" not in out:
            bio = smeta.get("bio") or doc.meta.get("og:description") or doc.meta.get("description")
            if bio:
                out["bio"] = bio[:400]
        if smeta.get("metrics") and "metrics" not in out:
            out["metrics"] = smeta["metrics"]
        if "avatar_url" not in out and smeta.get("avatar_url"):
            out["avatar_url"] = smeta["avatar_url"]
        elif "avatar_url" in out and any(tok in str(out["avatar_url"]).lower() for tok in _BAD_AVATAR_TOKENS):
            out.pop("avatar_url", None)
        if smeta.get("outbound_links"):
            merged_ob = list(dict.fromkeys([*(out.get("outbound_links") or []), *smeta["outbound_links"]]))[:15]
            out["outbound_links"] = merged_ob
            if "links" not in out:
                out["links"] = merged_ob
            else:
                out["links"] = list(dict.fromkeys([*out["links"], *merged_ob]))[:15]
        if doc.next_data is not None or doc.json_ld:
            emb_src = [doc.next_data] if doc.next_data is not None else []
            emb_src.extend(doc.json_ld)
            emb = _extract_from_embedded_json(emb_src)
            if emb["emails"] and "emails" not in out:
                out["emails"] = emb["emails"]
            if emb["phones"] and "phones" not in out:
                out["phones"] = emb["phones"]
            if emb["links"]:
                merged = list(dict.fromkeys([*(out.get("links") or []), *emb["links"]]))[:15]
                out["links"] = merged
        if doc.links and "links" not in out:
            filtered_links = [u for u in doc.links if not _is_generic_footer_link(u)][:15]
            if filtered_links:
                out["links"] = filtered_links
    return out


def _gps_to_decimal(gps_coord: Any, ref: str) -> float | None:
    if not gps_coord or len(gps_coord) < 3:
        return None
    parts: list[float] = []
    for val in gps_coord[:3]:
        if isinstance(val, tuple):
            parts.append(val[0] / val[1] if val[1] != 0 else 0.0)
        elif hasattr(val, "numerator"):
            den = val.denominator
            parts.append(val.numerator / den if den != 0 else 0.0)
        else:
            parts.append(float(val))
    d, m, s = parts
    decimal = d + m / 60.0 + s / 3600.0
    if ref in ("S", "W"):
        decimal = -decimal
    return round(decimal, 6)


def extract_image_exif(image_bytes: bytes) -> dict[str, Any]:
    """Extract ASCII-only EXIF metadata (GPS, device, timestamps) and hashes, migrated from OsintWebTool."""
    info: dict[str, Any] = {
        "size_bytes": len(image_bytes),
        "md5": hashlib.md5(image_bytes).hexdigest(),
        "sha256": hashlib.sha256(image_bytes).hexdigest(),
    }
    try:
        from PIL import Image
        from PIL.ExifTags import GPSTAGS, IFD, TAGS
    except ImportError:
        return info

    with contextlib.suppress(Exception), Image.open(io.BytesIO(image_bytes)) as image:
        info["format"] = image.format or ""
        info["dimensions"] = f"{image.width}x{image.height}"
        raw_exif = image.getexif()
        tags = {TAGS.get(tid, str(tid)): val for tid, val in raw_exif.items()}
        with contextlib.suppress(Exception):
            gps_ifd = raw_exif.get_ifd(IFD.GPSInfo)
            for tid, val in gps_ifd.items():
                tags[f"GPS_{GPSTAGS.get(tid, str(tid))}"] = val
        lat_raw = tags.get("GPS_GPSLatitude")
        lon_raw = tags.get("GPS_GPSLongitude")
        if lat_raw and lon_raw:
            lat = _gps_to_decimal(lat_raw, str(tags.get("GPS_GPSLatitudeRef") or "N"))
            lon = _gps_to_decimal(lon_raw, str(tags.get("GPS_GPSLongitudeRef") or "E"))
            if lat is not None and lon is not None and not (lat == 0.0 and lon == 0.0):
                info["gps"] = {"lat": lat, "lon": lon}
        device = f"{tags.get('Make', '')} {tags.get('Model', '')}".strip()
        if device:
            info["device"] = device
        for src_k, dst_k in (("Software", "software"), ("DateTimeOriginal", "created"), ("CreateDate", "created")):
            if dst_k not in info and tags.get(src_k):
                info[dst_k] = str(tags[src_k])
    return info
