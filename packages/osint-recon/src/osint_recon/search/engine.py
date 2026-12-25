"""Async multi-backend search engine, circuit breaker, parsers, and result enrichment migrated from OsintWebTool."""

import asyncio
import base64
import contextlib
import json
import logging
import os
import random
import re
import time
from html.parser import HTMLParser
from itertools import cycle
from urllib.parse import parse_qs, quote, urlsplit

from ..models import DorkQuery, ProbeResult, ProbeStatus, SearchHit
from ..transport import AsyncTransport, TransportConfig, classify_transport_block

logger = logging.getLogger(__name__)


class CircuitBreaker:
    """Track consecutive search failures and pause requests during cooldown windows."""

    def __init__(self, threshold: int = 5, cooldown: float = 20.0) -> None:
        self.threshold = max(1, threshold)
        self.cooldown = max(0.0, cooldown)
        self.consecutive_fails = 0
        self.open_until = 0.0

    def is_open(self) -> bool:
        """Return True while the breaker is inside an active cooldown window."""
        if self.open_until <= 0.0:
            return False
        if time.monotonic() >= self.open_until:
            self.open_until = 0.0
            self.consecutive_fails = 0
            return False
        return True

    def record(self, *, success: bool) -> bool:
        """Record a search attempt; return True if this call tripped the breaker."""
        if success:
            self.consecutive_fails = 0
            self.open_until = 0.0
            return False
        self.consecutive_fails += 1
        if self.consecutive_fails >= self.threshold:
            self.open_until = time.monotonic() + self.cooldown
            self.consecutive_fails = 0
            logger.warning("search circuit breaker tripped for %.1fs", self.cooldown)
            return True
        return False


class _ResultParser(HTMLParser):
    """Generic SERP HTML parser: link/snippet class tokens, direct hrefs, single hit stream."""

    source = ""
    link_tokens: tuple[str, ...] = ()
    snippet_tokens: tuple[str, ...] = ()
    snippet_tags: tuple[str, ...] = ("a", "div", "span", "td", "p")

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hits: list[SearchHit] = []
        self._cur: SearchHit | None = None
        self._cap = ""
        self._buf: list[str] = []

    def _unwrap(self, href: str) -> str:
        return href

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        amap = {k.lower(): (v or "") for k, v in attrs}
        tokens = set(amap.get("class", "").split())
        if tag == "a" and tokens & set(self.link_tokens):
            href = self._unwrap(amap.get("href", ""))
            if href.startswith(("http://", "https://")):
                if self._cur and self._cur.url:
                    self.hits.append(self._cur)
                self._cur = SearchHit(title="", url=href, snippet="", source=self.source)
                self._cap = "title"
                self._buf = []
        elif self._cur is not None and tokens & set(self.snippet_tokens) and tag in self.snippet_tags:
            self._cap = "snippet"
            self._buf = []

    def handle_endtag(self, tag: str) -> None:
        if self._cap == "title" and tag == "a" and self._cur is not None:
            self._cur.title = " ".join("".join(self._buf).split())
            self._cap = ""
        elif self._cap == "snippet" and tag in self.snippet_tags and self._cur is not None:
            self._cur.snippet = " ".join("".join(self._buf).split())[:300]
            self._cap = ""

    def handle_data(self, data: str) -> None:
        if self._cap:
            self._buf.append(data)

    def finalize(self) -> list[SearchHit]:
        if self._cur and self._cur.url:
            self.hits.append(self._cur)
            self._cur = None
        return [h for h in self.hits if h.url.startswith(("http://", "https://"))]


class _DdgHtmlParser(_ResultParser):
    source = "duckduckgo"
    link_tokens = ("result__a", "result-link")
    snippet_tokens = ("result__snippet", "result-snippet")

    def _unwrap(self, href: str) -> str:
        if href.startswith("//"):
            href = "https:" + href
        if "duckduckgo.com/l/?" in href or href.startswith("/l/?"):
            qs = parse_qs(urlsplit(href).query)
            if uddg := qs.get("uddg"):
                return uddg[0]
        return href


class _BingParser(_ResultParser):
    source = "bing"
    link_tokens = ("b_algo",)
    snippet_tokens = ("b_caption",)
    snippet_tags = ("p", "div")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        amap = {k.lower(): (v or "") for k, v in attrs}
        cls = amap.get("class", "")
        if tag == "li" and "b_algo" in cls:
            if self._cur and self._cur.url:
                self.hits.append(self._cur)
            self._cur = SearchHit(title="", url="", snippet="", source="bing")
        elif self._cur is not None and not self._cur.url and tag == "a" and "href" in amap:
            href = self._unwrap(amap.get("href", ""))
            if href.startswith(("http://", "https://")):
                self._cur.url = href
                self._cap = "title"
                self._buf = []
        elif self._cur is not None and self._cur.url and tag in self.snippet_tags and (
            tag == "p" or "b_caption" in cls
        ) and not self._cur.snippet:
            self._cap = "snippet"
            self._buf = []

    @staticmethod
    def _unwrap(href: str) -> str:
        if "bing.com/ck/a" in href:
            qs = parse_qs(urlsplit(href).query)
            if uvals := qs.get("u"):
                raw_u = uvals[0]
                if raw_u.startswith("a1"):
                    b64 = raw_u[2:] + "=" * (-len(raw_u[2:]) % 4)
                    with contextlib.suppress(ValueError, UnicodeDecodeError):
                        dec = base64.urlsafe_b64decode(b64).decode("utf-8", errors="ignore")
                        if dec.startswith(("http://", "https://")):
                            return dec
        return href

    def handle_endtag(self, tag: str) -> None:
        if self._cap == "title" and tag == "a" and self._cur is not None:
            self._cur.title = " ".join("".join(self._buf).split())
            self._cap = ""
        elif self._cap == "snippet" and tag in ("p", "div") and self._cur is not None:
            snip = " ".join("".join(self._buf).split())
            if snip:
                self._cur.snippet = snip[:300]
            self._cap = ""
        elif tag == "li" and self._cur is not None:
            if self._cur.url:
                self.hits.append(self._cur)
            self._cur = None
            self._cap = ""


_BACKENDS: dict[str, tuple[str, type[HTMLParser]]] = {
    "ddg_lite": ("https://lite.duckduckgo.com/lite/?q={q}", _DdgHtmlParser),
    "bing": ("https://www.bing.com/search?q={q}", _BingParser),
}
_PAGE_URL_SUFFIX = {
    "ddg_lite": lambda page: f"s={page * 30}",
    "bing": lambda page: f"first={1 + page * 10}",
}


def dedupe_hits(hits: list[SearchHit]) -> list[SearchHit]:
    """Deduplicate SearchHit entries by normalized URL (migrated from OsintWebTool)."""
    seen: set[str] = set()
    unique: list[SearchHit] = []
    for h in hits:
        key = h.url.rstrip("/").lower()
        if not key or key in seen:
            continue
        seen.add(key)
        unique.append(h)
    return unique


_SITE_OP_RE = re.compile(r"\bsite:([A-Za-z0-9*._-]+)", re.IGNORECASE)
_SEARCH_OP_RE = re.compile(r"\b(?:site|filetype|inurl|intitle):[^\s()]+", re.IGNORECASE)
_QUERY_STOPWORDS = frozenset({"and", "or", "not", "http", "https", "www"})


def _extract_query_constraints(query: str) -> tuple[list[str], list[str], list[str], list[str]]:
    site_domains = [
        d.lower().lstrip("*.").removeprefix("www.")
        for d in _SITE_OP_RE.findall(query)
        if d.strip("*.")
    ]
    stripped = _SEARCH_OP_RE.sub(" ", query)
    inurl_terms = [m.strip().lower() for m in re.findall(r"\binurl:([A-Za-z0-9_.-]+)", query, re.IGNORECASE) if m.strip()]
    quoted_terms = [q.strip().lower() for q in re.findall(r'"([^"]+)"', stripped) if q.strip()]
    quoted_terms.extend(t for t in inurl_terms if t not in quoted_terms)
    unquoted = re.sub(r'"[^"]+"', " ", stripped)

    digit_seqs: list[str] = []
    tokens: list[str] = []

    for term in quoted_terms:
        digs = re.sub(r"\D+", "", term)
        if len(digs) >= 6:
            digit_seqs.append(digs)
            if len(digs) >= 9:
                digit_seqs.append(digs[-7:])
        if "_" not in term and "." not in term:
            for tok in re.findall(r"[A-Za-z0-9_.@+-]{3,}", term.lower()):
                if tok not in _QUERY_STOPWORDS and not tok.isdigit():
                    tokens.append(tok)

    for raw_tok in re.findall(r"[A-Za-z0-9_.@+-]{3,}", unquoted.lower()):
        if raw_tok in _QUERY_STOPWORDS:
            continue
        digs = re.sub(r"\D+", "", raw_tok)
        if len(digs) >= 6:
            digit_seqs.append(digs)
            if len(digs) >= 9:
                digit_seqs.append(digs[-7:])
        if not raw_tok.isdigit():
            tokens.append(raw_tok)

    return (
        list(dict.fromkeys(site_domains)),
        list(dict.fromkeys(quoted_terms)),
        list(dict.fromkeys(digit_seqs)),
        list(dict.fromkeys(tokens)),
    )


_NOISE_URL_SUBSTRINGS = (
    "instagram.com/popular/",
    "picuki.",
    "imginn.",
    "dumpor.",
    "inflact.",
    "names.org",
    "babynames.com",
    "behindthename.com",
    "zhihu.com",
)


def filter_relevant_hits(query: str, hits: list[SearchHit]) -> list[SearchHit]:
    """Filter out SEO/aggregator noise and unmatched SERP fallback hits against query tokens and site: filters."""
    site_domains, quoted_terms, digit_seqs, tokens = _extract_query_constraints(query)

    kept: list[SearchHit] = []
    for hit in hits:
        url_low = (hit.url or "").lower()
        if any(bad in url_low for bad in _NOISE_URL_SUBSTRINGS):
            continue
        if site_domains:
            host = (urlsplit(hit.url).hostname or "").lower().removeprefix("www.")
            if not host or not any(host == d or host.endswith(f".{d}") for d in site_domains):
                continue

        if not (quoted_terms or digit_seqs or tokens):
            kept.append(hit)
            continue

        hay = f"{hit.url} {hit.title} {hit.snippet}".lower()
        hay_digits = re.sub(r"\D+", "", hay)

        if quoted_terms or digit_seqs:
            matched = any(d in hay_digits for d in digit_seqs) or any(q in hay for q in quoted_terms)
        else:
            matched = any(tok in hay for tok in tokens)
        if matched:
            kept.append(hit)
    return kept


def rank_hits(query: str, hits: list[SearchHit]) -> list[SearchHit]:
    """Stable relevance sort: quoted/digit matches in title rank above snippet/url-only echoes."""
    _sites, quoted, digits, tokens = _extract_query_constraints(query)
    if not (quoted or digits or tokens):
        return list(hits)

    def _score(hit: SearchHit) -> int:
        title = hit.title.lower()
        snip = hit.snippet.lower()
        url = hit.url.lower()
        score = 0
        for q in quoted:
            score += 6 if q in title else 3 if q in snip else 1 if q in url else 0
        for tok in tokens:
            score += 3 if tok in title else 2 if tok in snip else 1 if tok in url else 0
        for d in digits:
            score += 5 if d in title or d in snip else 2 if d in url else 0
        return score

    return [h for _, h in sorted(enumerate(hits), key=lambda ih: (-_score(ih[1]), ih[0]))]

class SearchEngine:
    """Async multi-backend dork search engine with throttling, backend rotation, and circuit breaker."""

    def __init__(
        self,
        transport: AsyncTransport,
        *,
        backends: tuple[str, ...] = ("ddg_lite", "bing"),
        min_interval: float = 0.5,
        breaker: CircuitBreaker | None = None,
    ) -> None:
        self.transport = transport
        self.backends = tuple(b for b in backends if b in _BACKENDS) or ("ddg_lite", "bing")
        self._rotator = cycle(self.backends)
        self.min_interval = max(0.0, float(min_interval))
        self.breaker = breaker or CircuitBreaker(threshold=5, cooldown=5.0)
        self._breakers: dict[str, CircuitBreaker] = {
            b: CircuitBreaker(threshold=self.breaker.threshold, cooldown=self.breaker.cooldown)
            for b in self.backends
        }
        self._last_call = 0.0
        self._lock = asyncio.Lock()

    async def _throttle(self) -> None:
        if self.min_interval <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            wait = self.min_interval - (now - self._last_call)
            if self._last_call and wait > 0:
                await asyncio.sleep(wait + random.uniform(0.0, 0.2))
            self._last_call = time.monotonic()

    async def execute_search(
        self,
        query: str,
        *,
        platform: str = "",
        max_results: int = 10,
        backend: str | None = None,
        pages: int = 1,
    ) -> tuple[list[SearchHit], ProbeStatus, str | None]:
        """Run one query across API backends first, then rotated HTML backends (with optional pagination)."""
        if not backend:
            api_hits, api_ok, api_name = await self._api_cascade(query, max_results, platform=platform)
            if api_ok:
                blk_note = f"{self._last_api_blocked}->{api_name}" if getattr(self, "_last_api_blocked", None) and self._last_api_blocked != f"{api_name}_blocked" else f"api_ok:{api_name}"
                return (
                    (api_hits, ProbeStatus.FOUND, blk_note if getattr(self, "_last_api_blocked", None) else None)
                    if api_hits
                    else ([], ProbeStatus.NOT_FOUND, blk_note)
                )

        ordered = [backend] if (backend and backend in _BACKENDS) else [next(self._rotator) for _ in self.backends]
        last_status = ProbeStatus.NOT_FOUND
        last_err: str | None = None
        saw_block: ProbeStatus | None = None
        page_limit = max(1, min(int(pages), 5))

        for bname in ordered:
            brk = self._breakers.get(bname, self.breaker)
            if brk.is_open():
                saw_block = saw_block or ProbeStatus.RATE_LIMITED
                last_err = f"{bname}: search circuit breaker active"
                continue
            tmpl, parser_cls = _BACKENDS[bname]
            collected: list[SearchHit] = []
            for page in range(page_limit):
                await self._throttle()
                url = tmpl.format(q=quote(query))
                if page > 0:
                    url += "&" + _PAGE_URL_SUFFIX[bname](page)
                try:
                    resp = await self.transport.request("GET", url)
                except Exception as exc:  # noqa: BLE001 - isolate network/backend failures per search backend
                    last_status = ProbeStatus.ERROR
                    last_err = f"{type(exc).__name__}: {exc}"
                    brk.record(success=False)
                    break

                if blk := classify_transport_block(resp):
                    last_status = blk
                    saw_block = blk
                    last_err = f"{bname}: {blk} (HTTP {resp.status_code})"
                    brk.record(success=False)
                    break

                if resp.status_code != 200:
                    last_status = ProbeStatus.ERROR if resp.status_code >= 500 else ProbeStatus.NOT_FOUND
                    last_err = f"{bname}: HTTP {resp.status_code}"
                    break

                parser = parser_cls()
                with contextlib.suppress(ValueError):
                    parser.feed(resp.text or "")
                parsed = filter_relevant_hits(query, parser.finalize())
                for hit in parsed:
                    if platform and not hit.platform:
                        hit.platform = platform
                brk.record(success=True)
                if not parsed:
                    break
                collected.extend(parsed)
                if len(collected) >= max_results:
                    break
            if collected:
                hits = rank_hits(query, dedupe_hits(collected))[:max_results]
                return hits, ProbeStatus.FOUND, None

        if saw_block is not None and last_status == ProbeStatus.NOT_FOUND:
            last_status = saw_block
        return [], last_status, last_err

    async def _api_cascade(
        self, query: str, max_results: int, *, platform: str = "",
    ) -> tuple[list[SearchHit], bool, str | None]:
        """Try configured API backends; return (hits, api_ok, backend_name)."""
        self._last_api_blocked: str | None = None
        if searx := os.environ.get("QWM_SEARXNG_URL", "").strip():
            with contextlib.suppress(Exception):
                resp = await self.transport.request(
                    "GET",
                    f"{searx.rstrip('/')}/search?q={quote(query)}&format=json",
                )
                if resp.status_code < 400:
                    data = json.loads(resp.text or "{}")
                    hits = [
                        SearchHit(
                            title=str(r.get("title") or ""),
                            url=str(r.get("url") or ""),
                            snippet=str(r.get("content") or r.get("snippet") or "")[:300],
                            source="searxng",
                            platform=platform,
                        )
                        for r in (data.get("results") or [])
                        if isinstance(r, dict) and str(r.get("url") or "").startswith(("http://", "https://"))
                    ]
                    if hits or not (data.get("unresponsive_engines") or []):
                        return hits[:max_results], True, "searxng"
                    self._last_api_blocked = "searxng_blocked"
        if brave := os.environ.get("BRAVE_API_KEY", "").strip():
            with contextlib.suppress(Exception):
                resp = await self.transport.request(
                    "GET",
                    f"https://api.search.brave.com/res/v1/web/search?q={quote(query)}&count={min(max_results, 20)}",
                    headers={"X-Subscription-Token": brave, "Accept": "application/json"},
                )
                if resp.status_code < 400:
                    data = json.loads(resp.text or "{}")
                    hits = [
                        SearchHit(
                            title=str(r.get("title") or ""),
                            url=str(r.get("url") or ""),
                            snippet=str(r.get("description") or "")[:300],
                            source="brave",
                            platform=platform,
                        )
                        for r in ((data.get("web") or {}).get("results") or [])
                        if isinstance(r, dict) and str(r.get("url") or "").startswith(("http://", "https://"))
                    ]
                    return hits[:max_results], True, "brave"
        if serper := os.environ.get("SERPER_API_KEY", "").strip():
            with contextlib.suppress(Exception):
                resp = await self.transport.request(
                    "POST",
                    "https://google.serper.dev/search",
                    headers={"X-API-KEY": serper, "Content-Type": "application/json"},
                    json_body={"q": query, "num": min(max_results, 20)},
                )
                if resp.status_code < 400:
                    data = json.loads(resp.text or "{}")
                    hits = [
                        SearchHit(
                            title=str(r.get("title") or ""),
                            url=str(r.get("link") or ""),
                            snippet=str(r.get("snippet") or "")[:300],
                            source="serper",
                            platform=platform,
                        )
                        for r in (data.get("organic") or [])
                        if isinstance(r, dict) and str(r.get("link") or "").startswith(("http://", "https://"))
                    ]
                    return hits[:max_results], True, "serper"
        return [], False, None


_browser_search_fn = None


async def _browser_search_fallback(
    queries: list[DorkQuery],
    *,
    max_results: int = 10,
) -> dict[str, list[SearchHit]]:
    """Run up to 6 priority dorks in one reused headless Chromium context when HTTP engines block."""
    if os.environ.get("QWM_BROWSER_SEARCH", "1").strip().lower() in ("0", "false", "off"):
        return {}
    batch = queries[:6]
    if _browser_search_fn is not None:
        return await _browser_search_fn([dq.query for dq in batch], max_results=max_results)
    out: dict[str, list[SearchHit]] = {}
    with contextlib.suppress(Exception):
        from playwright.async_api import async_playwright

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            try:
                page = await browser.new_page()
                for dq in batch:
                    for tmpl, parser_cls in (
                        ("https://lite.duckduckgo.com/lite/?q={q}", _DdgHtmlParser),
                        ("https://www.bing.com/search?q={q}", _BingParser),
                    ):
                        with contextlib.suppress(Exception):
                            await page.goto(tmpl.format(q=quote(dq.query)), wait_until="domcontentloaded", timeout=15000)
                            html = await page.content()
                            p = parser_cls()
                            p.feed(html)
                            hits = filter_relevant_hits(dq.query, dedupe_hits(p.finalize()))
                            if hits:
                                out[dq.query] = hits[:max_results]
                                break
            finally:
                await browser.close()
    return out


async def search_dorks(
    queries: list[DorkQuery] | list[str],
    *,
    transport: AsyncTransport | None = None,
    max_results: int = 10,
    config: TransportConfig | None = None,
    backends: tuple[str, ...] = ("ddg_lite", "bing"),
    pages: int = 1,
) -> list[ProbeResult]:
    """Execute DorkQuery or raw query strings asynchronously and return unified ProbeResult items."""
    normalized: list[DorkQuery] = [
        q if isinstance(q, DorkQuery) else DorkQuery.from_query("search", str(q))
        for q in queries
        if (q.query.strip() if isinstance(q, DorkQuery) else str(q).strip())
    ]
    if not normalized:
        return []

    async def _run(active_transport: AsyncTransport) -> list[ProbeResult]:
        engine = SearchEngine(active_transport, backends=backends, min_interval=0.05 if transport else 0.4)
        out: list[ProbeResult] = []
        blocked_idx: list[int] = []
        for dq in normalized:
            hits, status, err = await engine.execute_search(
                dq.query,
                platform=dq.platform,
                max_results=max_results,
                pages=pages,
            )
            deduped = filter_relevant_hits(dq.query, dedupe_hits(hits))
            if not deduped and status in (ProbeStatus.RATE_LIMITED, ProbeStatus.WAF_BLOCKED):
                blocked_idx.append(len(out))
            extracted = {
                "query": dq.query,
                "hits": [
                    {"title": h.title, "url": h.url, "snippet": h.snippet, "source": h.source}
                    for h in deduped
                ],
                "urls": [h.url for h in deduped],
            }
            out.append(
                ProbeResult(
                    platform=dq.platform,
                    vector="search",
                    selector=dq.query,
                    status=ProbeStatus.FOUND if deduped else status,
                    url=deduped[0].url if deduped else dq.url,
                    extracted=extracted,
                    error=err if not deduped else None,
                )
            )
        if blocked_idx and all(r.status != ProbeStatus.FOUND for r in out):
            b_queries = [normalized[i] for i in blocked_idx[:6]]
            b_hits = await _browser_search_fallback(b_queries, max_results=max_results)
            for i in blocked_idx[:6]:
                dq = normalized[i]
                hits_i = filter_relevant_hits(dq.query, dedupe_hits(b_hits.get(dq.query, [])))
                if hits_i:
                    out[i] = ProbeResult(
                        platform=dq.platform,
                        vector="search",
                        selector=dq.query,
                        status=ProbeStatus.FOUND,
                        url=hits_i[0].url,
                        extracted={
                            "query": dq.query,
                            "hits": [
                                {"title": h.title, "url": h.url, "snippet": h.snippet, "source": h.source}
                                for h in hits_i
                            ],
                            "urls": [h.url for h in hits_i],
                        },
                        error=None,
                    )
        return out

    if transport is not None:
        return await _run(transport)
    async with AsyncTransport(config=config) as owned:
        return await _run(owned)


_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")
_DOMAIN_RE = re.compile(r"(?:https?://)?([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z]{2,})+)")
_SKIP_DOMAINS = ("google.com", "gstatic.com", "bing.com", "yandex.com", "duckduckgo.com", "mojeek.com")


def detect_input_type(query: str) -> str:
    """Classify a raw OSINT selector as email, phone, ip, domain, or username."""
    q = query.strip()
    if re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", q):
        return "email"
    if re.fullmatch(r"\+?[\d\s\-()]{7,15}", q):
        return "phone"
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", q):
        return "ip"
    if re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z]{2,})+", q):
        return "domain"
    return "username"


def extract_emails_from_hits(hits: list[SearchHit]) -> list[str]:
    """Extract unique email addresses from SearchHit titles and snippets."""
    found: set[str] = set()
    for h in hits:
        found.update(m.lower() for m in _EMAIL_RE.findall(f"{h.title} {h.snippet}"))
    return sorted(found)


def extract_domains_from_hits(hits: list[SearchHit]) -> list[str]:
    """Extract unique non-search-engine domains from SearchHit titles, snippets, and URLs."""
    found: set[str] = set()
    for h in hits:
        for m in _DOMAIN_RE.findall(f"{h.title} {h.snippet} {h.url}"):
            dom = m.lower()
            if not any(sk in dom for sk in _SKIP_DOMAINS):
                found.add(dom)
    return sorted(found)


def resolve_search_backend_status(timeout: float = 1.0) -> tuple[str, str | None]:
    """Check configured or local SearXNG search backend health."""
    from urllib.request import urlopen

    def _ping_searx(base: str) -> bool:
        try:
            with urlopen(f"{base.rstrip('/')}/search?q=ping&format=json", timeout=timeout) as resp:
                if getattr(resp, "status", 200) < 400:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                    return isinstance(data, dict)
        except Exception:  # noqa: BLE001 - best-effort local health probe
            return False
        return False

    env_sx = os.environ.get("QWM_SEARXNG_URL", "").strip()
    if env_sx:
        return ("searxng_ok", env_sx) if _ping_searx(env_sx) else ("searxng_unreachable", env_sx)
    if os.environ.get("BRAVE_API_KEY", "").strip() or os.environ.get("SERPER_API_KEY", "").strip():
        return ("api_key_configured", None)
    local_sx = "http://127.0.0.1:8888"
    if _ping_searx(local_sx):
        os.environ["QWM_SEARXNG_URL"] = local_sx
        return ("searxng_autodetected", local_sx)
    return ("missing", None)


def extract_usernames_from_email(email: str) -> list[str]:
    """Derive candidate username tokens from an email local-part."""
    local = email.strip().split("@", 1)[0].lower()
    if not local:
        return []
    parts = [p for p in re.split(r"[._-]+", local) if p]
    return list(dict.fromkeys([local, *parts]))
