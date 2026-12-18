"""Anti-WAF async HTTP transport with curl_cffi TLS impersonation, per-host rate limiting, and proxy support."""

import asyncio
import contextlib
import json
import os
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Self
from urllib.parse import urlsplit

from .extractors import is_waf_challenge
from .models import HttpResponse, ProbeStatus

RequestCallable = Callable[
    [str, str, dict[str, str], Any, dict[str, str] | None, float],
    Awaitable[HttpResponse],
]

_DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


@dataclass(slots=True)
class TransportConfig:
    """Configuration for AsyncTransport sessions, rate limiting, and proxies."""

    timeout: float = 15.0
    concurrency: int = 16
    per_host_delay: float = 0.35
    impersonate: str = "chrome"
    proxy: str | None = None
    backend: Literal["auto", "curl_cffi", "aiohttp", "httpx"] = "auto"
    user_agent: str | None = None

    def resolved_proxy(self) -> str | None:
        """Return explicit proxy or fall back to HTTPS_PROXY / HTTP_PROXY / ALL_PROXY env vars."""
        if self.proxy and self.proxy.strip():
            return self.proxy.strip()
        for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
            val = os.getenv(key, "").strip()
            if val:
                return val
        return None


_SESSION_KEY_HOSTS: dict[str, tuple[tuple[str, ...], str]] = {
    "instagram_sessionid": (("instagram.com", "threads.net", "threads.com"), "sessionid"),
    "x_auth_token": (("x.com", "twitter.com"), "auth_token"),
    "linkedin_li_at": (("linkedin.com",), "li_at"),
}


def _load_session_cookies(sessions_path: Path | None = None) -> dict[str, dict[str, str]]:
    """Load optional OSINT session cookies from ~/.config/qwm/osint_sessions.json."""
    env_p = os.environ.get("QWM_OSINT_SESSIONS", "").strip()
    path = sessions_path or (Path(env_p) if env_p else Path.home() / ".config" / "qwm" / "osint_sessions.json")
    if not path.is_file() or path.is_symlink():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    by_host: dict[str, dict[str, str]] = {}
    for k, v in raw.items():
        if k in _SESSION_KEY_HOSTS and isinstance(v, str) and v.strip():
            hosts, cname = _SESSION_KEY_HOSTS[k]
            for h in hosts:
                by_host.setdefault(h, {})[cname] = v.strip()
        elif "." in k and isinstance(v, dict):
            for ck, cv in v.items():
                if isinstance(ck, str) and isinstance(cv, str) and cv.strip():
                    by_host.setdefault(k.lower().lstrip("."), {})[ck] = cv.strip()
    return by_host


def classify_transport_block(resp: HttpResponse) -> ProbeStatus | None:
    """Classify HTTP 429 rate limits and WAF/CAPTCHA blocks without attempting challenge bypass."""
    status = int(resp.status_code)
    if status in (404, 410):
        return None
    headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
    low_body = (resp.text or "")[:12000].lower()

    if status == 429 or "too many requests" in low_body or "rate limit exceeded" in low_body:
        return ProbeStatus.RATE_LIMITED
    if status == 202 and ("anomaly.js" in low_body or "bots use duckduckgo" in low_body or "challenge" in low_body):
        return ProbeStatus.WAF_BLOCKED
    if is_waf_challenge(status, headers, resp.text or ""):
        return ProbeStatus.WAF_BLOCKED
    return None


class AsyncTransport:
    """Async HTTP client using curl_cffi (fallback aiohttp/httpx) with concurrency and per-host throttling."""

    def __init__(
        self,
        config: TransportConfig | None = None,
        *,
        request_fn: RequestCallable | None = None,
    ) -> None:
        self.config = config or TransportConfig()
        self._request_fn = request_fn
        self._sem = asyncio.Semaphore(max(1, int(self.config.concurrency)))
        self._host_locks: dict[str, asyncio.Lock] = {}
        self._last_hit: dict[str, float] = {}
        self._session: Any = None
        self._active_backend: str = "mock" if request_fn is not None else "uninitialized"
        self._session_cookies: dict[str, dict[str, str]] | None = None

    def _cookie_header_for_url(self, url: str) -> str:
        if self._session_cookies is None:
            self._session_cookies = _load_session_cookies()
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
        if not host or not self._session_cookies:
            return ""
        pairs: dict[str, str] = {}
        for dom, kv in self._session_cookies.items():
            if host == dom or host.endswith(f".{dom}"):
                pairs.update(kv)
        return "; ".join(f"{k}={v}" for k, v in pairs.items() if k and v)

    async def __aenter__(self) -> Self:
        if self._request_fn is not None:
            return self
        await self._open_session()
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()

    async def _open_session(self) -> None:
        if self._session is not None or self._request_fn is not None:
            return
        proxy = self.config.resolved_proxy()
        backend = self.config.backend

        if backend in ("auto", "curl_cffi"):
            try:
                from curl_cffi.requests import AsyncSession

                kwargs: dict[str, Any] = {
                    "impersonate": self.config.impersonate,
                    "timeout": self.config.timeout,
                }
                if proxy:
                    kwargs["proxies"] = {"http": proxy, "https": proxy}
                self._session = AsyncSession(**kwargs)
                self._active_backend = "curl_cffi"
                return
            except ImportError:
                if backend == "curl_cffi":
                    raise

        if backend in ("auto", "aiohttp"):
            try:
                import aiohttp

                self._session = aiohttp.ClientSession(
                    trust_env=True,
                    timeout=aiohttp.ClientTimeout(total=self.config.timeout),
                )
                self._active_backend = "aiohttp"
                return
            except ImportError:
                if backend == "aiohttp":
                    raise

        if backend in ("auto", "httpx"):
            import httpx

            self._session = httpx.AsyncClient(
                proxy=proxy,
                timeout=self.config.timeout,
                follow_redirects=True,
            )
            self._active_backend = "httpx"
            return

        raise RuntimeError(f"unsupported transport backend: {backend!r}")

    async def close(self) -> None:
        """Close the underlying async HTTP session."""
        if self._session is None:
            return
        with contextlib.suppress(Exception):
            if hasattr(self._session, "close"):
                res = self._session.close()
                if asyncio.iscoroutine(res):
                    await res
            elif hasattr(self._session, "aclose"):
                await self._session.aclose()
        self._session = None

    async def _throttle_host(self, url: str) -> None:
        delay = float(self.config.per_host_delay)
        if delay <= 0:
            return
        host = (urlsplit(url).hostname or "").lower()
        if not host:
            return
        lock = self._host_locks.setdefault(host, asyncio.Lock())
        async with lock:
            now = time.monotonic()
            prev = self._last_hit.get(host, 0.0)
            wait = delay - (now - prev)
            if prev and wait > 0:
                await asyncio.sleep(wait)
            self._last_hit[host] = time.monotonic()

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        form_body: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> HttpResponse:
        """Execute an HTTP request under semaphore and per-host rate limits."""
        req_timeout = float(timeout or self.config.timeout)
        req_headers = {
            "Accept-Language": "en-US,en;q=0.9",
            **(headers or {}),
        }
        if self.config.user_agent and "User-Agent" not in req_headers and "user-agent" not in req_headers:
            req_headers["User-Agent"] = self.config.user_agent
        if "Cookie" not in req_headers and "cookie" not in req_headers and (cookie_hdr := self._cookie_header_for_url(url)):
            req_headers["Cookie"] = cookie_hdr

        async with self._sem:
            await self._throttle_host(url)
            if self._request_fn is not None:
                return await self._request_fn(method.upper(), url, req_headers, json_body, form_body, req_timeout)
            if self._session is None:
                await self._open_session()
            return await self._dispatch_backend(method.upper(), url, req_headers, json_body, form_body, req_timeout)

    async def _dispatch_backend(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        json_body: Any,
        form_body: dict[str, str] | None,
        timeout: float,
    ) -> HttpResponse:
        proxy = self.config.resolved_proxy()
        if self._active_backend == "curl_cffi":
            kwargs: dict[str, Any] = {
                "headers": headers,
                "timeout": timeout,
                "allow_redirects": True,
            }
            if json_body is not None:
                kwargs["json"] = json_body
            if form_body is not None:
                kwargs["data"] = form_body
            resp = await self._session.request(method, url, **kwargs)
            raw_bytes = bytes(resp.content or b"")
            txt = resp.text if isinstance(resp.text, str) else raw_bytes.decode("utf-8", errors="replace")
            return HttpResponse(
                status_code=int(resp.status_code),
                url=str(getattr(resp, "url", url) or url),
                headers={str(k).lower(): str(v) for k, v in (resp.headers or {}).items()},
                text=txt,
                content=raw_bytes,
            )

        if self._active_backend == "aiohttp":
            import aiohttp

            req_hdrs = {"User-Agent": _DEFAULT_USER_AGENT, **headers}
            kwargs = {
                "headers": req_hdrs,
                "timeout": aiohttp.ClientTimeout(total=timeout),
                "allow_redirects": True,
            }
            if proxy:
                kwargs["proxy"] = proxy
            if json_body is not None:
                kwargs["json"] = json_body
            if form_body is not None:
                kwargs["data"] = form_body
            async with self._session.request(method, url, **kwargs) as resp:
                raw_bytes = await resp.read()
                txt = raw_bytes.decode("utf-8", errors="replace")
                return HttpResponse(
                    status_code=int(resp.status),
                    url=str(resp.url),
                    headers={str(k).lower(): str(v) for k, v in resp.headers.items()},
                    text=txt,
                    content=raw_bytes,
                )

        if self._active_backend == "httpx":
            req_hdrs = {"User-Agent": _DEFAULT_USER_AGENT, **headers}
            kwargs = {
                "headers": req_hdrs,
                "timeout": timeout,
            }
            if json_body is not None:
                kwargs["json"] = json_body
            if form_body is not None:
                kwargs["data"] = form_body
            resp = await self._session.request(method, url, **kwargs)
            raw_bytes = bytes(resp.content or b"")
            return HttpResponse(
                status_code=int(resp.status_code),
                url=str(resp.url),
                headers={str(k).lower(): str(v) for k, v in resp.headers.items()},
                text=resp.text,
                content=raw_bytes,
            )

        raise RuntimeError(f"no active HTTP backend: {self._active_backend!r}")
