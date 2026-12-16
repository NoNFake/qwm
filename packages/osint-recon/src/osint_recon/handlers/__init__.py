"""Plugin handler registry for multi-step OSINT probes requiring custom logic or CSRF flows."""

from collections.abc import Awaitable, Callable

from ..models import ProbeResult, SiteManifest
from ..transport import AsyncTransport

HandlerFn = Callable[[SiteManifest, str, dict[str, str], AsyncTransport], Awaitable[ProbeResult]]

_HANDLERS: dict[str, HandlerFn] = {}


def register_handler(name: str) -> Callable[[HandlerFn], HandlerFn]:
    """Decorator to register a custom probe handler by name."""

    def _wrap(fn: HandlerFn) -> HandlerFn:
        _HANDLERS[name] = fn
        return fn

    return _wrap


def get_handler(name: str) -> HandlerFn | None:
    """Return the registered handler callable by name, or None."""
    if not _HANDLERS:
        from . import builtin as _builtin  # noqa: F401
    return _HANDLERS.get(name)


def list_handlers() -> list[str]:
    """Return sorted registered handler names."""
    if not _HANDLERS:
        from . import builtin as _builtin  # noqa: F401
    return sorted(_HANDLERS)
