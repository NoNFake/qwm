"""Shared OSINT noise, route, avatar, email, and pivot-URL filters (single source of truth)."""

from urllib.parse import urlsplit

RESERVED_ROUTE_HANDLES = frozenset(
    {
        "share", "intent", "home", "explore", "search", "login", "signup", "register", "watch",
        "reel", "reels", "stories", "status", "privacy", "terms", "tos", "help", "support", "about",
        "blog", "market", "marketplace", "workshop", "discussions", "habr_eng", "tagged",
        "followers", "following", "channel", "media", "replies", "embed", "popular",
        "joinchat", "addstickers", "proxy", "iv", "static", "cdn",
    }
)

PLACEHOLDER_AVATAR_TOKENS = (
    "logo", "slogan", "og-default", "og_", "og_image", "meta-image", "banner",
    "share-explore", "favicon", "default_profile", "t_logo",
    "telegram.jpg", "default_avatar", "default-avatar", "default_open_graph",
    "placeholder", "no_avatar",
)

CORP_NOISE_EMAIL_DOMAINS = frozenset(
    {
        "duckduckgo.com", "startpage.com", "bing.com", "microsoft.com", "google.com",
        "reddit.com", "instagram.com", "threads.net", "tiktok.com", "x.com",
        "twitter.com", "vk.com", "telegram.org",
    }
)

ROLE_EMAIL_LOCAL_PREFIXES = frozenset(
    {
        "academyonline", "info", "support", "noreply", "no-reply", "admin",
        "contact", "help", "press", "sales", "privacy", "legal", "security", "abuse",
    }
)

SOCIAL_OR_BIO_HOSTS = frozenset(
    {
        "instagram.com", "threads.net", "threads.com", "t.me", "x.com", "twitter.com",
        "tiktok.com", "linktr.ee", "taplink.cc", "beacons.ai", "carrd.co", "dot.cards",
        "about.me", "bio.link", "telegra.ph", "github.com", "gitlab.com", "vk.com", "youtube.com",
    }
)

BIO_AGGREGATOR_HOSTS = frozenset(
    {
        "dot.cards", "linktr.ee", "taplink.cc", "beacons.ai", "carrd.co",
        "telegra.ph", "about.me", "bio.link",
    }
)

STATIC_ASSET_EXTS = (
    ".png", ".jpg", ".jpeg", ".webp", ".svg", ".gif", ".ico",
    ".js", ".css", ".woff", ".woff2", ".ttf", ".xml",
)

CDN_HOST_PREFIXES = ("cdn.", "static.", "assets.", "fonts.", "media.")
SKIP_INFRA_HOSTS = frozenset({"schema.org", "w3.org", "creativecommons.org"})


def is_placeholder_avatar(url: str) -> bool:
    low = (url or "").lower()
    return any(tok in low for tok in PLACEHOLDER_AVATAR_TOKENS)


def is_junk_url(url: str) -> bool:
    """Reject template URIs ({...}), whitespace, static assets, and CDN/schema hosts."""
    u = (url or "").strip()
    if not u.startswith(("http://", "https://")):
        return True
    if "{" in u or "}" in u or any(ch.isspace() for ch in u):
        return True
    parts = urlsplit(u)
    host = (parts.hostname or "").lower().removeprefix("www.")
    if not host or host in SKIP_INFRA_HOSTS or host.startswith(CDN_HOST_PREFIXES):
        return True
    path_low = (parts.path or "").lower()
    return any(path_low.endswith(ext) for ext in STATIC_ASSET_EXTS)


def is_valid_pivot_url(url: str) -> bool:
    """Return True only for non-junk URLs pointing to known social or bio-aggregator hosts."""
    if is_junk_url(url):
        return False
    parts = urlsplit(url.strip())
    host = (parts.hostname or "").lower().removeprefix("www.")
    return any(host == dom or host.endswith(f".{dom}") for dom in SOCIAL_OR_BIO_HOSTS)


_TEMPLATE_BIO_MARKERS = (
    "dot.profile",
    "start networking in seconds",
    "minecraft server history",
    "rainbow six siege stats",
    "poe - fast, helpful ai chat",
)
_TEMPLATE_BIO_RE = (
    r"check out .* on bereal",
    r"sign in to your .* account",
)


def is_template_bio(text: str) -> bool:
    """Return True if a profile bio/description matches known aggregator/template boilerplate."""
    import re as _re

    low = (text or "").strip().lower()
    if not low:
        return False
    if any(m in low for m in _TEMPLATE_BIO_MARKERS):
        return True
    return any(_re.search(pat, low) for pat in _TEMPLATE_BIO_RE)
