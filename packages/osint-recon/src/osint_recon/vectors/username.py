"""Username discovery vector with handle permutations and TaskGroup concurrency."""

import asyncio
import re
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from ..manifests import execute_manifest_probe, load_manifests
from ..models import ProbeResult, ProbeStatus, SiteManifest
from ..transport import AsyncTransport, TransportConfig

_CAMEL_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\b)|[A-Z]?[a-z]+|\d+|[^\W\d_]+", re.UNICODE)
_CYRILLIC_BASE = {
    "а": "a", "б": "b", "в": "v", "г": "h", "ґ": "g", "д": "d", "е": "e", "є": "ye",
    "ё": "yo", "ж": "zh", "з": "z", "и": "i", "і": "i", "ї": "yi", "й": "y", "к": "k",
    "л": "l", "м": "m", "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t",
    "у": "u", "ф": "f", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch",
    "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
}
_CYRILLIC_ALT = {"г": "g", "е": "ie", "є": "ie", "и": "y", "ї": "i", "й": "i", "ю": "iu", "я": "ia"}
_NAME_EQUIV: dict[str, tuple[str, ...]] = {
    "diana": ("diyana", "dyana"),
    "yurii": ("yuri", "yuriy"),
    "oleksandr": ("alex", "sasha", "aleksandr"),
    "serhii": ("sergey", "sergei"),
    "dmytro": ("dmitry", "dima"),
    "maksym": ("maxim", "max"),
    "mykyta": ("nikita",),
    "andrii": ("andrey", "andrew"),
    "denys": ("denis",),
    "mykhailo": ("mikhail", "michael"),
}


def _transliterate(text: str) -> list[str]:
    low = text.lower()
    if not any("а" <= ch <= "я" or ch in "ёєіїґ" for ch in low):
        return []
    primary = "".join(_CYRILLIC_BASE.get(ch, ch) for ch in low)
    alt = "".join(_CYRILLIC_ALT.get(ch, _CYRILLIC_BASE.get(ch, ch)) for ch in low)
    out: list[str] = []
    for item in (primary, alt):
        clean = re.sub(r"[^a-z0-9_.-]+", "", item)
        if clean and clean not in out:
            out.append(clean)
    return out


def _collapse_doubled_consonants(tok: str) -> str:
    return re.sub(r"([bcdfghjklmnpqrstvwxyz])\1+", r"\1", tok)


def generate_handle_variants(
    handle: str,
    *,
    max_variants: int = 20,
    depth: int = 1,
    deep: bool = False,
) -> list[str]:
    """Generate username permutations; conservative by default (deep=False) to prevent homonym noise."""
    stripped = handle.strip().lstrip("@")
    if not stripped:
        return []
    tokens: list[str] = []
    alts: list[list[str]] = []
    for part in re.split(r"[_\-.\s]+", stripped):
        if not part:
            continue
        tr = _transliterate(part)
        if tr:
            merged = list(tr)
            for eq in _NAME_EQUIV.get(tr[0], ()):
                if eq not in merged:
                    merged.append(eq)
            tokens.append(tr[0])
            alts.append(merged)
        else:
            for sub in _CAMEL_RE.findall(part) or [part]:
                low = sub.lower()
                tokens.append(low)
                alts.append([low, *_NAME_EQUIV.get(low, ())])

    tokens = [t for t in tokens if t] or [stripped.lower()]
    joined = "".join(tokens)
    has_cyr = any("а" <= ch <= "я" or ch in "ёєіїґ" for ch in stripped.lower())
    cands: list[str] = []
    if not has_cyr:
        cands.append(stripped.lower())
    if len(tokens) >= 2:
        for sep in ("_", ".", "-"):
            cands.append(sep.join(tokens))
        cands.append(f"_{'_'.join(tokens)}_")
        if deep:
            cands.append(joined)
            cands.append(f"{tokens[0]}_{tokens[-1][0]}")
            cands.append(f"{tokens[0]}{tokens[-1][0]}")
            for idx, forms in enumerate(alts):
                for f in forms[1:]:
                    swapped = list(tokens[: len(alts)])
                    if idx < len(swapped):
                        swapped[idx] = f
                        cands.append("_".join(swapped))
                        cands.append("".join(swapped))
            if len(tokens) == 2:
                cands.append(f"{tokens[1]}_{tokens[0]}")
                cands.append(f"{tokens[1]}{tokens[0]}")
                cands.append(f"{tokens[1]}.{tokens[0]}")
                cands.append(f"_{tokens[1]}_{tokens[0]}_")
            collapsed = [_collapse_doubled_consonants(t) for t in tokens]
            if collapsed != tokens:
                for orig_t, col_t in zip(tokens, collapsed, strict=False):
                    if col_t != orig_t and len(col_t) >= 3:
                        cands.append(col_t)
                cands.append("_".join(collapsed))
                cands.append("".join(collapsed))
                if len(collapsed) == 2:
                    cands.append(f"{collapsed[1]}_{collapsed[0]}")
                    cands.append(f"{collapsed[1]}{collapsed[0]}")
                    cands.append(f"{collapsed[1]}.{collapsed[0]}")
                    cands.append(f"_{collapsed[1]}_{collapsed[0]}_")
                    cands.append(f"_{collapsed[0]}_{collapsed[1]}_")
            if len(tokens[0]) >= 4:
                cands.append(tokens[0])
    else:
        cands.extend(alts[0][1:])
        col_single = _collapse_doubled_consonants(tokens[0])
        if col_single != tokens[0] and len(col_single) >= 3:
            cands.append(col_single)
        cands.append(f"_{joined}_")

    if deep and depth >= 1:
        for pre in ("its_", "the_", "real_"):
            cands.append(f"{pre}{joined}")
        for suf in ("_official", "dev", "01"):
            cands.append(f"{joined}{suf}")
    if deep and depth >= 2:
        for pre in ("the", "real", "official_"):
            cands.append(f"{pre}{joined}")
        for suf in ("_dev", "1", "xx"):
            cands.append(f"{joined}{suf}")

    out: list[str] = []
    seen: set[str] = set()
    for c in cands:
        clean = re.sub(r"[^a-z0-9_.-]", "", c).strip(".-")
        if len(clean.strip("_")) >= 2 and clean not in seen:
            seen.add(clean)
            out.append(clean)
            if len(out) >= max_variants:
                break
    return out


async def probe_username(
    username: str,
    manifest: SiteManifest,
    transport: AsyncTransport,
) -> ProbeResult:
    """Execute one declarative or handler username probe."""
    clean = username.strip().lstrip("@")
    if not clean:
        return ProbeResult(
            platform=manifest.platform,
            vector="username",
            selector=username,
            status=ProbeStatus.ERROR,
            error="empty username selector",
        )
    ctx = {
        "username": clean,
        "username_lower": clean.lower(),
        "username_quoted": quote(clean, safe=""),
    }
    return await execute_manifest_probe(manifest, clean, ctx, transport)


def _dedupe_probe_results(results: list[ProbeResult]) -> list[ProbeResult]:
    """Deduplicate hits on case-insensitive platforms by `(platform, canonical_url.lower().rstrip('/'))`."""
    deduped: list[ProbeResult] = []
    index_by_key: dict[tuple[str, str], int] = {}
    for res in results:
        canon_url = (res.url or "").strip().lower().rstrip("/")
        key = (res.platform.lower(), canon_url or f"sel:{res.selector.lower()}")
        if key not in index_by_key:
            index_by_key[key] = len(deduped)
            deduped.append(res)
            continue
        prev_idx = index_by_key[key]
        prev = deduped[prev_idx]
        if (res.status == ProbeStatus.FOUND and prev.status != ProbeStatus.FOUND) or (
            res.status == prev.status == ProbeStatus.FOUND and len(res.extracted) > len(prev.extracted)
        ):
            deduped[prev_idx] = res
    return deduped


async def scan_username(
    username: str,
    *,
    tier: Literal["core", "all"] = "core",
    platforms: list[str] | None = None,
    include_variants: bool = False,
    max_variants: int = 6,
    variant_depth: int = 1,
    manifest_path: Path | None = None,
    transport: AsyncTransport | None = None,
    config: TransportConfig | None = None,
    progress=None,
) -> list[ProbeResult]:
    """Scan a handle (and optional permutations) across declarative username manifests."""
    clean = username.strip().lstrip("@")
    if not clean:
        return []
    manifests = load_manifests("username", tier=tier, platforms=platforms, manifest_path=manifest_path)
    if not manifests:
        return []

    selectors = (
        generate_handle_variants(clean, max_variants=max_variants, depth=variant_depth)
        if include_variants
        else [clean]
    )
    if clean not in selectors:
        selectors = [clean, *selectors[: max(0, max_variants - 1)]]

    async def _run(active_transport: AsyncTransport) -> list[ProbeResult]:
        total = len(selectors) * len(manifests)
        results: list[ProbeResult | None] = [None] * total
        done = 0
        found = 0
        idx = 0

        async def _job(slot: int, sel: str, man: SiteManifest) -> None:
            nonlocal done, found
            res = await probe_username(sel, man, active_transport)
            results[slot] = res
            done += 1
            if res.status == ProbeStatus.FOUND:
                found += 1
            if progress is not None and (done % 5 == 0 or done == total or res.status == ProbeStatus.FOUND):
                pct = int(done * 12 / total) if total else 12
                bar = "#" * pct + "-" * (12 - pct)
                progress(f"[{bar}] {done}/{total} {sel} ({found} hits) · {man.platform}")

        async with asyncio.TaskGroup() as tg:
            for sel in selectors:
                for man in manifests:
                    tg.create_task(_job(idx, sel, man))
                    idx += 1
        return _dedupe_probe_results([r for r in results if r is not None])

    if transport is not None:
        return await _run(transport)
    async with AsyncTransport(config=config) as owned:
        return await _run(owned)
