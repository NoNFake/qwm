"""Deterministic Context & Relevance Gate to prevent homonym drift before pivoting."""

from __future__ import annotations

import re
from typing import Any

from .graph import OsintGraph

_CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
_NON_EURO_SCRIPT_RE = re.compile(r"[\u0600-\u06FF\u0900-\u097F\u3040-\u30FF\u4E00-\u9FFF\uAC00-\uD7AF]")
_CAP_WORDS_RE = re.compile(r"\b[A-Z\u0410-\u042F][a-z\u0430-\u044F]{2,}\b")
_GENERIC_BIO_MARKERS = (
    "no bio",
    "official account",
    "welcome to my profile",
    "sign in",
    "log in",
    "join us",
    "view profile",
)


def build_brief_context(graph: OsintGraph, *, brief: str = "") -> dict[str, Any]:
    """Extract expected names, locations, scripts, handles, phones, and emails from brief + charter."""
    charter = graph.get_charter()
    raw_brief = (brief or graph.get_meta("operator_brief", "")).strip()
    target = (graph.get_meta("target", "") or charter.get("object", "")).strip()
    combined = " ".join([target, raw_brief, charter.get("hypothesis", ""), charter.get("object", "")])

    handles = {
        m.lstrip("@").lower()
        for m in re.findall(r"(?<![\w.])@([A-Za-z0-9_.-]{3,39})", combined)
    }
    if target and " " not in target and "." not in target:
        handles.add(target.lstrip("@").lower())
    for m in re.findall(
        r"\b(?:instagram|threads|telegram|tg|x|twitter|tiktok|github|gitlab|vk)\s*:\s*@?([A-Za-z0-9_.-]{3,39})",
        raw_brief,
        flags=re.IGNORECASE,
    ):
        handles.add(m.lower())

    tokens = [
        t.lower()
        for t in re.findall(r"[A-Za-z\u0400-\u04FF]{3,}", f"{raw_brief} {charter.get('hypothesis', '')}")
        if t.lower()
        not in {
            "the", "and", "from", "with", "city", "location", "phone", "email", "instagram",
            "threads", "telegram", "tiktok", "github", "gitlab", "twitter", "brief", "target",
            "uses", "uses", "lives", "based", "verify", "single", "operator", "controls",
        }
    ]
    names = {t for t in tokens if len(t) >= 3}
    locations: set[str] = set()
    for m in re.findall(
        r"\b(?:city|location|loc|lives|from|based|город|локация|родом|живет)\s*[:=]\s*([A-Za-z\u0400-\u04FF ,./-]+)",
        raw_brief,
        flags=re.IGNORECASE,
    ):
        for part in re.split(r"[,;/]", m):
            clean = part.strip().lower()
            if len(clean) >= 3:
                locations.add(clean)

    scripts: set[str] = set()
    if _CYRILLIC_RE.search(combined):
        scripts.add("cyrillic")
    if re.search(r"[A-Za-z]", combined):
        scripts.add("latin")

    emails = {m.lower() for m in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}", combined)}
    phones = {re.sub(r"\D+", "", m) for m in re.findall(r"\+?\d[\d\s().-]{7,18}\d", combined)}

    return {
        "names": names,
        "locations": locations,
        "scripts": scripts,
        "handles": handles,
        "emails": emails,
        "phones": phones,
    }


def score_entity_relevance(
    attrs: dict[str, Any],
    brief_ctx: dict[str, Any],
    *,
    is_exact_seed_handle: bool = True,
) -> tuple[float, str]:
    """Deterministically score a candidate profile/entity against the active Case Charter + brief."""
    display_name = str(attrs.get("display_name") or attrs.get("name") or "").strip()
    display_clean = re.sub(
        r"\s*(?:[-|·•—]\s*(?:poe|instagram|threads|tiktok|x|twitter|reddit|youtube|github|bereal|telegram|vk)|on\s+(?:x|twitter|instagram|threads|tiktok|bereal))\s*$",
        "",
        display_name,
        flags=re.IGNORECASE,
    ).strip()
    bio = str(attrs.get("bio") or attrs.get("next_bio") or attrs.get("description") or "").strip()
    location = str(attrs.get("location") or attrs.get("past_location") or "").strip()
    outbound = " ".join(str(x) for x in (attrs.get("outbound_links") or attrs.get("bio_links") or []))
    hay = f"{display_clean} {bio} {location} {outbound}".lower()

    score = 0.0
    reasons: list[str] = []

    names = {n.lower() for n in (brief_ctx.get("names") or ())}
    locs = {loc.lower() for loc in (brief_ctx.get("locations") or ())}
    handles = {h.lower() for h in (brief_ctx.get("handles") or ())}
    scripts = {s.lower() for s in (brief_ctx.get("scripts") or ())}

    matched_loc = any(loc and loc in hay for loc in locs)
    matched_name = any(n and n in hay for n in names if len(n) >= 4)
    has_cross_link = any(h and h in outbound.lower() for h in handles if len(h) >= 4)

    if matched_loc or matched_name or has_cross_link:
        score += 0.40
        reasons.append("brief_match")

    if bio and "cyrillic" in scripts and _CYRILLIC_RE.search(bio):
        score += 0.25
        reasons.append("script_match:cyrillic")

    cap_words = _CAP_WORDS_RE.findall(display_clean)
    is_name_plus_initial = bool(re.match(r"^[A-Z\u0410-\u042F][a-z\u0430-\u044F]{2,}\s+[A-Z\u0410-\u042F]\.?$", display_clean))
    handle_stems = {tok for h in handles for tok in re.split(r"[_.\-]+", h) if len(tok) >= 3}
    matches_handle_stem = any(w.lower() in handle_stems for w in cap_words)
    if (len(cap_words) >= 2 or is_name_plus_initial) and not matched_name and not matches_handle_stem and not matched_loc and not has_cross_link:
        if not any(w.lower() in names for w in cap_words):
            score -= 0.45 if is_exact_seed_handle else 0.50
            reasons.append("name_mismatch" if is_exact_seed_handle else "mutated_name_collision")

    if (
        ("latin" in scripts or "cyrillic" in scripts)
        and _NON_EURO_SCRIPT_RE.search(f"{display_name} {bio} {location}")
        and not _CYRILLIC_RE.search(f"{display_name} {bio} {location}")
        and not has_cross_link
    ):
        score -= 0.40
        reasons.append("contradicting_script")

    bio_low = bio.lower()
    if bio_low and any(m in bio_low for m in _GENERIC_BIO_MARKERS) and not (matched_loc or matched_name or has_cross_link):
        score -= 0.30
        reasons.append("generic_boilerplate")

    return round(score, 2), ",".join(reasons) or "neutral"


def apply_relevance_gate(graph: OsintGraph, *, brief: str = "") -> dict[str, int]:
    """Evaluate all non-noise profile entities in `graph.db` and quarantine score < 0.0 as homonyms."""
    brief_ctx = build_brief_context(graph, brief=brief)
    seed_handles = brief_ctx["handles"]
    ents = graph.list_entities(limit=2000)
    quarantined = 0
    passed = 0
    for ent in ents:
        if ent["kind"] != "profile" or ent.get("noise_reason"):
            continue
        val_low = str(ent.get("value") or "").lower()
        hdl = val_low.split(":", 1)[-1].lstrip("@")
        is_exact = hdl in seed_handles if seed_handles else True
        sc, reason = score_entity_relevance(ent.get("attrs") or {}, brief_ctx, is_exact_seed_handle=is_exact)
        if sc < 0.0:
            attrs = dict(ent.get("attrs") or {})
            attrs["gate_score"] = sc
            attrs["gate_reason"] = reason
            graph.conn.execute(
                "UPDATE entities SET noise_reason='homonym', attrs_json=? WHERE id=?",
                (__import__("json").dumps(attrs, ensure_ascii=False), int(ent["id"])),
            )
            quarantined += 1
        else:
            passed += 1
    if quarantined:
        graph.conn.commit()
    return {"passed": passed, "quarantined": quarantined}
