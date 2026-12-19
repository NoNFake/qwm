"""Offline city geocoding, Haversine distance, and optional passive Nominatim fallback."""

from __future__ import annotations

import json
import math
import time
from typing import Any
from urllib.parse import quote
from urllib.request import Request, urlopen

_CITY_COORDS: dict[str, tuple[float, float]] = {
    "berlin": (52.5200, 13.4050),
    "warsaw": (52.2297, 21.0122),
    "warszawa": (52.2297, 21.0122),
    "kyiv": (50.4501, 30.5234),
    "kiev": (50.4501, 30.5234),
    "kharkiv": (49.9935, 36.2304),
    "kharkov": (49.9935, 36.2304),
    "lviv": (49.8397, 24.0297),
    "odesa": (46.4825, 30.7233),
    "odessa": (46.4825, 30.7233),
    "copenhagen": (55.6761, 12.5683),
    "københavn": (55.6761, 12.5683),
    "london": (51.5074, -0.1278),
    "paris": (48.8566, 2.3522),
    "amsterdam": (52.3676, 4.9041),
    "prague": (50.0755, 14.4378),
    "vienna": (48.2082, 16.3738),
    "munich": (48.1351, 11.5820),
    "krakow": (50.0647, 19.9450),
    "gdansk": (54.3520, 18.6466),
    "moscow": (55.7558, 37.6173),
    "tokyo": (35.6762, 139.6503),
    "seoul": (37.5665, 126.9780),
    "new york": (40.7128, -74.0060),
    "san francisco": (37.7749, -122.4194),
    "toronto": (43.6532, -79.3832),
    "istanbul": (41.0082, 28.9784),
    "dubai": (25.2048, 55.2708),
}

_LAST_NOMINATIM_CALL = 0.0


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute great-circle distance in kilometers between two WGS84 coordinates."""
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def _nominatim_get(url: str) -> Any:
    global _LAST_NOMINATIM_CALL
    now = time.monotonic()
    wait = 1.0 - (now - _LAST_NOMINATIM_CALL)
    if _LAST_NOMINATIM_CALL and wait > 0:
        time.sleep(wait)
    _LAST_NOMINATIM_CALL = time.monotonic()
    req = Request(url, headers={"User-Agent": "qwm-osint/0.3.5 (passive-research)"})
    with urlopen(req, timeout=8) as resp:  # noqa: S310 - fixed https://nominatim.openstreetmap.org URL
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def geocode_city(name: str, *, allow_network: bool = False) -> tuple[float, float] | None:
    """Resolve a city/location string to (lat, lon) via offline lookup (and optional Nominatim)."""
    low = (name or "").strip().lower()
    if not low:
        return None
    if low in _CITY_COORDS:
        return _CITY_COORDS[low]
    for city, coords in _CITY_COORDS.items():
        if city in low:
            return coords
    if not allow_network:
        return None
    try:
        rows = _nominatim_get(f"https://nominatim.openstreetmap.org/search?q={quote(name)}&format=json&limit=1")
        if rows and isinstance(rows, list):
            return float(rows[0]["lat"]), float(rows[0]["lon"])
    except Exception:  # noqa: BLE001 - optional passive geocoder
        return None
    return None


def reverse_geocode(lat: float, lon: float, *, allow_network: bool = False) -> str | None:
    """Resolve (lat, lon) to a city name via offline nearest-city match (and optional Nominatim)."""
    best_city: str | None = None
    best_dist = 80.0
    for city, (clat, clon) in _CITY_COORDS.items():
        d = haversine_km(lat, lon, clat, clon)
        if d < best_dist:
            best_dist = d
            best_city = city.title()
    if best_city or not allow_network:
        return best_city
    try:
        data = _nominatim_get(f"https://nominatim.openstreetmap.org/reverse?lat={lat}&lon={lon}&format=json")
        addr = data.get("address") or {}
        return str(addr.get("city") or addr.get("town") or addr.get("country") or "") or None
    except Exception:  # noqa: BLE001 - optional passive geocoder
        return None
