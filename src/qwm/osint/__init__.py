"""OSINT profile package for qwm: Entity graph, Chain-of-Custody evidence, and OPSEC modes."""
from .evidence import save_evidence, verify_evidence
from .graph import DEFAULT_MAX_HOPS, OsintGraph, detect_noise

OPSEC_MODES = ("passive", "semi-passive", "active")
OPSEC_RANK = {"passive": 0, "semi-passive": 1, "active": 2}

__all__ = [
    "DEFAULT_MAX_HOPS",
    "OPSEC_MODES",
    "OPSEC_RANK",
    "OsintGraph",
    "detect_noise",
    "save_evidence",
    "verify_evidence",
]
