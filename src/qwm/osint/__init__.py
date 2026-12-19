"""OSINT profile package for qwm: Entity graph, Chain-of-Custody evidence, and OPSEC modes."""
from .evidence import save_evidence, verify_evidence
from .graph import DEFAULT_MAX_HOPS, OsintGraph, case_dir, case_slug, detect_noise, detect_target, normalize_handle

OPSEC_MODES = ("passive", "semi-passive", "active")
OPSEC_RANK = {"passive": 0, "semi-passive": 1, "active": 2}

__all__ = [
    "DEFAULT_MAX_HOPS",
    "OPSEC_MODES",
    "OPSEC_RANK",
    "OsintGraph",
    "case_dir",
    "case_slug",
    "detect_noise",
    "detect_target",
    "normalize_handle",
    "save_evidence",
    "verify_evidence",
]
