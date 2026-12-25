"""Central structured logger helper for qwm (controlled by QWM_LOG_LEVEL)."""
from __future__ import annotations

import logging
import os
import sys

_CONFIGURED = False


def get_logger(name: str = "qwm") -> logging.Logger:
    """Return a logger configured once from QWM_LOG_LEVEL (default WARNING)."""
    global _CONFIGURED
    logger = logging.getLogger(name)
    if not _CONFIGURED:
        level_name = os.getenv("QWM_LOG_LEVEL", "WARNING").strip().upper()
        level = getattr(logging, level_name, logging.WARNING)
        root = logging.getLogger("qwm")
        if not root.handlers:
            handler = logging.StreamHandler(sys.stderr)
            handler.setFormatter(
                logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
            )
            root.addHandler(handler)
        root.setLevel(level)
        root.propagate = False
        _CONFIGURED = True
    return logger
