"""Compatibility shim -> toolgraph_sec.routing.universal_artifact_router (Phase 1 move)."""
from __future__ import annotations

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from toolgraph_sec.routing import universal_artifact_router as _canonical  # noqa: E402, F401

sys.modules[__name__] = _canonical
