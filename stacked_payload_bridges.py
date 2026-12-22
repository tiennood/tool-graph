"""Compatibility shim -> toolgraph_sec.fusion.stacked_payload_bridges (packaged layout)."""
from __future__ import annotations

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

if __name__ == "__main__":
    import runpy

    runpy.run_module("toolgraph_sec.fusion.stacked_payload_bridges", run_name="__main__", alter_sys=True)
else:
    from toolgraph_sec.fusion import stacked_payload_bridges as _canonical

    sys.modules[__name__] = _canonical
