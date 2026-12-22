"""Compatibility shim -> toolgraph_sec.primitives.primitive_recursive_unpacker (packaged layout)."""
from __future__ import annotations

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

if __name__ == "__main__":
    import runpy

    runpy.run_module("toolgraph_sec.primitives.primitive_recursive_unpacker", run_name="__main__", alter_sys=True)
else:
    from toolgraph_sec.primitives import primitive_recursive_unpacker as _canonical

    sys.modules[__name__] = _canonical
