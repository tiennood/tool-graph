"""Repo/wheel root resolver for canonical toolgraph_sec modules."""
from __future__ import annotations

import os
from pathlib import Path


def _resolve_root() -> Path:
    here = Path(__file__).resolve()
    # repo layout: <root>/src/toolgraph_sec/core/_paths.py -> parents[3] is repo root
    for parent in here.parents:
        if (parent / "tool_manifest.json").is_file() or (parent / "latency_ledger.jsonl").is_file():
            return parent
    # wheel layout: <site-packages>/toolgraph_sec/core/_paths.py -> module dir sits at root
    pkg_dir = here.parents[2]
    if pkg_dir.name == "toolgraph_sec":
        return pkg_dir.parent
    return Path.cwd()


TOOLGRAPH_ROOT = _resolve_root()
DATA_ROOT = Path(os.environ.get("REWB_DATA_ROOT") or TOOLGRAPH_ROOT)
