"""verify_truncation.py -- the caps must not fire on the standard workloads.

This is a regression alarm for graph growth. Right now MAX_BINDINGS=32 has 4x
headroom and RPG_CANDIDATES=4 never drops a winner; both facts are only true for
THIS graph. Add a tool that competes for the same artifact type and the caps can
start silently changing the plan -- this test fails the moment that happens.

Symbolic only: no fixtures, no execution, milliseconds.

    python verify_truncation.py
"""

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_root = _tg_Path(__file__).resolve().parents[1]
for _tg_p in (_tg_root / "src", _tg_root):
    if _tg_p.is_dir() and str(_tg_p) not in _tg_sys.path:
        _tg_sys.path.insert(0, str(_tg_p))
__import__("toolgraph_sec")

import json

import consumers  # noqa: F401 -- registers the vertical nodes
import planner_runtime as P
import tools_re
from models import FindingsDoc, HashDoc, ImportsDoc, InfoDoc, SectionsDoc
from typed_graph import PortSpec

WORKLOADS = {
    "pe_5": (
        PortSpec(InfoDoc, "family:executable"),
        PortSpec(ImportsDoc, "pe:imports"),
        PortSpec(SectionsDoc, "pe:sections"),
        PortSpec(HashDoc, "any"),
        PortSpec(FindingsDoc, "artifact"),
    ),
    "elf_3": (
        PortSpec(SectionsDoc, "elf:sections"),
        PortSpec(HashDoc, "any"),
        PortSpec(FindingsDoc, "artifact"),
    ),
}


def run_workload(name: str, goals) -> dict:
    seed = {"s": P.Sym("s", PortSpec(tools_re.ArtifactPath, "elf" if name.startswith("elf") else "pe"))}
    P.TRUNCATIONS.update(bindings=0, rpg=0)
    P._RPG_WARNED.clear()
    stats: dict = {}
    found = P.plan(goals, dict(seed), lambda _t, _s: True, heuristic="hadd",
                   max_depth=8, stats=stats)
    return {
        "workload": name,
        "found": found is not None,
        "cost": round(found[1], 2) if found else None,
        "pushes": stats.get("pushes"),
        "caps": {"max_bindings": P.MAX_BINDINGS, "rpg_candidates": P.RPG_CANDIDATES},
        "truncated_bindings": P.TRUNCATIONS["bindings"],
        "truncated_rpg": P.TRUNCATIONS["rpg"],
    }


def main() -> None:
    rows = [run_workload(name, goals) for name, goals in WORKLOADS.items()]
    print(json.dumps(rows, indent=2, ensure_ascii=False))
    quiet = all(row["truncated_bindings"] == 0 and row["truncated_rpg"] == 0 for row in rows)
    solved = all(row["found"] for row in rows)
    print(f"\ntruncation_quiet={quiet} all_solved={solved}")
    print("PASS=True" if quiet and solved else "PASS=False")


if __name__ == "__main__":
    main()
