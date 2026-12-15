"""verify_map_elites.py -- the plan-shape search is deterministic and weight-free.

There is no training and no random mutation, so every claim here is checkable
exactly instead of statistically:
  * the genome list is enumerated in a fixed order (same list every process);
  * the A* weight pole is DERIVED from the price table, not picked;
  * an elite is replaced only by a Pareto-dominant candidate;
  * two sweeps produce byte-identical archives;
  * save/load round-trips.

    python verify_map_elites.py [<sample.exe>]
"""
import json
import math
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import map_elites as M
import planner_runtime  # noqa: F401 -- registers nodes, prices become final
import router
import tools_re


def case_weight_is_derived() -> dict:
    """w = ceil(S/m) must guarantee w*h >= g for any state.

    g <= S (a plan cannot cost more than every tool together), h >= m (h is a
    sum of at least one price), so w >= S/m is exactly the greedy pole. No
    multiplier in the code -- if the prices change, the pole moves with them.
    """
    prices = [price for price in tools_re.TOOL_COST.values() if price > 0]
    total, cheapest = sum(prices), min(prices)
    weight = M.WEIGHTS[1]
    return {
        "weights": list(M.WEIGHTS),
        "weight_ge_ratio": weight >= total / cheapest,
        "weight_is_ceil": weight == float(math.ceil(total / cheapest)),
        "first_pole_admissible": M.WEIGHTS[0] == 1.0,
    }


def case_genomes_fixed_order() -> dict:
    first = [g for g in M.base_genomes()]
    second = [g for g in M.base_genomes()]
    depths = sorted({genome.max_depth for genome in first})
    return {
        "count": len(first),
        "identical": first == second,
        "depths": depths,
        # Every depth the search accepts, plus the cap probe: a range, not a pick.
        "covers_legal_depths": depths == list(
            range(1, M.SETTINGS.planner.max_depth + 2)),
        "weights_used": sorted({genome.weight for genome in first}),
    }


def case_dominance() -> dict:
    cell = ("lat0", "vram0", "div1")
    fast_long = M.Candidate({}, cell, ["a", "b"], cost=2.0, p90=0.10)
    slow_short = M.Candidate({}, cell, ["a"], cost=1.0, p90=1.00)
    slower_long = M.Candidate({}, cell, ["a", "b", "c"], cost=3.0, p90=2.00)
    archive = M.Archive()
    kept = [archive.insert(c) for c in (slow_short, fast_long, slower_long)]
    return {
        "kept": kept,
        # Neither axis is uniformly worse -> both stay on the front.
        "pareto_pair": len(archive.cells[cell]) == 2,
        "dominated_rejected": kept == [True, True, False],
        "best_is_fastest": archive.best() is fast_long,
    }


def case_save_load() -> dict:
    cell = ("lat0", "vram0", "div1")
    archive = M.Archive()
    archive.insert(M.Candidate({"weight": 1.0}, cell, ["a"], cost=1.0, p90=0.1))
    with tempfile.TemporaryDirectory() as folder:
        written = archive.save(Path(folder))
        loaded = M.Archive.load(Path(folder))
        rows = loaded.table()
    return {
        "files": len(written),
        "roundtrip_rows": len(rows),
        "roundtrip_steps": rows[0]["steps"] if rows else None,
    }


def case_two_sweeps_identical(sample: Path) -> dict:
    # strings spans two latency decades (mmap_fast_strings ~30ms lat-2 vs
    # gnu_strings/rz_bin_strings ~250ms lat-1), exercising multi-cell fronts.
    goals = (router.TARGETS["strings"],)
    budget = 1e9  # no clock in the ordering: a deadline would make this random
    first = M.sweep(str(sample), "pe", goals, time_budget_s=budget)
    second = M.sweep(str(sample), "pe", goals, time_budget_s=budget)
    table_a, table_b = first.table(), second.table()
    return {
        "sample": str(sample),
        "cells": len(first.cells),
        "elites": sum(len(front) for front in first.cells.values()),
        "evaluated": first.evaluated,
        "identical": table_a == table_b,
        "multi_cell": len(first.cells) >= 2,
        "table": table_a[:4],
    }


def main() -> None:
    sample = Path(sys.argv[1] if len(sys.argv) > 1 else "_packed.exe")
    checks = {
        "weight": case_weight_is_derived(),
        "genomes": case_genomes_fixed_order(),
        "dominance": case_dominance(),
        "save_load": case_save_load(),
    }
    if sample.is_file():
        checks["sweeps"] = case_two_sweeps_identical(sample)
    else:
        checks["sweeps"] = {"skipped": f"no sample at {sample}"}
    print(json.dumps(checks, indent=2, ensure_ascii=False))
    sweeps = checks["sweeps"]
    ok = (
        checks["weight"]["weight_ge_ratio"]
        and checks["weight"]["first_pole_admissible"]
        and checks["genomes"]["identical"]
        and checks["genomes"]["covers_legal_depths"]
        and checks["dominance"]["pareto_pair"]
        and checks["dominance"]["dominated_rejected"]
        and checks["dominance"]["best_is_fastest"]
        and checks["save_load"]["roundtrip_rows"] == 1
        # A skipped sweep cannot fail the suite, but a run that produced one cell
        # has no archive to speak of.
        and (sweeps.get("skipped") is not None
             or (sweeps["identical"] and sweeps["multi_cell"]))
    )
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
