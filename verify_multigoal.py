"""verify_multigoal.py -- Sequence[PortSpec] goals, and the h_add / h_max split.

Four numbers on one problem (packed.exe -> JSON info AND a text report):

  cost(none)        Dijkstra, the reference optimum
  cost(hadd)        must match it; h_add is inadmissible, so this is empirical
  h_max(start)      must be <= optimum (admissible lower bound -> certificate)
  h_add(start)      typically > optimum because the shared upx_unpack step is
                    paid once per goal. That is the double-counting, measured.

    python verify_multigoal.py <packed.exe>
"""
import json
import sys
from pathlib import Path

import planner_runtime as P
import tools_re
from typed_graph import PortSpec

GOALS = (
    PortSpec(tools_re.JsonDoc, "family:executable"),
    PortSpec(tools_re.TextDoc, "artifact"),
)


def seeds(extra: dict[str, PortSpec]) -> dict:
    out = {"seed:0": P.Sym("seed:0", PortSpec(tools_re.ArtifactPath, "pe"))}
    for key, port in extra.items():
        out[key] = P.Sym(key, port)
    return out


def main() -> None:
    _ = Path(sys.argv[1] if len(sys.argv) > 1 else "_packed.exe")
    # Only the packed PE: an auto-seeded ELF would let rz_bin_info skip upx and
    # the reference optimum would no longer exercise the shared step.
    extra: dict[str, PortSpec] = {}

    state = seeds(extra)
    policy = lambda tool, sym: not (  # noqa: E731
        sym.key == "seed:0" and tool in P.static_readers()
    )
    hcache: dict = {}
    h_add_start, h_max_start = P.rpg_heuristic(state, GOALS, hcache, policy)

    rows = {}
    for label, kwargs in (
        ("none", {"solver": "hypergraph", "max_depth": 4}),
        ("hadd", {"heuristic": "hadd", "max_depth": 3, "max_nodes": 5000}),
    ):
        stats: dict = {}
        result = P.plan(GOALS, dict(state), policy, stats=stats, **kwargs)
        rows[label] = {
            "plan": [step[0] for step in result[0]] if result else None,
            "cost": round(result[1], 2) if result else None,
            "exact_cost": result[1] if result else None,
            "pushes": stats.get("pushes") or 1,
            "pops": stats.get("pops") or 1,
        }

    optimum = rows["none"]["cost"]
    exact_optimum = rows["none"]["exact_cost"]
    report = {
        "goals": [str(g) for g in GOALS],
        "h_add_start": round(h_add_start, 2),
        "h_max_start": round(h_max_start, 2),
        "dijkstra": rows["none"],
        "hadd": rows["hadd"],
        "cost_matches_optimum": rows["hadd"]["cost"] == optimum,
        "h_max_is_admissible": exact_optimum is not None and h_max_start <= exact_optimum + 1e-9,
        "h_add_double_counts": exact_optimum is not None and h_add_start > exact_optimum,
        "push_reduction": round(rows["none"]["pushes"] / rows["hadd"]["pushes"], 1),
        "multi_goal_needs_two_tools": len(rows["hadd"]["plan"] or []) >= 2,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    ok = (
        report["cost_matches_optimum"]
        and report["h_max_is_admissible"]
        and report["multi_goal_needs_two_tools"]
    )
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
