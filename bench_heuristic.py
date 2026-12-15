"""bench_heuristic.py -- how many pushes does each heuristic actually save?

Same goal, same seeds, planner unchanged except the priority function:

    none    Dijkstra
    count   |G \\ s| (degenerates to 0/1 with one goal port)
    hadd    relaxed planning graph over the type lattice, w = 1 / 2.5 / greedy

    python bench_heuristic.py <packed.exe>
"""
import json
import sys
import time
from pathlib import Path

import planner_runtime as P
import tools_re
from typed_graph import PortSpec

GOAL = PortSpec(tools_re.JsonDoc, "family:executable")


def seeds_for(packed: Path) -> tuple[dict, str]:
    """Only the packed PE. Auto-seeding an ELF here (because pyelftools is now
    in the graph) hands rz_bin_info a free artifact and measures a different
    problem -- the unpack path stops being the only route."""
    seeds = {"seed:0": P.Sym("seed:0", PortSpec(tools_re.ArtifactPath, "pe"))}
    return seeds, ""


def main() -> None:
    packed = Path(sys.argv[1] if len(sys.argv) > 1 else "_packed.exe")
    seeds, _ = seeds_for(packed)
    policy = lambda tool, sym: not (  # noqa: E731
        sym.key == "seed:0" and tool in P.static_readers()
    )

    configs = [
        ("none", "none", 1.0),
        ("count", "count", 1.0),
        ("hadd w=1.0", "hadd", 1.0),
        ("hadd w=2.5", "hadd", 2.5),
        ("hadd greedy", "hadd", 1e9),
    ]
    rows = []
    for label, heuristic, weight in configs:
        stats: dict[str, int] = {}
        started = time.perf_counter()
        result = P.plan(GOAL, dict(seeds), policy, heuristic=heuristic, weight=weight, stats=stats)
        elapsed = time.perf_counter() - started
        rows.append(
            {
                "config": label,
                "plan": [s[0] for s in result[0]] if result else None,
                "cost": round(result[1], 2) if result else None,
                "pushes": stats.get("pushes"),
                "pops": stats.get("pops"),
                "exhausted": bool(stats.get("exhausted")),
                "ms": round(elapsed * 1000, 1),
            }
        )
    print(json.dumps(rows, indent=2, ensure_ascii=False))

    base = rows[0]["pushes"] or 1
    for row in rows:
        ratio = f"{row['pushes'] / base:.2f}x" if row["pushes"] is not None else "-"
        print(f"{row['config']:14s} pushes={row['pushes']:>6} pops={row['pops']:>6} "
              f"cost={row['cost']!s:>5} {row['ms']:>7}ms  vs-none={ratio}")


if __name__ == "__main__":
    main()
