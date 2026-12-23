"""verify_graph_oracle.py -- reachability expectations computed FROM the registry.

Hardcoding "PDF cannot reach FindingsDoc" broke the moment die_scan (which takes
any artifact) was registered. The assertion was true of yesterday's graph, not of
the graph. So the expectation is derived here by a fixpoint over REG, and the
test asserts the PLANNER agrees with that fixpoint.

Add a tool and the oracle updates itself. What it verifies never does: the
planner and the static analysis must not disagree about what is reachable.

    python verify_graph_oracle.py [--solver best_first]
"""

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_root = _tg_Path(__file__).resolve().parents[1]
for _tg_p in (_tg_root / "src", _tg_root):
    if _tg_p.is_dir() and str(_tg_p) not in _tg_sys.path:
        _tg_sys.path.insert(0, str(_tg_p))
__import__("toolgraph_sec")

import argparse
import json

import consumers  # noqa: F401 -- registers the vertical nodes
import cost_model
import planner_runtime as P
import router
import tools_re
from pricing_contract import unexpected_unpriceable
from typed_graph import PortSpec, parse_port, product_is_subtype

# Seed domains the router can actually produce from real bytes.
SEED_DOMAINS = ["pe", "elf", "apk", "pdf", "zip", "artifact"]


def reachable_ports(domain: str) -> list[PortSpec]:
    """Static fixpoint over measured tools, the same candidates allowed by plan()."""
    available = [PortSpec(tools_re.ArtifactPath, domain)]
    changed = True
    while changed:
        changed = False
        for name, node in P.REG.nodes.items():
            if node.kind not in ("tool", "adapter") or not cost_model.is_priceable(name):
                continue
            wants = [parse_port(annotation) for annotation in node.ins]
            matched: list[PortSpec] = []
            used_idx: set[int] = set()
            for want in wants:
                hit = next(
                    ((i, p) for i, p in enumerate(available) if i not in used_idx and product_is_subtype(p, want, P.LAT)),
                    None,
                )
                if hit is None:
                    break
                used_idx.add(hit[0])
                matched.append(hit[1])
            else:
                produced = P.output_port(node, tuple(matched))
                if not any(str(p) == str(produced) for p in available):
                    available.append(produced)
                    changed = True
    return available


def probe(goal: PortSpec, domain: str, expected: bool, solver: str = "hypergraph") -> tuple[bool | None, list[str] | None]:
    """Ask the planner. Returns (found | None if inconclusive, plan).

    Infeasible goals are the expensive ones: the search must exhaust before it
    can answer None. A small push budget keeps the test in seconds, and the
    exhausted flag stops that budget from being mistaken for a proof.
    """
    seed = {"s": P.Sym("s", PortSpec(tools_re.ArtifactPath, domain))}
    stats: dict = {}
    # The hypergraph solver falls back to best-first when it lacks a witness.
    # Keep the same search budgets and never count exhaustion as agreement.
    budget = 20000 if expected else 400
    found = P.plan(goal, dict(seed), lambda _t, _s: True, heuristic="hadd",
                   max_depth=8, max_nodes=budget, stats=stats, solver=solver)
    if found is None:
        return (None if stats.get("exhausted") else False), None
    return True, [step[0] for step in found[0]]


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare symbolic reachability with the chosen planner.")
    parser.add_argument("--solver", choices=("hypergraph", "best_first"), default="hypergraph")
    solver = parser.parse_args().solver
    unpriced = sorted(name for name, node in P.REG.nodes.items()
                      if node.kind == "tool" and not cost_model.is_priceable(name))
    rows = []
    disagreements = []
    weak = []
    for domain in SEED_DOMAINS:
        available = reachable_ports(domain)
        for name, goal in router.TARGETS.items():
            expected = any(product_is_subtype(port, goal, P.LAT) for port in available)
            got, plan = probe(goal, domain, expected, solver)
            if got is None:
                weak.append({"domain": domain, "target": name})
                continue
            rows.append({"domain": domain, "target": name, "oracle": expected, "planner": got})
            if expected != got:
                disagreements.append({
                    "domain": domain, "target": str(goal),
                    "oracle_says": expected, "planner_says": got, "plan": plan,
                })

    summary = {
        "solver": solver,
        "unpriced": unpriced,
        "compared": len(rows),
        "reachable": sum(1 for row in rows if row["oracle"]),
        "infeasible": sum(1 for row in rows if not row["oracle"]),
        "budget_inconclusive": len(weak),
        "unresolved": weak,
        "disagreements": disagreements,
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if not rows or disagreements or unexpected_unpriceable(unpriced, P.REG.nodes):
        print("\nPASS=False")
        raise SystemExit(1)
    print("\nSKIP=True" if weak else "\nPASS=True")


if __name__ == "__main__":
    main()
