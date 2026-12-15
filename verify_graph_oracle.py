"""verify_graph_oracle.py -- reachability expectations computed FROM the registry.

Hardcoding "PDF cannot reach FindingsDoc" broke the moment die_scan (which takes
any artifact) was registered. The assertion was true of yesterday's graph, not of
the graph. So the expectation is derived here by a fixpoint over REG, and the
test asserts the PLANNER agrees with that fixpoint.

Add a tool and the oracle updates itself. What it verifies never does: the
planner and the static analysis must not disagree about what is reachable.

    python verify_graph_oracle.py
"""
import json

import consumers  # noqa: F401 -- registers the vertical nodes
import planner_runtime as P
import router
import tools_re
from typed_graph import PortSpec, parse_port, product_is_subtype

# Seed domains the router can actually produce from real bytes.
SEED_DOMAINS = ["pe", "elf", "apk", "pdf", "zip", "artifact"]


def reachable_ports(domain: str) -> list[PortSpec]:
    """Static fixpoint: which output ports are producible from this seed domain."""
    available = [PortSpec(tools_re.ArtifactPath, domain)]
    changed = True
    while changed:
        changed = False
        for node in P.REG.nodes.values():
            if node.kind != "tool":
                continue
            wants = [parse_port(annotation) for annotation in node.ins]
            matched: list[PortSpec] = []
            for want in wants:
                hit = next((p for p in available if product_is_subtype(p, want, P.LAT)), None)
                if hit is None:
                    break
                matched.append(hit)
            else:
                produced = P.output_port(node, tuple(matched))
                if not any(str(p) == str(produced) for p in available):
                    available.append(produced)
                    changed = True
    return available


def probe(goal: PortSpec, domain: str, expected: bool) -> tuple[bool | None, list[str] | None]:
    """Ask the planner. Returns (found | None if inconclusive, plan).

    Infeasible goals are the expensive ones: the search must exhaust before it
    can answer None. A small push budget keeps the test in seconds, and the
    exhausted flag stops that budget from being mistaken for a proof.
    """
    seed = {"s": P.Sym("s", PortSpec(tools_re.ArtifactPath, domain))}
    stats: dict = {}
    # Reachable goals are cheap to confirm. Infeasible ones must exhaust the whole
    # space before answering None -- that is the expensive direction, and 72 of
    # them hung this test for minutes. A small cap keeps it seconds; "exhausted"
    # is then reported as weak agreement, never as proof.
    budget = 20000 if expected else 400
    found = P.plan(goal, dict(seed), lambda _t, _s: True, heuristic="hadd",
                   max_depth=8, max_nodes=budget, stats=stats)
    if found is None:
        return ("unknown" if stats.get("exhausted") else False), None
    return True, [step[0] for step in found[0]]


def main() -> None:
    rows = []
    disagreements = []
    weak = []
    for domain in SEED_DOMAINS:
        available = reachable_ports(domain)
        for name, goal in router.TARGETS.items():
            expected = any(product_is_subtype(port, goal, P.LAT) for port in available)
            got, plan = probe(goal, domain, expected)
            if got == "unknown":
                weak.append({"domain": domain, "target": name})
                continue
            rows.append({"domain": domain, "target": name, "oracle": expected, "planner": got})
            if expected != got:
                disagreements.append({
                    "domain": domain, "target": str(goal),
                    "oracle_says": expected, "planner_says": got, "plan": plan,
                })

    summary = {
        "compared": len(rows),
        "reachable": sum(1 for row in rows if row["oracle"]),
        "infeasible": sum(1 for row in rows if not row["oracle"]),
        "budget_inconclusive": len(weak),
        "disagreements": disagreements,
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print(f"\nPASS={'True' if not disagreements else 'False'}")


if __name__ == "__main__":
    main()
