"""dag_dominator_tree.py -- Exact Cooper-Harvey-Kennedy Dominator, Post-Dominator & Dominance Frontier Analyzer.

Computes exact immediate dominators (`idom`), dominator trees, full dominator sets,
dominance frontiers, and mandatory choke-point tools over the live 126-tool DAG
(zero hand-tuned weights, zero hardcoded TOOL_P90 floats, zero PII):
  * `compute_dominators(nodes, edges, entry)` -> exact iterative Cooper-Harvey-Kennedy
    dominator algorithm in reverse postorder + linear dominance frontier computation.
  * `analyze_domain_dominators(*, domain="pe", sink="evaluate_verdict")` -> forward
    dominators from `domain:<domain>` and reverse post-dominators from `sink`,
    identifying exact mandatory choke points (1-vertex cuts agreeing with Menger).

    python dag_dominator_tree.py [--domain pe] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Iterable, Sequence
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "analyze_domain_dominators",
    "compute_dominators",
    "main",
]

SCHEMA_VERSION = "rewb.dag_dominators.v1"


def compute_dominators(
    nodes: Iterable[str],
    edges: Sequence[tuple[str, str]],
    entry: str,
) -> dict[str, Any]:
    """Compute exact Cooper-Harvey-Kennedy dominator tree & dominance frontiers from `entry`."""
    started = time.perf_counter()

    node_set: set[str] = {str(n) for n in nodes}
    node_set.add(entry)
    sorted_nodes = sorted(node_set)

    adj_set: dict[str, set[str]] = {n: set() for n in sorted_nodes}
    for raw_u, raw_v in edges:
        u, v = str(raw_u), str(raw_v)
        if u in node_set and v in node_set:
            adj_set[u].add(v)
    adj = {n: sorted(adj_set[n]) for n in sorted_nodes}

    # Iterative DFS from `entry` to compute deterministic reverse postorder (RPO).
    visited: set[str] = {entry}
    postorder: list[str] = []
    stack: list[tuple[str, int]] = [(entry, 0)]
    while stack:
        u, idx = stack[-1]
        nbrs = adj[u]
        if idx < len(nbrs):
            stack[-1] = (u, idx + 1)
            w = nbrs[idx]
            if w not in visited:
                visited.add(w)
                stack.append((w, 0))
        else:
            stack.pop()
            postorder.append(u)

    rpo = list(reversed(postorder))
    rpo_idx = {n: i for i, n in enumerate(rpo)}
    reachable_set = set(rpo)
    unreachable = sorted(node_set - reachable_set)

    preds: dict[str, list[str]] = {n: [] for n in rpo}
    for u in rpo:
        for v in adj[u]:
            if v in reachable_set:
                preds[v].append(u)

    # Cooper-Harvey-Kennedy iterative dominator algorithm.
    idom_work: dict[str, str] = {entry: entry}

    def _intersect(b1: str, b2: str) -> str:
        f1, f2 = b1, b2
        while f1 != f2:
            while rpo_idx[f1] > rpo_idx[f2]:
                f1 = idom_work[f1]
            while rpo_idx[f2] > rpo_idx[f1]:
                f2 = idom_work[f2]
        return f1

    changed = True
    while changed:
        changed = False
        for b in rpo[1:]:
            processed = [p for p in preds[b] if p in idom_work]
            if not processed:
                continue
            new_idom = processed[0]
            for p in processed[1:]:
                new_idom = _intersect(p, new_idom)
            if idom_work.get(b) != new_idom:
                idom_work[b] = new_idom
                changed = True

    idom: dict[str, str | None] = {entry: None}
    dom_tree: dict[str, list[str]] = {n: [] for n in sorted(reachable_set)}
    for n in sorted(reachable_set):
        if n == entry:
            continue
        parent = idom_work[n]
        idom[n] = parent
        dom_tree[parent].append(n)
    for children in dom_tree.values():
        children.sort()

    # Full dominator sets.
    dominators: dict[str, list[str]] = {}
    for n in sorted(reachable_set):
        chain: list[str] = []
        cur: str | None = n
        while cur is not None:
            chain.append(cur)
            cur = idom[cur]
        dominators[n] = sorted(chain)

    # Exact linear Dominance Frontiers (Cooper-Harvey-Kennedy).
    df_sets: dict[str, set[str]] = {n: set() for n in sorted(reachable_set)}
    for b in rpo:
        p_list = preds[b]
        if len(p_list) < 2:
            continue
        stop = idom[b]
        for p in p_list:
            runner: str | None = p
            while runner is not None and runner != stop:
                df_sets[runner].add(b)
                runner = idom[runner]

    dominance_frontiers = {n: sorted(df_sets[n]) for n in sorted(reachable_set)}

    return {
        "schema_version": SCHEMA_VERSION,
        "entry": entry,
        "reachable_count": len(rpo),
        "unreachable_count": len(unreachable),
        "unreachable_nodes": unreachable,
        "idom": idom,
        "dominator_tree": dom_tree,
        "dominators": dominators,
        "dominance_frontiers": dominance_frontiers,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def analyze_domain_dominators(
    *,
    domain: str = "pe",
    sink: str = "evaluate_verdict",
    include_slow: bool = True,
) -> dict[str, Any]:
    """Run forward dominators from `domain:<domain>` and reverse post-dominators from `sink`."""
    started = time.perf_counter()

    import cost_model  # noqa: PLC0415
    import dag_critical_path  # noqa: PLC0415
    import dag_dot_exporter  # noqa: PLC0415
    import planner_runtime as pr  # noqa: PLC0415
    import tools_re  # noqa: PLC0415
    from typed_graph import REG, PortSpec, is_subtype, parse_port  # noqa: PLC0415

    snap = dag_dot_exporter.build_dag_snapshot()
    priceable_tools = [
        row
        for row in (snap.get("tools") or [])
        if cost_model.measured_p90(str(row["id"])) is not None
        and (include_slow or row.get("tier") == "fast_static")
    ]
    priceable_ids = {str(row["id"]) for row in priceable_tools}
    filtered_snap = {**snap, "tools": priceable_tools}
    tool_edges = dag_critical_path._extract_tool_edges_from_snapshot(filtered_snap, pr.LAT, REG)  # noqa: SLF001

    virtual_source = f"domain:{domain}"
    seed_port = PortSpec(tools_re.ArtifactPath, domain)
    seed_edges: list[tuple[str, str]] = []
    for tid in sorted(priceable_ids):
        node = REG.nodes.get(tid)
        if node is None:
            continue
        for raw_in in node.ins:
            in_spec = parse_port(raw_in)
            if is_subtype(seed_port.py, in_spec.py) and (
                seed_port.dom == in_spec.dom or pr.LAT.is_subtype(seed_port.dom, in_spec.dom)
            ):
                seed_edges.append((virtual_source, tid))
                break

    all_nodes = sorted(priceable_ids | {virtual_source, sink})
    all_edges = seed_edges + tool_edges
    rev_edges = [(v, u) for u, v in all_edges]

    fwd = compute_dominators(all_nodes, all_edges, virtual_source)
    post = compute_dominators(all_nodes, rev_edges, sink)

    sink_reachable = sink in fwd["dominators"]
    mandatory_choke_points = (
        sorted(n for n in fwd["dominators"][sink] if n not in (virtual_source, sink))
        if sink_reachable
        else []
    )
    post_dom_of_source = (
        sorted(n for n in post["dominators"][virtual_source] if n not in (virtual_source, sink))
        if virtual_source in post["dominators"]
        else []
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "domain": domain,
        "source": virtual_source,
        "sink": sink,
        "include_slow": include_slow,
        "node_count": len(all_nodes),
        "edge_count": len(all_edges),
        "seed_entry_tools": len(seed_edges),
        "sink_reachable": sink_reachable,
        "mandatory_choke_points": mandatory_choke_points,
        "mandatory_choke_point_count": len(mandatory_choke_points),
        "source_post_dominators": post_dom_of_source,
        "forward": fwd,
        "post_dominators": post,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def _run_self_check() -> dict[str, Any]:
    import dag_min_cut_analyzer as dmc  # noqa: PLC0415

    # 1. Classic diamond graph
    d = compute_dominators(
        ["E", "A", "B", "J"],
        [("E", "A"), ("E", "B"), ("A", "J"), ("B", "J")],
        "E",
    )
    assert d["idom"] == {"E": None, "A": "E", "B": "E", "J": "E"}
    assert d["dominance_frontiers"]["A"] == ["J"]
    assert d["dominance_frontiers"]["B"] == ["J"]
    assert d["dominance_frontiers"]["E"] == []
    assert d["dominance_frontiers"]["J"] == []

    # 2. Classic loop with back-edge
    lp = compute_dominators(
        ["E", "H", "B", "X"],
        [("E", "H"), ("H", "B"), ("B", "H"), ("H", "X")],
        "E",
    )
    assert lp["idom"] == {"E": None, "H": "E", "B": "H", "X": "H"}
    assert lp["dominance_frontiers"]["B"] == ["H"]
    assert lp["dominance_frontiers"]["H"] == ["H"]

    # 3. Choke-point graph agrees with Menger 1-vertex cut
    cp_nodes = ["S", "A1", "A2", "M", "B1", "B2", "T"]
    cp_edges = [("S", "A1"), ("S", "A2"), ("A1", "M"), ("A2", "M"), ("M", "B1"), ("M", "B2"), ("B1", "T"), ("B2", "T")]
    cp_dom = compute_dominators(cp_nodes, cp_edges, "S")
    chokes = [n for n in cp_dom["dominators"]["T"] if n not in ("S", "T")]
    mc = dmc.analyze_dag_min_cut(cp_nodes, cp_edges, "S", "T")
    assert chokes == ["M"] and mc["min_vertex_cut"] == ["M"]

    # 4. Live PE & ELF DAG agreement with Menger vertex-connectivity
    pe = analyze_domain_dominators(domain="pe")
    elf = analyze_domain_dominators(domain="elf")
    pe_mc = dmc.analyze_domain_resilience(domain="pe")
    elf_mc = dmc.analyze_domain_resilience(domain="elf")
    assert pe["sink_reachable"] is True and elf["sink_reachable"] is True
    assert (len(pe["mandatory_choke_points"]) > 0) == (pe_mc["vertex_connectivity"] == 1)
    assert (len(elf["mandatory_choke_points"]) > 0) == (elf_mc["vertex_connectivity"] == 1)

    return {
        "schema_version": SCHEMA_VERSION,
        "self_check": "PASS",
        "diamond_ok": True,
        "loop_df_ok": True,
        "chokepoint_menger_agreement_ok": True,
        "live_pe_choke_points": pe["mandatory_choke_points"],
        "live_elf_choke_points": elf["mandatory_choke_points"],
        "live_pe_fwd_elapsed_ms": pe["forward"]["elapsed_ms"],
        "live_pe_post_elapsed_ms": pe["post_dominators"]["elapsed_ms"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dag_dominator_tree",
        description="Exact Cooper-Harvey-Kennedy Dominator, Post-Dominator & Dominance Frontier Analyzer.",
    )
    parser.add_argument("--domain", default="pe", help="Artifact domain to analyze (default: pe).")
    parser.add_argument("--sink", default="evaluate_verdict", help="Target sink tool (default: evaluate_verdict).")
    parser.add_argument("--compact", action="store_true", help="Omit full forward/post_dominators maps.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in CHK & live-DAG self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _run_self_check()
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    report = analyze_domain_dominators(domain=args.domain, sink=args.sink)
    if args.compact:
        report = {k: v for k, v in report.items() if k not in ("forward", "post_dominators")}
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
