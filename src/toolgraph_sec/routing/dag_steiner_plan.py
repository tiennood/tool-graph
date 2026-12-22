"""dag_steiner_plan.py -- Exact Dreyfus-Wagner Directed Steiner Subgraph / Multi-Target Shared-Prefix Optimizer.

Computes minimum-cost multi-target analysis plans over the live 126-tool DAG using ONLY
empirical `cost_model.derive_cost(p90) = log2(1 + p90)` node costs (zero hand-tuned weights,
zero hardcoded TOOL_P90 floats, zero PII):
  * `solve_directed_steiner(nodes, edges, weights, source, terminals)` -> exact Dreyfus-Wagner
    DP (`O(3^k * V + 2^k * (E + V log V))`) for `k = |terminals| <= 8` (global arborescence
    optimum!), with exact Dijkstra shortest-path union fallback for `k > 8`.
  * Reports exact `steiner_nodes`, `steiner_edges`, `steiner_cost`, `independent_cost`,
    `shared_nodes`, and `cost_savings_pct`.
  * `plan_domain_steiner(*, domain="pe", terminals=None)` -> runs over the live 126-tool DAG.

    python dag_steiner_plan.py [--domain pe] [--terminals t1,t2,...] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import heapq
import json
import math
import sys
import time
from collections import deque
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "plan_domain_steiner",
    "solve_directed_steiner",
    "main",
]

SCHEMA_VERSION = "rewb.steiner_plan.v1"
_MAX_EXACT_TERMINALS = 8
_EPS = 1e-12


def _dijkstra_shortest_path(
    adj: dict[str, list[str]],
    node_w: dict[str, float],
    source: str,
    target: str,
) -> tuple[float, list[str]] | None:
    """Exact node-weighted shortest path from `source` to `target`."""
    if source == target:
        return node_w[source], [source]
    dist: dict[str, float] = {source: node_w[source]}
    parent: dict[str, str | None] = {source: None}
    pq: list[tuple[float, str]] = [(node_w[source], source)]
    while pq:
        d_u, u = heapq.heappop(pq)
        if d_u > dist.get(u, float("inf")) + _EPS:
            continue
        if u == target:
            path: list[str] = []
            cur: str | None = target
            while cur is not None:
                path.append(cur)
                cur = parent[cur]
            path.reverse()
            return d_u, path
        for v in adj.get(u, ()):
            alt = d_u + node_w[v]
            if alt < dist.get(v, float("inf")) - _EPS:
                dist[v] = alt
                parent[v] = u
                heapq.heappush(pq, (alt, v))
    return None


def _shared_nodes_in_subgraph(
    sub_edges: list[tuple[str, str]],
    sub_nodes: set[str],
    source: str,
    terminals: list[str],
) -> list[str]:
    """Nodes (excluding `source`) from which >= 2 distinct terminals are reachable in subgraph."""
    sub_adj: dict[str, list[str]] = {n: [] for n in sub_nodes}
    for u, v in sub_edges:
        if u in sub_adj and v in sub_adj:
            sub_adj[u].append(v)

    term_set = set(terminals)
    shared: list[str] = []
    for n in sorted(sub_nodes):
        if n == source:
            continue
        seen: set[str] = {n}
        q: deque[str] = deque([n])
        reached_terms = 0
        while q:
            u = q.popleft()
            if u in term_set:
                reached_terms += 1
                if reached_terms >= 2:
                    shared.append(n)
                    break
            for w in sub_adj[u]:
                if w not in seen:
                    seen.add(w)
                    q.append(w)
    return shared


def solve_directed_steiner(
    nodes: Iterable[str],
    edges: Sequence[tuple[str, str]],
    weights: Mapping[str, float],
    source: str,
    terminals: Sequence[str],
) -> dict[str, Any]:
    """Solve minimum-cost node-weighted Directed Steiner Subgraph from `source` to `terminals`."""
    started = time.perf_counter()

    node_set: set[str] = {str(n) for n in nodes}
    node_set.add(source)
    term_list = list(dict.fromkeys(str(t) for t in terminals))
    for t in term_list:
        node_set.add(t)
    sorted_nodes = sorted(node_set)
    idx_of = {name: i for i, name in enumerate(sorted_nodes)}
    n = len(sorted_nodes)

    node_w: dict[str, float] = {}
    for name in sorted_nodes:
        raw = weights.get(name, 0.0 if name == source else None)
        if raw is None:
            raise KeyError(f"missing weight for node {name!r}")
        val = float(raw)
        if not math.isfinite(val) or val < 0.0:
            raise ValueError(f"weight for {name!r} must be finite and >= 0, got {raw!r}")
        node_w[name] = val

    adj_set: dict[str, set[str]] = {u: set() for u in sorted_nodes}
    rev_adj_idx: list[list[int]] = [[] for _ in range(n)]
    for raw_u, raw_v in edges:
        u, v = str(raw_u), str(raw_v)
        if u != v and u in node_set and v in node_set and v not in adj_set[u]:
            adj_set[u].add(v)
            rev_adj_idx[idx_of[v]].append(idx_of[u])
    adj = {u: sorted(adj_set[u]) for u in sorted_nodes}
    for nbrs in rev_adj_idx:
        nbrs.sort()

    # Compute exact independent shortest paths for each terminal.
    indep_paths: dict[str, list[str]] = {}
    unreachable_terminals: list[str] = []
    independent_cost = 0.0
    for t in term_list:
        sp = _dijkstra_shortest_path(adj, node_w, source, t)
        if sp is None:
            unreachable_terminals.append(t)
        else:
            c_t, p_t = sp
            independent_cost += c_t
            indep_paths[t] = p_t

    reachable_terms = [t for t in term_list if t in indep_paths]
    k = len(reachable_terms)

    if k == 0:
        return {
            "schema_version": SCHEMA_VERSION,
            "algorithm": "empty",
            "source": source,
            "terminals": term_list,
            "reachable_terminals": [],
            "unreachable_terminals": unreachable_terminals,
            "steiner_nodes": [source] if source in node_set else [],
            "steiner_edges": [],
            "shared_nodes": [],
            "steiner_cost": round(node_w[source], 6) if source in node_w else 0.0,
            "independent_cost": 0.0,
            "cost_savings_pct": 0.0,
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    src_i = idx_of[source]
    w_arr = [node_w[name] for name in sorted_nodes]

    if k <= _MAX_EXACT_TERMINALS:
        algorithm = "dreyfus_wagner_exact"
        num_masks = 1 << k
        inf = float("inf")
        dp: list[list[float]] = [[inf] * n for _ in range(num_masks)]
        # choice[mask][u] = ("leaf",) | ("merge", sub, other) | ("edge", child_v)
        choice: list[list[tuple[Any, ...] | None]] = [[None] * n for _ in range(num_masks)]

        for i, t in enumerate(reachable_terms):
            ti = idx_of[t]
            dp[1 << i][ti] = 0.0
            choice[1 << i][ti] = ("leaf",)

        for mask in range(1, num_masks):
            dp_m = dp[mask]
            ch_m = choice[mask]

            # 1. Subset merge at shared root u (excluding w(u) so u is never double-counted).
            if mask & (mask - 1):
                sub = (mask - 1) & mask
                while sub > 0:
                    other = mask ^ sub
                    if sub < other:
                        dp_sub = dp[sub]
                        dp_oth = dp[other]
                        for u in range(n):
                            cand = dp_sub[u] + dp_oth[u]
                            if cand < dp_m[u] - _EPS:
                                dp_m[u] = cand
                                ch_m[u] = ("merge", sub, other)
                    sub = (sub - 1) & mask

            # 2. Upward Dijkstra relaxation along reversed edges (v -> p with cost w(v)).
            pq: list[tuple[float, int]] = [(dp_m[u], u) for u in range(n) if dp_m[u] < inf]
            heapq.heapify(pq)
            while pq:
                d_v, v = heapq.heappop(pq)
                if d_v > dp_m[v] + _EPS:
                    continue
                edge_step = d_v + w_arr[v]
                for p in rev_adj_idx[v]:
                    if edge_step < dp_m[p] - _EPS:
                        dp_m[p] = edge_step
                        ch_m[p] = ("edge", v)
                        heapq.heappush(pq, (edge_step, p))

        # Reconstruct exact arborescence nodes & edges from (full_mask, src_i).
        full_mask = num_masks - 1
        rec_nodes: set[str] = {source}
        rec_edges: set[tuple[str, str]] = set()
        stack: list[tuple[int, int]] = [(full_mask, src_i)]
        visited_states: set[tuple[int, int]] = set()
        while stack:
            m_cur, u_cur = stack.pop()
            if (m_cur, u_cur) in visited_states:
                continue
            visited_states.add((m_cur, u_cur))
            rec_nodes.add(sorted_nodes[u_cur])
            ch = choice[m_cur][u_cur]
            if ch is None or ch[0] == "leaf":
                continue
            if ch[0] == "merge":
                stack.append((ch[1], u_cur))
                stack.append((ch[2], u_cur))
            elif ch[0] == "edge":
                v_child = ch[1]
                rec_edges.add((sorted_nodes[u_cur], sorted_nodes[v_child]))
                stack.append((m_cur, v_child))

        steiner_nodes = sorted(rec_nodes)
        steiner_edges_tuples = sorted(rec_edges)
        steiner_cost = sum(node_w[name] for name in steiner_nodes)
    else:
        algorithm = "shortest_path_union"
        rec_nodes = {source}
        rec_edges = set()
        for t in reachable_terms:
            path = indep_paths[t]
            for idx_p, node_name in enumerate(path):
                rec_nodes.add(node_name)
                if idx_p + 1 < len(path):
                    rec_edges.add((node_name, path[idx_p + 1]))
        steiner_nodes = sorted(rec_nodes)
        steiner_edges_tuples = sorted(rec_edges)
        steiner_cost = sum(node_w[name] for name in steiner_nodes)

    shared_nodes = _shared_nodes_in_subgraph(
        steiner_edges_tuples, set(steiner_nodes), source, reachable_terms
    )
    savings_pct = (
        ((independent_cost - steiner_cost) / independent_cost) * 100.0
        if independent_cost > _EPS
        else 0.0
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "algorithm": algorithm,
        "source": source,
        "terminals": term_list,
        "reachable_terminals": reachable_terms,
        "unreachable_terminals": unreachable_terminals,
        "steiner_node_count": len(steiner_nodes),
        "steiner_edge_count": len(steiner_edges_tuples),
        "steiner_nodes": steiner_nodes,
        "steiner_edges": [[u, v] for u, v in steiner_edges_tuples],
        "shared_nodes": shared_nodes,
        "steiner_cost": round(steiner_cost, 6),
        "independent_cost": round(independent_cost, 6),
        "cost_savings_pct": round(savings_pct, 2),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def plan_domain_steiner(
    *,
    domain: str = "pe",
    terminals: Sequence[str] | None = None,
    include_slow: bool = True,
) -> dict[str, Any]:
    """Solve exact Directed Steiner Subgraph over the live 126-tool DAG for `domain`."""
    import cost_model  # noqa: PLC0415
    import dag_critical_path  # noqa: PLC0415
    import dag_dot_exporter  # noqa: PLC0415
    import planner_runtime as pr  # noqa: PLC0415
    import tools_re  # noqa: PLC0415
    from typed_graph import REG, PortSpec, is_subtype, parse_port  # noqa: PLC0415

    snap = dag_dot_exporter.build_dag_snapshot()
    priceable_tools: list[dict[str, Any]] = []
    weights: dict[str, float] = {}
    for row in snap.get("tools") or []:
        tid = str(row["id"])
        p90 = cost_model.measured_p90(tid)
        if p90 is None or (not include_slow and row.get("tier") != "fast_static"):
            continue
        priceable_tools.append(row)
        weights[tid] = cost_model.derive_cost(p90)

    filtered_snap = {**snap, "tools": priceable_tools}
    tool_edges = dag_critical_path._extract_tool_edges_from_snapshot(filtered_snap, pr.LAT, REG)  # noqa: SLF001

    virtual_source = f"domain:{domain}"
    weights[virtual_source] = 0.0
    seed_port = PortSpec(tools_re.ArtifactPath, domain)
    seed_edges: list[tuple[str, str]] = []
    for tid in sorted(weights):
        if tid == virtual_source:
            continue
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

    if terminals is None:
        default_terms = ["evaluate_verdict", "converge_pe_threat", "audit_binary_info"]
        chosen_terms = [t for t in default_terms if t in weights]
    else:
        chosen_terms = [str(t).strip() for t in terminals if str(t).strip()]

    all_nodes = sorted(set(weights) | set(chosen_terms))
    for t in chosen_terms:
        weights.setdefault(t, 0.0)
    res = solve_directed_steiner(all_nodes, seed_edges + tool_edges, weights, virtual_source, chosen_terms)
    res["domain"] = domain
    res["include_slow"] = include_slow
    return res


def _run_self_check() -> dict[str, Any]:
    # 1. Shared-trunk Y-graph where optimal trunk M(4) beats independent A1(3)+A2(3) for 2 terminals!
    y_nodes = ["S", "A1", "A2", "M", "T1", "T2"]
    y_edges = [
        ("S", "A1"), ("A1", "T1"),
        ("S", "A2"), ("A2", "T2"),
        ("S", "M"), ("M", "T1"), ("M", "T2"),
    ]
    y_weights = {"S": 0.0, "A1": 3.0, "A2": 3.0, "M": 4.0, "T1": 1.0, "T2": 1.0}
    y_res = solve_directed_steiner(y_nodes, y_edges, y_weights, "S", ["T1", "T2"])
    assert y_res["algorithm"] == "dreyfus_wagner_exact"
    assert abs(y_res["independent_cost"] - 8.0) < 1e-6
    assert abs(y_res["steiner_cost"] - 6.0) < 1e-6
    assert abs(y_res["cost_savings_pct"] - 25.0) < 1e-4
    assert y_res["shared_nodes"] == ["M"]
    assert set(y_res["steiner_nodes"]) == {"S", "M", "T1", "T2"}

    # 2. Live PE 3-terminal Steiner plan on 126-tool DAG
    pe_res = plan_domain_steiner(
        domain="pe",
        terminals=["evaluate_verdict", "converge_pe_threat", "converge_pe_attribution"],
    )
    assert pe_res["algorithm"] == "dreyfus_wagner_exact"
    assert len(pe_res["reachable_terminals"]) == 3
    assert pe_res["steiner_cost"] <= pe_res["independent_cost"] + 1e-6
    assert pe_res["cost_savings_pct"] > 0.0

    return {
        "schema_version": SCHEMA_VERSION,
        "self_check": "PASS",
        "y_graph_exact_ok": True,
        "y_graph_savings_pct": y_res["cost_savings_pct"],
        "live_pe_terminals": pe_res["reachable_terminals"],
        "live_pe_steiner_cost": pe_res["steiner_cost"],
        "live_pe_independent_cost": pe_res["independent_cost"],
        "live_pe_savings_pct": pe_res["cost_savings_pct"],
        "live_pe_shared_nodes": pe_res["shared_nodes"],
        "live_pe_elapsed_ms": pe_res["elapsed_ms"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dag_steiner_plan",
        description="Exact Dreyfus-Wagner Directed Steiner Multi-Target Shared-Prefix Optimizer.",
    )
    parser.add_argument("--domain", default="pe", help="Artifact domain (default: pe).")
    parser.add_argument(
        "--terminals",
        default=None,
        help="Comma-separated target tool names (default: evaluate_verdict,converge_pe_threat,audit_binary_info).",
    )
    parser.add_argument("--compact", action="store_true", help="Omit explicit steiner_edges list.")
    parser.add_argument("--self-check", action="store_true", help="Run Y-graph & live PE self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _run_self_check()
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    terms = [t.strip() for t in args.terminals.split(",") if t.strip()] if args.terminals else None
    report = plan_domain_steiner(domain=args.domain, terminals=terms)
    if args.compact:
        report = {k: v for k, v in report.items() if k != "steiner_edges"}
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
