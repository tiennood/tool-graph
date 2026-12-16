"""dag_critical_path.py -- Exact Topological DP Critical-Path & Brent/Amdahl Parallel Speedup Analyzer.

Computes exact critical-path scheduling bounds over the live 126-tool DAG using ONLY
empirical `cost_model.measured_p90` measurements (zero hand-tuned weights, zero hardcoded
TOOL_P90 floats, zero PII):
  * Extracts directed tool-to-tool dependencies from `dag_dot_exporter.build_dag_snapshot`.
  * Skips unpriceable (`p90_s is None`) nodes honestly without fabricating numbers.
  * Handles any mutual cycles via Tarjan SCC condensation into a guaranteed DAG.
  * Forward DP pass: exact `earliest_start_s`, `earliest_finish_s`, `span_s`, `critical_path`.
  * Backward DP pass: exact `latest_start_s`, `latest_finish_s`, `slack_s`, `bottleneck_tools`.
  * Brent's Theorem / Amdahl bound: exact `work_s`, `max_parallel_speedup = work_s / span_s`.

    python dag_critical_path.py [--domain pe] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import heapq
import json
import math
import sys
import time
from collections.abc import Mapping, Sequence
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "analyze_critical_path",
    "analyze_dag_critical_path",
    "main",
]

SCHEMA_VERSION = "rewb.critical_path.v1"
_SLACK_EPS = 1e-12


def _tarjan_scc(nodes: list[str], adj: dict[str, list[str]]) -> list[list[str]]:
    """Iterative Tarjan SCC returning components in deterministic sorted-member form."""
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    sccs: list[list[str]] = []

    for start in nodes:
        if start in indices:
            continue
        call_stack: list[tuple[str, int]] = [(start, 0)]
        indices[start] = lowlink[start] = index_counter
        index_counter += 1
        stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, nb_idx = call_stack[-1]
            neighbors = adj.get(v, ())
            if nb_idx < len(neighbors):
                call_stack[-1] = (v, nb_idx + 1)
                w = neighbors[nb_idx]
                if w not in indices:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack and indices[w] < lowlink[v]:
                    lowlink[v] = indices[w]
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]
                if lowlink[v] == indices[v]:
                    comp: list[str] = []
                    while True:
                        member = stack.pop()
                        on_stack.remove(member)
                        comp.append(member)
                        if member == v:
                            break
                    comp.sort()
                    sccs.append(comp)

    return sccs


def analyze_dag_critical_path(
    nodes_p90: Mapping[str, float | None],
    edges: Sequence[tuple[str, str]],
    *,
    domain_filter: str | None = None,
) -> dict[str, Any]:
    """Run exact forward/backward topological DP & Brent speedup analysis on a tool graph."""
    started = time.perf_counter()

    priceable_p90: dict[str, float] = {}
    skipped_unpriceable: list[str] = []
    for name in sorted(nodes_p90):
        val = nodes_p90[name]
        if val is None:
            skipped_unpriceable.append(name)
            continue
        fval = float(val)
        if not math.isfinite(fval) or fval < 0.0:
            raise ValueError(f"p90_s for {name!r} must be finite and >= 0, got {val!r}")
        priceable_p90[name] = fval

    nodes = sorted(priceable_p90)
    if not nodes:
        return {
            "schema_version": SCHEMA_VERSION,
            "domain_filter": domain_filter,
            "priceable_tool_count": 0,
            "skipped_unpriceable": skipped_unpriceable,
            "edge_count": 0,
            "condensed_cycle_count": 0,
            "condensed_cycles": [],
            "work_s": 0.0,
            "span_s": 0.0,
            "max_parallel_speedup": 0.0,
            "brent_bounds": {},
            "critical_path": [],
            "bottleneck_tools": [],
            "tools": [],
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    # Deduplicate directed edges over priceable nodes (excluding self-loops).
    adj_set: dict[str, set[str]] = {n: set() for n in nodes}
    for u, v in edges:
        if u != v and u in priceable_p90 and v in priceable_p90:
            adj_set[u].add(v)
    adj: dict[str, list[str]] = {n: sorted(adj_set[n]) for n in nodes}
    dedup_edge_count = sum(len(vs) for vs in adj.values())

    # Condense SCCs into a guaranteed DAG.
    sccs = _tarjan_scc(nodes, adj)
    sccs.sort(key=lambda comp: comp[0])
    node_to_scc: dict[str, int] = {}
    scc_rep: list[str] = []
    scc_dur: list[float] = []
    condensed_cycles: list[list[str]] = []
    for cid, comp in enumerate(sccs):
        for m in comp:
            node_to_scc[m] = cid
        if len(comp) > 1:
            condensed_cycles.append(comp)
        rep = max(comp, key=lambda m: (priceable_p90[m], m))
        scc_rep.append(rep)
        scc_dur.append(priceable_p90[rep])

    num_scc = len(sccs)
    dag_succ: list[set[int]] = [set() for _ in range(num_scc)]
    dag_pred: list[set[int]] = [set() for _ in range(num_scc)]
    for u, vs in adj.items():
        cu = node_to_scc[u]
        for v in vs:
            cv = node_to_scc[v]
            if cu != cv:
                dag_succ[cu].add(cv)
                dag_pred[cv].add(cu)

    # Deterministic Kahn topological sort.
    indeg = [len(dag_pred[c]) for c in range(num_scc)]
    ready: list[tuple[str, int]] = [(scc_rep[c], c) for c in range(num_scc) if indeg[c] == 0]
    heapq.heapify(ready)
    topo: list[int] = []
    while ready:
        _rep, c = heapq.heappop(ready)
        topo.append(c)
        for nxt in sorted(dag_succ[c]):
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                heapq.heappush(ready, (scc_rep[nxt], nxt))

    # Forward pass: earliest_start_s & earliest_finish_s.
    es = [0.0] * num_scc
    ef = [0.0] * num_scc
    best_pred: list[int | None] = [None] * num_scc
    for c in topo:
        preds = dag_pred[c]
        if preds:
            bp = max(preds, key=lambda p: (ef[p], scc_rep[p]))
            es[c] = ef[bp]
            best_pred[c] = bp
        ef[c] = es[c] + scc_dur[c]

    end_scc = max(topo, key=lambda c: (ef[c], scc_rep[c]))
    span_s = ef[end_scc]

    # Reconstruct exact critical path tool sequence.
    crit_sccs: list[int] = []
    cur: int | None = end_scc
    while cur is not None:
        crit_sccs.append(cur)
        cur = best_pred[cur]
    crit_sccs.reverse()
    critical_path = [scc_rep[c] for c in crit_sccs]
    crit_set = set(critical_path)

    # Backward pass: latest_finish_s, latest_start_s, slack_s.
    lf = [span_s] * num_scc
    ls = [0.0] * num_scc
    for c in reversed(topo):
        succs = dag_succ[c]
        if succs:
            lf[c] = min(ls[s] for s in succs)
        ls[c] = lf[c] - scc_dur[c]

    tool_rows: list[dict[str, Any]] = []
    bottleneck_tools: list[str] = []
    for name in nodes:
        cid = node_to_scc[name]
        dur = priceable_p90[name]
        t_es = es[cid]
        t_ef = t_es + dur
        t_lf = lf[cid]
        t_ls = t_lf - dur
        slack = max(0.0, t_ls - t_es)
        if slack <= _SLACK_EPS:
            slack = 0.0
            bottleneck_tools.append(name)
        tool_rows.append({
            "tool": name,
            "p90_s": round(dur, 6),
            "earliest_start_s": round(t_es, 6),
            "earliest_finish_s": round(t_ef, 6),
            "latest_start_s": round(t_ls, 6),
            "latest_finish_s": round(t_lf, 6),
            "slack_s": round(slack, 6),
            "on_critical_path": name in crit_set,
        })

    work_s = sum(priceable_p90.values())
    max_parallel_speedup = (work_s / span_s) if span_s > 0.0 else (1.0 if work_s == 0.0 else 0.0)
    brent_bounds: dict[str, dict[str, float]] = {}
    for workers in (1, 2, 4, 8, 16):
        t_p = max(span_s, work_s / workers) if span_s > 0.0 else 0.0
        s_p = (work_s / t_p) if t_p > 0.0 else 1.0
        brent_bounds[str(workers)] = {
            "lower_bound_s": round(t_p, 6),
            "speedup": round(s_p, 4),
        }

    return {
        "schema_version": SCHEMA_VERSION,
        "domain_filter": domain_filter,
        "priceable_tool_count": len(nodes),
        "skipped_unpriceable": skipped_unpriceable,
        "edge_count": dedup_edge_count,
        "condensed_cycle_count": len(condensed_cycles),
        "condensed_cycles": condensed_cycles,
        "work_s": round(work_s, 6),
        "span_s": round(span_s, 6),
        "max_parallel_speedup": round(max_parallel_speedup, 4),
        "brent_bounds": brent_bounds,
        "critical_path": critical_path,
        "bottleneck_tools": bottleneck_tools,
        "tools": tool_rows,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def _extract_tool_edges_from_snapshot(
    snapshot: Mapping[str, Any],
    lattice: Any,
    registry: Any = None,
) -> list[tuple[str, str]]:
    """Build directed producer -> consumer tool edges using exact typed_graph.is_subtype."""
    from typed_graph import is_subtype, parse_port  # noqa: PLC0415

    tools = snapshot.get("tools") or []
    reg_nodes = getattr(registry, "nodes", None) or {}
    producers: list[tuple[str, Any]] = []
    consumers: list[tuple[str, list[Any]]] = []

    for row in tools:
        tid = str(row["id"])
        node = reg_nodes.get(tid)
        if node is not None:
            producers.append((tid, parse_port(node.out)))
            consumers.append((tid, [parse_port(p) for p in node.ins]))
            continue
        out_port = str(row.get("out_port") or "")
        out_py, _, out_dom = out_port.partition("@")
        if out_py and out_dom:
            producers.append((tid, (out_py, out_dom)))
        in_parsed: list[Any] = []
        for in_port in row.get("in_ports") or ():
            in_py, _, in_dom = str(in_port).partition("@")
            if in_py and in_dom:
                in_parsed.append((in_py, in_dom))
        consumers.append((tid, in_parsed))

    edges: list[tuple[str, str]] = []
    for u_id, u_out in producers:
        for v_id, v_ins in consumers:
            if u_id == v_id:
                continue
            for v_in in v_ins:
                if isinstance(u_out, tuple) or isinstance(v_in, tuple):
                    if isinstance(u_out, tuple) and isinstance(v_in, tuple):
                        out_py, out_dom = u_out
                        in_py, in_dom = v_in
                        if out_py == in_py and (
                            out_dom == in_dom
                            or (lattice is not None and lattice.is_subtype(out_dom, in_dom))
                        ):
                            edges.append((u_id, v_id))
                            break
                elif is_subtype(u_out.py, v_in.py) and (
                    u_out.dom == v_in.dom
                    or (lattice is not None and lattice.is_subtype(u_out.dom, v_in.dom))
                ):
                    edges.append((u_id, v_id))
                    break
    return edges


def analyze_critical_path(
    *,
    domain_filter: str | None = None,
    snapshot: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Analyze critical path, slack, and Brent parallel speedup over the live tool-graph DAG."""
    import cost_model  # noqa: PLC0415
    import dag_dot_exporter  # noqa: PLC0415
    import planner_runtime as pr  # noqa: PLC0415
    from typed_graph import REG  # noqa: PLC0415

    snap = (
        snapshot
        if snapshot is not None
        else dag_dot_exporter.build_dag_snapshot(domain_filter=domain_filter)
    )
    nodes_p90: dict[str, float | None] = {}
    for row in snap.get("tools") or []:
        tid = str(row["id"])
        p90 = cost_model.measured_p90(tid)
        if p90 is None and row.get("p90_s") is not None:
            p90 = float(row["p90_s"])
        nodes_p90[tid] = p90

    edges = _extract_tool_edges_from_snapshot(snap, pr.LAT, REG)
    return analyze_dag_critical_path(nodes_p90, edges, domain_filter=domain_filter)


def _run_self_check() -> dict[str, Any]:
    # 1. Exact 5-node diamond DAG verification
    diamond_p90 = {"A": 1.0, "B": 3.0, "C": 1.0, "D": 1.0, "E": 1.0, "UNMEASURED": None}
    diamond_edges = [("A", "B"), ("B", "E"), ("A", "C"), ("C", "D"), ("D", "E"), ("A", "UNMEASURED")]
    d_res = analyze_dag_critical_path(diamond_p90, diamond_edges)
    slack_map = {row["tool"]: row["slack_s"] for row in d_res["tools"]}
    assert d_res["schema_version"] == SCHEMA_VERSION
    assert d_res["priceable_tool_count"] == 5
    assert d_res["skipped_unpriceable"] == ["UNMEASURED"]
    assert d_res["work_s"] == 7.0
    assert d_res["span_s"] == 5.0
    assert d_res["critical_path"] == ["A", "B", "E"]
    assert d_res["bottleneck_tools"] == ["A", "B", "E"]
    assert slack_map["C"] == 1.0 and slack_map["D"] == 1.0
    assert abs(d_res["max_parallel_speedup"] - 1.4) < 1e-4

    # 2. Cycle condensation safety check
    cyc_res = analyze_dag_critical_path({"X": 2.0, "Y": 1.0, "Z": 3.0}, [("X", "Y"), ("Y", "X"), ("Y", "Z")])
    assert cyc_res["condensed_cycle_count"] == 1
    assert cyc_res["span_s"] == 5.0
    assert cyc_res["work_s"] == 6.0

    # 3. Live graph PE domain check
    pe_res = analyze_critical_path(domain_filter="pe")
    assert pe_res["priceable_tool_count"] > 0
    assert pe_res["span_s"] > 0.0
    assert pe_res["work_s"] >= pe_res["span_s"]
    assert pe_res["max_parallel_speedup"] >= 1.0
    assert len(pe_res["critical_path"]) >= 1

    return {
        "schema_version": SCHEMA_VERSION,
        "self_check": "PASS",
        "diamond_ok": True,
        "cycle_condensation_ok": True,
        "live_pe_tools": pe_res["priceable_tool_count"],
        "live_pe_work_s": pe_res["work_s"],
        "live_pe_span_s": pe_res["span_s"],
        "live_pe_max_speedup": pe_res["max_parallel_speedup"],
        "live_pe_critical_path": pe_res["critical_path"],
        "live_pe_elapsed_ms": pe_res["elapsed_ms"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dag_critical_path",
        description="Exact Topological DP Critical-Path & Brent/Amdahl Parallel Speedup Analyzer.",
    )
    parser.add_argument("--domain", default=None, help="Optional domain filter (e.g. pe, elf, pdf).")
    parser.add_argument("--compact", action="store_true", help="Omit per-tool timing table.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in DP & live-graph self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _run_self_check()
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    report = analyze_critical_path(domain_filter=args.domain)
    if args.compact:
        report = {k: v for k, v in report.items() if k != "tools"}
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
