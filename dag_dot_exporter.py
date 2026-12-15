"""dag_dot_exporter.py -- Pure-stdlib Graphviz DOT, Mermaid & JSON DAG topology exporter.

Inspects the live `typed_graph.REG` registry (126+ tools), `DomainLattice`, and
empirical `cost_model` (`p90_s`, `log2(1 + p90_s)`) to export:
  1. `build_dag_snapshot(*, domain_filter=None)` -> deterministic JSON-ready dict
     with tools, semantic domains, directed port edges, empirical costs, and
     Stage 1-3 convergent tags.
  2. `export_dag_dot(snapshot=None, *, domain_filter=None)` -> valid Graphviz
     `digraph tool_graph { ... }` with cluster subgraphs for Stage 1-3 convergence.
  3. `export_dag_mermaid(snapshot=None, *, domain_filter=None)` -> valid Mermaid
     `flowchart LR` with quoted labels and zero raw HTML.
  4. `export_dag(fmt="mermaid", *, domain_filter=None)` -> unified dispatcher
     for `mermaid`, `dot`, and `json`.

Pure Python stdlib + repo modules only. Zero hardcoded TOOL_P90 floats,
zero hand-tuned weights, zero PII.

    python dag_dot_exporter.py --format mermaid|dot|json [--domain pe] [--out FILE]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "build_dag_snapshot",
    "export_dag",
    "export_dag_dot",
    "export_dag_mermaid",
    "main",
]

SCHEMA_VERSION = "rewb.dag_snapshot.v1"
_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9_]")


def _sanitize_id(prefix: str, raw: str) -> str:
    cleaned = _SAFE_ID_RE.sub("_", raw).strip("_")
    return f"{prefix}_{cleaned or 'node'}"


def _escape_dot(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _escape_mermaid(text: str) -> str:
    return (
        text.replace('"', "'")
        .replace("<", "[")
        .replace(">", "]")
        .replace("\n", " ")
    )


def _format_p90(p90_s: float | None) -> str:
    if p90_s is None:
        return "unmeasured"
    if p90_s < 0.001:
        return f"{p90_s * 1e6:.0f}us"
    if p90_s < 1.0:
        return f"{p90_s * 1e3:.1f}ms"
    return f"{p90_s:.2f}s"


def _format_cost(cost: float | None) -> str:
    if cost is None:
        return "unpriceable"
    return f"{cost:.4f}"


def _convergent_stage(out_domain: str) -> int | str | None:
    if out_domain == "converged:verdict":
        return "verdict"
    if out_domain == "converged:pe_supreme":
        return 3
    if out_domain == "converged:pe_full":
        return 2
    if out_domain.startswith("converged:"):
        return 1
    return None


def _resolve_graph(registry: Any = None, lattice: Any = None) -> tuple[Any, Any]:
    if registry is not None and lattice is not None:
        return registry, lattice
    import planner_runtime as pr  # noqa: PLC0415
    from typed_graph import REG  # noqa: PLC0415

    return (registry if registry is not None else REG), (lattice if lattice is not None else pr.LAT)


def _port_spec(port: Any) -> Any:
    if hasattr(port, "py") and hasattr(port, "dom"):
        return port
    from typed_graph import parse_port  # noqa: PLC0415

    return parse_port(port)


def _port_label(port: Any) -> str:
    spec = _port_spec(port)
    py_name = getattr(spec.py, "__name__", str(spec.py))
    return f"{py_name}@{spec.dom}"


def _matches_domain_filter(node: Any, lattice: Any, domain_filter: str) -> bool:
    domains = [_port_spec(p).dom for p in node.ins] + [_port_spec(node.out).dom]
    for dom in domains:
        if (
            dom == domain_filter
            or dom.startswith(f"{domain_filter}:")
            or lattice.is_subtype(dom, domain_filter)
            or lattice.is_subtype(domain_filter, dom)
        ):
            return True
    return False


def build_dag_snapshot(
    *,
    domain_filter: str | None = None,
    registry: Any = None,
    lattice: Any = None,
) -> dict[str, Any]:
    """Build a deterministic JSON-serializable snapshot of the live tool-graph DAG."""
    import cost_model  # noqa: PLC0415

    reg, lat = _resolve_graph(registry, lattice)
    tool_nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    referenced_domains: set[str] = set()
    stage_counts: dict[str, int] = {"stage1": 0, "stage2": 0, "stage3": 0, "verdict": 0}

    for name in sorted(reg.nodes):
        node = reg.nodes[name]
        if domain_filter is not None and not _matches_domain_filter(node, lat, domain_filter):
            continue
        p90_s = cost_model.measured_p90(name)
        derived_cost = cost_model.derive_cost(p90_s) if p90_s is not None else None
        in_specs = [_port_spec(p) for p in node.ins]
        out_spec = _port_spec(node.out)
        in_ports = [_port_label(p) for p in in_specs]
        in_domains = [p.dom for p in in_specs]
        out_domain = out_spec.dom
        out_port = _port_label(out_spec)
        stage = _convergent_stage(out_domain)

        if stage == 1:
            stage_counts["stage1"] += 1
        elif stage == 2:
            stage_counts["stage2"] += 1
        elif stage == 3:
            stage_counts["stage3"] += 1
        elif stage == "verdict":
            stage_counts["verdict"] += 1

        tool_nodes.append(
            {
                "id": name,
                "kind": node.kind,
                "tier": getattr(node, "execution_tier", "fast_static"),
                "in_ports": in_ports,
                "in_domains": in_domains,
                "out_port": out_port,
                "out_domain": out_domain,
                "p90_s": round(p90_s, 6) if p90_s is not None else None,
                "cost": round(derived_cost, 6) if derived_cost is not None else None,
                "priceable": p90_s is not None,
                "convergent_stage": stage,
            }
        )

        for dom, port_str in zip(in_domains, in_ports, strict=True):
            referenced_domains.add(dom)
            edges.append({"src": f"domain:{dom}", "dst": name, "role": "in", "port": port_str})
        referenced_domains.add(out_domain)
        edges.append({"src": name, "dst": f"domain:{out_domain}", "role": "out", "port": out_port})

    domain_nodes: list[dict[str, Any]] = []
    for dom in sorted(referenced_domains):
        parent = lat._parent_of(dom) if hasattr(lat, "_parent_of") else None  # noqa: SLF001
        domain_nodes.append(
            {
                "id": f"domain:{dom}",
                "domain": dom,
                "kind": "domain",
                "parent": parent,
            }
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "domain_filter": domain_filter,
        "tool_count": len(tool_nodes),
        "domain_count": len(domain_nodes),
        "node_count": len(tool_nodes) + len(domain_nodes),
        "edge_count": len(edges),
        "convergent_stages": stage_counts,
        "tools": tool_nodes,
        "domains": domain_nodes,
        "edges": edges,
    }


def export_dag_dot(
    snapshot: dict[str, Any] | None = None,
    *,
    domain_filter: str | None = None,
) -> str:
    """Export the live (or provided) tool-graph snapshot as a Graphviz DOT digraph."""
    snap = snapshot if snapshot is not None else build_dag_snapshot(domain_filter=domain_filter)
    lines: list[str] = [
        "digraph tool_graph {",
        '  rankdir="LR";',
        '  graph [fontname="Helvetica", fontsize=11, compound=true];',
        '  node [fontname="Helvetica", fontsize=10];',
        '  edge [fontname="Helvetica", fontsize=9];',
    ]

    dom_ids: dict[str, str] = {}
    lines.append("  subgraph cluster_domains {")
    lines.append('    label="Semantic Domains";')
    lines.append('    style="dashed";')
    for dom_entry in snap["domains"]:
        dom = dom_entry["domain"]
        nid = _sanitize_id("dom", dom)
        dom_ids[dom_entry["id"]] = nid
        lines.append(f'    {nid} [label="{_escape_dot(dom)}", shape=ellipse];')
    lines.append("  }")

    buckets: dict[str, list[dict[str, Any]]] = {
        "tools": [],
        "stage1": [],
        "stage2": [],
        "stage3": [],
        "verdict": [],
    }
    for tool in snap["tools"]:
        stage = tool.get("convergent_stage")
        if stage == 1:
            buckets["stage1"].append(tool)
        elif stage == 2:
            buckets["stage2"].append(tool)
        elif stage == 3:
            buckets["stage3"].append(tool)
        elif stage == "verdict":
            buckets["verdict"].append(tool)
        else:
            buckets["tools"].append(tool)

    cluster_specs = (
        ("tools", "cluster_tools", "Analyzers & Bridges", "box"),
        ("stage1", "cluster_stage1", "Stage 1 Convergent Fusion", "component"),
        ("stage2", "cluster_stage2", "Stage 2 Convergent Stack", "component"),
        ("stage3", "cluster_stage3", "Stage 3 Supreme Convergence", "doubleoctagon"),
        ("verdict", "cluster_converged_verdict", "Converged Verdict", "diamond"),
    )
    tool_ids: dict[str, str] = {}
    for bucket_key, cluster_name, cluster_label, shape in cluster_specs:
        items = buckets[bucket_key]
        if not items:
            continue
        lines.append(f"  subgraph {cluster_name} {{")
        lines.append(f'    label="{_escape_dot(cluster_label)}";')
        for tool in items:
            tid = _sanitize_id("tool", tool["id"])
            tool_ids[tool["id"]] = tid
            lbl = f"{tool['id']}\\np90={_format_p90(tool['p90_s'])} cost={_format_cost(tool['cost'])}"
            lines.append(f'    {tid} [label="{_escape_dot(lbl)}", shape={shape}];')
        lines.append("  }")

    for edge in snap["edges"]:
        src = dom_ids.get(edge["src"]) or tool_ids.get(edge["src"])
        dst = dom_ids.get(edge["dst"]) or tool_ids.get(edge["dst"])
        if src and dst:
            lines.append(f"  {src} -> {dst};")

    lines.append("}")
    return "\n".join(lines) + "\n"


def export_dag_mermaid(
    snapshot: dict[str, Any] | None = None,
    *,
    domain_filter: str | None = None,
) -> str:
    """Export the live (or provided) tool-graph snapshot as a Mermaid flowchart LR."""
    snap = snapshot if snapshot is not None else build_dag_snapshot(domain_filter=domain_filter)
    lines: list[str] = ["flowchart LR"]

    dom_ids: dict[str, str] = {}
    for dom_entry in snap["domains"]:
        dom = dom_entry["domain"]
        nid = _sanitize_id("dom", dom)
        dom_ids[dom_entry["id"]] = nid
        lines.append(f'  {nid}(["{_escape_mermaid(dom)}"])')

    buckets: dict[str, list[dict[str, Any]]] = {
        "tools": [],
        "stage1": [],
        "stage2": [],
        "stage3": [],
        "verdict": [],
    }
    for tool in snap["tools"]:
        stage = tool.get("convergent_stage")
        if stage == 1:
            buckets["stage1"].append(tool)
        elif stage == 2:
            buckets["stage2"].append(tool)
        elif stage == 3:
            buckets["stage3"].append(tool)
        elif stage == "verdict":
            buckets["verdict"].append(tool)
        else:
            buckets["tools"].append(tool)

    tool_ids: dict[str, str] = {}
    for tool in buckets["tools"]:
        tid = _sanitize_id("tool", tool["id"])
        tool_ids[tool["id"]] = tid
        lbl = f"{tool['id']} | p90={_format_p90(tool['p90_s'])} | cost={_format_cost(tool['cost'])}"
        lines.append(f'  {tid}["{_escape_mermaid(lbl)}"]')

    stage_specs = (
        ("stage1", "Stage1", "Stage 1 Convergent Fusion"),
        ("stage2", "Stage2", "Stage 2 Convergent Stack"),
        ("stage3", "Stage3", "Stage 3 Supreme Convergence"),
        ("verdict", "ConvergedVerdict", "Converged Verdict"),
    )
    for bucket_key, sub_id, sub_label in stage_specs:
        items = buckets[bucket_key]
        if not items:
            continue
        lines.append(f'  subgraph {sub_id}["{_escape_mermaid(sub_label)}"]')
        for tool in items:
            tid = _sanitize_id("tool", tool["id"])
            tool_ids[tool["id"]] = tid
            lbl = f"{tool['id']} | p90={_format_p90(tool['p90_s'])} | cost={_format_cost(tool['cost'])}"
            lines.append(f'    {tid}["{_escape_mermaid(lbl)}"]')
        lines.append("  end")

    for edge in snap["edges"]:
        src = dom_ids.get(edge["src"]) or tool_ids.get(edge["src"])
        dst = dom_ids.get(edge["dst"]) or tool_ids.get(edge["dst"])
        if src and dst:
            lines.append(f"  {src} --> {dst}")

    return "\n".join(lines) + "\n"


def export_dag(fmt: str = "mermaid", *, domain_filter: str | None = None) -> str:
    """Export the live tool-graph DAG in `mermaid`, `dot`, or `json` format."""
    norm = fmt.strip().lower()
    if norm not in {"mermaid", "dot", "json"}:
        raise ValueError(f"unsupported DAG export format: {fmt!r} (expected mermaid|dot|json)")
    snap = build_dag_snapshot(domain_filter=domain_filter)
    if norm == "json":
        return json.dumps(snap, indent=2, ensure_ascii=False) + "\n"
    if norm == "dot":
        return export_dag_dot(snap)
    return export_dag_mermaid(snap)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export live tool-graph DAG as Mermaid, Graphviz DOT, or JSON.")
    parser.add_argument(
        "--format",
        dest="fmt",
        choices=("mermaid", "dot", "json"),
        default="mermaid",
        help="Output format (default: mermaid)",
    )
    parser.add_argument("--domain", default=None, help="Optional semantic domain filter (e.g. pe, elf, pdf)")
    parser.add_argument("--out", type=Path, default=None, help="Write output to FILE instead of stdout")
    opts = parser.parse_args(argv)

    rendered = export_dag(opts.fmt, domain_filter=opts.domain)
    if opts.out is not None:
        opts.out.parent.mkdir(parents=True, exist_ok=True)
        opts.out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
