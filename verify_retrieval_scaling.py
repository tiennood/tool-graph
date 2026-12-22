"""verify_retrieval_scaling.py -- black-box acceptance suite for R2 (retrieval_scaling.py).

Verifies:
  1. Pure Python stdlib + allowed repo module imports only (no numpy/networkx/etc.).
  2. ConstraintBitmaskIndex:
     - product_is_subtype check for input-domain satisfaction;
     - exclusion of unmet OS, capability, approval, priceability (p90=None), and banned tools;
     - score zeroing (0.0) before ranking via apply_bitmask.
  3. Hierarchical Clustering & Coarse-to-Fine Routing:
     - deterministic clustering covering 100% of registry tools across formal categories;
     - group selection precedes intra-group scoring; non-selected groups are NEVER scored.
  4. Tool Knowledge Graph (TKG) & Personalized PageRank (PPR):
     - multi-hop Input -> Tool -> Output -> State chain discovery;
     - PPR convergence with dangling nodes: sum(ranks.values()) == 1.0 +/- 1e-6;
     - unmeasured (p90=None) exclusion when require_priceable=True.

    python verify_retrieval_scaling.py
"""
import ast
import inspect
import json
import math
import sys
from pathlib import Path
from typing import Annotated, NewType

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from pydantic import BaseModel

import cost_model
import planner_runtime  # noqa: F401 -- ensures real REG / LAT are populated
import retrieval_scaling as RS
import tools_re
from models import ExecutionContext, FindingsDoc, JsonDoc
from typed_graph import Domain, DomainLattice, PortSpec, Registry
from verdict import VerdictDoc

ALLOWED_REPO_IMPORTS = {
    "typed_graph",
    "models",
    "domains",
    "cost_model",
    "hashing",
    "planner_runtime",
    "router",
    "tools_re",
    "config",
    "latency_ledger",
    "plan_cache",
    "verdict",
}

ArtifactT = NewType("ArtifactT", str)
ReportT = NewType("ReportT", dict)


class _PeMeta(BaseModel):
    imports: list[str]


class _VerdictOut(BaseModel):
    ok: bool


def _build_fixture_graph():
    """Isolated Registry + DomainLattice for deterministic black-box testing."""
    lat = DomainLattice(
        parent={
            "pe": "family:executable",
            "elf": "family:executable",
            "apk": "family:mobile",
            "pdf": "family:document",
            "family:executable": "artifact",
            "family:mobile": "artifact",
            "family:document": "artifact",
            "pe:imports": "findings:imports",
            "elf:imports": "findings:imports",
            "findings:imports": "findings",
            "findings": "artifact",
            "verdict": "artifact",
        },
        exts={"pe": ("exe",), "elf": ("so",), "apk": ("apk",), "pdf": ("pdf",)},
        magic={},
    )
    reg = Registry()

    @reg.tool(tier="fast_static")
    def pe_unpack(
        src: Annotated[ArtifactT, Domain("pe")],
    ) -> Annotated[ArtifactT, Domain("pe")]:
        return src

    @reg.tool(tier="fast_static")
    def pe_imports(
        src: Annotated[ArtifactT, Domain("pe")],
    ) -> Annotated[_PeMeta, Domain("pe:imports")]:
        return _PeMeta(imports=["LoadLibraryA"])

    @reg.tool(tier="fast_static")
    def pe_audit(
        imp: Annotated[_PeMeta, Domain("pe:imports")],
    ) -> Annotated[FindingsDoc, Domain("findings")]:
        return FindingsDoc(findings=[])

    @reg.tool(tier="fast_static")
    def pe_verdict(
        doc: Annotated[FindingsDoc, Domain("findings")],
    ) -> Annotated[_VerdictOut, Domain("verdict")]:
        return _VerdictOut(ok=True)

    @reg.tool(tier="fast_static")
    def elf_imports(
        src: Annotated[ArtifactT, Domain("elf")],
    ) -> Annotated[ReportT, Domain("elf:imports")]:
        return ReportT({})

    @reg.tool(tier="fast_static")
    def pdf_extract(
        src: Annotated[ArtifactT, Domain("pdf")],
    ) -> Annotated[JsonDoc, Domain("pdf")]:
        return JsonDoc()

    @reg.tool(tier="heavy_static")
    def heavy_pe_decomp(
        src: Annotated[ArtifactT, Domain("pe")],
    ) -> Annotated[FindingsDoc, Domain("findings")]:
        return FindingsDoc(findings=[])

    @reg.tool(tier="fast_static")
    def unpriced_pe_tool(
        src: Annotated[ArtifactT, Domain("pe")],
    ) -> Annotated[FindingsDoc, Domain("findings")]:
        return FindingsDoc(findings=[])

    @reg.adapter(dom=("pe:imports", "findings"))
    def imports_to_findings(x: _PeMeta) -> FindingsDoc:
        return FindingsDoc(findings=[])

    costs = {
        "pe_unpack": 0.4,
        "pe_imports": 0.3,
        "pe_audit": 0.2,
        "pe_verdict": 0.1,
        "elf_imports": 0.3,
        "pdf_extract": 0.2,
        "heavy_pe_decomp": 3.5,
        "imports_to_findings": 0.1,
    }
    return reg, lat, costs


def _make_index(reg, lat, constraints=None):
    sig = inspect.signature(RS.ConstraintBitmaskIndex)
    idx = RS.ConstraintBitmaskIndex(reg, lat) if len(sig.parameters) >= 2 else RS.ConstraintBitmaskIndex()
    masks = idx.compile_tool_masks(reg, lat, tool_constraints=constraints)
    return idx, masks


def _call_eligible(idx, ctx, lat):
    sig = inspect.signature(idx.eligible_tools)
    if "lattice" in sig.parameters or len(sig.parameters) >= 2:
        return idx.eligible_tools(ctx, lat)
    return idx.eligible_tools(ctx)


def _call_apply_bitmask(idx, scores, ctx, lat):
    sig = inspect.signature(idx.apply_bitmask)
    if "lattice" in sig.parameters or len(sig.parameters) >= 3:
        return idx.apply_bitmask(scores, ctx, lat)
    return idx.apply_bitmask(scores, ctx)


def case_pure_stdlib_imports() -> dict:
    src = (HERE / "src" / "toolgraph_sec" / "routing" / "retrieval_scaling.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    disallowed = sorted(
        m for m in imported if m not in sys.stdlib_module_names and m not in ALLOWED_REPO_IMPORTS
    )
    return {"imports": sorted(imported), "disallowed": disallowed, "pass": not disallowed}


def case_bitmask_exclusion_and_zeroing() -> dict:
    reg, lat, _ = _build_fixture_graph()
    # 1. Isolated fixture with explicit constraints (OS, capability, approval, domain, banned).
    constraints = {
        "pe_imports": {"os": "win32", "capabilities": frozenset({"rz_bin"})},
        "elf_imports": {"os": "linux", "capabilities": frozenset({"readelf"})},
        "pdf_extract": {"capabilities": frozenset({"pypdf"})},
    }
    idx, masks = _make_index(reg, lat, constraints=constraints)

    # Context: win32, unapproved (blocks heavy_static), has rz_bin capability, PE seed available
    ctx = RS.EnvironmentContext(
        os_name="win32",
        approved=False,
        capabilities=frozenset({"rz_bin"}),
        available_ports=(PortSpec(ArtifactT, "pe"),),
        banned_tools=frozenset({"pe_unpack"}),
        require_priceable=False,
    )
    ctx_mask = idx.context_mask(ctx, lat)
    elig = _call_eligible(idx, ctx, lat)

    raw_scores = {
        "pe_imports": 0.9,
        "pe_unpack": 0.99,       # banned
        "heavy_pe_decomp": 0.95, # unapproved heavy_static
        "elf_imports": 0.98,     # wrong OS AND wrong input domain (elf != pe)
        "pdf_extract": 0.97,     # missing capability AND wrong input domain (pdf != pe)
        "pe_audit": 0.85,        # missing input port (_PeMeta, pe:imports)
    }
    masked = _call_apply_bitmask(idx, raw_scores, ctx, lat)

    # 2. Real registry priceability exclusion for p90=None tools + product_is_subtype check.
    # Register a temporary unmeasured probe tool in REG (cleaned up in finally) so the
    # priceability bitmask check is never vacuous even when optional binaries are absent.
    class _TempProbeDoc(BaseModel):
        v: str

    @planner_runtime.REG.tool(tier="fast_static")
    def _rs_unmeasured_probe(
        src: Annotated[tools_re.ArtifactPath, Domain("pe")],
    ) -> Annotated[_TempProbeDoc, Domain("artifact")]:
        return _TempProbeDoc(v="x")

    try:
        tools_re.TOOL_P90["_rs_unmeasured_probe"] = None
        tools_re.TOOL_COST.pop("_rs_unmeasured_probe", None)
        real_idx, _ = _make_index(planner_runtime.REG, planner_runtime.LAT)
        unmeasured = [
            t for t, p in tools_re.TOOL_P90.items()
            if p is None and t in planner_runtime.REG.nodes
        ]
        real_ctx = RS.EnvironmentContext(
            os_name=sys.platform,
            approved=True,
            capabilities=frozenset(planner_runtime.REG.nodes.keys()),
            available_ports=(PortSpec(tools_re.ArtifactPath, "pe"),),
            require_priceable=True,
        )
        real_elig = _call_eligible(real_idx, real_ctx, planner_runtime.LAT)
        unmeasured_excluded = bool(unmeasured) and all(t not in real_elig for t in unmeasured)

        # Pick a priceable PE/artifact tool that is present in REG
        priceable_pe_tool = next(
            t for t in ("rz_bin_imports", "pefile_imports", "python_entropy", "rz_hash_sha256")
            if t in real_elig
        )
        pe_seed_zeroed = _call_apply_bitmask(
            real_idx,
            {
                priceable_pe_tool: 0.8,
                "_rs_unmeasured_probe": 0.95,
                "audit_elf_sections": 0.9,
                "audit_apk_manifest": 0.9,
            },
            real_ctx,
            planner_runtime.LAT,
        )
    finally:
        planner_runtime.REG.nodes.pop("_rs_unmeasured_probe", None)
        tools_re.TOOL_P90.pop("_rs_unmeasured_probe", None)
        tools_re.TOOL_COST.pop("_rs_unmeasured_probe", None)

    ok = (
        isinstance(masks, dict)
        and isinstance(ctx_mask, int)
        and "pe_imports" in elig
        and "pe_unpack" not in elig
        and "heavy_pe_decomp" not in elig
        and "elf_imports" not in elig
        and "pdf_extract" not in elig
        and "pe_audit" not in elig
        and masked["pe_imports"] == 0.9
        and masked["pe_unpack"] == 0.0
        and masked["heavy_pe_decomp"] == 0.0
        and masked["elf_imports"] == 0.0
        and masked["pdf_extract"] == 0.0
        and masked["pe_audit"] == 0.0
        and unmeasured_excluded
        and pe_seed_zeroed[priceable_pe_tool] == 0.8
        and pe_seed_zeroed["_rs_unmeasured_probe"] == 0.0
        and pe_seed_zeroed["audit_elf_sections"] == 0.0
        and pe_seed_zeroed["audit_apk_manifest"] == 0.0
    )
    return {
        "eligible": sorted(elig),
        "masked_scores": masked,
        "unmeasured_checked": unmeasured,
        "unmeasured_excluded": unmeasured_excluded,
        "pe_seed_zeroed": pe_seed_zeroed,
        "pass": ok,
    }


def case_coarse_to_fine_skips_unselected_groups() -> dict:
    reg, lat, costs = _build_fixture_graph()
    clusters = RS.build_tool_clusters(reg, lat)

    # Every node in registry must belong to exactly one cluster.
    clustered_tools = [t for c in clusters.values() for t in c.tools]
    all_nodes_covered = set(clustered_tools) == set(reg.nodes.keys()) and len(clustered_tools) == len(reg.nodes)

    # Also check clustering on the real REG covers 100% of REG.nodes
    real_clusters = RS.build_tool_clusters(planner_runtime.REG, planner_runtime.LAT)
    real_clustered = [t for c in real_clusters.values() for t in c.tools]
    real_all_covered = set(real_clustered) == set(planner_runtime.REG.nodes.keys())

    # Spy cost_fn: records every tool that is scored during coarse_to_fine_route.
    # Goal is (_VerdictOut, "verdict") from PE seed, or (JsonDoc, "pdf") from PDF seed.
    # Let's test routing for PDF extraction (PortSpec(JsonDoc, "pdf")) with PDF seed:
    # Only the PDF extractor cluster matches/reaches (JsonDoc, "pdf").
    # Tools in verdict_gate / heavy_analysis / adapter / vertical_audit must NOT be scored!
    scored_calls: list[str] = []

    def spy_cost(tool: str) -> float:
        scored_calls.append(tool)
        return costs[tool]

    ctx = RS.EnvironmentContext(
        os_name="win32",
        approved=False,
        capabilities=frozenset(costs.keys()),
        available_ports=(PortSpec(ArtifactT, "pdf"),),
        require_priceable=False,
    )
    res = RS.coarse_to_fine_route(
        seed_ports=(PortSpec(ArtifactT, "pdf"),),
        goal_ports=(PortSpec(JsonDoc, "pdf"),),
        env_ctx=ctx,
        registry=reg,
        lattice=lat,
        cost_fn=spy_cost,
    )

    selected_ids = set(res.selected_clusters)
    non_selected_tools = {
        t
        for cid, cl in clusters.items()
        if cid not in selected_ids
        for t in cl.tools
    }
    scored_non_selected = sorted(t for t in scored_calls if t in non_selected_tools)

    ranked_names = [item[0] if isinstance(item, tuple) else item for item in res.ranked_tools]

    ok = (
        all_nodes_covered
        and real_all_covered
        and len(selected_ids) >= 1
        and len(non_selected_tools) >= 1
        and not scored_non_selected
        and "pdf_extract" in ranked_names
        and "heavy_pe_decomp" in res.excluded_tools
    )
    return {
        "cluster_ids": sorted(clusters.keys()),
        "all_nodes_covered": all_nodes_covered,
        "real_all_covered": real_all_covered,
        "selected_clusters": sorted(selected_ids),
        "ranked_tools": ranked_names,
        "scored_calls": scored_calls,
        "scored_non_selected": scored_non_selected,
        "pass": ok,
    }


def _find_data_seed(tkg, port: PortSpec) -> list[str]:
    port_str = str(port)
    for attr in ("nodes", "adj", "out_edges", "edges"):
        container = getattr(tkg, attr, None)
        if isinstance(container, dict):
            for k in container:
                if k == port_str or k == f"data:{port_str}":
                    return [k]
    return [port_str]


def case_tkg_multihop_and_ppr() -> dict:
    reg, lat, costs = _build_fixture_graph()
    priced_fixture_p90 = {
        "pe_unpack": 0.3,
        "pe_imports": 0.2,
        "pe_audit": 0.15,
        "pe_verdict": 0.1,
        "elf_imports": 0.2,
        "pdf_extract": 0.15,
        "heavy_pe_decomp": 4.0,
    }
    orig_p90 = {k: tools_re.TOOL_P90.get(k) for k in (*priced_fixture_p90, "unpriced_pe_tool")}
    orig_cost = {k: tools_re.TOOL_COST.get(k) for k in (*priced_fixture_p90, "unpriced_pe_tool")}
    had_p90 = {k: k in tools_re.TOOL_P90 for k in (*priced_fixture_p90, "unpriced_pe_tool")}
    had_cost = {k: k in tools_re.TOOL_COST for k in (*priced_fixture_p90, "unpriced_pe_tool")}

    try:
        for name, p90_val in priced_fixture_p90.items():
            tools_re.TOOL_P90[name] = p90_val
            tools_re.TOOL_COST[name] = cost_model.derive_cost(p90_val)
        tools_re.TOOL_P90["unpriced_pe_tool"] = None
        tools_re.TOOL_COST.pop("unpriced_pe_tool", None)

        # (a) require_priceable=False includes tool node in graph, but p90=None edge cost is math.inf
        # and discover_tkg_chains strictly excludes unpriced_pe_tool.
        tkg = RS.build_tkg(reg, lat, domains=sorted(lat.parent.keys()), require_priceable=False)

        seed_ports = (PortSpec(ArtifactT, "pe"),)
        goal_ports = (PortSpec(_VerdictOut, "verdict"),)
        chains = RS.discover_tkg_chains(
            tkg,
            seed_ports,
            goal_ports,
            allowed_tools=frozenset({"pe_imports", "pe_audit", "pe_verdict", "imports_to_findings"}),
            max_hops=8,
        )

        # Verify unpriced_pe_tool edge cost == math.inf and excluded even with require_priceable=False
        unpriced_edges = [
            e for e in getattr(tkg, "edges", [])
            if getattr(e, "src", "") == "tool:unpriced_pe_tool" and getattr(e, "kind", "") == "output"
        ]
        unpriced_inf_cost = bool(unpriced_edges) and all(math.isinf(e.cost) for e in unpriced_edges)
        unpriced_only_chains = RS.discover_tkg_chains(
            tkg,
            seed_ports,
            (PortSpec(FindingsDoc, "findings"),),
            allowed_tools=frozenset({"unpriced_pe_tool"}),
            max_hops=4,
        )
        unpriced_excluded_even_false = unpriced_only_chains == []

        # (b) coarse_to_fine_route with env_ctx.available_ports == () falls back to seed_ports
        empty_avail_ctx = RS.EnvironmentContext(
            os_name="win32",
            approved=False,
            capabilities=frozenset(priced_fixture_p90.keys()),
            available_ports=(),
            require_priceable=True,
        )
        fallback_route = RS.coarse_to_fine_route(
            seed_ports=(PortSpec(ArtifactT, "pdf"),),
            goal_ports=(PortSpec(JsonDoc, "pdf"),),
            env_ctx=empty_avail_ctx,
            registry=reg,
            lattice=lat,
        )
        fallback_ranked = [
            item[0] if isinstance(item, tuple) else item for item in fallback_route.ranked_tools
        ]
        fallback_ok = "pdf_extract" in fallback_ranked

        # Verify PPR normalization with dangling nodes (verdict/sink nodes have out_deg == 0)
        seed_nodes = _find_data_seed(tkg, PortSpec(ArtifactT, "pe"))
        ranks = RS.personalized_pagerank(
            tkg,
            seed_nodes,
            allowed_tools=frozenset({"pe_imports", "pe_audit", "pe_verdict"}),
        )
        rank_sum = sum(ranks.values())
        all_finite = all(math.isfinite(v) and v >= 0.0 for v in ranks.values())
        ppr_sum_ok = abs(rank_sum - 1.0) <= 1e-6

        # (d) personalized_pagerank rejects invalid damping=1.5 / max_iter=-1
        bad_damping_rejected = False
        try:
            RS.personalized_pagerank(tkg, seed_nodes, damping=1.5)
        except ValueError:
            bad_damping_rejected = True

        bad_iter_rejected = False
        try:
            RS.personalized_pagerank(tkg, seed_nodes, max_iter=-1)
        except ValueError:
            bad_iter_rejected = True
    finally:
        for name in (*priced_fixture_p90, "unpriced_pe_tool"):
            if had_p90[name]:
                tools_re.TOOL_P90[name] = orig_p90[name]
            else:
                tools_re.TOOL_P90.pop(name, None)
            if had_cost[name] and orig_cost[name] is not None:
                tools_re.TOOL_COST[name] = orig_cost[name]
            else:
                tools_re.TOOL_COST.pop(name, None)

    # Check multi-hop chain structure: Input -> Tool -> Output -> State
    has_chain = len(chains) >= 1
    first_chain = chains[0] if chains else None
    chain_tools = tuple(first_chain.tools) if first_chain else ()
    reaches_verdict = (
        has_chain
        and "pe_imports" in chain_tools
        and "pe_verdict" in chain_tools
        and len(first_chain.data_hops) >= 2
        and len(first_chain.states) >= 1
    )

    # Test real REG with require_priceable=True: unmeasured tools (p90=None) must NOT appear as tool nodes
    real_tkg = RS.build_tkg(planner_runtime.REG, planner_runtime.LAT, require_priceable=True)
    unmeasured = [t for t, p in tools_re.TOOL_P90.items() if p is None and t in planner_runtime.REG.nodes]
    real_ranks = RS.personalized_pagerank(
        real_tkg,
        _find_data_seed(real_tkg, PortSpec(tools_re.ArtifactPath, "pe")),
    )
    tkg_nodes = getattr(real_tkg, "nodes", getattr(real_tkg, "adj", real_ranks))
    unmeasured_absent = all(f"tool:{t}" not in tkg_nodes and f"tool:{t}" not in real_ranks for t in unmeasured)
    real_sum = sum(real_ranks.values())
    real_sum_ok = abs(real_sum - 1.0) <= 1e-6

    # (c) Multi-input evaluate_verdict requires ExecutionContext to be seeded
    verdict_goal = (PortSpec(VerdictDoc, "artifact"),)
    chains_no_ctx = RS.discover_tkg_chains(
        real_tkg,
        (PortSpec(tools_re.ArtifactPath, "pe"),),
        verdict_goal,
        max_hops=6,
    )
    chains_with_ctx = RS.discover_tkg_chains(
        real_tkg,
        (PortSpec(tools_re.ArtifactPath, "pe"), PortSpec(ExecutionContext, "artifact")),
        verdict_goal,
        max_hops=6,
    )
    ctx_gating_ok = (
        chains_no_ctx == []
        and len(chains_with_ctx) >= 1
        and any("evaluate_verdict" in c.tools for c in chains_with_ctx)
    )

    ok = (
        all_finite
        and ppr_sum_ok
        and reaches_verdict
        and unmeasured_absent
        and real_sum_ok
        and unpriced_inf_cost
        and unpriced_excluded_even_false
        and fallback_ok
        and ctx_gating_ok
        and bad_damping_rejected
        and bad_iter_rejected
    )
    return {
        "chain_count": len(chains),
        "first_chain_tools": chain_tools,
        "first_chain_data_hops": getattr(first_chain, "data_hops", ()),
        "first_chain_states": getattr(first_chain, "states", ()),
        "unpriced_inf_cost": unpriced_inf_cost,
        "unpriced_excluded_even_false": unpriced_excluded_even_false,
        "fallback_empty_available_ports_ok": fallback_ok,
        "ctx_gating_ok": ctx_gating_ok,
        "bad_damping_rejected": bad_damping_rejected,
        "bad_iter_rejected": bad_iter_rejected,
        "ppr_sum": rank_sum,
        "ppr_sum_ok": ppr_sum_ok,
        "real_ppr_sum": real_sum,
        "unmeasured_absent": unmeasured_absent,
        "pass": ok,
    }


def main() -> None:
    checks = {
        "pure_stdlib_imports": case_pure_stdlib_imports(),
        "bitmask_exclusion_and_zeroing": case_bitmask_exclusion_and_zeroing(),
        "coarse_to_fine_skips_unselected_groups": case_coarse_to_fine_skips_unselected_groups(),
        "tkg_multihop_and_ppr": case_tkg_multihop_and_ppr(),
    }
    print(json.dumps(checks, indent=2, ensure_ascii=False, default=str))
    ok = all(section["pass"] for section in checks.values())
    print(f"\nPASS={ok}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
