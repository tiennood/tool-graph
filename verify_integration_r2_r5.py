"""verify_integration_r2_r5.py -- end-to-end integration test suite for M5 (R2-R5).

Verifies:
  1. End-to-end R2: router.route(..., retrieval_mode="scaled") & router.route_scaled(...)
     preserve default router.route() and _WORD_OWNER exclusivity invariant.
  2. End-to-end R3: planner_runtime.plan(..., solver="best_first"|"astar"|"idastar"|"mcts")
     returns 2-tuple (steps, cost), keeps distinct plan_cache keys per solver, and
     enforces p90=None refusal across all solvers.
  3. End-to-end R4+R5: planner_runtime.run(..., auto_adapt=True, session_memory=...,
     bandit=..., distiller=...) executes repair backtracking, auto-coercion hooks,
     online bandit updates, and trajectory distillation cleanly.
  4. End-to-end entrypoint.py smoke: analyze() and CLI preserve exact top-level
     JSON envelope keys ["execution", "findings", "route", "verdict"].
  5. REWB_LATENCY_LEDGER and planner_runtime.LOG are temp-isolated so repo
     latency_ledger.jsonl SHA-256 and runlog.jsonl are never mutated.

    python verify_integration_r2_r5.py
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path
from typing import Annotated

HERE = Path(__file__).resolve().parent
TMP = Path(tempfile.gettempdir())
sys.path.insert(0, str(HERE))

from pydantic import BaseModel

import cold_probe
import cost_model
import entrypoint
import online_adaptation as OA
import planner_runtime as P
import router
import runtime_healing as RH
import tools_re
from typed_graph import Domain, PortSpec


def _sha256_or_none(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sample_pe() -> Path | None:
    sample_dir = Path(os.environ.get("REWB_SAMPLE_DIR") or HERE.parent)
    for real_pe in (TMP / "rg_samples" / "orig.exe", HERE / "_twins" / "twin_a.exe", *sorted(sample_dir.glob("*.exe"))):
        if real_pe.is_file():
            return real_pe
    # A DOS stub alone cannot exercise the real imports pipeline. Python and
    # pip may supply a Windows launcher, even on a non-Windows build host.
    launcher = Path(sysconfig.get_path("purelib")) / "pip/_vendor/distlib/t64.exe"
    for candidate in (Path(sys.executable), launcher):
        if candidate.is_file() and cold_probe._is_valid_pe(candidate):
            return candidate
    return None


def _sample_pdf(tmp_dir: Path) -> Path:
    sample_dir = Path(os.environ.get("REWB_SAMPLE_DIR") or HERE.parent)
    for real_pdf in (*sorted(sample_dir.glob("*.pdf")), TMP / "rg_bench" / "sample.pdf"):
        if real_pdf.is_file():
            return real_pdf
    p = tmp_dir / "sample.pdf"
    p.write_bytes(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n")
    return p


def case_router_scaled_mode(pe_sample: Path, pdf_sample: Path) -> dict:
    # Preserve _WORD_OWNER keyword exclusivity invariant
    word_count = sum(len(words) for _, words in router.INTENTS.values())
    word_owner_ok = len(router._WORD_OWNER) == word_count

    q_pe = "kiểm tra mã độc, có API tiêm tiến trình không"
    req_default, trace_default = router.route(q_pe, pe_sample)
    req_scaled, trace_scaled = router.route(q_pe, pe_sample, retrieval_mode="scaled")
    scaled_helper = router.route_scaled(q_pe, pe_sample)
    req_helper = scaled_helper["request"]

    # Impossible goal (PE injection on PDF) must still be refused
    req_bad, _trace_bad = router.route("tìm API tiêm tiến trình trong file này", pdf_sample, retrieval_mode="scaled")

    ok = (
        word_owner_ok
        and req_default.status == "ok"
        and req_scaled.status == "ok"
        and req_helper.status == "ok"
        and [str(g) for g in req_scaled.goals] == [str(g) for g in req_default.goals]
        and [str(g) for g in req_helper.goals] == [str(g) for g in req_default.goals]
        and isinstance(trace_scaled, dict)
        and trace_scaled.get("domain") == "pe"
        and trace_scaled.get("retrieval_mode") == "scaled"
        and isinstance(trace_scaled.get("scaled"), dict)
        and "selected_clusters" in trace_scaled["scaled"]
        and "coarse_to_fine" in scaled_helper
        and "eligible_tools" in scaled_helper
        and req_bad.status in ("empty", "infeasible")
    )
    return {
        "word_owner_ok": word_owner_ok,
        "default_status": req_default.status,
        "scaled_status": req_scaled.status,
        "helper_status": req_helper.status,
        "scaled_trace_keys": sorted(trace_scaled.keys()),
        "bad_combo_status": req_bad.status,
        "pass": ok,
    }


def case_planner_solvers_and_cache_isolation() -> dict:
    goal = router.TARGETS["findings"]
    seeds = {
        "seed:0": P.Sym("seed:0", PortSpec(tools_re.ArtifactPath, "pe")),
    }
    policy = lambda _tool, _sym: True  # noqa: E731

    memo = P._plan_cache()
    memo.clear() if hasattr(memo, "clear") else None

    res_bf = P.plan(goal, dict(seeds), policy, heuristic="hadd", weight=1.0, solver="best_first", cache_context="integ-solvers")
    hits_after_bf = memo.hits

    res_astar = P.plan(goal, dict(seeds), policy, heuristic="hadd", weight=1.0, solver="astar", cache_context="integ-solvers")
    hits_after_astar_1 = memo.hits

    P.plan(goal, dict(seeds), policy, heuristic="hadd", weight=1.0, solver="astar", cache_context="integ-solvers")
    hits_after_astar_2 = memo.hits

    res_idastar = P.plan(goal, dict(seeds), policy, heuristic="hadd", weight=1.0, solver="idastar", max_depth=2, cache_context="integ-solvers")
    res_mcts = P.plan(goal, dict(seeds), policy, heuristic="hadd", weight=1.0, solver="mcts", max_depth=2, cache_context="integ-solvers")

    tuple_shapes_ok = all(
        isinstance(r, tuple) and len(r) == 2 and isinstance(r[0], list) and isinstance(r[1], float)
        for r in (res_bf, res_astar, res_idastar, res_mcts)
    )
    costs_match = (
        res_bf is not None
        and res_astar is not None
        and res_idastar is not None
        and abs(res_astar[1] - res_bf[1]) < 1e-6
        and abs(res_idastar[1] - res_bf[1]) < 1e-6
    )
    cache_isolated = (hits_after_astar_1 == hits_after_bf) and (hits_after_astar_2 > hits_after_astar_1)

    # p90=None refusal across astar / idastar / mcts (use registered domain in LAT for non-vacuity)
    class _UnmeasSolverDoc(BaseModel):
        v: str

    u_goal = PortSpec(_UnmeasSolverDoc, "findings:integ_unmeas")

    @P.REG.tool(tier="fast_static")
    def _integ_unmeasured_tool(
        f: Annotated[tools_re.ArtifactPath, Domain("pe")],
    ) -> Annotated[_UnmeasSolverDoc, Domain("findings:integ_unmeas")]:
        return _UnmeasSolverDoc(v="x")

    try:
        # First verify reachable when measured (non-vacuity check)
        tools_re.TOOL_P90["_integ_unmeasured_tool"] = 0.2
        tools_re.TOOL_COST["_integ_unmeasured_tool"] = cost_model.derive_cost(0.2)
        reachable_when_measured = {
            s: P.plan(u_goal, dict(seeds), policy, solver=s, max_depth=2, cache_context="integ-meas") is not None
            for s in ("astar", "idastar", "mcts")
        }

        # Now clear p90 -> None and verify strict refusal across all 3 solvers
        tools_re.TOOL_P90["_integ_unmeasured_tool"] = None
        tools_re.TOOL_COST.pop("_integ_unmeasured_tool", None)
        refusals = {
            s: P.plan(u_goal, dict(seeds), policy, solver=s, max_depth=2, cache_context="integ-unmeas") is None
            for s in ("astar", "idastar", "mcts")
        }
    finally:
        P.REG.nodes.pop("_integ_unmeasured_tool", None)
        tools_re.TOOL_P90.pop("_integ_unmeasured_tool", None)
        tools_re.TOOL_COST.pop("_integ_unmeasured_tool", None)

    ok = (
        tuple_shapes_ok
        and costs_match
        and cache_isolated
        and all(reachable_when_measured.values())
        and all(refusals.values())
    )
    return {
        "tuple_shapes_ok": tuple_shapes_ok,
        "costs": {
            "best_first": res_bf[1] if res_bf else None,
            "astar": res_astar[1] if res_astar else None,
            "idastar": res_idastar[1] if res_idastar else None,
            "mcts": res_mcts[1] if res_mcts else None,
        },
        "cache_isolated": cache_isolated,
        "reachable_when_measured": reachable_when_measured,
        "p90_none_refusals": refusals,
        "pass": ok,
    }


def case_runtime_healing_and_online_adaptation(pe_sample: Path, tmp_dir: Path) -> dict:
    class _IntegDoc(BaseModel):
        tag: str

    goal = PortSpec(_IntegDoc, "findings:integ")

    @P.REG.tool(tier="fast_static")
    def _integ_bad_producer(
        f: Annotated[tools_re.ArtifactPath, Domain("pe")],
    ) -> Annotated[_IntegDoc, Domain("findings:integ")]:
        raise RuntimeError("simulated primary failure")

    @P.REG.tool(tier="fast_static")
    def _integ_good_producer(
        f: Annotated[tools_re.ArtifactPath, Domain("pe")],
    ) -> Annotated[_IntegDoc, Domain("findings:integ")]:
        return _IntegDoc(tag=f"ok:{Path(str(f)).name}")

    mem = RH.SessionRepairMemory()
    bandit = OA.ContextualThompsonBandit()
    distiller = OA.TrajectoryDistiller()

    orig_log = P.LOG
    P.LOG = tmp_dir / "integ_runlog.jsonl"
    try:
        tools_re.TOOL_P90["_integ_bad_producer"] = 0.05
        tools_re.TOOL_COST["_integ_bad_producer"] = cost_model.derive_cost(0.05)
        tools_re.TOOL_P90["_integ_good_producer"] = 0.25
        tools_re.TOOL_COST["_integ_good_producer"] = cost_model.derive_cost(0.25)

        run_res = P.run(
            "integ-r4-r5",
            pe_sample,
            "pe",
            goal,
            auto_adapt=True,
            session_memory=mem,
            bandit=bandit,
            distiller=distiller,
        )

        # Also test multi-step real PE pipeline feeding TrajectoryDistiller
        verdict_res = P.run(
            "integ-distill",
            pe_sample,
            "pe",
            router.TARGETS["verdict"],
            auto_adapt=True,
            session_memory=mem,
            bandit=bandit,
            distiller=distiller,
        )
    finally:
        P.LOG = orig_log
        for n in ("_integ_bad_producer", "_integ_good_producer"):
            P.REG.nodes.pop(n, None)
            tools_re.TOOL_P90.pop(n, None)
            tools_re.TOOL_COST.pop(n, None)

    bandit_updated = bool(getattr(bandit, "ok", None) or getattr(bandit, "fail", None) or getattr(bandit, "counts", None))
    distiller_observed = len(getattr(distiller, "records", ())) >= 1

    ok = (
        run_res["plan_status"] == "ok_after_repair"
        and run_res["goal_hit"] is True
        and len(mem.history) >= 1
        and mem.fail_counts.get("_integ_bad_producer", 0) >= 1
        and mem.ok_counts.get("_integ_good_producer", 0) >= 1
        and verdict_res["goal_hit"] is True
        and bandit_updated
        and distiller_observed
    )
    return {
        "repair_plan_status": run_res["plan_status"],
        "repair_goal_hit": run_res["goal_hit"],
        "mem_fail_counts": dict(mem.fail_counts),
        "mem_ok_counts": dict(mem.ok_counts),
        "verdict_goal_hit": verdict_res["goal_hit"],
        "bandit_updated": bandit_updated,
        "distiller_observed": distiller_observed,
        "pass": ok,
    }


def case_entrypoint_envelope(pe_sample: Path, tmp_dir: Path) -> dict:
    orig_log = P.LOG
    P.LOG = tmp_dir / "entry_runlog.jsonl"
    try:
        envelope = entrypoint.analyze(pe_sample, ask="file này có an toàn không")
    finally:
        P.LOG = orig_log

    keys_ok = sorted(envelope.keys()) == ["execution", "findings", "route", "verdict"]
    decision_ok = envelope["verdict"].get("decision") in ("allow", "warn", "block", "inconclusive")

    # CLI subprocess smoke using current isolated REWB_LATENCY_LEDGER and temp P.LOG
    cli_log = tmp_dir / "cli_runlog.jsonl"
    cli_run = subprocess.run(
        [
            sys.executable,
            "-c",
            "import pathlib, planner_runtime as P, entrypoint, sys; "
            "P.LOG = pathlib.Path(sys.argv[1]); "
            "sys.exit(entrypoint.main(sys.argv[2:]))",
            str(cli_log),
            "scan",
            str(pe_sample),
            "--ask",
            "file này có an toàn không",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        timeout=600,
    )
    cli_doc = json.loads(cli_run.stdout)
    cli_keys_ok = sorted(cli_doc.keys()) == ["execution", "findings", "route", "verdict"]

    ok = keys_ok and decision_ok and cli_run.returncode in (0, 1, 2, 3) and cli_keys_ok
    return {
        "analyze_keys": sorted(envelope.keys()),
        "analyze_decision": envelope["verdict"].get("decision"),
        "cli_exit": cli_run.returncode,
        "cli_keys": sorted(cli_doc.keys()),
        "pass": ok,
    }


def main() -> None:
    repo_ledger = HERE / "latency_ledger.jsonl"
    sha_before = _sha256_or_none(repo_ledger)

    orig_env = os.environ.get("REWB_LATENCY_LEDGER")
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        if orig_env is None:
            iso = tmp_dir / "latency_ledger.jsonl"
            if repo_ledger.is_file():
                shutil.copy2(repo_ledger, iso)
            os.environ["REWB_LATENCY_LEDGER"] = str(iso)
        try:
            pe_sample = _sample_pe()
            checks = {"planner_solvers_and_cache_isolation": case_planner_solvers_and_cache_isolation()}
            if pe_sample is None:
                checks["pe_cases"] = {"skipped": "no PE fixture for routing, runtime healing or entrypoint"}
            else:
                checks["router_scaled_mode"] = case_router_scaled_mode(pe_sample, _sample_pdf(tmp_dir))
                checks["runtime_healing_and_online_adaptation"] = case_runtime_healing_and_online_adaptation(pe_sample, tmp_dir)
                checks["entrypoint_envelope"] = case_entrypoint_envelope(pe_sample, tmp_dir)
        finally:
            if orig_env is None:
                os.environ.pop("REWB_LATENCY_LEDGER", None)

    sha_after = _sha256_or_none(repo_ledger)
    checks["ledger_unmutated"] = {
        "sha_before": sha_before,
        "sha_after": sha_after,
        "pass": sha_before == sha_after,
    }
    print(json.dumps(checks, indent=2, ensure_ascii=False, default=str))
    ok = all(section["pass"] for section in checks.values() if "skipped" not in section)
    print("\nSKIP=True" if ok and pe_sample is None else f"\nPASS={ok}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
