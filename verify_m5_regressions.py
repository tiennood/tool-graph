"""verify_m5_regressions.py -- Adversarial regression tests for reproduced M5 integration bugs.

Covers:
  1. router.route(..., retrieval_mode="scaled", env_ctx=...) must respect env_ctx
     (e.g. banned_tools) in its feasibility precheck and never emit a banned tool
     in trace["plan"].
  2. planner_runtime.run(..., session_memory=..., distiller=...) must attribute
     step latencies from the winning attempt's steps, not failed earlier attempts.
  3. planner_runtime.execute() must preserve dom="preserve" / AdapterSpec output
     domains on adapter steps inserted by runtime_healing.auto_coerce_plan().
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Annotated

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from pydantic import BaseModel


def _sha256_or_none(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def case_router_scaled_respects_env_ctx_ban(pe_sample: Path, tmp_dir: Path) -> dict:
    import planner_runtime as P
    import retrieval_scaling as RS
    import router

    orig_log = P.LOG
    P.LOG = tmp_dir / "runlog_b1.jsonl"
    try:
        ban_ctx = RS.EnvironmentContext(
            approved=False,
            available_ports=(),
            banned_tools=frozenset({"pefile_imports"}),
            require_priceable=True,
        )
        req, trace = router.route(
            "xem import table",
            pe_sample,
            retrieval_mode="scaled",
            env_ctx=ban_ctx,
        )
    finally:
        P.LOG = orig_log

    plan = trace.get("plan") or []
    tkg_chains = trace.get("scaled", {}).get("tkg_chains", [])
    ok = (
        req.status == "ok"
        and "pefile_imports" not in plan
        and all("pefile_imports" not in chain for chain in tkg_chains)
        and len(plan) == 1
        and plan[0] in ("mmap_pe_imports", "lief_pe_imports", "rz_bin_imports")
        and [plan[0]] in tkg_chains
    )
    return {
        "req_status": req.status,
        "trace_plan": plan,
        "scaled_tkg_chains": tkg_chains,
        "pass": ok,
    }


def case_distiller_uses_winning_attempt_latencies(pe_sample: Path, tmp_dir: Path) -> dict:
    import cost_model
    import online_adaptation as OA
    import planner_runtime as P
    import runtime_healing as RH
    import tools_re
    from typed_graph import Domain, PortSpec

    class _Stage1(BaseModel):
        v: str

    class _Stage2(BaseModel):
        v: str

    goal = PortSpec(_Stage2, "findings:reg_b2_s2")

    @P.REG.tool(tier="fast_static")
    def _reg_b2_bad(
        f: Annotated[tools_re.ArtifactPath, Domain("pe")],
    ) -> Annotated[_Stage1, Domain("findings:reg_b2_s1")]:
        time.sleep(0.06)
        return _Stage1(v="bad")

    @P.REG.tool(tier="fast_static")
    def _reg_b2_good(
        f: Annotated[tools_re.ArtifactPath, Domain("pe")],
    ) -> Annotated[_Stage1, Domain("findings:reg_b2_s1")]:
        time.sleep(0.01)
        return _Stage1(v="good")

    @P.REG.tool(tier="fast_static")
    def _reg_b2_next(
        x: Annotated[_Stage1, Domain("findings:reg_b2_s1")],
    ) -> Annotated[_Stage2, Domain("findings:reg_b2_s2")]:
        time.sleep(0.03)
        if x.v == "bad":
            raise RuntimeError("poisoned intermediate")
        return _Stage2(v="ok")

    orig_log = P.LOG
    P.LOG = tmp_dir / "runlog_b2.jsonl"
    try:
        tools_re.TOOL_P90["_reg_b2_bad"] = 0.01
        tools_re.TOOL_COST["_reg_b2_bad"] = cost_model.derive_cost(0.01)
        tools_re.TOOL_P90["_reg_b2_good"] = 0.20
        tools_re.TOOL_COST["_reg_b2_good"] = cost_model.derive_cost(0.20)
        tools_re.TOOL_P90["_reg_b2_next"] = 0.02
        tools_re.TOOL_COST["_reg_b2_next"] = cost_model.derive_cost(0.02)

        mem = RH.SessionRepairMemory()
        dist = OA.TrajectoryDistiller(lattice=P.LAT, registry=P.REG)
        res = P.run(
            "reg-b2",
            pe_sample,
            "pe",
            goal,
            session_memory=mem,
            distiller=dist,
            max_repairs=5,
        )
    finally:
        P.LOG = orig_log
        for n in ("_reg_b2_bad", "_reg_b2_good", "_reg_b2_next"):
            P.REG.nodes.pop(n, None)
            tools_re.TOOL_P90.pop(n, None)
            tools_re.TOOL_COST.pop(n, None)

    rec = dist.records[0] if dist.records else None
    recorded = [(s.tool, s.latency_s) for s in rec.steps] if rec else []
    winning_good_lat = next(
        (s["latency_s"] for s in res["steps"] if s["tool"] == "_reg_b2_good"), None
    )
    ok = (
        res["plan_status"] == "ok_after_repair"
        and len(recorded) == 2
        and recorded[0][0] == "_reg_b2_good"
        and winning_good_lat is not None
        and abs(recorded[0][1] - winning_good_lat) < 1e-6
    )
    return {
        "plan_status": res["plan_status"],
        "metrics_steps": res["steps"],
        "distiller_recorded": recorded,
        "pass": ok,
    }


def case_execute_preserves_adapter_domain(pe_sample: Path) -> dict:
    import cost_model
    import planner_runtime as P
    import runtime_healing as RH
    import tools_re
    from typed_graph import Domain, OutDomain, PortSpec

    class _RawBox(BaseModel):
        x: int

    class _NormBox(BaseModel):
        x: int

    class _OutBox(BaseModel):
        msg: str

    @P.REG.adapter(dom="preserve")
    def _reg_b3_raw_to_norm(r: _RawBox) -> _NormBox:
        return _NormBox(x=r.x + 1)

    @P.REG.tool(tier="fast_static")
    def _reg_b3_produce(
        f: Annotated[tools_re.ArtifactPath, Domain("pe")],
    ) -> Annotated[_RawBox, Domain("pe")]:
        return _RawBox(x=41)

    @P.REG.tool(tier="fast_static")
    def _reg_b3_consume(
        n: Annotated[_NormBox, Domain("pe")],
    ) -> Annotated[_OutBox, OutDomain("{in0}:imports", allowed={"pe:imports"})]:
        return _OutBox(msg=f"x={n.x}")

    try:
        tools_re.TOOL_P90["_reg_b3_produce"] = 0.01
        tools_re.TOOL_COST["_reg_b3_produce"] = cost_model.derive_cost(0.01)
        tools_re.TOOL_P90["_reg_b3_consume"] = 0.01
        tools_re.TOOL_COST["_reg_b3_consume"] = cost_model.derive_cost(0.01)

        raw_steps = [
            ("_reg_b3_produce", ("seed:0",), "s0"),
            ("_reg_b3_consume", ("s0",), "s1"),
        ]
        init_ports = {"seed:0": PortSpec(tools_re.ArtifactPath, "pe")}
        coerced = RH.auto_coerce_plan(raw_steps, init_ports, P.REG, P.LAT)
        rt = P.Runtime({"seed:0": str(pe_sample)}, dict(init_ports))
        metrics = P.Metrics()
        P.execute(coerced, rt, metrics, "reg-b3")
        coerced_port = str(rt.ports.get(coerced[1][2]))
        consumer_port = str(rt.ports.get("s1"))
    finally:
        for n in ("_reg_b3_raw_to_norm", "_reg_b3_produce", "_reg_b3_consume"):
            P.REG.nodes.pop(n, None)
            P.REG.adapters.pop(n, None)
            tools_re.TOOL_P90.pop(n, None)
            tools_re.TOOL_COST.pop(n, None)
        P.REG._adapter_index.pop((_RawBox, _NormBox), None)

    ok = coerced_port.endswith(", pe)") and consumer_port.endswith(", pe:imports)")
    return {
        "coerced_port": coerced_port,
        "consumer_port": consumer_port,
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
            pe_sample = next(
                (p for p in (Path(tempfile.gettempdir()) / "rg_samples" / "orig.exe", HERE / "_twins" / "twin_a.exe") if p.is_file()),
                tmp_dir / "sample.exe",
            )
            if not pe_sample.is_file():
                pe_sample.write_bytes(b"MZ" + b"\x90" * 512)
            checks = {
                "router_scaled_respects_env_ctx_ban": case_router_scaled_respects_env_ctx_ban(pe_sample, tmp_dir),
                "distiller_uses_winning_attempt_latencies": case_distiller_uses_winning_attempt_latencies(pe_sample, tmp_dir),
                "execute_preserves_adapter_domain": case_execute_preserves_adapter_domain(pe_sample),
            }
        finally:
            if orig_env is None:
                os.environ.pop("REWB_LATENCY_LEDGER", None)

    sha_after = _sha256_or_none(repo_ledger)
    checks["ledger_unmutated"] = {"pass": sha_before == sha_after}
    print(json.dumps(checks, indent=2, ensure_ascii=False, default=str))
    ok = all(section["pass"] for section in checks.values())
    print(f"\nPASS={ok}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
