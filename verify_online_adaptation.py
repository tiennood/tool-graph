"""verify_online_adaptation.py -- black-box acceptance suite for R5 (online_adaptation.py).

Verifies:
  1. Pure Python stdlib + allowed repo module imports only.
  2. Repository latency_ledger.jsonl is NEVER mutated (SHA-256 unchanged).
  3. ContextualThompsonBandit:
     - shifts selection to optimal empirical arm from online ok/complete signals;
     - enforces strict p90=None refusal & budget_s filtering (ValueError if empty);
     - save/load persistence round-trip.
  4. LinUCB:
     - disjoint ridge A=I prior, (ucb, mean, uncertainty) tuple from score();
     - shifts selection to context-optimal arms across distinct context vectors;
     - rejects out-of-range rewards (< 0.0, > 1.0, NaN, inf) with ValueError;
     - enforces strict p90=None refusal under budget_s;
     - save/load persistence round-trip.
  5. TrajectoryDistiller:
     - compiles recurring 4-5 tool chains (including multi-input BindingRef steps)
       only when ok and support >= min_support;
     - compile_macro is idempotent, registers a callable Node in Registry,
       executes end-to-end in 1 step with post_assert, sets execution_tier to
       highest constituent tier, sums constituent p90s (or keeps None if any
       constituent has p90=None), and persists via save/load.

    python verify_online_adaptation.py
"""
import ast
import hashlib
import json
import os
import random
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Annotated, NewType

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from pydantic import BaseModel

import cost_model
import online_adaptation as OA
from typed_graph import Domain, PortSpec, Registry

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
}

RawPath = NewType("RawPath", str)
AuxTag = NewType("AuxTag", str)


class Step1Doc(BaseModel):
    v: str


class Step2Doc(BaseModel):
    v: str
    n: int


class Step3Doc(BaseModel):
    v: str
    tag: str


class FinalMacroDoc(BaseModel):
    result: str


def _sha256_or_none(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def case_pure_stdlib_imports() -> dict:
    src = (HERE / "src" / "toolgraph_sec" / "routing" / "online_adaptation.py").read_text(encoding="utf-8")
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


def case_thompson_bandit_and_budget_refusal() -> dict:
    bandit = OA.ContextualThompsonBandit()
    candidates = ["arm_bad", "arm_incomplete", "arm_good"]

    for _ in range(15):
        bandit.update("pe", "arm_bad", ok=False, latency_s=0.1, complete=True)
        bandit.update("pe", "arm_incomplete", ok=True, latency_s=0.1, complete=False)
        bandit.update("pe", "arm_good", ok=True, latency_s=0.2, complete=True)

    rng = random.Random(123)
    picks = [bandit.select("pe", candidates, rng=rng) for _ in range(25)]
    good_rate = picks.count("arm_good") / len(picks)

    # Budget & p90=None refusal:
    # arm_good has p90=None -> MUST be refused!
    # arm_bad has p90=2.0 > budget_s=1.0 -> MUST be refused!
    # arm_incomplete has p90=0.5 <= 1.0 -> only feasible candidate!
    p90_map = {"arm_good": None, "arm_bad": 2.0, "arm_incomplete": 0.5}
    budget_pick = bandit.select(
        "pe",
        candidates,
        rng=random.Random(1),
        budget_s=1.0,
        p90_fn=lambda t: p90_map[t],
    )

    empty_refused = False
    try:
        bandit.select(
            "pe",
            ["arm_good", "arm_bad"],
            rng=random.Random(1),
            budget_s=1.0,
            p90_fn=lambda t: p90_map[t],
        )
    except ValueError:
        empty_refused = True

    # Save / Load persistence
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "thompson.jsonl"
        bandit.save(path)
        loaded = OA.ContextualThompsonBandit.load(path)
        loaded_picks = [loaded.select("pe", candidates, rng=random.Random(i)) for i in range(20)]

    ok = (
        good_rate >= 0.8
        and budget_pick == "arm_incomplete"
        and empty_refused
        and loaded_picks.count("arm_good") / len(loaded_picks) >= 0.8
    )
    return {
        "good_rate": good_rate,
        "budget_pick": budget_pick,
        "empty_refused": empty_refused,
        "loaded_good_count": loaded_picks.count("arm_good"),
        "pass": ok,
    }


def case_linucb_rewards_validation_and_persistence() -> dict:
    x_pe = OA.extract_context_features("pe", size_bytes=65536, packing_ratio=0.45)
    x_elf = OA.extract_context_features("elf", size_bytes=32768, packing_ratio=0.50)

    lin = OA.LinUCB()
    ucb0, mean0, unc0 = lin.score("pe_tool", x_pe, alpha=1.0)
    prior_ok = mean0 == 0.0 and unc0 > 0.0 and abs(ucb0 - unc0) < 1e-12

    # Train context-dependent arms: pe_tool wins on x_pe, elf_tool wins on x_elf
    for _ in range(12):
        lin.update("pe_tool", x_pe, 1.0)
        lin.update("elf_tool", x_pe, 0.0)
        lin.update("pe_tool", x_elf, 0.0)
        lin.update("elf_tool", x_elf, 1.0)

    pick_pe = lin.select(x_pe, ["pe_tool", "elf_tool"], alpha=0.5)
    pick_elf = lin.select(x_elf, ["pe_tool", "elf_tool"], alpha=0.5)

    # Reject out-of-range rewards
    bad_rewards = [-0.01, 1.01, float("nan"), float("inf"), float("-inf")]
    rejected_all = True
    for bad in bad_rewards:
        try:
            lin.update("pe_tool", x_pe, bad)
            rejected_all = False
        except ValueError:
            pass

    # p90=None & budget_s refusal
    p90_map = {"pe_tool": None, "elf_tool": 0.4, "slow_tool": 5.0}
    budget_pick = lin.select(
        x_pe,
        ["pe_tool", "elf_tool", "slow_tool"],
        alpha=0.5,
        budget_s=1.0,
        p90_fn=lambda t: p90_map[t],
    )
    empty_refused = False
    try:
        lin.select(
            x_pe,
            ["pe_tool", "slow_tool"],
            alpha=0.5,
            budget_s=1.0,
            p90_fn=lambda t: p90_map[t],
        )
    except ValueError:
        empty_refused = True

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "linucb.json"
        lin.save(path)
        loaded = OA.LinUCB.load(path)
        loaded_pe = loaded.select(x_pe, ["pe_tool", "elf_tool"], alpha=0.5)
        loaded_elf = loaded.select(x_elf, ["pe_tool", "elf_tool"], alpha=0.5)

    ok = (
        len(x_pe) == len(x_elf)
        and all(0.0 <= v <= 1.0 for v in x_pe)
        and prior_ok
        and pick_pe == "pe_tool"
        and pick_elf == "elf_tool"
        and rejected_all
        and budget_pick == "elf_tool"
        and empty_refused
        and loaded_pe == "pe_tool"
        and loaded_elf == "elf_tool"
    )
    return {
        "feature_len": len(x_pe),
        "prior_ok": prior_ok,
        "pick_pe": pick_pe,
        "pick_elf": pick_elf,
        "rejected_bad_rewards": rejected_all,
        "budget_pick": budget_pick,
        "empty_refused": empty_refused,
        "loaded_picks": [loaded_pe, loaded_elf],
        "pass": ok,
    }


def case_trajectory_distillation_and_macro_compile() -> dict:
    reg = Registry()

    @reg.tool(tier="fast_static")
    def m_step1(src: Annotated[RawPath, Domain("pe")]) -> Annotated[Step1Doc, Domain("pe:s1")]:
        return Step1Doc(v=f"s1({src})")

    @reg.tool(tier="heavy_static")
    def m_step2(doc: Annotated[Step1Doc, Domain("pe:s1")]) -> Annotated[Step2Doc, Domain("pe:s2")]:
        return Step2Doc(v=doc.v, n=len(doc.v))

    @reg.tool(tier="fast_static")
    def m_step3(
        doc: Annotated[Step2Doc, Domain("pe:s2")],
        tag: Annotated[AuxTag, Domain("tag")],
    ) -> Annotated[Step3Doc, Domain("pe:s3")]:
        return Step3Doc(v=f"{doc.v}:{doc.n}", tag=str(tag))

    @reg.tool(tier="fast_static")
    def m_step4(doc: Annotated[Step3Doc, Domain("pe:s3")]) -> Annotated[FinalMacroDoc, Domain("verdict")]:
        return FinalMacroDoc(result=f"{doc.v}|{doc.tag}")

    p_raw = PortSpec(RawPath, "pe")
    p_tag = PortSpec(AuxTag, "tag")
    p_s1 = PortSpec(Step1Doc, "pe:s1")
    p_s2 = PortSpec(Step2Doc, "pe:s2")
    p_s3 = PortSpec(Step3Doc, "pe:s3")
    p_fin = PortSpec(FinalMacroDoc, "verdict")

    steps_ok = (
        OA.TrajectoryStep("m_step1", (p_raw,), p_s1, ok=True, latency_s=0.1),
        OA.TrajectoryStep("m_step2", (p_s1,), p_s2, ok=True, latency_s=0.2),
        OA.TrajectoryStep("m_step3", (p_s2, p_tag), p_s3, ok=True, latency_s=0.3),
        OA.TrajectoryStep("m_step4", (p_s3,), p_fin, ok=True, latency_s=0.4),
    )
    bindings_tpl = (
        ("m_step1", (("in", 0),)),
        ("m_step2", (("step", 0),)),
        ("m_step3", (("step", 1), ("in", 1))),
        ("m_step4", (("step", 2),)),
    )

    distiller = OA.TrajectoryDistiller()
    # Two failed records + two ok records -> support=2 < min_support=3 (must NOT compile yet)
    for _ in range(2):
        bad_steps = steps_ok[:-1] + (OA.TrajectoryStep("m_step4", (p_s3,), p_fin, ok=False, latency_s=0.4),)
        distiller.observe(OA.TrajectoryRecord("pe->verdict", bad_steps, bindings_tpl, ok=False))
        distiller.observe(OA.TrajectoryRecord("pe->verdict", steps_ok, bindings_tpl, ok=True))

    before_threshold = distiller.discover_candidates(min_len=4, max_len=5, min_support=3)

    # Third successful observation reaches min_support=3
    distiller.observe(OA.TrajectoryRecord("pe->verdict", steps_ok, bindings_tpl, ok=True))
    candidates = distiller.discover_candidates(min_len=4, max_len=5, min_support=3)

    spec = candidates[0] if candidates else None
    cost_table: dict[str, float] = {}
    p90_table: dict[str, float | None] = {
        "m_step1": 0.1,
        "m_step2": 0.2,
        "m_step3": 0.3,
        "m_step4": 0.4,
    }
    expected_p90_sum = 0.1 + 0.2 + 0.3 + 0.4
    expected_cost = cost_model.derive_cost(expected_p90_sum)

    node1 = OA.compile_macro(spec, reg, cost_table=cost_table, p90_table=p90_table) if spec else None
    # Idempotent second call: must return the existing node without duplicate error
    node2 = OA.compile_macro(spec, reg, cost_table=cost_table, p90_table=p90_table) if spec else None

    macro_out = node1.fn(RawPath("sample.exe"), AuxTag("prod")) if node1 and node1.fn else None

    # Now verify: if ANY constituent has p90=None, compiled macro p90 MUST stay None!
    reg_unmeas = Registry()
    for n in ("m_step1", "m_step2", "m_step3", "m_step4"):
        reg_unmeas.nodes[n] = reg.nodes[n]
    unmeas_p90 = {"m_step1": 0.1, "m_step2": None, "m_step3": 0.3, "m_step4": 0.4}
    unmeas_cost: dict[str, float] = {}
    node_unmeas = OA.compile_macro(spec, reg_unmeas, cost_table=unmeas_cost, p90_table=unmeas_p90) if spec else None

    with tempfile.TemporaryDirectory() as tmp:
        dpath = Path(tmp) / "distiller.json"
        distiller.save(dpath)
        loaded_d = OA.TrajectoryDistiller.load(dpath)
        loaded_cands = loaded_d.discover_candidates(min_len=4, max_len=5, min_support=3)

    ok = (
        before_threshold == []
        and spec is not None
        and spec.tool_sequence == ("m_step1", "m_step2", "m_step3", "m_step4")
        and spec.support_count == 3
        and node1 is not None
        and node2 is node1
        and node1.name in reg.nodes
        and node1.execution_tier == "heavy_static"
        and abs((p90_table.get(node1.name) or 0.0) - expected_p90_sum) < 1e-9
        and abs((cost_table.get(node1.name) or 0.0) - expected_cost) < 1e-9
        and isinstance(macro_out, FinalMacroDoc)
        and macro_out.result == "s1(sample.exe):14|prod"
        and node_unmeas is not None
        and unmeas_p90.get(node_unmeas.name) is None
        and node_unmeas.name not in unmeas_cost
        and len(loaded_cands) == 1
        and loaded_cands[0].tool_sequence == spec.tool_sequence
    )
    return {
        "before_threshold_count": len(before_threshold),
        "macro_name": node1.name if node1 else None,
        "idempotent_same_node": node2 is node1,
        "execution_tier": node1.execution_tier if node1 else None,
        "macro_p90": p90_table.get(node1.name) if node1 else None,
        "macro_cost": cost_table.get(node1.name) if node1 else None,
        "macro_output": macro_out.model_dump() if isinstance(macro_out, FinalMacroDoc) else None,
        "unmeasured_constituent_keeps_none": (
            node_unmeas is not None
            and unmeas_p90.get(node_unmeas.name) is None
            and node_unmeas.name not in unmeas_cost
        ),
        "loaded_candidates": len(loaded_cands),
        "pass": ok,
    }


def case_audit_regressions() -> dict:
    """Permanent regressions for default p90_fn, compile_macro validation, and load/feature errors."""
    # 1. Default p90_fn=None uses cost_model.measured_p90 and refuses binwalk_extract (p90=None)
    tb = OA.ContextualThompsonBandit()
    lin = OA.LinUCB()
    x_pe = OA.extract_context_features("pe", size_bytes=4096, packing_ratio=0.5)

    tb_refused_small = False
    tb_refused_large = False
    try:
        tb.select("pe", ["binwalk_extract"], rng=random.Random(0), budget_s=0.001)
    except ValueError:
        tb_refused_small = True
    try:
        tb.select("pe", ["binwalk_extract"], rng=random.Random(0), budget_s=100.0)
    except ValueError:
        tb_refused_large = True

    lin_refused_small = False
    lin_refused_large = False
    try:
        lin.select(x_pe, ["binwalk_extract"], budget_s=0.001)
    except ValueError:
        lin_refused_small = True
    try:
        lin.select(x_pe, ["binwalk_extract"], budget_s=100.0)
    except ValueError:
        lin_refused_large = True

    # 2. compile_macro rejects invalid specs without mutating p90_table/cost_table
    reg = Registry()

    @reg.tool(tier="fast_static")
    def r_t1(src: Annotated[RawPath, Domain("pe")]) -> Annotated[Step1Doc, Domain("pe:s1")]:
        return Step1Doc(v=str(src))

    p_raw = PortSpec(RawPath, "pe")
    p_s1 = PortSpec(Step1Doc, "pe:s1")

    base_p90: dict[str, float | None] = {"r_t1": 0.25}
    base_cost: dict[str, float] = {"r_t1": cost_model.derive_cost(0.25)}
    p90_snap = dict(base_p90)
    cost_snap = dict(base_cost)

    bad_specs = [
        OA.MacroToolSpec(
            name="bad_empty",
            pattern_key="p",
            tool_sequence=(),
            bindings_template=(),
            in_ports=(p_raw,),
            out_port=p_s1,
            support_count=3,
            execution_tier="fast_static",
        ),
        OA.MacroToolSpec(
            name="bad_tool_mismatch",
            pattern_key="p",
            tool_sequence=("r_t1",),
            bindings_template=(("other_tool", (("in", 0),)),),
            in_ports=(p_raw,),
            out_port=p_s1,
            support_count=3,
            execution_tier="fast_static",
        ),
        OA.MacroToolSpec(
            name="bad_in_oob",
            pattern_key="p",
            tool_sequence=("r_t1",),
            bindings_template=(("r_t1", (("in", 5),)),),
            in_ports=(p_raw,),
            out_port=p_s1,
            support_count=3,
            execution_tier="fast_static",
        ),
        OA.MacroToolSpec(
            name="bad_step_oob",
            pattern_key="p",
            tool_sequence=("r_t1",),
            bindings_template=(("r_t1", (("step", 0),)),),
            in_ports=(p_raw,),
            out_port=p_s1,
            support_count=3,
            execution_tier="fast_static",
        ),
    ]
    rejected_specs: dict[str, bool] = {}
    for bad_spec in bad_specs:
        try:
            OA.compile_macro(bad_spec, reg, cost_table=base_cost, p90_table=base_p90)
            rejected_specs[bad_spec.name] = False
        except ValueError:
            rejected_specs[bad_spec.name] = True

    tables_unmutated = (base_p90 == p90_snap) and (base_cost == cost_snap)

    # 3. extract_context_features NaN/inf, LinUCB.load shape mismatch, TrajectoryDistiller.load bad BindingRef
    bad_packing_rejected = True
    for bad_pr in (float("nan"), float("inf"), float("-inf")):
        try:
            OA.extract_context_features("pe", packing_ratio=bad_pr)
            bad_packing_rejected = False
        except ValueError:
            pass

    lin_bad_shape_rejected = False
    dist_bad_ref_rejected = False
    with tempfile.TemporaryDirectory() as tmp:
        bad_lin_path = Path(tmp) / "bad_linucb.json"
        good_lin = OA.LinUCB()
        good_lin.update("t1", x_pe, 1.0)
        good_lin.save(bad_lin_path)
        bad_lin_payload = json.loads(bad_lin_path.read_text(encoding="utf-8"))
        bad_lin_payload["A"]["t1"] = [[1.0, 0.0], [0.0, 1.0]]  # 2x2 vs n_features/b len
        bad_lin_path.write_text(json.dumps(bad_lin_payload), encoding="utf-8")
        try:
            OA.LinUCB.load(bad_lin_path)
        except ValueError:
            lin_bad_shape_rejected = True

        bad_dist_path = Path(tmp) / "bad_distiller.json"
        good_d = OA.TrajectoryDistiller()
        good_d.observe(
            OA.TrajectoryRecord(
                pattern_key="pe->out",
                steps=(OA.TrajectoryStep("r_t1", (p_raw,), p_s1, ok=True, latency_s=0.1),),
                bindings_template=(("r_t1", (("in", 0),)),),
                ok=True,
            )
        )
        good_d.save(bad_dist_path)
        raw_payload = json.loads(bad_dist_path.read_text(encoding="utf-8"))
        raw_payload["records"][0]["bindings_template"][0][1][0][0] = "bogus_ref_kind"
        bad_dist_path.write_text(json.dumps(raw_payload), encoding="utf-8")
        try:
            OA.TrajectoryDistiller.load(bad_dist_path)
        except ValueError:
            dist_bad_ref_rejected = True

    ok = (
        tb_refused_small
        and tb_refused_large
        and lin_refused_small
        and lin_refused_large
        and all(rejected_specs.values())
        and tables_unmutated
        and bad_packing_rejected
        and lin_bad_shape_rejected
        and dist_bad_ref_rejected
    )
    return {
        "tb_default_p90_refused": tb_refused_small and tb_refused_large,
        "lin_default_p90_refused": lin_refused_small and lin_refused_large,
        "rejected_specs": rejected_specs,
        "tables_unmutated": tables_unmutated,
        "bad_packing_rejected": bad_packing_rejected,
        "lin_bad_shape_rejected": lin_bad_shape_rejected,
        "dist_bad_ref_rejected": dist_bad_ref_rejected,
        "pass": ok,
    }


def main() -> None:
    repo_ledger = HERE / "latency_ledger.jsonl"
    sha_before = _sha256_or_none(repo_ledger)

    # Isolate REWB_LATENCY_LEDGER to a temp copy so nothing touches repo ledger
    orig_env = os.environ.get("REWB_LATENCY_LEDGER")
    with tempfile.TemporaryDirectory() as tmp:
        if orig_env is None:
            iso = Path(tmp) / "latency_ledger.jsonl"
            if repo_ledger.is_file():
                shutil.copy2(repo_ledger, iso)
            os.environ["REWB_LATENCY_LEDGER"] = str(iso)
        try:
            checks = {
                "pure_stdlib_imports": case_pure_stdlib_imports(),
                "thompson_bandit_and_budget_refusal": case_thompson_bandit_and_budget_refusal(),
                "linucb_rewards_validation_and_persistence": case_linucb_rewards_validation_and_persistence(),
                "trajectory_distillation_and_macro_compile": case_trajectory_distillation_and_macro_compile(),
                "audit_regressions": case_audit_regressions(),
            }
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
    ok = all(section["pass"] for section in checks.values())
    print(f"\nPASS={ok}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
