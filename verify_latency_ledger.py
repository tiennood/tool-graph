"""verify_latency_ledger.py -- regression lock for empirical p90 and p90=None refusal.

Locks every invariant of the measurement-driven latency layer:
  * latency_ledger.py uses only the stdlib, local ._paths and optional orjson;
  * empirical_p90 uses exact ceil(0.9 * n) order statistic and returns None for n=0;
  * cached and failed samples are excluded from cold p90;
  * with an empty ledger, all 6 previously-guessed tools have p90=None and no price;
  * unmeasured tools are excluded from plan()/_rpg(), refused by the budget gate
    and map_elites.predicted_p90(), and never crash graph_fingerprint() or ACI;
  * plugin_loader rejects manifests missing positive measured cost/p90;
  * the committed ledger covers the five required tools and every registered tool
    except binwalk_extract, which may lack a cold sample.

    python verify_latency_ledger.py
"""
import ast
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import ModuleType
from typing import Annotated

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import cost_model
import latency_ledger
import map_elites as M
import plan_cache
import planner_runtime as P
import plugin_loader
import tools_re
from pricing_contract import unexpected_router_issues, unexpected_unpriceable
from typed_graph import REG, ACICostCalibrator, Domain, ExecutionEvidence, PortSpec
from verdict import decide

SIX_TARGETS = (
    "apktool_decode",
    "ghidra_functions",
    "die_scan",
    "capa_scan",
    "binwalk_extract",
    "pypdf_text",
)
RUNNABLE_FIVE = ("apktool_decode", "capa_scan", "die_scan", "ghidra_functions", "pypdf_text")
ALLOWED_LEDGER_NATIVE = frozenset({"orjson"})


def case_pure_stdlib() -> dict:
    tree = ast.parse((HERE / "src/toolgraph_sec/core/latency_ledger.py").read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.level:
            modules = [node.module] if node.module else [alias.name for alias in node.names]
            imported.update("." * node.level + module for module in modules)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    non_stdlib = sorted(
        m for m in imported
        if m != "._paths" and m not in sys.stdlib_module_names and m not in ALLOWED_LEDGER_NATIVE
    )
    return {"imports": sorted(imported), "non_stdlib": non_stdlib, "pass": not non_stdlib}


def case_exact_order_statistic() -> dict:
    expected = {
        0: None,
        1: 1.0,
        2: 2.0,
        9: 9.0,
        10: 9.0,
        11: 10.0,
        100: 90.0,
    }
    got = {}
    for n, want in expected.items():
        seq = [float(i) for i in range(1, n + 1)]
        rev = list(reversed(seq))
        p_asc = latency_ledger.empirical_p90(seq)
        p_rev = latency_ledger.empirical_p90(rev)
        got[str(n)] = {"asc": p_asc, "rev": p_rev, "expected": want, "ok": p_asc == want and p_rev == want}
    return {"cases": got, "pass": all(row["ok"] for row in got.values())}


def case_cache_and_failure_exclusion() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        ledger = Path(tmp) / "ledger.jsonl"
        latency_ledger.record("demo_tool", 1.5, cached=False, ok=True, input_bytes=100, source="test", path=ledger)
        latency_ledger.record("demo_tool", 2.5, cached=False, ok=True, input_bytes=200, source="test", path=ledger)
        # Fast cache hit & failed run must NOT corrupt cold p90 (expected ceil(0.9*2)=2 -> 2.5)
        latency_ledger.record("demo_tool", 0.001, cached=True, ok=True, input_bytes=100, source="test", path=ledger)
        latency_ledger.record("demo_tool", 99.0, cached=False, ok=False, input_bytes=100, source="test", path=ledger)
        # Tool with ONLY cached and failed runs -> None
        latency_ledger.record("only_cached", 0.002, cached=True, ok=True, source="test", path=ledger)
        latency_ledger.record("only_failed", 5.0, cached=False, ok=False, source="test", path=ledger)

        p90_demo = latency_ledger.tool_p90("demo_tool", path=ledger)
        p90_cached = latency_ledger.tool_p90("only_cached", path=ledger)
        p90_failed = latency_ledger.tool_p90("only_failed", path=ledger)
        all_p90s = latency_ledger.load_p90s(ledger)

        bad_rejected = True
        for bad in (0.0, -0.5, None, True, float("nan"), float("inf")):
            try:
                latency_ledger.record("bad_tool", bad, path=ledger)  # type: ignore[arg-type]
                bad_rejected = False
            except ValueError:
                pass
    ok = (
        p90_demo == 2.5
        and p90_cached is None
        and p90_failed is None
        and all_p90s == {"demo_tool": 2.5}
        and bad_rejected
    )
    return {
        "p90_demo": p90_demo,
        "p90_cached": p90_cached,
        "p90_failed": p90_failed,
        "all_p90s": all_p90s,
        "bad_rejected": bad_rejected,
        "pass": ok,
    }


def case_empty_ledger_refuses_all_tools() -> dict:
    """With an empty ledger, ZERO tools may have a guessed p90 or derived cost."""
    with tempfile.TemporaryDirectory() as tmp:
        empty = Path(tmp) / "empty_ledger.jsonl"
        env = dict(os.environ, REWB_LATENCY_LEDGER=str(empty), REWB_COST__DERIVE_FROM_P90="1")
        script = (
            "import json, planner_runtime, tools_re, cost_model;"
            "from typed_graph import REG;"
            f"targets={list(SIX_TARGETS)!r};"
            "rep=cost_model.audit();"
            "all_known=sorted(set(tools_re.TOOL_P90) | set(REG.nodes));"
            "non_none=[n for n in all_known if tools_re.TOOL_P90.get(n) is not None];"
            "still_priced=sorted(tools_re.TOOL_COST);"
            "print(json.dumps({"
            "'total_known': len(all_known),"
            "'non_none': non_none,"
            "'still_priced': still_priced,"
            "'tools_compared': rep['tools'],"
            "'unpriceable_count': len(rep['unpriceable']),"
            "'six_all_unpriceable': all(t in rep['unpriceable'] for t in targets),"
            "'inversions': rep['inversions']"
            "}))"
        )
        run = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True, text=True, cwd=HERE, env=env, timeout=600,
        )
    payload = {}
    for line in (run.stdout or "").splitlines():
        if line.startswith("{"):
            payload = json.loads(line)
    ok = (
        run.returncode == 0
        and payload.get("total_known", 0) >= 28
        and payload.get("non_none") == []
        and payload.get("still_priced") == []
        and payload.get("tools_compared") == 0
        and payload.get("unpriceable_count") == payload.get("total_known")
        and payload.get("six_all_unpriceable") is True
        and payload.get("inversions") == 0
    )
    return {"rc": run.returncode, "payload": payload, "pass": ok}


def case_unmeasured_refusal_end_to_end() -> dict:
    class _UnmeasuredDoc:
        pass

    goal = PortSpec(_UnmeasuredDoc, "probe:unmeasured")

    @REG.tool
    def unmeasured_probe(
        f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
    ) -> Annotated[_UnmeasuredDoc, Domain("probe:unmeasured")]:
        return _UnmeasuredDoc()

    orig_plan = P.plan
    try:
        # Even if an explicit cost exists, p90=None must refuse planning & scoring.
        tools_re.TOOL_COST["unmeasured_probe"] = 0.1
        tools_re.TOOL_P90["unmeasured_probe"] = None

        priceable = cost_model.is_priceable("unmeasured_probe")
        seed = {"seed:0": P.Sym("seed:0", PortSpec(tools_re.ArtifactPath, "artifact"))}
        planned = P.plan(goal, dict(seed), lambda _t, _s: True, heuristic="hadd")

        try:
            M.predicted_p90(["unmeasured_probe"])
            map_elites_refused = False
        except ValueError:
            map_elites_refused = True

        fp_none = plan_cache.graph_fingerprint(REG.nodes, tools_re.TOOL_COST, tools_re.TOOL_P90)
        p90_measured = dict(tools_re.TOOL_P90, unmeasured_probe=0.25)
        fp_measured = plan_cache.graph_fingerprint(REG.nodes, tools_re.TOOL_COST, p90_measured)

        aci = ACICostCalibrator()
        aci.observe(ExecutionEvidence(
            run_id="t",
            node="unmeasured_probe",
            context_key="ctx",
            error_class="none",
            pred_p90_latency=None,
            actual_latency=0.5,
        ))
        aci_skipped = len(aci.residuals["unmeasured_probe"]) == 0

        # Direct budget-gate refusal if a step with p90=None ever reaches run().
        def _fake_plan(*_args, **_kwargs):
            return ([("unmeasured_probe", ("seed:0",), "unmeasured_probe#0:0")], 0.1)

        P.plan = _fake_plan
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "dummy.bin"
            sample.write_bytes(b"hello")
            orig_log = P.LOG
            P.LOG = Path(tmp) / "runlog.jsonl"
            try:
                gate_res = P.run("unmeasured-gate", sample, "artifact", goal, max_p90_budget=10.0)
            finally:
                P.LOG = orig_log
        gate_verdict = decide(None, gate_res["plan_status"], gate_res["predicted_p90_s"], 10.0)
    finally:
        P.plan = orig_plan
        REG.nodes.pop("unmeasured_probe", None)
        tools_re.TOOL_COST.pop("unmeasured_probe", None)
        tools_re.TOOL_P90.pop("unmeasured_probe", None)

    ok = (
        priceable is False
        and planned is None
        and map_elites_refused
        and fp_none != fp_measured
        and aci_skipped
        and gate_res["plan_status"] == "unmeasured_p90:unmeasured_probe"
        and gate_res["steps"] == []
        and gate_verdict.decision == "inconclusive"
    )
    return {
        "priceable": priceable,
        "planned": planned,
        "map_elites_refused": map_elites_refused,
        "fp_changed_on_measurement": fp_none != fp_measured,
        "aci_skipped_none": aci_skipped,
        "gate_status": gate_res["plan_status"],
        "gate_decision": gate_verdict.decision,
        "pass": ok,
    }


def case_plugin_loader_rejects_unmeasured() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        auto = Path(tmp) / "auto"
        auto.mkdir()
        original = plugin_loader.AUTO_DIR, plugin_loader.PLUGIN_DIR
        plugin_loader.AUTO_DIR = auto
        plugin_loader.PLUGIN_DIR = Path(tmp)
        try:
            def _write(name: str, extra: str) -> Path:
                p = auto / f"{name}.toml"
                p.write_text(
                    "[tool]\n"
                    f'name = "{name}"\n'
                    'command = ["python", "-c", "print(1)", "{input}"]\n'
                    'probe = ["-c", "print(1)"]\n'
                    'authority = "auto_plugin"\n'
                    'out_py = "FindingsDoc"\n'
                    'out_domain = "findings:probe"\n'
                    f"{extra}\n",
                    encoding="utf-8",
                )
                return p

            missing_p90 = plugin_loader.load_toml(_write("no_p90", "cost = 0.2"))
            zero_p90 = plugin_loader.load_toml(_write("zero_p90", "cost = 0.2\np90 = 0.0"))
            bool_p90 = plugin_loader.load_toml(_write("bool_p90", "cost = 0.2\np90 = true"))
        finally:
            plugin_loader.AUTO_DIR, plugin_loader.PLUGIN_DIR = original
            for n in ("no_p90", "zero_p90", "bool_p90"):
                REG.nodes.pop(n, None)
                tools_re.TOOL_COST.pop(n, None)
                tools_re.TOOL_P90.pop(n, None)
    ok = (
        missing_p90["status"].startswith("rejected")
        and zero_p90["status"].startswith("rejected")
        and bool_p90["status"].startswith("rejected")
    )
    return {
        "missing_p90": missing_p90["status"],
        "zero_p90": zero_p90["status"],
        "bool_p90": bool_p90["status"],
        "pass": ok,
    }


def case_registered_pricing_contract() -> dict:
    missing = ["z", "binwalk_extract", "die_scan", "a", "a"]
    unexpected = unexpected_unpriceable(missing, {"a", "z", "binwalk_extract"})
    tools = ModuleType("optional_tools")
    tools.DIE_EXE = tools.GHIDRA_HEADLESS = None
    packing = "packing: py type PackingDoc is not produced by any node (py axis)"
    functions = "functions: py type FunctionsDoc is not produced by any node (py axis)"
    domain = "packing: domain mismatch"
    issues = unexpected_router_issues([packing, functions, domain], set(), tools)
    tools.DIE_EXE = "available"
    retained = unexpected_router_issues([packing, functions], {"ghidra_functions"}, tools)
    return {
        "unexpected_unpriceable": unexpected,
        "pass": unexpected == ["a", "z"] and issues == [domain] and retained == [packing, functions],
    }


def case_committed_ledger_integrity() -> dict:
    committed = HERE / "latency_ledger.jsonl"
    samples = latency_ledger.load_samples(committed)
    p90s = latency_ledger.load_p90s(committed)
    registered = sorted(name for name, node in REG.nodes.items() if node.kind == "tool")
    missing_registered = [t for t in registered if not samples.get(t) or p90s.get(t, 0.0) <= 0.0]
    unexpected = unexpected_unpriceable(missing_registered, registered)
    counts_six = {t: len(samples.get(t, [])) for t in SIX_TARGETS}
    ok = (
        committed.is_file()
        and len(registered) > 10
        and not unexpected
        and all(counts_six[t] >= 1 and p90s.get(t, 0.0) > 0.0 for t in RUNNABLE_FIVE)
    )
    return {
        "registered_tools": len(registered),
        "total_cold_samples": sum(len(v) for v in samples.values()),
        "missing_registered": missing_registered,
        "unexpected_unpriceable": unexpected,
        "six_counts": counts_six,
        "pass": ok,
    }


def main() -> int:
    checks = {
        "pure_stdlib": case_pure_stdlib(),
        "exact_order_statistic": case_exact_order_statistic(),
        "cache_and_failure_exclusion": case_cache_and_failure_exclusion(),
        "empty_ledger_refuses_all_tools": case_empty_ledger_refuses_all_tools(),
        "unmeasured_refusal_end_to_end": case_unmeasured_refusal_end_to_end(),
        "plugin_loader_rejects_unmeasured": case_plugin_loader_rejects_unmeasured(),
        "registered_pricing_contract": case_registered_pricing_contract(),
        "committed_ledger_integrity": case_committed_ledger_integrity(),
    }
    print(json.dumps(checks, indent=2, ensure_ascii=False))
    ok = all(section["pass"] for section in checks.values())
    print(f"\nPASS={ok}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
