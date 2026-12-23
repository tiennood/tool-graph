"""verify_autonomous_onboarding.py -- Phase 3 regression lock.

Locks every Phase 3 invariant:
  1. cold_probe.py and scan_tools.py import pure Python stdlib + repo modules only.
  2. All onboarded plugins/*.toml declare p90_source="ledger" with zero hardcoded
     p90/cost floats, have real cold samples in latency_ledger.jsonl, and yield
     0 Kendall inversions in cost_model.audit().
  3. Cold-Start Auto-Probe records real cold sample #1 on pass, and refuses/clears
     p90=None + logs reflexion lesson + writes nothing to ledger on fail or missing fixture.
  4. scan_tools.py --report runs cleanly and produces valid JSON inventory.
  5. solver="pddl" matches optimal cost and refuses p90=None tools; zero-weight
     bandit_cost_fn (base / posterior_mean) shifts plans on observed failures and
     returns None for unmeasured tools.
  6. auto_speculative runs cleanly on lattice-equivalent fast_static siblings;
     CLI --autonomous persists bandit_state.json + distiller_state.json under
     REWB_STATE_DIR, auto-compiles macros at min_support=3, and preserves the
     4-key envelope & MCP ["scan"] contract.
  7. Minimal PATH (missing optional binaries diec/ExifTool) keeps 0 inversions
     and zero cost/p90 mismatches.

    python verify_autonomous_onboarding.py
"""
import ast
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Annotated

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import cold_probe
import consumers  # noqa: F401
import cost_model
import latency_ledger
import online_adaptation as OA
import planner_runtime as P
import plugin_loader
import router
import tools_re
from models import ImportsDoc
from typed_graph import REG, Domain, NonEmpty, PortSpec

PY = sys.executable
TMP = Path(tempfile.gettempdir())
SAMPLE_DIR = Path(os.environ.get("REWB_SAMPLE_DIR") or HERE.parent)
PE_SAMPLE = next(
    (p for p in (TMP / "rg_samples" / "orig.exe", HERE / "_twins" / "twin_a.exe", *sorted(SAMPLE_DIR.glob("*.exe"))) if p.is_file()),
    TMP / "rg_samples" / "orig.exe",
)
PDF_SAMPLE = next(
    (p for p in (*sorted(SAMPLE_DIR.glob("*.pdf")), TMP / "rg_bench" / "sample.pdf") if p.is_file()),
    TMP / "rg_bench" / "sample.pdf",
)


def case_pure_stdlib_phase3() -> dict:
    repo_mods = {p.stem for p in HERE.glob("*.py")} | {"toolgraph_sec"}
    report = {}
    for fname in ("cold_probe.py", "scan_tools.py"):
        tree = ast.parse((HERE / "src/toolgraph_sec/tools" / fname).read_text(encoding="utf-8"))
        mods: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mods.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                mods.add(node.module.split(".")[0])
        third_party = sorted(m for m in mods if m not in sys.stdlib_module_names and m not in repo_mods)
        report[fname] = {"third_party": third_party, "ok": not third_party}
    return {"files": report, "pass": all(r["ok"] for r in report.values())}


def case_onboarded_plugins_ledger_backed() -> dict:
    plugin_dir = HERE / "plugins"
    tomls = sorted(plugin_dir.glob("*.toml"))
    bad_manifests = []
    names = []
    for path in tomls:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        tool = raw.get("tool") or {}
        name = tool.get("name")
        names.append(name)
        if tool.get("p90_source") != "ledger" or "p90" in tool or "cost" in tool:
            bad_manifests.append(path.name)

    committed = HERE / "latency_ledger.jsonl"
    samples = latency_ledger.load_samples(committed)
    missing_samples = [n for n in names if not samples.get(n)]
    audit = cost_model.audit()

    ok = (
        len(tomls) >= 8
        and not bad_manifests
        and not missing_samples
        and audit["inversions"] == 0
    )
    return {
        "onboarded_count": len(tomls),
        "names": names,
        "bad_manifests": bad_manifests,
        "missing_samples": missing_samples,
        "audit_tools": audit["tools"],
        "audit_inversions": audit["inversions"],
        "pass": ok,
    }


def case_cold_probe_pass_and_fail() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        ledger = tmp_path / "probe_ledger.jsonl"
        lessons_file = tmp_path / "lessons.jsonl"
        orig_lessons = plugin_loader.LESSONS
        plugin_loader.LESSONS = lessons_file

        @REG.tool
        def _probe_ok_tool(
            f: Annotated[tools_re.ArtifactPath, Domain("pe")],
        ) -> Annotated[tools_re.TextDoc, NonEmpty(), Domain("meta:probe_ok")]:
            return f"ok:{Path(f).name}"

        @REG.tool
        def _probe_fail_tool(
            f: Annotated[tools_re.ArtifactPath, Domain("pe")],
        ) -> Annotated[tools_re.TextDoc, NonEmpty(), Domain("meta:probe_fail")]:
            raise RuntimeError("boom during cold probe")

        @REG.tool
        def _probe_empty_tool(
            f: Annotated[tools_re.ArtifactPath, Domain("pe")],
        ) -> Annotated[tools_re.TextDoc, NonEmpty(), Domain("meta:probe_empty")]:
            return "   "

        @REG.tool
        def _probe_no_fix_tool(
            f: Annotated[tools_re.ArtifactPath, Domain("nonexistent_dom_xyz")],
        ) -> Annotated[tools_re.TextDoc, NonEmpty(), Domain("meta:probe_nofix")]:
            return "never"

        created = ("_probe_ok_tool", "_probe_fail_tool", "_probe_empty_tool", "_probe_no_fix_tool")
        try:
            for n in created:
                tools_re.TOOL_P90[n] = None
                tools_re.TOOL_COST.pop(n, None)

            res_ok = cold_probe.probe_tool("_probe_ok_tool", ledger_path=ledger)
            ok_priceable = cost_model.is_priceable("_probe_ok_tool")
            ok_p90 = tools_re.TOOL_P90.get("_probe_ok_tool")

            res_fail = cold_probe.probe_tool("_probe_fail_tool", ledger_path=ledger)
            fail_priceable = cost_model.is_priceable("_probe_fail_tool")

            res_empty = cold_probe.probe_tool("_probe_empty_tool", ledger_path=ledger)
            empty_priceable = cost_model.is_priceable("_probe_empty_tool")

            res_nofix = cold_probe.probe_tool("_probe_no_fix_tool", ledger_path=ledger)

            # Dangling-intent guard (#67): a failing ledger plugin with [routing].keywords
            # must NOT leak its keyword into router._WORD_OWNER or router.INTENTS.
            fail_toml = tmp_path / "dangling_fail_probe.toml"
            fail_toml.write_text(
                "[tool]\n"
                'name = "dangling_fail_probe"\n'
                'command = ["python", "-c", "import sys; sys.exit(1)", "{input}"]\n'
                'probe = ["-c", "print(1)"]\n'
                'authority = "plugin"\n'
                'p90_source = "ledger"\n'
                'in_domain = "pe"\n'
                'out_py = "TextDoc"\n'
                'out_domain = "meta:dangling_fail"\n'
                "\n[routing]\n"
                'keywords = ["__dangling_probe_kw__"]\n'
                'domains = ["pe"]\n',
                encoding="utf-8",
            )
            dangling_res = plugin_loader.load_toml(fail_toml, auto_probe=True, ledger_path=ledger)
            no_dangling_intent = (
                "__dangling_probe_kw__" not in router._WORD_OWNER
                and "dangling_fail_probe" not in router.INTENTS
                and dangling_res.get("probe", {}).get("status") == "failed"
            )
            REG.nodes.pop("dangling_fail_probe", None)
            tools_re.TOOL_P90.pop("dangling_fail_probe", None)
            tools_re.TOOL_COST.pop("dangling_fail_probe", None)

            recs = latency_ledger.load_records(ledger)
            lessons_text = lessons_file.read_text(encoding="utf-8") if lessons_file.is_file() else ""
        finally:
            plugin_loader.LESSONS = orig_lessons
            for n in created:
                REG.nodes.pop(n, None)
                tools_re.TOOL_P90.pop(n, None)
                tools_re.TOOL_COST.pop(n, None)

    ok = (
        res_ok["status"] == "ok"
        and res_ok["p90_s"] is not None
        and res_ok["p90_s"] > 0.0
        and ok_priceable is True
        and ok_p90 == res_ok["p90_s"]
        and res_fail["status"] == "failed"
        and res_fail["p90_s"] is None
        and fail_priceable is False
        and res_empty["status"] == "failed"
        and res_empty["p90_s"] is None
        and empty_priceable is False
        and res_nofix["status"] == "no_fixture"
        and res_nofix["p90_s"] is None
        and no_dangling_intent
        and len(recs) == 1
        and recs[0]["tool"] == "_probe_ok_tool"
        and recs[0]["source"] == "cold_probe"
        and "cold_probe_failed" in lessons_text
        and "cold_probe_no_fixture" in lessons_text
    )
    return {
        "res_ok": res_ok["status"],
        "res_fail": res_fail["status"],
        "res_empty": res_empty["status"],
        "res_nofix": res_nofix["status"],
        "no_dangling_intent": no_dangling_intent,
        "ledger_entries": len(recs),
        "lessons_logged": "cold_probe_failed" in lessons_text and "cold_probe_no_fixture" in lessons_text,
        "pass": ok,
    }


def case_scan_tools_report() -> dict:
    run = subprocess.run(
        [PY, str(HERE / "scan_tools.py"), "--report"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, timeout=120,
    )
    payload = json.loads(run.stdout) if run.returncode == 0 and run.stdout.strip() else {}
    ok = (
        run.returncode == 0
        and isinstance(payload.get("registered"), list)
        and payload.get("integrated_tools", 0) >= 30
        and "csv_catalog" in payload
        and isinstance(payload.get("runnable_candidates"), list)
        and len(payload["runnable_candidates"]) >= 8
    )
    return {
        "rc": run.returncode,
        "integrated_tools": payload.get("integrated_tools"),
        "csv_present": (payload.get("csv_catalog") or {}).get("present"),
        "runnable_candidates": len(payload.get("runnable_candidates", [])),
        "pass": ok,
    }


def case_solver_pddl_and_bandit_cost() -> dict:
    seeds = {"seed:0": P.Sym("seed:0", PortSpec(tools_re.ArtifactPath, "pe"))}
    goal = PortSpec(ImportsDoc, "pe:imports")
    allow = lambda _t, _s: True  # noqa: E731

    bf = P.plan(goal, dict(seeds), allow, solver="best_first", cache_context="p3-pddl")
    astar = P.plan(goal, dict(seeds), allow, solver="astar", cache_context="p3-pddl")
    pddl = P.plan(goal, dict(seeds), allow, solver="pddl", cache_context="p3-pddl")
    pddl_matches = (
        bf is not None
        and astar is not None
        and pddl is not None
        and abs(pddl[1] - bf[1]) < 1e-6
        and abs(pddl[1] - astar[1]) < 1e-6
    )

    # p90=None strictly refused by solver="pddl" (registered domain so non-vacuous)
    class _PddlUnmeasDoc:
        pass

    u_goal = PortSpec(_PddlUnmeasDoc, "meta:pddl_unmeas")

    @REG.tool(tier="fast_static")
    def _pddl_unmeas_tool(
        f: Annotated[tools_re.ArtifactPath, Domain("pe")],
    ) -> Annotated[_PddlUnmeasDoc, Domain("meta:pddl_unmeas")]:
        return _PddlUnmeasDoc()

    try:
        tools_re.TOOL_P90["_pddl_unmeas_tool"] = 0.05
        tools_re.TOOL_COST["_pddl_unmeas_tool"] = cost_model.derive_cost(0.05)
        pddl_when_measured = P.plan(u_goal, dict(seeds), allow, solver="pddl", cache_context="p3-m")
        tools_re.TOOL_P90["_pddl_unmeas_tool"] = None
        tools_re.TOOL_COST.pop("_pddl_unmeas_tool", None)
        pddl_when_unmeasured = P.plan(u_goal, dict(seeds), allow, solver="pddl", cache_context="p3-u")
        bandit_probe = OA.ContextualThompsonBandit()
        bandit_none = P.bandit_cost_fn(bandit_probe, "pe")("_pddl_unmeas_tool")
    finally:
        REG.nodes.pop("_pddl_unmeas_tool", None)
        tools_re.TOOL_P90.pop("_pddl_unmeas_tool", None)
        tools_re.TOOL_COST.pop("_pddl_unmeas_tool", None)

    # Zero-weight bandit cost feedback: base / posterior_mean shifts plan on failures
    bandit = OA.ContextualThompsonBandit()
    ctx = "pe"
    winner = bf[0][0][0] if bf else "pefile_imports"
    base_winner = tools_re.TOOL_COST[winner]
    cf_unseen = P.bandit_cost_fn(bandit, ctx)
    unseen_exact = cf_unseen(winner) == base_winner

    # Record enough failures on the current winner (table-independent) so
    # base_winner / posterior_mean strictly exceeds the next-cheapest rival.
    rivals = [
        tools_re.TOOL_COST[t]
        for t in ("mmap_pe_imports", "lief_pe_imports", "pefile_imports", "rz_bin_imports")
        if t != winner and t in tools_re.TOOL_COST
    ]
    next_cost = min(rivals)
    n_fail = max(2, math.ceil(next_cost / base_winner) + 2)
    for _ in range(n_fail):
        bandit.update(ctx, winner, ok=False)
    cf = P.bandit_cost_fn(bandit, ctx)
    expected_shifted_cost = base_winner / bandit.posterior_mean(ctx, winner)
    formula_exact = abs((cf(winner) or 0.0) - expected_shifted_cost) < 1e-12

    bf_shifted = P.plan(goal, dict(seeds), allow, solver="best_first", cost_fn=cf)
    astar_shifted = P.plan(goal, dict(seeds), allow, solver="astar", cost_fn=cf)
    pddl_shifted = P.plan(goal, dict(seeds), allow, solver="pddl", cost_fn=cf)

    shifted_ok = (
        bf_shifted is not None and len(bf_shifted[0]) == 1 and bf_shifted[0][0][0] != winner
        and astar_shifted is not None and len(astar_shifted[0]) == 1 and astar_shifted[0][0][0] != winner
        and pddl_shifted is not None and len(pddl_shifted[0]) == 1 and pddl_shifted[0][0][0] != winner
    )
    ok = (
        pddl_matches
        and pddl_when_measured is not None
        and pddl_when_unmeasured is None
        and bandit_none is None
        and unseen_exact
        and formula_exact
        and shifted_ok
    )
    return {
        "pddl_matches_optimum": pddl_matches,
        "pddl_measured_ok": pddl_when_measured is not None,
        "pddl_unmeasured_refused": pddl_when_unmeasured is None,
        "bandit_unmeasured_none": bandit_none is None,
        "bandit_formula_exact": unseen_exact and formula_exact,
        "bandit_shifted_all_solvers": shifted_ok,
        "pass": ok,
    }


def case_auto_speculative_and_autonomous_cli_mcp() -> dict:
    if not PE_SAMPLE.is_file():
        return {"skipped": f"missing {PE_SAMPLE}", "pass": True}

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        iso_ledger = tmp_path / "ledger.jsonl"
        shutil.copy2(HERE / "latency_ledger.jsonl", iso_ledger)
        state_tmp = tmp_path / "state"
        env = dict(
            os.environ,
            REWB_LATENCY_LEDGER=str(iso_ledger),
            REWB_STATE_DIR=str(state_tmp),
        )

        # Direct auto_speculative run on PE imports (pefile_imports <-> rz_bin_imports)
        orig_log = P.LOG
        P.LOG = tmp_path / "runlog.jsonl"
        try:
            spec_run = P.run(
                "p3-spec", PE_SAMPLE, "pe", PortSpec(ImportsDoc, "pe:imports"),
                auto_speculative=True,
            )
        finally:
            P.LOG = orig_log

        # Run CLI --autonomous until min_support=3 compiles a macro (up to 9 runs:
        # Pigeonhole Principle guarantees >= 3 identical plans across up to 4 PE
        # import arms, while breaking early once compiled_macros is populated).
        cli_runs = []
        for _ in range(9):
            proc = subprocess.run(
                [
                    PY, str(HERE / "entrypoint.py"), "scan", str(PE_SAMPLE),
                    "--ask", "kiểm tra mã độc, có API tiêm tiến trình không",
                    "--autonomous",
                ],
                capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=env, timeout=180,
            )
            payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
            cli_runs.append({"rc": proc.returncode, "payload": payload})
            if ((payload.get("execution") or {}).get("autonomous") or {}).get("compiled_macros"):
                break

        bandit_exists = (state_tmp / "bandit_state.json").is_file()
        distiller_exists = (state_tmp / "distiller_state.json").is_file()
        envelopes_exact = all(
            r["rc"] == 0 and sorted(r["payload"]) == ["execution", "findings", "route", "verdict"]
            for r in cli_runs
        )
        run4_auto = (cli_runs[-1]["payload"].get("execution") or {}).get("autonomous") or {}
        macros_compiled = bool(run4_auto.get("compiled_macros"))

        # MCP tools/list stays ["scan"] and supports solver="pddl" + autonomous=True
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {
                    "name": "scan",
                    "arguments": {
                        "path": str(PE_SAMPLE),
                        "ask": "file này có an toàn không",
                        "solver": "pddl",
                        "autonomous": True,
                    },
                },
            },
        ]
        stdin = "\n".join(json.dumps(m) for m in messages) + "\n"
        mcp_proc = subprocess.run(
            [PY, str(HERE / "entrypoint.py"), "--mcp"],
            input=stdin, capture_output=True, text=True, encoding="utf-8",
            cwd=HERE, env=env, timeout=180,
        )
        responses = [json.loads(line) for line in mcp_proc.stdout.splitlines() if line.strip()]
        by_id = {r.get("id"): r for r in responses}
        mcp_tools = [t["name"] for t in by_id.get(2, {}).get("result", {}).get("tools", [])]
        mcp_payload = json.loads(by_id[3]["result"]["content"][0]["text"]) if 3 in by_id else {}
        mcp_auto = (mcp_payload.get("execution") or {}).get("autonomous") or {}

    ok = (
        spec_run["goal_hit"] is True
        and envelopes_exact
        and bandit_exists
        and distiller_exists
        and macros_compiled
        and mcp_proc.returncode == 0
        and mcp_tools == ["scan"]
        and sorted(mcp_payload) == ["execution", "findings", "route", "verdict"]
        and mcp_auto.get("solver") == "pddl"
    )
    return {
        "spec_goal_hit": spec_run["goal_hit"],
        "envelopes_exact": envelopes_exact,
        "bandit_persisted": bandit_exists,
        "distiller_persisted": distiller_exists,
        "compiled_macros": run4_auto.get("compiled_macros"),
        "mcp_tools": mcp_tools,
        "mcp_solver": mcp_auto.get("solver"),
        "pass": ok,
    }


def case_minimal_path_no_regression() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        iso_ledger = Path(tmp) / "ledger.jsonl"
        shutil.copy2(HERE / "latency_ledger.jsonl", iso_ledger)
        parts = os.environ.get("PATH", "").split(os.pathsep)
        stripped = [p for p in parts if "die-engine" not in p.lower() and "exiftool" not in p.lower()]
        env = dict(os.environ, PATH=os.pathsep.join(stripped), REWB_LATENCY_LEDGER=str(iso_ledger))
        script = (
            "import json, planner_runtime, tools_re, cost_model;"
            "rep = cost_model.audit();"
            "bad = [n for n, p in tools_re.TOOL_P90.items() if p is not None"
            " and tools_re.TOOL_COST.get(n) != cost_model.derive_cost(p)];"
            "leaked = [n for n, p in tools_re.TOOL_P90.items() if p is None and n in tools_re.TOOL_COST];"
            "print(json.dumps({'tools': rep['tools'], 'inversions': rep['inversions'],"
            " 'bad': bad, 'leaked': leaked}))"
        )
        run = subprocess.run(
            [PY, "-c", script],
            capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=env, timeout=180,
        )
    payload = {}
    for line in (run.stdout or "").splitlines():
        if line.startswith("{"):
            payload = json.loads(line)
    ok = (
        run.returncode == 0
        and payload.get("tools", 0) > 20
        and payload.get("inversions") == 0
        and payload.get("bad") == []
        and payload.get("leaked") == []
    )
    return {"rc": run.returncode, "payload": payload, "pass": ok}


def main() -> None:
    checks = {
        "pure_stdlib_phase3": case_pure_stdlib_phase3(),
        "onboarded_plugins_ledger_backed": case_onboarded_plugins_ledger_backed(),
        "cold_probe_pass_and_fail": case_cold_probe_pass_and_fail(),
        "scan_tools_report": case_scan_tools_report(),
        "solver_pddl_and_bandit_cost": case_solver_pddl_and_bandit_cost(),
        "auto_speculative_and_autonomous_cli_mcp": case_auto_speculative_and_autonomous_cli_mcp(),
        "minimal_path_no_regression": case_minimal_path_no_regression(),
    }
    print(json.dumps(checks, indent=2, ensure_ascii=False))
    ok = all(section["pass"] for section in checks.values())
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
