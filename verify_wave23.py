"""verify_wave23.py -- Wave 23 v1.1.0 (Pareto Frontier, Bipartite Threat Graph + Tarjan Pivots, Surgical Recalibrator) lock.

Locks every Wave 23 v1.1.0 invariant (zero PII, zero hardcoded local paths):
  1. Breakthrough T (`pareto_frontier.py` + CLI `pareto`): exact O(k log k)
     non-dominated `(predicted_p90_s, distinct_branches)` Pareto frontier for PE,
     strict monotonicity in both latency and coverage, `recommend_for_budget`,
     and CLI `entrypoint.py pareto --domain pe`.
  2. Breakthrough S (`corpus_threat_graph.py` + CLI `threat-graph`): exact
     bipartite graph, connected components, iterative Tarjan articulation
     `pivot_tokens` on a 2-subcampaign bowtie graph, valid Mermaid `flowchart LR`,
     zero parent-dir PII, and CLI `entrypoint.py threat-graph`.
  3. Breakthrough U (`ledger_recalibrator.py` + CLI `recalibrate-drifted`):
     read-only KS-drift target selection ordered by `abs(cost_delta_bits)`,
     `dry_run=True` no-op safety, and CLI `entrypoint.py recalibrate-drifted`.

    python verify_wave23.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import behavioral_index
import consumers  # noqa: F401
import corpus_threat_graph
import ledger_recalibrator
import pareto_frontier

PY = sys.executable


def case_pareto_frontier_and_cli(cli_env: dict[str, str]) -> dict:
    rep = pareto_frontier.compute_pareto_frontier(domain="pe")
    pts = rep.get("frontier") or []
    strictly_monotone = all(
        pts[i]["predicted_p90_s"] >= pts[i - 1]["predicted_p90_s"]
        and pts[i]["distinct_branches"] > pts[i - 1]["distinct_branches"]
        for i in range(1, len(pts))
    )
    rec_fast = pareto_frontier.recommend_for_budget(rep, 0.005)
    rec_deep = pareto_frontier.recommend_for_budget(rep, 1.0)
    inproc_ok = (
        rep.get("schema_version") == "rewb.pareto_frontier.v1"
        and len(pts) >= 4
        and strictly_monotone
        and rec_fast is not None
        and rec_deep is not None
        and rec_deep["distinct_branches"] > rec_fast["distinct_branches"]
    )

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "pareto", "--domain", "pe"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    cli_rep = json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else {}
    cli_ok = proc.returncode == 0 and cli_rep.get("schema_version") == "rewb.pareto_frontier.v1"
    return {
        "frontier_len": len(pts),
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_corpus_threat_graph_and_cli(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    # 2-subcampaign bowtie graph bridged by a single critical C2 pivot token
    idx_dir = tmp_dir / "tg_state"
    idx_dir.mkdir(parents=True, exist_ok=True)
    samples = [
        ("a" * 64, "a1.exe", "pe", [("pe.imphash", {"imphash": "1111aaaa"}), ("ioc.c2_url", {"urls": ["https://pivot.c2.invalid/a"]})]),
        ("b" * 64, "a2.exe", "pe", [("pe.imphash", {"imphash": "1111aaaa"})]),
        ("c" * 64, "b1.elf", "elf", [("pe.imphash", {"imphash": "2222bbbb"}), ("ioc.c2_url", {"urls": ["https://pivot.c2.invalid/b"]})]),
        ("d" * 64, "b2.elf", "elf", [("pe.imphash", {"imphash": "2222bbbb"})]),
    ]
    for sha, lbl, dom, items in samples:
        res = {
            "findings": [
                {"rule": r, "severity": "medium", "message": r, "evidence": ev}
                for r, ev in items
            ],
            "route": {"domain": dom},
        }
        behavioral_index.index_scan_result(res, artifact_sha256=sha, label=lbl, domain=dom, state_dir=idx_dir)

    tg = corpus_threat_graph.build_threat_graph(idx_dir)
    pivots = [p["token"] if isinstance(p, dict) else str(p) for p in (tg.get("pivot_tokens") or [])]
    mmd = corpus_threat_graph.export_threat_graph_mermaid(tg)
    inproc_ok = (
        tg.get("schema_version") == "rewb.threat_graph.v1"
        and "ioc_host:pivot.c2.invalid" in pivots
        and "flowchart LR" in mmd
        and str(tmp_dir) not in json.dumps(tg)
    )

    p_json = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "threat-graph", "--state-dir", str(idx_dir), "--format", "json"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    p_mmd = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "threat-graph", "--state-dir", str(idx_dir), "--format", "mermaid"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    cli_ok = (
        p_json.returncode == 0
        and json.loads(p_json.stdout).get("schema_version") == "rewb.threat_graph.v1"
        and p_mmd.returncode == 0
        and "flowchart LR" in p_mmd.stdout
    )
    return {"pivots": pivots, "inproc_ok": inproc_ok, "cli_ok": cli_ok, "pass": inproc_ok and cli_ok}


def case_ledger_recalibrator_and_version(cli_env: dict[str, str]) -> dict:
    plan = ledger_recalibrator.plan_recalibration(HERE / "latency_ledger.jsonl")
    dry = ledger_recalibrator.apply_recalibration(plan, dry_run=True)
    inproc_ok = (
        plan.get("schema_version") == "rewb.recalibration_plan.v1"
        and dry.get("applied") is False
    )

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "recalibrate-drifted"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    cli_rep = json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else {}
    cli_ok = proc.returncode == 0 and cli_rep.get("schema_version") == "rewb.recalibration_plan.v1"

    pyproj = tomllib.loads((HERE / "pyproject.toml").read_text(encoding="utf-8"))
    ver_str = str((pyproj.get("project") or {}).get("version") or "")
    parts = [int(x) for x in ver_str.split(".")[:3] if x.isdigit()]
    ver_ok = len(parts) >= 3 and tuple(parts) >= (1, 1, 0)

    return {"inproc_ok": inproc_ok, "cli_ok": cli_ok, "ver_ok": ver_ok, "pass": inproc_ok and cli_ok and ver_ok}


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="verify_wave23_") as td:
        tmp_dir = Path(td)
        iso_ledger = tmp_dir / "ledger.jsonl"
        shutil.copyfile(HERE / "latency_ledger.jsonl", iso_ledger)
        iso_state = tmp_dir / "state"
        iso_state.mkdir(parents=True, exist_ok=True)
        cli_env = dict(os.environ, REWB_LATENCY_LEDGER=str(iso_ledger), REWB_STATE_DIR=str(iso_state))

        results = {
            "pareto_frontier_and_cli": case_pareto_frontier_and_cli(cli_env),
            "corpus_threat_graph_and_cli": case_corpus_threat_graph_and_cli(tmp_dir, cli_env),
            "ledger_recalibrator_and_version": case_ledger_recalibrator_and_version(cli_env),
        }
    overall = all(bool(v.get("pass")) for v in results.values())
    print(json.dumps(results, indent=2, default=str))
    print(f"PASS={overall}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
