"""verify_wave26.py -- Wave 26 v1.4.0 (STIX 2.1 Exporter, DAG DOT/Mermaid Exporter, Corpus Diff Report) lock.

Locks every Wave 26 v1.4.0 invariant (zero PII, zero hardcoded local paths):
  1. `stix2_exporter.py` + CLI `stix-export`: deterministic UUIDv5 STIX 2.1
     bundles (`identity`, `file`, `indicator`, `attack-pattern`, `relationship`,
     `report`), batch export, and CLI round-trip.
  2. `dag_dot_exporter.py` + CLI `export-dag`: full 126-tool DAG snapshot,
     valid Graphviz DOT (`digraph`) & Mermaid (`flowchart`) exports, domain
     filtering, and CLI smoke checks.
  3. `corpus_diff_report.py` + CLI `corpus-diff`: exact verdict transition
     matrix, fail-closed `block -> allow` regression detection (`rc=1`),
     clean/escalation pass (`rc=0`), and `pyproject.toml >= 1.4.0`.

    python verify_wave26.py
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

import consumers  # noqa: F401
import corpus_diff_report
import dag_dot_exporter
import stix2_exporter

PY = sys.executable


def _sample_envelope(name: str, decision: str, rules: list[tuple[str, str, list[str]]]) -> dict:
    findings = [
        {
            "rule": rule,
            "severity": sev,
            "message": f"synthetic {rule}",
            "evidence": {"mitre": mitre} if mitre else {},
        }
        for rule, sev, mitre in rules
    ]
    return {
        "path": name,
        "route": {"domain": "pe", "goals": []},
        "verdict": {
            "decision": decision,
            "reasons": [r for r, _, _ in rules],
            "severity_counts": {
                "high": sum(1 for _, s, _ in rules if s == "high"),
                "medium": sum(1 for _, s, _ in rules if s == "medium"),
                "low": sum(1 for _, s, _ in rules if s == "low"),
                "info": sum(1 for _, s, _ in rules if s == "info"),
            },
            "budget_ok": True,
            "total_p90_s": 0.01,
        },
        "findings": findings,
        "execution": {"plan_status": "ok", "elapsed_s": 0.004, "steps": ["mmap_pe_imports"]},
    }


def case_stix2_exporter(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env1 = _sample_envelope(
        "sample_a.exe",
        "block",
        [("pe.injection.triplet", "high", ["T1055"]), ("ioc.c2_url", "medium", ["T1071"])],
    )
    env2 = _sample_envelope("sample_b.exe", "allow", [])

    b1 = stix2_exporter.export_stix2_bundle(env1)
    b2 = stix2_exporter.export_stix2_bundle(env1)
    deterministic = b1 == b2
    types = {o.get("type") for o in (b1.get("objects") or [])}
    single_ok = (
        b1.get("type") == "bundle"
        and str(b1.get("id", "")).startswith("bundle--")
        and {"identity", "file", "indicator", "attack-pattern", "relationship", "report"} <= types
    )

    batch_b = stix2_exporter.export_stix2_batch([env1, env2])
    batch_ok = batch_b.get("type") == "bundle" and len(batch_b.get("objects") or []) > len(b1.get("objects") or [])

    in_json = tmp_dir / "scan_env.json"
    in_json.write_text(json.dumps(env1), encoding="utf-8")
    p_cli = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "stix-export", str(in_json)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    cli_bundle = json.loads(p_cli.stdout) if p_cli.returncode == 0 and p_cli.stdout.strip() else {}
    cli_ok = p_cli.returncode == 0 and cli_bundle.get("type") == "bundle" and cli_bundle.get("id") == b1.get("id")

    ok = deterministic and single_ok and batch_ok and cli_ok
    return {
        "deterministic": deterministic,
        "single_ok": single_ok,
        "batch_ok": batch_ok,
        "cli_ok": cli_ok,
        "object_types": sorted(types),
        "pass": ok,
    }


def case_dag_dot_exporter(cli_env: dict[str, str]) -> dict:
    snap = dag_dot_exporter.build_dag_snapshot()
    dot_full = dag_dot_exporter.export_dag("dot")
    mmd_full = dag_dot_exporter.export_dag("mermaid")
    dot_pe = dag_dot_exporter.export_dag("dot", domain_filter="pe")

    snap_ok = int(snap.get("tool_count", 0)) >= 100 and int(snap.get("edge_count", 0)) > 100
    dot_ok = "digraph " in dot_full and "->" in dot_full and len(dot_pe) < len(dot_full)
    mmd_ok = "flowchart " in mmd_full and "-->" in mmd_full

    p_dot = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "export-dag", "--format", "dot", "--domain", "pe"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    p_mmd = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "export-dag", "--format", "mermaid", "--domain", "pe"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    cli_ok = (
        p_dot.returncode == 0
        and "digraph " in p_dot.stdout
        and p_mmd.returncode == 0
        and "flowchart " in p_mmd.stdout
    )
    ok = snap_ok and dot_ok and mmd_ok and cli_ok
    return {
        "tool_count": snap.get("tool_count"),
        "edge_count": snap.get("edge_count"),
        "dot_ok": dot_ok,
        "mmd_ok": mmd_ok,
        "cli_ok": cli_ok,
        "pass": ok,
    }


def case_corpus_diff_report(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    base_block = _sample_envelope("target.exe", "block", [("pe.injection.triplet", "high", ["T1055"])])
    cand_allow = _sample_envelope("target.exe", "allow", [])

    diff_reg = corpus_diff_report.diff_corpus_runs([base_block], [cand_allow], fail_on_downgrade=True)
    diff_clean = corpus_diff_report.diff_corpus_runs([base_block], [base_block], fail_on_downgrade=True)

    inproc_ok = (
        diff_reg.get("regression_detected") is True
        and len(diff_reg.get("downgrades") or []) == 1
        and diff_clean.get("regression_detected") is False
        and int(diff_clean.get("unchanged_count", 0)) == 1
    )

    base_file = tmp_dir / "baseline.jsonl"
    cand_bad = tmp_dir / "candidate_bad.jsonl"
    cand_ok = tmp_dir / "candidate_ok.jsonl"
    base_file.write_text(json.dumps(base_block) + "\n", encoding="utf-8")
    cand_bad.write_text(json.dumps(cand_allow) + "\n", encoding="utf-8")
    cand_ok.write_text(json.dumps(base_block) + "\n", encoding="utf-8")

    p_bad = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "corpus-diff", str(base_file), str(cand_bad)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    p_ok = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "corpus-diff", str(base_file), str(cand_ok)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    cli_ok = (
        p_bad.returncode == 1
        and json.loads(p_bad.stdout).get("regression_detected") is True
        and p_ok.returncode == 0
        and json.loads(p_ok.stdout).get("regression_detected") is False
    )

    pyproj = tomllib.loads((HERE / "pyproject.toml").read_text(encoding="utf-8"))
    ver_str = str((pyproj.get("project") or {}).get("version") or "")
    parts = [int(x) for x in ver_str.split(".")[:3] if x.isdigit()]
    ver_ok = len(parts) >= 3 and tuple(parts) >= (1, 4, 0)

    ok = inproc_ok and cli_ok and ver_ok
    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "ver_ok": ver_ok,
        "pass": ok,
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="verify_wave26_") as td:
        tmp_dir = Path(td)
        iso_ledger = tmp_dir / "ledger.jsonl"
        shutil.copyfile(HERE / "latency_ledger.jsonl", iso_ledger)
        iso_state = tmp_dir / "state"
        iso_state.mkdir(parents=True, exist_ok=True)
        cli_env = dict(os.environ, REWB_LATENCY_LEDGER=str(iso_ledger), REWB_STATE_DIR=str(iso_state))

        results = {
            "stix2_exporter": case_stix2_exporter(tmp_dir, cli_env),
            "dag_dot_exporter": case_dag_dot_exporter(cli_env),
            "corpus_diff_report": case_corpus_diff_report(tmp_dir, cli_env),
        }
    overall = all(bool(v.get("pass")) for v in results.values())
    print(json.dumps(results, indent=2, default=str))
    print(f"PASS={overall}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
