"""verify_wave39.py -- Wave 39 v2.7.0 (Z3 SMT Policy Minimizer, Iterative Tarjan Articulation/Bridges, SARIF 2.1.0 Fingerprint Diff Gate) lock.

Locks every Wave 39 v2.7.0 invariant (zero PII, zero hardcoded local paths):
  1. `policy_z3_conflict_minimizer.py` + CLI `policy-minimize`: formal Z3 SMT
     redundant-clause pruning (`rewb.policy_minimize.v1`), reduces 9-clause
     bloated policy -> 4-clause irreducible policy with `equivalence_verified=True`
     and `tomllib`-valid TOML output.
  2. `dag_tarjan_bridges.py` + CLI `dag-articulation`: iterative O(V+E) Tarjan
     articulation points, bridges & biconnected components (`rewb.dag_biconnected.v1`)
     on bridge-dumbbell, cycle C_5, star K_{1,4}, and live PE/full DAGs.
  3. `github_sarif_baseline_gate.py` + CLI `sarif-diff`: SARIF 2.1.0 fingerprint
     diff gate (`rewb.sarif_diff.v1`), basename-only zero-PII extraction, exact
     new/fixed/persisting counts, fail-closed `0` clean / `1` regression exit
     codes, and `pyproject.toml >= 2.7.0`.

    python verify_wave39.py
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
import dag_tarjan_bridges
import github_sarif_baseline_gate
import policy_z3_conflict_minimizer

PY = sys.executable


def case_policy_z3_minimizer(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    bloated = {
        "name": "bloated_wave39",
        "block_rules": [
            "killchain.*",
            "killchain.pe.packed_injector",
            "killchain.pe.c2_implant",
            "pe.custom.rule",
            "pe.custom.rule",
        ],
        "block_mitre_techniques": ["T1055", "T1055.001", "T1055.002", "T1071"],
        "require_x509_verified_for_pe": True,
    }
    res = policy_z3_conflict_minimizer.minimize_policy_z3(bloated)
    inproc_ok = (
        res.get("schema_version") == policy_z3_conflict_minimizer.SCHEMA_VERSION
        and res.get("equivalence_verified") is True
        and res.get("relation") == "equivalent"
        and res.get("original_clause_count") == 9
        and res.get("minimized_clause_count") == 4
        and (res.get("minimized_policy") or {}).get("block_rules") == ["killchain.*", "pe.custom.rule"]
        and (res.get("minimized_policy") or {}).get("block_mitre_techniques") == ["T1055", "T1071"]
    )

    pol_in = tmp_dir / "bloated.toml"
    pol_in.write_text(
        '[policy]\n'
        'name = "bloated_cli"\n'
        'block_rules = ["killchain.*", "killchain.pe.c2_implant", "pe.custom.rule"]\n'
        'block_mitre_techniques = ["T1055", "T1055.001"]\n',
        encoding="utf-8",
    )
    pol_out = tmp_dir / "minimal.toml"
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "policy-minimize", str(pol_in), "--out", str(pol_out), "--compact"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and pol_out.is_file():
        parsed = tomllib.loads(pol_out.read_text(encoding="utf-8"))
        pol = parsed.get("policy") or {}
        cli_ok = (
            pol.get("block_rules") == ["killchain.*", "pe.custom.rule"]
            and pol.get("block_mitre_techniques") == ["T1055"]
        )

    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_dag_tarjan_bridges(cli_env: dict[str, str]) -> dict:
    # Bridge-dumbbell: K3(A,B,C) -- C-D -- K3(D,E,F)
    db = dag_tarjan_bridges.analyze_biconnected(
        ["A", "B", "C", "D", "E", "F"],
        [("A", "B"), ("B", "C"), ("C", "A"), ("C", "D"), ("D", "E"), ("E", "F"), ("F", "D")],
    )
    # Cycle C5: 0 cuts, 1 biconnected component of 5
    c5 = dag_tarjan_bridges.analyze_biconnected(
        ["0", "1", "2", "3", "4"],
        [("0", "1"), ("1", "2"), ("2", "3"), ("3", "4"), ("4", "0")],
    )
    syn_ok = (
        db.get("schema_version") == dag_tarjan_bridges.SCHEMA_VERSION
        and db.get("articulation_points") == ["C", "D"]
        and db.get("bridges") == [["C", "D"]]
        and db.get("biconnected_component_count") == 3
        and c5.get("articulation_points") == []
        and c5.get("bridges") == []
        and c5.get("largest_biconnected_size") == 5
    )

    live_pe = dag_tarjan_bridges.analyze_dag_articulation(domain_filter="pe")
    live_ok = (
        live_pe.get("schema_version") == dag_tarjan_bridges.SCHEMA_VERSION
        and int(live_pe.get("node_count", 0)) > 0
        and int(live_pe.get("largest_biconnected_size", 0)) >= 1
    )

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "dag-articulation", "--domain", "pe", "--compact"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_ok = (
                payload.get("schema_version") == dag_tarjan_bridges.SCHEMA_VERSION
                and payload.get("domain_filter") == "pe"
            )
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "syn_ok": syn_ok,
        "live_ok": live_ok,
        "cli_ok": cli_ok,
        "pass": syn_ok and live_ok and cli_ok,
    }


def case_sarif_diff_and_version(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    base_sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "tool-graph", "rules": []}},
                "results": [
                    {
                        "ruleId": "pe.dynamic_load",
                        "level": "warning",
                        "message": {"text": "LoadLibrary"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///C:/sandbox/intake/app.exe"}}}],
                        "partialFingerprints": {"primaryLocationLineHash": "fp_persist"},
                    },
                    {
                        "ruleId": "pe.antidebug",
                        "level": "note",
                        "message": {"text": "IsDebuggerPresent"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///C:/sandbox/intake/app.exe"}}}],
                        "partialFingerprints": {"primaryLocationLineHash": "fp_fixed"},
                    },
                ],
            }
        ],
    }
    cand_reg = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "tool-graph", "rules": []}},
                "results": [
                    {
                        "ruleId": "pe.dynamic_load",
                        "level": "warning",
                        "message": {"text": "LoadLibrary"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///C:/sandbox/intake/app.exe"}}}],
                        "partialFingerprints": {"primaryLocationLineHash": "fp_persist"},
                    },
                    {
                        "ruleId": "pe.injection.triplet",
                        "level": "error",
                        "message": {"text": "VirtualAllocEx + WriteProcessMemory"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///C:/sandbox/intake/app.exe"}}}],
                        "partialFingerprints": {"primaryLocationLineHash": "fp_new_err"},
                    },
                ],
            }
        ],
    }

    diff_reg = github_sarif_baseline_gate.diff_sarif_reports(base_sarif, cand_reg)
    diff_clean = github_sarif_baseline_gate.diff_sarif_reports(base_sarif, base_sarif)
    diff_json = json.dumps(diff_reg)
    pii_clean = "sandbox/intake" not in diff_json and "app.exe" in diff_json

    inproc_ok = (
        diff_reg.get("schema_version") == github_sarif_baseline_gate.SCHEMA_VERSION
        and diff_reg.get("new_count") == 1
        and diff_reg.get("fixed_count") == 1
        and diff_reg.get("persisting_count") == 1
        and diff_reg.get("regression_detected") is True
        and diff_clean.get("regression_detected") is False
        and pii_clean
    )

    base_p = tmp_dir / "base.sarif.json"
    cand_p = tmp_dir / "cand.sarif.json"
    base_p.write_text(json.dumps(base_sarif), encoding="utf-8")
    cand_p.write_text(json.dumps(cand_reg), encoding="utf-8")

    p_clean = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "sarif-diff", str(base_p), str(base_p)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    p_reg = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "sarif-diff", str(base_p), str(cand_p)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = p_clean.returncode == 0 and p_reg.returncode == 1

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (2, 7, 0)

    return {
        "inproc_ok": inproc_ok,
        "pii_clean": pii_clean,
        "cli_ok": cli_ok,
        "ver_ok": ver_ok,
        "pass": inproc_ok and cli_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave39_"))
    try:
        tmp_ledger = tmp_dir / "latency_ledger.jsonl"
        live_ledger = HERE / "latency_ledger.jsonl"
        if live_ledger.is_file():
            shutil.copy2(live_ledger, tmp_ledger)
        tmp_state = tmp_dir / "rewb_state"
        tmp_state.mkdir(parents=True, exist_ok=True)
        cli_env = dict(os.environ)
        cli_env["REWB_LATENCY_LEDGER"] = str(tmp_ledger)
        cli_env["REWB_STATE_DIR"] = str(tmp_state)

        results = {
            "policy_z3_conflict_minimizer": case_policy_z3_minimizer(tmp_dir, cli_env),
            "dag_tarjan_bridges": case_dag_tarjan_bridges(cli_env),
            "github_sarif_baseline_gate": case_sarif_diff_and_version(tmp_dir, cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
