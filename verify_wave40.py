"""verify_wave40.py -- Wave 40 MILESTONE v2.8.0 (Algebraic Graph Spectral Analyzer, Exact Owen Coalition Value, 6-Standard Security Exchange Bundle) lock.

Locks every Wave 40 v2.8.0 invariant (zero PII, zero hardcoded local paths):
  1. `dag_spectral_analysis.py` + CLI `dag-spectral`: exact Laplacian & Adjacency
     spectrum (`rewb.dag_spectral.v1`) verified on K4 (lambda_2=4, rho=3, E=6)
     and P4 (lambda_2=2-sqrt(2)) for BOTH `numpy` and pure-stdlib Jacobi,
     plus live PE DAG (`algebraic_connectivity > 0`).
  2. `verdict_owen_coalition.py` + CLI `owen-verdict`: exact rational Owen Value
     (`rewb.owen_verdict.v1`), Efficiency + Quotient-Game axioms, multi-finding
     inflation prevention (`3` `yara.*` + `1` `pe.*` -> `1/2` each union), and
     exact parity (`max_abs_diff == 0.0`) vs brute-force union permutations.
  3. `exchange_format_matrix.py` + CLI `export-all`: atomic 6-standard bundle
     (`sarif`, `cyclonedx`, `stix2`, `spdx3`, `csaf`, `ocsf`, `rewb.exchange_bundle.v1`),
     `pii_clean=True`, 7-file `--out-dir` write (`exchange_manifest.json`), and
     `pyproject.toml >= 2.8.0`.

    python verify_wave40.py
"""

import json
import math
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
import dag_spectral_analysis
import exchange_format_matrix
import verdict_owen_coalition

PY = sys.executable


def case_dag_spectral_analysis(cli_env: dict[str, str]) -> dict:
    # Complete graph K4: lambda_2=4, rho=3, energy=6 (both numpy & pure-stdlib Jacobi)
    k4_nodes = ["0", "1", "2", "3"]
    k4_edges = [(str(i), str(j)) for i in range(4) for j in range(i + 1, 4)]
    k4_np = dag_spectral_analysis.analyze_graph_spectrum(k4_nodes, k4_edges, use_numpy=True)
    k4_jac = dag_spectral_analysis.analyze_graph_spectrum(k4_nodes, k4_edges, use_numpy=False)

    # Path graph P4: lambda_2 = 2 - sqrt(2), cut_edge_count = 1
    p4 = dag_spectral_analysis.analyze_graph_spectrum(["0", "1", "2", "3"], [("0", "1"), ("1", "2"), ("2", "3")], use_numpy=False)
    exp_l2 = 2.0 - math.sqrt(2.0)

    syn_ok = (
        k4_np.get("schema_version") == dag_spectral_analysis.SCHEMA_VERSION
        and abs(k4_np["algebraic_connectivity"] - 4.0) < 1e-5
        and abs(k4_np["spectral_radius"] - 3.0) < 1e-5
        and abs(k4_np["graph_energy"] - 6.0) < 1e-5
        and abs(k4_jac["algebraic_connectivity"] - 4.0) < 1e-5
        and abs(p4["algebraic_connectivity"] - exp_l2) < 1e-5
        and (p4.get("fiedler_partition") or {}).get("cut_edge_count") == 1
    )

    live_pe = dag_spectral_analysis.analyze_dag_spectrum(domain_filter="pe")
    live_ok = (
        live_pe.get("schema_version") == dag_spectral_analysis.SCHEMA_VERSION
        and float(live_pe.get("algebraic_connectivity", 0.0)) > 0.0
        and float(live_pe.get("spectral_radius", 0.0)) > 0.0
    )

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "dag-spectral", "--domain", "pe", "--compact"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_ok = (
                payload.get("schema_version") == dag_spectral_analysis.SCHEMA_VERSION
                and payload.get("domain_filter") == "pe"
                and float(payload.get("algebraic_connectivity", 0.0)) > 0.0
            )
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "syn_ok": syn_ok,
        "live_ok": live_ok,
        "cli_ok": cli_ok,
        "pass": syn_ok and live_ok and cli_ok,
    }


def case_verdict_owen_coalition(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    # 3 yara.* highs + 1 pe.* high -> each union gets exact 1/2 (prevents flat Shapley 3/4 vs 1/4 skew)
    env = {
        "verdict": {"decision": "block", "budget_ok": True},
        "execution": {"plan_status": "ok"},
        "findings": [
            {"rule": "yara.sig1", "severity": "high", "message": "s1"},
            {"rule": "yara.sig2", "severity": "high", "message": "s2"},
            {"rule": "yara.sig3", "severity": "high", "message": "s3"},
            {"rule": "pe.inject", "severity": "high", "message": "inj"},
            {"rule": "info.note", "severity": "info", "message": "note"},
        ],
    }
    res = verdict_owen_coalition.attribute_verdict_owen(env)
    game = res.get("game") or {}
    unions = {u["union"]: u["owen_total_exact"] for u in (res.get("union_totals") or [])}
    attrs = res.get("attributions") or []

    brute = verdict_owen_coalition.exact_owen_bruteforce(
        env["findings"],
        target_decision="block",
        plan_status="ok",
    )
    ordered = [next(r["owen_value"] for r in attrs if r["index"] == i) for i in range(len(env["findings"]))]
    max_diff = max(abs(a - b) for a, b in zip(ordered, brute, strict=True))

    inproc_ok = (
        res.get("schema_version") == verdict_owen_coalition.SCHEMA_VERSION
        and game.get("axioms_verified") is True
        and game.get("quotient_game_verified") is True
        and unions.get("yara") == "1/2"
        and unions.get("pe") == "1/2"
        and unions.get("info") == "0/1"
        and max_diff == 0.0
    )

    env_path = tmp_dir / "env_owen.json"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "owen-verdict", str(env_path), "--compact"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_ok = (
                payload.get("schema_version") == verdict_owen_coalition.SCHEMA_VERSION
                and (payload.get("game") or {}).get("axioms_verified") is True
            )
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "inproc_ok": inproc_ok,
        "max_diff_vs_bruteforce": max_diff,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_exchange_matrix_and_version(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env = {
        "artifact": {"path": r"C:\sandbox\intake\dropper.exe", "sha256": "a" * 64},
        "route": {"domain": "pe"},
        "verdict": {"decision": "block", "reasons": ["pe.injection.triplet"]},
        "findings": [
            {
                "rule": "pe.injection.triplet",
                "severity": "high",
                "message": "injection triplet (T1055)",
                "evidence": {"mitre": ["T1055"]},
            }
        ],
    }
    ts = "2026-12-16T00:00:00Z"
    b1 = exchange_format_matrix.export_all_standards(env, timestamp=ts)
    b2 = exchange_format_matrix.export_all_standards(env, timestamp=ts)
    inproc_ok = (
        b1.get("schema_version") == exchange_format_matrix.SCHEMA_VERSION
        and b1.get("bundle_sha256") == b2.get("bundle_sha256")
        and b1.get("pii_clean") is True
        and set(b1.get("formats") or {}) == {"sarif", "cyclonedx", "stix2", "spdx3", "csaf", "ocsf"}
    )

    env_path = tmp_dir / "env_export_all.json"
    out_dir = tmp_dir / "exchange_bundle_out"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "export-all", str(env_path), "--out-dir", str(out_dir), "--timestamp", ts],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    expected_files = (
        "report.sarif.json",
        "sbom.cdx.json",
        "bundle.stix.json",
        "sbom.spdx.json",
        "advisory.csaf.json",
        "event.ocsf.json",
        "exchange_manifest.json",
    )
    cli_ok = (
        proc.returncode == 0
        and all((out_dir / f).is_file() for f in expected_files)
        and json.loads((out_dir / "exchange_manifest.json").read_text(encoding="utf-8")).get("pii_clean") is True
    )

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (2, 8, 0)

    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "ver_ok": ver_ok,
        "pass": inproc_ok and cli_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave40_"))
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
            "dag_spectral_analysis": case_dag_spectral_analysis(cli_env),
            "verdict_owen_coalition": case_verdict_owen_coalition(tmp_dir, cli_env),
            "exchange_format_matrix": case_exchange_matrix_and_version(tmp_dir, cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
