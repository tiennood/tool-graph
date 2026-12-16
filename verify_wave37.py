"""verify_wave37.py -- Wave 37 v2.5.0 (Multi-Target Policy Compiler Bundle, Cooper-Harvey-Kennedy Dominators, OASIS CSAF 2.0 VEX) lock.

Locks every Wave 37 v2.5.0 invariant (zero PII, zero hardcoded local paths):
  1. `policy_multi_target_compiler.py` + CLI `compile-policy-all`: atomic
     compilation to Rego v1 + Cedar v4 + K8s CEL v1 (`rewb.policy_bundle.v1`),
     exact semantic `parity_verified=True`, identical canonical `policy_sha256`,
     and 4-file `write_compiled_bundle` (`policy.rego`, `policy.cedar`,
     `policy.cel.yaml`, `policy_bundle_manifest.json`).
  2. `dag_dominator_tree.py` + CLI `dag-dominators`: exact Cooper-Harvey-Kennedy
     dominators + dominance frontiers (`rewb.dag_dominators.v1`) on classic
     diamond & loop graphs + live PE DAG agreeing with `dag_min_cut_analyzer`.
  3. `csaf_vex_exporter.py` + CLI `csaf-export`: deterministic OASIS CSAF 2.0
     VEX (`category="csaf_vex"`, `csaf_version="2.0"`), basename-only zero-PII
     `product_tree`, `known_affected` / `known_not_affected` mapping, batch
     product deduplication, and `pyproject.toml >= 2.5.0`.

    python verify_wave37.py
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
import csaf_vex_exporter
import dag_dominator_tree
import dag_min_cut_analyzer
import policy_multi_target_compiler

PY = sys.executable


def case_multi_target_compiler(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    pol_toml = tmp_dir / "bundle_gate.toml"
    pol_toml.write_text(
        '[policy]\n'
        'name = "wave37_bundle"\n'
        'allowlist_signers = ["CN=Trusted Corp"]\n'
        'block_decisions = ["block"]\n'
        'block_rules = ["pe.injection.triplet", "killchain.pe.*"]\n'
        'block_mitre_techniques = ["T1055"]\n'
        'require_x509_verified_for_pe = true\n'
        'max_predicted_p90_s = 5\n',
        encoding="utf-8",
    )
    b1 = policy_multi_target_compiler.compile_all_targets(pol_toml)
    b2 = policy_multi_target_compiler.compile_all_targets(pol_toml)
    inproc_ok = (
        b1.get("schema") == policy_multi_target_compiler.SCHEMA_VERSION
        and b1 == b2
        and b1.get("parity_verified") is True
        and (b1["targets"]["rego"]["policy_sha256"] == b1["targets"]["cedar"]["policy_sha256"] == b1["targets"]["cel"]["policy_sha256"] == b1["policy_sha256"])
    )

    out_dir = tmp_dir / "policy_bundle_out"
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "compile-policy-all", str(pol_toml), "--out-dir", str(out_dir)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    expected = ("policy.rego", "policy.cedar", "policy.cel.yaml", "policy_bundle_manifest.json")
    cli_ok = (
        proc.returncode == 0
        and all((out_dir / f).is_file() for f in expected)
        and json.loads((out_dir / "policy_bundle_manifest.json").read_text(encoding="utf-8")).get("parity_verified") is True
    )

    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_dag_dominator_tree(cli_env: dict[str, str]) -> dict:
    # 1. Classic diamond + dominance frontier
    d = dag_dominator_tree.compute_dominators(
        ["E", "A", "B", "J"],
        [("E", "A"), ("E", "B"), ("A", "J"), ("B", "J")],
        "E",
    )
    # 2. Classic loop with back-edge
    lp = dag_dominator_tree.compute_dominators(
        ["E", "H", "B", "X"],
        [("E", "H"), ("H", "B"), ("B", "H"), ("H", "X")],
        "E",
    )
    syn_ok = (
        d["idom"] == {"E": None, "A": "E", "B": "E", "J": "E"}
        and d["dominance_frontiers"]["A"] == ["J"]
        and d["dominance_frontiers"]["B"] == ["J"]
        and lp["idom"] == {"E": None, "H": "E", "B": "H", "X": "H"}
        and lp["dominance_frontiers"]["H"] == ["H"]
    )

    # 3. Live PE DAG agreement with Menger min-cut
    pe = dag_dominator_tree.analyze_domain_dominators(domain="pe")
    pe_mc = dag_min_cut_analyzer.analyze_domain_resilience(domain="pe")
    live_ok = (
        pe.get("schema_version") == dag_dominator_tree.SCHEMA_VERSION
        and pe.get("sink_reachable") is True
        and (len(pe.get("mandatory_choke_points") or []) > 0) == (pe_mc.get("vertex_connectivity") == 1)
    )

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "dag-dominators", "--domain", "pe", "--compact"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_ok = (
                payload.get("schema_version") == dag_dominator_tree.SCHEMA_VERSION
                and payload.get("domain") == "pe"
                and payload.get("sink_reachable") is True
            )
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "syn_ok": syn_ok,
        "live_ok": live_ok,
        "cli_ok": cli_ok,
        "pass": syn_ok and live_ok and cli_ok,
    }


def case_csaf_vex_and_version(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env_blk = {
        "path": r"C:\sandbox\intake\dropper.exe",
        "artifact": {"domain": "pe", "sha256": "f" * 64},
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
    doc1 = csaf_vex_exporter.export_csaf_vex(env_blk, timestamp="2026-12-16T00:00:00Z")
    doc2 = csaf_vex_exporter.export_csaf_vex(env_blk, timestamp="2026-12-16T00:00:00Z")
    doc_json = json.dumps(doc1)
    pii_clean = "sandbox\\intake" not in doc_json and "dropper.exe" in doc_json

    batch = csaf_vex_exporter.export_csaf_batch([env_blk, env_blk], timestamp="2026-12-16T00:00:00Z")
    prods = (batch.get("product_tree") or {}).get("full_product_names") or []
    vulns = doc1.get("vulnerabilities") or []

    inproc_ok = (
        doc1 == doc2
        and (doc1.get("document") or {}).get("csaf_version") == "2.0"
        and (doc1.get("document") or {}).get("category") == "csaf_vex"
        and len(prods) == 1
        and len(vulns) == 1
        and bool((vulns[0].get("product_status") or {}).get("known_affected"))
        and pii_clean
    )

    env_path = tmp_dir / "env_csaf.json"
    out_csaf = tmp_dir / "advisory.csaf.json"
    env_path.write_text(json.dumps(env_blk), encoding="utf-8")
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "csaf-export", str(env_path), "--out", str(out_csaf)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = (
        proc.returncode == 0
        and out_csaf.is_file()
        and (json.loads(out_csaf.read_text(encoding="utf-8")).get("document") or {}).get("csaf_version") == "2.0"
    )

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (2, 5, 0)

    return {
        "inproc_ok": inproc_ok,
        "pii_clean": pii_clean,
        "cli_ok": cli_ok,
        "ver_ok": ver_ok,
        "pass": inproc_ok and cli_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave37_"))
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
            "policy_multi_target_compiler": case_multi_target_compiler(tmp_dir, cli_env),
            "dag_dominator_tree": case_dag_dominator_tree(cli_env),
            "csaf_vex_exporter": case_csaf_vex_and_version(tmp_dir, cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
