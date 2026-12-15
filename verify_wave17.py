"""verify_wave17.py -- Wave 17 Breakthroughs (Counterfactual Verdicts, Supply-Chain Diff, Signed Evidence Bundles) & Community Release lock.

Locks every Wave 17 invariant (zero PII, zero hardcoded local paths):
  1. Breakthrough A (`counterfactual_explainer.py`): proof-carrying DAG trace,
     runner-up cost deltas, verified minimal finding-flip counterfactuals, and
     CLI `entrypoint.py explain <file>`.
  2. Breakthrough B (`supply_chain_diff.py`): behavioral kill-chain delta
     catching signature stripping / new high findings / verdict regression, plus
     identical fast-path (`identical=True`, `regressed=False`, `allow`).
  3. Breakthrough C (`evidence_bundle.py`): `rewb.bundle.v1` export with RFC 6962
     SHA-256 + BLAKE3 Merkle integrity, offline `verify_evidence_bundle` (`valid=True`),
     tamper detection, zero local path/state_dir PII leakage, plus CLI
     `bundle` and `verify-bundle`.
  4. Community open-source governance files (`pyproject.toml`, `LICENSE`,
     `.gitignore`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`,
     `.github/workflows/ci.yml`, `vendor_bootstrap.py`).

    python verify_wave17.py
"""

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import consumers  # noqa: F401
import counterfactual_explainer
import entrypoint
import evidence_bundle
import planner_runtime as P
import supply_chain_diff
import vendor_bootstrap

PY = sys.executable
TMP = Path(tempfile.gettempdir())
SAMPLE_PE = next(
    (p for p in (TMP / "rg_samples" / "orig.exe", HERE / "_twins" / "twin_a.exe") if p.is_file()),
    None,
)

COMMUNITY_FILES = (
    "pyproject.toml",
    "LICENSE",
    ".gitignore",
    "README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "vendor_bootstrap.py",
    ".github/workflows/ci.yml",
)


def case_breakthrough_a_counterfactual(sample_pe: Path, cli_env: dict[str, str]) -> dict:
    # 1. Synthetic block envelope -> minimal flip verified by verdict.decide()
    block_env = {
        "verdict": {
            "decision": "block",
            "reasons": ["pe.injection.classic"],
            "severity_counts": {"high": 1, "medium": 0, "low": 0, "info": 0},
            "budget_ok": True,
            "total_p90_s": 0.002,
        },
        "findings": [
            {"rule": "pe.injection.classic", "severity": "high", "message": "injection APIs", "evidence": {}},
            {"rule": "pe.antidebug", "severity": "low", "message": "antidebug", "evidence": {}},
        ],
        "execution": {
            "plan_status": "ok",
            "steps": ["mmap_pe_imports", "detect_pe_injection_apis", "evaluate_verdict"],
            "dag_depth": 3,
            "budget_s": 10.0,
            "predicted_p90_s": 0.002,
        },
        "route": {"domain": "pe", "goals": ["(VerdictDoc, artifact)"]},
    }
    cf = counterfactual_explainer.explain_verdict_counterfactual(block_env, include_runner_ups=True)
    flips = cf.get("counterfactual") or {}
    to_allow = flips.get("flip_to_allow") or {}
    inproc_ok = (
        cf.get("schema") == "rewb.counterfactual.v1"
        and bool(cf.get("dag_proof"))
        and to_allow.get("verified_by_decide") is True
        and "pe.injection.classic" in (to_allow.get("remove_rules") or [])
    )

    # 2. CLI `entrypoint.py explain <file>`
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "explain", str(sample_pe)],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    cli_payload = json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else {}
    cli_ok = proc.returncode == 0 and cli_payload.get("schema") == "rewb.counterfactual.v1"

    return {"inproc_ok": inproc_ok, "cli_ok": cli_ok, "pass": inproc_ok and cli_ok}


def case_breakthrough_b_supply_chain_diff(sample_pe: Path) -> dict:
    # 1. Pure envelope diff: signed allow -> unsigned + high finding block
    env_v1 = {
        "verdict": {"decision": "allow", "reasons": [], "severity_counts": {"high": 0, "medium": 0, "low": 0, "info": 1}},
        "findings": [{"rule": "pe.x509.verified", "severity": "info", "message": "valid Microsoft chain", "evidence": {"signer": "Acme Corp"}}],
        "execution": {"plan_status": "ok", "steps": ["verify_pe_x509_chain"]},
        "route": {"domain": "pe", "goals": []},
    }
    env_v2 = {
        "verdict": {"decision": "block", "reasons": ["pe.injection.classic"], "severity_counts": {"high": 1, "medium": 0, "low": 0, "info": 0}},
        "findings": [
            {"rule": "pe.x509.unsigned", "severity": "low", "message": "unsigned", "evidence": {}},
            {"rule": "pe.injection.classic", "severity": "high", "message": "VirtualAllocEx + WriteProcessMemory", "evidence": {"apis": ["VirtualAllocEx", "WriteProcessMemory"]}},
        ],
        "execution": {"plan_status": "ok", "steps": ["verify_pe_x509_chain", "detect_pe_injection_apis"]},
        "route": {"domain": "pe", "goals": []},
    }
    delta = supply_chain_diff.diff_envelopes(env_v1, env_v2)
    rules = {f["rule"] for f in delta.get("delta_findings", [])}
    regression_ok = (
        delta.get("schema") == "rewb.supply_chain_diff.v1"
        and delta.get("regressed") is True
        and delta.get("decision") == "block"
        and "supply_chain.signature_stripped" in rules
        and "supply_chain.new_high_findings" in rules
    )

    # 2. Identical fast-path on real file
    same = supply_chain_diff.diff_artifacts(sample_pe, sample_pe, verify_x509=False)
    same_ok = (
        same.get("identical") is True
        and same.get("regressed") is False
        and same.get("decision") == "allow"
    )

    return {"regression_ok": regression_ok, "same_ok": same_ok, "pass": regression_ok and same_ok}


def case_breakthrough_c_evidence_bundle(sample_pe: Path, tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    orig_log = P.LOG
    P.LOG = tmp_dir / "w17_bundle_runlog.jsonl"
    try:
        res = entrypoint.analyze(sample_pe, ask="file này có an toàn không", solver="hypergraph")
    finally:
        P.LOG = orig_log

    bundle = evidence_bundle.export_evidence_bundle(res, sample_pe, ledger_path=HERE / "latency_ledger.jsonl")
    ver = evidence_bundle.verify_evidence_bundle(bundle, target_path=sample_pe)
    checks = ver.get("checks") or {}
    valid_ok = (
        bundle.get("schema_version") == "rewb.bundle.v1"
        and ver.get("valid") is True
        and checks.get("merkle_sha256") is True
        and checks.get("merkle_blake3") is True
        and checks.get("ledger_p90") is True
        and checks.get("artifact_hash") is True
    )

    # Tamper detection
    tampered = copy.deepcopy(bundle)
    tampered["sections"]["verdict"]["decision"] = "block"
    ver_tampered = evidence_bundle.verify_evidence_bundle(tampered, target_path=sample_pe)
    tamper_ok = ver_tampered.get("valid") is False and "verdict" in (ver_tampered.get("tampered_sections") or [])

    # Zero parent-dir / state_dir PII leakage
    raw_str = json.dumps(bundle)
    pii_clean = "state_dir" not in raw_str and str(sample_pe.parent) not in raw_str

    # CLI `bundle` + `verify-bundle`
    out_file = tmp_dir / "report.bundle.json"
    p_make = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "bundle", str(sample_pe), "--out", str(out_file)],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    p_ver = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "verify-bundle", str(out_file), "--target", str(sample_pe)],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    cli_ok = (
        p_make.returncode == 0
        and out_file.is_file()
        and p_ver.returncode == 0
        and json.loads(p_ver.stdout).get("valid") is True
    )

    ok = valid_ok and tamper_ok and pii_clean and cli_ok
    return {
        "valid_ok": valid_ok,
        "tamper_ok": tamper_ok,
        "pii_clean": pii_clean,
        "cli_ok": cli_ok,
        "pass": ok,
    }


def case_community_release_files() -> dict:
    missing = [rel for rel in COMMUNITY_FILES if not (HERE / rel).is_file()]
    vstatus = vendor_bootstrap.vendor_status()
    ok = not missing and isinstance(vstatus, dict) and bool(vstatus)
    return {"missing": missing, "vendor_keys": sorted(vstatus.keys()), "pass": ok}


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="verify_wave17_") as td:
        tmp_dir = Path(td)
        sample_pe = SAMPLE_PE
        if sample_pe is None:
            sample_pe = tmp_dir / "sample.py"
            sample_pe.write_text("x = 1 + 2\n", encoding="utf-8")

        iso_ledger = tmp_dir / "ledger.jsonl"
        shutil.copyfile(HERE / "latency_ledger.jsonl", iso_ledger)
        iso_state = tmp_dir / "state"
        iso_state.mkdir(parents=True, exist_ok=True)
        cli_env = dict(os.environ, REWB_LATENCY_LEDGER=str(iso_ledger), REWB_STATE_DIR=str(iso_state))

        results = {
            "breakthrough_a_counterfactual": case_breakthrough_a_counterfactual(sample_pe, cli_env),
            "breakthrough_b_supply_chain_diff": case_breakthrough_b_supply_chain_diff(sample_pe),
            "breakthrough_c_evidence_bundle": case_breakthrough_c_evidence_bundle(sample_pe, tmp_dir, cli_env),
            "community_release_files": case_community_release_files(),
        }
    overall = all(bool(v.get("pass")) for v in results.values())
    print(json.dumps(results, indent=2, default=str))
    print(f"PASS={overall}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
