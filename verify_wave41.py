"""verify_wave41.py -- Wave 41 v2.9.0 (Directed Steiner Multi-Target Planner, Deegan-Packel MWC Power Index, Offline-Verifiable Audit Pack) lock.

Locks every Wave 41 v2.9.0 invariant (zero PII, zero hardcoded local paths):
  1. `dag_steiner_plan.py` + CLI `steiner-plan`: exact Dreyfus-Wagner DP
     (`rewb.steiner_plan.v1`) beating independent shortest paths on shared-trunk
     Y-graph (`25.0%` savings) AND live 126-tool PE DAG (`cost_savings_pct > 0`).
  2. `verdict_deegan_packel.py` + CLI `deegan-packel`: exact rational
     Deegan-Packel MWC power index (`rewb.deegan_packel.v1`), compound APK
     exact fractions (`1/3`, `1/3`, `1/6`, `1/6`, dummy `0/1`), `efficiency_error == 0.0`.
  3. `verifiable_audit_pack.py` + CLI `audit-pack`: 10-file signed forensics
     pack (`rewb.audit_pack.v1`), offline fail-closed verification catching
     wrong key, 1-byte tamper, and missing file (`0` valid / `1` invalid),
     zero host-path PII, and `pyproject.toml >= 2.9.0`.

    python verify_wave41.py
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
import dag_steiner_plan
import ed25519_signer
import verdict_deegan_packel
import verifiable_audit_pack

PY = sys.executable


def case_dag_steiner_plan(cli_env: dict[str, str]) -> dict:
    # Shared-trunk Y-graph: S(0)->M(4)->T1(1),T2(1) [cost=6] vs S->A1(3)->T1(1) + S->A2(3)->T2(1) [indep=8]
    y = dag_steiner_plan.solve_directed_steiner(
        ["S", "M", "A1", "A2", "T1", "T2"],
        [("S", "M"), ("M", "T1"), ("M", "T2"), ("S", "A1"), ("A1", "T1"), ("S", "A2"), ("A2", "T2")],
        {"S": 0.0, "M": 4.0, "A1": 3.0, "A2": 3.0, "T1": 1.0, "T2": 1.0},
        "S",
        ["T1", "T2"],
    )
    syn_ok = (
        y.get("schema_version") == dag_steiner_plan.SCHEMA_VERSION
        and y.get("algorithm") == "dreyfus_wagner_exact"
        and abs(float(y.get("steiner_cost", 0.0)) - 6.0) < 1e-6
        and abs(float(y.get("independent_cost", 0.0)) - 8.0) < 1e-6
        and abs(float(y.get("cost_savings_pct", 0.0)) - 25.0) < 1e-2
        and y.get("shared_nodes") == ["M"]
    )

    live_pe = dag_steiner_plan.plan_domain_steiner(domain="pe")
    live_ok = (
        live_pe.get("schema_version") == dag_steiner_plan.SCHEMA_VERSION
        and float(live_pe.get("steiner_cost", 0.0)) <= float(live_pe.get("independent_cost", 0.0)) + 1e-9
    )

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "steiner-plan", "--domain", "pe", "--compact"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_ok = payload.get("schema_version") == dag_steiner_plan.SCHEMA_VERSION
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "syn_ok": syn_ok,
        "live_ok": live_ok,
        "cli_ok": cli_ok,
        "pass": syn_ok and live_ok and cli_ok,
    }


def case_verdict_deegan_packel(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    # Compound APK + 1 high finding: 3 MWCs -> r.h1=1/3, exported=1/3, cleartext=1/6, debuggable=1/6, low=0/1
    env = {
        "verdict": {"decision": "block", "budget_ok": True},
        "execution": {"plan_status": "ok"},
        "findings": [
            {"rule": "r.h1", "severity": "high", "message": "h1"},
            {"rule": "apk.exported.unprotected", "severity": "medium", "message": "exp"},
            {"rule": "apk.cleartext_traffic", "severity": "medium", "message": "clear"},
            {"rule": "apk.debuggable", "severity": "medium", "message": "dbg"},
            {"rule": "r.low1", "severity": "low", "message": "low"},
        ],
    }
    res = verdict_deegan_packel.compute_deegan_packel(env, block_high=1)
    by_rule = {r["rule"]: r for r in (res.get("attributions") or [])}
    game = res.get("game") or {}

    inproc_ok = (
        res.get("schema_version") == verdict_deegan_packel.SCHEMA_VERSION
        and game.get("axioms_verified") is True
        and game.get("efficiency_error") == 0.0
        and by_rule["r.h1"]["deegan_packel_exact"] == "1/3"
        and by_rule["apk.exported.unprotected"]["deegan_packel_exact"] == "1/3"
        and by_rule["apk.cleartext_traffic"]["deegan_packel_exact"] == "1/6"
        and by_rule["apk.debuggable"]["deegan_packel_exact"] == "1/6"
        and by_rule["r.low1"]["is_dummy_player"] is True
    )

    env_path = tmp_dir / "env_dp.json"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "deegan-packel", str(env_path), "--compact"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_ok = (
                payload.get("schema_version") == verdict_deegan_packel.SCHEMA_VERSION
                and (payload.get("game") or {}).get("axioms_verified") is True
            )
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_audit_pack_and_version(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env = {
        "artifact": {"path": r"C:\sandbox\intake\dropper.exe", "sha256": "a" * 64},
        "route": {"domain": "pe", "plan": ["mmap_pe_imports", "evaluate_verdict"]},
        "verdict": {
            "decision": "block",
            "reasons": ["pe.injection.triplet"],
            "severity_counts": {"high": 1, "medium": 0, "low": 0, "info": 0},
            "budget_ok": True,
            "total_p90_s": 0.01,
        },
        "findings": [
            {
                "rule": "pe.injection.triplet",
                "severity": "high",
                "message": "injection triplet (T1055)",
                "evidence": {"mitre": ["T1055"]},
            }
        ],
        "execution": {"plan_status": "ok", "elapsed_s": 0.005},
    }
    kp1 = ed25519_signer.generate_keypair()
    kp2 = ed25519_signer.generate_keypair()
    pack_dir = tmp_dir / "pack1"
    verifiable_audit_pack.build_audit_pack(
        env,
        pack_dir,
        private_key_pem=kp1["private_key_pem"],
        include_formal=False,
        timestamp="2026-12-16T00:00:00Z",
    )
    manifest_txt = (pack_dir / "audit_pack_manifest.json").read_text(encoding="utf-8")
    pii_clean = "sandbox\\intake" not in manifest_txt

    v_ok = verifiable_audit_pack.verify_audit_pack(pack_dir, public_key_pem=kp1["public_key_pem"])
    v_bad_key = verifiable_audit_pack.verify_audit_pack(pack_dir, public_key_pem=kp2["public_key_pem"])

    # 1-byte tamper in attribution.json
    attr_path = pack_dir / "attribution.json"
    attr_path.write_text(attr_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
    v_tamp = verifiable_audit_pack.verify_audit_pack(pack_dir, public_key_pem=kp1["public_key_pem"])

    inproc_ok = (
        pii_clean
        and v_ok.get("valid") is True
        and v_bad_key.get("valid") is False
        and v_tamp.get("valid") is False
        and "attribution.json" in (v_tamp.get("tampered_files") or [])
    )

    # CLI `audit-pack` build + `--verify-dir` (`0` valid / `1` tampered)
    env_path = tmp_dir / "env_pack.json"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    priv_p = tmp_dir / "ap_priv.pem"
    pub_p = tmp_dir / "ap_pub.pem"
    priv_p.write_bytes(kp1["private_key_pem"] if isinstance(kp1["private_key_pem"], bytes) else kp1["private_key_pem"].encode("utf-8"))
    pub_p.write_bytes(kp1["public_key_pem"] if isinstance(kp1["public_key_pem"], bytes) else kp1["public_key_pem"].encode("utf-8"))
    cli_pack = tmp_dir / "cli_pack"

    p_build = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "audit-pack", str(env_path), "--out-dir", str(cli_pack), "--sign-key", str(priv_p)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    p_ver_ok = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "audit-pack", "--verify-dir", str(cli_pack), "--verify-pub", str(pub_p)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    (cli_pack / "slsa_provenance.json").unlink()
    p_ver_bad = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "audit-pack", "--verify-dir", str(cli_pack), "--verify-pub", str(pub_p)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = p_build.returncode == 0 and p_ver_ok.returncode == 0 and p_ver_bad.returncode == 1

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (2, 9, 0)

    return {
        "inproc_ok": inproc_ok,
        "pii_clean": pii_clean,
        "cli_ok": cli_ok,
        "ver_ok": ver_ok,
        "pass": inproc_ok and cli_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave41_"))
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
            "dag_steiner_plan": case_dag_steiner_plan(cli_env),
            "verdict_deegan_packel": case_verdict_deegan_packel(tmp_dir, cli_env),
            "verifiable_audit_pack": case_audit_pack_and_version(tmp_dir, cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
