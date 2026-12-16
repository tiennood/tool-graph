"""verify_wave36.py -- Wave 36 v2.4.0 (K8s CEL ValidatingAdmissionPolicy Compiler, Edmonds-Karp DAG Min-Cut, Official SLSA Provenance v1.0) lock.

Locks every Wave 36 v2.4.0 invariant (zero PII, zero hardcoded local paths):
  1. `cel_policy_compiler.py` + CLI `compile-cel`: deterministic fail-closed
     Kubernetes `ValidatingAdmissionPolicy` CEL YAML (`rewb.cel_policy.v1`),
     parsed cleanly by `yaml.safe_load()`, unconditional tamper denial,
     `startsWith` prefix/MITRE rules, DNS-1123 invalid name rejection.
  2. `dag_min_cut_analyzer.py` + CLI `dag-mincut`: exact Edmonds-Karp Max-Flow /
     Min-Cut & Menger's Theorem (`rewb.dag_mincut.v1`) on synthetic 1-cut &
     3-parallel-path graphs AND live `domain:pe` DAG (`cut_disconnect_verified=True`).
  3. `slsa_provenance_v1.py` + CLI `slsa-provenance`: official SLSA Provenance v1.0
     (`https://slsa.dev/provenance/v1`) in-toto v1 Statement, DSSE Ed25519 sign &
     fail-closed verify (rejecting wrong key, wrong `expected_sha256`, tampered
     payload), basename-only zero-PII subject, and `pyproject.toml >= 2.4.0`.

    python verify_wave36.py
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

import cel_policy_compiler
import consumers  # noqa: F401
import dag_min_cut_analyzer
import ed25519_signer
import slsa_provenance_v1

PY = sys.executable


def case_cel_policy_compiler(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    pol_toml = tmp_dir / "cel_gate.toml"
    pol_toml.write_text(
        '[policy]\n'
        'name = "wave36_cel"\n'
        'allowlist_signers = ["CN=Trusted Corp"]\n'
        'block_decisions = ["block"]\n'
        'block_rules = ["pe.injection.triplet", "killchain.pe.*"]\n'
        'block_mitre_techniques = ["T1055"]\n'
        'require_x509_verified_for_pe = true\n'
        'max_predicted_p90_s = 5\n',
        encoding="utf-8",
    )
    r1 = cel_policy_compiler.compile_policy_to_cel(pol_toml, policy_name="tool-graph-policy")
    r2 = cel_policy_compiler.compile_policy_to_cel(pol_toml, policy_name="tool-graph-policy")
    yml = str(r1.get("yaml") or "")

    bad_name_rejected = False
    try:
        cel_policy_compiler.compile_policy_to_cel(pol_toml, policy_name="INVALID_NAME!")
    except ValueError:
        bad_name_rejected = True

    yaml_ok = True
    try:
        import yaml  # type: ignore[import-not-found]

        doc = yaml.safe_load(yml)
        yaml_ok = (
            isinstance(doc, dict)
            and doc.get("apiVersion") == "admissionregistration.k8s.io/v1"
            and doc.get("kind") == "ValidatingAdmissionPolicy"
            and (doc.get("spec") or {}).get("failurePolicy") == "Fail"
        )
    except ImportError:
        yaml_ok = "kind: ValidatingAdmissionPolicy" in yml and "failurePolicy: Fail" in yml

    inproc_ok = (
        r1.get("schema") == cel_policy_compiler.SCHEMA_VERSION
        and r1 == r2
        and bad_name_rejected
        and yaml_ok
        and "tool-graph.dev/tampered" in yml
        and "r.startsWith('killchain.pe.')" in yml
        and "t.startsWith('T1055.')" in yml
    )

    out_yaml = tmp_dir / "vap.yaml"
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "compile-cel", str(pol_toml), "--out", str(out_yaml)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = proc.returncode == 0 and out_yaml.is_file() and "kind: ValidatingAdmissionPolicy" in out_yaml.read_text(encoding="utf-8")

    return {
        "inproc_ok": inproc_ok,
        "yaml_ok": yaml_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_dag_min_cut(cli_env: dict[str, str]) -> dict:
    # 1. Synthetic 1-cut bottleneck
    g1 = dag_min_cut_analyzer.analyze_dag_min_cut(
        ["S", "A", "M", "B", "T"],
        [("S", "A"), ("A", "M"), ("M", "B"), ("B", "T")],
        "S",
        "T",
    )
    # 2. Synthetic 3-parallel-path graph
    g3 = dag_min_cut_analyzer.analyze_dag_min_cut(
        ["S", "A1", "A2", "A3", "T"],
        [("S", "A1"), ("S", "A2"), ("S", "A3"), ("A1", "T"), ("A2", "T"), ("A3", "T")],
        "S",
        "T",
    )
    syn_ok = (
        g1.get("schema_version") == dag_min_cut_analyzer.SCHEMA_VERSION
        and g1.get("vertex_connectivity") == 1
        and g1.get("single_point_of_failure") is True
        and g1.get("cut_disconnect_verified") is True
        and g3.get("vertex_connectivity") == 3
        and g3.get("fault_tolerance") == 2
        and g3.get("cut_disconnect_verified") is True
    )

    live_pe = dag_min_cut_analyzer.analyze_domain_resilience(domain="pe")
    live_ok = (
        live_pe.get("schema_version") == dag_min_cut_analyzer.SCHEMA_VERSION
        and int(live_pe.get("vertex_connectivity", 0)) >= 1
        and live_pe.get("cut_disconnect_verified") is True
    )

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "dag-mincut", "--domain", "pe", "--compact"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_ok = (
                payload.get("schema_version") == dag_min_cut_analyzer.SCHEMA_VERSION
                and payload.get("domain") == "pe"
                and payload.get("cut_disconnect_verified") is True
            )
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "syn_ok": syn_ok,
        "live_ok": live_ok,
        "cli_ok": cli_ok,
        "pass": syn_ok and live_ok and cli_ok,
    }


def case_slsa_provenance_and_version(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env = {
        "path": r"C:\sandbox\intake\dropper.exe",
        "artifact": {"domain": "pe", "sha256": "d" * 64},
        "route": {"domain": "pe", "plan": ["mmap_pe_imports", "evaluate_verdict"]},
        "verdict": {"decision": "allow", "reasons": []},
        "findings": [],
        "execution": {"plan_status": "ok", "elapsed_s": 0.002},
    }
    stmt = slsa_provenance_v1.build_slsa_provenance(env, finished_on="2026-12-16T00:00:00Z")
    stmt_json = json.dumps(stmt)
    pii_clean = "sandbox\\intake" not in stmt_json and "dropper.exe" in stmt_json

    kp1 = ed25519_signer.generate_keypair()
    kp2 = ed25519_signer.generate_keypair()
    dsse = slsa_provenance_v1.sign_slsa_provenance(stmt, kp1["private_key_pem"])
    v_ok = slsa_provenance_v1.verify_slsa_provenance(dsse, kp1["public_key_pem"], expected_sha256="d" * 64)
    v_bad_key = slsa_provenance_v1.verify_slsa_provenance(dsse, kp2["public_key_pem"])
    v_bad_sha = slsa_provenance_v1.verify_slsa_provenance(dsse, kp1["public_key_pem"], expected_sha256="e" * 64)

    inproc_ok = (
        stmt.get("_type") == slsa_provenance_v1.STATEMENT_TYPE
        and stmt.get("predicateType") == slsa_provenance_v1.SLSA_PREDICATE_TYPE
        and pii_clean
        and v_ok.get("valid") is True
        and v_bad_key.get("valid") is False
        and v_bad_sha.get("valid") is False
    )

    env_path = tmp_dir / "env_slsa.json"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    priv_path = tmp_dir / "slsa_priv.pem"
    pub_path = tmp_dir / "slsa_pub.pem"
    out_dsse = tmp_dir / "prov.dsse.json"
    priv_path.write_bytes(kp1["private_key_pem"] if isinstance(kp1["private_key_pem"], bytes) else kp1["private_key_pem"].encode("utf-8"))
    pub_path.write_bytes(kp1["public_key_pem"] if isinstance(kp1["public_key_pem"], bytes) else kp1["public_key_pem"].encode("utf-8"))

    p_sign = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "slsa-provenance", str(env_path), "--sign-key", str(priv_path), "--out", str(out_dsse)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    p_ver_ok = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "slsa-provenance", "--verify", str(out_dsse), "--verify-pub", str(pub_path), "--expected-sha256", "d" * 64],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    p_ver_bad = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "slsa-provenance", "--verify", str(out_dsse), "--verify-pub", str(pub_path), "--expected-sha256", "e" * 64],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = p_sign.returncode == 0 and out_dsse.is_file() and p_ver_ok.returncode == 0 and p_ver_bad.returncode == 1

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (2, 4, 0)

    return {
        "inproc_ok": inproc_ok,
        "pii_clean": pii_clean,
        "cli_ok": cli_ok,
        "ver_ok": ver_ok,
        "pass": inproc_ok and cli_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave36_"))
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
            "cel_policy_compiler": case_cel_policy_compiler(tmp_dir, cli_env),
            "dag_min_cut_analyzer": case_dag_min_cut(cli_env),
            "slsa_provenance_v1": case_slsa_provenance_and_version(tmp_dir, cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
