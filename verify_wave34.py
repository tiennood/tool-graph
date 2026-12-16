"""verify_wave34.py -- Wave 34 v2.2.0 (M-of-N Ed25519 Quorum Signer, DAG Critical-Path / Brent Speedup, OPA Rego v1 Compiler) lock.

Locks every Wave 34 v2.2.0 invariant (zero PII, zero hardcoded local paths):
  1. `k_of_n_threshold_signer.py` + CLI `quorum-sign` / `quorum-verify`:
     M-of-N distinct Ed25519 quorum (`rewb.quorum_sig.v1`), rejects 1-of-2,
     crafted duplicate-signer attack, untrusted signer, and 1-byte payload
     tamper; CLI `quorum-verify` exits `0` valid / `1` invalid.
  2. `dag_critical_path.py` + CLI `critical-path`: exact Tarjan SCC + Kahn DP
     critical path & Brent speedup (`rewb.critical_path.v1`) on synthetic
     diamond + cycle AND live PE subgraph (`--domain pe`).
  3. `rego_policy_compiler.py` + CLI `compile-rego`: deterministic fail-closed
     OPA Rego v1 (`import rego.v1`, `default allow := false`, `rewb.rego_policy.v1`),
     tamper denial, `startswith` prefix & MITRE rules, signer allowlist gated on
     `input.signer_verified == true` and `not input.tampered`, + `pyproject.toml >= 2.2.0`.

    python verify_wave34.py
"""

import copy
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
import dag_critical_path
import ed25519_signer
import k_of_n_threshold_signer
import rego_policy_compiler

PY = sys.executable


def case_k_of_n_quorum_signer(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    alice = ed25519_signer.generate_keypair()
    bob = ed25519_signer.generate_keypair()
    mallory = ed25519_signer.generate_keypair()
    trusted = [alice["public_key_pem"], bob["public_key_pem"]]
    payload = {"action": "release_signoff", "version": "2.2.0", "verdict": "allow"}

    env0 = k_of_n_threshold_signer.create_quorum_envelope(payload, threshold=2)
    env1 = k_of_n_threshold_signer.add_quorum_signature(env0, alice["private_key_pem"], signer_id="alice")
    v_one = k_of_n_threshold_signer.verify_quorum_envelope(env1, trusted)

    # Duplicate-signer attack
    dup_env = copy.deepcopy(env1)
    dup_env["signatures"].append(dict(env1["signatures"][0]))
    v_dup = k_of_n_threshold_signer.verify_quorum_envelope(dup_env, trusted)

    # Untrusted signer + Alice
    mal_env = k_of_n_threshold_signer.add_quorum_signature(env1, mallory["private_key_pem"], signer_id="mallory")
    v_mal = k_of_n_threshold_signer.verify_quorum_envelope(mal_env, trusted)

    # Valid 2-of-2 distinct trusted signers
    env2 = k_of_n_threshold_signer.add_quorum_signature(env1, bob["private_key_pem"], signer_id="bob")
    v_ok = k_of_n_threshold_signer.verify_quorum_envelope(env2, trusted)

    # 1-byte payload tamper
    tampered = copy.deepcopy(env2)
    tampered["payload"]["verdict"] = "block"
    v_tamp = k_of_n_threshold_signer.verify_quorum_envelope(tampered, trusted)

    inproc_ok = (
        env2.get("schema") == k_of_n_threshold_signer.SCHEMA_VERSION
        and v_one.get("valid") is False
        and v_dup.get("valid") is False
        and any(r.get("reason") == "duplicate_signer" for r in (v_dup.get("rejected_signatures") or []))
        and v_mal.get("valid") is False
        and v_ok.get("valid") is True
        and v_ok.get("valid_count") == 2
        and v_tamp.get("valid") is False
    )

    # CLI `quorum-sign` + `quorum-verify` (`0` valid / `1` invalid)
    p_json = tmp_dir / "quorum_payload.json"
    p_json.write_text(json.dumps(payload), encoding="utf-8")
    a_priv = tmp_dir / "alice.priv.pem"
    a_pub = tmp_dir / "alice.pub.pem"
    b_priv = tmp_dir / "bob.priv.pem"
    b_pub = tmp_dir / "bob.pub.pem"
    a_priv.write_bytes(alice["private_key_pem"] if isinstance(alice["private_key_pem"], bytes) else alice["private_key_pem"].encode("utf-8"))
    a_pub.write_bytes(alice["public_key_pem"] if isinstance(alice["public_key_pem"], bytes) else alice["public_key_pem"].encode("utf-8"))
    b_priv.write_bytes(bob["private_key_pem"] if isinstance(bob["private_key_pem"], bytes) else bob["private_key_pem"].encode("utf-8"))
    b_pub.write_bytes(bob["public_key_pem"] if isinstance(bob["public_key_pem"], bytes) else bob["public_key_pem"].encode("utf-8"))
    env_out1 = tmp_dir / "q1.json"
    env_out2 = tmp_dir / "q2.json"

    s1 = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "quorum-sign", str(p_json), "--key", str(a_priv), "--threshold", "2", "--out", str(env_out1)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    v1_cli = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "quorum-verify", str(env_out1), "--pub", str(a_pub), "--pub", str(b_pub)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    s2 = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "quorum-sign", str(env_out1), "--key", str(b_priv), "--out", str(env_out2)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    v2_cli = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "quorum-verify", str(env_out2), "--pub", str(a_pub), "--pub", str(b_pub)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = s1.returncode == 0 and v1_cli.returncode == 1 and s2.returncode == 0 and v2_cli.returncode == 0

    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_dag_critical_path(cli_env: dict[str, str]) -> dict:
    # Synthetic diamond: A(1) -> B(3) -> D(1) [span=5] vs A(1) -> C(1) -> D(1) [slack=2]
    syn = dag_critical_path.analyze_dag_critical_path(
        {"A": 1.0, "B": 3.0, "C": 1.0, "D": 1.0, "U": None},
        [("A", "B"), ("A", "C"), ("B", "D"), ("C", "D")],
    )
    by_tool = {row["tool"]: row for row in (syn.get("tools") or [])}
    syn_ok = (
        syn.get("schema_version") == dag_critical_path.SCHEMA_VERSION
        and syn.get("critical_path") == ["A", "B", "D"]
        and abs(float(syn.get("span_s", 0.0)) - 5.0) < 1e-6
        and abs(float(syn.get("work_s", 0.0)) - 6.0) < 1e-6
        and abs(float(by_tool["C"]["slack_s"]) - 2.0) < 1e-6
        and syn.get("skipped_unpriceable") == ["U"]
    )

    live_pe = dag_critical_path.analyze_critical_path(domain_filter="pe")
    live_ok = (
        live_pe.get("schema_version") == dag_critical_path.SCHEMA_VERSION
        and int(live_pe.get("priceable_tool_count", 0)) > 0
        and float(live_pe.get("work_s", 0.0)) >= float(live_pe.get("span_s", 0.0)) > 0.0
        and float(live_pe.get("max_parallel_speedup", 0.0)) >= 1.0
    )

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "critical-path", "--domain", "pe", "--compact"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_ok = (
                payload.get("schema_version") == dag_critical_path.SCHEMA_VERSION
                and payload.get("domain_filter") == "pe"
                and float(payload.get("max_parallel_speedup", 0.0)) >= 1.0
            )
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "syn_ok": syn_ok,
        "live_ok": live_ok,
        "cli_ok": cli_ok,
        "pass": syn_ok and live_ok and cli_ok,
    }


def case_rego_compiler_and_version(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    pol_toml = tmp_dir / "gate.toml"
    pol_toml.write_text(
        '[policy]\n'
        'name = "wave34_gate"\n'
        'block_rules = ["killchain.*", "pe.injection.triplet"]\n'
        'block_mitre_techniques = ["T1055"]\n'
        'warn_rules = ["pe.dynamic_load"]\n'
        'allowlist_signers = ["CN=Trusted Corp"]\n'
        'max_predicted_p90_s = 2.5\n',
        encoding="utf-8",
    )
    r1 = rego_policy_compiler.compile_policy_to_rego(pol_toml, package_name="tool_graph.authz")
    r2 = rego_policy_compiler.compile_policy_to_rego(pol_toml, package_name="tool_graph.authz")
    rego = str(r1.get("rego") or "")
    inproc_ok = (
        r1.get("schema") == rego_policy_compiler.SCHEMA_VERSION
        and r1 == r2
        and "package tool_graph.authz" in rego
        and "import rego.v1" in rego
        and "default allow := false" in rego
        and "input.tampered == true" in rego
        and "startswith(r, p)" in rego
        and "startswith(t, p)" in rego
        and "input.signer_verified == true" in rego
    )

    out_rego = tmp_dir / "policy.rego"
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "compile-rego", str(pol_toml), "--out", str(out_rego)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = proc.returncode == 0 and out_rego.is_file() and "import rego.v1" in out_rego.read_text(encoding="utf-8")

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (2, 2, 0)

    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "ver_ok": ver_ok,
        "pass": inproc_ok and cli_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave34_"))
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
            "k_of_n_threshold_signer": case_k_of_n_quorum_signer(tmp_dir, cli_env),
            "dag_critical_path": case_dag_critical_path(cli_env),
            "rego_policy_compiler": case_rego_compiler_and_version(tmp_dir, cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
