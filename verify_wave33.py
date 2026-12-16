"""verify_wave33.py -- Wave 33 v2.1.0 (Z3 Minimal Policy Synthesizer, C2SP Signed Merkle Checkpoint, OTLP/JSON Trace Exporter) lock.

Locks every Wave 33 v2.1.0 invariant (zero PII, zero hardcoded local paths):
  1. `policy_z3_synthesizer.py` + CLI `synth-policy`: synthesizes exact minimal
     clause policy via `z3.Optimize()` (`rewb.policy_synth.v1`), verifies 100%
     against `policy_engine.evaluate_policy()`, extracts exact `unsat_core` on
     conflicting examples, and writes `tomllib`-valid TOML via CLI.
  2. `tlog_signed_checkpoint.py` + CLI `tlog-checkpoint`: C2SP `signed-note`
     Ed25519 Signed Tree Head (`rewb.tlog_checkpoint.v1`) over `TransparencyLog`,
     rejects 1-byte tamper / wrong origin / wrong key, proves append-only
     evolution via `verify_checkpoint_evolution`, and verifies CLI sign + verify.
  3. `otel_trace_exporter.py` + CLI `otel-export`: deterministic OTLP/JSON v1
     (`rewb.otel_trace.v1`) with W3C `traceId`/`spanId`, parent-child linkage,
     basename-only zero-PII attributes, and `pyproject.toml >= 2.1.0`.

    python verify_wave33.py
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
import ed25519_signer
import evidence_transparency_log
import merkle_log_consistency
import otel_trace_exporter
import policy_z3_synthesizer
import tlog_signed_checkpoint

PY = sys.executable


def case_policy_z3_synthesizer(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    must_block = [
        {
            "verdict": {"decision": "warn"},
            "findings": [
                {"rule": "pe.inject.dll", "severity": "medium", "evidence": {"mitre": ["T1055.001"]}},
                {"rule": "common.benign", "severity": "info"},
            ],
        },
        {
            "verdict": {"decision": "warn"},
            "findings": [
                {"rule": "pe.inject.hollow", "severity": "medium", "evidence": {"mitre": ["T1055.012"]}},
            ],
        },
    ]
    must_allow = [
        {
            "verdict": {"decision": "allow"},
            "findings": [{"rule": "common.benign", "severity": "info"}],
        }
    ]
    sat_res = policy_z3_synthesizer.synthesize_minimal_policy(must_block, must_allow, policy_name="minimal_t1055")
    conflict_env = {
        "verdict": {"decision": "allow"},
        "findings": [{"rule": "shared.only.rule", "severity": "info"}],
    }
    unsat_res = policy_z3_synthesizer.synthesize_minimal_policy([conflict_env], [conflict_env])

    inproc_ok = (
        sat_res.get("schema_version") == policy_z3_synthesizer.SCHEMA_VERSION
        and sat_res.get("satisfiable") is True
        and sat_res.get("clause_count") == 1
        and (sat_res.get("policy") or {}).get("block_mitre_techniques") == ["T1055"]
        and (sat_res.get("verification") or {}).get("verified_by_policy_engine") is True
        and unsat_res.get("satisfiable") is False
        and "must_block[0]" in (unsat_res.get("unsat_core") or [])
    )

    ex_path = tmp_dir / "policy_examples.json"
    out_toml = tmp_dir / "synthesized.toml"
    ex_path.write_text(json.dumps({"must_block": must_block, "must_allow": must_allow}), encoding="utf-8")
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "synth-policy", str(ex_path), "--out", str(out_toml)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and out_toml.is_file():
        parsed_toml = tomllib.loads(out_toml.read_text(encoding="utf-8"))
        cli_ok = (parsed_toml.get("policy") or {}).get("block_mitre_techniques") == ["T1055"]

    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_tlog_signed_checkpoint(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    db_path = tmp_dir / "cp_tlog.sqlite"
    tlog = evidence_transparency_log.TransparencyLog(db_path)
    for i in range(4):
        tlog.append({"idx": i, "verdict": {"decision": "allow"}}, artifact_sha256=f"{i + 1:064x}", verdict="allow")

    kp1 = ed25519_signer.generate_keypair()
    kp2 = ed25519_signer.generate_keypair()
    priv_pem, pub_pem = kp1["private_key_pem"], kp1["public_key_pem"]
    wrong_pub_pem = kp2["public_key_pem"]

    cp1 = tlog_signed_checkpoint.sign_log_checkpoint(db_path, priv_pem)
    v1 = tlog_signed_checkpoint.verify_log_checkpoint(cp1, pub_pem)
    v_note = tlog_signed_checkpoint.verify_log_checkpoint(cp1["note"], pub_pem)
    v_wrong_key = tlog_signed_checkpoint.verify_log_checkpoint(cp1, wrong_pub_pem)
    v_wrong_origin = tlog_signed_checkpoint.verify_log_checkpoint(cp1, pub_pem, expected_origin="evil.invalid/tlog")

    tampered = dict(cp1)
    tampered["tree_size"] = 999
    v_tampered = tlog_signed_checkpoint.verify_log_checkpoint(tampered, pub_pem)

    # Append 3 more entries and verify signed checkpoint evolution with RFC 6962 proof
    for i in range(4, 7):
        tlog.append({"idx": i, "verdict": {"decision": "allow"}}, artifact_sha256=f"{i + 1:064x}", verdict="allow")
    cp2 = tlog_signed_checkpoint.sign_log_checkpoint(db_path, priv_pem)
    cons = merkle_log_consistency.log_consistency_proof(db_path, 4, 7)
    evo = tlog_signed_checkpoint.verify_checkpoint_evolution(cp1, cp2, cons["proof_hex"], pub_pem)

    inproc_ok = (
        cp1.get("schema") == tlog_signed_checkpoint.SCHEMA_VERSION
        and v1.get("valid") is True
        and v_note.get("valid") is True
        and v_wrong_key.get("valid") is False
        and v_wrong_origin.get("valid") is False
        and v_tampered.get("valid") is False
        and evo.get("valid") is True
    )

    priv_path = tmp_dir / "cp_priv.pem"
    pub_path = tmp_dir / "cp_pub.pem"
    cp_out = tmp_dir / "checkpoint.json"
    priv_path.write_bytes(priv_pem if isinstance(priv_pem, bytes) else priv_pem.encode("utf-8"))
    pub_path.write_bytes(pub_pem if isinstance(pub_pem, bytes) else pub_pem.encode("utf-8"))

    p_sign = subprocess.run(
        [
            PY,
            str(HERE / "entrypoint.py"),
            "tlog-checkpoint",
            "--db",
            str(db_path),
            "--sign-key",
            str(priv_path),
            "--out",
            str(cp_out),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    p_ver = subprocess.run(
        [
            PY,
            str(HERE / "entrypoint.py"),
            "tlog-checkpoint",
            "--verify",
            str(cp_out),
            "--verify-pub",
            str(pub_path),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    cli_ok = p_sign.returncode == 0 and cp_out.is_file() and p_ver.returncode == 0

    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_otel_trace_and_version(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env = {
        "path": "C:\\Users\\analyst\\secret\\dropper.exe",
        "artifact": {"domain": "pe", "sha256": "c" * 64},
        "route": {"domain": "pe", "plan": ["mmap_pe_imports", "detect_pe_injection_apis", "evaluate_verdict"]},
        "verdict": {"decision": "block", "reasons": ["pe.injection.triplet"]},
        "findings": [{"rule": "pe.injection.triplet", "severity": "high", "message": "inj"}],
        "execution": {
            "plan_status": "ok",
            "elapsed_s": 0.005,
            "steps": [
                {"tool": "mmap_pe_imports", "latency_s": 0.001, "p90_s": 0.002, "cache_hit": False},
                {"tool": "detect_pe_injection_apis", "latency_s": 0.001, "p90_s": 0.002, "cache_hit": True},
            ],
        },
    }
    t1 = otel_trace_exporter.export_otlp_trace(env, start_time_unix_nano=1_700_000_000_000_000_000)
    t2 = otel_trace_exporter.export_otlp_trace(env, start_time_unix_nano=1_700_000_000_000_000_000)
    spans = t1["resourceSpans"][0]["scopeSpans"][0]["spans"]
    root = spans[0]
    children = spans[1:]
    t_json = json.dumps(t1)
    pii_clean = "C:\\Users\\" not in t_json and "dropper.exe" in t_json

    inproc_ok = (
        t1.get("schema_version") == otel_trace_exporter.SCHEMA_VERSION
        and t1 == t2
        and len(root["traceId"]) == 32
        and len(root["spanId"]) == 16
        and root["name"] == "tool_graph.scan"
        and len(children) == 2
        and all(c["parentSpanId"] == root["spanId"] and c["traceId"] == root["traceId"] for c in children)
        and pii_clean
    )

    env_path = tmp_dir / "env_otel.json"
    out_trace = tmp_dir / "trace.otlp.json"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "otel-export", str(env_path), "--out", str(out_trace)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and out_trace.is_file():
        loaded = json.loads(out_trace.read_text(encoding="utf-8"))
        cli_ok = (
            loaded.get("schema_version") == otel_trace_exporter.SCHEMA_VERSION
            and isinstance(loaded.get("resourceSpans"), list)
        )

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (2, 1, 0)

    return {
        "inproc_ok": inproc_ok,
        "pii_clean": pii_clean,
        "cli_ok": cli_ok,
        "ver_ok": ver_ok,
        "pass": inproc_ok and cli_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave33_"))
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
            "policy_z3_synthesizer": case_policy_z3_synthesizer(tmp_dir, cli_env),
            "tlog_signed_checkpoint": case_tlog_signed_checkpoint(tmp_dir, cli_env),
            "otel_trace_exporter": case_otel_trace_and_version(tmp_dir, cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
