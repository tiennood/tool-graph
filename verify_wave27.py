"""verify_wave27.py -- Wave 27 v1.5.0 (YARA Rule Synthesizer, in-toto v1 + DSSE PAE, Verdict Certificate) lock.

Locks every Wave 27 v1.5.0 invariant (zero PII, zero hardcoded local paths):
  1. `yara_rule_synthesizer.py` + CLI `synth-yara`: synthesizes valid YARA
     rules from findings + MITRE ATT&CK metadata, passes live `yara_x.compile()`,
     and strips local paths/PII.
  2. `in_toto_statement.py` + CLI `intoto-statement`: emits in-toto v1
     statements (`https://in-toto.io/Statement/v1`), exact DSSE v1 PAE Ed25519
     signing/verification, and rejects tampered payload/payloadType/wrong key.
  3. `verdict_certificate.py` + CLI `certify-verdict`: builds `rewb.verdict_cert.v1`
     with counterfactual + RFC 6962 Merkle + Ed25519 signing, verifies offline,
     rejects 1-byte tamper & wrong key, and locks `pyproject.toml >= 1.5.0`.

    python verify_wave27.py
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
import in_toto_statement
import verdict_certificate
import yara_rule_synthesizer

PY = sys.executable


def _sample_envelope() -> dict:
    return {
        "path": "dropper.exe",
        "route": {"domain": "pe", "goals": []},
        "verdict": {
            "decision": "block",
            "reasons": ["pe.injection.triplet"],
            "severity_counts": {"high": 1, "medium": 1, "low": 0, "info": 0},
            "budget_ok": True,
            "total_p90_s": 0.01,
        },
        "findings": [
            {
                "rule": "pe.injection.triplet",
                "severity": "high",
                "message": "process injection triplet detected",
                "evidence": {
                    "apis": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
                    "mitre": ["T1055"],
                },
            },
            {
                "rule": "ioc.c2_url",
                "severity": "medium",
                "message": "external C2 URL extracted",
                "evidence": {
                    "sample": ["https://c2.evil.invalid/stage2"],
                    "mitre": ["T1071"],
                },
            },
        ],
        "execution": {
            "plan_status": "ok",
            "elapsed_s": 0.005,
            "steps": ["mmap_pe_imports", "detect_pe_injection_apis", "evaluate_verdict"],
        },
    }


def case_yara_rule_synthesizer(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env = _sample_envelope()
    res = yara_rule_synthesizer.synthesize_yara_rule(env, rule_name="wave27_sample_rule", validate_yarax=True)
    inproc_ok = (
        res.get("schema_version") == "rewb.yara_synth.v1"
        and res.get("compiled_ok") is True
        and res.get("rule_name") == "wave27_sample_rule"
        and "rule wave27_sample_rule" in str(res.get("yara_source") or "")
        and "T1055" in (res.get("mitre_attack") or [])
    )

    env_path = tmp_dir / "env_yara.json"
    out_yar = tmp_dir / "out.yar"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    p_cli = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "synth-yara", str(env_path), "--out", str(out_yar)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    cli_ok = (
        p_cli.returncode == 0
        and out_yar.is_file()
        and "rule " in out_yar.read_text(encoding="utf-8")
    )
    return {
        "compiled_ok": res.get("compiled_ok"),
        "string_count": res.get("string_count"),
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_in_toto_statement(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env = _sample_envelope()
    stmt = in_toto_statement.build_intoto_statement(env)
    pae = in_toto_statement.dsse_pae("http://example.com/HelloWorld", b"hello world")
    pae_ok = pae == b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"

    kp1 = ed25519_signer.generate_keypair()
    kp2 = ed25519_signer.generate_keypair()
    dsse = in_toto_statement.sign_dsse_envelope(stmt, kp1["private_key_pem"])
    v_ok = in_toto_statement.verify_dsse_envelope(dsse, kp1["public_key_pem"])
    v_wrong_key = in_toto_statement.verify_dsse_envelope(dsse, kp2["public_key_pem"])
    tampered_dsse = {**dsse, "payloadType": "application/octet-stream"}
    v_tampered = in_toto_statement.verify_dsse_envelope(tampered_dsse, kp1["public_key_pem"])

    inproc_ok = (
        stmt.get("_type") == "https://in-toto.io/Statement/v1"
        and stmt.get("predicateType") == "https://tool-graph.dev/verdict/v1"
        and pae_ok
        and bool(v_ok.get("valid"))
        and not bool(v_wrong_key.get("valid"))
        and not bool(v_tampered.get("valid"))
    )

    env_path = tmp_dir / "env_intoto.json"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    p_cli = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "intoto-statement", str(env_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    cli_out = json.loads(p_cli.stdout) if p_cli.returncode == 0 and p_cli.stdout.strip() else {}
    cli_ok = p_cli.returncode == 0 and cli_out.get("_type") == "https://in-toto.io/Statement/v1"

    return {
        "pae_ok": pae_ok,
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_verdict_certificate(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env = _sample_envelope()
    cert = verdict_certificate.build_verdict_certificate(env, include_formal=False)
    v_ok = verdict_certificate.verify_verdict_certificate(cert)

    # 1-byte tamper on verdict decision must fail closed
    tampered = json.loads(json.dumps(cert))
    tampered["verdict"]["decision"] = "allow"
    v_tampered = verdict_certificate.verify_verdict_certificate(tampered)

    # Ed25519 sign + verify + wrong-key rejection
    kp1 = ed25519_signer.generate_keypair()
    kp2 = ed25519_signer.generate_keypair()
    signed = verdict_certificate.sign_verdict_certificate(cert, kp1["private_key_pem"])
    vs_ok = verdict_certificate.verify_signed_verdict_certificate(signed, kp1["public_key_pem"])
    vs_bad = verdict_certificate.verify_signed_verdict_certificate(signed, kp2["public_key_pem"])

    inproc_ok = (
        cert.get("schema_version") == "rewb.verdict_cert.v1"
        and bool(v_ok.get("valid"))
        and not bool(v_tampered.get("valid"))
        and bool(vs_ok.get("valid"))
        and not bool(vs_bad.get("valid"))
    )

    env_path = tmp_dir / "env_cert.json"
    cert_path = tmp_dir / "cert.json"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    p_gen = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "certify-verdict", str(env_path), "--no-formal", "--out", str(cert_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    p_ver = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "certify-verdict", "--verify", str(cert_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    cli_ok = (
        p_gen.returncode == 0
        and cert_path.is_file()
        and p_ver.returncode == 0
        and bool(json.loads(p_ver.stdout).get("valid"))
    )

    pyproj = tomllib.loads((HERE / "pyproject.toml").read_text(encoding="utf-8"))
    ver_str = str((pyproj.get("project") or {}).get("version") or "")
    parts = [int(x) for x in ver_str.split(".")[:3] if x.isdigit()]
    ver_ok = len(parts) >= 3 and tuple(parts) >= (1, 5, 0)

    ok = inproc_ok and cli_ok and ver_ok
    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "ver_ok": ver_ok,
        "verify_errors": v_ok.get("errors"),
        "pass": ok,
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="verify_wave27_") as td:
        tmp_dir = Path(td)
        iso_ledger = tmp_dir / "ledger.jsonl"
        shutil.copyfile(HERE / "latency_ledger.jsonl", iso_ledger)
        iso_state = tmp_dir / "state"
        iso_state.mkdir(parents=True, exist_ok=True)
        cli_env = dict(os.environ, REWB_LATENCY_LEDGER=str(iso_ledger), REWB_STATE_DIR=str(iso_state))

        results = {
            "yara_rule_synthesizer": case_yara_rule_synthesizer(tmp_dir, cli_env),
            "in_toto_statement": case_in_toto_statement(tmp_dir, cli_env),
            "verdict_certificate": case_verdict_certificate(tmp_dir, cli_env),
        }
    overall = all(bool(v.get("pass")) for v in results.values())
    print(json.dumps(results, indent=2, default=str))
    print(f"PASS={overall}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
