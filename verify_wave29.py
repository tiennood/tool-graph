"""verify_wave29.py -- Wave 29 v1.7.0 (Exact Shapley Verdict Attribution, Sigstore v0.3 OCI Bundle, Daemon Admission Guard) lock.

Locks every Wave 29 v1.7.0 invariant (zero PII, zero hardcoded local paths):
  1. `shapley_rule_attribution.py` + CLI `shapley-verdict`: exact rational
     Cooperative Game Theory Shapley attribution (`rewb.shapley_verdict.v1`),
     Efficiency + Symmetry + Null-Player axioms, exact parity (`max_abs_diff == 0.0`)
     against 2^n brute-force `verdict.decide()` enumeration.
  2. `oci_cosign_bundle.py` + CLI `oci-bundle`: Sigstore Bundle v0.3
     (`application/vnd.dev.sigstore.bundle.v0.3+json`) wrapping DSSE Ed25519 +
     `evidence_transparency_log.inclusion_proof`, offline fail-closed verify
     rejecting 1-byte tamper, wrong key, and target SHA-256 mismatch, zero PII.
  3. `daemon_rate_limiter.py`: zero-overhead pass-through (`enabled=False`),
     deterministic virtual-clock Token-Bucket refill, concurrency-before-token
     isolation, `guard()`, `from_env()`, and `pyproject.toml >= 1.7.0`.

    python verify_wave29.py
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
import daemon_rate_limiter
import ed25519_signer
import evidence_transparency_log
import oci_cosign_bundle
import shapley_rule_attribution

PY = sys.executable


def _sample_envelope() -> dict:
    return {
        "path": "C:\\Users\\analyst\\secret\\dropper.exe",
        "route": {"domain": "pe", "goals": []},
        "verdict": {
            "decision": "block",
            "reasons": ["pe.injection.triplet", "pe.packed.upx"],
            "severity_counts": {"high": 2, "medium": 1, "low": 1, "info": 0},
            "budget_ok": True,
            "total_p90_s": 0.01,
        },
        "findings": [
            {
                "rule": "pe.injection.triplet",
                "severity": "high",
                "message": "process injection triplet detected",
                "evidence": {"mitre": ["T1055"]},
            },
            {
                "rule": "pe.packed.upx",
                "severity": "high",
                "message": "packed binary",
                "evidence": {},
            },
            {
                "rule": "ioc.c2_url",
                "severity": "medium",
                "message": "external C2 URL",
                "evidence": {},
            },
            {
                "rule": "pe.info.section",
                "severity": "low",
                "message": "informational note",
                "evidence": {},
            },
        ],
        "execution": {
            "plan_status": "ok",
            "elapsed_s": 0.005,
            "steps": ["mmap_pe_imports", "detect_pe_injection_apis", "evaluate_verdict"],
        },
    }


def case_shapley_rule_attribution(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env = _sample_envelope()
    res = shapley_rule_attribution.attribute_verdict_shapley(env)
    attrs = res.get("attributions") or []
    by_rule = {row["rule"]: row for row in attrs}

    # Efficiency, Symmetry (two high findings -> 0.5 each), Null-player (medium & low -> 0.0)
    brute = shapley_rule_attribution.exact_shapley_bruteforce(
        env["findings"],
        target_decision="block",
        plan_status="ok",
    )
    ordered_analytical = [
        next(r["shapley_value"] for r in attrs if r["index"] == i)
        for i in range(len(env["findings"]))
    ]
    max_diff = max(abs(a - b) for a, b in zip(ordered_analytical, brute, strict=True))

    inproc_ok = (
        res.get("schema_version") == shapley_rule_attribution.SCHEMA_VERSION
        and (res.get("game") or {}).get("axioms_verified") is True
        and abs(float((res.get("game") or {}).get("efficiency_sum", 0.0)) - 1.0) <= 1e-12
        and by_rule["pe.injection.triplet"]["shapley_exact"] == "1/2"
        and by_rule["pe.packed.upx"]["shapley_exact"] == "1/2"
        and by_rule["ioc.c2_url"]["is_null_player"] is True
        and by_rule["pe.info.section"]["is_null_player"] is True
        and max_diff == 0.0
    )

    env_path = tmp_dir / "env_shapley.json"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "shapley-verdict", str(env_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_ok = (
                payload.get("schema_version") == shapley_rule_attribution.SCHEMA_VERSION
                and (payload.get("game") or {}).get("axioms_verified") is True
                and payload.get("contributing_findings") == 2
            )
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "inproc_ok": inproc_ok,
        "max_diff_vs_bruteforce": max_diff,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_oci_cosign_bundle(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env = _sample_envelope()
    target_file = tmp_dir / "dropper.exe"
    target_file.write_bytes(b"MZ" + b"\x90" * 64)

    kp1 = ed25519_signer.generate_keypair()
    kp2 = ed25519_signer.generate_keypair()
    priv_pem, pub_pem = kp1["private_key_pem"], kp1["public_key_pem"]
    wrong_pub_pem = kp2["public_key_pem"]

    tlog = evidence_transparency_log.TransparencyLog(tmp_dir / "oci_tlog.sqlite")
    tlog.append(env, artifact_sha256="a" * 64, verdict="block")
    tlog_proof = tlog.inclusion_proof(1)

    bundle = oci_cosign_bundle.build_oci_bundle(
        env,
        priv_pem,
        artifact_path=target_file,
        tlog_proof=tlog_proof,
    )
    bundle_json = json.dumps(bundle)
    pii_clean = "C:\\Users\\" not in bundle_json and str(tmp_dir) not in bundle_json

    ver_ok = oci_cosign_bundle.verify_oci_bundle(bundle, pub_pem, target_path=target_file)
    ver_wrong_key = oci_cosign_bundle.verify_oci_bundle(bundle, wrong_pub_pem, target_path=target_file)

    tampered = json.loads(bundle_json)
    tampered["mediaType"] = "application/vnd.dev.sigstore.bundle.v0.2+json"
    ver_tampered = oci_cosign_bundle.verify_oci_bundle(tampered, pub_pem, target_path=target_file)

    wrong_file = tmp_dir / "other.exe"
    wrong_file.write_bytes(b"MZ" + b"\x00" * 64)
    ver_wrong_target = oci_cosign_bundle.verify_oci_bundle(bundle, pub_pem, target_path=wrong_file)

    inproc_ok = (
        bundle.get("mediaType") == oci_cosign_bundle.SIGSTORE_BUNDLE_MEDIA_TYPE
        and pii_clean
        and ver_ok.get("valid") is True
        and ver_ok.get("tlog_verified") is True
        and ver_ok.get("target_sha256_match") is True
        and ver_wrong_key.get("valid") is False
        and ver_tampered.get("valid") is False
        and ver_wrong_target.get("valid") is False
    )

    # CLI `entrypoint.py oci-bundle` build + `--verify`
    env_path = tmp_dir / "env_oci.json"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    priv_path = tmp_dir / "priv.pem"
    pub_path = tmp_dir / "pub.pem"
    priv_path.write_bytes(priv_pem if isinstance(priv_pem, bytes) else priv_pem.encode("utf-8"))
    pub_path.write_bytes(pub_pem if isinstance(pub_pem, bytes) else pub_pem.encode("utf-8"))
    out_bundle = tmp_dir / "bundle.sigstore.json"

    p_build = subprocess.run(
        [
            PY,
            str(HERE / "entrypoint.py"),
            "oci-bundle",
            str(env_path),
            "--sign-key",
            str(priv_path),
            "--artifact",
            str(target_file),
            "--out",
            str(out_bundle),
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
            "oci-bundle",
            "--verify",
            str(out_bundle),
            "--verify-pub",
            str(pub_path),
            "--target",
            str(target_file),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    cli_ok = p_build.returncode == 0 and out_bundle.is_file() and p_ver.returncode == 0

    return {
        "inproc_ok": inproc_ok,
        "pii_clean": pii_clean,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_daemon_rate_limiter_and_version() -> dict:
    # 1. Zero-overhead pass-through when disabled
    noop = daemon_rate_limiter.TokenBucketLimiter()
    noop_ok = noop.enabled is False and noop.try_acquire() == (True, 0.0, "ok")

    # 2. Deterministic virtual clock token-bucket + concurrency-before-token isolation
    now = [100.0]
    lim = daemon_rate_limiter.TokenBucketLimiter(
        rate_per_sec=2.0,
        burst=2,
        max_inflight=1,
        clock=lambda: now[0],
    )
    a1 = lim.try_acquire()  # consumes 1 token, inflight=1
    c_rej = lim.try_acquire()  # concurrency_limited (must NOT burn 2nd token)
    lim.release_inflight()
    a2 = lim.try_acquire()  # consumes 2nd token, inflight=1
    lim.release_inflight()
    r_rej = lim.try_acquire()  # rate_limited, retry_after=0.5s
    now[0] += 0.5
    with lim.guard() as g_res:
        guarded_ok = g_res == (True, 0.0, "ok")
    st = lim.stats()

    limiter_ok = (
        noop_ok
        and a1 == (True, 0.0, "ok")
        and c_rej == (False, 0.0, "concurrency_limited")
        and a2 == (True, 0.0, "ok")
        and r_rej[0] is False
        and r_rej[2] == "rate_limited"
        and abs(r_rej[1] - 0.5) < 1e-6
        and guarded_ok
        and st["schema_version"] == daemon_rate_limiter.SCHEMA_VERSION
        and st["inflight"] == 0
        and st["allowed_total"] == 3
        and st["rejected_inflight_total"] == 1
        and st["rejected_rate_total"] == 1
    )

    # 3. from_env parsing
    env_lim = daemon_rate_limiter.TokenBucketLimiter.from_env(
        {"REWB_DAEMON_RPS": "5.0", "REWB_DAEMON_BURST": "10", "REWB_DAEMON_MAX_INFLIGHT": "4"}
    )
    from_env_ok = (
        env_lim.enabled is True
        and env_lim.rate_per_sec == 5.0
        and env_lim.burst == 10
        and env_lim.max_inflight == 4
    )

    # 4. pyproject.toml version >= 1.7.0
    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (1, 7, 0)

    return {
        "limiter_ok": limiter_ok,
        "from_env_ok": from_env_ok,
        "ver_ok": ver_ok,
        "pass": limiter_ok and from_env_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave29_"))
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
            "shapley_rule_attribution": case_shapley_rule_attribution(tmp_dir, cli_env),
            "oci_cosign_bundle": case_oci_cosign_bundle(tmp_dir, cli_env),
            "daemon_rate_limiter": case_daemon_rate_limiter_and_version(),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
