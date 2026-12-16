"""verify_wave30.py -- Wave 30 v1.8.0 (RFC 6962 Merkle Consistency Proofs, K8s AdmissionReview v1, GitHub PR Security Gate) lock.

Locks every Wave 30 v1.8.0 invariant (zero PII, zero hardcoded local paths):
  1. `merkle_log_consistency.py` + CLI `tlog-consistency`: RFC 6962 inclusion
     and consistency proofs over `evidence_transparency_log.TransparencyLog`,
     split-view / equivocation rejection, and `log_tree_head` / `log_consistency_proof`.
  2. `k8s_admission_webhook.py` + CLI `k8s-admission`: Kubernetes
     `admission.k8s.io/v1` `AdmissionReview` fail-closed evaluation with signed
     OCI Cosign bundle (`allowed=True, code=200`), 1-byte tampered OCI bundle
     (`allowed=False, code=403`), missing UID fail-closed, and CLI `0`/`1`.
  3. `github_sarif_pr_comment.py` + CLI `pr-comment`: deterministic basename-only
     GitHub PR Security Gate Markdown (`rewb.pr_report.v1`) integrating Shapley
     rule attribution + Counterfactual MHS + Corpus Diff regression alert,
     HTML/Markdown escaping, CLI exit `0` clean / `1` blocked, and
     `pyproject.toml >= 1.8.0`.

    python verify_wave30.py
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
import github_sarif_pr_comment
import k8s_admission_webhook
import merkle_log_consistency
import oci_cosign_bundle

PY = sys.executable


def _sample_block_envelope() -> dict:
    return {
        "path": "C:\\Users\\analyst\\secret\\dropper.exe",
        "route": {"domain": "pe", "goals": []},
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
                "message": "process injection triplet detected <img src=x>",
                "evidence": {"mitre": ["T1055"]},
            }
        ],
        "execution": {
            "plan_status": "ok",
            "elapsed_s": 0.005,
            "steps": ["mmap_pe_imports", "detect_pe_injection_apis", "evaluate_verdict"],
        },
    }


def _sample_allow_envelope() -> dict:
    return {
        "path": "C:\\Users\\analyst\\secret\\clean.exe",
        "route": {"domain": "pe", "goals": []},
        "verdict": {
            "decision": "allow",
            "reasons": [],
            "severity_counts": {"high": 0, "medium": 0, "low": 0, "info": 0},
            "budget_ok": True,
            "total_p90_s": 0.005,
        },
        "findings": [],
        "execution": {
            "plan_status": "ok",
            "elapsed_s": 0.002,
            "steps": ["mmap_pe_imports", "evaluate_verdict"],
        },
    }


def case_merkle_log_consistency(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    leaves = [f"leaf-{i}".encode("ascii") for i in range(13)]
    root_7 = merkle_log_consistency.merkle_tree_hash(leaves[:7]).hex()
    root_13 = merkle_log_consistency.merkle_tree_hash(leaves[:13]).hex()

    inc_proof = merkle_log_consistency.generate_inclusion_proof(leaves[:13], 5)
    inc_ok = merkle_log_consistency.verify_inclusion_proof(leaves[5], 5, 13, inc_proof, root_13)
    inc_tamper = merkle_log_consistency.verify_inclusion_proof(b"tampered", 5, 13, inc_proof, root_13)

    cons_proof = merkle_log_consistency.generate_consistency_proof(leaves[:13], 7, 13)
    cons_ok = merkle_log_consistency.verify_consistency_proof(7, 13, root_7, root_13, cons_proof)

    # Split-view / equivocation attack: mutate leaf 2 in second tree
    evil_leaves = list(leaves[:13])
    evil_leaves[2] = b"evil-leaf-2"
    evil_root_13 = merkle_log_consistency.merkle_tree_hash(evil_leaves).hex()
    evil_proof = merkle_log_consistency.generate_consistency_proof(evil_leaves, 7, 13)
    split_rejected = not merkle_log_consistency.verify_consistency_proof(7, 13, root_7, evil_root_13, evil_proof)

    # TransparencyLog integration + CLI `tlog-consistency`
    db_path = tmp_dir / "merkle_tlog.sqlite"
    tlog = evidence_transparency_log.TransparencyLog(db_path)
    for i in range(10):
        tlog.append({"idx": i, "verdict": {"decision": "allow"}}, artifact_sha256=f"{i + 1:064x}", verdict="allow")

    head = merkle_log_consistency.log_tree_head(db_path)
    log_proof = merkle_log_consistency.log_consistency_proof(db_path, 4, 10)
    inproc_ok = (
        inc_ok
        and not inc_tamper
        and cons_ok
        and split_rejected
        and head.get("tree_size") == 10
        and log_proof.get("schema_version") == merkle_log_consistency.SCHEMA_VERSION
        and log_proof.get("verified") is True
    )

    proc = subprocess.run(
        [
            PY,
            str(HERE / "entrypoint.py"),
            "tlog-consistency",
            "--db",
            str(db_path),
            "--first-size",
            "4",
            "--second-size",
            "10",
        ],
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
                payload.get("schema_version") == merkle_log_consistency.SCHEMA_VERSION
                and payload.get("verified") is True
                and payload.get("first_size") == 4
                and payload.get("second_size") == 10
            )
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "inproc_ok": inproc_ok,
        "split_rejected": split_rejected,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_k8s_admission_webhook(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    kp = ed25519_signer.generate_keypair()
    priv_pem, pub_pem = kp["private_key_pem"], kp["public_key_pem"]

    allow_env = _sample_allow_envelope()
    bundle = oci_cosign_bundle.build_oci_bundle(allow_env, priv_pem)

    def _make_review(uid: str | None, annotations: dict[str, str]) -> dict:
        req: dict = {
            "object": {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "api-svc", "annotations": annotations},
                "spec": {
                    "template": {
                        "metadata": {"annotations": {}},
                        "spec": {"containers": [{"name": "app", "image": "ghcr.io/org/app:v1"}]},
                    }
                },
            }
        }
        if uid is not None:
            req["uid"] = uid
        return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": req}

    # 1. Valid signed OCI bundle -> allowed=True, code=200
    rev_ok = _make_review("uid-ok-1", {"tool-graph.dev/oci-bundle-json": json.dumps(bundle)})
    resp_ok = k8s_admission_webhook.evaluate_admission_review(rev_ok, public_key_pem=pub_pem)

    # 2. Tampered OCI bundle -> fail-closed allowed=False, code=403
    tampered_bundle = json.loads(json.dumps(bundle))
    tampered_bundle["mediaType"] = "application/vnd.dev.sigstore.bundle.v0.2+json"
    rev_bad = _make_review("uid-bad-2", {"tool-graph.dev/oci-bundle-json": json.dumps(tampered_bundle)})
    resp_bad = k8s_admission_webhook.evaluate_admission_review(rev_bad, public_key_pem=pub_pem)

    # 3. Missing UID -> fail-closed allowed=False
    rev_no_uid = _make_review(None, {"tool-graph.dev/verdict-json": json.dumps(allow_env)})
    resp_no_uid = k8s_admission_webhook.evaluate_admission_review(rev_no_uid)

    inproc_ok = (
        resp_ok.get("apiVersion") == "admission.k8s.io/v1"
        and resp_ok.get("kind") == "AdmissionReview"
        and (resp_ok.get("response") or {}).get("allowed") is True
        and ((resp_ok.get("response") or {}).get("status") or {}).get("code") == 200
        and (resp_bad.get("response") or {}).get("allowed") is False
        and ((resp_bad.get("response") or {}).get("status") or {}).get("code") == 403
        and (resp_no_uid.get("response") or {}).get("allowed") is False
    )

    # CLI `entrypoint.py k8s-admission` (0 allowed / 1 denied)
    pub_path = tmp_dir / "k8s_pub.pem"
    pub_path.write_bytes(pub_pem if isinstance(pub_pem, bytes) else pub_pem.encode("utf-8"))
    rev_ok_path = tmp_dir / "rev_ok.json"
    rev_bad_path = tmp_dir / "rev_bad.json"
    rev_ok_path.write_text(json.dumps(rev_ok), encoding="utf-8")
    rev_bad_path.write_text(json.dumps(rev_bad), encoding="utf-8")

    p_ok = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "k8s-admission", str(rev_ok_path), "--verify-pub", str(pub_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    p_bad = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "k8s-admission", str(rev_bad_path), "--verify-pub", str(pub_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    cli_ok = p_ok.returncode == 0 and p_bad.returncode == 1

    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_pr_comment_and_version(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    blk = _sample_block_envelope()
    allow = _sample_allow_envelope()
    diff_obj = {
        "regression_detected": True,
        "transition_matrix": {"block->allow": 1},
        "downgrades": [{"artifact": "C:\\Users\\analyst\\dropper.exe", "from": "block", "to": "allow"}],
        "latency": {"ratio": 1.05, "baseline_median_ms": 10.0, "candidate_median_ms": 10.5},
    }

    rep1 = github_sarif_pr_comment.render_pr_comment(blk, corpus_diff=diff_obj)
    rep2 = github_sarif_pr_comment.render_pr_comment(blk, corpus_diff=diff_obj)
    md = str(rep1.get("markdown") or "")

    pii_clean = "C:\\Users\\" not in md
    xss_escaped = "<img src=x>" not in md
    inproc_ok = (
        rep1.get("schema") == github_sarif_pr_comment.SCHEMA_VERSION
        and rep1.get("markdown") == rep2.get("markdown")
        and rep1.get("should_block_pr") is True
        and "Shapley" in md
        and "Counterfactual" in md
        and "[!CAUTION]" in md
        and pii_clean
        and xss_escaped
    )

    blk_path = tmp_dir / "pr_blk.json"
    allow_path = tmp_dir / "pr_allow.json"
    out_md = tmp_dir / "comment.md"
    blk_path.write_text(json.dumps(blk), encoding="utf-8")
    allow_path.write_text(json.dumps(allow), encoding="utf-8")

    p_blk = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "pr-comment", str(blk_path), "--out", str(out_md)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    p_allow = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "pr-comment", str(allow_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    cli_ok = p_blk.returncode == 1 and out_md.is_file() and p_allow.returncode == 0

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (1, 8, 0)

    return {
        "inproc_ok": inproc_ok,
        "pii_clean": pii_clean,
        "cli_ok": cli_ok,
        "ver_ok": ver_ok,
        "pass": inproc_ok and cli_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave30_"))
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
            "merkle_log_consistency": case_merkle_log_consistency(tmp_dir, cli_env),
            "k8s_admission_webhook": case_k8s_admission_webhook(tmp_dir, cli_env),
            "github_sarif_pr_comment": case_pr_comment_and_version(tmp_dir, cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
