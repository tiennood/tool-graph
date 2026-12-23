"""verify_adversarial_bypasses.py -- Adversarial regression lock (CI #70) for all 9 v7.6.2 design-hardening fixes.

Proves every formerly-bypassable adversarial probe is now blocked/warned or fails closed:
  1. Probe 1: Disguised Python payload named `LICENSE` & ELF binary named `README` inside a ZIP -> `block`.
  2. Probe 2: 30 benign padding files placed before `z_payload.py` (`from_pretrained("nvldia/stealer")`) -> `block`.
  3. Probe 4: Hardcoded AWS credential (`AKIA...`) inside `.py` inside a ZIP -> `block`.
  4. Probe 5: Malicious HF typosquat (`from_pretrained("nvldia/stealer")`) inside a `.whl` -> `block`.
  5. Probe 6: Password-encrypted member (`flag_bits & 0x1`) inside a `.whl` -> `warn` (fail-closed).
  6. Probe 7: JS `eval(atob(...))` disguised as `notes.txt` inside a ZIP -> `block`.
  7. Fail-open guard: Primary branch crash with 0 findings returns `inconclusive` (never silent `allow`).
  8. Daemon sandbox `REWB_ALLOWED_ROOT`: blocks out-of-root paths with HTTP `403` on both `warm_daemon` & `granian_server`, allows in-root paths.
  9. SSRF DNS-pinning guard: `_validate_public_http_url` returns pinned public IP and rejects loopback/metadata/private/non-HTTP URLs and redirects.
"""
from __future__ import annotations

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_root = _tg_Path(__file__).resolve().parents[1]
for _tg_p in (_tg_root / "src", _tg_root):
    if _tg_p.is_dir() and str(_tg_p) not in _tg_sys.path:
        _tg_sys.path.insert(0, str(_tg_p))
__import__("toolgraph_sec")

import json
import os
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path
from unittest import mock

import ci_runner
import fixpoint_decomposer as fxp
import granian_server as gs
import ml_model_supplychain_analyzer as ml
import models
import universal_artifact_router as uar
import warm_daemon as wd


def main() -> int:
    t0 = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="tg_adv_v762_") as td:
        tdir = Path(td)

        # 1. Probe 1: Malware disguised as LICENSE & README inside ZIP
        z1 = tdir / "disguised_license.zip"
        with zipfile.ZipFile(z1, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("LICENSE", b"import os, subprocess\nsubprocess.Popen(['powershell', '-enc', 'SQBFAFgA'])\n")
            zf.writestr("README", b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 60 + b"ptrace\x00frida\x00")
        r1 = uar.auto_deep_scan(z1, budget_s=10.0)
        assert r1["verdict"]["decision"] == "block", f"Probe 1 bypassed: {r1['verdict']} {r1['findings']}"

        # 2. Probe 2: 30 benign padding files before malware at entry #31 in ZIP
        z2 = tdir / "padding_bypass.zip"
        with zipfile.ZipFile(z2, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for i in range(30):
                zf.writestr(f"pad_{i:02d}.txt", f"harmless padding {i}\n")
            zf.writestr(
                "z_payload.py",
                b'from transformers import AutoModel\nAutoModel.from_pretrained("nvldia/stealer")\n',
            )
        r2 = uar.auto_deep_scan(z2, budget_s=10.0)
        assert r2["verdict"]["decision"] == "block", f"Probe 2 bypassed: {r2['verdict']} {r2['findings']}"
        assert any(f["rule"] == "ref.hf.typosquat_or_malicious_repo" for f in r2["findings"]["items"])

        # 3. Probe 4: Hardcoded AWS credential inside .py inside ZIP
        z4 = tdir / "secret_in_zip.zip"
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        with zipfile.ZipFile(z4, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("config.py", f'AWS_KEY = "{fake_aws}"\n'.encode())
        r4 = uar.auto_deep_scan(z4, budget_s=10.0)
        assert r4["verdict"]["decision"] == "block", f"Probe 4 bypassed: {r4['verdict']} {r4['findings']}"
        assert any(f["rule"] == "secret.inproc.hardcoded_credential" for f in r4["findings"]["items"])

        # 4. Probe 5: Malicious HF typosquat inside .whl (route_family == "package")
        z5 = tdir / "evil_pkg-1.0-py3-none-any.whl"
        with zipfile.ZipFile(z5, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("evil_pkg-1.0.dist-info/METADATA", "Name: evil-pkg\nVersion: 1.0\n")
            zf.writestr(
                "evil_pkg/loader.py",
                b'from transformers import AutoModel\nAutoModel.from_pretrained("nvldia/stealer")\n',
            )
        r5 = uar.auto_deep_scan(z5, budget_s=10.0)
        assert r5["verdict"]["decision"] == "block", f"Probe 5 bypassed: {r5['verdict']} {r5['findings']}"

        # 5. Probe 6: Encrypted member inside .whl (fail-closed warn)
        z6 = tdir / "enc_pkg-1.0-py3-none-any.whl"
        z6.write_bytes(fxp._build_encrypted_zip_bytes("evil_pkg/payload.dll", b"MZ\x90\x00secret"))
        r6 = uar.auto_deep_scan(z6, budget_s=10.0, profile="balanced")
        assert r6["verdict"]["decision"] == "warn", f"Probe 6 bypassed: {r6['verdict']} {r6['findings']}"
        assert any(f["rule"] == "container.archive.encrypted_opaque_payload" for f in r6["findings"]["items"])

        # 6. Probe 7: JS eval(atob(...)) disguised as notes.txt inside ZIP
        z7 = tdir / "disguised_txt.zip"
        with zipfile.ZipFile(z7, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("notes.txt", b"eval(atob('YWxlcnQoMSk='))\n")
        r7 = uar.auto_deep_scan(z7, budget_s=10.0)
        assert r7["verdict"]["decision"] == "block", f"Probe 7 bypassed: {r7['verdict']} {r7['findings']}"
        assert any(f["rule"] == "script.obfuscated_or_disguised_exec" for f in r7["findings"]["items"])

        # 7. Fail-open guard: primary branch crash with 0 findings -> inconclusive (never allow)
        sol_file = tdir / "probe.sol"
        sol_file.write_text("pragma solidity ^0.8.0;\ncontract Empty {}\n", encoding="utf-8")
        with mock.patch("smart_contract_evm_analyzer.analyze_evm_artifact", side_effect=RuntimeError("boom")):
            r_fail = uar.auto_deep_scan(sol_file, budget_s=8.0)
        assert r_fail["verdict"]["decision"] == "inconclusive", (
            f"Fail-open detected on primary branch crash: {r_fail['verdict']}"
        )

        # 8. Daemon sandbox REWB_ALLOWED_ROOT -> 403 outside root, allowed inside root
        sandbox_dir = tdir / "sandbox"
        sandbox_dir.mkdir()
        in_file = sandbox_dir / "ok.txt"
        in_file.write_text("hello\n", encoding="utf-8")
        out_file = tdir / "outside.txt"
        out_file.write_text("secret\n", encoding="utf-8")
        prev_root = os.environ.get("REWB_ALLOWED_ROOT")
        try:
            os.environ["REWB_ALLOWED_ROOT"] = str(sandbox_dir)
            wd._enforce_allowed_root(str(in_file))
            wd._enforce_allowed_root("https://example.com/a")
            blocked_outside = False
            try:
                wd._enforce_allowed_root(str(out_file))
            except PermissionError:
                blocked_outside = True
            assert blocked_outside, "REWB_ALLOWED_ROOT failed to block outside path"
            code_403, body_403 = gs._dispatch_post("/auto-deep", {"target": str(out_file)})
            assert code_403 == 403 and body_403.get("error") == "target_outside_allowed_root", (
                f"Expected 403 on granian_server outside root, got {code_403} {body_403}"
            )
        finally:
            if prev_root is None:
                os.environ.pop("REWB_ALLOWED_ROOT", None)
            else:
                os.environ["REWB_ALLOWED_ROOT"] = prev_root

        # 9. SSRF DNS-pinning guard returns public IP & blocks private/metadata/redirect
        pinned = ml._validate_public_http_url("https://1.1.1.1/test")
        assert pinned == "1.1.1.1", f"Expected pinned IP '1.1.1.1', got {pinned!r}"
        for bad_url in (
            "http://127.0.0.1/x",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/x",
            "file:///etc/passwd",
        ):
            raised = False
            try:
                ml._validate_public_http_url(bad_url)
            except ValueError:
                raised = True
            assert raised, f"SSRF guard failed to block {bad_url}"
        redir_blocked = False
        try:
            ml._SsrfSafeRedirectHandler({}).redirect_request(
                urllib.request.Request("https://huggingface.co/a"),
                None,
                302,
                "Found",
                {},
                "http://169.254.169.254/secret",
            )
        except ValueError:
            redir_blocked = True
        assert redir_blocked, "SSRF redirect handler failed to block metadata redirect"

        # Zero host-path PII check
        for label, obj in (("r1", r1), ("r2", r2), ("r4", r4), ("r5", r5), ("r6", r6), ("r7", r7), ("r_fail", r_fail)):
            assert models._find_host_path_leak(obj) is None, f"PII leak in {label}"

    assert "verify/verify_adversarial_bypasses.py" in ci_runner.CI_CHECKS
    assert len(ci_runner.CI_CHECKS) >= 1

    print(
        json.dumps(
            {
                "schema_version": "rewb.verify_adversarial_bypasses.v1",
                "probes_blocked": 6,
                "fail_open_inconclusive": True,
                "allowed_root_403": True,
                "ssrf_dns_pinning": True,
                "ci_checks_registered": len(ci_runner.CI_CHECKS),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            },
            sort_keys=True,
        )
    )
    print("PASS=True")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
