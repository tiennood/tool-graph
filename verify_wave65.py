"""verify_wave65.py -- Wave 65 v6.1.0 (Email/Phishing Forensics Surface, 68/68 Z3 & 91/91 Suite) lock.

Locks every Wave 65 v6.1.0 invariant (offline, zero network I/O, RFC 2606 synthetic addresses only, zero PII):
  1. `email_phishing_forensics.py --self-check`, `entrypoint.py email-scan --self-check`,
     and `plugin_loader.CORE_NAMES` registration.
  2. `universal_artifact_router.auto_deep_scan()` routing synthetic `.eml` and `.mhtml` ->
     `route_family == "email_phishing"`, firing `killchain.email.spoofed_credential_phish`
     and `killchain.email.malicious_attachment_dropper`.
  3. `convergent_apk_fusion.py` + Z3 `68/68` `convergence_formal_verifier` + `pyproject.toml >= 6.1.0`.

    python verify_wave65.py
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
import convergence_formal_verifier
import convergent_apk_fusion
import plugin_loader
import universal_artifact_router

PY = sys.executable


def _run_cmd(args: list[str], cli_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        env=cli_env,
        cwd=str(HERE),
    )


def case_email_cli_and_router(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    em_mod = _run_cmd([PY, str(HERE / "email_phishing_forensics.py"), "--self-check"], cli_env).returncode == 0
    em_cli = _run_cmd([PY, str(HERE / "entrypoint.py"), "email-scan", "--self-check"], cli_env).returncode == 0
    core_ok = "email_phishing_forensics.py" in set(plugin_loader.CORE_NAMES)

    phish_eml = tmp_dir / "phish.eml"
    phish_eml.write_text(
        "From: Billing <billing@example.com>\n"
        "Reply-To: attacker@example.org\n"
        "Return-Path: <bounce@example.org>\n"
        "To: user@example.net\n"
        "Subject: Urgent Invoice\n"
        "Authentication-Results: mx.example.net; spf=fail; dkim=fail; dmarc=fail\n"
        "MIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="B65"\n'
        "\n"
        "--B65\n"
        "Content-Type: text/plain; charset=utf-8\n"
        "\n"
        "Verify now at https://xn--pple-43d.com/login\n"
        "--B65\n"
        'Content-Type: application/octet-stream; name="invoice.pdf.exe"\n'
        'Content-Disposition: attachment; filename="invoice.pdf.exe"\n'
        "\n"
        "MZ\n"
        "--B65--\n",
        encoding="utf-8",
    )
    mht = tmp_dir / "saved.mht"
    mht.write_text(
        "From: <saved@example.com>\n"
        "Subject: Snapshot\n"
        "MIME-Version: 1.0\n"
        "Content-Type: text/html; charset=utf-8\n"
        "\n"
        "<html><body>ok</body></html>\n",
        encoding="utf-8",
    )
    mhtml = tmp_dir / "saved.mhtml"
    mhtml.write_text(
        "From: <saved@example.com>\n"
        "Subject: Snapshot\n"
        "MIME-Version: 1.0\n"
        "Content-Type: text/html; charset=utf-8\n"
        "\n"
        "<html><body><a href='https://xn--pple-43d.com/login'>Go</a></body></html>\n",
        encoding="utf-8",
    )

    r_eml = universal_artifact_router.auto_deep_scan(str(phish_eml), live_network=False)
    r_mht = universal_artifact_router.auto_deep_scan(str(mht), live_network=False)
    r_mhtml = universal_artifact_router.auto_deep_scan(str(mhtml), live_network=False)
    eml_items = (r_eml.get("findings") or {}).get("items") or []
    eml_rules = {str(f.get("rule") or "") for f in eml_items if isinstance(f, dict)}
    route_ok = (
        r_eml.get("route_family") == "email_phishing"
        and "killchain.email.spoofed_credential_phish" in eml_rules
        and "killchain.email.malicious_attachment_dropper" in eml_rules
        and r_mht.get("route_family") == "email_phishing"
        and r_mhtml.get("route_family") == "email_phishing"
    )
    return {
        "em_mod": em_mod,
        "em_cli": em_cli,
        "core_ok": core_ok,
        "route_ok": route_ok,
        "pass": em_mod and em_cli and core_ok and route_ok,
    }


def case_fusion_z3_and_version() -> dict:
    findings = [
        {"rule": "email.auth.spf_dkim_dmarc_fail", "severity": "high", "message": "spf/dkim fail"},
        {"rule": "email.header.display_name_or_replyto_spoof", "severity": "high", "message": "replyto spoof"},
        {"rule": "email.body.phishing_link_or_homograph", "severity": "high", "message": "homograph link"},
        {"rule": "email.attachment.executable_or_double_ext", "severity": "high", "message": "invoice.pdf.exe"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    fusion_ok = (
        "killchain.email.spoofed_credential_phish" in fired
        and "killchain.email.malicious_attachment_dropper" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 68

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (6, 1, 0)

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave65_"))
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
            "email_cli_and_router": case_email_cli_and_router(tmp_dir, cli_env),
            "fusion_z3_and_version": case_fusion_z3_and_version(),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
