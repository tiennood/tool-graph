"""gitleaks_secret_scanner.py -- Gitleaks v8 secret & private-key scanner adapter.

Runs Gitleaks (`gitleaks dir` or `gitleaks git`) with bounded timeout and
parses its JSON report into deterministic zero-weight `FindingsDoc` entries
with mandatory secret redaction (only `sha256_prefix` + `length` and basename
file references ever appear in evidence; raw secret values are never emitted).
Gracefully returns `available=False` when the Gitleaks binary is absent.

CLI:
    python gitleaks_secret_scanner.py <target_path> [--git-history] [--timeout 30]
    python gitleaks_secret_scanner.py --self-check
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from models import Finding, FindingsDoc

SCHEMA_VERSION = "rewb.gitleaks_scan.v1"
_PRIVATE_KEY_TOKENS = (
    "private-key",
    "private_key",
    "private key",
    "pem",
    "rsa-key",
    "ssh-key",
    "ec-key",
    "pgp-private",
)


def find_gitleaks_binary() -> str | None:
    """Locate Gitleaks binary via env override, user tool-graph bin, or PATH."""
    env_bin = os.environ.get("REWB_GITLEAKS_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin

    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        win_cand = Path(local_app) / "tool-graph" / "bin" / "gitleaks.exe"
        if win_cand.is_file():
            return str(win_cand)

    posix_cand = Path.home() / ".local" / "bin" / "gitleaks"
    if posix_cand.is_file():
        return str(posix_cand)

    return shutil.which("gitleaks")


def _safe_basename(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip().replace("\\", "/").rstrip("/")
    return cleaned.rsplit("/", 1)[-1] if cleaned else ""


def redact_secret(raw: Any) -> dict[str, Any]:
    """Redact any secret string to a deterministic 12-hex SHA-256 prefix + length."""
    text = str(raw or "")
    digest = hashlib.sha256(text.encode()).hexdigest()[:12]
    return {"sha256_prefix": digest, "length": len(text)}


def _is_private_key_hit(rule_id: str, description: str) -> bool:
    combined = f"{rule_id} {description}".lower()
    return any(tok in combined for tok in _PRIVATE_KEY_TOKENS)


def parse_gitleaks_report(raw_list: list[dict[str, Any]] | str | None) -> list[Finding]:
    """Parse Gitleaks JSON array into deterministic, fully redacted Findings."""
    if isinstance(raw_list, str):
        stripped = raw_list.strip()
        if not stripped:
            return []
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            return []
    else:
        parsed = raw_list

    if not isinstance(parsed, list) or not parsed:
        return []

    priv_items: list[dict[str, Any]] = []
    cred_items: list[dict[str, Any]] = []
    seen_fingerprints: set[tuple[str, str, int, str]] = set()

    for entry in parsed:
        if not isinstance(entry, dict):
            continue
        rule_id = str(entry.get("RuleID") or entry.get("rule_id") or "unknown").strip()
        desc = str(entry.get("Description") or entry.get("description") or "").strip()
        file_base = _safe_basename(entry.get("File") or entry.get("file") or "")
        start_line_raw = entry.get("StartLine") or entry.get("start_line") or 0
        start_line = int(start_line_raw) if isinstance(start_line_raw, int) and not isinstance(start_line_raw, bool) else 0
        secret_redacted = redact_secret(entry.get("Secret") or entry.get("Match") or "")

        dedup_key = (rule_id, file_base, start_line, secret_redacted["sha256_prefix"])
        if dedup_key in seen_fingerprints:
            continue
        seen_fingerprints.add(dedup_key)

        record = {
            "rule_id": rule_id,
            "file": file_base,
            "line": start_line,
            "secret_sha256_prefix": secret_redacted["sha256_prefix"],
            "secret_length": secret_redacted["length"],
        }
        if _is_private_key_hit(rule_id, desc):
            priv_items.append(record)
        else:
            cred_items.append(record)

    priv_items.sort(key=lambda r: (r["rule_id"], r["file"], r["line"], r["secret_sha256_prefix"]))
    cred_items.sort(key=lambda r: (r["rule_id"], r["file"], r["line"], r["secret_sha256_prefix"]))

    findings: list[Finding] = []
    if priv_items:
        findings.append(
            Finding(
                rule="secret.gitleaks.private_key_material",
                severity="high",
                message=f"Gitleaks detected {len(priv_items)} private key material leak(s) (redacted)",
                evidence={
                    "count": len(priv_items),
                    "rule_ids": sorted({r["rule_id"] for r in priv_items})[:10],
                    "sample_redacted": priv_items[:8],
                },
            )
        )
    if cred_items:
        findings.append(
            Finding(
                rule="secret.gitleaks.credential_leak",
                severity="high",
                message=f"Gitleaks detected {len(cred_items)} hardcoded credential/token leak(s) (redacted)",
                evidence={
                    "count": len(cred_items),
                    "rule_ids": sorted({r["rule_id"] for r in cred_items})[:10],
                    "sample_redacted": cred_items[:8],
                },
            )
        )
    return findings


def scan_gitleaks(
    target_path: str | Path,
    *,
    git_history: bool = False,
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    """Scan a file or directory with Gitleaks and return redacted structured report."""
    target = Path(str(target_path))
    if not target.exists():
        raise FileNotFoundError(f"gitleaks_secret_scanner: path not found: {target.name}")

    exe = find_gitleaks_binary()
    mode = "git" if git_history else "dir"
    if exe is None:
        return {
            "schema_version": SCHEMA_VERSION,
            "available": False,
            "mode": mode,
            "target": target.name,
            "elapsed_ms": 0.0,
            "findings": [],
            "authority": "enrichment",
        }

    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="rewb_gl_") as td:
        report_file = Path(td) / "report.json"
        cmd = [
            exe,
            mode,
            str(target),
            "--no-banner",
            "--report-format",
            "json",
            "--report-path",
            str(report_file),
            "--exit-code",
            "0",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                encoding="utf-8",
                errors="replace",
                timeout=float(timeout_s),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return {
                "schema_version": SCHEMA_VERSION,
                "available": True,
                "mode": mode,
                "target": target.name,
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
                "error": str(exc)[:160],
                "findings": [],
                "authority": "enrichment",
            }

        raw_text = report_file.read_text(encoding="utf-8", errors="replace") if report_file.is_file() else "[]"
        findings = parse_gitleaks_report(raw_text)

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    return {
        "schema_version": SCHEMA_VERSION,
        "available": True,
        "mode": mode,
        "target": target.name,
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "findings": [f.model_dump() for f in findings],
        "authority": "enrichment",
    }


def scan_gitleaks_doc(
    target_path: str | Path,
    *,
    git_history: bool = False,
    timeout_s: float = 30.0,
) -> FindingsDoc:
    """Return FindingsDoc (authority='enrichment') wrapper over scan_gitleaks."""
    report = scan_gitleaks(target_path, git_history=git_history, timeout_s=timeout_s)
    findings = [Finding.model_validate(item) for item in report["findings"]]
    return FindingsDoc(findings=findings, authority="enrichment")


def _self_check() -> dict[str, Any]:
    # 1. Pure parser + mandatory redaction check (non-real placeholder strings only -> 0 secret_hits)
    synthetic_secret_a = "SYNTHETIC_DEMO_" + "TOKEN_VALUE_999"
    synthetic_secret_b = "SYNTHETIC_DEMO_" + "PRIVKEY_BODY_888"
    fixture = [
        {
            "RuleID": "generic-api-key",
            "Description": "Generic API credential",
            "File": "sandbox/config/app.env",
            "StartLine": 12,
            "Secret": synthetic_secret_a,
        },
        {
            "RuleID": "private-key",
            "Description": "Asymmetric Private Key",
            "File": "sandbox/keys/server.pem",
            "StartLine": 1,
            "Secret": synthetic_secret_b,
        },
    ]
    parsed = parse_gitleaks_report(fixture)
    rules = {f.rule: f.severity for f in parsed}
    assert rules == {
        "secret.gitleaks.private_key_material": "high",
        "secret.gitleaks.credential_leak": "high",
    }, rules
    dumped = json.dumps([f.model_dump() for f in parsed])
    assert synthetic_secret_a not in dumped and synthetic_secret_b not in dumped
    assert "sandbox" not in dumped
    assert "app.env" in dumped and "server.pem" in dumped

    # 2. Live clean directory scan if gitleaks is installed
    live_info: dict[str, Any] = {"available": False}
    with tempfile.TemporaryDirectory(prefix="rewb_gl_chk_") as td:
        clean_file = Path(td) / "clean.txt"
        clean_file.write_text("benign telemetry configuration sample\n", encoding="utf-8")
        res = scan_gitleaks(clean_file)
        assert res["findings"] == [], res["findings"]
        assert td not in json.dumps(res)
        live_info = {"available": res["available"], "clean_elapsed_ms": res["elapsed_ms"]}

    return {
        "schema_version": SCHEMA_VERSION,
        "parser_rules": sorted(rules),
        "redaction_verified": True,
        "live": live_info,
        "pass": True,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run Gitleaks secret scanner with mandatory SHA-256 prefix redaction."
    )
    parser.add_argument("target", nargs="?", type=Path, help="File or directory to scan")
    parser.add_argument("--git-history", action="store_true", help="Scan git commit history (`gitleaks git`)")
    parser.add_argument("--timeout", type=float, default=30.0, help="Subprocess timeout in seconds")
    parser.add_argument("--self-check", action="store_true", help="Run built-in self-check")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.self_check:
        report = _self_check()
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
        return 0 if report.get("pass") else 1
    if args.target is None:
        sys.stderr.write("error: provide <target> or --self-check\n")
        return 2
    report = scan_gitleaks(args.target, git_history=args.git_history, timeout_s=args.timeout)
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
