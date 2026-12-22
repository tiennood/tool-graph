"""opengrep_ast_scanner.py -- Zero-weight multi-language Opengrep AST SAST adapter.

Runs Opengrep (`opengrep scan --config <rules.yaml> --json --quiet`) with an
embedded zero-weight multi-language YAML rulepack written to an ephemeral
temporary directory and cleaned up immediately after scanning.

Rules emitted:
  * `sast.opengrep.code_exec`             (`high`: Python eval/exec, JS eval/Function)
  * `sast.opengrep.deserialization`       (`high`: Python pickle.load(s), unsafe yaml.load)
  * `sast.opengrep.command_injection`     (`high`: Python subprocess shell=True, Java Runtime.exec)
  * `sast.opengrep.dynamic_class_loading` (`medium`: Java/Android DexClassLoader/PathClassLoader)

CLI:
    python opengrep_ast_scanner.py <path> [--timeout-s 30] [--compact]
    python opengrep_ast_scanner.py --self-check
"""
import argparse
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "rewb.opengrep_ast.v1"

SCANNED_EXTENSIONS: frozenset[str] = frozenset({
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".java",
    ".sol",
})

_RULE_PREFIX = "sast.opengrep."
_RULE_SEVERITY: dict[str, str] = {
    "sast.opengrep.code_exec": "high",
    "sast.opengrep.deserialization": "high",
    "sast.opengrep.command_injection": "high",
    "sast.opengrep.dynamic_class_loading": "medium",
    "sast.opengrep.solidity_reentrancy": "high",
    "sast.opengrep.solidity_tx_origin": "high",
}
_OPENGREP_SEV_MAP: dict[str, str] = {
    "ERROR": "high",
    "HIGH": "high",
    "CRITICAL": "high",
    "WARNING": "medium",
    "MEDIUM": "medium",
    "INFO": "low",
    "LOW": "low",
}
_MAX_MATCHES_REPORTED = 100

_EMBEDDED_RULES_YAML = r"""rules:
  - id: sast.opengrep.code_exec.py
    languages: [python]
    severity: ERROR
    message: Dynamic Python code execution via eval() or exec()
    pattern-either:
      - pattern: eval(...)
      - pattern: exec(...)

  - id: sast.opengrep.code_exec.js
    languages: [javascript, typescript]
    severity: ERROR
    message: Dynamic JavaScript code execution via eval() or Function()
    pattern-either:
      - pattern: eval(...)
      - pattern: new Function(...)
      - pattern: Function(...)

  - id: sast.opengrep.deserialization.py
    languages: [python]
    severity: ERROR
    message: Unsafe Python deserialization via pickle.load(s) or yaml.load without SafeLoader
    pattern-either:
      - pattern: pickle.loads(...)
      - pattern: pickle.load(...)
      - patterns:
          - pattern: yaml.load($DATA, ...)
          - pattern-not: yaml.load($DATA, Loader=yaml.SafeLoader)
          - pattern-not: yaml.load($DATA, Loader=yaml.CSafeLoader)

  - id: sast.opengrep.command_injection.py
    languages: [python]
    severity: ERROR
    message: Subprocess invocation with shell=True enables command injection
    pattern: subprocess.$FUNC(..., shell=True, ...)

  - id: sast.opengrep.command_injection.java
    languages: [java]
    severity: ERROR
    message: OS command execution via Runtime.getRuntime().exec()
    pattern: Runtime.getRuntime().exec(...)

  - id: sast.opengrep.dynamic_class_loading.java
    languages: [java]
    severity: WARNING
    message: Dynamic Android DEX/class loading via DexClassLoader or PathClassLoader
    pattern-either:
      - pattern: new DexClassLoader(...)
      - pattern: new PathClassLoader(...)

  - id: sast.opengrep.solidity_reentrancy.sol
    languages: [solidity]
    severity: ERROR
    message: Potential Solidity reentrancy with external call before state write
    pattern-regex: '\.call\s*(?:\{[^}]*\})?\s*\([^)]*\)[^;]*;[\s\S]{0,240}?\b[A-Za-z_][A-Za-z0-9_]*\s*\[[^\]]+\]\s*(?:-=|=)(?!=)'

  - id: sast.opengrep.solidity_tx_origin.sol
    languages: [solidity]
    severity: ERROR
    message: Insecure Solidity authorization using tx.origin instead of msg.sender
    pattern-either:
      - pattern: require(tx.origin == $OWNER, ...)
      - pattern: require($OWNER == tx.origin, ...)
      - pattern: if (tx.origin == $OWNER) ...
      - pattern: if (tx.origin != $OWNER) ...
"""


def find_opengrep_bin() -> str | None:
    """Resolve opengrep binary via env override -> standard user dirs -> PATH."""
    env_val = os.environ.get("REWB_OPENGREP_BIN", "").strip()
    if env_val and Path(env_val).is_file():
        return str(Path(env_val))

    exe_name = "opengrep.exe" if os.name == "nt" else "opengrep"

    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        cand = Path(local_app_data) / "tool-graph" / "bin" / exe_name
        if cand.is_file():
            return str(cand)

    posix_cand = Path.home() / ".local" / "bin" / exe_name
    if posix_cand.is_file():
        return str(posix_cand)

    found = shutil.which("opengrep")
    return str(found) if found else None


def _safe_basename(path: str | Path) -> str:
    return Path(path).name if path else ""


def _normalize_rule_id(check_id: str) -> str:
    cid = str(check_id or "").strip()
    idx = cid.find(_RULE_PREFIX)
    if idx >= 0:
        trimmed = cid[idx:]
        for canonical in _RULE_SEVERITY:
            if trimmed == canonical or trimmed.startswith(f"{canonical}."):
                return canonical
        return trimmed
    return cid or "sast.opengrep.unknown"


def parse_opengrep_report(
    raw_json: dict[str, Any],
    *,
    target_name: str = "",
) -> dict[str, Any]:
    """Pure parser for `opengrep scan --json` output with basename-only zero-PII evidence."""
    matches: list[dict[str, Any]] = []
    results = raw_json.get("results") if isinstance(raw_json, dict) else None
    if isinstance(results, list):
        for item in results:
            if not isinstance(item, dict):
                continue
            rule_id = _normalize_rule_id(str(item.get("check_id", "")))
            extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
            raw_sev = str(extra.get("severity", "WARNING")).upper()
            severity = _RULE_SEVERITY.get(rule_id) or _OPENGREP_SEV_MAP.get(raw_sev, "medium")
            start = item.get("start") if isinstance(item.get("start"), dict) else {}
            line = int(start.get("line", 0) or 0)
            file_base = _safe_basename(str(item.get("path", ""))) or target_name
            matches.append({
                "rule": rule_id,
                "severity": severity,
                "file": file_base,
                "line": line,
                "message": str(extra.get("message", "")),
            })

    matches.sort(key=lambda m: (m["rule"], m["file"], m["line"]))

    grouped: dict[str, list[dict[str, Any]]] = {}
    for m in matches:
        grouped.setdefault(m["rule"], []).append(m)

    findings: list[dict[str, Any]] = []
    for rule_id in sorted(grouped):
        group = grouped[rule_id]
        severity = _RULE_SEVERITY.get(rule_id) or group[0]["severity"]
        files = sorted({g["file"] for g in group if g["file"]})
        lines = sorted({g["line"] for g in group if g["line"] > 0})
        msg = f"Opengrep matched {rule_id} ({len(group)} hit(s) in {', '.join(files[:5])})"
        findings.append({
            "rule": rule_id,
            "severity": severity,
            "authority": "verdict",
            "tool": "opengrep_ast",
            "target": target_name,
            "count": len(group),
            "files": files[:20],
            "lines": lines[:20],
            "detail": msg,
            "message": msg,
            "evidence": {
                "target": target_name,
                "count": len(group),
                "files": files[:20],
                "lines": lines[:20],
            },
        })

    return {
        "schema": SCHEMA_VERSION,
        "tool": "opengrep_ast",
        "authority": "verdict",
        "target": target_name,
        "match_count": len(matches),
        "matches": matches[:_MAX_MATCHES_REPORTED],
        "findings": findings,
    }


def scan_opengrep_ast(target_path: str | Path, *, timeout_s: float = 30) -> dict[str, Any]:
    """Run Opengrep AST SAST with embedded multi-language rules on a file or directory."""
    target = Path(target_path)
    target_name = _safe_basename(target)
    binary = find_opengrep_bin()
    if not binary:
        return {
            "schema": SCHEMA_VERSION,
            "tool": "opengrep_ast",
            "available": False,
            "authority": "verdict",
            "target": target_name,
            "elapsed_ms": 0,
            "match_count": 0,
            "matches": [],
            "findings": [],
            "error": "opengrep binary not found",
        }
    if not target.exists():
        return {
            "schema": SCHEMA_VERSION,
            "tool": "opengrep_ast",
            "available": True,
            "authority": "verdict",
            "target": target_name,
            "elapsed_ms": 0,
            "match_count": 0,
            "matches": [],
            "findings": [],
            "error": "target path does not exist",
        }

    t0 = time.perf_counter_ns()
    with tempfile.TemporaryDirectory() as tmp:
        rules_path = Path(tmp) / "opengrep_rules.yaml"
        rules_path.write_text(_EMBEDDED_RULES_YAML, encoding="utf-8", newline="\n")
        cmd = [
            binary,
            "scan",
            "--config",
            str(rules_path),
            "--json",
            "--quiet",
            "--no-git-ignore",
            str(target),
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=max(1, timeout_s),
                check=False,
            )
        except subprocess.TimeoutExpired:
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000
            return {
                "schema": SCHEMA_VERSION,
                "tool": "opengrep_ast",
                "available": True,
                "authority": "verdict",
                "target": target_name,
                "elapsed_ms": round(elapsed_ms, 2),
                "match_count": 0,
                "matches": [],
                "findings": [],
                "error": f"timeout after {timeout_s}s",
            }
        except OSError as exc:
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000
            return {
                "schema": SCHEMA_VERSION,
                "tool": "opengrep_ast",
                "available": True,
                "authority": "verdict",
                "target": target_name,
                "elapsed_ms": round(elapsed_ms, 2),
                "match_count": 0,
                "matches": [],
                "findings": [],
                "error": str(exc),
            }

    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000
    stdout = (proc.stdout or "").strip()
    if not stdout:
        err = (proc.stderr or "").strip() or f"exit_code={proc.returncode}"
        return {
            "schema": SCHEMA_VERSION,
            "tool": "opengrep_ast",
            "available": True,
            "authority": "verdict",
            "target": target_name,
            "elapsed_ms": round(elapsed_ms, 2),
            "match_count": 0,
            "matches": [],
            "findings": [],
            "error": err[:240],
        }
    try:
        raw = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return {
            "schema": SCHEMA_VERSION,
            "tool": "opengrep_ast",
            "available": True,
            "authority": "verdict",
            "target": target_name,
            "elapsed_ms": round(elapsed_ms, 2),
            "match_count": 0,
            "matches": [],
            "findings": [],
            "error": f"invalid_json: {exc}",
        }

    parsed = parse_opengrep_report(raw, target_name=target_name)
    parsed["available"] = True
    parsed["elapsed_ms"] = round(elapsed_ms, 2)
    return parsed


def _self_check() -> dict[str, Any]:
    # 1. Pure parser verification across all 4 rule families
    fixture = {
        "results": [
            {
                "check_id": "tmp.sast.opengrep.code_exec",
                "path": "src/app.py",
                "start": {"line": 10},
                "extra": {"severity": "ERROR", "message": "eval call"},
            },
            {
                "check_id": "sast.opengrep.deserialization",
                "path": "src/app.py",
                "start": {"line": 14},
                "extra": {"severity": "ERROR", "message": "unsafe deserialization"},
            },
            {
                "check_id": "sast.opengrep.command_injection",
                "path": "src/app.py",
                "start": {"line": 18},
                "extra": {"severity": "ERROR", "message": "shell=True"},
            },
            {
                "check_id": "sast.opengrep.dynamic_class_loading",
                "path": "src/Loader.java",
                "start": {"line": 22},
                "extra": {"severity": "WARNING", "message": "DexClassLoader"},
            },
            {
                "check_id": "sast.opengrep.solidity_reentrancy.sol",
                "path": "contracts/Vault.sol",
                "start": {"line": 12},
                "extra": {"severity": "ERROR", "message": "reentrancy"},
            },
            {
                "check_id": "sast.opengrep.solidity_tx_origin.sol",
                "path": "contracts/Vault.sol",
                "start": {"line": 20},
                "extra": {"severity": "ERROR", "message": "tx.origin auth"},
            },
        ]
    }
    parsed = parse_opengrep_report(fixture, target_name="fixture")
    got_rules = {f["rule"]: f["severity"] for f in parsed["findings"]}
    parser_ok = (
        parsed["match_count"] == 6
        and got_rules == _RULE_SEVERITY
        and all("/" not in m["file"] and "\\" not in m["file"] for m in parsed["matches"])
    )

    # 2. Live scan verification on synthetic vulnerable vs clean Python files (if opengrep installed)
    live_available = False
    live_ok = True
    live_vuln_rules: list[str] = []
    live_clean_count = 0
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        vuln_py = tmp_dir / "vuln_sample.py"
        clean_py = tmp_dir / "clean_sample.py"
        vuln_py.write_text(
            "import subprocess\n"
            "import yaml\n"
            "def run_bad(user_input, raw_yaml):\n"
            "    eval(user_input)\n"
            "    yaml.load(raw_yaml)\n"
            "    subprocess.run(user_input, shell=True)\n",
            encoding="utf-8",
        )
        clean_py.write_text(
            "import json\n"
            "def run_safe(raw_json):\n"
            "    return json.loads(raw_json)\n",
            encoding="utf-8",
        )
        r_vuln = scan_opengrep_ast(vuln_py, timeout_s=30)
        r_clean = scan_opengrep_ast(clean_py, timeout_s=30)
        live_available = bool(r_vuln.get("available"))
        if live_available:
            live_vuln_rules = sorted(f["rule"] for f in r_vuln["findings"])
            live_clean_count = len(r_clean["findings"])
            expected = {
                "sast.opengrep.code_exec",
                "sast.opengrep.command_injection",
                "sast.opengrep.deserialization",
            }
            live_ok = (
                expected.issubset(set(live_vuln_rules))
                and live_clean_count == 0
                and r_vuln.get("error") is None
                and r_clean.get("error") is None
            )

    passed = parser_ok and live_ok
    return {
        "pass": passed,
        "schema": SCHEMA_VERSION,
        "parser_ok": parser_ok,
        "live_available": live_available,
        "live_ok": live_ok,
        "live_vuln_rules": live_vuln_rules,
        "live_clean_count": live_clean_count,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run zero-weight Opengrep AST SAST scan with embedded multi-language rules."
    )
    parser.add_argument("path", nargs="?", help="File or directory to scan")
    parser.add_argument("--timeout-s", type=float, default=30, help="Subprocess timeout in seconds")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON")
    parser.add_argument("--self-check", action="store_true", help="Run built-in parser & live scan self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _self_check()
        print(json.dumps(report, indent=None if args.compact else 2, sort_keys=True))
        return 0 if report["pass"] else 1

    if not args.path:
        parser.error("path is required unless --self-check is given")

    report = scan_opengrep_ast(args.path, timeout_s=args.timeout_s)
    print(json.dumps(report, indent=None if args.compact else 2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
