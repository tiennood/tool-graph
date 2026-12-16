"""smart_contract_evm_analyzer.py -- Pure-stdlib Smart Contract & EVM Bytecode Security Analyzer.

Deterministic, zero-weight static security analyzer for Solidity (`.sol`), Vyper (`.vy`),
and raw EVM bytecode (`.evm`):
  - `evm.sol.reentrancy_external_call_before_state` (`high`, SWC-107 / MITRE `T1190`)
  - `evm.sol.delegatecall_untrusted_target` (`high`, SWC-112 / MITRE `T1055`)
  - `evm.sol.tx_origin_auth_bypass` (`high`, SWC-115 / MITRE `T1078`)
  - `evm.sol.selfdestruct_or_arbitrary_suicide` (`high`, SWC-106 / MITRE `T1485`)
  - `evm.sol.hidden_mint_or_owner_drain` (`high`, MITRE `T1496`)

Zero hand-tuned weights, zero hardcoded TOOL_P90 floats, basename-only evidence (0 PII),
strictly offline with zero network I/O.

Standalone CLI:
    python smart_contract_evm_analyzer.py [<contract_path>] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "analyze_evm_artifact",
    "analyze_evm_text",
    "classify_evm_artifact",
    "main",
]

SCHEMA_VERSION = "rewb.smart_contract_evm.v1"
TOOL_NAME = "smart_contract_evm_analyzer"

_MAX_READ_BYTES = 2 * 1024 * 1024

_SOL_PRAGMA_RE = re.compile(r"\bpragma\s+solidity\b")
_VYPER_PRAGMA_RE = re.compile(r"^\s*#\s*(?:@version|pragma\s+version)\b", re.MULTILINE)
_HEX_BYTECODE_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{16,}$")

_EXT_CALL_RE = re.compile(
    r"(?:\.call\s*\{[^}]*value\s*:|\.call\.value\s*\(|\braw_call\s*\()",
    re.IGNORECASE,
)
_STATE_WRITE_RE = re.compile(
    r"(?:\b(?:balances|shares|deposits|amounts|credited|withdrawn|self\.balances)\s*\[[^\]]+\]\s*(?:=|-=|\+=)|\bdelete\s+\w+\s*\[)",
    re.IGNORECASE,
)
_DELEGATECALL_RE = re.compile(
    r"(?:\.delegatecall\s*\(|\braw_call\s*\([^)]*is_delegate_call\s*=\s*True)",
    re.IGNORECASE,
)
_TX_ORIGIN_RE = re.compile(
    r"(?:\brequire\s*\([^)]*\btx\.origin\b|\bif\s*\([^)]*\btx\.origin\b|\bassert\s+[^;\n]*\btx\.origin\b|\btx\.origin\s*==)",
    re.IGNORECASE,
)
_SELFDESTRUCT_RE = re.compile(r"\b(?:selfdestruct|suicide)\s*\(", re.IGNORECASE)
_OWNER_DRAIN_OR_MINT_RE = re.compile(
    r"(?:\.transfer\s*\(\s*address\s*\(\s*this\s*\)\s*\.balance\s*\)|"
    r"\.call\s*\{[^}]*value\s*:\s*address\s*\(\s*this\s*\)\s*\.balance|"
    r"\bsend\s*\([^,]+,\s*self\.balance\s*\)|"
    r"\b(?:_mint|mintTo|hiddenMint)\s*\([^)]*\)\s*;[\s\S]{0,160}?\btotalSupply\b|"
    r"\btotalSupply\s*\+=\s*[^;\n]+;[\s\S]{0,160}?\bbalances\s*\[)",
    re.IGNORECASE,
)


def _safe_basename(path_or_name: str | Path) -> str:
    raw = str(path_or_name or "Contract.sol")
    base = Path(raw.replace("\\", "/")).name
    return base or "Contract.sol"


def classify_evm_artifact(path: str | Path, *, content: str | None = None) -> str:
    """Classify a file path/content into `'solidity'`, `'vyper'`, `'evm_bytecode'`, or `'not_evm'`."""
    p = Path(str(path or ""))
    suffix = p.suffix.lower()
    if suffix == ".sol":
        return "solidity"
    if suffix == ".vy":
        return "vyper"
    if suffix == ".evm":
        return "evm_bytecode"

    text = content
    if text is None and p.is_file():
        try:
            text = p.read_bytes()[:65536].decode("utf-8", errors="ignore")
        except OSError:
            text = ""
    if text:
        if _SOL_PRAGMA_RE.search(text):
            return "solidity"
        if _VYPER_PRAGMA_RE.search(text):
            return "vyper"
        stripped = text.strip()
        if suffix in (".hex", ".bin") and _HEX_BYTECODE_RE.match(stripped) and "6080604052" in stripped.lower():
            return "evm_bytecode"
    return "not_evm"


def _strip_comments(source: str) -> str:
    no_block = re.sub(r"/\*[\s\S]*?\*/", " ", source)
    return re.sub(r"//[^\n]*", "", no_block)


def _has_reentrancy_pattern(source: str) -> bool:
    """Detect external value call followed by state mutation in the same function/window."""
    for m in _EXT_CALL_RE.finditer(source):
        # Scan up to next function/def boundary or 600 chars after external call
        tail = source[m.end() : m.end() + 600]
        next_fn = re.search(r"\b(?:function|def)\s+\w+", tail)
        window = tail[: next_fn.start()] if next_fn else tail
        if _STATE_WRITE_RE.search(window):
            return True
    return False


def _scan_evm_bytecode_opcodes(raw_hex_or_bytes: str | bytes) -> set[int]:
    """Walk EVM bytecode skipping PUSH1..PUSH32 immediates and return observed opcodes."""
    if isinstance(raw_hex_or_bytes, str):
        cleaned = raw_hex_or_bytes.strip()
        if cleaned.lower().startswith("0x"):
            cleaned = cleaned[2:]
        try:
            code = bytes.fromhex(cleaned)
        except ValueError:
            return set()
    else:
        code = raw_hex_or_bytes

    ops: set[int] = set()
    i = 0
    n = len(code)
    while i < n:
        op = code[i]
        ops.add(op)
        if 0x60 <= op <= 0x7F:  # PUSH1..PUSH32
            i += 1 + (op - 0x5F)
        else:
            i += 1
    return ops


def _decide(findings: Sequence[dict[str, Any]]) -> str:
    if any(f.get("severity") == "high" for f in findings):
        return "block"
    if any(f.get("severity") == "medium" for f in findings):
        return "warn"
    return "allow"


def analyze_evm_text(
    text: str,
    *,
    kind: str,
    artifact_name: str = "Contract.sol",
) -> dict[str, Any]:
    """Run deterministic zero-weight Smart Contract / EVM static analysis on source or hex bytecode."""
    started = time.perf_counter()
    safe_name = _safe_basename(artifact_name)
    findings: list[dict[str, Any]] = []

    if kind in ("solidity", "vyper"):
        clean_src = _strip_comments(text)
        if _has_reentrancy_pattern(clean_src):
            findings.append({
                "rule": "evm.sol.reentrancy_external_call_before_state",
                "severity": "high",
                "mitre": ["T1190"],
                "swc": "SWC-107",
                "tool": TOOL_NAME,
                "artifact": safe_name,
                "message": "External value call occurs before state balance mutation (CEI reentrancy risk).",
                "evidence": {"kind": kind, "pattern": "external_call_before_state_write"},
            })
        if _DELEGATECALL_RE.search(clean_src):
            findings.append({
                "rule": "evm.sol.delegatecall_untrusted_target",
                "severity": "high",
                "mitre": ["T1055"],
                "swc": "SWC-112",
                "tool": TOOL_NAME,
                "artifact": safe_name,
                "message": "Contract invokes delegatecall which executes external code in caller storage context.",
                "evidence": {"kind": kind, "pattern": "delegatecall"},
            })
        if _TX_ORIGIN_RE.search(clean_src):
            findings.append({
                "rule": "evm.sol.tx_origin_auth_bypass",
                "severity": "high",
                "mitre": ["T1078"],
                "swc": "SWC-115",
                "tool": TOOL_NAME,
                "artifact": safe_name,
                "message": "Authorization check relies on tx.origin instead of msg.sender (phishing auth bypass).",
                "evidence": {"kind": kind, "pattern": "tx.origin"},
            })
        if _SELFDESTRUCT_RE.search(clean_src):
            findings.append({
                "rule": "evm.sol.selfdestruct_or_arbitrary_suicide",
                "severity": "high",
                "mitre": ["T1485"],
                "swc": "SWC-106",
                "tool": TOOL_NAME,
                "artifact": safe_name,
                "message": "Contract contains selfdestruct/suicide opcode capable of destroying contract & draining ETH.",
                "evidence": {"kind": kind, "pattern": "selfdestruct"},
            })
        if _OWNER_DRAIN_OR_MINT_RE.search(clean_src):
            findings.append({
                "rule": "evm.sol.hidden_mint_or_owner_drain",
                "severity": "high",
                "mitre": ["T1496"],
                "tool": TOOL_NAME,
                "artifact": safe_name,
                "message": "Contract contains full-balance drain or unbounded supply mint pattern.",
                "evidence": {"kind": kind, "pattern": "owner_drain_or_hidden_mint"},
            })
    elif kind == "evm_bytecode":
        ops = _scan_evm_bytecode_opcodes(text)
        if 0xF4 in ops:
            findings.append({
                "rule": "evm.sol.delegatecall_untrusted_target",
                "severity": "high",
                "mitre": ["T1055"],
                "swc": "SWC-112",
                "tool": TOOL_NAME,
                "artifact": safe_name,
                "message": "EVM bytecode contains DELEGATECALL (0xF4) opcode.",
                "evidence": {"kind": "evm_bytecode", "opcode": "0xF4"},
            })
        if 0x32 in ops and 0x14 in ops:
            findings.append({
                "rule": "evm.sol.tx_origin_auth_bypass",
                "severity": "high",
                "mitre": ["T1078"],
                "swc": "SWC-115",
                "tool": TOOL_NAME,
                "artifact": safe_name,
                "message": "EVM bytecode compares ORIGIN (0x32) with EQ (0x14).",
                "evidence": {"kind": "evm_bytecode", "opcodes": ["0x32", "0x14"]},
            })
        if 0xFF in ops:
            findings.append({
                "rule": "evm.sol.selfdestruct_or_arbitrary_suicide",
                "severity": "high",
                "mitre": ["T1485"],
                "swc": "SWC-106",
                "tool": TOOL_NAME,
                "artifact": safe_name,
                "message": "EVM bytecode contains SELFDESTRUCT (0xFF) opcode.",
                "evidence": {"kind": "evm_bytecode", "opcode": "0xFF"},
            })

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "artifact": safe_name,
        "evm_kind": kind,
        "findings": findings,
        "decision": _decide(findings),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def analyze_evm_artifact(path: str | Path) -> dict[str, Any]:
    """Classify and statically analyze a Solidity, Vyper, or EVM bytecode file on disk."""
    started = time.perf_counter()
    p = Path(path)
    safe_name = _safe_basename(p)
    if not p.is_file():
        return {
            "schema": SCHEMA_VERSION,
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "evm_kind": "not_evm",
            "findings": [],
            "decision": "inconclusive",
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }
    raw = p.read_bytes()[:_MAX_READ_BYTES]
    text = raw.decode("utf-8", errors="ignore")
    kind = classify_evm_artifact(p, content=text)
    if kind == "evm_bytecode" and not _HEX_BYTECODE_RE.match(text.strip()):
        text = raw.hex()
    res = analyze_evm_text(text, kind=kind, artifact_name=safe_name)
    res["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
    return res


def _run_self_check() -> dict[str, Any]:
    started = time.perf_counter()

    assert classify_evm_artifact("Vault.sol") == "solidity"
    assert classify_evm_artifact("Pool.vy") == "vyper"
    assert classify_evm_artifact("runtime.evm") == "evm_bytecode"
    assert classify_evm_artifact("readme.txt") == "not_evm"

    vuln_sol = """
pragma solidity ^0.8.20;
contract RugVault {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    address public owner;

    function withdraw(uint256 amt) external {
        require(tx.origin == owner);
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] -= amt;
    }

    function proxyExec(address impl, bytes calldata data) external {
        (bool ok, ) = impl.delegatecall(data);
        require(ok);
    }

    function drainAndMint(address payable to, uint256 extra) external {
        totalSupply += extra;
        balances[to] += extra;
        to.transfer(address(this).balance);
        selfdestruct(to);
    }
}
"""
    r_vuln = analyze_evm_text(vuln_sol, kind="solidity", artifact_name="RugVault.sol")
    vuln_rules = sorted(f["rule"] for f in r_vuln["findings"])
    expected_all_5 = [
        "evm.sol.delegatecall_untrusted_target",
        "evm.sol.hidden_mint_or_owner_drain",
        "evm.sol.reentrancy_external_call_before_state",
        "evm.sol.selfdestruct_or_arbitrary_suicide",
        "evm.sol.tx_origin_auth_bypass",
    ]
    assert vuln_rules == expected_all_5, vuln_rules
    assert r_vuln["decision"] == "block"

    clean_sol = """
pragma solidity ^0.8.20;
contract SafeVault {
    mapping(address => uint256) public balances;
    function withdraw(uint256 amt) external {
        require(balances[msg.sender] >= amt, "insufficient");
        balances[msg.sender] -= amt;
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok, "xfer failed");
    }
}
"""
    r_clean = analyze_evm_text(clean_sol, kind="solidity", artifact_name="SafeVault.sol")
    assert r_clean["findings"] == [] and r_clean["decision"] == "allow", r_clean

    # Bytecode check: PUSH1 0x00, ORIGIN(0x32), EQ(0x14), DELEGATECALL(0xF4), SELFDESTRUCT(0xFF)
    r_evm = analyze_evm_text("0x60003214f4ff", kind="evm_bytecode", artifact_name="runtime.evm")
    evm_rules = sorted(f["rule"] for f in r_evm["findings"])
    assert evm_rules == [
        "evm.sol.delegatecall_untrusted_target",
        "evm.sol.selfdestruct_or_arbitrary_suicide",
        "evm.sol.tx_origin_auth_bypass",
    ], evm_rules

    payload = {
        "self_check": "PASS",
        "pass": True,
        "schema": SCHEMA_VERSION,
        "formats_tested": ["solidity", "vyper", "evm_bytecode"],
        "rules_verified": expected_all_5,
        "clean_findings": len(r_clean["findings"]),
        "network_io": False,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }
    serialized = json.dumps(payload, sort_keys=True)
    payload["pii_clean"] = re.search(r"[A-Za-z]:[/\\]Users[/\\]", serialized) is None
    assert payload["pii_clean"] is True
    return payload


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Pure-stdlib Smart Contract & EVM Bytecode Security Analyzer.",
    )
    parser.add_argument("path", nargs="?", help="Path to .sol, .vy, or .evm artifact.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run offline deterministic self-check.")
    opts = parser.parse_args(argv)

    if opts.self_check:
        report = _run_self_check()
    else:
        if not opts.path:
            parser.error("contract path is required unless --self-check is specified")
        report = analyze_evm_artifact(opts.path)

    rendered = (
        json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n"
        if opts.compact
        else json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    )
    sys.stdout.write(rendered)
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
