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
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc, strip_host_path
from typed_graph import REG, Domain

__all__ = [
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "analyze_evm_artifact",
    "analyze_evm_text",
    "audit_evm_smart_contract",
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
    r"(?:\b(?:self\.)?[A-Za-z_]\w*\s*\[[^\]]+\]\s*(?:(?<![=!<>])=(?!=)|-=|\+=)|\bdelete\s+\w+\s*\[)",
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


def _strip_comments_and_strings(source: str, *, kind: str = "solidity") -> str:
    """Strip comments (including Vyper `#`) and string literal contents in lexical order."""
    out: list[str] = []
    i = 0
    n = len(source)
    is_vyper = kind == "vyper"

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        # Block comment /* ... */ (Solidity)
        if not is_vyper and ch == "/" and nxt == "*":
            end = source.find("*/", i + 2)
            if end == -1:
                out.append("\n" * source[i:].count("\n"))
                break
            out.append("\n" * source[i : end + 2].count("\n") or " ")
            i = end + 2
            continue

        # Line comment // ... (Solidity) or # ... (Vyper)
        if (not is_vyper and ch == "/" and nxt == "/") or (is_vyper and ch == "#"):
            nl = source.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue

        # Triple-quoted string (Vyper)
        if is_vyper and source[i : i + 3] in ('"""', "'''"):
            quote3 = source[i : i + 3]
            end = source.find(quote3, i + 3)
            if end == -1:
                out.append('""')
                break
            out.append('""' + ("\n" * source[i : end + 3].count("\n")))
            i = end + 3
            continue

        # Single/double-quoted string literal (Solidity & Vyper)
        if ch in ('"', "'"):
            quote = ch
            j = i + 1
            while j < n:
                c = source[j]
                if c == "\\":
                    j += 2
                    continue
                if c == quote:
                    j += 1
                    break
                if c == "\n":
                    break
                j += 1
            out.append(quote + quote)
            i = j
            continue

        out.append(ch)
        i += 1

    return "".join(out)


_FN_BOUNDARY_RE = re.compile(
    r"\b(?:function|def|receive|fallback|constructor)\b|@(?:external|internal|view|pure|payable)\b"
)


def _has_reentrancy_pattern(source: str, *, kind: str = "solidity") -> bool:
    """Detect external value call followed by state mutation within the same function block."""
    for m in _EXT_CALL_RE.finditer(source):
        tail = source[m.end() : m.end() + 2000]
        if kind == "solidity":
            depth = m.group(0).count("{") - m.group(0).count("}")
            end_idx = len(tail)
            for idx, ch in enumerate(tail):
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth < 0:
                        end_idx = idx
                        break
            window = tail[:end_idx]
        else:
            window = tail[:600]

        next_fn = _FN_BOUNDARY_RE.search(window)
        if next_fn is not None:
            window = window[: next_fn.start()]
        if _STATE_WRITE_RE.search(window):
            return True
    return False


_CBOR_METADATA_MARKERS: tuple[bytes, ...] = (
    b"\xa2\x64ipfs\x58\x22",  # a264697066735822 (Solidity >=0.6 IPFS CBOR metadata)
    b"\xa1\x65bzzr0",         # a165627a7a7230 (Solidity 0.4/0.5 Swarm bzzr0 metadata)
    b"\xa1\x65bzzr1",         # a165627a7a7231 (Solidity 0.5 Swarm bzzr1 metadata)
)


def _scan_evm_bytecode_opcodes(raw_hex_or_bytes: str | bytes) -> set[int]:
    """Walk EVM bytecode skipping PUSH1..PUSH32 immediates, stopping at INVALID (0xFE) or CBOR metadata."""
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

    cut = len(code)
    for marker in _CBOR_METADATA_MARKERS:
        idx = code.find(marker)
        if idx != -1 and idx < cut:
            cut = idx
    code = code[:cut]

    ops: set[int] = set()
    i = 0
    n = len(code)
    while i < n:
        op = code[i]
        if op == 0xFE:  # INVALID — stop before appended data/metadata
            break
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
        clean_src = _strip_comments_and_strings(text, kind=kind)
        if _has_reentrancy_pattern(clean_src, kind=kind):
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


_VALID_SEVERITIES = frozenset({"info", "low", "medium", "high"})
_HOST_LEAK_RE = re.compile(
    r"(?:[A-Za-z]:[/\\]Users(?:[/\\][^\s'\"<>|]*)?|(?<![A-Za-z0-9_.:])/(?:home|Users)/(?:[^\s'\"<>|]*)?)",
    re.IGNORECASE,
)


def _clean_pii(val: Any) -> Any:
    if isinstance(val, str):
        return _HOST_LEAK_RE.sub(lambda m: strip_host_path(m.group(0)) or "redacted_user_path", val)
    if isinstance(val, Mapping):
        return {str(k): _clean_pii(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_clean_pii(v) for v in val]
    return val


def _dict_to_finding(raw: Mapping[str, Any], default_rule: str) -> Finding:
    rule = str(raw.get("rule") or default_rule).strip() or default_rule
    raw_sev = str(raw.get("severity") or "info").strip().lower()
    if raw_sev == "critical":
        sev = "high"
    elif raw_sev in _VALID_SEVERITIES:
        sev = raw_sev
    else:
        sev = "info"
    msg = _clean_pii(str(raw.get("message") or "").strip()) or f"Smart contract EVM rule {rule} matched."
    raw_ev = raw.get("evidence")
    ev: dict[str, Any] = _clean_pii(dict(raw_ev)) if isinstance(raw_ev, Mapping) else {}
    for extra_key in ("mitre", "swc"):
        val = raw.get(extra_key)
        if val and extra_key not in ev:
            ev[extra_key] = _clean_pii(val)
    return Finding(rule=rule, severity=sev, message=msg, evidence=ev)


@REG.tool
def audit_evm_smart_contract(
    f: Annotated[tools_re.ArtifactPath, Domain("source")],
) -> Annotated[FindingsDoc, Domain("findings:evm_contract")]:
    """Static Smart Contract & EVM bytecode audit across Solidity (.sol), Vyper (.vy), and EVM bytecode (.evm)."""
    report = analyze_evm_artifact(str(f))
    findings = [
        _dict_to_finding(item, "evm.contract.finding")
        for item in (report.get("findings") or [])
        if isinstance(item, Mapping)
    ]
    return FindingsDoc(findings=findings, authority="format")


tools_re.TOOL_P90["audit_evm_smart_contract"] = None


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

    # Regression checks: Vyper # comment, Solidity string literal, cross-function receive(), EVM 0xFE/CBOR
    vyper_comment_only = "# @version ^0.3.9\n# selfdestruct(msg.sender) tx.origin == owner\n@external\ndef ping() -> bool:\n    return True\n"
    assert analyze_evm_text(vyper_comment_only, kind="vyper", artifact_name="Clean.vy")["findings"] == []

    sol_string_only = (
        'pragma solidity ^0.8.20;\n'
        'contract Msg {\n'
        '    string public note = "selfdestruct(to); require(tx.origin == owner); impl.delegatecall(d);";\n'
        '}\n'
    )
    assert analyze_evm_text(sol_string_only, kind="solidity", artifact_name="Msg.sol")["findings"] == []

    sol_separate_receive = (
        "pragma solidity ^0.8.20;\n"
        "contract Split {\n"
        "    mapping(address => uint256) public balances;\n"
        "    function sendOut(address payable to, uint256 amt) external {\n"
        '        (bool ok, ) = to.call{value: amt}("");\n'
        "        require(ok);\n"
        "    }\n"
        "    receive() external payable {\n"
        "        balances[msg.sender] += msg.value;\n"
        "    }\n"
        "}\n"
    )
    assert analyze_evm_text(sol_separate_receive, kind="solidity", artifact_name="Split.sol")["findings"] == []

    # Clean bytecode followed by 0xFE INVALID and Solidity CBOR metadata containing 0xF4/0xFF
    assert analyze_evm_text("0x600000fea264697066735822f4ff3214", kind="evm_bytecode", artifact_name="cbor.evm")["findings"] == []
    assert analyze_evm_text("0x600000a264697066735822f4ff", kind="evm_bytecode", artifact_name="cbor2.evm")["findings"] == []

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
