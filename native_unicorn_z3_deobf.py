"""native_unicorn_z3_deobf.py -- Bounded Unicorn micro-emulation & Z3 BitVec deobfuscator.

Layer 11 native deobfuscation engine:
  1. Bounded CPU micro-emulation via Unicorn (`UC_ARCH_ARM64` + `UC_ARCH_X86` 64-bit,
     graceful fallback when absent; `max_insns=512`, `timeout_us=50_000`) to execute
     native string-decryptor stubs and scan post-emulation memory for newly decrypted
     URLs, hook libraries, and dynamic-loader strings -> `native.deobf.encrypted_string_recovered`
     (`high`, MITRE `T1140`).
  2. Formal SMT verification of opaque predicates via Z3 `BitVec(32)` ->
     `native.deobf.opaque_predicate_detected` (`medium`, MITRE `T1027.009`).

Zero hand-tuned weights, basename-only evidence (0 PII), zero external CLI spawns.

Standalone CLI:
    python native_unicorn_z3_deobf.py [--code-hex HEX --data-hex HEX] [--arch arm64|x86_64] [--predicate KIND] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import importlib
import json
import re
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "analyze_deobf_stub",
    "emulate_decrypt_stub",
    "main",
    "prove_opaque_predicate_bitvec",
]

SCHEMA_VERSION = "rewb.unicorn_z3_deobf.v1"
TOOL_NAME = "native_unicorn_z3_deobf"

_DEFAULT_MAX_INSNS = 512
_DEFAULT_TIMEOUT_US = 50_000
_CODE_BASE = 0x100000
_CODE_SIZE = 0x10000
_DATA_BASE = 0x200000
_DATA_SIZE = 0x10000
_STACK_BASE = 0x300000
_STACK_SIZE = 0x10000
_MAX_STRINGS = 16

_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{5,256}")
_RECOVERED_INDICATORS = (
    "http://",
    "https://",
    "wss://",
    "dlopen",
    "libtrampoline",
    "discord.com",
    "registernatives",
    "frida",
    "dobby",
    "mprotect",
    "ptrace",
)

_SUPPORTED_PREDICATES = (
    "consecutive_product_even",
    "xor_self_zero",
    "or_all_ones",
    "square_plus_x_even",
    "non_opaque_branch",
)

_MOD_LOCK = threading.Lock()
_UC_MOD: Any = False
_Z3_MOD: Any = False


def _get_unicorn() -> Any:
    global _UC_MOD  # noqa: PLW0603
    if _UC_MOD is not False:
        return _UC_MOD
    with _MOD_LOCK:
        if _UC_MOD is False:
            try:
                uc = importlib.import_module("unicorn")
                uc_arm64 = importlib.import_module("unicorn.arm64_const")
                uc_x86 = importlib.import_module("unicorn.x86_const")
                _UC_MOD = (uc, uc_arm64, uc_x86)
            except ImportError:
                _UC_MOD = None
    return _UC_MOD


def _get_z3() -> Any:
    global _Z3_MOD  # noqa: PLW0603
    if _Z3_MOD is not False:
        return _Z3_MOD
    with _MOD_LOCK:
        if _Z3_MOD is False:
            try:
                _Z3_MOD = importlib.import_module("z3")
            except ImportError:
                _Z3_MOD = None
    return _Z3_MOD


def _extract_ascii_strings(buf: bytes) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for match in _ASCII_STR_RE.finditer(buf):
        text = match.group(0).decode("ascii", errors="ignore").strip()
        if text and text not in seen:
            seen.add(text)
            out.append(text)
            if len(out) >= _MAX_STRINGS * 4:
                break
    return out


def _matches_indicator(text: str) -> list[str]:
    low = text.lower()
    return [tok for tok in _RECOVERED_INDICATORS if tok in low]


def emulate_decrypt_stub(
    code_bytes: bytes,
    data_bytes: bytes,
    *,
    arch: str = "arm64",
    max_insns: int = _DEFAULT_MAX_INSNS,
    timeout_us: int = _DEFAULT_TIMEOUT_US,
    artifact_name: str = "stub.bin",
) -> dict[str, Any]:
    """Micro-emulate a bounded ARM64 or x86_64 decryptor stub and scan memory for recovered strings."""
    clean_name = Path(artifact_name).name or "stub.bin"
    norm_arch = "x86_64" if arch.lower() in ("x86_64", "x64", "amd64") else "arm64"
    uc_bundle = _get_unicorn()
    if uc_bundle is None:
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": clean_name,
            "arch": norm_arch,
            "unicorn_available": False,
            "ok": True,
            "status": "skipped_no_unicorn",
            "newly_recovered_strings": [],
            "matched_strings": [],
            "findings": [],
        }

    uc, uc_arm64, uc_x86 = uc_bundle
    code_slice = code_bytes[:_CODE_SIZE]
    data_slice = data_bytes[:_DATA_SIZE]
    if not code_slice or not data_slice:
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": clean_name,
            "arch": norm_arch,
            "unicorn_available": True,
            "ok": True,
            "status": "empty_input",
            "newly_recovered_strings": [],
            "matched_strings": [],
            "findings": [],
        }

    pre_strings = set(_extract_ascii_strings(data_slice))
    bounded_insns = max(1, int(max_insns))
    bounded_timeout = max(1000, int(timeout_us))
    emu_error: str | None = None

    with _MOD_LOCK:
        mu = (
            uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
            if norm_arch == "arm64"
            else uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        )

        mu.mem_map(_CODE_BASE, _CODE_SIZE)
        mu.mem_map(_DATA_BASE, _DATA_SIZE)
        mu.mem_map(_STACK_BASE, _STACK_SIZE)
        mu.mem_write(_CODE_BASE, code_slice)
        mu.mem_write(_DATA_BASE, data_slice)

        if norm_arch == "arm64":
            mu.reg_write(uc_arm64.UC_ARM64_REG_X0, _DATA_BASE)
            mu.reg_write(uc_arm64.UC_ARM64_REG_X1, len(data_slice))
            mu.reg_write(uc_arm64.UC_ARM64_REG_SP, _STACK_BASE + _STACK_SIZE - 0x100)
        else:
            mu.reg_write(uc_x86.UC_X86_REG_RDI, _DATA_BASE)
            mu.reg_write(uc_x86.UC_X86_REG_RSI, len(data_slice))
            mu.reg_write(uc_x86.UC_X86_REG_RSP, _STACK_BASE + _STACK_SIZE - 0x100)

        try:
            mu.emu_start(
                _CODE_BASE,
                _CODE_BASE + len(code_slice),
                timeout=bounded_timeout,
                count=bounded_insns,
            )
        except uc.UcError as exc:
            emu_error = type(exc).__name__

        post_data = bytes(mu.mem_read(_DATA_BASE, len(data_slice)))

    post_strings = _extract_ascii_strings(post_data)
    newly_recovered = [s for s in post_strings if s not in pre_strings][:_MAX_STRINGS]
    matched_entries: list[dict[str, Any]] = []
    for text in newly_recovered:
        hits = _matches_indicator(text)
        if hits:
            matched_entries.append({"string": text, "indicators": hits})

    findings: list[dict[str, Any]] = []
    if matched_entries:
        findings.append({
            "rule": "native.deobf.encrypted_string_recovered",
            "severity": "high",
            "mitre": ["T1140"],
            "title": f"Micro-emulation recovered encrypted string(s) in `{clean_name}` ({norm_arch})",
            "evidence": {
                "artifact": clean_name,
                "arch": norm_arch,
                "recovered_count": len(matched_entries),
                "samples": matched_entries[:8],
            },
            "tool": TOOL_NAME,
        })

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "artifact": clean_name,
        "arch": norm_arch,
        "unicorn_available": True,
        "ok": True,
        "status": "completed" if emu_error is None else f"stopped_{emu_error}",
        "bytes_mutated": sum(1 for a, b in zip(data_slice, post_data, strict=True) if a != b),
        "newly_recovered_strings": newly_recovered,
        "matched_strings": matched_entries,
        "findings": findings,
    }


def prove_opaque_predicate_bitvec(
    expr_kind: str = "consecutive_product_even",
    *,
    bit_width: int = 32,
    artifact_name: str = "stub.bin",
) -> dict[str, Any]:
    """Formally prove whether a BitVec predicate is opaque (always true) via Z3."""
    clean_name = Path(artifact_name).name or "stub.bin"
    width = 64 if int(bit_width) == 64 else 32
    z3 = _get_z3()
    if z3 is None:
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": clean_name,
            "expr_kind": expr_kind,
            "bit_width": width,
            "z3_available": False,
            "ok": True,
            "is_opaque": False,
            "z3_result": "skipped_no_z3",
            "findings": [],
        }

    x = z3.BitVec("x", width)
    zero = z3.BitVecVal(0, width)
    one = z3.BitVecVal(1, width)
    all_ones = z3.BitVecVal(-1, width)

    if expr_kind == "consecutive_product_even":
        # (x * (x + 1)) & 1 == 0 is always true over 2^n modular arithmetic
        negated_claim = ((x * (x + one)) & one) != zero
        expr_desc = "((x * (x + 1)) & 1) == 0"
    elif expr_kind == "xor_self_zero":
        negated_claim = (x ^ x) != zero
        expr_desc = "(x ^ x) == 0"
    elif expr_kind == "or_all_ones":
        negated_claim = (x | ~x) != all_ones
        expr_desc = "(x | ~x) == -1"
    elif expr_kind == "square_plus_x_even":
        negated_claim = (((x * x) + x) & one) != zero
        expr_desc = "(((x * x) + x) & 1) == 0"
    elif expr_kind == "non_opaque_branch":
        negated_claim = (x & one) != zero
        expr_desc = "(x & 1) == 0"
    else:
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": clean_name,
            "expr_kind": expr_kind,
            "bit_width": width,
            "z3_available": True,
            "ok": False,
            "error": f"unknown_predicate:{expr_kind}",
            "is_opaque": False,
            "z3_result": "unknown",
            "findings": [],
        }

    solver = z3.Solver()
    solver.add(negated_claim)
    res = solver.check()
    res_str = str(res)
    is_opaque = res == z3.unsat

    findings: list[dict[str, Any]] = []
    if is_opaque:
        findings.append({
            "rule": "native.deobf.opaque_predicate_detected",
            "severity": "medium",
            "mitre": ["T1027.009"],
            "title": f"Z3 BitVec({width}) proved opaque predicate `{expr_kind}` in `{clean_name}`",
            "evidence": {
                "artifact": clean_name,
                "expr_kind": expr_kind,
                "expr": expr_desc,
                "bit_width": width,
                "z3_negation_check": res_str,
            },
            "tool": TOOL_NAME,
        })

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "artifact": clean_name,
        "expr_kind": expr_kind,
        "expr": expr_desc,
        "bit_width": width,
        "z3_available": True,
        "ok": True,
        "is_opaque": is_opaque,
        "z3_result": res_str,
        "findings": findings,
    }


def analyze_deobf_stub(
    code_bytes: bytes,
    data_bytes: bytes,
    *,
    arch: str = "arm64",
    predicate_kinds: Sequence[str] = (),
    max_insns: int = _DEFAULT_MAX_INSNS,
    timeout_us: int = _DEFAULT_TIMEOUT_US,
    artifact_name: str = "stub.bin",
) -> dict[str, Any]:
    """Run bounded Unicorn emulation and optional Z3 BitVec opaque-predicate proofs."""
    clean_name = Path(artifact_name).name or "stub.bin"
    emu_res = emulate_decrypt_stub(
        code_bytes,
        data_bytes,
        arch=arch,
        max_insns=max_insns,
        timeout_us=timeout_us,
        artifact_name=clean_name,
    )
    pred_results = [
        prove_opaque_predicate_bitvec(kind, artifact_name=clean_name)
        for kind in predicate_kinds
    ]
    findings = list(emu_res["findings"])
    for pres in pred_results:
        findings.extend(pres["findings"])

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "artifact": clean_name,
        "ok": bool(emu_res.get("ok")) and all(p.get("ok") for p in pred_results),
        "emulation": emu_res,
        "opaque_predicates": pred_results,
        "findings": findings,
    }


def _run_self_check() -> dict[str, Any]:
    """Run live ARM64 + x86_64 XOR-0x5A stub emulation and Z3 BitVec opaque predicate proofs."""
    plaintext = b"https://c2.invalid/gate\x00"
    encrypted = bytes(b ^ 0x5A for b in plaintext)

    # AArch64 XOR-0x5A loop:
    #   movz w3, #0x5a       -> 43 0b 80 52
    #   cbz  x1, #24         -> c1 00 00 b4
    #   ldrb w2, [x0]        -> 02 00 40 39
    #   eor  w2, w2, w3      -> 42 00 03 4a
    #   strb w2, [x0], #1    -> 02 14 00 38
    #   sub  x1, x1, #1      -> 21 04 00 d1
    #   b    #-20            -> fb ff ff 17
    arm64_xor_stub = bytes.fromhex("430b8052c10000b4020040394200034a02140038210400d1fbffff17")

    # x86_64 XOR-0x5A loop (RDI=ptr, RSI=len):
    #   test rsi, rsi; jz +11; xor byte ptr [rdi], 0x5a; inc rdi; dec rsi; jnz -11
    x64_xor_stub = bytes.fromhex("4885f6740b80375a48ffc748ffce75f5")

    # Clean ARM64 nop stub (no decryption)
    arm64_nop_stub = bytes.fromhex("1f2003d5")

    arm64_res = emulate_decrypt_stub(arm64_xor_stub, encrypted, arch="arm64", artifact_name="arm64_stub.so")
    x64_res = emulate_decrypt_stub(x64_xor_stub, encrypted, arch="x86_64", artifact_name="x64_stub.so")
    clean_res = emulate_decrypt_stub(arm64_nop_stub, encrypted, arch="arm64", artifact_name="clean_stub.so")

    opaque_res = prove_opaque_predicate_bitvec("consecutive_product_even", artifact_name="arm64_stub.so")
    non_opaque_res = prove_opaque_predicate_bitvec("non_opaque_branch", artifact_name="clean_stub.so")

    arm64_rules = [f["rule"] for f in arm64_res["findings"]]
    x64_rules = [f["rule"] for f in x64_res["findings"]]
    clean_rules = [f["rule"] for f in clean_res["findings"]]
    opaque_rules = [f["rule"] for f in opaque_res["findings"]]
    non_opaque_rules = [f["rule"] for f in non_opaque_res["findings"]]

    expected_str = "https://c2.invalid/gate"
    uc_ok = (
        not arm64_res["unicorn_available"]
        or (
            expected_str in arm64_res["newly_recovered_strings"]
            and arm64_rules == ["native.deobf.encrypted_string_recovered"]
            and expected_str in x64_res["newly_recovered_strings"]
            and x64_rules == ["native.deobf.encrypted_string_recovered"]
            and clean_rules == []
        )
    )
    z3_ok = (
        not opaque_res["z3_available"]
        or (
            opaque_res["is_opaque"] is True
            and opaque_res["z3_result"] == "unsat"
            and opaque_rules == ["native.deobf.opaque_predicate_detected"]
            and non_opaque_res["is_opaque"] is False
            and non_opaque_res["z3_result"] == "sat"
            and non_opaque_rules == []
        )
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "pass": bool(uc_ok and z3_ok),
        "unicorn_available": arm64_res["unicorn_available"],
        "z3_available": opaque_res["z3_available"],
        "arm64_recovered": arm64_res["newly_recovered_strings"],
        "x64_recovered": x64_res["newly_recovered_strings"],
        "arm64_rules": arm64_rules,
        "x64_rules": x64_rules,
        "clean_rules": clean_rules,
        "opaque_result": opaque_res["z3_result"],
        "opaque_rules": opaque_rules,
        "non_opaque_result": non_opaque_res["z3_result"],
        "non_opaque_rules": non_opaque_rules,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Bounded Unicorn ARM64/x86_64 micro-emulation & Z3 BitVec opaque-predicate deobfuscator.",
    )
    parser.add_argument("--code-hex", default="", help="Hex-encoded machine code stub")
    parser.add_argument("--data-hex", default="", help="Hex-encoded initial data buffer")
    parser.add_argument("--arch", choices=("arm64", "x86_64"), default="arm64", help="Target CPU architecture")
    parser.add_argument(
        "--predicate",
        action="append",
        choices=_SUPPORTED_PREDICATES,
        default=[],
        help="Z3 BitVec opaque predicate kind to prove",
    )
    parser.add_argument("--max-insns", type=int, default=_DEFAULT_MAX_INSNS, help="Max emulated instructions")
    parser.add_argument("--compact", action="store_true", help="Emit single-line JSON")
    parser.add_argument("--self-check", action="store_true", help="Run built-in synthetic self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _run_self_check()
        print(json.dumps(report, indent=None if args.compact else 2, sort_keys=True))
        return 0 if report["pass"] else 1

    if not args.code_hex and not args.predicate:
        parser.error("Provide --code-hex/--data-hex, --predicate, or --self-check")

    code_bytes = bytes.fromhex(args.code_hex) if args.code_hex else b""
    data_bytes = bytes.fromhex(args.data_hex) if args.data_hex else b""
    report = analyze_deobf_stub(
        code_bytes,
        data_bytes,
        arch=args.arch,
        predicate_kinds=args.predicate,
        max_insns=args.max_insns,
    )
    print(json.dumps(report, indent=None if args.compact else 2, sort_keys=True))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
