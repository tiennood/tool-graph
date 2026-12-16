"""cross_binary_cfg_fingerprint.py -- Cross-Binary Weisfeiler-Lehman (WL-2) CFG Fingerprinting.

Layer 15 — Register-agnostic & address-agnostic Weisfeiler-Lehman (WL-2) CFG
graph hashing over Capstone-disassembled x86_64 / x86 / ARM64 basic blocks
normalized to canonical opcode classes (`ARITH`, `BRANCH`, `CALL`, `MEM`,
`SYSCALL`, `RET`). Computes exact `fractions.Fraction` multiset Jaccard
similarity and emits zero-weight deterministic `attribution.cfg.known_malware_function_reuse`
(`high`, `T1587.001`) findings.

Lazy Capstone import (< 2ms cold module import), zero magic weights, zero
hardcoded TOOL_P90 floats, zero PII (basename-only evidence).
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import sys
import threading
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from fractions import Fraction
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "attribute_cfg_against_library",
    "build_cfg_from_bytes",
    "compare_cfg_fingerprints",
    "compute_wl2_cfg_fingerprint",
    "normalize_mnemonic",
]

SCHEMA_VERSION = "rewb.cfg_fingerprint.v1"

_CS_LOCK = threading.Lock()
_CS_MOD: Any = None
_CS_TRIED = False

_RET_OPS = frozenset({"ret", "retn", "retf", "iret", "iretd", "iretq", "retaa", "retab", "eret"})
_SYSCALL_OPS = frozenset({"syscall", "sysenter", "int", "int3", "svc", "hvc", "smc"})
_CALL_OPS = frozenset({"call", "bl", "blr", "blraa", "blrab"})
_UNCOND_BRANCH_OPS = frozenset({"jmp", "b", "br"})
_COND_BRANCH_OPS = frozenset({
    "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle", "ja", "jae", "jb", "jbe",
    "jo", "jno", "js", "jns", "jp", "jnp", "jcxz", "jecxz", "jrcxz", "loop", "loope", "loopne",
    "cbz", "cbnz", "tbz", "tbnz",
})
_MEM_OPS = frozenset({
    "mov", "movzx", "movsx", "movsxd", "movabs", "movz", "movk", "movn", "lea",
    "push", "pop", "xchg", "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldp", "ldur",
    "str", "strb", "strh", "stp", "stur", "adr", "adrp",
})
_ARITH_OPS = frozenset({
    "add", "adds", "sub", "subs", "adc", "sbb", "mul", "imul", "div", "idiv", "udiv", "sdiv",
    "madd", "msub", "inc", "dec", "neg", "and", "ands", "or", "orr", "xor", "eor", "not", "mvn",
    "shl", "shr", "sar", "sal", "rol", "ror", "lsl", "lsr", "asr", "cmp", "cmn", "test", "tst",
})


def _get_capstone() -> Any:
    global _CS_MOD, _CS_TRIED
    if not _CS_TRIED:
        with _CS_LOCK:
            if not _CS_TRIED:
                try:
                    _CS_MOD = importlib.import_module("capstone")
                except ImportError:
                    _CS_MOD = None
                _CS_TRIED = True
    if _CS_MOD is None:
        raise RuntimeError("capstone is required for CFG disassembly")
    return _CS_MOD


def normalize_mnemonic(mnemonic: str) -> str:
    """Normalize an x86/x86_64 or ARM64 mnemonic to a register/address-agnostic opcode class."""
    mn = str(mnemonic or "").strip().lower()
    if not mn:
        return "OTHER"
    if mn in _RET_OPS:
        return "RET"
    if mn in _SYSCALL_OPS:
        return "SYSCALL"
    if mn in _CALL_OPS:
        return "CALL"
    if mn in _UNCOND_BRANCH_OPS or mn in _COND_BRANCH_OPS or mn.startswith("b."):
        return "BRANCH"
    if mn in _MEM_OPS or mn.startswith("cmov"):
        return "MEM"
    if mn in _ARITH_OPS:
        return "ARITH"
    return "OTHER"


def _is_unconditional_branch(mnemonic: str) -> bool:
    return mnemonic.strip().lower() in _UNCOND_BRANCH_OPS


def _parse_branch_target(op_str: str) -> int | None:
    """Extract an immediate hex target address from Capstone `op_str` (e.g. `0x1018`, `#0x1018`)."""
    for tok in reversed(op_str.replace(",", " ").split()):
        cleaned = tok.lstrip("#").strip()
        if cleaned.startswith(("0x", "-0x")):
            try:
                return int(cleaned, 16)
            except ValueError:
                continue
    return None


def build_cfg_from_bytes(
    code: bytes,
    *,
    arch: str = "x86_64",
    base_addr: int = 0x1000,
    max_insns: int = 4096,
) -> dict[str, Any]:
    """Disassemble `code` via Capstone and recover a normalized basic-block CFG."""
    cs = _get_capstone()
    arch_norm = str(arch or "x86_64").strip().lower()
    if arch_norm in ("x86_64", "amd64", "x64"):
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    elif arch_norm in ("x86", "i386", "x32"):
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    elif arch_norm in ("arm64", "aarch64"):
        md = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_ARM)
    else:
        raise ValueError(f"unsupported architecture: {arch!r}")

    insns: list[tuple[int, str, str, str]] = []
    for insn in md.disasm(code, base_addr):
        insns.append((insn.address, insn.mnemonic, insn.op_str, normalize_mnemonic(insn.mnemonic)))
        if len(insns) >= max_insns:
            break

    if not insns:
        return {"arch": arch_norm, "blocks": [], "edges": [], "insn_count": 0}

    addr_to_idx = {addr: idx for idx, (addr, _, _, _) in enumerate(insns)}
    leaders: set[int] = {0}

    for idx, (_addr, _mn, op_str, cls) in enumerate(insns):
        if cls == "BRANCH":
            target = _parse_branch_target(op_str)
            if target is not None and target in addr_to_idx:
                leaders.add(addr_to_idx[target])
            if idx + 1 < len(insns):
                leaders.add(idx + 1)
        elif cls == "RET" and idx + 1 < len(insns):
            leaders.add(idx + 1)

    sorted_leaders = sorted(leaders)
    leader_to_bid = {start_idx: bid for bid, start_idx in enumerate(sorted_leaders)}

    blocks: list[dict[str, Any]] = []
    edges: list[tuple[int, int]] = []
    for bid, start_idx in enumerate(sorted_leaders):
        end_idx = sorted_leaders[bid + 1] if bid + 1 < len(sorted_leaders) else len(insns)
        slice_insns = insns[start_idx:end_idx]
        op_classes = [cls for _, _, _, cls in slice_insns]
        blocks.append({"id": bid, "ops": op_classes, "insn_count": len(slice_insns)})

        _last_addr, last_mn, last_op, last_cls = slice_insns[-1]
        if last_cls == "BRANCH":
            target = _parse_branch_target(last_op)
            if target is not None and target in addr_to_idx:
                t_idx = addr_to_idx[target]
                if t_idx in leader_to_bid:
                    edges.append((bid, leader_to_bid[t_idx]))
            if not _is_unconditional_branch(last_mn) and bid + 1 < len(sorted_leaders):
                edges.append((bid, bid + 1))
        elif last_cls != "RET" and bid + 1 < len(sorted_leaders):
            edges.append((bid, bid + 1))

    return {
        "arch": arch_norm,
        "blocks": blocks,
        "edges": sorted(set(edges)),
        "insn_count": len(insns),
    }


def compute_wl2_cfg_fingerprint(cfg: Mapping[str, Any]) -> dict[str, Any]:
    """Compute a deterministic 2-iteration Weisfeiler-Lehman (WL-2) CFG graph hash."""
    blocks = cfg.get("blocks") or []
    edges = cfg.get("edges") or []
    n = len(blocks)
    if n == 0:
        empty_hash = hashlib.sha256(b"WL2:EMPTY").hexdigest()[:32]
        return {
            "cfg_hash": empty_hash,
            "block_count": 0,
            "edge_count": 0,
            "insn_count": 0,
            "wl_multiset": {},
        }

    succ: list[list[int]] = [[] for _ in range(n)]
    pred: list[list[int]] = [[] for _ in range(n)]
    for u, v in edges:
        if 0 <= u < n and 0 <= v < n:
            succ[u].append(v)
            pred[v].append(u)

    # Iteration 0: normalized basic-block opcode-class hash
    colors: list[str] = []
    for blk in blocks:
        ops = blk.get("ops") or []
        raw = ("BB0|" + ",".join(str(o) for o in ops)).encode("ascii")
        colors.append(hashlib.sha256(raw).hexdigest()[:16])

    wl_counter: Counter[str] = Counter()
    for c in colors:
        wl_counter[f"0:{c}"] += 1

    # Iterations 1 & 2: Weisfeiler-Lehman neighborhood color refinement
    for it in (1, 2):
        next_colors: list[str] = []
        for v in range(n):
            s_lbls = ",".join(sorted(colors[u] for u in succ[v]))
            p_lbls = ",".join(sorted(colors[u] for u in pred[v]))
            payload = f"WL{it}|{colors[v]}|S:{s_lbls}|P:{p_lbls}".encode("ascii")
            next_colors.append(hashlib.sha256(payload).hexdigest()[:16])
        colors = next_colors
        for c in colors:
            wl_counter[f"{it}:{c}"] += 1

    canonical_graph_str = "|".join(sorted(colors)).encode("ascii")
    cfg_hash = hashlib.sha256(canonical_graph_str).hexdigest()[:32]
    return {
        "cfg_hash": cfg_hash,
        "block_count": n,
        "edge_count": len(edges),
        "insn_count": int(cfg.get("insn_count") or sum(int(b.get("insn_count") or 0) for b in blocks)),
        "wl_multiset": dict(sorted(wl_counter.items())),
    }


def compare_cfg_fingerprints(fp_a: Mapping[str, Any], fp_b: Mapping[str, Any]) -> dict[str, Any]:
    """Compare two WL-2 CFG fingerprints via exact `fractions.Fraction` multiset Jaccard."""
    ma: Mapping[str, int] = fp_a.get("wl_multiset") or {}
    mb: Mapping[str, int] = fp_b.get("wl_multiset") or {}
    keys = set(ma) | set(mb)
    if not keys:
        sim = Fraction(1, 1) if fp_a.get("cfg_hash") == fp_b.get("cfg_hash") else Fraction(0, 1)
        inter = 0
        union = 0
    else:
        inter = sum(min(int(ma.get(k, 0)), int(mb.get(k, 0))) for k in keys)
        union = sum(max(int(ma.get(k, 0)), int(mb.get(k, 0))) for k in keys)
        sim = Fraction(inter, union) if union > 0 else Fraction(0, 1)

    exact_match = bool(fp_a.get("cfg_hash") and fp_a.get("cfg_hash") == fp_b.get("cfg_hash"))
    return {
        "exact_hash_match": exact_match,
        "intersection": inter,
        "union": union,
        "similarity_exact": f"{sim.numerator}/{sim.denominator}",
        "similarity": round(float(sim), 6),
    }


def attribute_cfg_against_library(
    target_fp: Mapping[str, Any],
    known_library: Sequence[Mapping[str, Any]],
    *,
    target_label: str = "target",
    min_similarity: Fraction = Fraction(3, 4),
) -> dict[str, Any]:
    """Match a target WL-2 CFG fingerprint against known malware function signatures."""
    started = time.perf_counter()
    safe_label = Path(str(target_label).replace("\\", "/")).name or "target"

    matches: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for entry in known_library:
        ref_fp = entry.get("fingerprint")
        if not isinstance(ref_fp, Mapping):
            continue
        cmp = compare_cfg_fingerprints(target_fp, ref_fp)
        sim_frac = Fraction(cmp["intersection"], cmp["union"]) if cmp["union"] > 0 else Fraction(0, 1)
        if cmp["exact_hash_match"] or sim_frac >= min_similarity:
            family = str(entry.get("family") or "unknown")
            fn_name = str(entry.get("name") or "unknown")
            matches.append({
                "name": fn_name,
                "family": family,
                "cfg_hash": str(ref_fp.get("cfg_hash") or ""),
                **cmp,
            })

    matches.sort(key=lambda m: (-m["similarity"], m["family"], m["name"]))
    if matches:
        best = matches[0]
        findings.append({
            "rule": "attribution.cfg.known_malware_function_reuse",
            "severity": "high",
            "mitre": ["T1587.001"],
            "message": (
                f"WL-2 CFG function match ({best['similarity_exact']}): "
                f"{safe_label} matches known {best['family']}:{best['name']} (T1587.001)"
            ),
            "evidence": {
                "target": safe_label,
                "matched_family": best["family"],
                "matched_function": best["name"],
                "cfg_hash": str(target_fp.get("cfg_hash") or ""),
                "exact_hash_match": best["exact_hash_match"],
                "similarity_exact": best["similarity_exact"],
                "match_count": len(matches),
            },
        })

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "target": safe_label,
        "cfg_hash": str(target_fp.get("cfg_hash") or ""),
        "matches": matches,
        "findings": findings,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def _run_self_check() -> dict[str, Any]:
    started = time.perf_counter()

    # 1. x86_64: two renamed, re-addressed, register-swapped copies of a 3-block XOR-loop dropper
    # Variant A (rax/rcx/rdx at 0x401000): xor eax,eax; test rcx,rcx; je +12; xor byte [rdx], 0x5a; add rdx,1; dec rcx; jmp -17; ret
    x64_a = bytes([
        0x31, 0xC0,              # xor eax, eax (2B)
        0x48, 0x85, 0xC9,        # test rcx, rcx (3B)  <- loop target
        0x74, 0x0C,              # je +12 (2B)         -> ret
        0x80, 0x32, 0x5A,        # xor byte ptr [rdx], 0x5a (3B)
        0x48, 0x83, 0xC2, 0x01,  # add rdx, 1 (4B)
        0x48, 0xFF, 0xC9,        # dec rcx (3B)
        0xEB, 0xEF,              # jmp -17 (2B)        -> test
        0xC3,                    # ret (1B)
    ])
    # Variant B (r8/r9/r10 at 0x7FF81200 — different registers AND different base address!)
    x64_b = bytes([
        0x45, 0x31, 0xC0,        # xor r8d, r8d (3B)
        0x4D, 0x85, 0xC9,        # test r9, r9 (3B)    <- loop target
        0x74, 0x0D,              # je +13 (2B)         -> ret
        0x41, 0x80, 0x32, 0xA5,  # xor byte ptr [r10], 0xa5 (4B)
        0x49, 0x83, 0xC2, 0x01,  # add r10, 1 (4B)
        0x49, 0xFF, 0xC9,        # dec r9 (3B)
        0xEB, 0xEE,              # jmp -18 (2B)        -> test
        0xC3,                    # ret (1B)
    ])
    # Unrelated x86_64 function (straight-line syscall + call stub)
    x64_unrelated = bytes([
        0x55,                    # push rbp
        0x48, 0x89, 0xE5,        # mov rbp, rsp
        0xE8, 0x05, 0x00, 0x00, 0x00,  # call +5
        0x0F, 0x05,              # syscall
        0x5D,                    # pop rbp
        0xC3,                    # ret
    ])

    fp_x64_a = compute_wl2_cfg_fingerprint(build_cfg_from_bytes(x64_a, arch="x86_64", base_addr=0x401000))
    fp_x64_b = compute_wl2_cfg_fingerprint(build_cfg_from_bytes(x64_b, arch="x86_64", base_addr=0x7FF81200))
    fp_x64_u = compute_wl2_cfg_fingerprint(build_cfg_from_bytes(x64_unrelated, arch="x86_64", base_addr=0x402000))

    cmp_x64_same = compare_cfg_fingerprints(fp_x64_a, fp_x64_b)
    cmp_x64_diff = compare_cfg_fingerprints(fp_x64_a, fp_x64_u)
    assert cmp_x64_same["exact_hash_match"] is True and cmp_x64_same["similarity_exact"] == "1/1", cmp_x64_same
    assert Fraction(cmp_x64_diff["intersection"], cmp_x64_diff["union"]) < Fraction(1, 4), cmp_x64_diff

    # 2. ARM64 (AArch64): two renamed, re-addressed, register-swapped copies
    # Variant A (x0/x1 at 0x10000): cbz x1, +16; ldrb w2, [x0]; eor w2, w2, #1; strb w2, [x0]; sub x1, x1, #1; b -20; ret
    arm64_a = b"".join(
        int(w).to_bytes(4, "little")
        for w in (
            0xB40000C1,  # cbz x1, +24 (to ret)
            0x39400002,  # ldrb w2, [x0]
            0x52800043,  # movz w3, #2
            0x4A030042,  # eor w2, w2, w3
            0x39000002,  # strb w2, [x0]
            0xD1000421,  # sub x1, x1, #1
            0x17FFFFFA,  # b -24 (to cbz)
            0xD65F03C0,  # ret
        )
    )
    # Variant B (x10/x11/w12/w13 at 0x80040000 — completely different registers & base address!)
    arm64_b = b"".join(
        int(w).to_bytes(4, "little")
        for w in (
            0xB40000CB,  # cbz x11, +24 (to ret)
            0x3940014C,  # ldrb w12, [x10]
            0x528000AD,  # movz w13, #5
            0x4A0D018C,  # eor w12, w12, w13
            0x3900014C,  # strb w12, [x10]
            0xD100056B,  # sub x11, x11, #1
            0x17FFFFFA,  # b -24 (to cbz)
            0xD65F03C0,  # ret
        )
    )

    fp_arm_a = compute_wl2_cfg_fingerprint(build_cfg_from_bytes(arm64_a, arch="arm64", base_addr=0x10000))
    fp_arm_b = compute_wl2_cfg_fingerprint(build_cfg_from_bytes(arm64_b, arch="arm64", base_addr=0x80040000))
    cmp_arm_same = compare_cfg_fingerprints(fp_arm_a, fp_arm_b)
    assert cmp_arm_same["exact_hash_match"] is True and cmp_arm_same["similarity_exact"] == "1/1", cmp_arm_same

    # 3. Attribution against known malware library
    lib = [{"name": "xor_stage2_loader", "family": "DropperX", "fingerprint": fp_x64_a}]
    attr_hit = attribute_cfg_against_library(fp_x64_b, lib, target_label="repacked_sample.bin")
    attr_miss = attribute_cfg_against_library(fp_x64_u, lib, target_label="benign_helper.bin")
    assert len(attr_hit["findings"]) == 1
    assert attr_hit["findings"][0]["rule"] == "attribution.cfg.known_malware_function_reuse"
    assert attr_hit["findings"][0]["severity"] == "high"
    assert "T1587.001" in attr_hit["findings"][0]["mitre"]
    assert attr_miss["findings"] == []

    return {
        "self_check": "PASS",
        "schema": SCHEMA_VERSION,
        "x86_64_renamed_similarity": cmp_x64_same["similarity_exact"],
        "x86_64_unrelated_similarity": cmp_x64_diff["similarity_exact"],
        "arm64_renamed_similarity": cmp_arm_same["similarity_exact"],
        "attribution_rule": attr_hit["findings"][0]["rule"],
        "unrelated_findings": len(attr_miss["findings"]),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cross-binary Weisfeiler-Lehman (WL-2) CFG function fingerprinting & attribution.",
    )
    parser.add_argument("left", nargs="?", type=Path, help="First raw code/binary file to fingerprint.")
    parser.add_argument("right", nargs="?", type=Path, help="Optional second file to compare against first.")
    parser.add_argument("--arch", default="x86_64", choices=("x86_64", "x86", "arm64"), help="Target CPU architecture.")
    parser.add_argument("--max-bytes", type=int, default=65536, help="Max code bytes to disassemble (default: 65536).")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in x86_64 & ARM64 WL-2 self-check.")
    opts = parser.parse_args(argv)

    if opts.self_check:
        report = _run_self_check()
    else:
        if opts.left is None:
            parser.error("left file path is required unless --self-check is specified")
        with opts.left.open("rb") as fh:
            raw_l = fh.read(max(1, opts.max_bytes))
        fp_l = compute_wl2_cfg_fingerprint(build_cfg_from_bytes(raw_l, arch=opts.arch))
        if opts.right is not None:
            with opts.right.open("rb") as fh:
                raw_r = fh.read(max(1, opts.max_bytes))
            fp_r = compute_wl2_cfg_fingerprint(build_cfg_from_bytes(raw_r, arch=opts.arch))
            report = {
                "schema": SCHEMA_VERSION,
                "left": opts.left.name,
                "right": opts.right.name,
                "arch": opts.arch,
                "left_hash": fp_l["cfg_hash"],
                "right_hash": fp_r["cfg_hash"],
                **compare_cfg_fingerprints(fp_l, fp_r),
            }
        else:
            report = {
                "schema": SCHEMA_VERSION,
                "target": opts.left.name,
                "arch": opts.arch,
                **fp_l,
            }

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
