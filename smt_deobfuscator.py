"""smt_deobfuscator.py -- Formal SMT deobfuscation & opaque-predicate solver via Z3.

Combines mathematical differential invariants (which cancel all 255 XOR8 keys, all
255 ADD8 keys, all 7 ROL8 rotations, and all 2^32 XOR32 keys in a single SIMD pass)
with Microsoft Research's C++ `z3-solver` BitVec SMT engine to formally synthesize
deobfuscation keys and prove opaque predicates UNSAT in isolated per-call contexts.

Strict invariants:
  - Lazy `z3` / `numpy` / `ahocorasick_rs` loading (sub-2ms module import time).
  - Thread-safe under `wave_executor` and `parallel_batch` (isolated `z3.Context()`).
  - Hard per-query Z3 timeout + bounded mmap scan window (0 Windows handle leaks).
  - Zero hand-tuned weights or float literals; `tools_re.TOOL_P90[...] = None`.
"""
import importlib
import mmap
import os
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any

import hashing
import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_Z3_MOD: Any = None
_Z3_TRIED = False
_Z3_INIT_LOCK = threading.Lock()

_NP_MOD: Any = None
_NP_TRIED = False
_AC_CLS: Any = None
_AC_TRIED = False
_ACCEL_LOCK = threading.Lock()

# Bounds (pure integer capacities, zero magic weights)
_PE_SCAN_FLOOR = 4 * 1024 * 1024
_NON_PE_SCAN_CAP = 8 * 1024 * 1024
_DEFAULT_Z3_TIMEOUT_MS = 250
_MAX_Z3_CANDIDATES_PER_FILE = 12
_MAX_FINDING_SAMPLES = 10

# High-signal malware / C2 / loader / embedded-PE cribs (length >= 7 to avoid noise).
_HIGH_SEVERITY_CRIBS = frozenset({
    b"powershell",
    b"cmd.exe",
    b"/bin/sh",
    b"VirtualAlloc",
    b"WriteProcessMemory",
    b"CreateRemoteThread",
    b"This program cannot be run",
})

_CRIBS: tuple[bytes, ...] = (
    b"http://",
    b"https://",
    b"powershell",
    b"cmd.exe",
    b"/bin/sh",
    b"VirtualAlloc",
    b"WriteProcessMemory",
    b"CreateRemoteThread",
    b"LoadLibraryA",
    b"GetProcAddress",
    b"CurrentVersion\\Run",
    b"This program cannot be run",
)

# High-specificity x86/x64 OLLVM opaque-predicate instruction templates (7+ bytes):
#   lea ecx, [eax+1]; imul ecx, eax; test cl, 1; jz/jnz  (x*(x+1) & 1 == 0)
#   lea edx, [eax+1]; imul edx, eax; test dl, 1; jz/jnz
#   lea rcx, [rax+1]; imul rcx, rax; test cl, 1; jz/jnz
_OPAQUE_BYTECODE_TEMPLATES: tuple[tuple[str, str, bytes], ...] = (
    ("ollvm_consecutive_even", "lea ecx,[eax+1]; imul ecx,eax; test cl,1; jz", b"\x8d\x48\x01\x0f\xaf\xc8\xf6\xc1\x01\x74"),
    ("ollvm_consecutive_even", "lea ecx,[eax+1]; imul ecx,eax; test cl,1; jnz", b"\x8d\x48\x01\x0f\xaf\xc8\xf6\xc1\x01\x75"),
    ("ollvm_consecutive_even", "lea edx,[eax+1]; imul edx,eax; test dl,1; jz", b"\x8d\x50\x01\x0f\xaf\xd0\xf6\xc2\x01\x74"),
    ("ollvm_consecutive_even", "lea edx,[eax+1]; imul edx,eax; test dl,1; jnz", b"\x8d\x50\x01\x0f\xaf\xd0\xf6\xc2\x01\x75"),
    ("ollvm_consecutive_even", "lea rcx,[rax+1]; imul rcx,rax; test cl,1; jz", b"\x48\x8d\x48\x01\x48\x0f\xaf\xc8\xf6\xc1\x01\x74"),
    ("ollvm_consecutive_even", "lea rcx,[rax+1]; imul rcx,rax; test cl,1; jnz", b"\x48\x8d\x48\x01\x48\x0f\xaf\xc8\xf6\xc1\x01\x75"),
)


def _get_z3() -> Any:
    global _Z3_MOD, _Z3_TRIED
    if not _Z3_TRIED:
        with _Z3_INIT_LOCK:
            if not _Z3_TRIED:
                try:
                    _Z3_MOD = importlib.import_module("z3")
                except ImportError:
                    _Z3_MOD = None
                _Z3_TRIED = True
    return _Z3_MOD


def _get_numpy() -> Any:
    global _NP_MOD, _NP_TRIED
    if not _NP_TRIED:
        with _ACCEL_LOCK:
            if not _NP_TRIED:
                try:
                    _NP_MOD = importlib.import_module("numpy")
                except ImportError:
                    _NP_MOD = None
                _NP_TRIED = True
    return _NP_MOD


def _get_ac_cls() -> Any:
    global _AC_CLS, _AC_TRIED
    if not _AC_TRIED:
        with _ACCEL_LOCK:
            if not _AC_TRIED:
                try:
                    mod = importlib.import_module("ahocorasick_rs")
                    _AC_CLS = getattr(mod, "BytesAhoCorasick", None)
                except ImportError:
                    _AC_CLS = None
                _AC_TRIED = True
    return _AC_CLS


# --------------------------------------------------------------------------- #
# Differential-invariant pre-computed tables (built lazily once, read-only)
# --------------------------------------------------------------------------- #

_TABLES_LOCK = threading.Lock()
_TABLES: dict[str, Any] | None = None


def _diff_xor_bytes(data: bytes) -> bytes:
    return bytes(data[i] ^ data[i + 1] for i in range(len(data) - 1))


def _diff_sub_bytes(data: bytes) -> bytes:
    return bytes((data[i + 1] - data[i]) & 0xFF for i in range(len(data) - 1))


def _diff_xor4_bytes(data: bytes) -> bytes:
    return bytes(data[i] ^ data[i + 4] for i in range(len(data) - 4))


def _rol8(byte: int, r: int) -> int:
    return ((byte << r) | (byte >> (8 - r))) & 0xFF


def _ror8(byte: int, r: int) -> int:
    return ((byte >> r) | (byte << (8 - r))) & 0xFF


def _get_tables() -> dict[str, Any]:
    global _TABLES
    if _TABLES is not None:
        return _TABLES
    with _TABLES_LOCK:
        if _TABLES is not None:
            return _TABLES
        ac_cls = _get_ac_cls()

        xor1_pats = [_diff_xor_bytes(c) for c in _CRIBS]
        sub1_pats = [_diff_sub_bytes(c) for c in _CRIBS]
        xor4_cribs = [c for c in _CRIBS if len(c) >= 10]
        xor4_pats = [_diff_xor4_bytes(c) for c in xor4_cribs]

        rol_entries: list[tuple[bytes, int, bytes]] = []
        for crib in _CRIBS:
            for r in range(1, 8):
                rol_entries.append((crib, r, bytes(_rol8(b, r) for b in crib)))
        rol_pats = [entry[2] for entry in rol_entries]

        opaque_pats = [tpl[2] for tpl in _OPAQUE_BYTECODE_TEMPLATES]

        _TABLES = {
            "xor1_pats": xor1_pats,
            "sub1_pats": sub1_pats,
            "xor4_cribs": xor4_cribs,
            "xor4_pats": xor4_pats,
            "rol_entries": rol_entries,
            "rol_pats": rol_pats,
            "opaque_pats": opaque_pats,
            "xor1_ac": ac_cls(xor1_pats) if ac_cls is not None else None,
            "sub1_ac": ac_cls(sub1_pats) if ac_cls is not None else None,
            "xor4_ac": ac_cls(xor4_pats) if (ac_cls is not None and xor4_pats) else None,
            "rol_ac": ac_cls(rol_pats) if ac_cls is not None else None,
            "opaque_ac": ac_cls(opaque_pats) if ac_cls is not None else None,
        }
        return _TABLES


# --------------------------------------------------------------------------- #
# 1. Formal Z3 BitVec Synthesis (XOR8 / ADD8 / ROL8 / XOR32)
# --------------------------------------------------------------------------- #


def _decode_with_witness(data: bytes | memoryview, scheme: str, key: Any) -> bytes:
    if scheme == "xor8":
        return bytes(b ^ key for b in data)
    if scheme == "add8":
        return bytes((b - key) & 0xFF for b in data)
    if scheme == "rol8":
        return bytes(_ror8(b, key) for b in data)
    if scheme == "xor32":
        return bytes(b ^ key[i & 3] for i, b in enumerate(data))
    return bytes(data)


def synthesize_byte_transform(
    cipher: bytes,
    crib: bytes,
    *,
    schemes: tuple[str, ...] = ("xor8", "add8", "rol8", "xor32"),
    timeout_ms: int = _DEFAULT_Z3_TIMEOUT_MS,
) -> dict[str, Any] | None:
    """Formally synthesize a non-trivial byte transform key via Z3 BitVec SMT.

    Uses an isolated `z3.Context()` per call (100% thread-safe) and enforces a
    hard per-query timeout. Returns None if `cipher == crib` (trivial plaintext)
    or if no non-trivial transform satisfies all byte constraints.
    """
    if not cipher or not crib or len(cipher) < len(crib):
        return None
    sample = cipher[: len(crib)]
    if sample == crib:
        return None

    z3 = _get_z3()
    if z3 is None:
        return None

    ctx = z3.Context()

    for scheme in schemes:
        if scheme == "xor8":
            solver = z3.Solver(ctx=ctx)
            solver.set("timeout", timeout_ms)
            k = z3.BitVec("k", 8, ctx=ctx)
            solver.add(k != z3.BitVecVal(0, 8, ctx=ctx))
            for cb, pb in zip(sample, crib, strict=False):
                solver.add((z3.BitVecVal(cb, 8, ctx=ctx) ^ k) == z3.BitVecVal(pb, 8, ctx=ctx))
            if solver.check() == z3.sat:
                key_val = solver.model()[k].as_long()
                return {
                    "scheme": "xor8",
                    "key": key_val,
                    "key_hex": f"0x{key_val:02x}",
                    "solver": f"z3-{z3.get_version_string()}",
                }

        elif scheme == "add8":
            solver = z3.Solver(ctx=ctx)
            solver.set("timeout", timeout_ms)
            k = z3.BitVec("k", 8, ctx=ctx)
            solver.add(k != z3.BitVecVal(0, 8, ctx=ctx))
            for cb, pb in zip(sample, crib, strict=False):
                solver.add((z3.BitVecVal(cb, 8, ctx=ctx) - k) == z3.BitVecVal(pb, 8, ctx=ctx))
            if solver.check() == z3.sat:
                key_val = solver.model()[k].as_long()
                return {
                    "scheme": "add8",
                    "key": key_val,
                    "key_hex": f"0x{key_val:02x}",
                    "solver": f"z3-{z3.get_version_string()}",
                }

        elif scheme == "rol8":
            solver = z3.Solver(ctx=ctx)
            solver.set("timeout", timeout_ms)
            r = z3.BitVec("r", 8, ctx=ctx)
            solver.add(z3.UGE(r, z3.BitVecVal(1, 8, ctx=ctx)))
            solver.add(z3.ULE(r, z3.BitVecVal(7, 8, ctx=ctx)))
            for cb, pb in zip(sample, crib, strict=False):
                c_bv = z3.BitVecVal(cb, 8, ctx=ctx)
                # ROR8(c, r) = (LShR(c, r) | (c << (8 - r)))
                ror_bv = z3.LShR(c_bv, r) | (c_bv << (z3.BitVecVal(8, 8, ctx=ctx) - r))
                solver.add(ror_bv == z3.BitVecVal(pb, 8, ctx=ctx))
            if solver.check() == z3.sat:
                r_val = solver.model()[r].as_long()
                return {
                    "scheme": "rol8",
                    "key": r_val,
                    "key_hex": f"rot{r_val}",
                    "solver": f"z3-{z3.get_version_string()}",
                }

        elif scheme == "xor32" and len(crib) >= 8:
            solver = z3.Solver(ctx=ctx)
            solver.set("timeout", timeout_ms)
            ks = [z3.BitVec(f"k{i}", 8, ctx=ctx) for i in range(4)]
            # Non-zero and not a degenerate single-byte repeating key.
            solver.add(z3.Or(*(k != z3.BitVecVal(0, 8, ctx=ctx) for k in ks)))
            solver.add(z3.Or(ks[0] != ks[1], ks[1] != ks[2], ks[2] != ks[3]))
            for idx, (cb, pb) in enumerate(zip(sample, crib, strict=False)):
                solver.add((z3.BitVecVal(cb, 8, ctx=ctx) ^ ks[idx & 3]) == z3.BitVecVal(pb, 8, ctx=ctx))
            if solver.check() == z3.sat:
                model = solver.model()
                key_bytes = bytes(model[k].as_long() for k in ks)
                return {
                    "scheme": "xor32",
                    "key": key_bytes,
                    "key_hex": "0x" + key_bytes.hex(),
                    "solver": f"z3-{z3.get_version_string()}",
                }

    return None


# --------------------------------------------------------------------------- #
# 2. Formal Z3 Opaque-Predicate UNSAT Prover
# --------------------------------------------------------------------------- #


def prove_bitvec_predicate(
    predicate_fn: Callable[[Any, Any, Any], Any],
    *,
    width: int = 32,
    timeout_ms: int = _DEFAULT_Z3_TIMEOUT_MS,
) -> dict[str, Any]:
    """Formally classify a BitVec predicate via Z3 UNSAT proofs.

    `predicate_fn(z3_mod, x_bv, ctx)` returns a `z3.BoolRef`.
    Returns `status` in `{"always_true", "always_false", "contingent", "unknown"}`.
    """
    z3 = _get_z3()
    if z3 is None:
        return {"status": "unknown", "width": width, "solver": "unavailable"}

    ctx = z3.Context()
    x = z3.BitVec("x", width, ctx=ctx)
    cond = predicate_fn(z3, x, ctx)

    s_true = z3.Solver(ctx=ctx)
    s_true.set("timeout", timeout_ms)
    s_true.add(z3.Not(cond))
    res_not = s_true.check()
    if res_not == z3.unsat:
        return {
            "status": "always_true",
            "opaque": True,
            "width": width,
            "solver": f"z3-{z3.get_version_string()}",
        }

    s_false = z3.Solver(ctx=ctx)
    s_false.set("timeout", timeout_ms)
    s_false.add(cond)
    res_pos = s_false.check()
    if res_pos == z3.unsat:
        return {
            "status": "always_false",
            "opaque": True,
            "width": width,
            "solver": f"z3-{z3.get_version_string()}",
        }

    if res_not == z3.sat and res_pos == z3.sat:
        return {
            "status": "contingent",
            "opaque": False,
            "width": width,
            "solver": f"z3-{z3.get_version_string()}",
        }
    return {
        "status": "unknown",
        "opaque": False,
        "width": width,
        "solver": f"z3-{z3.get_version_string()}",
    }


def prove_opaque_predicate(
    kind: str,
    *,
    width: int = 32,
    timeout_ms: int = _DEFAULT_Z3_TIMEOUT_MS,
) -> dict[str, Any]:
    """Prove a named canonical obfuscator opaque predicate using Z3 BitVec UNSAT."""
    builders: dict[str, Callable[[Any, Any, Any], Any]] = {
        "ollvm_consecutive_even": lambda z3, x, ctx: (
            ((x * (x + z3.BitVecVal(1, width, ctx=ctx))) & z3.BitVecVal(1, width, ctx=ctx))
            == z3.BitVecVal(0, width, ctx=ctx)
        ),
        "self_xor_zero": lambda z3, x, ctx: (x ^ x) == z3.BitVecVal(0, width, ctx=ctx),
        "self_sub_zero": lambda z3, x, ctx: (x - x) == z3.BitVecVal(0, width, ctx=ctx),
        "and_not_zero": lambda z3, x, ctx: (x & (~x)) == z3.BitVecVal(0, width, ctx=ctx),
        "or_not_allones": lambda z3, x, ctx: (x | (~x)) == z3.BitVecVal(-1, width, ctx=ctx),
    }
    builder = builders.get(kind)
    if builder is None:
        raise ValueError(f"unknown opaque predicate kind: {kind!r}")
    out = prove_bitvec_predicate(builder, width=width, timeout_ms=timeout_ms)
    out["predicate"] = kind
    return out


# --------------------------------------------------------------------------- #
# 3. Fast SIMD Differential Screening + Bounded mmap Executable Scanner
# --------------------------------------------------------------------------- #


def _find_all_matches(
    buf: bytes | memoryview,
    ac: Any,
    patterns: list[bytes],
    max_hits: int,
) -> list[tuple[int, int]]:
    """Return list of `(pattern_index, offset)` up to `max_hits`."""
    hits: list[tuple[int, int]] = []
    if ac is not None:
        for pat_idx, start, _end in ac.find_matches_as_indexes(buf):
            hits.append((pat_idx, start))
            if len(hits) >= max_hits:
                break
        return hits

    raw = buf if isinstance(buf, bytes) else bytes(buf)
    for pat_idx, pat in enumerate(patterns):
        pos = 0
        while len(hits) < max_hits:
            idx = raw.find(pat, pos)
            if idx < 0:
                break
            hits.append((pat_idx, idx))
            pos = idx + 1
        if len(hits) >= max_hits:
            break
    return hits


def _extract_printable_context(decoded: bytes, crib_rel_start: int, crib_len: int) -> str:
    start = crib_rel_start
    while start > 0 and 0x20 <= decoded[start - 1] <= 0x7E:
        start -= 1
    end = min(len(decoded), crib_rel_start + crib_len)
    while end < len(decoded) and 0x20 <= decoded[end] <= 0x7E:
        end += 1
    return decoded[start:end].decode("ascii", "replace")


def _compute_diff_buffers(mv: memoryview, *, use_mv: bool = False) -> tuple[Any, Any, Any]:
    np = _get_numpy()
    if np is not None:
        arr = np.frombuffer(mv, dtype=np.uint8)
        try:
            x1 = np.bitwise_xor(arr[:-1], arr[1:])
            s1 = np.subtract(arr[1:], arr[:-1], dtype=np.uint8)
            x4 = np.bitwise_xor(arr[:-4], arr[4:]) if len(arr) > 4 else None
            if use_mv:
                return memoryview(x1), memoryview(s1), (memoryview(x4) if x4 is not None else b"")
            return x1.tobytes(), s1.tobytes(), (x4.tobytes() if x4 is not None else b"")
        finally:
            del arr

    raw = bytes(mv)
    d_xor1 = _diff_xor_bytes(raw)
    d_sub1 = _diff_sub_bytes(raw)
    d_xor4 = _diff_xor4_bytes(raw) if len(raw) > 4 else b""
    return d_xor1, d_sub1, d_xor4


def _scan_buffer_smt(mv: memoryview, *, timeout_ms: int = _DEFAULT_Z3_TIMEOUT_MS) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    n = len(mv)
    if n < 8:
        return [], []

    tables = _get_tables()
    candidates: list[tuple[str, int, bytes]] = []
    seen_pos: set[tuple[str, int]] = set()

    def _add_candidate(scheme: str, offset: int, crib: bytes) -> None:
        if offset < 0 or offset + len(crib) > n:
            return
        key = (scheme, offset)
        if key in seen_pos:
            return
        if bytes(mv[offset : offset + len(crib)]) == crib:
            return  # plaintext (trivial k == 0), not obfuscated
        seen_pos.add(key)
        candidates.append((scheme, offset, crib))

    # 1. Differential invariants for XOR8, ADD8, XOR32 (single zero-copy SIMD pass each)
    use_mv = tables["xor1_ac"] is not None
    d_xor1, d_sub1, d_xor4 = _compute_diff_buffers(mv, use_mv=use_mv)
    try:
        for pat_idx, off in _find_all_matches(d_xor1, tables["xor1_ac"], tables["xor1_pats"], _MAX_Z3_CANDIDATES_PER_FILE):
            _add_candidate("xor8", off, _CRIBS[pat_idx])

        for pat_idx, off in _find_all_matches(d_sub1, tables["sub1_ac"], tables["sub1_pats"], _MAX_Z3_CANDIDATES_PER_FILE):
            _add_candidate("add8", off, _CRIBS[pat_idx])

        if len(d_xor4) > 0 and tables["xor4_pats"]:
            for pat_idx, off in _find_all_matches(d_xor4, tables["xor4_ac"], tables["xor4_pats"], _MAX_Z3_CANDIDATES_PER_FILE):
                _add_candidate("xor32", off, tables["xor4_cribs"][pat_idx])
    finally:
        for buf in (d_xor1, d_sub1, d_xor4):
            if isinstance(buf, memoryview):
                buf.release()

    # 2. All 7 non-trivial 8-bit ROL/ROR shifts in one Aho-Corasick pass
    for pat_idx, off in _find_all_matches(mv, tables["rol_ac"], tables["rol_pats"], _MAX_Z3_CANDIDATES_PER_FILE):
        crib, _rot, _enc = tables["rol_entries"][pat_idx]
        _add_candidate("rol8", off, crib)

    # 3. Formally synthesize & verify each candidate via Z3 BitVec SMT
    deobf_hits: list[dict[str, Any]] = []
    seen_decoded: set[tuple[str, str, str]] = set()
    for scheme, offset, crib in candidates[:_MAX_Z3_CANDIDATES_PER_FILE]:
        cipher_slice = bytes(mv[offset : offset + len(crib)])
        witness = synthesize_byte_transform(
            cipher_slice,
            crib,
            schemes=(scheme,),
            timeout_ms=timeout_ms,
        )
        if witness is None:
            continue
        ctx_start = max(0, offset - 8)
        ctx_end = min(n, offset + len(crib) + 64)
        # Keep XOR32 phase aligned to offset % 4
        if scheme == "xor32":
            ctx_start = offset
        decoded_win = _decode_with_witness(mv[ctx_start:ctx_end], witness["scheme"], witness["key"])
        decoded_str = _extract_printable_context(decoded_win, offset - ctx_start, len(crib))
        dedup = (witness["scheme"], witness["key_hex"], decoded_str)
        if dedup in seen_decoded:
            continue
        seen_decoded.add(dedup)
        deobf_hits.append({
            "scheme": witness["scheme"],
            "key_hex": witness["key_hex"],
            "offset": hex(offset),
            "crib": crib.decode("ascii"),
            "decoded": decoded_str[:120],
            "solver": witness["solver"],
        })

    # 4. Opaque-predicate bytecode template detection + formal Z3 UNSAT proof
    opaque_hits: list[dict[str, Any]] = []
    proof_cache: dict[str, dict[str, Any]] = {}
    for pat_idx, off in _find_all_matches(mv, tables["opaque_ac"], tables["opaque_pats"], _MAX_FINDING_SAMPLES):
        pred_kind, mnemonic_desc, _seq = _OPAQUE_BYTECODE_TEMPLATES[pat_idx]
        proof = proof_cache.get(pred_kind)
        if proof is None:
            proof = prove_opaque_predicate(pred_kind, width=32, timeout_ms=timeout_ms)
            proof_cache[pred_kind] = proof
        if proof.get("opaque"):
            opaque_hits.append({
                "predicate": pred_kind,
                "mnemonic": mnemonic_desc,
                "offset": hex(off),
                "proof_status": proof["status"],
                "solver": proof["solver"],
            })

    return deobf_hits, opaque_hits


@REG.tool
def deobfuscate_smt_strings(
    f: Annotated[tools_re.ArtifactPath, Domain("family:executable")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:deobf")]:
    """Enrichment SMT deobfuscator: Z3 BitVec key synthesis & opaque-predicate prover."""
    path = Path(str(f))
    try:
        file_size = path.stat().st_size
    except OSError as exc:
        raise RuntimeError(f"deobfuscate_smt_strings: unreadable file {path.name}: {exc}") from exc

    if file_size < 8:
        return FindingsDoc(findings=[], authority="enrichment")

    pe_end = hashing.pe_mapped_end(path)
    if pe_end is not None and pe_end < file_size:
        scan_len = min(file_size, max(pe_end, _PE_SCAN_FLOOR))
    else:
        scan_len = min(file_size, _NON_PE_SCAN_CAP)

    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    mm: mmap.mmap | None = None
    mv: memoryview | None = None
    try:
        mm = mmap.mmap(fd, scan_len, access=mmap.ACCESS_READ)
        mv = memoryview(mm)
        deobf_hits, opaque_hits = _scan_buffer_smt(mv, timeout_ms=_DEFAULT_Z3_TIMEOUT_MS)
    finally:
        if mv is not None:
            mv.release()
        if mm is not None:
            mm.close()
        os.close(fd)

    findings: list[Finding] = []
    if deobf_hits:
        has_high = any(h["crib"].encode("ascii") in _HIGH_SEVERITY_CRIBS for h in deobf_hits)
        schemes_used = sorted({h["scheme"] for h in deobf_hits})
        findings.append(Finding(
            rule="smt.deobf.encoded_string",
            severity="high" if has_high else "medium",
            message=(
                f"Z3 SMT synthesized {len(deobf_hits)} obfuscated IOC string(s) "
                f"({', '.join(schemes_used)})"
            ),
            evidence={
                "count": len(deobf_hits),
                "schemes": schemes_used,
                "bytes_scanned": scan_len,
                "matches": deobf_hits[:_MAX_FINDING_SAMPLES],
            },
        ))

    if opaque_hits:
        findings.append(Finding(
            rule="smt.deobf.opaque_predicate",
            severity="medium",
            message=(
                f"Z3 UNSAT proved {len(opaque_hits)} opaque-predicate branch sequence(s)"
            ),
            evidence={
                "count": len(opaque_hits),
                "bytes_scanned": scan_len,
                "matches": opaque_hits[:_MAX_FINDING_SAMPLES],
            },
        ))

    return FindingsDoc(findings=findings, authority="enrichment")


# Latency p90 starts strictly at None; populated exclusively from latency_ledger.jsonl.
tools_re.TOOL_P90["deobfuscate_smt_strings"] = None
