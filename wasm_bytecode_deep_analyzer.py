"""wasm_bytecode_deep_analyzer.py -- Pure Python zero-dependency WebAssembly deep bytecode analyzer.

Parses WebAssembly binary modules (`\\x00asm\\x01\\x00\\x00\\x00`) with bounded LEB128 decoding
across all standard section IDs `1..12` and Custom section `0` (zero external deps, zero
hand-tuned weights, zero local PII):
  * `wasm.import.wasi_fs_or_net` (`medium`): WASI filesystem/socket/environment imports
    (`wasi_snapshot_preview1` / `wasi_unstable`: `path_open`, `sock_accept`, `sock_recv`,
    `sock_send`, `fd_write`, `environ_get`).
  * `wasm.data.embedded_binary_payload` (`high`): embedded ELF/PE/Mach-O/ZIP payloads or
    high packing-ratio segments (`hashing.packing_ratio` > `config.settings().packing.threshold`)
    inside WASM `Data` section (ID 11).
  * `wasm.code.obfuscated_or_miner` (`high`): CryptoNight/RandomX/stratum/eval-bridge markers
    or high `call_indirect` (`0x11`) opcode density inside WASM `Code` section (ID 10).

CLI:
    python wasm_bytecode_deep_analyzer.py [<path.wasm>] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import json
import re
import time
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "analyze_wasm_bytes",
    "analyze_wasm_file",
    "main",
]

SCHEMA_VERSION = "rewb.wasm_deep.v1"

_WASM_MAGIC_VERSION = b"\x00asm\x01\x00\x00\x00"
_MAX_WASM_BYTES = 64 * 1024 * 1024
_MAX_SECTIONS = 1024
_MAX_ENTRIES = 65536

_SECTION_NAMES: dict[int, str] = {
    0: "custom",
    1: "type",
    2: "import",
    3: "function",
    4: "table",
    5: "memory",
    6: "global",
    7: "export",
    8: "start",
    9: "element",
    10: "code",
    11: "data",
    12: "data_count",
}

_WASI_MODULES = frozenset({"wasi_snapshot_preview1", "wasi_unstable"})
_WASI_SENSITIVE_IMPORTS = frozenset({
    "path_open",
    "sock_accept",
    "sock_recv",
    "sock_send",
    "fd_write",
    "environ_get",
    "proc_exit",
})

_EMBEDDED_MAGICS: tuple[tuple[str, bytes], ...] = (
    ("elf", b"\x7fELF"),
    ("zip", b"PK\x03\x04"),
    ("macho_le64", b"\xcf\xfa\xed\xfe"),
    ("macho_be64", b"\xfe\xed\xfa\xcf"),
    ("macho_fat", b"\xca\xfe\xba\xbe"),
)

_MINER_OR_BRIDGE_RE = re.compile(
    rb"(?:cryptonight|randomx|stratum\+tcp|stratum\+ssl|coinhive|monero_hash|cn_slow_hash|"
    rb"__wasm_eval_bridge|eval_js_payload)",
    re.IGNORECASE,
)


def _safe_basename(raw: str | Path) -> str:
    text = str(raw).replace("\\", "/").rstrip("/")
    return text.rsplit("/", 1)[-1] if "/" in text else (text or "module.wasm")


def _read_uleb128(buf: bytes | memoryview, pos: int, end: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < end and shift <= 35:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError("truncated or malformed ULEB128")


def _read_name(buf: bytes | memoryview, pos: int, end: int) -> tuple[str, int]:
    n, pos = _read_uleb128(buf, pos, end)
    if pos + n > end:
        raise ValueError("truncated WASM name")
    raw = bytes(buf[pos : pos + n])
    return raw.decode("utf-8", errors="replace"), pos + n


def _skip_limits(buf: bytes | memoryview, pos: int, end: int) -> int:
    if pos >= end:
        raise ValueError("truncated limits")
    flags = buf[pos]
    pos += 1
    _, pos = _read_uleb128(buf, pos, end)
    if flags & 0x01:
        _, pos = _read_uleb128(buf, pos, end)
    return pos


def _parse_import_section(payload: bytes) -> list[dict[str, str]]:
    imports: list[dict[str, str]] = []
    end = len(payload)
    if end == 0:
        return imports
    try:
        count, pos = _read_uleb128(payload, 0, end)
        for _ in range(min(count, _MAX_ENTRIES)):
            mod, pos = _read_name(payload, pos, end)
            name, pos = _read_name(payload, pos, end)
            if pos >= end:
                break
            kind_byte = payload[pos]
            pos += 1
            if kind_byte == 0x00:  # func typeidx
                kind = "func"
                _, pos = _read_uleb128(payload, pos, end)
            elif kind_byte == 0x01:  # table: elemtype + limits
                kind = "table"
                pos += 1
                pos = _skip_limits(payload, pos, end)
            elif kind_byte == 0x02:  # mem: limits
                kind = "memory"
                pos = _skip_limits(payload, pos, end)
            elif kind_byte == 0x03:  # global: valtype + mut
                kind = "global"
                pos += 2
            else:
                break
            imports.append({"module": mod, "name": name, "kind": kind})
    except ValueError:
        pass
    return imports


def _scan_data_section(payload: bytes) -> tuple[list[str], float | None]:
    """Inspect WASM Data section (ID 11) for embedded executable/archive magics or high packing ratio."""
    hits: list[str] = []
    for label, magic in _EMBEDDED_MAGICS:
        if magic in payload:
            hits.append(label)
    mz_pos = payload.find(b"MZ")
    if mz_pos != -1 and b"PE\x00\x00" in payload[mz_pos : mz_pos + 1024]:
        hits.append("pe")

    ratio: float | None = None
    if len(payload) >= 512:
        try:
            import config  # noqa: PLC0415
            import hashing  # noqa: PLC0415

            ratio = float(hashing.packing_ratio(payload))
            threshold = float(config.settings().packing.threshold)
            if ratio >= threshold:
                hits.append("high_packing_ratio")
        except Exception:
            ratio = None

    return sorted(set(hits)), ratio


def _inspect_code_section(payload: bytes) -> dict[str, int]:
    """Count function bodies and `call_indirect` (0x11) opcodes in WASM Code section (ID 10)."""
    end = len(payload)
    func_count = 0
    call_indirect_count = 0
    total_body_bytes = 0
    if end == 0:
        return {"func_count": 0, "call_indirect_count": 0, "total_body_bytes": 0}
    try:
        count, pos = _read_uleb128(payload, 0, end)
        for _ in range(min(count, _MAX_ENTRIES)):
            body_sz, pos = _read_uleb128(payload, pos, end)
            if pos + body_sz > end:
                break
            body = payload[pos : pos + body_sz]
            pos += body_sz
            func_count += 1
            total_body_bytes += body_sz
            # Skip local declarations count
            try:
                loc_cnt, bpos = _read_uleb128(body, 0, len(body))
                for _ in range(min(loc_cnt, 1024)):
                    _, bpos = _read_uleb128(body, bpos, len(body))
                    bpos += 1
                code_slice = body[bpos:]
            except ValueError:
                code_slice = body
            # Opcode 0x11 is call_indirect (followed by typeidx + tableidx)
            call_indirect_count += code_slice.count(b"\x11")
    except ValueError:
        pass
    return {
        "func_count": func_count,
        "call_indirect_count": call_indirect_count,
        "total_body_bytes": total_body_bytes,
    }


def analyze_wasm_bytes(data: bytes, *, artifact_name: str = "module.wasm") -> dict[str, Any]:
    """Parse WebAssembly binary bytes and return deterministic zero-weight findings."""
    started = time.perf_counter()
    basename = _safe_basename(artifact_name)
    if len(data) < 8 or data[:8] != _WASM_MAGIC_VERSION:
        raise ValueError("not a valid WebAssembly v1 binary module")

    bounded = data[:_MAX_WASM_BYTES]
    end = len(bounded)
    pos = 8
    sections: list[dict[str, Any]] = []
    imports: list[dict[str, str]] = []
    data_payloads: list[bytes] = []
    code_stats = {"func_count": 0, "call_indirect_count": 0, "total_body_bytes": 0}
    custom_names: list[str] = []

    sec_idx = 0
    while pos < end and sec_idx < _MAX_SECTIONS:
        sec_id = bounded[pos]
        pos += 1
        try:
            sec_size, pos = _read_uleb128(bounded, pos, end)
        except ValueError:
            break
        if pos + sec_size > end:
            break
        payload = bounded[pos : pos + sec_size]
        pos += sec_size
        sec_idx += 1

        sec_name = _SECTION_NAMES.get(sec_id, f"unknown_{sec_id}")
        sections.append({"id": sec_id, "name": sec_name, "size": sec_size})

        if sec_id == 0:
            try:
                cname, _ = _read_name(payload, 0, len(payload))
                if cname:
                    custom_names.append(cname)
            except ValueError:
                pass
        elif sec_id == 2:
            imports.extend(_parse_import_section(payload))
        elif sec_id == 10:
            code_stats = _inspect_code_section(payload)
        elif sec_id == 11:
            data_payloads.append(payload)

    findings: list[dict[str, Any]] = []

    # 1. WASI filesystem / network / env imports
    wasi_hits = sorted({
        f"{imp['module']}.{imp['name']}"
        for imp in imports
        if imp["module"] in _WASI_MODULES and imp["name"] in _WASI_SENSITIVE_IMPORTS
    })
    if wasi_hits:
        findings.append({
            "rule": "wasm.import.wasi_fs_or_net",
            "severity": "medium",
            "message": f"WebAssembly module imports {len(wasi_hits)} sensitive WASI capability(s)",
            "evidence": {"wasi_imports": wasi_hits[:16]},
        })

    # 2. Embedded binary payload or high packing ratio in Data section
    data_blob = b"".join(data_payloads)
    embedded_hits, packing_ratio = _scan_data_section(data_blob) if data_blob else ([], None)
    if embedded_hits:
        ev: dict[str, Any] = {"detected_payloads": embedded_hits, "data_section_bytes": len(data_blob)}
        if packing_ratio is not None:
            ev["packing_ratio"] = round(packing_ratio, 4)
        findings.append({
            "rule": "wasm.data.embedded_binary_payload",
            "severity": "high",
            "message": f"WebAssembly Data section embeds binary/packed payload ({', '.join(embedded_hits)})",
            "evidence": ev,
        })

    # 3. Crypto-miner / eval-bridge markers or extreme call_indirect density
    marker_hits = sorted({m.group(0).decode("ascii", errors="replace").lower() for m in _MINER_OR_BRIDGE_RE.finditer(bounded)})
    extreme_indirect = (
        code_stats["total_body_bytes"] >= 64
        and code_stats["call_indirect_count"] >= 16
        and code_stats["call_indirect_count"] * 4 >= code_stats["total_body_bytes"]
    )
    if marker_hits or extreme_indirect:
        ev_code: dict[str, Any] = {
            "func_count": code_stats["func_count"],
            "call_indirect_count": code_stats["call_indirect_count"],
        }
        if marker_hits:
            ev_code["markers"] = marker_hits[:12]
        if extreme_indirect:
            ev_code["extreme_call_indirect_density"] = True
        findings.append({
            "rule": "wasm.code.obfuscated_or_miner",
            "severity": "high",
            "message": "WebAssembly module exhibits crypto-miner/eval-bridge markers or extreme indirect-call obfuscation",
            "evidence": ev_code,
        })

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "artifact_name": basename,
        "byte_size": len(data),
        "section_count": len(sections),
        "sections": sections,
        "import_count": len(imports),
        "custom_sections": sorted(set(custom_names))[:16],
        "code_stats": code_stats,
        "findings": findings,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def analyze_wasm_file(path: str | Path) -> dict[str, Any]:
    """Read a `.wasm` file safely (bounded to `_MAX_WASM_BYTES`) and analyze it."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"WASM module not found: {target.name}")
    with target.open("rb") as fh:
        raw = fh.read(_MAX_WASM_BYTES)
    return analyze_wasm_bytes(raw, artifact_name=target.name)


def _encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _make_section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + _encode_uleb128(len(payload)) + payload


def _encode_name(s: str) -> bytes:
    b = s.encode("utf-8")
    return _encode_uleb128(len(b)) + b


def _self_check() -> dict[str, Any]:
    # 1. Synthetic malicious WASM: WASI path_open + sock_send, Data section with ELF magic, Custom section with stratum+tcp
    imp_payload = (
        _encode_uleb128(2)
        + _encode_name("wasi_snapshot_preview1") + _encode_name("path_open") + b"\x00" + _encode_uleb128(0)
        + _encode_name("wasi_snapshot_preview1") + _encode_name("sock_send") + b"\x00" + _encode_uleb128(0)
    )
    data_payload = _encode_uleb128(1) + b"\x00\x41\x00\x0b" + _encode_uleb128(16) + b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    custom_payload = _encode_name("miner_meta") + b"stratum+tcp://pool.invalid:3333"
    mal_wasm = (
        _WASM_MAGIC_VERSION
        + _make_section(2, imp_payload)
        + _make_section(11, data_payload)
        + _make_section(0, custom_payload)
    )
    mal_res = analyze_wasm_bytes(mal_wasm, artifact_name="suspicious.wasm")
    mal_rules = {f["rule"] for f in mal_res["findings"]}

    # 2. Synthetic clean minimal WASM (empty Type + Export section only)
    clean_wasm = _WASM_MAGIC_VERSION + _make_section(1, b"\x00") + _make_section(7, b"\x00")
    clean_res = analyze_wasm_bytes(clean_wasm, artifact_name="clean.wasm")

    ok = (
        mal_res["schema"] == SCHEMA_VERSION
        and {
            "wasm.import.wasi_fs_or_net",
            "wasm.data.embedded_binary_payload",
            "wasm.code.obfuscated_or_miner",
        } <= mal_rules
        and len(clean_res["findings"]) == 0
    )
    return {
        "schema": SCHEMA_VERSION,
        "pass": ok,
        "malicious_rules": sorted(mal_rules),
        "clean_findings": len(clean_res["findings"]),
        "elapsed_ms": mal_res["elapsed_ms"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pure Python zero-dep WebAssembly deep bytecode analyzer.")
    parser.add_argument("wasm_file", nargs="?", default=None, help="Path to .wasm binary module")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON")
    parser.add_argument("--self-check", action="store_true", help="Run built-in synthetic WASM self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        res = _self_check()
        print(json.dumps(res, indent=None if args.compact else 2))
        return 0 if res["pass"] else 1

    if not args.wasm_file:
        parser.error("wasm_file path is required unless --self-check is passed")

    res = analyze_wasm_file(args.wasm_file)
    print(json.dumps(res, indent=None if args.compact else 2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
