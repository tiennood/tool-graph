"""entropy_heatmap_simd.py -- vectorized 4 KiB sliding-window Shannon entropy & ISA-L profiler.

Profiles disjoint 4 KiB windows over bounded zero-copy mmap using vectorized
NumPy bincount Shannon entropy and Intel ISA-L (isal_stream.fast_compress)
compressibility confirmation. Uses zero magic weights: all cutoffs derive
strictly from config.settings().packing bands and exact 8-bit entropy bounds.
"""
import importlib
import math
import mmap
import os
import threading
from pathlib import Path
from typing import Annotated, Any

import config
import tools_re
from hashing import _pe_section_spans, pe_mapped_end
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

WINDOW_BYTES = 4096
MAX_MAPPED_WINDOWS = 32
MAX_OVERLAY_WINDOWS = 12
MAX_SCAN_BYTES = 64 * 1024 * 1024
_BITS_PER_BYTE = 8

_INIT_LOCK = threading.Lock()
_NP_MOD: Any = None
_ISAL_MOD: Any = None
_IMPORTS_TRIED = False


def _ensure_engines() -> tuple[Any, Any]:
    global _NP_MOD, _ISAL_MOD, _IMPORTS_TRIED
    if _IMPORTS_TRIED:
        return _NP_MOD, _ISAL_MOD
    with _INIT_LOCK:
        if _IMPORTS_TRIED:
            return _NP_MOD, _ISAL_MOD
        try:
            _NP_MOD = importlib.import_module("numpy")
        except ImportError:
            _NP_MOD = None
        try:
            _ISAL_MOD = importlib.import_module("isal_stream")
        except ImportError:
            _ISAL_MOD = None
        _IMPORTS_TRIED = True
    return _NP_MOD, _ISAL_MOD


def _compress_ratio(buf: bytes) -> float:
    if not buf:
        return 0.0
    _, isal_mod = _ensure_engines()
    if isal_mod is not None:
        return len(isal_mod.fast_compress(buf, level=3)) / len(buf)
    import zlib  # noqa: PLC0415

    return len(zlib.compress(buf, 6)) / len(buf)


def _window_offsets(region_start: int, region_end: int, max_windows: int) -> list[int]:
    span = region_end - region_start
    if span < WINDOW_BYTES:
        return [region_start] if span > 0 else []
    total_possible = span // WINDOW_BYTES
    if total_possible <= max_windows:
        return [region_start + i * WINDOW_BYTES for i in range(total_possible)]
    step = (span - WINDOW_BYTES) // (max_windows - 1)
    # Keep windows strictly disjoint (step >= WINDOW_BYTES since total_possible > max_windows).
    return [region_start + i * step for i in range(max_windows)]


def _shannon_batch_simd(windows: list[bytes]) -> list[float]:
    if not windows:
        return []
    np_mod, _ = _ensure_engines()
    # Fast vectorized C bincount path for uniform 4 KiB windows.
    if np_mod is not None and all(len(w) == WINDOW_BYTES for w in windows):
        w_count = len(windows)
        flat = np_mod.frombuffer(b"".join(windows), dtype=np_mod.uint8).reshape(w_count, WINDOW_BYTES)
        row_bases = (np_mod.arange(w_count, dtype=np_mod.int32) * 256)[:, None]
        binned = np_mod.bincount((flat.astype(np_mod.int32) + row_bases).ravel(), minlength=w_count * 256)
        counts = binned.reshape(w_count, 256)
        probs = counts / WINDOW_BYTES
        nz = probs > 0
        ent = np_mod.zeros_like(probs, dtype=np_mod.float64)
        ent[nz] = -probs[nz] * np_mod.log2(probs[nz])
        return ent.sum(axis=1).tolist()

    out: list[float] = []
    for buf in windows:
        n = len(buf)
        if n <= 0:
            out.append(0.0)
            continue
        counts = [0] * 256
        for b in buf:
            counts[b] += 1
        out.append(-sum((c / n) * math.log2(c / n) for c in counts if c))
    return out


def _profile_file_windows(path: Path) -> dict[str, Any]:
    file_size = path.stat().st_size
    if file_size <= 0:
        return {"file_size": 0, "mapped": [], "overlay": [], "mapped_end": None}

    spans = _pe_section_spans(path)
    mapped_end = max(ptr + sz for _name, ptr, sz in spans) if spans else pe_mapped_end(path)
    has_overlay = mapped_end is not None and mapped_end < file_size

    # Exclude .rsrc on PEs (legitimately holds compressed PNG/ICO icons) just like hashing.pe_section_packing_ratio.
    if spans:
        non_rsrc = [(ptr, sz) for name, ptr, sz in spans if name.lower() != ".rsrc" and sz > 0]
        chosen = non_rsrc or [(ptr, sz) for _name, ptr, sz in spans if sz > 0]
        all_sec_offs: list[int] = []
        for ptr, sz in chosen:
            sec_end = min(file_size, ptr + min(sz, MAX_SCAN_BYTES))
            all_sec_offs.extend(_window_offsets(ptr, sec_end, MAX_MAPPED_WINDOWS))
        if len(all_sec_offs) > MAX_MAPPED_WINDOWS:
            step = (len(all_sec_offs) - 1) / (MAX_MAPPED_WINDOWS - 1)
            mapped_offs = [all_sec_offs[int(i * step)] for i in range(MAX_MAPPED_WINDOWS)]
        else:
            mapped_offs = all_sec_offs
    else:
        mapped_cap = min(file_size, MAX_SCAN_BYTES)
        mapped_offs = _window_offsets(0, mapped_cap, MAX_MAPPED_WINDOWS)

    if has_overlay and mapped_end is not None:
        overlay_end = min(file_size, mapped_end + MAX_SCAN_BYTES)
        overlay_offs = _window_offsets(mapped_end, overlay_end, MAX_OVERLAY_WINDOWS)
    else:
        overlay_offs = []

    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        try:
            mapped_bufs = [bytes(mm[off : min(file_size, off + WINDOW_BYTES)]) for off in mapped_offs]
            overlay_bufs = [bytes(mm[off : min(file_size, off + WINDOW_BYTES)]) for off in overlay_offs]
        finally:
            mm.close()
    finally:
        os.close(fd)

    all_ent = _shannon_batch_simd(mapped_bufs + overlay_bufs)
    n_mapped = len(mapped_bufs)
    mapped_ent = all_ent[:n_mapped]
    overlay_ent = all_ent[n_mapped:]

    pack_cfg = config.settings().packing
    # Midpoint of [packed_min_ratio, 1.0] * 8 bits/byte (zero magic literals).
    high_ent_bits = _BITS_PER_BYTE * ((pack_cfg.packed_min_ratio + 1.0) / 2.0)

    mapped_rows: list[dict[str, Any]] = []
    for off, buf, ent in zip(mapped_offs, mapped_bufs, mapped_ent, strict=False):
        # Confirm compressibility via ISA-L only for high-entropy candidate windows.
        ratio = _compress_ratio(buf) if ent >= high_ent_bits else None
        mapped_rows.append({"offset": off, "entropy": ent, "ratio": ratio})

    overlay_rows: list[dict[str, Any]] = []
    for off, buf, ent in zip(overlay_offs, overlay_bufs, overlay_ent, strict=False):
        ratio = _compress_ratio(buf) if ent >= high_ent_bits else None
        overlay_rows.append({"offset": off, "entropy": ent, "ratio": ratio})

    return {
        "file_size": file_size,
        "mapped_end": mapped_end,
        "mapped": mapped_rows,
        "overlay": overlay_rows,
    }


def _findings_from_profile(prof: dict[str, Any]) -> list[Finding]:
    mapped = prof["mapped"]
    overlay = prof["overlay"]
    if not mapped:
        return []

    pack_cfg = config.settings().packing
    clean_max = pack_cfg.clean_max_ratio
    packed_min = pack_cfg.packed_min_ratio
    high_bits = _BITS_PER_BYTE * ((packed_min + 1.0) / 2.0)
    clean_bits = _BITS_PER_BYTE * clean_max
    band_gap_bits = high_bits - clean_bits

    incomp_mapped = [
        r for r in mapped
        if r["entropy"] >= high_bits and r["ratio"] is not None and r["ratio"] >= packed_min
    ]
    low_mapped = [r for r in mapped if r["entropy"] <= clean_bits]
    ent_vals = [r["entropy"] for r in mapped]
    min_h = min(ent_vals)
    max_h = max(ent_vals)

    findings: list[Finding] = []
    if incomp_mapped:
        # Uniformly packed across mapped image vs localized encrypted payload cave.
        is_uniform = len(incomp_mapped) * 2 >= len(mapped)
        if is_uniform:
            findings.append(
                Finding(
                    rule="entropy.packed_image",
                    severity="high",
                    message=f"{len(incomp_mapped)}/{len(mapped)} mapped 4 KiB windows are incompressible/packed",
                    evidence={
                        "incompressible_windows": len(incomp_mapped),
                        "total_windows": len(mapped),
                        "max_entropy": round(max_h, 3),
                        "sample_offsets": [hex(r["offset"]) for r in incomp_mapped[:6]],
                    },
                )
            )
        elif len(incomp_mapped) >= 2 and low_mapped:
            findings.append(
                Finding(
                    rule="entropy.encrypted_payload_cave",
                    severity="high",
                    message=f"detected {len(incomp_mapped)} localized incompressible 4 KiB payload cave(s) inside normal code",
                    evidence={
                        "cave_windows": len(incomp_mapped),
                        "total_windows": len(mapped),
                        "min_entropy": round(min_h, 3),
                        "max_entropy": round(max_h, 3),
                        "sample_offsets": [hex(r["offset"]) for r in incomp_mapped[:6]],
                    },
                )
            )
        elif (max_h - min_h) >= band_gap_bits:
            findings.append(
                Finding(
                    rule="entropy.code_data_anomaly",
                    severity="medium",
                    message=f"sharp entropy jump across mapped windows ({min_h:.2f}..{max_h:.2f} bits/byte)",
                    evidence={
                        "incompressible_windows": len(incomp_mapped),
                        "min_entropy": round(min_h, 3),
                        "max_entropy": round(max_h, 3),
                        "sample_offsets": [hex(r["offset"]) for r in incomp_mapped[:6]],
                    },
                )
            )

    if overlay:
        incomp_ov = [
            r for r in overlay
            if r["entropy"] >= high_bits and r["ratio"] is not None and r["ratio"] >= packed_min
        ]
        if incomp_ov:
            ov_bytes = prof["file_size"] - (prof["mapped_end"] or 0)
            findings.append(
                Finding(
                    rule="entropy.high_entropy_overlay",
                    severity="medium" if incomp_mapped else "info",
                    message=f"high-entropy incompressible PE tail overlay ({ov_bytes} bytes beyond mapped sections)",
                    evidence={
                        "overlay_bytes": ov_bytes,
                        "mapped_end": prof["mapped_end"],
                        "incompressible_windows": len(incomp_ov),
                        "total_overlay_windows": len(overlay),
                        "max_entropy": round(max(r["entropy"] for r in incomp_ov), 3),
                    },
                )
            )

    return findings


@REG.tool
def profile_entropy_windows(
    f: Annotated[tools_re.ArtifactPath, Domain("family:executable")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:entropy_profile")]:
    """Vectorized 4 KiB sliding-window Shannon entropy & ISA-L compressibility profiler."""
    path = Path(str(f))
    if not path.is_file():
        raise RuntimeError(f"profile_entropy_windows: expected regular file, got {path}")
    prof = _profile_file_windows(path)
    return FindingsDoc(findings=_findings_from_profile(prof), authority="enrichment")


tools_re.TOOL_P90["profile_entropy_windows"] = None
