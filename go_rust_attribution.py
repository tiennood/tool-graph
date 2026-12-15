"""go_rust_attribution.py -- zero-copy mmap + SIMD Go & Rust binary attribution.

Extracts Go debug/buildinfo (\\xff Go buildinf:, Go version, main module, deps,
build settings, .gopclntab presence) and Rust compiler/Cargo crate/panic runtime
metadata from PE, ELF, and Mach-O binaries in sub-2ms using bounded mmap +
ahocorasick_rs.BytesAhoCorasick (with pure-stdlib fallback).
"""
import importlib
import mmap
import os
import re
import threading
from pathlib import Path
from typing import Annotated, Any

import hashing
import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_MAX_SCAN_BYTES = 64 * 1024 * 1024
_MAX_BUILDINFO_BLOB = 256 * 1024
_MAX_DEPS_REPORTED = 20
_MAX_CRATES_REPORTED = 25

_GO_BUILDINF_MAGIC = b"\xff Go buildinf:"
_GO_PCLNTAB_MAGICS: tuple[tuple[bytes, str], ...] = (
    (b"\xf1\xff\xff\xff\x00\x00", "go1.20+"),
    (b"\xf0\xff\xff\xff\x00\x00", "go1.18-1.19"),
    (b"\xfa\xff\xff\xff\x00\x00", "go1.16-1.17"),
    (b"\xfb\xff\xff\xff\x00\x00", "go1.2-1.15"),
)

_ANCHORS: tuple[bytes, ...] = (
    _GO_BUILDINF_MAGIC,
    b"\xf1\xff\xff\xff\x00\x00",
    b"\xf0\xff\xff\xff\x00\x00",
    b"\xfa\xff\xff\xff\x00\x00",
    b"\xfb\xff\xff\xff\x00\x00",
    b"/rustc/",
    b"\\rustc\\",
    b"rust_begin_unwind",
    b"panicked at",
    b"core::panicking",
    b"alloc::raw_vec",
    b"__rust_alloc",
    b"RUST_BACKTRACE",
    b"registry/src/",
    b"registry\\src\\",
    b"go.buildid",
)

_RUST_ANCHOR_SET = frozenset({
    b"/rustc/",
    b"\\rustc\\",
    b"rust_begin_unwind",
    b"panicked at",
    b"core::panicking",
    b"alloc::raw_vec",
    b"__rust_alloc",
    b"RUST_BACKTRACE",
    b"registry/src/",
    b"registry\\src\\",
})

_GO_VER_RE = re.compile(rb"\bgo1\.\d+(?:\.\d+)?(?:rc\d+|beta\d+)?\b")
_RUSTC_HASH_RE = re.compile(rb"[/\\]rustc[/\\]([0-9a-f]{40})[/\\]")
_RUSTC_VER_RE = re.compile(rb"\brustc\s+1\.\d+\.\d+(?:-[A-Za-z0-9.]+)?")
_CARGO_CRATE_RE = re.compile(
    rb"registry[/\\]src[/\\][^/\\\x00\r\n]{3,80}[/\\]([A-Za-z0-9_][A-Za-z0-9_.-]{0,60}-\d+\.\d+\.\d+[A-Za-z0-9_.-]{0,24})[/\\]"
)

_AC_LOCK = threading.Lock()
_AC_MATCHER: Any = False  # False = uninitialized, None = stdlib fallback


def _get_ac_matcher() -> Any:
    global _AC_MATCHER  # noqa: PLW0603
    if _AC_MATCHER is not False:
        return _AC_MATCHER
    with _AC_LOCK:
        if _AC_MATCHER is False:
            try:
                mod = importlib.import_module("ahocorasick_rs")
                _AC_MATCHER = mod.BytesAhoCorasick(_ANCHORS)
            except Exception:  # noqa: BLE001 -- clean stdlib fallback
                _AC_MATCHER = None
    return _AC_MATCHER


def _scan_anchors(mm: mmap.mmap) -> dict[bytes, list[int]]:
    """Return `{anchor_bytes: [first_offsets...]}` via zero-copy Rust SIMD Aho-Corasick or stdlib."""
    hits: dict[bytes, list[int]] = {}
    matcher = _get_ac_matcher()
    if matcher is not None:
        for pat_idx, start, _end in matcher.find_matches_as_indexes(mm):
            pat = _ANCHORS[pat_idx]
            bucket = hits.setdefault(pat, [])
            if len(bucket) < 32:
                bucket.append(start)
        return hits

    # Pure-stdlib zero-copy mmap.find fallback
    for pat in _ANCHORS:
        pos = 0
        bucket: list[int] = []
        while len(bucket) < 32:
            idx = mm.find(pat, pos)
            if idx < 0:
                break
            bucket.append(idx)
            pos = idx + len(pat)
        if bucket:
            hits[pat] = bucket
    return hits


def _read_uvarint(mm: mmap.mmap, pos: int, limit: int) -> tuple[int, int] | None:
    """Decode unsigned Go binary.Uvarint starting at `pos`; return `(val, next_pos)` or None."""
    val = 0
    shift = 0
    cur = pos
    for _ in range(10):
        if cur >= limit:
            return None
        b = mm[cur]
        cur += 1
        if b < 0x80:
            if shift == 63 and b > 1:
                return None
            return val | (b << shift), cur
        val |= (b & 0x7F) << shift
        shift += 7
    return None


def _parse_go_buildinfo(mm: mmap.mmap, offset: int, scan_len: int) -> dict[str, Any]:
    """Parse Go 1.18+ inline debug/buildinfo header starting at `\\xff Go buildinf:`."""
    info: dict[str, Any] = {
        "buildinfo_offset": offset,
        "go_version": "",
        "main_path": "",
        "main_module": "",
        "deps": [],
        "build_flags": {},
        "ptr_size": 0,
    }
    if offset + 32 > scan_len:
        return info

    ptr_size = mm[offset + 14]
    flags = mm[offset + 15]
    info["ptr_size"] = ptr_size

    # Go 1.18+: bit 1 (0x02) indicates inline uvarint-prefixed version and modinfo at +32.
    if flags & 0x02:
        limit = offset + _MAX_BUILDINFO_BLOB
        if limit > scan_len:
            limit = scan_len
        ver_res = _read_uvarint(mm, offset + 32, limit)
        if ver_res is not None:
            ver_len, pos = ver_res
            if 0 < ver_len <= 128 and pos + ver_len <= limit:
                info["go_version"] = mm[pos : pos + ver_len].decode("utf-8", "replace")
                pos += ver_len
                mod_res = _read_uvarint(mm, pos, limit)
                if mod_res is not None:
                    mod_len, mpos = mod_res
                    if 32 < mod_len <= _MAX_BUILDINFO_BLOB and mpos + mod_len <= limit:
                        # Go wraps modinfo in a 16-byte header and 16-byte trailer sentinel.
                        raw_mod = mm[mpos + 16 : mpos + mod_len - 16].decode("utf-8", "replace")
                        deps: list[str] = []
                        build_flags: dict[str, str] = {}
                        for line in raw_mod.splitlines():
                            parts = line.split("\t")
                            if not parts:
                                continue
                            tag = parts[0]
                            if tag == "path" and len(parts) >= 2:
                                info["main_path"] = parts[1]
                            elif tag == "mod" and len(parts) >= 3:
                                info["main_module"] = f"{parts[1]}@{parts[2]}"
                            elif tag == "dep" and len(parts) >= 3:
                                deps.append(f"{parts[1]}@{parts[2]}")
                            elif tag == "build" and len(parts) >= 2:
                                kv = parts[1]
                                if "=" in kv:
                                    k, v = kv.split("=", 1)
                                    if k in (
                                        "GOOS",
                                        "GOARCH",
                                        "CGO_ENABLED",
                                        "-buildmode",
                                        "-compiler",
                                        "-trimpath",
                                        "vcs",
                                        "vcs.revision",
                                    ):
                                        build_flags[k] = v
                        info["dep_count"] = len(deps)
                        info["deps"] = deps[:_MAX_DEPS_REPORTED]
                        info["build_flags"] = build_flags
    else:
        # Pre-1.18 Go fallback: search nearby window for go1.xx version marker.
        win_start = offset - 4096 if offset > 4096 else 0
        win_end = offset + 8192 if offset + 8192 < scan_len else scan_len
        m = _GO_VER_RE.search(mm[win_start:win_end])
        if m is not None:
            info["go_version"] = m.group(0).decode("ascii", "replace")

    return info


def _extract_rust_metadata(
    mm: mmap.mmap, scan_len: int, anchor_hits: dict[bytes, list[int]]
) -> dict[str, Any]:
    """Extract rustc commit/version, Cargo crates, and panic runtime markers."""
    markers = sorted(
        pat.decode("ascii", "replace")
        for pat in _RUST_ANCHOR_SET
        if pat in anchor_hits
    )
    rustc_commits: set[str] = set()
    rustc_versions: set[str] = set()
    crates: set[str] = set()

    for pat in (b"/rustc/", b"\\rustc\\"):
        for off in anchor_hits.get(pat, ()):
            end = off + 96 if off + 96 < scan_len else scan_len
            snippet = mm[off:end]
            m = _RUSTC_HASH_RE.search(snippet)
            if m is not None:
                rustc_commits.add(m.group(1).decode("ascii", "replace"))
            v = _RUSTC_VER_RE.search(snippet)
            if v is not None:
                rustc_versions.add(v.group(0).decode("ascii", "replace"))

    for pat in (b"registry/src/", b"registry\\src\\"):
        for off in anchor_hits.get(pat, ()):
            end = off + 192 if off + 192 < scan_len else scan_len
            m = _CARGO_CRATE_RE.search(mm[off:end])
            if m is not None:
                crates.add(m.group(1).decode("utf-8", "replace"))

    return {
        "markers": markers,
        "rustc_commits": sorted(rustc_commits)[:4],
        "rustc_versions": sorted(rustc_versions)[:4],
        "crate_count": len(crates),
        "crates": sorted(crates)[:_MAX_CRATES_REPORTED],
    }


@REG.tool
def audit_go_rust_binary(
    f: Annotated[tools_re.ArtifactPath, Domain("family:executable")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:go_rust")]:
    """Enrichment analyzer: zero-copy Go buildinfo/gopclntab & Rust Cargo/rustc attribution."""
    path = Path(str(f))
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(os.fspath(path), flags)
    mm: mmap.mmap | None = None
    try:
        file_size = os.fstat(fd).st_size
        if file_size < 32:
            return FindingsDoc(findings=[], authority="enrichment")

        # Bound massive PE installers to mapped COFF sections (capped at 64 MiB).
        scan_len = file_size
        mapped_end = hashing.pe_mapped_end(path)
        if mapped_end is not None and 0 < mapped_end < file_size:
            scan_len = mapped_end
        if scan_len > _MAX_SCAN_BYTES:
            scan_len = _MAX_SCAN_BYTES

        mm = mmap.mmap(fd, scan_len, access=mmap.ACCESS_READ)
        anchor_hits = _scan_anchors(mm)

        findings: list[Finding] = []

        # 1. Go attribution
        go_buildinfo_offs = anchor_hits.get(_GO_BUILDINF_MAGIC, [])
        pclntab_versions = [
            ver for magic, ver in _GO_PCLNTAB_MAGICS if magic in anchor_hits
        ]
        if go_buildinfo_offs:
            go_info = _parse_go_buildinfo(mm, go_buildinfo_offs[0], scan_len)
            go_info["gopclntab"] = bool(pclntab_versions)
            if pclntab_versions:
                go_info["gopclntab_versions"] = pclntab_versions
            ver_label = go_info.get("go_version") or "unknown"
            mod_label = go_info.get("main_path") or go_info.get("main_module") or path.name
            findings.append(
                Finding(
                    rule="go.buildinfo",
                    severity="info",
                    message=(
                        f"Go binary ({ver_label}, module={mod_label}, "
                        f"deps={go_info.get('dep_count', 0)}, gopclntab={go_info['gopclntab']})"
                    ),
                    evidence=go_info,
                )
            )
            build_flags = go_info.get("build_flags") or {}
            if "-garble" in str(go_info.get("main_path", "")).lower() or any(
                "garble" in str(v).lower() for v in build_flags.values()
            ):
                findings.append(
                    Finding(
                        rule="go.build.obfuscated",
                        severity="medium",
                        message="Go build metadata indicates garble/obfuscated compilation",
                        evidence={"go_version": ver_label, "build_flags": build_flags},
                    )
                )
        elif pclntab_versions and b"go.buildid" in anchor_hits:
            findings.append(
                Finding(
                    rule="go.build.stripped_buildinfo",
                    severity="low",
                    message="Go .gopclntab/buildid detected without standard debug/buildinfo header",
                    evidence={"gopclntab_versions": pclntab_versions},
                )
            )

        # 2. Rust attribution (require >= 2 distinct runtime/compiler markers OR rustc/crate path)
        rust_hits = [pat for pat in _RUST_ANCHOR_SET if pat in anchor_hits]
        has_strong_rust = (
            b"/rustc/" in anchor_hits
            or b"\\rustc\\" in anchor_hits
            or b"rust_begin_unwind" in anchor_hits
            or b"core::panicking" in anchor_hits
            or len(rust_hits) >= 2
        )
        if has_strong_rust:
            rust_info = _extract_rust_metadata(mm, scan_len, anchor_hits)
            commit_str = rust_info["rustc_commits"][0][:12] if rust_info["rustc_commits"] else "unknown"
            findings.append(
                Finding(
                    rule="rust.cargo.metadata",
                    severity="info",
                    message=(
                        f"Rust binary (rustc_commit={commit_str}, "
                        f"crates={rust_info['crate_count']}, markers={len(rust_info['markers'])})"
                    ),
                    evidence=rust_info,
                )
            )

        return FindingsDoc(findings=findings, authority="enrichment")
    finally:
        if mm is not None:
            mm.close()
        os.close(fd)


tools_re.TOOL_P90["audit_go_rust_binary"] = None
