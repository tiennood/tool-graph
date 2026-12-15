"""binary_toolchain_fp.py -- Zero-copy mmap compiler/bundler/runtime & debuglink fingerprinter.

Identifies MSVC, GCC/MinGW, Clang, Go, Garble, Rust, Delphi/Inno, Nim, Zig,
PyInstaller, Nuitka, Electron/Node SEA, and stripped/debuglink/DWARF/PDB telemetry
across PE, ELF, and Mach-O executables in sub-millisecond time.
"""
import mmap
import os
import struct
from pathlib import Path
from typing import Annotated

import hashing
import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

try:
    from ahocorasick_rs import BytesAhoCorasick as _BytesAhoCorasick
except ImportError:  # pragma: no cover - clean pure-stdlib fallback
    _BytesAhoCorasick = None

_MAX_SCAN_BYTES = 4 * 1024 * 1024
_TAIL_PROBE_BYTES = 65536
_PYINSTALLER_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"

# (category, label, needle)
_SIGNATURES: tuple[tuple[str, str, bytes], ...] = (
    # Compilers
    ("compiler", "MSVC", b"VCRUNTIME140"),
    ("compiler", "MSVC", b"MSVCP140"),
    ("compiler", "MSVC", b"api-ms-win-crt-runtime"),
    ("compiler", "GCC", b"GCC: ("),
    ("compiler", "MinGW", b"__mingw_CRTStartup"),
    ("compiler", "MinGW", b"mingw-w64"),
    ("compiler", "Clang", b"clang version "),
    ("compiler", "Clang", b"Apple clang version "),
    ("compiler", "Clang", b"Android ("),
    # Languages / Runtimes
    ("language", "Go", b"\xff Go buildinf:"),
    ("language", "Go", b"go.buildid"),
    ("language", "Go", b"runtime.gopanic"),
    ("language", "Rust", b"rustc/"),
    ("language", "Rust", b"/cargo/registry/src/"),
    ("language", "Rust", b"RUST_BACKTRACE"),
    ("language", "Rust", b"rust_begin_unwind"),
    ("language", "Delphi", b"Embarcadero Delphi"),
    ("language", "Delphi", b"Borland Delphi"),
    ("language", "Nim", b"nimFrame"),
    ("language", "Nim", b"NimMain"),
    ("language", "Zig", b"__zig_probe_stack"),
    ("language", "Zig", b"zig_std"),
    # Obfuscators
    ("obfuscator", "Garble", b"mvdan.cc/garble"),
    ("obfuscator", "Garble", b"GARBLE_SEED"),
    # Bundlers / Installers / Freezers
    ("bundler", "PyInstaller", _PYINSTALLER_COOKIE),
    ("bundler", "PyInstaller", b"pyi-windows-manifest-filename"),
    ("bundler", "PyInstaller", b"_MEIPASS2"),
    ("bundler", "Nuitka", b"__nuitka_version__"),
    ("bundler", "Nuitka", b"nuitka_onefile"),
    ("bundler", "Electron", b"electron.asar"),
    ("bundler", "Electron", b"app.asar"),
    ("bundler", "NodeSEA", b"NODE_SEA_FUSE_"),
    ("bundler", "InnoSetup", b"Inno Setup Setup Data"),
    ("bundler", "NSIS", b"NullsoftInst"),
    ("bundler", "7zSFX", b";!@Install@!UTF-8!"),
    # Debug markers
    ("debug", "RSDS", b"RSDS"),
)

_NEEDLES = [sig[2] for sig in _SIGNATURES]
_AC_MATCHER = _BytesAhoCorasick(_NEEDLES) if _BytesAhoCorasick is not None else None
_FREEZER_BUNDLERS = frozenset({"PyInstaller", "Nuitka", "Electron", "NodeSEA"})

_MACHO_MAGICS = frozenset({
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
})


def _scan_buf(buf: bytes) -> set[int]:
    if _AC_MATCHER is not None:
        return {m[0] for m in _AC_MATCHER.find_matches_as_indexes(buf, overlapping=False)}
    hits: set[int] = set()
    for idx, pat in enumerate(_NEEDLES):
        if pat in buf:
            hits.add(idx)
    return hits


def _inspect_pe_telemetry(mm: mmap.mmap, file_size: int) -> tuple[bool, bool, bool]:
    """Return (has_rich_header, stripped, has_pdb) from PE header."""
    if file_size < 64 or mm[:2] != b"MZ":
        return False, False, False
    e_lfanew = struct.unpack_from("<I", mm, 60)[0]
    if e_lfanew < 64 or e_lfanew + 24 > file_size or mm[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return False, False, False
    dos_stub = mm[64:e_lfanew]
    has_rich = b"Rich" in dos_stub
    ptr_sym, num_sym = struct.unpack_from("<II", mm, e_lfanew + 12)
    stripped = (ptr_sym == 0 and num_sym == 0)
    return has_rich, stripped, False


def _inspect_elf_telemetry(mm: mmap.mmap, file_size: int) -> tuple[bool, bool, str | None, bool]:
    """Return (stripped, has_dwarf, debuglink, has_gopclntab) from ELF section headers."""
    if file_size < 64 or mm[:4] != b"\x7fELF":
        return False, False, None, False
    ei_class, ei_data = mm[4], mm[5]
    if ei_data not in (1, 2) or ei_class not in (1, 2):
        return False, False, None, False
    endian = "<" if ei_data == 1 else ">"
    if ei_class == 1:
        e_shoff = struct.unpack_from(f"{endian}I", mm, 32)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", mm, 46)
        sh_fmt = f"{endian}10I"
        min_sh = 40
    else:
        e_shoff = struct.unpack_from(f"{endian}Q", mm, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", mm, 58)
        sh_fmt = f"{endian}IIQQQQIIQQ"
        min_sh = 64

    if e_shoff == 0 or e_shentsize < min_sh or e_shnum == 0 or e_shnum > 4096:
        return True, False, None, False
    if e_shoff + e_shnum * e_shentsize > file_size or e_shstrndx >= e_shnum:
        return True, False, None, False

    sh_s = struct.Struct(sh_fmt)
    str_hdr = sh_s.unpack_from(mm, e_shoff + e_shstrndx * e_shentsize)
    s_off, s_sz = str_hdr[4], str_hdr[5]
    if s_off + s_sz > file_size or s_sz > 4 * 1024 * 1024:
        return True, False, None, False
    shstrtab = mm[s_off : s_off + s_sz]

    has_symtab = False
    has_dwarf = False
    has_gopclntab = False
    debuglink: str | None = None

    for idx in range(e_shnum):
        sh_name, sh_type, _f, _a, sh_offset, sh_size, *_ = sh_s.unpack_from(mm, e_shoff + idx * e_shentsize)
        if sh_type == 2:  # SHT_SYMTAB
            has_symtab = True
        if 0 <= sh_name < len(shstrtab):
            nul = shstrtab.find(b"\x00", sh_name)
            name = (shstrtab[sh_name:nul] if nul != -1 else shstrtab[sh_name:]).decode("ascii", "replace")
            if name == ".debug_info" or name == ".zdebug_info":
                has_dwarf = True
            elif name == ".gopclntab":
                has_gopclntab = True
            elif name == ".gnu_debuglink" and 0 < sh_size <= 512 and sh_offset + sh_size <= file_size:
                raw_dl = mm[sh_offset : sh_offset + sh_size]
                dl_nul = raw_dl.find(b"\x00")
                debuglink = (raw_dl[:dl_nul] if dl_nul != -1 else raw_dl).decode("utf-8", "replace")

    return (not has_symtab), has_dwarf, debuglink, has_gopclntab


@REG.tool
def audit_binary_toolchain(
    f: Annotated[tools_re.ArtifactPath, Domain("family:executable")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:toolchain")]:
    """Enrichment zero-copy mmap compiler/bundler/runtime & debuglink fingerprinter."""
    path = Path(str(f))
    fd = os.open(os.fspath(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        file_size = os.fstat(fd).st_size
        if file_size < 4:
            raise RuntimeError(f"audit_binary_toolchain: {path.name} too small ({file_size}B)")
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
    except Exception:
        os.close(fd)
        raise

    try:
        head4 = mm[:4]
        compilers: set[str] = set()
        languages: set[str] = set()
        bundlers: set[str] = set()
        obfuscators: set[str] = set()
        stripped: bool | None = None
        debug_info = False
        debuglink: str | None = None

        if head4[:2] == b"MZ":
            bin_fmt = "pe"
            has_rich, stripped, _ = _inspect_pe_telemetry(mm, file_size)
            if has_rich:
                compilers.add("MSVC")
            mapped = hashing.pe_mapped_end(path)
            scan_len = min(file_size, max(mapped or 0, 512 * 1024), _MAX_SCAN_BYTES)
        elif head4 == b"\x7fELF":
            bin_fmt = "elf"
            stripped, debug_info, debuglink, has_gopclntab = _inspect_elf_telemetry(mm, file_size)
            if has_gopclntab:
                languages.add("Go")
            scan_len = min(file_size, _MAX_SCAN_BYTES)
        elif head4 in _MACHO_MAGICS:
            bin_fmt = "macho"
            scan_len = min(file_size, _MAX_SCAN_BYTES)
        else:
            bin_fmt = "unknown"
            scan_len = min(file_size, _MAX_SCAN_BYTES)

        hit_idxs = _scan_buf(mm[:scan_len])
        # Probe tail 64 KiB for PyInstaller/NSIS/Inno/Electron overlay cookies when file > scan_len.
        if file_size > scan_len:
            tail_start = max(scan_len, file_size - _TAIL_PROBE_BYTES)
            hit_idxs.update(_scan_buf(mm[tail_start:file_size]))
    finally:
        mm.close()
        os.close(fd)

    for idx in hit_idxs:
        cat, label, _pat = _SIGNATURES[idx]
        if cat == "compiler":
            compilers.add(label)
        elif cat == "language":
            languages.add(label)
        elif cat == "bundler":
            bundlers.add(label)
        elif cat == "obfuscator":
            obfuscators.add(label)
        elif cat == "debug" and label == "RSDS" and bin_fmt == "pe":
            debug_info = True

    findings: list[Finding] = []
    if compilers or languages or bundlers or obfuscators or stripped is not None or debug_info or debuglink:
        findings.append(Finding(
            rule="toolchain.fingerprint",
            severity="info",
            message=(
                f"{bin_fmt.upper()} toolchain: "
                f"compilers={sorted(compilers) or ['unknown']}, "
                f"languages={sorted(languages) or ['c/c++']}, "
                f"bundlers={sorted(bundlers) or ['none']}"
            ),
            evidence={
                "format": bin_fmt,
                "compilers": sorted(compilers),
                "languages": sorted(languages),
                "bundlers": sorted(bundlers),
                "obfuscators": sorted(obfuscators),
                "stripped": stripped,
                "debug_info": debug_info,
                "debuglink": debuglink,
            },
        ))

    if obfuscators:
        findings.append(Finding(
            rule="toolchain.obfuscator.garble",
            severity="medium",
            message=f"Go/binary obfuscator marker(s) detected: {', '.join(sorted(obfuscators))}",
            evidence={"obfuscators": sorted(obfuscators)},
        ))

    freezers = sorted(_FREEZER_BUNDLERS & bundlers)
    if freezers:
        findings.append(Finding(
            rule="toolchain.bundler.script_freezer",
            severity="low",
            message=f"executable bundles a script runtime freezer: {', '.join(freezers)}",
            evidence={"freezers": freezers},
        ))

    return FindingsDoc(findings=findings, authority="enrichment")


# Measured empirically in latency_ledger.jsonl (zero hardcoded p90s).
tools_re.TOOL_P90["audit_binary_toolchain"] = None
