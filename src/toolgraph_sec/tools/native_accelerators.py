"""native_accelerators.py -- native C++/Rust/SIMD tool nodes & multi-pattern helpers.

Registers pre-built native engines when installed on the machine:
  * C++ LIEF 1.0 (`lief_pe_imports`, `lief_elf_sections`, `lief_macho_sections`,
    `lief_security_audit`) -- zero-overlay mapped-PE slicing + Authenticode/TLS/NX
  * Rust yara-x (`yarax_scan`) -- VirusTotal Rust + daachorse SIMD Aho-Corasick YARA
  * C MuPDF (`pymupdf_fast_text`) -- PyMuPDF native C PDF text extractor
  * Rust ahocorasick-rs (`fast_multi_pattern_hits`, `filter_candidate_strings`) --
    BurntSushi SIMD Aho-Corasick single-pass O(N) multi-pattern matcher

All TOOL_P90 entries initialize to None and are populated strictly from empirical
measurements in latency_ledger.jsonl (zero hardcoded p90s, zero magic weights).
"""
import hashlib
import importlib
import importlib.util
import io
import logging
import tempfile
import threading
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Annotated, Any

import config
import hashing
import tools_re
from models import (
    Finding,
    FindingsDoc,
    ImportsDoc,
    SectionEntry,
    SectionsDoc,
    SignaturesDoc,
)
from typed_graph import REG, Domain, NonEmpty

_HAS_LIEF = importlib.util.find_spec("lief") is not None
_HAS_YARAX = importlib.util.find_spec("yara_x") is not None
_HAS_PYMUPDF = importlib.util.find_spec("pymupdf") is not None
_HAS_AHOCORASICK = importlib.util.find_spec("ahocorasick_rs") is not None
_LOG = logging.getLogger(__name__)

_LAZY_LOCK = threading.Lock()
_LAZY_MODS: dict[str, Any] = {}

_YARAX_LOCK = threading.Lock()
_YARAX_MOD: Any = None
_YARAX_COMPILED: dict[str, Any] = {}

# ponytail: MuPDF C fz_context in pymupdf is not thread-safe across concurrent
# Python threads; _MUPDF_LOCK serializes native PDF text extraction (ceiling:
# multi-PDF batch concurrency; upgrade path: process pool for PDF-heavy batches).
_MUPDF_LOCK = threading.Lock()
_MUPDF_MOD: Any = None

_AC_LOCK = threading.Lock()
_AC_MOD: Any = None
_AC_CACHE: dict[tuple[tuple[str, ...], bool], Any] = {}

_YARA_SETTINGS = config.settings().yara
from ..core._paths import TOOLGRAPH_ROOT

_YARA_RULES_DIR = TOOLGRAPH_ROOT / _YARA_SETTINGS.rules_dir
_YARA_CACHE_DIR = Path(tempfile.gettempdir()) / "rg_cache"
_YARA_SUFFIXES = (".yar", ".yara")
_SEVERITIES = frozenset({"info", "low", "medium", "high"})
_MACHO_MAGICS = frozenset({
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
})
_MACHO_ZEROFILL = frozenset({0x1, 0xC, 0x12})


def _lazy_import(name: str) -> Any:
    if name in _LAZY_MODS:
        return _LAZY_MODS[name]
    with _LAZY_LOCK:
        if name not in _LAZY_MODS:
            try:
                _LAZY_MODS[name] = importlib.import_module(name)
            except ImportError:
                _LAZY_MODS[name] = None
    return _LAZY_MODS[name]


def get_lief() -> Any:
    """Return the cached `lief` module (with C++ logging disabled) or None."""
    if "lief" in _LAZY_MODS:
        return _LAZY_MODS["lief"]
    with _LAZY_LOCK:
        if "lief" not in _LAZY_MODS:
            try:
                mod = importlib.import_module("lief")
                if hasattr(mod, "logging") and hasattr(mod.logging, "disable"):
                    mod.logging.disable()
                _LAZY_MODS["lief"] = mod
            except ImportError:
                _LAZY_MODS["lief"] = None
    return _LAZY_MODS["lief"]


def get_capstone() -> Any:
    """Return the cached `capstone` module or None."""
    return _lazy_import("capstone")


def get_z3() -> Any:
    """Return the cached `z3` module or None."""
    return _lazy_import("z3")


_get_lief = get_lief


def _get_yarax() -> Any:
    global _YARAX_MOD
    if _YARAX_MOD is None:
        with _YARAX_LOCK:
            if _YARAX_MOD is None:
                _YARAX_MOD = importlib.import_module("yara_x")
    return _YARAX_MOD


def _get_pymupdf() -> Any:
    """Caller must hold _MUPDF_LOCK."""
    global _MUPDF_MOD
    if _MUPDF_MOD is None:
        _MUPDF_MOD = importlib.import_module("pymupdf")
    return _MUPDF_MOD


def _get_ahocorasick_mod() -> Any:
    global _AC_MOD
    if _AC_MOD is None:
        with _AC_LOCK:
            if _AC_MOD is None:
                _AC_MOD = importlib.import_module("ahocorasick_rs")
    return _AC_MOD


def _yara_rule_files(rules_dir: Path | None = None) -> list[Path]:
    target = rules_dir if rules_dir is not None else _YARA_RULES_DIR
    if not target.is_dir():
        return []
    return sorted(p for p in target.rglob("*") if p.suffix in _YARA_SUFFIXES and p.is_file())


def _yara_fingerprint(files: list[Path], base_dir: Path) -> str:
    digest = hashlib.sha256()
    for path in files:
        stat = path.stat()
        digest.update(f"{path.relative_to(base_dir)}|{stat.st_size}|{stat.st_mtime_ns}\n".encode())
    return digest.hexdigest()[:16]


def _compiled_yarax_rules(rules_dir: Path | None = None) -> Any:
    base = rules_dir if rules_dir is not None else _YARA_RULES_DIR
    files = _yara_rule_files(base)
    if not files:
        raise RuntimeError(f"yarax_scan: no YARA rules in {base}")
    fp = _yara_fingerprint(files, base)
    cached_mem = _YARAX_COMPILED.get(fp)
    if cached_mem is not None:
        return cached_mem

    yx = _get_yarax()
    with _YARAX_LOCK:
        cached_mem = _YARAX_COMPILED.get(fp)
        if cached_mem is not None:
            return cached_mem
        disk_blob = _YARA_CACHE_DIR / f"yarax_{fp}.bin"
        if disk_blob.is_file():
            try:
                with disk_blob.open("rb") as fh:
                    rules = yx.Rules.deserialize_from(fh)
                _YARAX_COMPILED[fp] = rules
                return rules
            except (OSError, ValueError, RuntimeError, TypeError) as exc:  # version mismatch: recompile cleanly
                _LOG.debug("yarax cache deserialize failed (%s), recompiling: %s", disk_blob.name, exc)

        compiler = yx.Compiler()
        for path in files:
            ns = str(path.relative_to(base)).replace("\\", "/")
            compiler.new_namespace(ns)
            compiler.add_source(path.read_text(encoding="utf-8"), origin=ns)
        rules = compiler.build()
        try:
            _YARA_CACHE_DIR.mkdir(parents=True, exist_ok=True)
            buf = io.BytesIO()
            rules.serialize_into(buf)
            tmp = disk_blob.with_suffix(".bin.tmp")
            tmp.write_bytes(buf.getvalue())
            tmp.replace(disk_blob)
        except (OSError, ValueError, RuntimeError, TypeError) as exc:
            _LOG.debug("yarax cache write failed (%s): %s", disk_blob.name, exc)
        if len(_YARAX_COMPILED) >= 8:
            _YARAX_COMPILED.clear()
        _YARAX_COMPILED[fp] = rules
        return rules


def _parse_pe_fast(lief_mod: Any, path: Path, *, with_signature: bool = False) -> Any:
    size = path.stat().st_size
    cfg = lief_mod.PE.ParserConfig()
    cfg.parse_imports = not with_signature
    cfg.parse_exports = False
    cfg.parse_reloc = False
    cfg.parse_rsrc = False
    cfg.parse_signature = with_signature
    cfg.parse_exceptions = False
    if hasattr(cfg, "parse_arm64x_binary"):
        cfg.parse_arm64x_binary = False

    if not with_signature:
        mapped_end = hashing.pe_mapped_end(path)
        if mapped_end is not None and 0 < mapped_end < size:
            with path.open("rb") as fh:
                raw = fh.read(mapped_end)
            pe = lief_mod.PE.parse(raw, cfg)
            if pe is not None:
                return pe
    return lief_mod.PE.parse(str(path), cfg)


# --------------------------------------------------------------------------- #
# BurntSushi Rust SIMD Aho-Corasick multi-pattern helpers
# --------------------------------------------------------------------------- #


def _get_automaton(patterns: tuple[str, ...], case_insensitive: bool) -> Any:
    key = (patterns, case_insensitive)
    ac = _AC_CACHE.get(key)
    if ac is not None:
        return ac
    mod = _get_ahocorasick_mod()
    norm_patterns = [p.lower() if case_insensitive else p for p in patterns]
    built = mod.AhoCorasick(norm_patterns, matchkind=mod.MatchKind.LeftmostLongest)
    with _AC_LOCK:
        if len(_AC_CACHE) >= 32:
            _AC_CACHE.clear()
        _AC_CACHE[key] = built
    return built


_AC_CHUNK = 256


def fast_multi_pattern_hits(
    texts: Iterable[str],
    patterns: Sequence[str],
    *,
    case_insensitive: bool = True,
) -> set[str]:
    """Single-pass O(N) Rust SIMD Aho-Corasick multi-pattern match across `texts`.

    Uses block-batched `\x00`-separated SIMD prefiltering to eliminate per-string
    FFI overhead across 50k+ string tables while verifying exact per-string hits
    (Unicode-casefold-length safe). Falls back cleanly to stdlib if unavailable.
    """
    clean_patterns = tuple(dict.fromkeys(p for p in patterns if p))
    if not clean_patterns:
        return set()
    items = [t for t in texts if t]
    if not items:
        return set()
    hits: set[str] = set()
    if _HAS_AHOCORASICK:
        try:
            ac = _get_automaton(clean_patterns, case_insensitive)
            use_block = all("\x00" not in p for p in clean_patterns)
            for base in range(0, len(items), _AC_CHUNK):
                block = items[base : base + _AC_CHUNK]
                if use_block and len(block) > 4:
                    joined = "\x00".join(block)
                    if not ac.find_matches_as_indexes(joined.lower() if case_insensitive else joined):
                        continue
                for text in block:
                    hay = text.lower() if case_insensitive else text
                    matches = ac.find_matches_as_indexes(hay)
                    if not matches:
                        continue
                    if not case_insensitive or len(hay) == len(text):
                        for _pat_idx, start, end in matches:
                            hits.add(text[start:end])
                    else:
                        for pat_idx, start, end in matches:
                            hits.add(hay[start:end] or clean_patterns[pat_idx])
            return hits
        except ImportError:
            pass

    lowered = tuple(p.lower() for p in clean_patterns) if case_insensitive else clean_patterns
    for text in items:
        hay = text.lower() if case_insensitive else text
        for pat in lowered:
            idx = hay.find(pat)
            while idx >= 0:
                hits.add(text[idx : idx + len(pat)] if len(hay) == len(text) else pat)
                idx = hay.find(pat, idx + len(pat))
    return hits


def filter_candidate_strings(
    texts: Iterable[str],
    patterns: Sequence[str],
    *,
    case_insensitive: bool = True,
) -> list[str]:
    """Return only strings from `texts` matching >=1 literal anchor in `patterns`."""
    clean_patterns = tuple(dict.fromkeys(p for p in patterns if p))
    if not clean_patterns:
        return []
    items = [t for t in texts if t]
    if not items:
        return []
    matched: list[str] = []
    if _HAS_AHOCORASICK:
        try:
            ac = _get_automaton(clean_patterns, case_insensitive)
            use_block = all("\x00" not in p for p in clean_patterns)
            for base in range(0, len(items), _AC_CHUNK):
                block = items[base : base + _AC_CHUNK]
                if use_block and len(block) > 4:
                    joined = "\x00".join(block)
                    if not ac.find_matches_as_indexes(joined.lower() if case_insensitive else joined):
                        continue
                for text in block:
                    hay = text.lower() if case_insensitive else text
                    if ac.find_matches_as_indexes(hay):
                        matched.append(text)
            return matched
        except ImportError:
            pass

    lowered = tuple(p.lower() for p in clean_patterns) if case_insensitive else clean_patterns
    for text in items:
        hay = text.lower() if case_insensitive else text
        if any(pat in hay for pat in lowered):
            matched.append(text)
    return matched


# --------------------------------------------------------------------------- #
# C++ LIEF registered graph nodes
# --------------------------------------------------------------------------- #

if _HAS_LIEF:

    @REG.tool
    def lief_pe_imports(
        f: Annotated[tools_re.ArtifactPath, Domain("pe")],
    ) -> Annotated[ImportsDoc, NonEmpty(), Domain("pe:imports")]:
        """Native C++ LIEF PE32/PE32+ import parser with mapped-image overlay slicing."""
        path = Path(str(f))
        if not path.is_file():
            raise RuntimeError(f"lief_pe_imports: file not found: {f}")
        lief_mod = _get_lief()
        pe = _parse_pe_fast(lief_mod, path, with_signature=False)
        if pe is None:
            raise RuntimeError(f"lief_pe_imports: failed to parse PE {path.name}")
        dumped: dict[str, list[str]] = {}
        for lib in pe.imports:
            if any(entry.is_ordinal for entry in lib.entries):
                try:
                    lib = lief_mod.PE.resolve_ordinals(lib)
                except (RuntimeError, ValueError, TypeError, AttributeError, LookupError) as exc:
                    _LOG.debug("lief PE.resolve_ordinals skipped for %s: %s", lib.name, exc)
            dll = str(lib.name or "?")
            bucket = dumped.setdefault(dll, [])
            for entry in lib.entries:
                if entry.name:
                    bucket.append(str(entry.name))
                else:
                    bucket.append(f"#{entry.ordinal}")
        return ImportsDoc.from_dll_map(dumped)

    @REG.tool
    def lief_elf_sections(
        f: Annotated[tools_re.ArtifactPath, Domain("elf")],
    ) -> Annotated[SectionsDoc, NonEmpty(), Domain("elf:sections")]:
        """Native C++ LIEF ELF32/ELF64 section header parser (skips symbol/reloc tables)."""
        path = Path(str(f))
        if not path.is_file():
            raise RuntimeError(f"lief_elf_sections: file not found: {f}")
        lief_mod = _get_lief()
        ecfg = lief_mod.ELF.ParserConfig()
        ecfg.parse_dyn_symbols = False
        ecfg.parse_symtab_symbols = False
        ecfg.parse_relocations = False
        ecfg.parse_symbol_versions = False
        ecfg.parse_notes = False
        ecfg.parse_overlay = False
        elf = lief_mod.ELF.parse(str(path), ecfg)
        if elf is None:
            raise RuntimeError(f"lief_elf_sections: failed to parse ELF {path.name}")
        nobits = lief_mod.ELF.Section.TYPE.NOBITS
        sections: list[SectionEntry] = []
        for sec in elf.sections:
            flags = int(sec.flags)
            sec_size = int(sec.size)
            is_nobits = sec.type == nobits
            sections.append(
                SectionEntry(
                    name=str(sec.name or ""),
                    size=0 if is_nobits else sec_size,
                    vsize=sec_size,
                    paddr=0 if is_nobits else int(sec.offset),
                    vaddr=int(sec.virtual_address),
                    perm="r" + ("w" if flags & 0x1 else "") + ("x" if flags & 0x4 else ""),
                )
            )
        return SectionsDoc(sections=sections)

    @REG.tool
    def lief_macho_sections(
        f: Annotated[tools_re.ArtifactPath, Domain("macho")],
    ) -> Annotated[SectionsDoc, NonEmpty(), Domain("macho:sections")]:
        """Native C++ LIEF Mach-O 32/64/FAT section parser using ParserConfig.quick."""
        path = Path(str(f))
        if not path.is_file():
            raise RuntimeError(f"lief_macho_sections: file not found: {f}")
        lief_mod = _get_lief()
        fat = lief_mod.MachO.parse(str(path), config=lief_mod.MachO.ParserConfig.quick)
        binary = fat.at(0) if (fat is not None and hasattr(fat, "at")) else fat
        if binary is None:
            raise RuntimeError(f"lief_macho_sections: failed to parse Mach-O {path.name}")
        sections: list[SectionEntry] = []
        fallback_segments: list[SectionEntry] = []
        for seg in binary.segments:
            prot = int(seg.init_protection)
            perm = ("r" if prot & 1 else "") + ("w" if prot & 2 else "") + ("x" if prot & 4 else "")
            seg_name = str(seg.name or "")
            seg_secs = list(seg.sections)
            if not seg_secs:
                entry = SectionEntry(
                    name=seg_name,
                    size=int(seg.file_size),
                    vsize=int(seg.virtual_size),
                    paddr=int(seg.file_offset),
                    vaddr=int(seg.virtual_address),
                    perm=perm,
                )
                if "UPX" in seg_name.upper() or (prot & 6) == 6:
                    sections.append(entry)
                elif seg_name != "__PAGEZERO" and (seg.virtual_size > 0 or seg.file_size > 0):
                    fallback_segments.append(entry)
                continue
            for sec in seg_secs:
                sec_name = str(sec.name or "")
                full_name = f"{seg_name}.{sec_name}" if (seg_name and sec_name) else (sec_name or seg_name)
                sec_type = int(getattr(sec, "type", 0))
                is_zf = (sec_type & 0xFF) in _MACHO_ZEROFILL
                sec_size = int(sec.size)
                sections.append(
                    SectionEntry(
                        name=full_name,
                        size=0 if is_zf else sec_size,
                        vsize=sec_size,
                        paddr=0 if is_zf else int(sec.offset),
                        vaddr=int(sec.virtual_address),
                        perm=perm,
                    )
                )
        if not sections:
            sections = fallback_segments
        if not sections:
            raise RuntimeError(f"lief_macho_sections: no sections in {path.name}")
        return SectionsDoc(sections=sections)

    @REG.tool
    def lief_security_audit(
        f: Annotated[tools_re.ArtifactPath, Domain("family:executable")],
    ) -> Annotated[FindingsDoc, Domain("enrich:findings:info")]:
        """Deep C++ LIEF security audit: Authenticode X.509 verification, TLS callbacks, NX/ASLR/PIE."""
        path = Path(str(f))
        if not path.is_file():
            raise RuntimeError(f"lief_security_audit: file not found: {f}")
        with path.open("rb") as fh:
            head = fh.read(4)
        lief_mod = _get_lief()
        findings: list[Finding] = []
        cap_bytes = int(_YARA_SETTINGS.max_scan_mb * 1024 * 1024)
        size = path.stat().st_size

        if head.startswith(b"MZ"):
            verify_sig = size <= cap_bytes
            pe = _parse_pe_fast(lief_mod, path, with_signature=verify_sig)
            if pe is None:
                raise RuntimeError(f"lief_security_audit: invalid PE {path.name}")
            if not getattr(pe, "has_nx", True):
                findings.append(Finding(
                    rule="lief.pe.no_nx",
                    severity="medium",
                    message="PE header disables NX/DEP protection",
                    evidence={"has_nx": False},
                ))
            if not getattr(pe, "is_pie", True):
                findings.append(Finding(
                    rule="lief.pe.no_aslr",
                    severity="low",
                    message="PE header disables dynamic base (ASLR)",
                    evidence={"is_pie": False},
                ))
            if getattr(pe, "has_tls", False) and getattr(pe, "tls", None) is not None:
                callbacks = list(getattr(pe.tls, "callbacks", []) or [])
                if callbacks:
                    findings.append(Finding(
                        rule="lief.pe.tls_callbacks",
                        severity="medium",
                        message=f"PE declares {len(callbacks)} pre-entrypoint TLS callback(s)",
                        evidence={"count": len(callbacks), "callbacks": [hex(int(c)) for c in callbacks[:8]]},
                    ))
            if verify_sig and getattr(pe, "has_signatures", False):
                verdict_flag = pe.verify_signature()
                ok_flag = lief_mod.PE.Signature.VERIFICATION_FLAGS.OK
                if verdict_flag != ok_flag:
                    findings.append(Finding(
                        rule="lief.pe.authenticode_invalid",
                        severity="high",
                        message=f"PE Authenticode signature verification failed ({verdict_flag})",
                        evidence={"verification": str(verdict_flag)},
                    ))
                else:
                    findings.append(Finding(
                        rule="lief.pe.authenticode_valid",
                        severity="info",
                        message="PE carries cryptographically verified Authenticode signature",
                        evidence={"signatures": len(list(pe.signatures))},
                    ))
        elif head == b"\x7fELF":
            ecfg = lief_mod.ELF.ParserConfig()
            ecfg.parse_dyn_symbols = False
            ecfg.parse_symtab_symbols = False
            ecfg.parse_relocations = False
            ecfg.parse_symbol_versions = False
            ecfg.parse_overlay = False
            elf = lief_mod.ELF.parse(str(path), ecfg)
            if elf is None:
                raise RuntimeError(f"lief_security_audit: invalid ELF {path.name}")
            if not getattr(elf, "has_nx", True):
                findings.append(Finding(
                    rule="lief.elf.executable_stack",
                    severity="high",
                    message="ELF GNU_STACK permits executable stack (NX disabled)",
                    evidence={"has_nx": False},
                ))
            if not getattr(elf, "is_pie", True):
                findings.append(Finding(
                    rule="lief.elf.no_pie",
                    severity="low",
                    message="ELF binary is non-PIE",
                    evidence={"is_pie": False},
                ))
        elif head in _MACHO_MAGICS:
            fat = lief_mod.MachO.parse(str(path), config=lief_mod.MachO.ParserConfig.quick)
            macho = fat.at(0) if (fat is not None and hasattr(fat, "at")) else fat
            if macho is None:
                raise RuntimeError(f"lief_security_audit: invalid Mach-O {path.name}")
            if not getattr(macho, "has_nx", True):
                findings.append(Finding(
                    rule="lief.macho.no_nx",
                    severity="medium",
                    message="Mach-O binary disables NX stack/heap protection",
                    evidence={"has_nx": False},
                ))
            if not getattr(macho, "is_pie", True):
                findings.append(Finding(
                    rule="lief.macho.no_pie",
                    severity="low",
                    message="Mach-O binary is non-PIE",
                    evidence={"is_pie": False},
                ))
        else:
            raise RuntimeError(f"lief_security_audit: unsupported executable format for {path.name}")

        return FindingsDoc(findings=findings, authority="enrichment")

    tools_re.TOOL_P90["lief_pe_imports"] = None
    tools_re.TOOL_P90["lief_elf_sections"] = None
    tools_re.TOOL_P90["lief_macho_sections"] = None
    tools_re.TOOL_P90["lief_security_audit"] = None


# --------------------------------------------------------------------------- #
# VirusTotal Rust yara-x registered graph node
# --------------------------------------------------------------------------- #

if _HAS_YARAX and _yara_rule_files():

    @REG.tool
    def yarax_scan(
        f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
    ) -> Annotated[SignaturesDoc, Domain("sig:findings")]:
        """Rust yara-x + daachorse SIMD YARA signature scan over rules/yara/*.yar."""
        path = Path(str(f))
        if not path.is_file():
            raise RuntimeError(f"yarax_scan: file not found: {f}")
        yx = _get_yarax()
        rules = _compiled_yarax_rules()
        scanner = yx.Scanner(rules)
        scanner.set_timeout(max(1, int(_YARA_SETTINGS.timeout_s)))

        cap = int(_YARA_SETTINGS.max_scan_mb * 1024 * 1024)
        size = path.stat().st_size
        partial = size > cap
        payload: bytes | None = None

        if partial:
            half = cap // 2
            with path.open("rb") as fh:
                head = fh.read(half)
                fh.seek(-half, 2)
                tail = fh.read(half)
            payload = head + tail
            results = scanner.scan(payload)
            scanned = len(payload)
        else:
            results = scanner.scan_file(str(path))
            scanned = size

        matched_rules = list(results.matching_rules)
        findings: list[Finding] = []
        if matched_rules:
            fh_ctx = path.open("rb") if payload is None else None
            try:
                for rule in matched_rules:
                    meta = dict(rule.metadata)
                    sev = str(meta.get("severity") or _YARA_SETTINGS.default_severity)
                    if sev not in _SEVERITIES:
                        sev = _YARA_SETTINGS.default_severity
                    samples: list[dict[str, str]] = []
                    for pat in rule.patterns:
                        ident = str(pat.identifier)
                        for m in pat.matches:
                            off = int(m.offset)
                            mlen = min(int(m.length), 32)
                            if payload is not None:
                                snippet = payload[off : off + mlen]
                            elif fh_ctx is not None:
                                fh_ctx.seek(off)
                                snippet = fh_ctx.read(mlen)
                            else:
                                snippet = b""
                            samples.append({
                                "offset": hex(off),
                                "identifier": ident,
                                "data": snippet.decode("latin-1"),
                            })
                            if len(samples) >= _YARA_SETTINGS.max_samples:
                                break
                        if len(samples) >= _YARA_SETTINGS.max_samples:
                            break
                    findings.append(Finding(
                        rule=f"yara.{rule.identifier}",
                        severity=sev,
                        message=str(meta.get("description") or f"YARA rule {rule.identifier} matched"),
                        evidence={
                            "namespace": str(rule.namespace),
                            "tags": [str(t) for t in rule.tags],
                            "category": str(meta.get("category") or ""),
                            "samples": samples,
                            "engine": "yara_x",
                        },
                    ))
            finally:
                if fh_ctx is not None:
                    fh_ctx.close()

        return SignaturesDoc(
            findings=findings,
            scanned_bytes=scanned,
            partial=partial,
            authority="signature",
        )

    tools_re.TOOL_P90["yarax_scan"] = None


# --------------------------------------------------------------------------- #
# Native C MuPDF (PyMuPDF) registered graph node
# --------------------------------------------------------------------------- #

if _HAS_PYMUPDF:

    @REG.tool
    def pymupdf_fast_text(
        f: Annotated[tools_re.ArtifactPath, Domain("pdf")],
    ) -> Annotated[tools_re.TextDoc, NonEmpty(), Domain("pdf")]:
        """Native C MuPDF PDF text extractor (races pypdfium2_text and pypdf_text)."""
        path = Path(str(f))
        if not path.is_file():
            raise RuntimeError(f"pymupdf_fast_text: file not found: {f}")
        with _MUPDF_LOCK:
            mupdf = _get_pymupdf()
            try:
                doc = mupdf.open(str(path))
            except Exception as exc:  # noqa: BLE001
                raise RuntimeError(f"pymupdf_fast_text: {exc}") from exc
            parts: list[str] = []
            try:
                for idx in range(len(doc)):
                    page = doc[idx]
                    raw_text = page.get_text("text") or ""
                    clean_text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
                    parts.append(f"# Page {idx + 1}\n{clean_text}")
            finally:
                doc.close()

        text = ("\n\n".join(parts) + "\n") if parts else ""
        if not text.strip():
            raise RuntimeError("pymupdf_fast_text: empty output")
        return tools_re.TextDoc(text)

    tools_re.TOOL_P90["pymupdf_fast_text"] = None


def prewarm() -> dict[str, bool]:
    """Pre-load C++/Rust/C native accelerator engines and compile YARA-X rules."""
    status: dict[str, bool] = {}
    try:
        if _HAS_LIEF:
            _get_lief()
            status["lief"] = True
        else:
            status["lief"] = False
    except Exception:  # noqa: BLE001
        status["lief"] = False

    try:
        if _HAS_YARAX and _yara_rule_files():
            _compiled_yarax_rules()
            status["yara_x"] = True
        else:
            status["yara_x"] = False
    except Exception:  # noqa: BLE001
        status["yara_x"] = False

    try:
        if _HAS_PYMUPDF:
            with _MUPDF_LOCK:
                _get_pymupdf()
            status["pymupdf"] = True
        else:
            status["pymupdf"] = False
    except Exception:  # noqa: BLE001
        status["pymupdf"] = False

    try:
        if _HAS_AHOCORASICK:
            _get_ahocorasick_mod()
            status["ahocorasick_rs"] = True
        else:
            status["ahocorasick_rs"] = False
    except Exception:  # noqa: BLE001
        status["ahocorasick_rs"] = False

    return status
