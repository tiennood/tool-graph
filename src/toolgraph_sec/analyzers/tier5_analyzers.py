"""tier5_analyzers.py -- Tier-5 zero-copy pure-stdlib format & enrichment analyzers.

Covers three binary/container formats directly in memory without external CLI spawns:
  1. OOXML (.xlsx / .docx / .pptx / .xlsm / .docm / .pptm):
     ZIP Central Directory + bounded XML inspection for vbaProject.bin / XLM macros,
     external relationship template/OLE/frame injection (TargetMode="External"),
     and spreadsheet formula / DDE injection in worksheets & sharedStrings.
  2. Android DEX bytecode inside APK (classes*.dex):
     Zero-copy mmap Central Directory slice + GIL-releasing C inflate + O(log N)
     sorted DEX string_ids/type_ids/method_ids binary search and string-table scan.
  3. WebAssembly (\x00asm\x01\x00\x00\x00):
     Zero-copy mmap ULEB128 section & Import-section parser detecting WASI
     socket/filesystem/process/environment capabilities and host-exec imports.
"""
import mmap
import os
import re
import struct
import threading
import xml.etree.ElementTree as ET
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

try:
    from ahocorasick_rs import BytesAhoCorasick as _BytesAhoCorasick
except ImportError:  # pragma: no cover - clean pure-stdlib fallback
    _BytesAhoCorasick = None

# Register fast content-first magic prefixes so planner_runtime.guard_check
# validates ooxml and wasm in microseconds without cold-loading Magika.
tools_re.MAGIC.setdefault("ooxml", (b"PK\x03\x04",))
tools_re.MAGIC.setdefault("wasm", (b"\x00asm",))

# --------------------------------------------------------------------------- #
# 1. OOXML (.xlsx / .docx / .pptx) structural & active-content analyzer
# --------------------------------------------------------------------------- #

_OOXML_ENTRY_CAP = 8 * 1024 * 1024
_OOXML_TOTAL_CAP = 32 * 1024 * 1024

_EXTERNAL_INJECT_REL_TYPES = frozenset({
    "attachedtemplate",
    "oleobject",
    "frame",
    "subdocument",
    "olepackage",
    "externallinkpath",
})

_DANGEROUS_URI_SCHEMES = (
    "ms-msdt:",
    "mhtml:",
    "javascript:",
    "vbscript:",
    "search-ms:",
    "cmd:",
    "powershell:",
)

_WORKSHEET_HAS_FORMULA_OR_STR = (b"<f>", b"<f ", b"<is>", b"<is ", b't="str"', b"t='str'")

_OOXML_PREFILTER_TOKENS: tuple[bytes, ...] = (
    b"cmd|",
    b"cmd.exe",
    b"cmd:",
    b"powershell",
    b"pwsh",
    b"mshta",
    b"wscript",
    b"cscript",
    b"rundll32",
    b"regsvr32",
    b"certutil",
    b"/bin/sh",
    b"/bin/bash",
    b"dde",
    b"webservice",
    b"filterxml",
    b"importxml",
    b"importdata",
    b"importhtml",
    b"importfeed",
    b"rtd(",
    b"hyperlink",
    b"exec(",
    b"call(",
    b"register(",
    b"ms-msdt:",
    b"mhtml:",
    b"javascript:",
    b"vbscript:",
)

_OOXML_PREFILTER_AC = (
    _BytesAhoCorasick(list(_OOXML_PREFILTER_TOKENS)) if _BytesAhoCorasick is not None else None
)

_FORMULA_CMD_HIGH_RE = re.compile(
    r"(?:\bcmd(?:\.exe)?\s*\|"
    r"|\b(?:cmd\.exe|powershell(?:\.exe)?|pwsh(?:\.exe)?|mshta(?:\.exe)?"
    r"|wscript(?:\.exe)?|cscript(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?"
    r"|certutil(?:\.exe)?|ddeauto)\b"
    r"|/bin/(?:ba)?sh\b"
    r"|(?:^|[=+\-@(\s,])(?:dde|exec|call|register)\s*\()",
    re.IGNORECASE,
)

_FORMULA_EXFIL_MED_RE = re.compile(
    r"\b(?:webservice|filterxml|importxml|importdata|importhtml|importfeed|rtd)\s*\(",
    re.IGNORECASE,
)

_HYPERLINK_CALL_RE = re.compile(
    r"\bhyperlink\s*\(\s*(?:\"([^\"]{1,512})\"|'([^']{1,512})'|([^,)\s]{1,512}))",
    re.IGNORECASE,
)

_EXEC_URL_SUFFIXES = (
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".msi", ".scr",
)

_RAW_HTTP_IPV4_RE = re.compile(
    r"^https?://(?:\d{1,3}\.){3}\d{1,3}(?:[:/]|$)",
    re.IGNORECASE,
)


def _local_tag(tag: str) -> str:
    idx = tag.rfind("}")
    return tag[idx + 1:] if idx >= 0 else tag


def _read_zip_xml_bounded(archive: zipfile.ZipFile, info: zipfile.ZipInfo, budget: list[int]) -> bytes:
    cap = _OOXML_ENTRY_CAP if info.file_size > _OOXML_ENTRY_CAP else info.file_size + 1
    cap = min(cap, max(0, _OOXML_TOTAL_CAP - budget[0]))
    if cap <= 0:
        return b""
    with archive.open(info, "r") as stream:
        data = stream.read(cap)
    budget[0] += len(data)
    return data


def _classify_hyperlink_target(target: str) -> str | None:
    val = target.strip()
    low = val.lower()
    if not low:
        return None
    if low.startswith((*_DANGEROUS_URI_SCHEMES, "file:", "smb:")) or val.startswith("\\\\"):
        return "high"
    path_part = low.split("?", 1)[0].split("#", 1)[0]
    if low.startswith(("http://", "https://", "ftp://")) and path_part.endswith(_EXEC_URL_SUFFIXES):
        return "high"
    if _RAW_HTTP_IPV4_RE.match(low):
        return "medium"
    return None


def _classify_formula_text(expr: str, *, require_prefix: bool) -> str | None:
    stripped = expr.lstrip()
    if not stripped:
        return None
    if require_prefix:
        if stripped[0] not in "=+-@":
            return None
        body = stripped[1:].lstrip()
    else:
        body = stripped[1:].lstrip() if stripped[0] in "=+-@" else stripped
    if not body:
        return None

    if _FORMULA_CMD_HIGH_RE.search(body):
        return "high"

    severity: str | None = None
    for match in _HYPERLINK_CALL_RE.finditer(body):
        target = match.group(1) or match.group(2) or match.group(3) or ""
        hl_sev = _classify_hyperlink_target(target)
        if hl_sev == "high":
            return "high"
        if hl_sev == "medium":
            severity = "medium"

    if _FORMULA_EXFIL_MED_RE.search(body):
        severity = "medium"
    return severity


def _scan_ooxml_sheet_or_strings(
    raw_xml: bytes,
    raw_low: bytes,
    entry_name: str,
    *,
    is_shared_strings: bool,
    high_hits: list[str],
    med_hits: list[str],
) -> None:
    if not is_shared_strings and not any(marker in raw_low for marker in _WORKSHEET_HAS_FORMULA_OR_STR):
        return
    if _OOXML_PREFILTER_AC is not None:
        if not _OOXML_PREFILTER_AC.find_matches_as_indexes(raw_low):
            return
    elif not any(tok in raw_low for tok in _OOXML_PREFILTER_TOKENS):
        return
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError:
        return

    if is_shared_strings:
        for elem in root:
            if _local_tag(elem.tag) != "si":
                continue
            chunks = [node.text for node in elem.iter() if _local_tag(node.tag) == "t" and node.text]
            if not chunks:
                continue
            combined = "".join(chunks)
            sev = _classify_formula_text(combined, require_prefix=True)
            if sev == "high":
                high_hits.append(f"{entry_name}:{combined.strip()[:120]}")
            elif sev == "medium":
                med_hits.append(f"{entry_name}:{combined.strip()[:120]}")
        return

    for elem in root.iter():
        ltag = _local_tag(elem.tag)
        if ltag == "f" and elem.text:
            sev = _classify_formula_text(elem.text, require_prefix=False)
            if sev == "high":
                high_hits.append(f"{entry_name}:={elem.text.strip()[:120]}")
            elif sev == "medium":
                med_hits.append(f"{entry_name}:={elem.text.strip()[:120]}")
        elif ltag == "is":
            chunks = [node.text for node in elem.iter() if _local_tag(node.tag) == "t" and node.text]
            if chunks:
                combined = "".join(chunks)
                sev = _classify_formula_text(combined, require_prefix=True)
                if sev == "high":
                    high_hits.append(f"{entry_name}:{combined.strip()[:120]}")
                elif sev == "medium":
                    med_hits.append(f"{entry_name}:{combined.strip()[:120]}")
        elif ltag == "c" and elem.attrib.get("t") == "str":
            for child in elem:
                if _local_tag(child.tag) == "v" and child.text:
                    sev = _classify_formula_text(child.text, require_prefix=True)
                    if sev == "high":
                        high_hits.append(f"{entry_name}:{child.text.strip()[:120]}")
                    elif sev == "medium":
                        med_hits.append(f"{entry_name}:{child.text.strip()[:120]}")


@REG.tool
def audit_ooxml_package(
    f: Annotated[tools_re.ArtifactPath, Domain("ooxml")],
) -> Annotated[FindingsDoc, Domain("findings:ooxml")]:
    """Format-authoritative OOXML (.xlsx/.docx/.pptx) package analyzer in <5ms."""
    path = Path(str(f))
    try:
        archive = zipfile.ZipFile(path, "r")
    except (OSError, zipfile.BadZipFile) as exc:
        raise RuntimeError(f"audit_ooxml_package: invalid ZIP container {path.name}: {exc}") from exc

    with archive:
        infos = archive.infolist()
        norm_map: dict[str, zipfile.ZipInfo] = {}
        for info in infos:
            norm = info.filename.replace("\\", "/")
            norm_map[norm.lower()] = info

        ct_info = norm_map.get("[content_types].xml")
        if ct_info is None:
            raise RuntimeError(f"audit_ooxml_package: missing [Content_Types].xml in {path.name}")

        findings: list[Finding] = []
        xml_budget = [0]

        # 1. Detect VBA / Excel 4.0 XLM macro streams from Central Directory + [Content_Types].xml.
        macro_entries: list[str] = []
        for low_name, info in norm_map.items():
            base = low_name.rsplit("/", 1)[-1]
            if (
                base in ("vbaproject.bin", "vbadata.xml", "editdata.mso")
                or low_name.startswith("xl/macrosheets/")
                or base.endswith("vbaproject.bin")
            ):
                macro_entries.append(info.filename)

        ct_raw = _read_zip_xml_bounded(archive, ct_info, xml_budget)
        ct_low = ct_raw.lower()
        vba_ct = (
            b"application/vnd.ms-office.vbaproject" in ct_low
            or b"application/vnd.ms-excel.macrosheet+xml" in ct_low
            or b"macroenabled" in ct_low
        )
        if macro_entries or (vba_ct and b"vbaproject" in ct_low):
            findings.append(Finding(
                rule="ooxml.vba_macro",
                severity="high",
                message="OOXML package contains embedded VBA or XLM macro project",
                evidence={
                    "entries": sorted(macro_entries)[:10],
                    "content_type_macro": bool(vba_ct),
                },
            ))

        # 2. Detect DTD entity expansion abuse & external relationship template/OLE/frame injection.
        dtd_entries: list[str] = []
        if b"<!entity" in ct_low:
            dtd_entries.append(ct_info.filename)

        ext_rels: list[dict[str, str]] = []
        for low_name, info in norm_map.items():
            if not low_name.endswith(".rels"):
                continue
            raw_rel = _read_zip_xml_bounded(archive, info, xml_budget)
            if not raw_rel:
                continue
            raw_rel_low = raw_rel.lower()
            if b"<!entity" in raw_rel_low:
                dtd_entries.append(info.filename)
                continue
            if b"external" not in raw_rel_low:
                continue
            try:
                rel_root = ET.fromstring(raw_rel)
            except ET.ParseError:
                continue
            for rel_el in rel_root.iter():
                if _local_tag(rel_el.tag) != "Relationship":
                    continue
                mode = (rel_el.attrib.get("TargetMode") or "").strip().lower()
                if mode != "external":
                    continue
                rel_type = (rel_el.attrib.get("Type") or "").strip()
                type_leaf = rel_type.rsplit("/", 1)[-1].lower()
                target = (rel_el.attrib.get("Target") or "").strip()
                target_low = target.lower()
                suspicious_scheme = target_low.startswith(_DANGEROUS_URI_SCHEMES)
                if type_leaf in _EXTERNAL_INJECT_REL_TYPES or suspicious_scheme:
                    ext_rels.append({
                        "rels_part": info.filename,
                        "type": type_leaf or rel_type,
                        "target": target[:200],
                    })

        if ext_rels:
            findings.append(Finding(
                rule="ooxml.external_template",
                severity="high",
                message=f"OOXML declares {len(ext_rels)} external template/OLE/frame relationship(s)",
                evidence={
                    "count": len(ext_rels),
                    "relationships": ext_rels[:10],
                },
            ))

        # 3. Detect Excel/Spreadsheet Formula & DDE Injection across worksheets & sharedStrings.
        high_formulas: list[str] = []
        med_formulas: list[str] = []
        for low_name, info in norm_map.items():
            is_shared = low_name == "xl/sharedstrings.xml"
            is_sheet = (
                low_name.startswith(("xl/worksheets/", "xl/macrosheets/", "xl/dialogsheets/"))
                and low_name.endswith(".xml")
            )
            if not (is_shared or is_sheet):
                continue
            raw_sheet = _read_zip_xml_bounded(archive, info, xml_budget)
            if not raw_sheet:
                continue
            raw_sheet_low = raw_sheet.lower()
            if b"<!entity" in raw_sheet_low:
                dtd_entries.append(info.filename)
                continue
            _scan_ooxml_sheet_or_strings(
                raw_sheet,
                raw_sheet_low,
                info.filename,
                is_shared_strings=is_shared,
                high_hits=high_formulas,
                med_hits=med_formulas,
            )

        if high_formulas or med_formulas:
            all_hits = high_formulas + med_formulas
            findings.append(Finding(
                rule="ooxml.formula_injection",
                severity="high" if high_formulas else "medium",
                message=(
                    f"OOXML spreadsheet contains {len(all_hits)} suspicious formula/DDE injection cell(s)"
                ),
                evidence={
                    "high_count": len(high_formulas),
                    "medium_count": len(med_formulas),
                    "sample": all_hits[:10],
                },
            ))

        if dtd_entries:
            findings.append(Finding(
                rule="ooxml.xml_entity_expansion",
                severity="high",
                message="OOXML XML stream declares DTD <!ENTITY> expansion markers",
                evidence={"entries": sorted(set(dtd_entries))[:10]},
            ))

        return FindingsDoc(findings=findings, authority="format")


# --------------------------------------------------------------------------- #
# 2. Android APK DEX Bytecode Header, Method & String-Table Analyzer
# --------------------------------------------------------------------------- #

_DEX_HEADER_SIZE = 0x70
_DEX_ENDIAN_LE = 0x12345678
_DEX_SINGLE_ALLOC_CAP = 48 * 1024 * 1024
_DEX_MAX_UNCOMPRESSED = 96 * 1024 * 1024
_DEX_NAME_RE = re.compile(r"^classes\d*\.dex$")

_ROOT_PROBE_TOKENS: tuple[bytes, ...] = (
    b"/system/bin/su",
    b"/system/xbin/su",
    b"/sbin/su",
    b"/su/bin/su",
    b"/vendor/bin/su",
    b"/data/local/xbin/su",
    b"/data/local/bin/su",
    b"Superuser.apk",
    b"eu.chainfire.supersu",
    b"com.topjohnwu.magisk",
    b"which su",
)

_DEX_STRING_PATTERNS: tuple[tuple[str, str, bytes], ...] = (
    ("dyn", "InMemoryDexClassLoader", b"InMemoryDexClassLoader"),
    ("dyn", "DexClassLoader", b"DexClassLoader"),
    ("cmd", "Runtime;->exec", b"Runtime;->exec"),
    ("cmd", "ProcessBuilder", b"ProcessBuilder"),
    ("nat", "System;->loadLibrary", b"System;->loadLibrary"),
    *(("root", tok.decode("ascii"), tok) for tok in _ROOT_PROBE_TOKENS),
)

_DEX_STRING_AC = (
    _BytesAhoCorasick([pat for _cat, _label, pat in _DEX_STRING_PATTERNS])
    if _BytesAhoCorasick is not None
    else None
)


def _is_classes_dex_bytes(fname: bytes) -> bool:
    if fname == b"classes.dex":
        return True
    return (
        fname.startswith(b"classes")
        and fname.endswith(b".dex")
        and len(fname) > 11
        and fname[7:-4].isdigit()
    )


def _locate_dex_slices_mmap(
    mm: mmap.mmap, mv: memoryview
) -> list[tuple[str, int, int, int, memoryview]] | None:
    """Zero-copy Central Directory scan returning only classes*.dex slices."""
    size = len(mm)
    if size < 22:
        return None
    eocd = mm.rfind(b"PK\x05\x06", max(0, size - 65558))
    if eocd < 0 or eocd + 22 > size:
        return None
    _entries, cd_size, cd_off = struct.unpack_from("<HII", mm, eocd + 10)
    if cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF or cd_off + cd_size > size:
        return None

    out: list[tuple[str, int, int, int, memoryview]] = []
    pos = cd_off
    end = cd_off + cd_size
    while pos < end:
        hit = mm.find(b"classes", pos, end)
        if hit < 0:
            break
        hdr = hit - 46
        if hdr >= cd_off and mm[hdr : hdr + 4] == b"PK\x01\x02":
            comp_method, = struct.unpack_from("<H", mm, hdr + 10)
            csize, usize, fn_len, _ex_len, _cm_len = struct.unpack_from("<IIHHH", mm, hdr + 20)
            lh_off, = struct.unpack_from("<I", mm, hdr + 42)
            if hit + fn_len <= end and csize != 0xFFFFFFFF and usize != 0xFFFFFFFF and lh_off != 0xFFFFFFFF:
                fname = bytes(mv[hit : hit + fn_len])
                if _is_classes_dex_bytes(fname):
                    if comp_method not in (0, 8) or lh_off + 30 > size:
                        return None
                    if mm[lh_off : lh_off + 4] != b"PK\x03\x04":
                        return None
                    l_fn, l_ex = struct.unpack_from("<HH", mm, lh_off + 26)
                    data_off = lh_off + 30 + l_fn + l_ex
                    span = usize if comp_method == 0 else csize
                    if data_off + span > size:
                        return None
                    out.append((
                        fname.decode("ascii"),
                        comp_method,
                        csize,
                        usize,
                        mv[data_off : data_off + span],
                    ))
        pos = hit + 7
    return out


def _inflate_dex_slice(entry: tuple[str, int, int, int, memoryview]) -> tuple[str, bytes | memoryview]:
    name, comp_method, csize, usize, sl = entry
    if comp_method == 0:
        return name, sl
    if usize > _DEX_MAX_UNCOMPRESSED:
        decomp = zlib.decompressobj(-15)
        return name, decomp.decompress(sl, _DEX_MAX_UNCOMPRESSED)
    if 0 < usize <= _DEX_SINGLE_ALLOC_CAP and usize <= max(csize * 32, 1024 * 1024):
        return name, zlib.decompress(sl, -15, usize + 64)
    decomp = zlib.decompressobj(-15)
    return name, decomp.decompress(sl, _DEX_MAX_UNCOMPRESSED)


def _dex_read_string_at(raw: bytes | memoryview, off: int) -> bytes:
    limit = len(raw)
    pos = off
    shift = 0
    while pos < limit:
        b_val = raw[pos]
        pos += 1
        if not (b_val & 0x80):
            break
        shift += 7
        if shift >= 35:
            return b""
    if pos >= limit:
        return b""
    if isinstance(raw, bytes):
        end = raw.find(0, pos)
        return raw[pos:end] if end >= 0 else raw[pos:]
    # memoryview path (ZIP_STORED zero-copy)
    cur = pos
    max_end = min(limit, pos + 4096)
    while cur < max_end and raw[cur] != 0:
        cur += 1
    return bytes(raw[pos:cur])


def _dex_bsearch_str(raw: bytes | memoryview, str_off: int, str_sz: int, target: bytes) -> int:
    lo = 0
    hi = str_sz - 1
    limit = len(raw)
    while lo <= hi:
        mid = (lo + hi) >> 1
        off, = struct.unpack_from("<I", raw, str_off + mid * 4)
        if off >= limit:
            return -1
        val = _dex_read_string_at(raw, off)
        if val == target:
            return mid
        if val < target:
            lo = mid + 1
        else:
            hi = mid - 1
    return -1


def _dex_bsearch_type(raw: bytes | memoryview, typ_off: int, typ_sz: int, str_idx: int) -> int:
    if str_idx < 0:
        return -1
    lo = 0
    hi = typ_sz - 1
    while lo <= hi:
        mid = (lo + hi) >> 1
        desc_idx, = struct.unpack_from("<I", raw, typ_off + mid * 4)
        if desc_idx == str_idx:
            return mid
        if desc_idx < str_idx:
            lo = mid + 1
        else:
            hi = mid - 1
    return -1


def _dex_has_method(
    raw: bytes | memoryview, mth_off: int, mth_sz: int, cls_idx: int, name_idx: int
) -> bool:
    if cls_idx < 0 or name_idx < 0:
        return False
    lo = 0
    hi = mth_sz - 1
    target = (cls_idx, name_idx)
    while lo <= hi:
        mid = (lo + hi) >> 1
        c_idx, _proto_idx, n_idx = struct.unpack_from("<HHI", raw, mth_off + mid * 8)
        cur = (c_idx, n_idx)
        if cur == target:
            return True
        if cur < target:
            lo = mid + 1
        else:
            hi = mid - 1
    return False


def _scan_one_dex(name: str, raw: bytes | memoryview) -> dict[str, Any]:
    buf_len = len(raw)
    if buf_len < _DEX_HEADER_SIZE:
        raise RuntimeError(f"audit_apk_dex_bytecode: {name} truncated ({buf_len}B < 112B)")

    magic = bytes(raw[:8])
    if not (magic[:4] == b"dex\n" and magic[7:8] == b"\x00" and magic[4:7].isdigit()):
        raise RuntimeError(f"audit_apk_dex_bytecode: {name} invalid DEX magic {magic!r}")
    ver_num = int(magic[4:7].decode("ascii"))
    if not (35 <= ver_num <= 41):
        raise RuntimeError(f"audit_apk_dex_bytecode: {name} unsupported DEX version {ver_num:03d}")

    _file_sz, header_sz, endian_tag = struct.unpack_from("<3I", raw, 32)
    if header_sz < _DEX_HEADER_SIZE or endian_tag != _DEX_ENDIAN_LE:
        raise RuntimeError(
            f"audit_apk_dex_bytecode: {name} bad header_size={header_sz} endian=0x{endian_tag:x}"
        )

    (
        str_sz,
        str_off,
        typ_sz,
        typ_off,
        _proto_sz,
        _proto_off,
        _fld_sz,
        _fld_off,
        mth_sz,
        mth_off,
    ) = struct.unpack_from("<10I", raw, 56)

    if (
        (str_sz and str_off + str_sz * 4 > buf_len)
        or (typ_sz and typ_off + typ_sz * 4 > buf_len)
        or (mth_sz and mth_off + mth_sz * 8 > buf_len)
    ):
        raise RuntimeError(f"audit_apk_dex_bytecode: {name} ID table out of bounds")

    dyn_loaders: set[str] = set()
    cmd_exec: set[str] = set()
    native_load: set[str] = set()
    root_probes: set[str] = set()

    # 1. Exact O(log N) lookup across sorted DEX string_ids -> type_ids -> method_ids.
    if str_sz > 0:
        dcl_s = _dex_bsearch_str(raw, str_off, str_sz, b"Ldalvik/system/DexClassLoader;")
        if dcl_s >= 0:
            dyn_loaders.add("DexClassLoader")
        imdcl_s = _dex_bsearch_str(raw, str_off, str_sz, b"Ldalvik/system/InMemoryDexClassLoader;")
        if imdcl_s >= 0:
            dyn_loaders.add("InMemoryDexClassLoader")

        pb_s = _dex_bsearch_str(raw, str_off, str_sz, b"Ljava/lang/ProcessBuilder;")
        if pb_s >= 0:
            cmd_exec.add("ProcessBuilder")

        rt_t = _dex_bsearch_type(
            raw, typ_off, typ_sz, _dex_bsearch_str(raw, str_off, str_sz, b"Ljava/lang/Runtime;")
        )
        exec_s = _dex_bsearch_str(raw, str_off, str_sz, b"exec")
        if _dex_has_method(raw, mth_off, mth_sz, rt_t, exec_s):
            cmd_exec.add("Runtime;->exec")

        sys_t = _dex_bsearch_type(
            raw, typ_off, typ_sz, _dex_bsearch_str(raw, str_off, str_sz, b"Ljava/lang/System;")
        )
        load_lib_s = _dex_bsearch_str(raw, str_off, str_sz, b"loadLibrary")
        load_s = _dex_bsearch_str(raw, str_off, str_sz, b"load")
        if (
            _dex_has_method(raw, mth_off, mth_sz, sys_t, load_lib_s)
            or _dex_has_method(raw, mth_off, mth_sz, rt_t, load_lib_s)
        ):
            native_load.add("System;->loadLibrary")
        elif _dex_has_method(raw, mth_off, mth_sz, sys_t, load_s):
            native_load.add("System;->load")

        if _dex_bsearch_str(raw, str_off, str_sz, b"su") >= 0:
            root_probes.add("su")

        # 2. Single-pass Rust SIMD Aho-Corasick (with pure-stdlib C-find fallback)
        #    over the contiguous DEX string_data window for reflection & root paths.
        first_s_off, = struct.unpack_from("<I", raw, str_off)
        last_s_off, = struct.unpack_from("<I", raw, str_off + (str_sz - 1) * 4)
        if 0 <= first_s_off <= last_s_off < buf_len:
            win_end = min(buf_len, last_s_off + 4096)
            if _DEX_STRING_AC is not None:
                window = raw[first_s_off:win_end] if isinstance(raw, memoryview) else memoryview(raw)[first_s_off:win_end]
                try:
                    for pat_idx, _ms, _me in _DEX_STRING_AC.find_matches_as_indexes(window):
                        cat, label, _pat = _DEX_STRING_PATTERNS[pat_idx]
                        if cat == "dyn":
                            dyn_loaders.add(label)
                        elif cat == "cmd":
                            cmd_exec.add(label)
                        elif cat == "nat":
                            native_load.add(label)
                        else:
                            root_probes.add(label)
                finally:
                    window.release()
            else:
                if isinstance(raw, bytes):
                    s_buf = raw
                    s_start = first_s_off
                    s_stop = win_end
                else:
                    s_buf = bytes(raw[first_s_off:win_end])
                    s_start = 0
                    s_stop = len(s_buf)
                for cat, label, pat in _DEX_STRING_PATTERNS:
                    if s_buf.find(pat, s_start, s_stop) >= 0:
                        if cat == "dyn":
                            dyn_loaders.add(label)
                        elif cat == "cmd":
                            cmd_exec.add(label)
                        elif cat == "nat":
                            native_load.add(label)
                        else:
                            root_probes.add(label)

    return {
        "name": name,
        "version": f"{ver_num:03d}",
        "strings": str_sz,
        "types": typ_sz,
        "methods": mth_sz,
        "dyn_loaders": dyn_loaders,
        "cmd_exec": cmd_exec,
        "native_load": native_load,
        "root_probes": root_probes,
    }


_DEX_POOL_LOCK = threading.Lock()
_DEX_POOL: ThreadPoolExecutor | None = None


def _get_dex_pool() -> ThreadPoolExecutor:
    global _DEX_POOL
    if _DEX_POOL is None:
        with _DEX_POOL_LOCK:
            if _DEX_POOL is None:
                _DEX_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="rg_dex")
    return _DEX_POOL


def _inflate_and_scan_dex(entry: tuple[str, int, int, int, memoryview]) -> dict[str, Any]:
    name, raw = _inflate_dex_slice(entry)
    try:
        return _scan_one_dex(name, raw)
    finally:
        if isinstance(raw, memoryview) and raw is not entry[4]:
            raw.release()


def _stream_apk_dex_reports(path: Path) -> list[dict[str, Any]]:
    try:
        file_size = path.stat().st_size
    except OSError as exc:
        raise RuntimeError(f"audit_apk_dex_bytecode: unreadable APK {path.name}: {exc}") from exc
    if file_size < 22:
        raise RuntimeError(f"audit_apk_dex_bytecode: file too small {path.name}")

    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    mm: mmap.mmap | None = None
    mv: memoryview | None = None
    slices: list[tuple[str, int, int, int, memoryview]] | None = None
    try:
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        mv = memoryview(mm)
        slices = _locate_dex_slices_mmap(mm, mv)
        if slices is not None:
            if len(slices) >= 2 and sum(1 for s in slices if s[1] == 8) >= 2:
                return list(_get_dex_pool().map(_inflate_and_scan_dex, slices))
            return [_inflate_and_scan_dex(s) for s in slices]
    finally:
        # Release all child memoryviews before closing mmap on Windows.
        if slices is not None:
            for _n, _cm, _cs, _us, sl in slices:
                sl.release()
            slices.clear()
        if mv is not None:
            mv.release()
        if mm is not None:
            mm.close()
        os.close(fd)

    # Fallback for ZIP64 or non-standard EOCD archives via stdlib zipfile.
    try:
        with zipfile.ZipFile(path, "r") as zf:
            dex_infos = [
                info for info in zf.infolist()
                if _DEX_NAME_RE.match(info.filename.replace("\\", "/"))
            ]
            reports: list[dict[str, Any]] = []
            for info in dex_infos:
                with zf.open(info, "r") as stream:
                    raw_bytes = stream.read(_DEX_MAX_UNCOMPRESSED)
                reports.append(_scan_one_dex(info.filename, raw_bytes))
            return reports
    except (OSError, zipfile.BadZipFile) as exc:
        raise RuntimeError(f"audit_apk_dex_bytecode: invalid APK ZIP {path.name}: {exc}") from exc


@REG.tool
def audit_apk_dex_bytecode(
    f: Annotated[tools_re.ArtifactPath, Domain("apk")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:dex")]:
    """Enrichment DEX header, method-table & string-table scanner without apktool."""
    path = Path(str(f))
    reports = _stream_apk_dex_reports(path)
    if not reports:
        return FindingsDoc(findings=[], authority="enrichment")

    dex_names = [r["name"] for r in reports]
    versions = sorted({r["version"] for r in reports})
    total_strings = sum(r["strings"] for r in reports)
    total_types = sum(r["types"] for r in reports)
    total_methods = sum(r["methods"] for r in reports)

    dyn_loaders: set[str] = set()
    dyn_dexes: list[str] = []
    cmd_exec: set[str] = set()
    cmd_dexes: list[str] = []
    root_probes: set[str] = set()
    root_dexes: list[str] = []
    native_load: set[str] = set()
    native_dexes: list[str] = []

    for rep in reports:
        if rep["dyn_loaders"]:
            dyn_loaders.update(rep["dyn_loaders"])
            dyn_dexes.append(rep["name"])
        if rep["cmd_exec"]:
            cmd_exec.update(rep["cmd_exec"])
            cmd_dexes.append(rep["name"])
        if rep["root_probes"]:
            root_probes.update(rep["root_probes"])
            root_dexes.append(rep["name"])
        if rep["native_load"]:
            native_load.update(rep["native_load"])
            native_dexes.append(rep["name"])

    summary_meta = {
        "dex_count": len(dex_names),
        "dex_versions": versions,
        "string_ids_total": total_strings,
        "type_ids_total": total_types,
        "method_ids_total": total_methods,
    }

    findings: list[Finding] = []
    if dyn_loaders:
        findings.append(Finding(
            rule="dex.dynamic_code_loading",
            severity="high",
            message=f"DEX bytecode references dynamic class loader(s): {', '.join(sorted(dyn_loaders))}",
            evidence={
                "loaders": sorted(dyn_loaders),
                "dex_files": dyn_dexes,
                **summary_meta,
            },
        ))
    if cmd_exec:
        findings.append(Finding(
            rule="dex.command_exec",
            severity="medium",
            message=f"DEX bytecode imports OS command execution primitive(s): {', '.join(sorted(cmd_exec))}",
            evidence={
                "apis": sorted(cmd_exec),
                "dex_files": cmd_dexes,
                **summary_meta,
            },
        ))
    if root_probes:
        findings.append(Finding(
            rule="dex.root_probe",
            severity="low",
            message=f"DEX string table contains {len(root_probes)} su/root probe indicator(s)",
            evidence={
                "indicators": sorted(root_probes)[:10],
                "dex_files": root_dexes,
                **summary_meta,
            },
        ))
    if native_load:
        findings.append(Finding(
            rule="dex.native_library_load",
            severity="info",
            message=f"DEX bytecode loads native JNI libraries via {', '.join(sorted(native_load))}",
            evidence={
                "apis": sorted(native_load),
                "dex_files": native_dexes,
                **summary_meta,
            },
        ))

    return FindingsDoc(findings=findings, authority="enrichment")


# --------------------------------------------------------------------------- #
# 3. WebAssembly (\x00asm\x01\x00\x00\x00) ULEB128 Section & WASI Import Parser
# --------------------------------------------------------------------------- #

_WASM_MAGIC = b"\x00asm"
_WASM_VERSION_1 = b"\x01\x00\x00\x00"

_WASI_FS_IMPORTS = frozenset({
    "path_open",
    "path_create_directory",
    "path_remove_directory",
    "path_unlink_file",
    "path_rename",
    "path_symlink",
    "path_link",
    "path_readlink",
    "path_filestat_get",
    "path_filestat_set_size",
    "path_filestat_set_times",
})

_WASI_PROC_ENV_IMPORTS = frozenset({
    "proc_exit",
    "proc_raise",
    "environ_get",
    "environ_sizes_get",
    "args_get",
    "args_sizes_get",
})

_HOST_EXEC_IMPORTS = frozenset({
    "system",
    "popen",
    "execve",
    "execl",
    "execvp",
    "execv",
    "fork",
    "posix_spawn",
    "proc_exec",
    "proc_exec2",
    "emscripten_run_script",
    "emscripten_run_script_int",
    "emscripten_run_script_string",
})


def _read_uleb128(buf: mmap.mmap | bytes | memoryview, pos: int, limit: int, max_bits: int = 32) -> tuple[int, int]:
    result = 0
    shift = 0
    max_bytes = (max_bits + 6) // 7
    count = 0
    while True:
        if pos >= limit:
            raise RuntimeError("audit_wasm_module: truncated ULEB128 integer")
        byte = buf[pos]
        pos += 1
        count += 1
        if count > max_bytes:
            raise RuntimeError("audit_wasm_module: ULEB128 integer exceeds bit width")
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7


def _skip_sleb128(buf: mmap.mmap | bytes | memoryview, pos: int, limit: int, max_bytes: int = 5) -> int:
    for _ in range(max_bytes):
        if pos >= limit:
            raise RuntimeError("audit_wasm_module: truncated SLEB128 heaptype")
        byte = buf[pos]
        pos += 1
        if not (byte & 0x80):
            return pos
    raise RuntimeError("audit_wasm_module: SLEB128 exceeds bit width")


def _skip_wasm_limits(buf: mmap.mmap | bytes | memoryview, pos: int, limit: int) -> int:
    flags, pos = _read_uleb128(buf, pos, limit, 32)
    _initial, pos = _read_uleb128(buf, pos, limit, 64)
    if flags & 0x01:
        _maximum, pos = _read_uleb128(buf, pos, limit, 64)
    return pos


def _skip_wasm_valtype(buf: mmap.mmap | bytes | memoryview, pos: int, limit: int) -> int:
    if pos >= limit:
        raise RuntimeError("audit_wasm_module: truncated valtype")
    tag = buf[pos]
    pos += 1
    # Typed-function-references / WasmGC nullable (0x63) & non-null (0x64) heaptype s33
    if tag in (0x63, 0x64):
        pos = _skip_sleb128(buf, pos, limit, 5)
    return pos


def _parse_wasm_imports_section(
    buf: mmap.mmap | bytes | memoryview, pos: int, sec_end: int
) -> list[tuple[str, str, int]]:
    count, pos = _read_uleb128(buf, pos, sec_end, 32)
    imports: list[tuple[str, str, int]] = []
    for _ in range(count):
        mod_len, pos = _read_uleb128(buf, pos, sec_end, 32)
        if pos + mod_len > sec_end:
            raise RuntimeError("audit_wasm_module: import module name exceeds section bounds")
        mod_name = bytes(buf[pos : pos + mod_len]).decode("utf-8", "replace")
        pos += mod_len

        fld_len, pos = _read_uleb128(buf, pos, sec_end, 32)
        if pos + fld_len > sec_end:
            raise RuntimeError("audit_wasm_module: import field name exceeds section bounds")
        fld_name = bytes(buf[pos : pos + fld_len]).decode("utf-8", "replace")
        pos += fld_len

        if pos >= sec_end:
            raise RuntimeError("audit_wasm_module: missing import descriptor kind")
        kind = buf[pos]
        pos += 1

        if kind == 0x00:  # func: typeidx
            _type_idx, pos = _read_uleb128(buf, pos, sec_end, 32)
        elif kind == 0x01:  # table: reftype + limits
            pos = _skip_wasm_valtype(buf, pos, sec_end)
            pos = _skip_wasm_limits(buf, pos, sec_end)
        elif kind == 0x02:  # mem: limits (supports 32/64/shared flags)
            pos = _skip_wasm_limits(buf, pos, sec_end)
        elif kind == 0x03:  # global: valtype + mutability
            pos = _skip_wasm_valtype(buf, pos, sec_end)
            if pos >= sec_end:
                raise RuntimeError("audit_wasm_module: missing global mutability byte")
            pos += 1
        elif kind == 0x04:  # tag (exception-handling): attribute (1B) + typeidx
            if pos >= sec_end:
                raise RuntimeError("audit_wasm_module: missing tag attribute byte")
            pos += 1
            _type_idx, pos = _read_uleb128(buf, pos, sec_end, 32)
        else:
            raise RuntimeError(f"audit_wasm_module: unknown import kind 0x{kind:02x}")

        imports.append((mod_name, fld_name, kind))
    return imports


@REG.tool
def audit_wasm_module(
    f: Annotated[tools_re.ArtifactPath, Domain("wasm")],
) -> Annotated[FindingsDoc, Domain("findings:wasm")]:
    """Format-authoritative pure-stdlib WebAssembly section & WASI capability auditor."""
    path = Path(str(f))
    try:
        file_size = path.stat().st_size
    except OSError as exc:
        raise RuntimeError(f"audit_wasm_module: unreadable file {path.name}: {exc}") from exc
    if file_size < 8:
        raise RuntimeError(f"audit_wasm_module: file too small ({file_size}B < 8B): {path.name}")

    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    mm: mmap.mmap | None = None
    try:
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        if mm[:4] != _WASM_MAGIC:
            raise RuntimeError(f"audit_wasm_module: invalid Wasm magic in {path.name}")
        version = mm[4:8]
        if version != _WASM_VERSION_1:
            raise RuntimeError(f"audit_wasm_module: unsupported Wasm version {version!r} in {path.name}")

        pos = 8
        section_ids: list[int] = []
        imports: list[tuple[str, str, int]] = []
        while pos < file_size:
            sec_id = mm[pos]
            pos += 1
            if sec_id > 13:
                raise RuntimeError(f"audit_wasm_module: invalid section id {sec_id} in {path.name}")
            payload_len, pos = _read_uleb128(mm, pos, file_size, 32)
            sec_end = pos + payload_len
            if sec_end > file_size:
                raise RuntimeError(f"audit_wasm_module: truncated section {sec_id} in {path.name}")
            section_ids.append(sec_id)
            if sec_id == 2:
                imports.extend(_parse_wasm_imports_section(mm, pos, sec_end))
            pos = sec_end
    finally:
        if mm is not None:
            mm.close()
        os.close(fd)

    sock_caps: set[str] = set()
    fs_caps: set[str] = set()
    proc_env_caps: set[str] = set()
    host_exec_caps: set[str] = set()
    cap_modules: set[str] = set()

    for mod_name, fld_name, _kind in imports:
        base_fld = fld_name.lstrip("_")
        is_wasi_mod = mod_name.startswith("wasi")
        if base_fld in _HOST_EXEC_IMPORTS or (
            is_wasi_mod and ("command" in base_fld or base_fld.startswith("proc_exec"))
        ):
            host_exec_caps.add(f"{mod_name}.{fld_name}")
            cap_modules.add(mod_name)
        if base_fld.startswith("sock_") or (is_wasi_mod and "socket" in base_fld):
            sock_caps.add(f"{mod_name}.{fld_name}")
            cap_modules.add(mod_name)
        elif base_fld in _WASI_FS_IMPORTS or (is_wasi_mod and base_fld.startswith("path_")):
            fs_caps.add(f"{mod_name}.{fld_name}")
            cap_modules.add(mod_name)
        elif base_fld in _WASI_PROC_ENV_IMPORTS:
            proc_env_caps.add(f"{mod_name}.{fld_name}")
            cap_modules.add(mod_name)

    findings: list[Finding] = []
    all_wasi = sorted(sock_caps | fs_caps | proc_env_caps | host_exec_caps)
    if all_wasi:
        wasi_sev = "high" if sock_caps or host_exec_caps else "medium"
        findings.append(Finding(
            rule="wasm.wasi_capability",
            severity=wasi_sev,
            message=f"Wasm module imports {len(all_wasi)} WASI/host capability function(s)",
            evidence={
                "capabilities": all_wasi[:20],
                "socket": sorted(sock_caps),
                "filesystem": sorted(fs_caps),
                "process_env": sorted(proc_env_caps),
                "host_exec": sorted(host_exec_caps),
                "modules": sorted(cap_modules),
                "imports_total": len(imports),
                "sections": section_ids,
            },
        ))

    return FindingsDoc(findings=findings, authority="format")


# Latency p90 starts strictly at None; populated exclusively from latency_ledger.jsonl.
tools_re.TOOL_P90["audit_ooxml_package"] = None
tools_re.TOOL_P90["audit_apk_dex_bytecode"] = None
tools_re.TOOL_P90["audit_wasm_module"] = None
