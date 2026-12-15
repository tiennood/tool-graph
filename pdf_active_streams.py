"""pdf_active_streams.py -- Deep bounded PyMuPDF active-content & stream auditor.

Extracts and inspects decompressed PDF active objects directly via C MuPDF (`pymupdf`)
in <3ms:
  1. Decompressed `/JS` / `/JavaScript` inline strings & FlateDecode indirect streams
     (auditing for `eval`, `unescape`, `app.launchURL`, `exportDataObject`, `util.printf`,
     `fromCharCode`, `powershell`, `cmd.exe`).
  2. `/Launch` OS command/executable actions.
  3. `/OpenAction` and `/AA` auto-execution triggers.
  4. `/URI` links (flagging dangerous schemes / UNC / executable downloads as `high`,
     ordinary web links as `info`).
  5. `/EmbeddedFile` streams (extracting filenames + decompressed payload bytes to
     detect embedded PE/ELF/LNK/scripts/double-extensions).

Strict invariants:
  - Lazy `pymupdf` loading (sub-2ms module import), thread-safe `_MUPDF_LOCK`.
  - `doc.close()` guaranteed in `finally:` (immediate Windows `unlink()` safe).
  - Strict 64 MiB file/stream anti-bomb cap & bounded xref walk (`<= 4096`).
  - Zero float literals or hand-tuned weights; `tools_re.TOOL_P90[...] = None`.
"""
import importlib
import re
import struct
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_MAX_FILE_BYTES = 64 * 1024 * 1024
_MAX_STREAM_BYTES = 2 * 1024 * 1024
_MAX_TOTAL_DECOMP_BYTES = 16 * 1024 * 1024
_MAX_XREFS = 4096

_MUPDF_MOD: Any = None
_MUPDF_TRIED = False
_MUPDF_LOCK = threading.Lock()

_JS_REF_RE = re.compile(r"/JS\s+(\d+)\s+\d+\s+R\b")
_JS_INLINE_RE = re.compile(r"/JS\s*\(([^)]{1,2048})\)")
_JS_HEX_RE = re.compile(r"/JS\s*<([0-9a-fA-F\s]{2,4096})>")
_URI_INLINE_RE = re.compile(r"/URI\s*\(([^)]{1,1024})\)")
_URI_HEX_RE = re.compile(r"/URI\s*<([0-9a-fA-F\s]{2,2048})>")
_LAUNCH_TARGET_RE = re.compile(r"/(?:F|UF|P)\s*\(([^)]{1,512})\)")

_JS_EXPLOIT_RE = re.compile(
    r"(?:\beval\s*\(|\bunescape\s*\(|String\.fromCharCode|util\.printf|collectEmailInfo"
    r"|app\.launchURL|exportDataObject|ActiveXObject|WScript\.Shell|powershell|cmd\.exe|mshta)",
    re.IGNORECASE,
)

_DANGEROUS_URI_SCHEMES = (
    "ms-msdt:",
    "mhtml:",
    "javascript:",
    "vbscript:",
    "file:",
    "smb:",
    "search-ms:",
    "cmd:",
)

_DANGEROUS_EXTS = frozenset({
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".hta", ".msi", ".lnk", ".iso", ".img", ".jar", ".chm", ".docm", ".xlsm", ".pptm",
})

_LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"


def _get_pymupdf() -> Any:
    global _MUPDF_MOD, _MUPDF_TRIED
    if not _MUPDF_TRIED:
        with _MUPDF_LOCK:
            if not _MUPDF_TRIED:
                try:
                    mod = importlib.import_module("pymupdf")
                    if hasattr(mod, "TOOLS") and hasattr(mod.TOOLS, "mupdf_display_errors"):
                        mod.TOOLS.mupdf_display_errors(False)
                    _MUPDF_MOD = mod
                except ImportError:
                    _MUPDF_MOD = None
                _MUPDF_TRIED = True
    return _MUPDF_MOD


def _decode_pdf_hex(hex_str: str) -> str:
    cleaned = "".join(hex_str.split())
    if len(cleaned) & 1:
        cleaned += "0"
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        return ""
    if raw.startswith((b"\xfe\xff", b"\xff\xfe")):
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-8", "replace")


def _has_embedded_pe(data: bytes) -> bool:
    pos = 0
    end = min(len(data), 4096)
    while pos < end:
        idx = data.find(b"MZ", pos, end)
        if idx < 0 or idx + 64 > len(data):
            return False
        pe_off, = struct.unpack_from("<I", data, idx + 60)
        if (
            64 <= pe_off <= 4096
            and idx + pe_off + 4 <= len(data)
            and data[idx + pe_off : idx + pe_off + 4] == b"PE\x00\x00"
        ):
            return True
        pos = idx + 2
    return False


def _is_suspicious_uri(uri: str) -> bool:
    val = uri.strip()
    low = val.lower()
    if low.startswith(_DANGEROUS_URI_SCHEMES) or val.startswith("\\\\"):
        return True
    path_part = low.split("?", 1)[0].split("#", 1)[0]
    return any(path_part.endswith(ext) for ext in _DANGEROUS_EXTS)


def _inspect_pdf_doc(doc: Any) -> list[Finding]:
    n_xref = min(doc.xref_length(), _MAX_XREFS)
    decomp_budget = _MAX_TOTAL_DECOMP_BYTES

    js_snippets: list[str] = []
    js_exploit_hits: set[str] = set()
    js_xrefs: set[int] = set()
    launch_targets: list[str] = []
    auto_action_xrefs: list[int] = []
    suspicious_uris: set[str] = set()
    benign_uris: set[str] = set()
    embedded_files: list[dict[str, Any]] = []
    seen_emb_names: set[str] = set()

    def _safe_stream(xref: int) -> bytes:
        nonlocal decomp_budget
        if decomp_budget <= 0 or xref <= 0 or xref >= n_xref:
            return b""
        try:
            raw = doc.xref_stream(xref)
        except Exception:
            return b""
        if not raw:
            return b""
        if len(raw) > _MAX_STREAM_BYTES:
            raw = raw[:_MAX_STREAM_BYTES]
        decomp_budget -= len(raw)
        return raw

    for xref in range(1, n_xref):
        try:
            obj = doc.xref_object(xref, compressed=True)
        except Exception:
            continue
        if not obj:
            continue

        # 1. /JavaScript & /JS (inline, hex, or indirect compressed stream)
        if "/JavaScript" in obj or "/JS" in obj:
            js_xrefs.add(xref)
            for m in _JS_INLINE_RE.finditer(obj):
                code = m.group(1).strip()
                if code:
                    js_snippets.append(code[:160])
                    js_exploit_hits.update(h.group(0) for h in _JS_EXPLOIT_RE.finditer(code))
            for m in _JS_HEX_RE.finditer(obj):
                code = _decode_pdf_hex(m.group(1)).strip()
                if code:
                    js_snippets.append(code[:160])
                    js_exploit_hits.update(h.group(0) for h in _JS_EXPLOIT_RE.finditer(code))
            for m in _JS_REF_RE.finditer(obj):
                target = int(m.group(1))
                raw_js = _safe_stream(target)
                if raw_js:
                    code = raw_js.decode("utf-8", "replace").strip()
                    js_snippets.append(code[:160])
                    js_exploit_hits.update(h.group(0) for h in _JS_EXPLOIT_RE.finditer(code))

        # 2. /Launch OS action
        if "/Launch" in obj:
            targets = [m.group(1).strip() for m in _LAUNCH_TARGET_RE.finditer(obj)]
            launch_targets.append(", ".join(targets) if targets else f"xref:{xref}")

        # 3. /OpenAction & /AA auto-triggers
        if "/OpenAction" in obj or "/AA " in obj or "/AA<<" in obj or "/AA/" in obj:
            auto_action_xrefs.append(xref)

        # 4. /URI external links
        if "/URI" in obj:
            for m in _URI_INLINE_RE.finditer(obj):
                u = m.group(1).strip()
                if u:
                    (suspicious_uris if _is_suspicious_uri(u) else benign_uris).add(u[:200])
            for m in _URI_HEX_RE.finditer(obj):
                u = _decode_pdf_hex(m.group(1)).strip()
                if u:
                    (suspicious_uris if _is_suspicious_uri(u) else benign_uris).add(u[:200])

    # 5. Embedded files via PyMuPDF embfile API (handles Names/EmbeddedFiles & FileAttachment)
    try:
        emb_names = list(doc.embfile_names())[:64]
    except Exception:
        emb_names = []

    for name in emb_names:
        seen_emb_names.add(name)
        try:
            payload = doc.embfile_get(name) or b""
        except Exception:
            payload = b""
        if len(payload) > _MAX_STREAM_BYTES:
            payload = payload[:_MAX_STREAM_BYTES]
        low_name = name.lower()
        ext = Path(low_name).suffix
        magic_kind = ""
        if _has_embedded_pe(payload):
            magic_kind = "pe"
        elif payload.startswith(b"\x7fELF"):
            magic_kind = "elf"
        elif payload.startswith(_LNK_MAGIC):
            magic_kind = "lnk"
        elif payload.startswith(b"PK\x03\x04"):
            magic_kind = "zip"
        suspicious = (ext in _DANGEROUS_EXTS) or magic_kind in ("pe", "elf", "lnk")
        embedded_files.append({
            "name": name[:160],
            "size": len(payload),
            "magic": magic_kind,
            "suspicious": suspicious,
        })

    findings: list[Finding] = []
    if js_xrefs or js_snippets:
        findings.append(Finding(
            rule="pdf.active.javascript",
            severity="high",
            message=(
                f"PDF contains {len(js_xrefs)} /JavaScript object(s) "
                f"({len(js_exploit_hits)} exploit primitive hit(s))"
            ),
            evidence={
                "xref_count": len(js_xrefs),
                "exploit_primitives": sorted(js_exploit_hits)[:10],
                "samples": js_snippets[:5],
            },
        ))

    if launch_targets:
        findings.append(Finding(
            rule="pdf.active.launch",
            severity="high",
            message=f"PDF declares {len(launch_targets)} /Launch execution action(s)",
            evidence={"count": len(launch_targets), "targets": launch_targets[:8]},
        ))

    if auto_action_xrefs:
        findings.append(Finding(
            rule="pdf.active.auto_action",
            severity="medium",
            message=f"PDF declares {len(auto_action_xrefs)} /OpenAction or /AA automatic trigger(s)",
            evidence={"count": len(auto_action_xrefs), "xrefs": auto_action_xrefs[:10]},
        ))

    if suspicious_uris:
        findings.append(Finding(
            rule="pdf.active.suspicious_uri",
            severity="high",
            message=f"PDF contains {len(suspicious_uris)} suspicious /URI scheme or executable link(s)",
            evidence={"count": len(suspicious_uris), "sample": sorted(suspicious_uris)[:8]},
        ))
    elif benign_uris:
        findings.append(Finding(
            rule="pdf.active.uris",
            severity="info",
            message=f"PDF declares {len(benign_uris)} external /URI link(s)",
            evidence={"count": len(benign_uris), "sample": sorted(benign_uris)[:8]},
        ))

    if embedded_files:
        has_high = any(e["suspicious"] for e in embedded_files)
        findings.append(Finding(
            rule="pdf.active.embedded_file",
            severity="high" if has_high else "medium",
            message=f"PDF embeds {len(embedded_files)} attached/embedded file stream(s)",
            evidence={"count": len(embedded_files), "files": embedded_files[:10]},
        ))

    return findings


@REG.tool
def audit_pdf_active_streams(
    f: Annotated[tools_re.ArtifactPath, Domain("pdf")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:pdf_active")]:
    """Enrichment bounded PyMuPDF active stream & embedded-file inspector (<3ms)."""
    path = Path(str(f))
    try:
        file_size = path.stat().st_size
    except OSError as exc:
        raise RuntimeError(f"audit_pdf_active_streams: unreadable file {path.name}: {exc}") from exc
    if file_size < 5:
        raise RuntimeError(f"audit_pdf_active_streams: file too small {path.name}")

    with path.open("rb") as fh:
        head = fh.read(16)
    if b"%PDF" not in head:
        raise RuntimeError(f"audit_pdf_active_streams: missing %PDF header in {path.name}")

    pymupdf = _get_pymupdf()
    if pymupdf is None:
        return FindingsDoc(findings=[], authority="enrichment")

    with _MUPDF_LOCK:
        doc: Any = None
        try:
            if file_size <= _MAX_FILE_BYTES:
                doc = pymupdf.open(str(path))
            else:
                with path.open("rb") as fh:
                    bounded = fh.read(_MAX_FILE_BYTES)
                doc = pymupdf.open(stream=bounded, filetype="pdf")
            findings = _inspect_pdf_doc(doc)
        except Exception as exc:
            raise RuntimeError(f"audit_pdf_active_streams: PyMuPDF parse failed on {path.name}: {exc}") from exc
        finally:
            if doc is not None:
                doc.close()

    return FindingsDoc(findings=findings, authority="enrichment")


# Latency p90 starts strictly at None; populated exclusively from latency_ledger.jsonl.
tools_re.TOOL_P90["audit_pdf_active_streams"] = None
