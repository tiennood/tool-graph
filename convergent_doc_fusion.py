"""convergent_doc_fusion.py -- Multi-branch document/phishing fusion & stacked extraction bridge.

Converges previously isolated document enrichment leaves (`pdf_active`, `ole2`,
`rtf_eml`, `lnk`, `iocs`, `yarax_builtin`) via zero-weight Boolean set-algebra
MITRE ATT&CK kill-chain corroboration, and provides a stacked payload extraction
bridge (`extract_doc_embedded_payload`) that descends from PDF `/EmbeddedFile`,
RTF `\\objdata`, or EML MIME attachments directly into `ArtifactPath@blob` for
downstream binary/shellcode/PE analysis.

Strict invariants:
  - Zero hand-tuned weights, scores, or float literals.
  - `tools_re.TOOL_P90[name] = None` for every registered `@REG.tool`.
  - Strict 64 MiB anti-bomb cap & `finally:` teardown for immediate Windows `unlink()`.
  - Thread-safe under `wave_executor` and `parallel_batch`.
"""
import importlib
import mmap
import os
import struct
import tempfile
import threading
from email import policy as email_policy
from email.parser import BytesParser
from pathlib import Path
from typing import Annotated, Any

import cache
import hashing
import office_rtf_ole_audit as _rtf_eml
import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_MAX_EXTRACT_BYTES = 64 * 1024 * 1024
_PEEK_BYTES = 512

_MUPDF_MOD: Any = None
_MUPDF_TRIED = False
_MUPDF_LOCK = threading.Lock()

# Zero-weight deterministic kill-chain category sets (exact upstream rule IDs).
_AUTO_EXEC_RULES = frozenset({
    "pdf.active.auto_action",
    "pdf.active.javascript",
    "pdf.active.launch",
    "ole2.vba_macro",
    "ole2.msi.custom_action",
    "rtf.active_object",
    "rtf.equation_editor_exploit",
    "lnk.lolbin_exec",
    "ooxml.vba_macro",
    "ooxml.external_template",
    "ooxml.formula_injection",
})

_EMBEDDED_PAYLOAD_RULES = frozenset({
    "pdf.active.embedded_file",
    "ole2.ole10native",
    "rtf.embedded_ole_pe",
    "eml.dangerous_attachment",
})

_NETWORK_C2_RULES = frozenset({
    "ioc.c2_url",
    "ioc.webhook_exfil",
    "ioc.tor_onion",
    "ioc.public_ipv4",
    "pdf.active.suspicious_uri",
    "eml.suspicious_links",
    "lnk.unc_target",
})

_PHISHING_SPOOF_RULES = frozenset({
    "eml.reply_to_spoof",
    "lnk.icon_spoof",
    "lnk.hidden_window",
    "rtf.obfuscated_control",
})

_EXPLOIT_RULES = frozenset({
    "rtf.equation_editor_exploit",
    "pdf.active.javascript",
    "pdf.active.launch",
    "ole2.anomalous_entropy",
})

_PRIORITY_EXTS = frozenset({
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta",
    ".msi", ".lnk", ".iso", ".jar", ".bin", ".dat", ".docm", ".xlsm",
})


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


def _coerce_findings(doc: Any) -> FindingsDoc:
    if isinstance(doc, FindingsDoc):
        return doc
    if isinstance(doc, dict):
        return FindingsDoc.model_validate(doc)
    return FindingsDoc(findings=[])


def _fuse_doc_branches(branch_docs: list[tuple[str, Any]]) -> FindingsDoc:
    """Zero-weight Boolean set-algebra kill-chain fusion over document branches."""
    all_rules: set[str] = set()
    high_med_branches: set[str] = set()
    yara_rules: set[str] = set()
    branch_rule_map: dict[str, list[str]] = {}

    for branch_name, raw_doc in branch_docs:
        doc = _coerce_findings(raw_doc)
        matched = sorted({f.rule for f in doc.findings})
        if matched:
            branch_rule_map[branch_name] = matched
            all_rules.update(matched)
        for finding in doc.findings:
            if finding.severity in ("high", "medium"):
                high_med_branches.add(branch_name)
            if finding.rule.startswith(("yarax.", "yara.")):
                yara_rules.add(finding.rule)

    auto_hits = sorted(all_rules & _AUTO_EXEC_RULES)
    payload_hits = sorted(all_rules & _EMBEDDED_PAYLOAD_RULES)
    net_hits = sorted(all_rules & _NETWORK_C2_RULES)
    spoof_hits = sorted(all_rules & _PHISHING_SPOOF_RULES)
    exploit_hits = sorted((all_rules & _EXPLOIT_RULES) | yara_rules)

    findings: list[Finding] = []

    if auto_hits and (payload_hits or net_hits):
        trigger = sorted(set(auto_hits + payload_hits + net_hits))
        findings.append(Finding(
            rule="killchain.doc.staged_dropper",
            severity="high",
            message=(
                "Converged document kill-chain: active execution combined with "
                "embedded payload or external C2/exfil IOC"
            ),
            evidence={
                "mitre": ["T1204", "T1059", "T1105"],
                "auto_exec": auto_hits,
                "embedded_payload": payload_hits,
                "network_iocs": net_hits,
                "trigger_rules": trigger,
                "corroborated_branches": sorted(branch_rule_map),
            },
        ))

    if exploit_hits and (auto_hits or payload_hits) and len(branch_rule_map) >= 2:
        trigger = sorted(set(exploit_hits + auto_hits + payload_hits))
        findings.append(Finding(
            rule="killchain.doc.exploit_weaponized",
            severity="high",
            message=(
                "Converged weaponized document: exploit/YARA detection corroborated "
                "across independent analysis branches"
            ),
            evidence={
                "mitre": ["T1203"],
                "exploit_or_yara": exploit_hits[:10],
                "auto_exec": auto_hits,
                "embedded_payload": payload_hits,
                "trigger_rules": trigger[:12],
                "corroborated_branches": sorted(branch_rule_map),
            },
        ))

    if spoof_hits and (auto_hits or payload_hits or net_hits):
        trigger = sorted(set(spoof_hits + auto_hits + payload_hits + net_hits))
        findings.append(Finding(
            rule="killchain.doc.phishing_lure_exec",
            severity="high",
            message=(
                "Converged phishing lure: social-engineering spoofing paired with "
                "executable payload, LOLBin, or suspicious C2 link"
            ),
            evidence={
                "mitre": ["T1566"],
                "spoof_indicators": spoof_hits,
                "execution_or_payload": sorted(set(auto_hits + payload_hits + net_hits))[:10],
                "trigger_rules": trigger[:12],
                "corroborated_branches": sorted(branch_rule_map),
            },
        ))

    if len(high_med_branches) >= 2 and not findings:
        trigger = sorted(all_rules)
        findings.append(Finding(
            rule="killchain.doc.corroborated_multi_branch",
            severity="medium",
            message=(
                f"{len(high_med_branches)} independent document/IOC/YARA branches "
                f"corroborated elevated-severity findings"
            ),
            evidence={
                "trigger_rules": trigger[:12],
                "corroborated_branches": sorted(high_med_branches),
                "branch_rules": branch_rule_map,
            },
        ))

    # Deduplicate upstream findings by (rule, message) and append after kill-chain rules.
    seen_up: set[tuple[str, str]] = {(f.rule, f.message) for f in findings}
    for _branch_name, raw_doc in branch_docs:
        doc = _coerce_findings(raw_doc)
        for uf in doc.findings:
            key = (uf.rule, uf.message)
            if key not in seen_up:
                seen_up.add(key)
                findings.append(uf)

    return FindingsDoc(findings=findings, authority="format")


# --------------------------------------------------------------------------- #
# 1. Multi-Input Convergent Document/Phishing Fusion Nodes (#289)
# --------------------------------------------------------------------------- #


@REG.tool
def converge_pdf_threat(
    pdf_doc: Annotated[FindingsDoc, Domain("enrich:findings:pdf_active")],
    iocs_doc: Annotated[FindingsDoc, Domain("enrich:findings:iocs")],
    yara_doc: Annotated[FindingsDoc, Domain("enrich:findings:yarax_builtin")],
) -> Annotated[FindingsDoc, Domain("converged:doc_pdf")]:
    """Converge PDF active-stream, network IOC, and YARA-X findings."""
    return _fuse_doc_branches([
        ("pdf_active", pdf_doc),
        ("iocs", iocs_doc),
        ("yarax_builtin", yara_doc),
    ])


@REG.tool
def converge_office_threat(
    ole2_doc: Annotated[FindingsDoc, Domain("enrich:findings:ole2")],
    iocs_doc: Annotated[FindingsDoc, Domain("enrich:findings:iocs")],
    yara_doc: Annotated[FindingsDoc, Domain("enrich:findings:yarax_builtin")],
) -> Annotated[FindingsDoc, Domain("converged:doc_office")]:
    """Converge OLE2/MSI, network IOC, and YARA-X findings."""
    return _fuse_doc_branches([
        ("ole2", ole2_doc),
        ("iocs", iocs_doc),
        ("yarax_builtin", yara_doc),
    ])


@REG.tool
def converge_rtf_eml_threat(
    rtf_eml_doc: Annotated[FindingsDoc, Domain("enrich:findings:rtf_eml")],
    iocs_doc: Annotated[FindingsDoc, Domain("enrich:findings:iocs")],
    yara_doc: Annotated[FindingsDoc, Domain("enrich:findings:yarax_builtin")],
) -> Annotated[FindingsDoc, Domain("converged:doc_message")]:
    """Converge RTF/EML, network IOC, and YARA-X findings."""
    return _fuse_doc_branches([
        ("rtf_eml", rtf_eml_doc),
        ("iocs", iocs_doc),
        ("yarax_builtin", yara_doc),
    ])


# --------------------------------------------------------------------------- #
# 2. Stacked Document -> Embedded Binary Payload Extraction Bridge
# --------------------------------------------------------------------------- #


def _cache_dir_for(src: Path) -> Path:
    fp = hashing.fingerprint(src).replace(":", "_")
    return Path(tempfile.gettempdir()) / "rg_cache" / f"doc_payload_{fp}"


def _cached_payload_file(src: Path) -> Path | None:
    d = _cache_dir_for(src)
    if not cache.is_fresh(d):
        return None
    files = sorted(p for p in d.iterdir() if p.is_file() and not p.is_symlink())
    if not files:
        return None
    cache.touch(d)
    return files[0]


def _doc_payload_cached(sample: str) -> bool:
    try:
        return _cached_payload_file(Path(str(sample))) is not None
    except OSError:
        return False


def _find_pe_offset(data: bytes) -> int:
    pos = 0
    end = len(data)
    while pos < end:
        idx = data.find(b"MZ", pos)
        if idx < 0 or idx + 64 > end:
            return -1
        pe_off, = struct.unpack_from("<I", data, idx + 60)
        if 64 <= pe_off <= 4096 and idx + pe_off + 4 <= end and data[idx + pe_off : idx + pe_off + 4] == b"PE\x00\x00":
            return idx
        pos = idx + 2
    return -1


def _rank_payload(name: str, data: bytes) -> tuple[int, int]:
    """Lower rank tuple wins: PE/ELF > dangerous ext > ZIP/OLE > generic blob."""
    if _find_pe_offset(data[:4096]) >= 0 or data.startswith(b"\x7fELF"):
        return (0, -len(data))
    if Path(name.lower()).suffix in _PRIORITY_EXTS:
        return (1, -len(data))
    if data.startswith((b"PK\x03\x04", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")):
        return (2, -len(data))
    return (3, -len(data))


def _extract_from_pdf(path: Path, file_size: int) -> tuple[str, bytes] | None:
    pymupdf = _get_pymupdf()
    if pymupdf is None:
        return None
    candidates: list[tuple[tuple[int, int], str, bytes]] = []
    with _MUPDF_LOCK:
        doc: Any = None
        try:
            if file_size <= _MAX_EXTRACT_BYTES:
                doc = pymupdf.open(str(path))
            else:
                with path.open("rb") as fh:
                    doc = pymupdf.open(stream=fh.read(_MAX_EXTRACT_BYTES), filetype="pdf")
            for name in list(doc.embfile_names())[:32]:
                payload = doc.embfile_get(name) or b""
                if not payload or len(payload) > _MAX_EXTRACT_BYTES:
                    continue
                candidates.append((_rank_payload(name, payload), name, payload))
        except Exception:
            return None
        finally:
            if doc is not None:
                doc.close()
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    _rank, name, data = candidates[0]
    return name, data


def _extract_from_rtf(raw: bytes) -> tuple[str, bytes] | None:
    blobs = _rtf_eml._extract_rtf_objdata_blobs(raw)
    candidates: list[tuple[tuple[int, int], str, bytes]] = []
    for idx, blob in enumerate(blobs):
        if not blob or len(blob) > _MAX_EXTRACT_BYTES:
            continue
        pe_off = _find_pe_offset(blob)
        if pe_off >= 0:
            carved = blob[pe_off:]
            candidates.append(((0, -len(carved)), f"rtf_objdata_{idx}.exe", carved))
        else:
            candidates.append((_rank_payload(f"rtf_objdata_{idx}.bin", blob), f"rtf_objdata_{idx}.bin", blob))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    _rank, name, data = candidates[0]
    return name, data


def _extract_from_eml(raw: bytes) -> tuple[str, bytes] | None:
    try:
        msg = BytesParser(policy=email_policy.default).parsebytes(raw)
    except Exception:
        return None
    candidates: list[tuple[tuple[int, int], str, bytes]] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        fname = part.get_filename() or ""
        if not fname:
            continue
        payload = part.get_payload(decode=True) or b""
        if not payload or len(payload) > _MAX_EXTRACT_BYTES:
            continue
        candidates.append((_rank_payload(fname, payload), fname, payload))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    _rank, name, data = candidates[0]
    return name, data


def _commit_extracted(src: Path, name: str, payload: bytes) -> str:
    safe_name = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in Path(name).name)
    if not safe_name or safe_name in (".", ".."):
        safe_name = "doc_payload.bin"
    cache_dir = _cache_dir_for(src)
    if cache_dir.exists():
        cache.evict([cache_dir])
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache.maybe_cleanup()
    dest = cache_dir / safe_name
    tmp = cache_dir / f".tmp_{os.getpid()}_{threading.get_ident()}_{safe_name}"
    try:
        tmp.write_bytes(payload)
        os.replace(tmp, dest)
    except Exception:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        raise
    return str(dest)


@REG.tool(tier="fast_static", cache_probe=_doc_payload_cached)
def extract_doc_embedded_payload(
    f: Annotated[tools_re.ArtifactPath, Domain("family:document")],
) -> Annotated[tools_re.ArtifactPath, Domain("blob:doc_payload")]:
    """Stacked extraction bridge: extract embedded binary payload from PDF/RTF -> blob:doc_payload."""
    src = Path(str(f))
    try:
        file_size = src.stat().st_size
    except OSError as exc:
        raise RuntimeError(f"extract_doc_embedded_payload: unreadable {src.name}: {exc}") from exc
    if file_size < 5:
        raise RuntimeError(f"extract_doc_embedded_payload: file too small {src.name}")

    hit = _cached_payload_file(src)
    if hit is not None:
        return str(hit)

    fd = os.open(str(src), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    mm: mmap.mmap | None = None
    try:
        head = os.read(fd, _PEEK_BYTES)
        if b"%PDF" in head[:16]:
            extracted = _extract_from_pdf(src, file_size)
        else:
            kind = _rtf_eml._detect_rtf_or_eml(head)
            if kind != "rtf":
                raise RuntimeError(
                    f"extract_doc_embedded_payload: {src.name} is not a PDF or RTF container"
                )
            scan_len = min(file_size, _MAX_EXTRACT_BYTES)
            mm = mmap.mmap(fd, scan_len, access=mmap.ACCESS_READ)
            raw = mm[:scan_len]
            extracted = _extract_from_rtf(raw)
    finally:
        if mm is not None:
            mm.close()
        os.close(fd)

    if extracted is None:
        raise RuntimeError(f"extract_doc_embedded_payload: no embedded payload found in {src.name}")
    name, payload = extracted
    return _commit_extracted(src, name, payload)


@REG.tool(tier="fast_static", cache_probe=_doc_payload_cached)
def extract_eml_attachment(
    f: Annotated[tools_re.ArtifactPath, Domain("eml")],
) -> Annotated[tools_re.ArtifactPath, Domain("blob:doc_payload")]:
    """Stacked extraction bridge: extract priority MIME attachment from EML -> blob:doc_payload."""
    src = Path(str(f))
    try:
        file_size = src.stat().st_size
    except OSError as exc:
        raise RuntimeError(f"extract_eml_attachment: unreadable {src.name}: {exc}") from exc
    if file_size < 5:
        raise RuntimeError(f"extract_eml_attachment: file too small {src.name}")

    hit = _cached_payload_file(src)
    if hit is not None:
        return str(hit)

    fd = os.open(str(src), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    mm: mmap.mmap | None = None
    try:
        head = os.read(fd, _PEEK_BYTES)
        if _rtf_eml._detect_rtf_or_eml(head) != "eml":
            raise RuntimeError(f"extract_eml_attachment: {src.name} is not an EML message")
        scan_len = min(file_size, _MAX_EXTRACT_BYTES)
        mm = mmap.mmap(fd, scan_len, access=mmap.ACCESS_READ)
        raw = mm[:scan_len]
        extracted = _extract_from_eml(raw)
    finally:
        if mm is not None:
            mm.close()
        os.close(fd)

    if extracted is None:
        raise RuntimeError(f"extract_eml_attachment: no MIME attachment found in {src.name}")
    name, payload = extracted
    return _commit_extracted(src, name, payload)


# Latency p90 starts strictly at None; populated exclusively from latency_ledger.jsonl.
tools_re.TOOL_P90["converge_pdf_threat"] = None
tools_re.TOOL_P90["converge_office_threat"] = None
tools_re.TOOL_P90["converge_rtf_eml_threat"] = None
tools_re.TOOL_P90["extract_doc_embedded_payload"] = None
tools_re.TOOL_P90["extract_eml_attachment"] = None
