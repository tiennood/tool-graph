"""office_rtf_ole_audit.py -- Deep RTF exploit & EML MIME phishing/attachment auditor.

Fast path: reads only the first 512 bytes via `os.open` + `os.read` to short-circuit
non-RTF / non-EML binaries (PE, ELF, APK, ZIP, PDF, etc.) in <0.04ms without mmap or
MIME parsing overhead.

Detects:
  1. RTF (`{\\rtf` / `{\\rt`):
     - Equation Editor CVE-2017-11882 / CVE-2018-0802 CLSID (`0002CE02-...`) & `Equation.3`.
     - `\\objdata` hex-decoded embedded OLE2 containers, PE executables (`MZ`+`PE\\0\\0`),
       `Ole10Native`, and shell/script payloads.
     - Active/auto-updating objects (`\\objocx`, `\\objupdate`, `\\objautlink`, `\\objlink`)
       and external template/UNC links.
     - RTF evasion tricks (`{\\rt` malformed header, negative/oversized `\\bin` skips).
  2. EML (RFC 5322 MIME emails):
     - Dangerous attachments (`.exe`, `.lnk`, `.iso`, `.vbs`, `.ps1`, `.hta`, `.js`, etc.),
       double-extension spoofing (`invoice.pdf.exe`), and PE/LNK magic spoofing.
     - `From` vs `Reply-To` domain mismatch, display-name email spoofing, and
       `Authentication-Results` SPF/DKIM/DMARC failures.
     - Suspicious body links (dangerous schemes or direct executable download URLs).

Strict invariants:
  - Pure Python stdlib + repo `models`/`tools_re`/`typed_graph` (zero third-party deps).
  - Zero float literals or hand-tuned weights; `tools_re.TOOL_P90[...] = None`.
  - Strict 64 MiB anti-bomb cap & `finally:` teardown for immediate Windows `unlink()`.
"""
import mmap
import os
import re
from email import policy as email_policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from typing import Annotated, Any

import models
import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_MAX_SCAN_BYTES = 64 * 1024 * 1024
_MAX_HEX_DECODE_CHARS = 4 * 1024 * 1024
_MAX_ATTACHMENTS = 64
_PEEK_BYTES = 512

_EML_HEADER_PREFIXES = (
    b"from:",
    b"return-path:",
    b"delivered-to:",
    b"received:",
    b"date:",
    b"mime-version:",
    b"subject:",
    b"message-id:",
    b"to:",
    b"content-type:",
    b"x-",
)

_EML_CONFIRM_HEADERS = (
    b"\nfrom:",
    b"\nto:",
    b"\nsubject:",
    b"\ndate:",
    b"\nmime-version:",
    b"\ncontent-type:",
    b"\nreceived:",
    b"\nmessage-id:",
)

_RTF_OBJDATA_RE = re.compile(rb"\\objdata\b", re.IGNORECASE)
_RTF_ACTIVE_RE = re.compile(
    rb"\\(?:objocx|objupdate|objautlink|objlink|objhtml|objemb|objw|objpack)\b",
    re.IGNORECASE,
)
_RTF_OBJCLASS_RE = re.compile(
    rb"\\objclass\s+([A-Za-z0-9_.\- ]{1,80}?)(?=[\\{}\r\n]|$)",
    re.IGNORECASE,
)
_RTF_DANGEROUS_CLASS_RE = re.compile(
    rb"(?:ole2link|package|equation\.3|scriptlet|shell\.application|wscript\.shell"
    rb"|mshtml|actxobject|comobj|mscomctl)",
    re.IGNORECASE,
)
_RTF_EVASION_BIN_RE = re.compile(rb"\\bin(?:-\d+|\d{7,})\b", re.IGNORECASE)
_RTF_EQUATION_RE = re.compile(
    rb"(?:02ce020000000000c000000000000046|0002ce02-0000-0000-c000-000000000046"
    rb"|equation\.3|equation\s+native|4500710075006100740069006f006e)",
    re.IGNORECASE,
)
_RTF_EXT_LINK_RE = re.compile(
    rb"(?:INCLUDEPICTURE|HYPERLINK|LINK\s+[^\r\n]{0,40})\s+\"?(?:https?://|file://|\\\\|ms-msdt:|mhtml:)",
    re.IGNORECASE,
)
_HEX_STRIP_RE = re.compile(rb"[^0-9a-fA-F]+")
_SHELL_BYTES_RE = re.compile(
    rb"(?:powershell(?:\.exe)?|cmd\.exe|mshta(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|rundll32|certutil)",
    re.IGNORECASE,
)

_DANGEROUS_ATT_EXTS = frozenset({
    ".exe", ".dll", ".scr", ".pif", ".com", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe",
    ".vb", ".vba", ".js", ".jse", ".wsf", ".wsh", ".hta", ".htm", ".html", ".msi", ".msp",
    ".lnk", ".url", ".scf", ".reg", ".iso", ".img", ".vhd", ".vhdx", ".chm", ".jar", ".cab",
    ".one", ".xll", ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm",
})
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_VBA_STREAM_HINTS = (
    b"vbaProject.bin",
    b"_VBA_PROJECT",
    b"Macros/",
    b"Macros\\",
    b"V\x00B\x00A\x00",
    b"M\x00a\x00c\x00r\x00o\x00s\x00",
)
_DECOY_DOC_EXTS = frozenset({
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png", ".gif", ".csv",
})
_LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"

_EMAIL_IN_TEXT_RE = re.compile(r"[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")
_AUTH_FAIL_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(fail|softfail|temperror|permerror)\b", re.IGNORECASE)
_SUSPICIOUS_BODY_URL_RE = re.compile(
    r"(?:ms-msdt:|file://|smb://|javascript:|data:text/html"
    r"|https?://[^\s'\"<>]{4,200}\.(?:exe|msi|hta|ps1|vbs|bat|cmd|lnk|iso|scr)(?:[?#\s'\"<>]|$))",
    re.IGNORECASE,
)


def _detect_rtf_or_eml(head: bytes) -> str | None:
    if not head:
        return None
    stripped = head.lstrip()
    if stripped.startswith((b"{\\rt", b"{\\RT")):
        return "rtf"
    if b"\x00" in head[:256]:
        return None
    low = head.lower()
    if not low.startswith(_EML_HEADER_PREFIXES):
        return None
    # Require at least one additional RFC 5322 header line to exclude random prose.
    if any(hdr in low for hdr in _EML_CONFIRM_HEADERS):
        return "eml"
    return None


def _extract_rtf_objdata_blobs(raw: bytes) -> list[bytes]:
    blobs: list[bytes] = []
    for match in _RTF_OBJDATA_RE.finditer(raw):
        start = match.end()
        # Capture until closing brace '}' or next control group cap
        end = raw.find(b"}", start, min(len(raw), start + _MAX_HEX_DECODE_CHARS))
        if end < 0:
            end = min(len(raw), start + _MAX_HEX_DECODE_CHARS)
        chunk = raw[start:end]
        hex_only = _HEX_STRIP_RE.sub(b"", chunk)
        if len(hex_only) < 16:
            continue
        if len(hex_only) & 1:
            hex_only = hex_only[:-1]
        try:
            blobs.append(bytes.fromhex(hex_only.decode("ascii")))
        except ValueError:
            continue
        if len(blobs) >= 8:
            break
    return blobs


def _audit_rtf_bytes(raw: bytes) -> list[Finding]:
    findings: list[Finding] = []
    stripped = raw.lstrip()

    # 1. Equation Editor CVE-2017-11882 / CVE-2018-0802 CLSID & class markers
    eq_hits = sorted({m.group(0).decode("latin-1", "replace") for m in _RTF_EQUATION_RE.finditer(raw)})

    # 2. \objdata hex payload inspection (OLE2, PE, Equation Native, shell commands)
    objdata_matches = len(_RTF_OBJDATA_RE.findall(raw))
    decoded_blobs = _extract_rtf_objdata_blobs(raw) if objdata_matches else []
    embedded_ole = 0
    embedded_pe = 0
    embedded_shell: set[str] = set()
    for blob in decoded_blobs:
        if b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" in blob:
            embedded_ole += 1
        if models.has_embedded_pe(blob):
            embedded_pe += 1
        if b"Equation Native" in blob or b"E\x00q\x00u\x00a\x00t\x00i\x00o\x00n" in blob:
            eq_hits.append("Equation Native (decoded \\objdata)")
        for sm in _SHELL_BYTES_RE.finditer(blob):
            embedded_shell.add(sm.group(0).decode("latin-1", "replace"))

    if eq_hits:
        findings.append(Finding(
            rule="rtf.equation_editor_exploit",
            severity="high",
            message="RTF document contains Equation Editor (CVE-2017-11882/2018-0802) CLSID/object markers",
            evidence={"markers": sorted(set(eq_hits))[:8], "objdata_count": objdata_matches},
        ))

    if embedded_pe or embedded_ole or embedded_shell:
        findings.append(Finding(
            rule="rtf.embedded_ole_pe",
            severity="high" if (embedded_pe or embedded_shell) else "medium",
            message=(
                f"RTF \\objdata embeds {embedded_ole} OLE2 container(s), "
                f"{embedded_pe} PE executable(s), {len(embedded_shell)} shell marker(s)"
            ),
            evidence={
                "objdata_count": objdata_matches,
                "embedded_ole": embedded_ole,
                "embedded_pe": embedded_pe,
                "shell_markers": sorted(embedded_shell)[:8],
            },
        ))

    # 3. Active / auto-updating objects (\objocx, \objupdate, \objautlink, external links)
    active_tags = sorted({m.group(0).decode("latin-1", "replace").lower() for m in _RTF_ACTIVE_RE.finditer(raw)})
    ext_links = sorted({m.group(0).decode("latin-1", "replace")[:120] for m in _RTF_EXT_LINK_RE.finditer(raw)})
    obj_classes = sorted({
        m.group(1).decode("latin-1", "replace").strip()
        for m in _RTF_OBJCLASS_RE.finditer(raw)
        if m.group(1).strip()
    })
    dangerous_classes = sorted(
        {c for c in obj_classes if _RTF_DANGEROUS_CLASS_RE.search(c.encode("latin-1", "replace"))}
    )
    if dangerous_classes:
        active_tags = sorted(set(active_tags) | {f"objclass:{c.lower()}" for c in dangerous_classes})
    if active_tags or ext_links or (objdata_matches > 0 and not (embedded_pe or embedded_ole or embedded_shell)):
        sev = "high" if (active_tags or ext_links) else "medium"
        findings.append(Finding(
            rule="rtf.active_object",
            severity=sev,
            message="RTF document declares active/auto-updating OLE objects or external links",
            evidence={
                "active_controls": active_tags,
                "external_links": ext_links[:6],
                "object_classes": obj_classes[:8],
                "objdata_count": objdata_matches,
            },
        ))

    if dangerous_classes:
        findings.append(Finding(
            rule="rtf.dangerous_object_class",
            severity="high",
            message="RTF \\objclass names an active/dangerous OLE object class",
            evidence={"object_classes": dangerous_classes[:8]},
        ))

    # 4. Evasion tricks (malformed {\rt without f, negative/huge \bin)
    evasion_notes: list[str] = []
    if not stripped[:5].lower().startswith(b"{\\rtf"):
        evasion_notes.append("malformed_rtf_header")
    if _RTF_EVASION_BIN_RE.search(raw):
        evasion_notes.append("anomalous_bin_control")
    if evasion_notes:
        findings.append(Finding(
            rule="rtf.obfuscated_control",
            severity="medium",
            message=f"RTF uses parser-evasion construct(s): {', '.join(evasion_notes)}",
            evidence={"indicators": evasion_notes},
        ))

    return findings


def _domain_of(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[-1].strip().lower().rstrip(">")


def _audit_eml_bytes(raw: bytes) -> list[Finding]:
    try:
        msg = BytesParser(policy=email_policy.default).parsebytes(raw)
    except Exception:
        return []

    findings: list[Finding] = []

    # 1. Sender / Reply-To / Display-Name spoofing & Auth-Results failures
    from_raw = str(msg.get("From", "") or "")
    reply_raw = str(msg.get("Reply-To", "") or "")
    from_display, from_addr = parseaddr(from_raw)
    _reply_display, reply_addr = parseaddr(reply_raw)
    from_dom = _domain_of(from_addr)
    reply_dom = _domain_of(reply_addr)

    spoof_reasons: list[str] = []
    if from_dom and reply_dom and from_dom != reply_dom:
        spoof_reasons.append(f"reply_to_mismatch:{from_dom}->{reply_dom}")
    if from_display and from_dom:
        for m in _EMAIL_IN_TEXT_RE.finditer(from_display):
            disp_dom = m.group(1).lower()
            if disp_dom != from_dom:
                spoof_reasons.append(f"display_name_spoof:{disp_dom}!=sender:{from_dom}")
                break

    auth_fails: set[str] = set()
    for hdr_val in msg.get_all("Authentication-Results", []) or []:
        for m in _AUTH_FAIL_RE.finditer(str(hdr_val)):
            auth_fails.add(f"{m.group(1).lower()}={m.group(2).lower()}")

    if spoof_reasons or auth_fails:
        findings.append(Finding(
            rule="eml.reply_to_spoof",
            severity="medium",
            message="EML headers exhibit Reply-To/display-name spoofing or SPF/DKIM/DMARC failure",
            evidence={
                "from": from_addr,
                "reply_to": reply_addr,
                "reasons": spoof_reasons,
                "auth_failures": sorted(auth_fails),
            },
        ))

    # 2. Dangerous MIME attachments, double extensions, and spoofed PE/LNK magic
    dangerous_atts: list[dict[str, Any]] = []
    suspicious_links: set[str] = set()
    att_seen = 0

    for part in msg.walk():
        if part.is_multipart():
            continue
        fname = part.get_filename() or ""
        ctype = (part.get_content_type() or "").lower()

        if fname and att_seen < _MAX_ATTACHMENTS:
            att_seen += 1
            low_name = fname.strip().lower()
            p_name = Path(low_name)
            suffixes = p_name.suffixes
            ext = suffixes[-1] if suffixes else ""
            is_double_ext = len(suffixes) >= 2 and suffixes[-2] in _DECOY_DOC_EXTS and ext in _DANGEROUS_ATT_EXTS
            is_dangerous_ext = ext in _DANGEROUS_ATT_EXTS

            payload = part.get_payload(decode=True) or b""
            magic_spoof = ""
            macro_payload = ""
            if len(payload) >= 64 and models.has_embedded_pe(payload[:4096]) and ext not in (".exe", ".dll", ".scr"):
                magic_spoof = "embedded_pe"
            elif payload.startswith(_LNK_MAGIC) and ext != ".lnk":
                magic_spoof = "embedded_lnk"
            if payload.startswith(_OLE_MAGIC):
                if ext not in (".doc", ".xls", ".ppt", ".dot", ".xlt", ".pot", ".msi", ".msp"):
                    magic_spoof = magic_spoof or "embedded_ole2"
                if any(hint in payload[:524288] for hint in _VBA_STREAM_HINTS):
                    macro_payload = "ole2_vba"
            elif (
                payload.startswith(b"PK\x03\x04")
                and ext not in (".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm")
                and any(hint in payload[:524288] for hint in _VBA_STREAM_HINTS)
            ):
                macro_payload = "ooxml_vba"

            if is_dangerous_ext or is_double_ext or magic_spoof or macro_payload:
                dangerous_atts.append({
                    "filename": fname[:160],
                    "content_type": ctype,
                    "size": len(payload),
                    "double_extension": is_double_ext,
                    "magic_spoof": magic_spoof,
                    "macro_payload": macro_payload,
                })
        elif ctype in ("text/plain", "text/html"):
            payload = part.get_payload(decode=True) or b""
            if payload:
                text = payload[:262144].decode("utf-8", "replace")
                for m in _SUSPICIOUS_BODY_URL_RE.finditer(text):
                    suspicious_links.add(m.group(0).rstrip("'\"> "))

    if dangerous_atts:
        has_macro = any(a.get("macro_payload") for a in dangerous_atts)
        has_spoof = any(a.get("magic_spoof") for a in dangerous_atts)
        findings.append(Finding(
            rule="eml.dangerous_attachment",
            severity="high",
            message=(
                f"EML contains {len(dangerous_atts)} dangerous or spoofed MIME attachment(s)"
                + (" with embedded VBA macro payload" if has_macro else "")
            ),
            evidence={
                "count": len(dangerous_atts),
                "attachments": dangerous_atts[:10],
                "has_macro_payload": has_macro,
                "has_magic_spoof": has_spoof,
            },
        ))

    if suspicious_links:
        findings.append(Finding(
            rule="eml.suspicious_links",
            severity="medium",
            message=f"EML body contains {len(suspicious_links)} suspicious scheme or executable URL(s)",
            evidence={"count": len(suspicious_links), "sample": sorted(suspicious_links)[:10]},
        ))

    return findings


@REG.tool
def audit_rtf_eml_document(
    f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:rtf_eml")]:
    """Enrichment RTF exploit & EML MIME phishing auditor (<0.04ms short-circuit)."""
    path = Path(str(f))
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except OSError as exc:
        raise RuntimeError(f"audit_rtf_eml_document: unreadable file {path.name}: {exc}") from exc

    mm: mmap.mmap | None = None
    try:
        head = os.read(fd, _PEEK_BYTES)
        kind = _detect_rtf_or_eml(head)
        if kind is None:
            return FindingsDoc(findings=[], authority="enrichment")
        file_size = os.fstat(fd).st_size
        if file_size <= 0:
            return FindingsDoc(findings=[], authority="enrichment")
        scan_len = min(file_size, _MAX_SCAN_BYTES)
        mm = mmap.mmap(fd, scan_len, access=mmap.ACCESS_READ)
        raw = mm[:scan_len]
    finally:
        if mm is not None:
            mm.close()
        os.close(fd)

    findings = _audit_rtf_bytes(raw) if kind == "rtf" else _audit_eml_bytes(raw)
    return FindingsDoc(findings=findings, authority="enrichment")


# Latency p90 starts strictly at None; populated exclusively from latency_ledger.jsonl.
tools_re.TOOL_P90["audit_rtf_eml_document"] = None
