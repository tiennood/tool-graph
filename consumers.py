"""consumers.py -- the vertical layer: structured document in, meaning out.

These are the first tools that consume another tool's output instead of a raw
file. Each declares the DOMAIN TAG of its input, so routing is enforced by the
lattice: a pe:imports document cannot reach the ELF analyser, and an elf:sections
document cannot reach the PE analyser. No if/else lives in the planner.

Registered on import; planner_runtime imports this module so the nodes exist in
every entry point.
"""
import re
import shutil
import struct
import subprocess
import threading
from bisect import bisect_right
from pathlib import Path
from typing import Annotated, Any

import config
import tools_re
from models import (
    DisasmDoc,
    ExecutionContext,
    Finding,
    FindingsDoc,
    FunctionsDoc,
    ImportsDoc,
    InfoDoc,
    InfoFields,
    JsonDoc,
    ManifestDoc,
    PackingDoc,
    SectionsDoc,
    StringEntry,
    StringsDoc,
)
from typed_graph import REG, Domain, NonEmpty
from verdict import VerdictDoc, decide

INJECTION_APIS = frozenset({"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"})
DYNAMIC_LOAD_APIS = frozenset({"LoadLibraryA", "LoadLibraryW", "GetProcAddress"})
ANTI_DEBUG_APIS = frozenset(
    {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"}
)
RISKY_APK_PERMISSIONS = frozenset({
    "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_SMS",
})


@REG.tool
def detect_pe_injection_apis(
    doc: Annotated[ImportsDoc, Domain("pe:imports")],
) -> Annotated[FindingsDoc, Domain("findings:imports")]:
    """PE-only: takes the pe:imports tag, so an ELF import table cannot bind."""
    names = {entry.name for entry in doc.imports}
    findings: list[Finding] = []
    if names >= INJECTION_APIS:
        findings.append(Finding(
            rule="pe.injection.triplet",
            severity="high",
            message="VirtualAllocEx + WriteProcessMemory + CreateRemoteThread present",
            evidence={"apis": sorted(INJECTION_APIS & names)},
        ))
    if len(DYNAMIC_LOAD_APIS & names) >= 2:
        findings.append(Finding(
            rule="pe.dynamic_load",
            severity="medium",
            message="manual DLL resolution pair present",
            evidence={"apis": sorted(DYNAMIC_LOAD_APIS & names)},
        ))
    if ANTI_DEBUG_APIS & names:
        findings.append(Finding(
            rule="pe.antidebug",
            severity="low",
            message="anti-debug import present",
            evidence={"apis": sorted(ANTI_DEBUG_APIS & names)},
        ))
    return FindingsDoc(findings=findings)


@REG.tool
def audit_elf_sections(
    doc: Annotated[SectionsDoc, Domain("elf:sections")],
) -> Annotated[FindingsDoc, Domain("findings:sections")]:
    findings: list[Finding] = []
    wx = [section.name for section in doc.sections if "w" in section.perm and "x" in section.perm]
    if wx:
        findings.append(Finding(
            rule="elf.section.wx",
            severity="high",
            message="writable and executable section present",
            evidence={"sections": wx},
        ))
    # The null section (index 0, empty name) always exists and always has size 0
    # -- flagging it turned every real ELF into a finding. Real data, not theory.
    empty = [
        section.name
        for section in doc.sections
        if section.name and section.size == 0 and not section.vsize
    ]
    if empty:
        findings.append(Finding(
            rule="elf.section.empty",
            severity="low",
            message="empty section header",
            evidence={"sections": empty},
        ))
    return FindingsDoc(findings=findings)


@REG.tool
def audit_apk_manifest(
    doc: Annotated[ManifestDoc, Domain("apk:manifest")],
) -> Annotated[FindingsDoc, Domain("findings:manifest")]:
    findings: list[Finding] = []

    if doc.debuggable:
        findings.append(Finding(
            rule="apk.debuggable",
            severity="high",
            message="application is debuggable",
            evidence={"debuggable": True},
        ))

    # Inference lives here, not in the producer: None means "not declared", and
    # the default depends on targetSdk (clear-text allowed below API 28).
    cleartext = doc.cleartext_traffic
    inferred = False
    if cleartext is None and (doc.target_sdk or 0) < 28:
        cleartext, inferred = True, True
    if cleartext:
        findings.append(Finding(
            rule="apk.cleartext_traffic",
            severity="medium",
            message="cleartext HTTP permitted"
            + (f" (inferred: targetSdk {doc.target_sdk} < 28)" if inferred else ""),
            evidence={"target_sdk": doc.target_sdk, "inferred": inferred},
        ))

    if doc.allow_backup:
        findings.append(Finding(
            rule="apk.allow_backup",
            severity="low",
            message="android:allowBackup is true",
            evidence={"target_sdk": doc.target_sdk},
        ))

    unprotected = [c for c in doc.exported_components if not c.permission]
    providers = [c.name for c in unprotected if c.kind == "provider"]
    if unprotected:
        findings.append(Finding(
            rule="apk.exported.unprotected",
            severity="high" if providers else "medium",
            message=f"{len(unprotected)} exported components without a permission guard",
            evidence={
                "count": len(unprotected),
                "providers": providers,
                "sample": [f"{c.kind}:{c.name}" for c in unprotected[:5]],
                "implicit_export": sum(1 for c in unprotected if c.exported_explicit is None),
            },
        ))

    risky = sorted(RISKY_APK_PERMISSIONS & set(doc.permissions))
    if risky:
        findings.append(Finding(
            rule="apk.permission.risky",
            severity="medium" if len(risky) == 1 else "high",
            message="app requests high-risk permissions",
            evidence={"permissions": risky},
        ))
    return FindingsDoc(findings=findings)


@REG.tool
def evaluate_verdict(
    doc: Annotated[FindingsDoc, Domain("findings")],
    ctx: Annotated[ExecutionContext, Domain("artifact")],
) -> Annotated[VerdictDoc, NonEmpty(), Domain("artifact")]:
    """Findings + execution facts -> Verdict, as a graph node.

    The facts arrive as a PORT, not as a global: the planner, the CLI and any MCP
    client all reach the same decide() with the same inputs, so there is exactly
    one definition of a verdict.
    """
    # A generic signature scan cannot ground a verdict: it says "these bytes are
    # absent", not "this container is safe". Rejecting it here makes the repair
    # loop reach for the producer that understands the format, and when that one
    # is over budget the answer is "inconclusive" instead of a false "allow".
    if getattr(doc, "authority", "format") != "format":
        raise RuntimeError(
            f"verdict: findings from a {doc.authority} scanner are not sufficient evidence"
        )
    return decide(doc, ctx.plan_status, ctx.predicted_p90_s, ctx.budget_s)


GHIDRA_SUSPICIOUS: dict[str, frozenset[str]] = {
    "anti_debug": frozenset({"ptrace", "prctl", "ptrace64"}),
    "dynamic_load": frozenset({"dlopen", "dlsym", "dlerror"}),
    "memory_rwx": frozenset({"mmap", "mprotect", "mmap64"}),
    "command_exec": frozenset({"system", "execve", "execl", "popen", "fork"}),
}


@REG.tool
def detect_ghidra_suspicious_functions(
    doc: Annotated[FunctionsDoc, Domain("family:executable")],
) -> Annotated[FindingsDoc, Domain("findings:functions")]:
    """Cheap consumer closing the Ghidra vertical: names in, findings out.

    Scans both defined names and callees -- a launcher that never calls dlopen
    itself still reaches it through a wrapper, and the import table alone cannot
    see that.
    """
    reached: set[str] = set()
    for function in doc.functions:
        reached.add(function.name.rsplit("::", 1)[-1])
        reached.update(name.rsplit("::", 1)[-1] for name in function.callees)

    findings: list[Finding] = []
    for category, symbols in GHIDRA_SUSPICIOUS.items():
        hits = sorted(symbols & reached)
        if hits:
            findings.append(Finding(
                rule=f"ghidra.suspicious.{category}",
                severity="high" if category in ("anti_debug", "memory_rwx") else "medium",
                message=f"{category} primitives reachable: {', '.join(hits)}",
                evidence={"symbols": hits, "functions_analysed": len(doc.functions)},
            ))
    return FindingsDoc(findings=findings)


# Mnemonic rules come from rewb_config.toml, not from this file: the same three
# detectors have to work on `svc`/`blx` (ARM), `ecall` (RISC-V) and `syscall`
# (x86), and an if/else ladder per architecture is exactly the drift this
# project keeps removing. Entries sharing an id merge into one finding.
DISASM_RULES = config.settings().disasm.rules
_RULE_BY_ID: dict[str, object] = {}
for _rule in DISASM_RULES:
    _RULE_BY_ID.setdefault(_rule.id, _rule)


def _rule_hits(doc: DisasmDoc) -> dict[str, list]:
    """First rule that claims an instruction wins; ordered by rule table."""
    hits: dict[str, list] = {}
    for entry in doc.instructions:
        head, _, operand = entry.mnemonic.partition(" ")
        for rule in DISASM_RULES:
            if head not in rule.opcodes:
                continue
            if rule.operand_regex is not None and not rule.operand_regex.search(operand):
                continue
            hits.setdefault(rule.id, []).append(entry)
            break
    return hits


@REG.tool
def analyze_disasm(
    doc: Annotated[DisasmDoc, Domain("elf:disasm")],
) -> Annotated[FindingsDoc, Domain("findings:disasm")]:
    """Cheap gate in front of Ghidra: 20k instructions in ~1ms.

    The point is triage, not depth. If this says "nothing interesting", spending
    330s on Ghidra is probably wasted; if it flags syscalls or indirect branches,
    that is the justification for the heavy tier.
    """
    hits = _rule_hits(doc)
    findings: list[Finding] = []
    for rule_id, rule in _RULE_BY_ID.items():
        matched = hits.get(rule_id, [])
        if not matched:
            continue
        findings.append(Finding(
            rule=rule_id,
            severity="high" if rule.high_above and len(matched) > rule.high_above else rule.severity,
            message=rule.message.format(count=len(matched)),
            evidence={"count": len(matched), "sample": [i.address for i in matched[:5]]},
        ))
    # A truncated document must not read as a clean one.
    if doc.truncated:
        findings.append(Finding(
            rule="disasm.truncated",
            severity="low",
            message="disassembly output was capped; findings cover only the first N instructions",
            evidence={"instructions": len(doc.instructions)},
        ))
    return FindingsDoc(findings=findings)


# --------------------------------------------------------------------------- #
# typed adapters: bridge onboarded plugin outputs into core document models
# --------------------------------------------------------------------------- #

_STRINGS_CAP = 50_000


def _parse_int_bytes(raw: object) -> int:
    if isinstance(raw, bool):
        return 0
    if isinstance(raw, int):
        return max(0, raw)
    if isinstance(raw, float):
        return max(0, int(raw))
    text = str(raw or "").strip()
    if not text:
        return 0
    match = re.match(r"^(\d+(?:\.\d+)?)\s*([kmg]?b|bytes?)?$", text, re.IGNORECASE)
    if not match:
        return 0
    num = float(match.group(1))
    unit = (match.group(2) or "b").lower()
    mult = {"b": 1, "byte": 1, "bytes": 1, "kb": 1024, "mb": 1024**2, "gb": 1024**3}.get(unit, 1)
    return max(0, int(num * mult))


@REG.adapter(dom=("meta:strings64", "family:executable"))
def strings64_to_strings(
    doc: Annotated[tools_re.TextDoc, Domain("meta:strings64")],
) -> Annotated[StringsDoc, Domain("family:executable")]:
    """Convert Sysinternals strings64 plain-text lines into StringsDoc."""
    entries: list[StringEntry] = []
    truncated = False
    for line in str(doc).splitlines():
        val = line.strip()
        if not val:
            continue
        if len(entries) >= _STRINGS_CAP:
            truncated = True
            break
        entries.append(
            StringEntry(string=val, size=len(val), length=len(val), type="ascii")
        )
    return StringsDoc(strings=entries, truncated=truncated)


@REG.adapter(dom=("meta:floss", "pe"))
def floss_to_strings(
    doc: Annotated[JsonDoc, Domain("meta:floss")],
) -> Annotated[StringsDoc, Domain("pe")]:
    """Convert FLARE FLOSS JSON output into StringsDoc@pe."""
    raw = doc.model_dump()
    strings_obj = raw.get("strings") if isinstance(raw.get("strings"), dict) else {}
    entries: list[StringEntry] = []
    truncated = False
    for bucket in ("decoded_strings", "stack_strings", "tight_strings", "static_strings"):
        rows = strings_obj.get(bucket) or []
        if not isinstance(rows, list):
            continue
        for item in rows:
            if len(entries) >= _STRINGS_CAP:
                truncated = True
                break
            if isinstance(item, dict):
                val = str(item.get("string") or "")
                if not val:
                    continue
                off = item.get("offset") or 0
                enc = str(item.get("encoding") or bucket).lower()
                entries.append(
                    StringEntry(
                        string=val,
                        paddr=int(off) if isinstance(off, int) else 0,
                        size=len(val),
                        length=len(val),
                        type=enc,
                    )
                )
            elif isinstance(item, str) and item:
                entries.append(StringEntry(string=item, size=len(item), length=len(item), type=bucket))
        if truncated:
            break
    return StringsDoc(strings=entries, truncated=truncated)


@REG.adapter(dom=("meta:exiftool", "artifact"))
def exiftool_to_info(
    doc: Annotated[JsonDoc, Domain("meta:exiftool")],
) -> Annotated[InfoDoc, Domain("artifact")]:
    """Convert ExifTool -j output into InfoDoc."""
    raw = doc.model_dump()
    items = raw.get("items")
    entry = items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else raw
    pe_type = str(entry.get("PEType") or "")
    machine = str(entry.get("MachineType") or "")
    bits = 64 if ("64" in pe_type or "64" in machine or "PE32+" in pe_type) else (32 if pe_type else 0)
    arch = "x86" if ("386" in machine or "AMD64" in machine or "86" in machine) else ("arm" if "arm" in machine.lower() else "")
    fields = InfoFields(
        arch=arch,
        bintype=str(entry.get("FileType") or ""),
        bits=bits,
        machine=machine,
        os=str(entry.get("OSVersion") or entry.get("Subsystem") or ""),
        endian="",
        binsz=_parse_int_bytes(entry.get("FileSize")),
        baddr=0,
        bin_class=pe_type or str(entry.get("MIMEType") or ""),
        mime_type=str(entry.get("MIMEType") or ""),
        file_name=str(entry.get("FileName") or ""),
        exiftool_version=entry.get("ExifToolVersion"),
    )
    return InfoDoc(info=fields)


@REG.adapter(dom=("meta:magika", "artifact"))
def magika_to_info(
    doc: Annotated[JsonDoc, Domain("meta:magika")],
) -> Annotated[InfoDoc, Domain("artifact")]:
    """Convert Magika --json output into InfoDoc."""
    raw = doc.model_dump()
    items = raw.get("items")
    entry = items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else raw
    res = entry.get("result") if isinstance(entry.get("result"), dict) else {}
    val = res.get("value") if isinstance(res.get("value"), dict) else res
    out = val.get("output") if isinstance(val.get("output"), dict) else {}
    label = str(out.get("label") or "")
    group = str(out.get("group") or "")
    mime = str(out.get("mime_type") or "")
    desc = str(out.get("description") or "")
    fields = InfoFields(
        arch="",
        bintype=label,
        bits=0,
        machine="",
        os="",
        endian="",
        binsz=0,
        baddr=0,
        bin_class=group or mime,
        mime_type=mime,
        description=desc,
        magika_label=label,
        magika_group=group,
        path=str(entry.get("path") or ""),
    )
    return InfoDoc(info=fields)


@REG.adapter(dom=("meta:ftguess", "artifact"))
def ftguess_to_info(
    doc: Annotated[tools_re.TextDoc, Domain("meta:ftguess")],
) -> Annotated[InfoDoc, Domain("artifact")]:
    """Convert oletools ftguess plain-text output into InfoDoc."""
    lines = [line.strip() for line in str(doc).splitlines() if line.strip()]
    file_type = ""
    container = ""
    application = ""
    for line in lines:
        low = line.lower()
        if low.startswith("file type:") or low.startswith("filetype:"):
            file_type = line.split(":", 1)[1].strip()
        elif low.startswith("container:"):
            container = line.split(":", 1)[1].strip()
        elif low.startswith("application:"):
            application = line.split(":", 1)[1].strip()
    if not file_type and lines:
        file_type = lines[-1][:120]
    fields = InfoFields(
        arch="",
        bintype=file_type,
        bits=0,
        machine="",
        os="",
        endian="",
        binsz=0,
        baddr=0,
        bin_class=container or application or file_type,
        container=container,
        application=application,
    )
    return InfoDoc(info=fields)


# --------------------------------------------------------------------------- #
# downstream consumers: eliminate dead-end leaf islands
# --------------------------------------------------------------------------- #

_PDF_HIGH_RE = re.compile(
    r"(/Launch\b|powershell(?:\.exe)?|cmd\.exe|wscript\.exe|cscript\.exe|mshta\.exe)",
    re.IGNORECASE,
)
_PDF_MED_RE = re.compile(
    r"(/JavaScript\b|/JS\b|/OpenAction\b|/AA\b|/EmbeddedFile\b|/RichMedia\b)",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s'\"<>]{4,160}", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_SHELL_IOC_RE = re.compile(
    r"(cmd\.exe|powershell(?:\.exe)?|/bin/(?:ba)?sh\b|chmod\s+\+x|rundll32|regsvr32|certutil\s+-urlcache|\b(?:curl|wget)\s+https?://)",
    re.IGNORECASE,
)
_SUSPICIOUS_STR_RE = re.compile(
    r"(CurrentVersion\\Run|VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|/etc/shadow|LD_PRELOAD)",
    re.IGNORECASE,
)
_APK_TAMPER_RE = re.compile(
    r"(tamper\w*|mismatch|corrupt\w*|unsupported\s+compression|encrypted\s+entry|extra\s+field|invalid\s+(?:zip|header|eocd|manifest))",
    re.IGNORECASE,
)
_NON_EXEC_EXTS = frozenset({"pdf", "txt", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4", "csv", "json", "xml"})


def _is_public_ipv4(ip: str) -> bool:
    parts = [int(p) for p in ip.split(".")]
    a, b = parts[0], parts[1]
    if a in (0, 10, 127) or a >= 224:
        return False
    if a == 169 and b == 254:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    return not (a == 192 and b == 168)


_PDF_JS_RE = re.compile(rb"/(?:JavaScript|JS)\b")
_PDF_LAUNCH_RE = re.compile(rb"/Launch\b")
_PDF_OPENACTION_RE = re.compile(rb"/(?:OpenAction|AA)\b")
_PDF_EMBEDDED_RE = re.compile(rb"/(?:EmbeddedFiles?|RichMedia|XFA)\b")
_PDF_URI_RE = re.compile(rb"/URI\s*\(")
_PDF_EOF_RE = re.compile(rb"%%EOF")
_PDF_IMAGE_RE = re.compile(rb"/Subtype\s*/Image\b")
_PDF_FONT_RE = re.compile(rb"/Font\b")
_PDF_RAW_CAP = 16 * 1024 * 1024
_OFFICE_RAW_CAP = 8 * 1024 * 1024
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_DDE_RE = re.compile(rb"DDEAUTO|DDE\s+[^\r\n]{0,60}(?:cmd|powershell|mshta|wscript)", re.IGNORECASE)


def inspect_pdf_structure(path: Path) -> dict[str, Any]:
    """Pure-stdlib raw PDF object/dictionary inspection (never relies on rendered text)."""
    with path.open("rb") as handle:
        raw = handle.read(_PDF_RAW_CAP)
    return {
        "javascript": len(_PDF_JS_RE.findall(raw)),
        "launch": len(_PDF_LAUNCH_RE.findall(raw)),
        "openaction": len(_PDF_OPENACTION_RE.findall(raw)),
        "embedded": len(_PDF_EMBEDDED_RE.findall(raw)),
        "uri_count": len(_PDF_URI_RE.findall(raw)),
        "eof_count": len(_PDF_EOF_RE.findall(raw)),
        "image_only": bool(_PDF_IMAGE_RE.search(raw)) and not bool(_PDF_FONT_RE.search(raw)),
        "bytes_scanned": len(raw),
    }


@REG.tool
def audit_pdf_document(
    doc: Annotated[tools_re.TextDoc, Domain("pdf")],
    f: Annotated[tools_re.ArtifactPath, Domain("pdf")] = "",
) -> Annotated[FindingsDoc, Domain("findings:pdf")]:
    """Format-authoritative PDF structural + text audit (raw PDF object dicts + text markers)."""
    findings: list[Finding] = []
    seen_rules: set[str] = set()

    if f:
        pdf_path = Path(str(f))
        if pdf_path.is_file():
            info = inspect_pdf_structure(pdf_path)
            if info["javascript"] > 0:
                seen_rules.add("pdf.struct.javascript")
                findings.append(Finding(
                    rule="pdf.struct.javascript",
                    severity="high",
                    message=f"PDF contains {info['javascript']} /JavaScript or /JS object marker(s)",
                    evidence={"count": info["javascript"], "bytes_scanned": info["bytes_scanned"]},
                ))
            if info["launch"] > 0:
                seen_rules.add("pdf.struct.launch")
                findings.append(Finding(
                    rule="pdf.struct.launch",
                    severity="high",
                    message=f"PDF contains {info['launch']} /Launch action marker(s)",
                    evidence={"count": info["launch"]},
                ))
            if info["openaction"] > 0:
                seen_rules.add("pdf.struct.openaction")
                findings.append(Finding(
                    rule="pdf.struct.openaction",
                    severity="medium",
                    message=f"PDF contains {info['openaction']} /OpenAction or /AA trigger(s)",
                    evidence={"count": info["openaction"]},
                ))
            if info["embedded"] > 0:
                seen_rules.add("pdf.struct.embedded")
                findings.append(Finding(
                    rule="pdf.struct.embedded",
                    severity="medium",
                    message=f"PDF contains {info['embedded']} embedded file/XFA/RichMedia marker(s)",
                    evidence={"count": info["embedded"]},
                ))
            if info["uri_count"] > 0:
                seen_rules.add("pdf.struct.uris")
                findings.append(Finding(
                    rule="pdf.struct.uris",
                    severity="info",
                    message=f"PDF object dictionary declares {info['uri_count']} /URI link(s)",
                    evidence={"count": info["uri_count"]},
                ))
            if info["eof_count"] > 1:
                seen_rules.add("pdf.struct.incremental_updates")
                findings.append(Finding(
                    rule="pdf.struct.incremental_updates",
                    severity="info",
                    message=f"PDF has {info['eof_count']} %%EOF revision markers (incremental updates)",
                    evidence={"eof_count": info["eof_count"]},
                ))
            if info["image_only"]:
                seen_rules.add("pdf.struct.image_only")
                findings.append(Finding(
                    rule="pdf.struct.image_only",
                    severity="info",
                    message="PDF appears to be an image-only scan (/Image present, no /Font)",
                    evidence={"image_only": True},
                ))

    text = str(doc)
    high_hits = sorted({m.group(0) for m in _PDF_HIGH_RE.finditer(text)})
    if high_hits and "pdf.struct.launch" not in seen_rules:
        findings.append(Finding(
            rule="pdf.active.exec",
            severity="high",
            message="PDF text contains launch or shell execution markers",
            evidence={"markers": high_hits[:10]},
        ))
    urls = sorted({m.group(0) for m in _URL_RE.finditer(text)})
    if urls and "pdf.struct.uris" not in seen_rules:
        findings.append(Finding(
            rule="pdf.urls.present",
            severity="info",
            message=f"PDF references {len(urls)} URL(s)",
            evidence={"count": len(urls), "sample": urls[:5]},
        ))
    return FindingsDoc(findings=findings, authority="format")


@REG.tool
def audit_macho_sections(
    doc: Annotated[SectionsDoc, Domain("macho:sections")],
) -> Annotated[FindingsDoc, Domain("findings:macho")]:
    """Format-authoritative macOS Mach-O section audit (W+X, packer segments, empty headers)."""
    if isinstance(doc, dict):
        doc = SectionsDoc.model_validate(doc)
    findings: list[Finding] = []
    wx = [s.name for s in doc.sections if "w" in s.perm and "x" in s.perm]
    if wx:
        findings.append(Finding(
            rule="macho.section.wx",
            severity="high",
            message="writable and executable Mach-O section present",
            evidence={"sections": wx[:10]},
        ))
    upx_segs = [s.name for s in doc.sections if "UPX" in s.name.upper()]
    if upx_segs:
        findings.append(Finding(
            rule="macho.section.packer",
            severity="medium",
            message="Mach-O packer segment marker present",
            evidence={"sections": upx_segs[:10]},
        ))
    empty = [
        s.name for s in doc.sections
        if s.name and s.size == 0 and not s.vsize and "bss" not in s.name.lower()
    ]
    if empty:
        findings.append(Finding(
            rule="macho.section.empty",
            severity="low",
            message="empty Mach-O section header",
            evidence={"sections": empty[:10]},
        ))
    return FindingsDoc(findings=findings, authority="format")


def _has_embedded_pe(raw: bytes) -> bool:
    pos = 0
    end = len(raw)
    while pos < end:
        idx = raw.find(b"MZ", pos)
        if idx < 0 or idx + 64 > end:
            return False
        pe_off = struct.unpack_from("<I", raw, idx + 60)[0]
        if 64 <= pe_off <= 4096 and idx + pe_off + 4 <= end and raw[idx + pe_off : idx + pe_off + 4] == b"PE\x00\x00":
            return True
        pos = idx + 2
    return False


@REG.tool
def audit_office_document(
    f: Annotated[tools_re.ArtifactPath, Domain("oledoc")],
) -> Annotated[FindingsDoc, Domain("findings:office")]:
    """Format-authoritative OLE2/hybrid Office document audit (raw container + optional olevba)."""
    path = Path(str(f))
    with path.open("rb") as handle:
        raw = handle.read(_OFFICE_RAW_CAP)
    findings: list[Finding] = []

    is_ole = raw.startswith(_OLE_MAGIC)
    has_zip = b"PK\x03\x04" in raw and (
        b"[Content_Types].xml" in raw or b"word/" in raw or b"xl/" in raw or b"ppt/" in raw
    )
    if is_ole and has_zip:
        findings.append(Finding(
            rule="office.hybrid.ole_zip",
            severity="info",
            message="document is a hybrid OLE2 + OOXML/ZIP container",
            evidence={"bytes_scanned": len(raw)},
        ))
    if _DDE_RE.search(raw):
        findings.append(Finding(
            rule="office.dde.exec",
            severity="high",
            message="Office document contains DDE/DDEAUTO command markers",
            evidence={"bytes_scanned": len(raw)},
        ))
    if _has_embedded_pe(raw):
        findings.append(Finding(
            rule="office.embedded.pe",
            severity="high",
            message="Office document contains an embedded PE executable header",
            evidence={"bytes_scanned": len(raw)},
        ))

    vba_raw = any(tok in raw for tok in (b"_VBA_PROJECT", b"VBA_PROJECT", b"vbaProject.bin"))
    olevba_exe = shutil.which("olevba")
    olevba_autoexec = False
    olevba_suspicious = False
    olevba_checked = False
    if olevba_exe:
        try:
            proc = subprocess.run(
                [olevba_exe, str(path)],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            out_text = (proc.stdout or "") + "\n" + (proc.stderr or "")
            olevba_checked = True
            for line in out_text.splitlines():
                if "|AutoExec" in line or line.lstrip().startswith("AutoExec"):
                    olevba_autoexec = True
                if "|Suspicious" in line or line.lstrip().startswith("Suspicious"):
                    olevba_suspicious = True
        except (OSError, subprocess.SubprocessError):
            pass

    if olevba_autoexec and olevba_suspicious:
        findings.append(Finding(
            rule="office.macro.autoexec_suspicious",
            severity="high",
            message="olevba detected AutoExec + Suspicious VBA macro keywords",
            evidence={"autoexec": True, "suspicious": True},
        ))
    elif olevba_autoexec:
        findings.append(Finding(
            rule="office.macro.autoexec",
            severity="medium",
            message="olevba detected AutoExec VBA macro trigger",
            evidence={"autoexec": True},
        ))
    elif olevba_suspicious:
        findings.append(Finding(
            rule="office.macro.suspicious",
            severity="medium",
            message="olevba detected Suspicious VBA macro keywords",
            evidence={"suspicious": True},
        ))
    elif vba_raw and not olevba_checked:
        findings.append(Finding(
            rule="office.vba.present",
            severity="medium",
            message="OLE2 container includes VBA macro stream markers",
            evidence={"raw_marker": True},
        ))

    return FindingsDoc(findings=findings, authority="format")


_IOC_AC_LOCK = threading.Lock()
_IOC_AC: Any = None
_IOC_AC_TRIED = False
_IOC_NEEDLES = (
    "http://",
    "https://",
    "cmd.exe",
    "powershell",
    "/bin/sh",
    "/bin/bash",
    "chmod",
    "rundll32",
    "regsvr32",
    "certutil",
    "curl",
    "wget",
    "currentversion\\run",
    "virtualallocex",
    "writeprocessmemory",
    "createremotethread",
    "/etc/shadow",
    "ld_preload",
)


def _get_ioc_automaton() -> Any:
    global _IOC_AC, _IOC_AC_TRIED
    if _IOC_AC_TRIED:
        return _IOC_AC
    with _IOC_AC_LOCK:
        if not _IOC_AC_TRIED:
            _IOC_AC_TRIED = True
            try:
                import ahocorasick_rs  # noqa: PLC0415

                _IOC_AC = ahocorasick_rs.AhoCorasick(list(_IOC_NEEDLES))
            except Exception:
                _IOC_AC = None
        return _IOC_AC


@REG.tool
def detect_string_iocs(
    doc: Annotated[StringsDoc, Domain("family:executable")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:strings")]:
    """Enrichment consumer: scan extracted binary strings for URLs, public IPs, and shell/injection IOCs."""
    urls: set[str] = set()
    ips: set[str] = set()
    shells: set[str] = set()
    suspicious: set[str] = set()
    vals = [entry.string for entry in doc.strings if entry.string]
    if vals:
        ac = _get_ioc_automaton()
        if ac is not None:
            # Single-pass Rust SIMD Aho-Corasick prefilter over all strings; exact regexes run only on hit strings.
            low_vals = [v.lower() for v in vals]
            starts: list[int] = []
            pos = 0
            for lv in low_vals:
                starts.append(pos)
                pos += len(lv) + 1
            blob_low = "\x00".join(low_vals)
            hit_indices: set[int] = set()
            for _pat_id, start, _end in ac.find_matches_as_indexes(blob_low):
                idx = bisect_right(starts, start) - 1
                if 0 <= idx < len(vals):
                    hit_indices.add(idx)
            for idx in hit_indices:
                val = vals[idx]
                for m in _URL_RE.finditer(val):
                    urls.add(m.group(0))
                for m in _SHELL_IOC_RE.finditer(val):
                    shells.add(m.group(0))
                for m in _SUSPICIOUS_STR_RE.finditer(val):
                    suspicious.add(m.group(0))
            blob_raw = "\x00".join(vals)
            for m in _IPV4_RE.finditer(blob_raw):
                ip = m.group(0)
                if _is_public_ipv4(ip):
                    ips.add(ip)
        else:
            for val in vals:
                for m in _URL_RE.finditer(val):
                    urls.add(m.group(0))
                if "." in val:
                    for m in _IPV4_RE.finditer(val):
                        ip = m.group(0)
                        if _is_public_ipv4(ip):
                            ips.add(ip)
                for m in _SHELL_IOC_RE.finditer(val):
                    shells.add(m.group(0))
                for m in _SUSPICIOUS_STR_RE.finditer(val):
                    suspicious.add(m.group(0))

    findings: list[Finding] = []
    if shells:
        findings.append(Finding(
            rule="strings.ioc.shell",
            severity="medium",
            message="shell or command execution strings present",
            evidence={"count": len(shells), "sample": sorted(shells)[:8]},
        ))
    if suspicious:
        findings.append(Finding(
            rule="strings.ioc.suspicious",
            severity="medium",
            message="persistence or process-injection indicator strings present",
            evidence={"count": len(suspicious), "sample": sorted(suspicious)[:8]},
        ))
    if ips:
        findings.append(Finding(
            rule="strings.ioc.ipv4",
            severity="low",
            message=f"{len(ips)} public IPv4 string(s) extracted",
            evidence={"count": len(ips), "sample": sorted(ips)[:8]},
        ))
    if urls:
        findings.append(Finding(
            rule="strings.ioc.url",
            severity="info",
            message=f"{len(urls)} URL string(s) extracted",
            evidence={"count": len(urls), "sample": sorted(urls)[:8]},
        ))
    return FindingsDoc(findings=findings, authority="enrichment")


@REG.tool
def audit_apk_tampering(
    doc: Annotated[tools_re.TextDoc, Domain("meta:apkinspector")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:tampering")]:
    """Enrichment consumer: parse apkInspector output for APK/ZIP tampering markers."""
    text = str(doc)
    hits: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if _APK_TAMPER_RE.search(stripped):
            hits.append(stripped[:160])
    findings: list[Finding] = []
    if hits:
        findings.append(Finding(
            rule="apk.zip.tampering",
            severity="medium",
            message=f"apkInspector flagged {len(hits)} tampering/structural indicator(s)",
            evidence={"count": len(hits), "sample": hits[:5]},
        ))
    return FindingsDoc(findings=findings, authority="enrichment")


@REG.tool
def audit_magic_spoof(
    doc: Annotated[JsonDoc, Domain("meta:magika")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:magic")]:
    """Enrichment consumer: detect file-extension vs Magika content-type spoofing."""
    raw = doc.model_dump()
    items = raw.get("items")
    entry = items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else raw
    path_str = str(entry.get("path") or "")
    res = entry.get("result") if isinstance(entry.get("result"), dict) else {}
    val = res.get("value") if isinstance(res.get("value"), dict) else res
    out = val.get("output") if isinstance(val.get("output"), dict) else {}
    label = str(out.get("label") or "")
    group = str(out.get("group") or "")
    allowed_exts = {str(e).lower().lstrip(".") for e in (out.get("extensions") or []) if e}
    ext = Path(path_str).suffix.lower().lstrip(".") if path_str else ""

    findings: list[Finding] = []
    if ext and allowed_exts and ext not in allowed_exts:
        if group == "executable" and ext in _NON_EXEC_EXTS:
            findings.append(Finding(
                rule="magic.spoof.executable",
                severity="high",
                message=f"executable content ({label}) disguised with .{ext} extension",
                evidence={"ext": ext, "magika_label": label, "magika_group": group, "expected_exts": sorted(allowed_exts)},
            ))
        else:
            findings.append(Finding(
                rule="magic.spoof.mismatch",
                severity="low",
                message=f"file extension .{ext} disagrees with detected content ({label})",
                evidence={"ext": ext, "magika_label": label, "magika_group": group, "expected_exts": sorted(allowed_exts)},
            ))
    return FindingsDoc(findings=findings, authority="enrichment")


_ARCHIVE_EXEC_EXTS = frozenset({
    ".exe", ".dll", ".so", ".sys", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".dex",
})


@REG.tool
def audit_archive_listing(
    doc: Annotated[tools_re.TextDoc, Domain("meta:7z")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:archive")]:
    """Enrichment consumer: audit 7z -slt listing for traversal, encryption, and nested binaries."""
    traversal: list[str] = []
    encrypted: list[str] = []
    nested_exec: list[str] = []
    current_path = ""
    for line in str(doc).splitlines():
        stripped = line.strip()
        if stripped.startswith("Path = "):
            current_path = stripped[len("Path = "):].strip()
            norm = current_path.replace("\\", "/")
            parts = [p for p in norm.split("/") if p]
            if ".." in parts or norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):
                traversal.append(current_path)
            suffix = Path(norm).suffix.lower()
            if suffix in _ARCHIVE_EXEC_EXTS:
                nested_exec.append(current_path)
        elif stripped.startswith("Encrypted = ") and stripped.endswith("+") and current_path:
            encrypted.append(current_path)

    findings: list[Finding] = []
    if traversal:
        findings.append(Finding(
            rule="archive.path_traversal",
            severity="high",
            message=f"archive contains {len(traversal)} path-traversal entry(ies)",
            evidence={"count": len(traversal), "sample": traversal[:8]},
        ))
    if encrypted:
        findings.append(Finding(
            rule="archive.encrypted_entries",
            severity="medium",
            message=f"archive contains {len(encrypted)} encrypted entry(ies)",
            evidence={"count": len(encrypted), "sample": encrypted[:8]},
        ))
    if nested_exec:
        findings.append(Finding(
            rule="archive.nested_executables",
            severity="low",
            message=f"archive contains {len(nested_exec)} nested executable/script file(s)",
            evidence={"count": len(nested_exec), "sample": nested_exec[:8]},
        ))
    return FindingsDoc(findings=findings, authority="enrichment")


@REG.tool
def audit_packing_info(
    doc: Annotated[PackingDoc, Domain("artifact")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:packer")]:
    """Enrichment consumer: summarize DIE PackingDoc packer/protector detections."""
    if isinstance(doc, dict):
        doc = PackingDoc.model_validate(doc)
    findings: list[Finding] = []
    if doc.packed:
        findings.append(Finding(
            rule="packer.detected",
            severity="medium",
            message=f"binary appears packed or protected ({doc.filetype})",
            evidence={"filetype": doc.filetype, "signatures": list(doc.signatures[:10])},
        ))
    elif doc.signatures:
        findings.append(Finding(
            rule="packer.signatures",
            severity="info",
            message=f"detected {len(doc.signatures)} compiler/format signature(s)",
            evidence={"filetype": doc.filetype, "signatures": list(doc.signatures[:10])},
        ))
    return FindingsDoc(findings=findings, authority="enrichment")


@REG.tool
def audit_binary_info(
    doc: Annotated[InfoDoc, Domain("artifact")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:info")]:
    """Enrichment consumer: audit InfoDoc header security flags (NX, canary, PIE/PIC)."""
    if isinstance(doc, dict):
        doc = InfoDoc.model_validate(doc)
    raw = doc.info.model_dump()
    bintype = str(raw.get("bintype") or "").lower()
    findings: list[Finding] = []
    if raw.get("nx") is False:
        findings.append(Finding(
            rule="info.no_nx",
            severity="medium",
            message="binary header reports NX/DEP disabled",
            evidence={"bintype": bintype, "arch": raw.get("arch", "")},
        ))
    if raw.get("canary") is False and bintype in ("pe", "elf"):
        findings.append(Finding(
            rule="info.no_canary",
            severity="low",
            message="binary header reports stack canary disabled",
            evidence={"bintype": bintype, "arch": raw.get("arch", "")},
        ))
    if raw.get("pic") is False and bintype in ("pe", "elf"):
        findings.append(Finding(
            rule="info.no_pie",
            severity="low",
            message="binary header reports PIE/ASLR disabled",
            evidence={"bintype": bintype, "arch": raw.get("arch", "")},
        ))
    return FindingsDoc(findings=findings, authority="enrichment")


# Pure-Python analysis: cheap enough that the planner should always prefer them
# over re-running an external tool.
tools_re.TOOL_COST.update({
    "detect_pe_injection_apis": 0.2,
    "audit_elf_sections": 0.2,
    "audit_apk_manifest": 0.2,
    "detect_ghidra_suspicious_functions": 0.01,
    "analyze_disasm": 0.02,
    "evaluate_verdict": 0.2,
    "strings64_to_strings": 0.05,
    "floss_to_strings": 0.05,
    "exiftool_to_info": 0.02,
    "magika_to_info": 0.02,
    "ftguess_to_info": 0.02,
    "audit_pdf_document": 0.05,
    "audit_macho_sections": 0.2,
    "audit_office_document": 0.5,
    "detect_string_iocs": 0.05,
    "audit_apk_tampering": 0.02,
    "audit_magic_spoof": 0.02,
    "audit_archive_listing": 0.02,
    "audit_packing_info": 0.01,
    "audit_binary_info": 0.01,
})
# p90 starts as None and is populated strictly from latency_ledger.jsonl.
tools_re.TOOL_P90.update({
    "detect_pe_injection_apis": None,
    "audit_elf_sections": None,
    "audit_apk_manifest": None,
    "detect_ghidra_suspicious_functions": None,
    "analyze_disasm": None,
    "evaluate_verdict": None,
    "strings64_to_strings": None,
    "floss_to_strings": None,
    "exiftool_to_info": None,
    "magika_to_info": None,
    "ftguess_to_info": None,
    "audit_pdf_document": None,
    "audit_macho_sections": None,
    "audit_office_document": None,
    "detect_string_iocs": None,
    "audit_apk_tampering": None,
    "audit_magic_spoof": None,
    "audit_archive_listing": None,
    "audit_packing_info": None,
    "audit_binary_info": None,
})
