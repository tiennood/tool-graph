"""router.py -- natural language -> (goals, budget, depth), closed vocabulary only.

The router is NOT allowed to invent a target. Every goal must be one of the
TARGETS below, each validated against the live registry; anything else is
refused rather than guessed. A router that hallucinates a PortSpec is worse than
no router, because the planner will happily spend a minute proving it wrong.

Matching is local and deterministic (keyword rules) on purpose:
  * latency: <1ms, no network, works offline;
  * auditability: the matched keyword is the rationale;
  * the vocabulary is small and domain-specific, so embeddings buy little.
An LLM with structured outputs belongs here later, behind the same validator,
for multi-intent phrasing -- not instead of it.
"""
import sys
import threading
from itertools import product
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

import consumers  # noqa: F401 -- registers the vertical nodes
import planner_runtime as P
import tools_re
from models import FindingsDoc, HashDoc, ImportsDoc, InfoDoc, ManifestDoc, SectionsDoc, StringsDoc
from typed_graph import PortSpec, is_subtype, parse_port, product_is_subtype, type_name

# Closed target vocabulary. Each entry is checked against the live registry at
# import; a typo here fails loudly instead of routing into nothing.
TARGETS: dict[str, PortSpec] = {
    "verdict": PortSpec(__import__("verdict").VerdictDoc, "artifact"),
    "findings": PortSpec(FindingsDoc, "findings"),
    "imports_pe": PortSpec(ImportsDoc, "pe:imports"),
    "imports_elf": PortSpec(ImportsDoc, "elf:imports"),
    "imports_macho": PortSpec(ImportsDoc, "macho:imports"),
    "sections_pe": PortSpec(SectionsDoc, "pe:sections"),
    "sections_elf": PortSpec(SectionsDoc, "elf:sections"),
    "sections_macho": PortSpec(SectionsDoc, "macho:sections"),
    "manifest": PortSpec(ManifestDoc, "apk:manifest"),
    "hashes": PortSpec(HashDoc, "artifact"),
    "info": PortSpec(InfoDoc, "family:executable"),
    "strings": PortSpec(StringsDoc, "family:executable"),
    "text": PortSpec(tools_re.TextDoc, "artifact"),
    "unpack": PortSpec(tools_re.ArtifactPath, "zip"),
    "functions": PortSpec(__import__("models").FunctionsDoc, "family:executable"),
    "disasm": PortSpec(__import__("models").DisasmDoc, "elf:disasm"),
    # Separate from "findings" on purpose: a rule scan is not format-aware
    # analysis, so it must be asked for explicitly instead of being picked as a
    # cheap substitute for the analyser that understands the container.
    "signatures": PortSpec(__import__("models").SignaturesDoc, "sig:findings"),
    "packing": PortSpec(__import__("models").PackingDoc, "artifact"),
    "pdf_text": PortSpec(tools_re.TextDoc, "pdf"),
    "string_iocs": PortSpec(FindingsDoc, "enrich:findings:strings"),
    "apk_tampering": PortSpec(FindingsDoc, "enrich:findings:tampering"),
    "magic_spoof": PortSpec(FindingsDoc, "enrich:findings:magic"),
    "native_disasm": PortSpec(FindingsDoc, "findings:disasm"),
    "embedded_pe": PortSpec(FindingsDoc, "findings:imports"),
    "archive_listing": PortSpec(FindingsDoc, "enrich:findings:archive"),
    "packer_info": PortSpec(FindingsDoc, "enrich:findings:packer"),
    "binary_info": PortSpec(FindingsDoc, "enrich:findings:info"),
    "installer_payload": PortSpec(tools_re.ArtifactPath, "pe:payload"),
    "office_macro": PortSpec(FindingsDoc, "findings:office"),
    "macho_findings": PortSpec(FindingsDoc, "findings:macho"),
    "dex_bytecode": PortSpec(FindingsDoc, "enrich:findings:dex"),
    "ooxml_findings": PortSpec(FindingsDoc, "findings:ooxml"),
    "wasm_findings": PortSpec(FindingsDoc, "findings:wasm"),
    "dotnet_clr": PortSpec(FindingsDoc, "enrich:findings:dotnet"),
    "emulation": PortSpec(FindingsDoc, "enrich:findings:emulation"),
    "deobf": PortSpec(FindingsDoc, "enrich:findings:deobf"),
    "similarity": PortSpec(__import__("models").JsonDoc, "meta:similarity"),
    "memdump_findings": PortSpec(FindingsDoc, "findings:memdump"),
    "sqlite_findings": PortSpec(FindingsDoc, "findings:sqlite"),
    "pcap_findings": PortSpec(FindingsDoc, "findings:pcap"),
    "carve_streams": PortSpec(FindingsDoc, "enrich:findings:carve"),
    "crypto_attribution": PortSpec(FindingsDoc, "enrich:findings:crypto"),
    "image_findings": PortSpec(FindingsDoc, "findings:image"),
    "jvm_findings": PortSpec(FindingsDoc, "findings:jar"),
    "structured_findings": PortSpec(FindingsDoc, "findings:structured"),
    "pdf_ocr": PortSpec(tools_re.TextDoc, "meta:ocr"),
    "unix_archive_findings": PortSpec(FindingsDoc, "findings:unix_archive"),
    "script_findings": PortSpec(FindingsDoc, "findings:script"),
    "go_rust": PortSpec(FindingsDoc, "enrich:findings:go_rust"),
    "ole2_deep": PortSpec(FindingsDoc, "enrich:findings:ole2"),
    "elf_hardening": PortSpec(FindingsDoc, "enrich:findings:elf_hardening"),
    "unix_extract_elf": PortSpec(tools_re.ArtifactPath, "elf"),
    "carve_pe": PortSpec(tools_re.ArtifactPath, "pe:carved"),
    "builtin_yarax": PortSpec(FindingsDoc, "enrich:findings:yarax_builtin"),
    "pe_authenticode": PortSpec(FindingsDoc, "enrich:findings:pe_authenticode"),
    "dotnet_il": PortSpec(FindingsDoc, "enrich:findings:dotnet_il"),
    "macho_codesign": PortSpec(FindingsDoc, "enrich:findings:macho_codesign"),
    "network_iocs": PortSpec(FindingsDoc, "enrich:findings:iocs"),
    "lnk_audit": PortSpec(FindingsDoc, "enrich:findings:lnk"),
    "shellcode_sift": PortSpec(FindingsDoc, "enrich:findings:shellcode"),
    "rtf_eml_audit": PortSpec(FindingsDoc, "enrich:findings:rtf_eml"),
    "firmware_audit": PortSpec(FindingsDoc, "enrich:findings:firmware"),
    "evtx_audit": PortSpec(FindingsDoc, "enrich:findings:evtx"),
    "entropy_profile": PortSpec(FindingsDoc, "enrich:findings:entropy_profile"),
    "pe_overlay": PortSpec(FindingsDoc, "enrich:findings:pe_overlay"),
    "binary_toolchain": PortSpec(FindingsDoc, "enrich:findings:toolchain"),
    "pdf_active": PortSpec(FindingsDoc, "enrich:findings:pdf_active"),
    "converged_pe": PortSpec(FindingsDoc, "converged:pe"),
    "converged_pe_full": PortSpec(FindingsDoc, "converged:pe_full"),
    "converged_pe_supreme": PortSpec(FindingsDoc, "converged:pe_supreme"),
    "converged_elf": PortSpec(FindingsDoc, "converged:elf"),
    "converged_macho": PortSpec(FindingsDoc, "converged:macho"),
    "converged_pdf": PortSpec(FindingsDoc, "converged:doc_pdf"),
    "converged_office": PortSpec(FindingsDoc, "converged:doc_office"),
    "converged_rtf_eml": PortSpec(FindingsDoc, "converged:doc_message"),
    "converged_dynamic": PortSpec(FindingsDoc, "converged:dynamic"),
    "converged_blob": PortSpec(FindingsDoc, "converged:blob"),
    "converged_verdict": PortSpec(__import__("verdict").VerdictDoc, "converged:verdict"),
    "yaraforge_scan": PortSpec(FindingsDoc, "enrich:findings:yaraforge"),
    "pe_x509_chain": PortSpec(FindingsDoc, "enrich:findings:pe_x509_chain"),
    "vba_deobf": PortSpec(FindingsDoc, "enrich:findings:vba_deobf"),
    "malduck_config": PortSpec(FindingsDoc, "enrich:findings:malduck_config"),
}

INTENTS: dict[str, tuple[str, tuple[str, ...]]] = {
    # key -> (target, keywords seen in either language)
    "injection": ("findings", ("inject", "tiêm", "injection", "malware", "mã độc", "độc hại")),
    "safe": ("verdict", ("an toàn", "safe", "đánh giá", "verdict", "kết luận", "risk", "rủi ro", "nguy hiểm")),
    "imports": ("imports", ("import", "api", "hàm nhập", "nhập khẩu", "iat")),
    "sections": ("sections", ("section", "phân đoạn", "w+x", "quyền ghi")),
    "manifest": ("manifest", ("manifest", "permission", "quyền", "activity", "apk info", "package")),
    "hash": ("hashes", ("hash", "sha", "băm", "checksum", "dấu vân")),
    "info": ("info", ("info", "thông tin", "kiến trúc", "arch", "header", "cấu trúc file")),
    "strings": ("strings", ("string", "chuỗi", "text trong")),
    "text": ("text", ("text", "văn bản", "nội dung", "đọc file")),
    "unpack": ("unpack", ("giải nén", "unpack", "bóc", "extract", "decompile apk")),
    # Deliberately specific phrases: bare "hàm" also appears in "hàm nhập"
    # (imports) and would force the heavy Ghidra path on a light question.
    "functions": ("functions", ("call graph", "đồ thị gọi", "phân tích hàm", "liệt kê hàm",
                               "ghidra", "hàm đáng ngờ", "suspicious function")),
    # Separate intent on purpose: asking for machine code must NOT compete with
    # the cheap sections path, or the planner always answers with pyelftools.
    "disasm": ("disasm", ("hợp ngữ", "assembly", "disassemble", "disassembly",
                          "lệnh máy", "mã máy", "opcode", "syscall", "shellcode",
                          "anti-debug", "chống debug", "objdump")),
    "pdf": ("pdf_text", ("pdf",)),
    "packing": ("packing", ("bị pack", "packed", "bị nén", "nén chặt", "obfusc",
                            "protector", "upx", "vmprotect", "themida", "chống dịch ngược")),
    "signatures": ("signatures", ("yara", "chữ ký", "signature", "quét luật")),
    "string_iocs": ("string_iocs", ("ioc", "chuỗi đáng ngờ", "string ioc", "url trong")),
    "tampering": ("apk_tampering", ("tampering", "giả mạo apk", "apk zip")),
    "spoof": ("magic_spoof", ("spoof", "giả mạo định dạng", "magic mismatch")),
    "native_code": ("native_disasm", ("native", "thư viện .so", "native code", "mã nhị phân trong apk")),
    "archive_pe": ("embedded_pe", ("pe trong zip", "embedded pe", "exe trong zip", "giải nén kiểm tra")),
    "archive_listing": ("archive_listing", ("archive listing", "danh sách tệp nén", "nội dung nén")),
    "packer_info": ("packer_info", ("audit packer", "kiểm tra packer", "trình nén")),
    "binary_info": ("binary_info", ("audit header", "kiểm tra bảo mật header", "binary security info")),
    "installer_payload": ("installer_payload", ("installer payload", "nsis", "bóc installer", "inner exe")),
    "office_macro": ("office_macro", ("macro", "vba", "office doc", "tài liệu office")),
    "macho": ("macho_findings", ("mach-o", "macho", "macos app")),
    "dex_bytecode": ("dex_bytecode", ("dex", "dalvik", "bytecode", "classes.dex")),
    "ooxml_findings": ("ooxml_findings", ("ooxml", "xlsx", "docx", "pptx", "spreadsheet", "excel formula")),
    "wasm_findings": ("wasm_findings", ("wasm", "webassembly", "wasi")),
    "dotnet_clr": ("dotnet_clr", ("dotnet", ".net", "clr", "pinvoke", "il_only", "cil")),
    "emulation": ("emulation", ("emulate", "emulation", "unicorn", "stack string", "giả lập")),
    "deobf": ("deobf", ("deobfuscate", "deobf", "z3", "smt", "opaque predicate", "giải mã chuỗi")),
    "similarity": ("similarity", ("similarity", "so sánh nhị phân", "ctph", "fuzzy hash", "diff binary")),
    "memdump_findings": ("memdump_findings", ("minidump", "memdump", "dmp", "lsass", "crash dump")),
    "sqlite_findings": ("sqlite_findings", ("sqlite", "database", "cơ sở dữ liệu")),
    "pcap_findings": ("pcap_findings", ("pcap", "pcapng", "packet capture", "gói tin mạng")),
    "carve_streams": ("carve_streams", ("carve", "embedded stream", "binwalk", "overlay carve")),
    "crypto_attribution": ("crypto_attribution", ("imphash", "rich header", "authenticode", "x509", "signing cert")),
    "image_findings": ("image_findings", ("stego", "polyglot", "lsb", "image audit")),
    "jvm_findings": ("jvm_findings", ("jar", "jvm", "log4shell", "jndi", "java class", "java bytecode")),
    "structured_findings": ("structured_findings", ("formula injection", "hardcoded secret", "csv audit", "json secret")),
    "pdf_ocr": ("pdf_ocr", ("ocr", "tesseract", "scanned pdf", "scan chữ")),
    "unix_archive_findings": ("unix_archive_findings", ("deb", "debian", "tar.xz", "tar.zst", "unix archive")),
    "script_findings": ("script_findings", ("script audit", "powershell script", "python ast", "source audit")),
    "go_rust": ("go_rust", ("golang", "go buildinfo", "rust cargo", "rustc", "gopclntab")),
    "ole2_deep": ("ole2_deep", ("ole2", "cfbf", "ole10native", "msi customaction", "compound binary")),
    "elf_hardening": ("elf_hardening", ("relro", "stack canary", "rpath", "elf hardening", "pie check")),
    "unix_extract_elf": ("unix_extract_elf", ("extract deb elf", "deb elf", "unix extract elf", "carve deb")),
    "carve_pe": ("carve_pe", ("carve pe", "extract polyglot pe", "embedded pe carve")),
    "builtin_yarax": ("builtin_yarax", ("yarax", "yara-x", "builtin yara", "packer rule")),
    "pe_authenticode": ("pe_authenticode", ("pdb path", "delay import", "win_certificate", "pe signature")),
    "dotnet_il": ("dotnet_il", ("il opcodes", "pinvoke implmap", "confuserex", "dotnet il")),
    "macho_codesign": ("macho_codesign", ("entitlements", "lc_code_signature", "codesign", "dylib hijack")),
    "network_iocs": ("network_iocs", ("c2 ioc", "onion", "crypto wallet", "webhook", "registry persistence")),
    "lnk_audit": ("lnk_audit", ("lnk", "shortcut", "shllink")),
    "shellcode_sift": ("shellcode_sift", ("raw shellcode", "peb walk", "getpc", "nop sled", "ror13")),
    "rtf_eml_audit": ("rtf_eml_audit", ("rtf", "eml", "equation editor", "cve-2017-11882", "phishing email", "email attachment")),
    "firmware_audit": ("firmware_audit", ("firmware", "squashfs", "u-boot", "uefi fvh", "cramfs", "jffs2", "rom image")),
    "evtx_audit": ("evtx_audit", ("evtx", "event log", "sysmon", "windows log", "event 1102", "event 4697")),
    "entropy_profile": ("entropy_profile", ("entropy heatmap", "entropy profile", "encrypted cave", "entropy windows")),
    "pe_overlay": ("pe_overlay", ("pe overlay", "inno setup", "autoit", "pyinstaller overlay", "sfx overlay")),
    "binary_toolchain": ("binary_toolchain", ("toolchain", "compiler fingerprint", "delphi", "nuitka", "garble", "mingw")),
    "pdf_active": ("pdf_active", ("pdf javascript", "pdf openaction", "pdf launch", "pdf active", "pdf embedded file")),
    "converged_pe": ("converged_pe", ("converged pe", "pe killchain", "pe fusion", "fuse pe")),
    "converged_pe_full": ("converged_pe_full", ("pe full fusion", "pe attribution fusion", "stage2 pe")),
    "converged_pe_supreme": ("converged_pe_supreme", ("supreme pe", "stage3 pe", "9-branch pe", "pe supreme fusion")),
    "converged_elf": ("converged_elf", ("converged elf", "elf killchain", "elf fusion")),
    "converged_macho": ("converged_macho", ("converged macho", "macho killchain", "macho fusion")),
    "converged_pdf": ("converged_pdf", ("converged pdf", "pdf killchain", "pdf fusion")),
    "converged_office": ("converged_office", ("converged office", "office killchain", "ole2 fusion")),
    "converged_rtf_eml": ("converged_rtf_eml", ("converged rtf", "converged eml", "phishing killchain")),
    "converged_dynamic": ("converged_dynamic", ("converged dynamic", "dynamic killchain", "dynamic proof")),
    "converged_blob": ("converged_blob", ("converged blob", "blob killchain", "shellcode fusion")),
    "converged_verdict": ("converged_verdict", ("converged verdict", "killchain verdict", "fused verdict", "hội tụ")),
    "yaraforge_scan": ("yaraforge_scan", ("yaraforge", "yara-forge", "apt rules", "5000 yara")),
    "pe_x509_chain": ("pe_x509_chain", ("x509 chain", "signify", "cert chain", "verify authenticode", "tampered signature")),
    "vba_deobf": ("vba_deobf", ("vba deobf", "mraptor", "oletools", "xlm macro", "vba stomping")),
    "malduck_config": ("malduck_config", ("malduck", "malware config", "aplib", "lznt1", "rc4 config")),
}

# One keyword belongs to exactly one intent. "disassemble" was listed under
# `functions`, so a disassembly question routed to the heavy Ghidra tier and
# stopped at the approval gate while the cheap capstone path was never
# considered. Cheaper than a priority scheme and catches the whole class.
_WORD_OWNER: dict[str, str] = {}
for _intent, (_target, _words) in INTENTS.items():
    for _word in _words:
        _claimed = _WORD_OWNER.setdefault(_word, _intent)
        if _claimed != _intent:
            raise RuntimeError(
                f"router: keyword {_word!r} is claimed by both {_claimed!r} and {_intent!r}"
            )

# Domain the intent needs when the file type cannot serve it alone.
DOMAIN_HINTS: dict[str, str] = {"imports": "imports", "sections": "sections"}

# Where an intent is even meaningful. Without this, "có quyền ghi" (write
# permission) on an ELF matched the APK manifest intent and produced an
# impossible goal pair -- the gate refused it, which is right, but the router
# should not have asked in the first place.
DOMAIN_SCOPE: dict[str, set[str]] = {
    "manifest": {"apk", "xapk"},
    "injection": {"pe", "msi"},
    "imports": {"pe", "elf", "macho", "msi"},
    "sections": {"pe", "elf", "macho", "msi"},
    "pdf": {"pdf"},
    "unpack": {"apk", "zip", "xapk", "msi", "targz"},
    "functions": {"pe", "elf"},  # Ghidra reads executables, not documents
    "disasm": {"elf"},  # capstone covers x86/ARM/ARM64/MIPS/PPC/RISCV; see rewb_config.toml
    "info": {"pe", "elf", "apk"},
    "strings": {"pe", "elf", "apk", "pdf"},
    "text": {"pe", "elf", "apk", "pdf", "zip"},
    "hash": {"pe", "elf", "apk", "pdf", "zip", "wasm", "memdump", "sqlite", "pcap", "image", "jar", "structured", "unix_archive", "script", "lnk", "evtx", "rtf", "eml", "artifact"},
    "safe": {"pe", "elf", "apk", "pdf", "zip", "msi", "xapk", "targz", "macho", "oledoc", "ooxml", "wasm", "memdump", "sqlite", "pcap", "image", "jar", "structured", "unix_archive", "script"},
    "string_iocs": {"pe", "elf", "apk", "zip", "msi", "xapk"},
    "tampering": {"apk", "xapk"},
    "spoof": {"pe", "elf", "apk", "pdf", "zip", "msi", "xapk", "targz", "macho", "oledoc", "ooxml", "wasm", "memdump", "sqlite", "pcap", "image", "jar", "structured", "unix_archive", "script", "lnk", "evtx", "rtf", "eml", "artifact"},
    "native_code": {"apk", "zip", "elf", "xapk"},
    "archive_pe": {"zip", "msi"},
    "archive_listing": {"apk", "zip", "xapk"},
    "packer_info": {"pe", "elf", "apk", "zip", "artifact"},
    "binary_info": {"pe", "elf", "apk", "pdf", "zip", "macho", "artifact"},
    "installer_payload": {"pe"},
    "office_macro": {"oledoc"},
    "macho": {"targz", "macho"},
    "dex_bytecode": {"apk", "xapk"},
    "ooxml_findings": {"ooxml"},
    "wasm_findings": {"wasm"},
    "dotnet_clr": {"pe"},
    "emulation": {"pe", "elf"},
    "deobf": {"pe", "elf", "macho"},
    "similarity": {"pe", "elf", "macho"},
    "memdump_findings": {"memdump"},
    "sqlite_findings": {"sqlite"},
    "pcap_findings": {"pcap"},
    "carve_streams": {"pe", "elf", "apk", "xapk", "zip", "pdf", "oledoc", "image", "jar", "lnk", "artifact"},
    "crypto_attribution": {"pe", "elf", "macho", "jar"},
    "image_findings": {"image"},
    "jvm_findings": {"jar"},
    "structured_findings": {"structured"},
    "pdf_ocr": {"pdf"},
    "unix_archive_findings": {"unix_archive"},
    "script_findings": {"script"},
    "go_rust": {"pe", "elf", "macho"},
    "ole2_deep": {"oledoc", "msi"},
    "elf_hardening": {"elf"},
    "unix_extract_elf": {"unix_archive"},
    "carve_pe": {"blob"},
    "builtin_yarax": {"pe", "elf", "apk", "xapk", "zip", "pdf", "oledoc", "ooxml", "image", "jar", "script", "artifact"},
    "pe_authenticode": {"pe"},
    "dotnet_il": {"pe"},
    "macho_codesign": {"macho", "targz"},
    "network_iocs": {"pe", "elf", "apk", "xapk", "zip", "pdf", "oledoc", "image", "jar", "structured", "script", "lnk", "evtx", "rtf", "eml", "artifact"},
    "lnk_audit": {"lnk"},
    "shellcode_sift": {"blob"},
    "rtf_eml_audit": {"rtf", "eml", "artifact"},
    "firmware_audit": {"blob"},
    "evtx_audit": {"evtx", "artifact"},
    "entropy_profile": {"pe", "elf", "macho", "jar", "msi", "wasm"},
    "pe_overlay": {"pe"},
    "binary_toolchain": {"pe", "elf", "macho"},
    "pdf_active": {"pdf"},
    "converged_pe": {"pe"},
    "converged_pe_full": {"pe"},
    "converged_pe_supreme": {"pe"},
    "converged_elf": {"elf"},
    "converged_macho": {"macho", "targz"},
    "converged_pdf": {"pdf"},
    "converged_office": {"oledoc", "msi"},
    "converged_rtf_eml": {"rtf", "eml"},
    "converged_dynamic": {"pe", "elf"},
    "converged_blob": {"blob", "pe", "oledoc", "pdf", "rtf", "eml"},
    "converged_verdict": {"pe", "elf", "macho", "targz", "pdf", "oledoc", "msi", "rtf", "eml", "blob"},
    "yaraforge_scan": {"pe", "elf", "apk", "xapk", "zip", "pdf", "oledoc", "ooxml", "image", "jar", "script", "blob", "artifact"},
    "pe_x509_chain": {"pe"},
    "vba_deobf": {"oledoc"},
    "malduck_config": {"blob", "pe", "oledoc", "pdf", "rtf", "eml"},
}

from config import SETTINGS as CFG

FAST_BUDGET = CFG.budget.fast_s
DEEP_BUDGET = CFG.budget.deep_s
DEFAULT_BUDGET = CFG.budget.default_s

DEEP_WORDS = ("sâu", "deep", "toàn bộ", "full", "kỹ", "thorough", "chậm cũng được")
FAST_WORDS = ("nhanh", "fast", "nhanh nhất", "quick", "gọn")


class RouteRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    goals: list[PortSpec]
    budget_s: float = Field(gt=0)
    max_depth: int = Field(ge=1)
    rationale: str
    status: Literal["ok", "inconclusive", "infeasible", "empty"] = "ok"

    @field_validator("goals")
    @classmethod
    def _closed_vocabulary(cls, goals: list[PortSpec]) -> list[PortSpec]:
        allowed = {str(port) for port in TARGETS.values()}
        for goal in goals:
            if str(goal) not in allowed:
                raise ValueError(f"goal {goal} is not in the closed target vocabulary")
        return goals


def register_intent(name: str, port: PortSpec, keywords: tuple[str, ...], domains) -> None:
    """Extension point for plugins: teach the router a new target without
    editing this file. Validated against the closed vocabulary like everything
    else, so a plugin cannot invent a goal the lattice does not know."""
    port = port if isinstance(port, PortSpec) else parse_port(port)
    clean_keywords = tuple(dict.fromkeys(keywords))
    conflicts = [w for w in clean_keywords if w in _WORD_OWNER and _WORD_OWNER[w] != name]
    if conflicts:
        raise ValueError(f"router: keyword(s) {conflicts!r} already claimed")
    for old_word in [w for w, owner in _WORD_OWNER.items() if owner == name]:
        _WORD_OWNER.pop(old_word, None)
    TARGETS[name] = port
    INTENTS[name] = (name, clean_keywords)
    DOMAIN_SCOPE[name] = set(domains)
    for word in clean_keywords:
        _WORD_OWNER[word] = name


def unregister_intent(name: str) -> None:
    """Remove a dynamically registered plugin intent and release its keywords."""
    TARGETS.pop(name, None)
    INTENTS.pop(name, None)
    DOMAIN_SCOPE.pop(name, None)
    for word in [w for w, owner in _WORD_OWNER.items() if owner == name]:
        _WORD_OWNER.pop(word, None)


def enable_safe_domain(domain: str) -> None:
    """Allow an authoritative Domain Pack format to route `safe`/`verdict` queries."""
    dom = domain.strip()
    if dom and dom not in ("any", "artifact"):
        DOMAIN_SCOPE.setdefault("safe", set()).add(dom)


def disable_safe_domain(domain: str) -> None:
    if "safe" in DOMAIN_SCOPE:
        DOMAIN_SCOPE["safe"].discard(domain.strip())


_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)
_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
_SQLITE_MAGIC = b"SQLite format 3\x00"
_PCAP_MAGICS = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
)
_DOMAIN_CACHE_LOCK = threading.Lock()
_DOMAIN_CACHE: dict[tuple[str, int, int], str] = {}
_DOMAIN_CACHE_LAT_VER: int = -1
_DOMAIN_DETECTORS: dict[str, Any] = {}
_SCALED_CACHE_LOCK = threading.Lock()
_SCALED_CACHE: dict[tuple[Any, ...], tuple[Any, Any, Any, Any]] = {}


def register_domain_detector(domain: str, probe: Any) -> None:
    """Register an open content/structure detector without editing `detect_domain`."""
    dom = domain.strip()
    if not dom or not callable(probe):
        raise ValueError(f"invalid domain detector for {domain!r}")
    with _DOMAIN_CACHE_LOCK:
        _DOMAIN_DETECTORS[dom] = probe
        _DOMAIN_CACHE.clear()


def unregister_domain_detector(domain: str) -> None:
    with _DOMAIN_CACHE_LOCK:
        _DOMAIN_DETECTORS.pop(domain.strip(), None)
        _DOMAIN_CACHE.clear()


def detect_domain(path: str | Path) -> str:
    """Cheap local detection. Not magika: the router must answer in milliseconds."""
    global _DOMAIN_CACHE_LAT_VER
    file = Path(path)
    lat_ver = getattr(P.LAT, "_version", 0)
    cache_key: tuple[str, int, int] | None = None
    try:
        st = file.stat()
        cache_key = (str(file), st.st_size, st.st_mtime_ns)
        with _DOMAIN_CACHE_LOCK:
            if lat_ver != _DOMAIN_CACHE_LAT_VER:
                _DOMAIN_CACHE.clear()
                _DOMAIN_CACHE_LAT_VER = lat_ver
            hit = _DOMAIN_CACHE.get(cache_key)
        if hit is not None:
            return hit
    except OSError:
        pass
    with file.open("rb") as handle:
        head = handle.read(8192)
    custom_dom: str | None = None
    for cand_dom, probe in list(_DOMAIN_DETECTORS.items()):
        if probe(file, head):
            custom_dom = cand_dom
            break
    if custom_dom is None and hasattr(P.LAT, "detect"):
        custom_dom = P.LAT.detect(head, "")
    if custom_dom is not None:
        dom = custom_dom
    elif head.startswith(b"MZ"):
        dom = "pe"
    elif head.startswith(b"\x7fELF"):
        dom = "elf"
    elif head.startswith(b"%PDF"):
        dom = "pdf"
    elif head.startswith(b"\x00asm"):
        dom = "wasm"
    elif head.startswith(_LNK_MAGIC):
        dom = "lnk"
    elif head.startswith(b"ElfFile\x00"):
        dom = "evtx"
    elif head.startswith((b"{\\rtf", b"{\\rt")):
        dom = "rtf"
    elif head.startswith(b"MDMP"):
        dom = "memdump"
    elif head.startswith(_SQLITE_MAGIC):
        dom = "sqlite"
    elif len(head) >= 4 and head[:4] in _PCAP_MAGICS:
        dom = "pcap"
    elif head.startswith(b"\x89PNG\r\n\x1a\n") or head.startswith(b"\xff\xd8\xff") or head.startswith((b"GIF87a", b"GIF89a")) or (head.startswith(b"BM") and file.suffix.lower() == ".bmp") or (len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP"):
        dom = "image"
    elif len(head) >= 8 and head[:4] == b"\xca\xfe\xba\xbe":
        major = int.from_bytes(head[6:8], "big")
        dom = "jar" if major >= 45 else "macho"
    elif len(head) >= 4 and head[:4] in _MACHO_MAGICS and file.suffix.lower() != ".class":
        dom = "macho"
    elif head.startswith(_OLE2_MAGIC):
        dom = "msi" if file.suffix.lower() in (".msi", ".msp", ".mst") else "oledoc"
    elif head.startswith((b"!<arch>\n", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd", b"BZh")):
        dom = "unix_archive"
    elif head.startswith(b"\x1f\x8b"):
        lname = file.name.lower()
        if lname.endswith((".tar.gz", ".tgz")):
            dom = "targz"
        else:
            # Content-first: a plain `.gz` whose decompressed head is a tar
            # (ustar magic at offset 257) routes to the unix archive auditor.
            dom = "gzip"
            try:
                import zlib  # noqa: PLC0415

                dec = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(head[:8192], 4096)
                if len(dec) >= 262 and dec[257:262] == b"ustar":
                    dom = "unix_archive"
            except Exception:  # noqa: BLE001
                pass
    elif head.startswith(b"PK\x03\x04"):
        import zipfile

        try:
            with zipfile.ZipFile(file) as archive:
                names = set(archive.namelist())
        except Exception:
            dom = "jar" if file.suffix.lower() in (".jar", ".war", ".ear") else "zip"
        else:
            if "AndroidManifest.xml" in names:
                dom = "apk"
            elif "manifest.json" in names and any(n.lower().endswith(".apk") for n in names):
                dom = "xapk"
            elif "[Content_Types].xml" in names and any(
                n.startswith(("word/", "xl/", "ppt/")) for n in names
            ):
                dom = "ooxml"
            elif (
                "META-INF/MANIFEST.MF" in names
                or any(n.lower().endswith(".class") for n in names)
                or file.suffix.lower() in (".jar", ".war", ".ear")
            ):
                dom = "jar"
            else:
                dom = "zip"
    elif file.suffix.lower() in (".json", ".jsonl", ".ndjson", ".csv", ".tsv"):
        dom = "structured"
    elif file.suffix.lower() in (
        ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
        ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".sh", ".bash", ".zsh", ".ksh",
        ".lua", ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx",
        ".html", ".htm", ".vbs", ".vbe", ".wsf", ".wsh", ".hta", ".jse",
        ".php", ".php3", ".php4", ".php5", ".phtml", ".rb", ".rake", ".gemspec",
        ".pl", ".pm", ".java", ".jsp", ".cs", ".swift",
    ) or head.startswith(b"#!"):
        dom = "script"
    elif file.suffix.lower() == ".eml" or head.startswith((b"From:", b"Return-Path:", b"Received:", b"MIME-Version:")):
        dom = "eml"
    else:
        lat_ext_dom = P.LAT.detect(b"", file.suffix) if hasattr(P.LAT, "detect") else None
        dom = lat_ext_dom or "artifact"
    if cache_key is not None:
        with _DOMAIN_CACHE_LOCK:
            if len(_DOMAIN_CACHE) >= 2048:
                _DOMAIN_CACHE.clear()
            _DOMAIN_CACHE[cache_key] = dom
    return dom


def _budget(query: str) -> tuple[float, str]:
    lowered = query.lower()
    if any(word in lowered for word in DEEP_WORDS):
        return DEEP_BUDGET, "deep analysis requested"
    if any(word in lowered for word in FAST_WORDS):
        return FAST_BUDGET, "fast answer requested"
    return DEFAULT_BUDGET, "default budget"


def _pick_targets(query: str, domain: str) -> tuple[list[PortSpec], list[str]]:
    lowered = query.lower()
    picked: list[PortSpec] = []
    seen: set[str] = set()
    notes: list[str] = []
    for key, (target, words) in INTENTS.items():
        if not any(word in lowered for word in words):
            continue
        scope = DOMAIN_SCOPE.get(key)
        if (
            scope is not None
            and domain not in scope
            and not any(s != "artifact" and P.LAT.is_subtype(domain, s) for s in scope)
        ):
            notes.append(f"{key}: not applicable to domain {domain}")
            continue
        chosen = target
        # Domain-sensitive intents resolve against the actual file type.
        if target in ("imports", "sections"):
            suffix = (
                "pe"
                if domain in ("pe", "msi")
                else "elf"
                if domain == "elf"
                else "macho"
                if domain == "macho"
                else None
            )
            if suffix is None:
                notes.append(f"{target}: no {target} analyser for domain {domain}")
                continue
            chosen = f"{target}_{suffix}"
        if target == "pdf_text" and domain != "pdf":
            continue
        if chosen in seen:
            continue
        seen.add(chosen)
        picked.append(TARGETS[chosen])
    return picked, notes


def route_scaled(
    query: str,
    seed_path: str | Path | None = None,
    *,
    env_ctx: Any = None,
    lattice: Any = None,
    registry: Any = None,
    approve: bool = False,
) -> dict[str, Any]:
    """Route via R2 scaling retrieval (bitmask -> coarse-to-fine -> TKG+PPR chains)."""
    import retrieval_scaling as RS  # noqa: PLC0415

    domain = detect_domain(seed_path) if seed_path is not None else "artifact"
    budget, budget_note = _budget(query)
    goals, notes = _pick_targets(query, domain)

    reg = registry if registry is not None else P.REG
    lat = lattice if lattice is not None else P.LAT
    seed_ports = (
        PortSpec(tools_re.ArtifactPath, domain),
        PortSpec(P.ExecutionContext, "artifact"),
    )

    if env_ctx is None:
        ctx = RS.EnvironmentContext(
            os_name=sys.platform,
            approved=approve,
            available_ports=seed_ports,
            require_priceable=True,
        )
    else:
        ctx = env_ctx

    effective_ports = ctx.available_ports if ctx.available_ports else seed_ports
    mask_ctx = RS.EnvironmentContext(
        os_name=ctx.os_name,
        approved=ctx.approved,
        capabilities=ctx.capabilities,
        available_ports=effective_ports,
        banned_tools=ctx.banned_tools,
        require_priceable=ctx.require_priceable,
    )
    if not goals:
        index = RS.ConstraintBitmaskIndex(reg, lat)
        eligible = index.eligible_tools(mask_ctx, lat)
        empty_ctf = RS.CoarseToFineResult(
            selected_clusters=(),
            ranked_tools=(),
            excluded_tools=frozenset(reg.nodes),
            bitmask_zeroed=frozenset(reg.nodes) - eligible,
            tool_scores={},
        )
        req = RouteRequest(
            goals=[],
            budget_s=budget,
            max_depth=4,
            status="empty",
            rationale="no intent matched the closed vocabulary: " + "; ".join(notes),
        )
        return {
            "request": req,
            "coarse_to_fine": empty_ctf,
            "tkg_chains": [],
            "domain": domain,
            "eligible_tools": eligible,
            "chain_eligible": frozenset(),
            "notes": notes,
        }

    depth = max(CFG.planner.max_depth, len(goals) + 4)
    rationale = f"domain={domain}; {budget_note}; goals={len(goals)}; depth={depth}; retrieval=scaled"
    scaled_cache_key: tuple[Any, ...] | None = None
    if env_ctx is None and lattice is None and registry is None:
        scaled_cache_key = (
            P.graph_fingerprint(),
            domain,
            tuple(str(g) for g in goals),
            bool(approve),
        )
        with _SCALED_CACHE_LOCK:
            cached_scaled = _SCALED_CACHE.get(scaled_cache_key)
    else:
        cached_scaled = None

    if cached_scaled is not None:
        eligible, ctf, chain_eligible, chains = cached_scaled
    else:
        index = RS.ConstraintBitmaskIndex(reg, lat)
        eligible = index.eligible_tools(mask_ctx, lat)
        ctf = RS.coarse_to_fine_route(seed_ports, tuple(goals), ctx, reg, lat)
        tkg = RS.build_tkg(reg, lat, require_priceable=ctx.require_priceable)
        chain_ctx = RS.EnvironmentContext(
            os_name=ctx.os_name,
            approved=ctx.approved,
            capabilities=ctx.capabilities,
            available_ports=tuple(tkg.data_ports.values()),
            banned_tools=ctx.banned_tools,
            require_priceable=ctx.require_priceable,
        )
        chain_eligible = index.eligible_tools(chain_ctx, lat)
        chains = RS.discover_tkg_chains(tkg, seed_ports, tuple(goals), allowed_tools=chain_eligible)
        if scaled_cache_key is not None:
            with _SCALED_CACHE_LOCK:
                if len(_SCALED_CACHE) >= 256:
                    _SCALED_CACHE.clear()
                _SCALED_CACHE[scaled_cache_key] = (eligible, ctf, chain_eligible, chains)

    feasible = bool(ctf.ranked_tools or chains)
    if not feasible:
        req = RouteRequest(
            goals=goals,
            budget_s=budget,
            max_depth=depth,
            status="infeasible",
            rationale=rationale + "; no scaled route exists for these goals from this seed",
        )
    else:
        req = RouteRequest(
            goals=goals,
            budget_s=budget,
            max_depth=depth,
            rationale=rationale,
        )
    return {
        "request": req,
        "coarse_to_fine": ctf,
        "tkg_chains": chains,
        "domain": domain,
        "eligible_tools": eligible,
        "chain_eligible": chain_eligible,
        "notes": notes,
    }


def route(
    query: str,
    seed_path: str | Path | None = None,
    *,
    retrieval_mode: str = "keyword",
    env_ctx: Any = None,
    lattice: Any = None,
    registry: Any = None,
    approve: bool = False,
    solver: str = "best_first",
) -> tuple[RouteRequest, dict]:
    """Return the request plus a trace dict (domain, feasibility, notes)."""
    if retrieval_mode not in ("keyword", "scaled"):
        raise ValueError(f"unsupported retrieval_mode: {retrieval_mode!r}")

    if retrieval_mode == "scaled":
        scaled = route_scaled(
            query,
            seed_path,
            env_ctx=env_ctx,
            lattice=lattice,
            registry=registry,
            approve=approve,
        )
        req: RouteRequest = scaled["request"]
        domain = scaled["domain"]
        ctf = scaled["coarse_to_fine"]
        chains = scaled["tkg_chains"]
        trace: dict[str, Any] = {
            "domain": domain,
            "feasible": req.status == "ok",
            "plan": list(chains[0].tools) if chains else None,
            "cost": round(chains[0].total_cost, 2) if chains else None,
            "notes": scaled["notes"],
            "retrieval_mode": "scaled",
            "scaled": {
                "selected_clusters": list(ctf.selected_clusters),
                "ranked_tools": list(ctf.ranked_tools),
                "bitmask_zeroed": sorted(ctf.bitmask_zeroed),
                "tkg_chains": [list(c.tools) for c in chains],
            },
        }
        if req.status == "ok" and seed_path is not None and registry is None and lattice is None:
            precheck_banned = set(P.REG.nodes) - set(scaled["chain_eligible"])
            if env_ctx is not None:
                precheck_banned.update(env_ctx.banned_tools)
            feasibility = P.run(
                "route-precheck",
                seed_path,
                domain,
                tuple(req.goals),
                dry_run=True,
                max_depth=req.max_depth,
                approve=approve or bool(env_ctx is not None and env_ctx.approved),
                plan_banned=precheck_banned or None,
                solver=solver,
            )
            trace["feasible"] = (
                feasibility["plan"] is not None
                or feasibility["plan_status"] == "budget_exhausted"
            )
            trace["plan"] = feasibility["plan"]
            trace["cost"] = feasibility["cost"]
            if feasibility["plan"] is None:
                req = RouteRequest(
                    goals=req.goals,
                    budget_s=req.budget_s,
                    max_depth=req.max_depth,
                    status="infeasible",
                    rationale=req.rationale + "; no plan exists for these goals from this seed",
                )
        return req, trace

    domain = detect_domain(seed_path) if seed_path is not None else "artifact"
    budget, budget_note = _budget(query)
    goals, notes = _pick_targets(query, domain)

    if not goals:
        return (
            RouteRequest(
                goals=[], budget_s=budget, max_depth=4, status="empty",
                rationale="no intent matched the closed vocabulary: " + "; ".join(notes),
            ),
            {"domain": domain},
        )

    # Learn from the max_depth=4 bug: depth must scale with the number of goals.
    depth = max(CFG.planner.max_depth, len(goals) + 4)
    rationale = f"domain={domain}; {budget_note}; goals={len(goals)}; depth={depth}"

    if seed_path is None:
        sym_seeds = {
            "seed:0": P.Sym("seed:0", PortSpec(tools_re.ArtifactPath, domain)),
            "ctx:0": P.Sym("ctx:0", PortSpec(P.ExecutionContext, "artifact")),
        }
        preview = P.plan(
            tuple(goals),
            sym_seeds,
            lambda _t, _s: True,
            max_depth=depth,
        )
        trace = {
            "domain": domain,
            "feasible": preview is not None,
            "plan": [s[0] for s in preview[0]] if preview else None,
            "cost": round(preview[1], 2) if preview else None,
            "notes": notes,
        }
        if preview is None:
            return (
                RouteRequest(
                    goals=goals, budget_s=budget, max_depth=depth, status="infeasible",
                    rationale=rationale + "; no plan exists for these goals from this seed",
                ),
                trace,
            )
        return RouteRequest(goals=goals, budget_s=budget, max_depth=depth, rationale=rationale), trace

    # Same max_nodes as the caller's real run, so the plan is reusable from cache
    # instead of being computed twice. Budget exhaustion is still distinguished
    # from infeasibility below.
    feasibility = P.run("route-precheck", seed_path, domain, tuple(goals), dry_run=True,
                        max_depth=depth, solver=solver)
    trace = {
        "domain": domain,
        # Budget exhaustion is not infeasibility: the caller's real run gets the
        # full budget, and refusing here on a 400-push search would be a lie.
        "feasible": feasibility["plan"] is not None or feasibility["plan_status"] == "budget_exhausted",
        "plan": feasibility["plan"],
        "cost": feasibility["cost"],
        "notes": notes,
    }
    if feasibility["plan"] is None:
        # Refuse before running anything: a PDF cannot yield PE imports.
        return (
            RouteRequest(
                goals=goals, budget_s=budget, max_depth=depth, status="infeasible",
                rationale=rationale + "; no plan exists for these goals from this seed",
            ),
            trace,
        )
    return RouteRequest(goals=goals, budget_s=budget, max_depth=depth, rationale=rationale), trace


def _declared_domains() -> set[str]:
    """Every domain label the graph mentions, plus what detect_domain can return.

    A dependent output (OutDomain("{in0}:imports")) declares no domain of its
    own, so resolving it needs candidate input labels; the declared ones are the
    honest set.
    """
    domains = {"pe", "elf", "apk", "pdf", "zip", "artifact"}
    for node in P.REG.nodes.values():
        for annotation in (*node.ins, node.out):
            domains.add(parse_port(annotation).dom)
    domains.update(port.dom for port in TARGETS.values())
    return domains


def _out_ports(node) -> tuple[PortSpec, ...]:
    """Every port a node can emit. A dependent output resolves against the
    domains its inputs accept, so the check sees (ImportsDoc, pe:imports) and
    not the literal template {in0}:imports."""
    base = parse_port(node.out)
    rule = node.out_dom_rule
    if rule is None:
        return (base,)
    ins = tuple(parse_port(annotation) for annotation in node.ins)
    candidates = _declared_domains()
    ports: dict[str, PortSpec] = {}
    for combo in product(*(
        [dom for dom in candidates if P.LAT.is_subtype(dom, want.dom)] for want in ins
    )):
        resolved = rule.resolve(tuple(PortSpec(want.py, dom) for want, dom in zip(ins, combo, strict=False)))
        if rule.allowed is not None and resolved not in rule.allowed:
            continue  # the graph itself refuses this label; do not count it
        port = PortSpec(base.py, resolved)
        ports[str(port)] = port
    return tuple(ports.values())


def _registry_is_consistent() -> list[str]:
    """Every target must be producible by some node on BOTH axes: the py type
    says which document, the domain says which format it describes.

    A py-only check was blind -- ImportsDoc is produced, ImportsDoc@pe:imports
    might not be, and the router would then offer a goal no plan can reach.
    """
    problems: list[str] = []
    ports = [
        port
        for node in P.REG.nodes.values() if node.kind == "tool"
        for port in _out_ports(node)
    ]
    for name, want in TARGETS.items():
        typed = [port for port in ports if is_subtype(port.py, want.py)]
        if not typed:
            problems.append(
                f"{name}: py type {type_name(want.py)} is not produced by any node (py axis)"
            )
            continue
        if not any(product_is_subtype(port, want, P.LAT) for port in typed):
            available = ", ".join(sorted({port.dom for port in typed}))
            problems.append(
                f"{name}: domain {want.dom!r} is not reachable for {type_name(want.py)} "
                f"(domain axis); producers only emit: {available}"
            )
    return problems


if __name__ == "__main__":
    import json

    problems = _registry_is_consistent()
    print(json.dumps({"targets": len(TARGETS), "problems": problems}, indent=2, ensure_ascii=False))


# Drop-in plugins are loaded by planner_runtime, which runs while this module is
# still initialising, so their intents are queued by the loader and flushed here
# via callback injection (no plugin_loader -> router import edge).
try:
    import plugin_loader as _plugins

    _plugins.flush_intents(register_intent)
    if hasattr(_plugins, "flush_safe_domains"):
        _plugins.flush_safe_domains(enable_safe_domain)
except (ImportError, AttributeError):
    pass
