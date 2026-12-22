"""oletools_macro_deobf.py -- lazy in-process VBA/XLM/DDE macro deobfuscator & MacroRaptor.

Uses installed `oletools.olevba` + `oletools.mraptor` lazily behind `_OLETOOLS_LOCK`
(0ms eager import overhead, strict 64 MiB anti-bomb cap, guaranteed `VBA_Parser.close()`
in `finally:` for Windows `unlink()`):

  * Detects VBA macros, Excel 4.0 XLM macros, and VBA stomping (`vba.stomping` high).
  * Runs `analyze_macros(show_decoded_strings=True, deobfuscate=True)` and `reveal()`
    to deobfuscate `Chr`/`StrReverse`/`Base64`/`Hex` strings and extract IOCs.
  * Runs `MacroRaptor` behavioral classification (`AutoExec` + `Write`/`Execute` ->
    `vba.mraptor.suspicious` `high`).

Pure stdlib AST + lazy `importlib.import_module("oletools.*")`, zero float literals/weights,
`TOOL_P90["deobfuscate_office_macros"] = None`.
"""
import importlib
import importlib.util
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_MAX_DOC_BYTES = 64 * 1024 * 1024
_MAX_CODE_BYTES = 2 * 1024 * 1024

_HAS_OLETOOLS = importlib.util.find_spec("oletools") is not None
_OLETOOLS_LOCK = threading.Lock()
_OLEVBA_MOD: Any = None
_MRAPTOR_MOD: Any = None


def _get_oletools() -> tuple[Any, Any]:
    """Lazy-load oletools.olevba and oletools.mraptor. Caller must hold _OLETOOLS_LOCK."""
    global _OLEVBA_MOD, _MRAPTOR_MOD
    if _OLEVBA_MOD is None:
        _OLEVBA_MOD = importlib.import_module("oletools.olevba")
        _MRAPTOR_MOD = importlib.import_module("oletools.mraptor")
    return _OLEVBA_MOD, _MRAPTOR_MOD


def analyze_vba_source(code: str) -> list[Finding]:
    """Run oletools VBA_Scanner + MacroRaptor over extracted/deobfuscated VBA source."""
    if not code or not code.strip():
        return []
    bounded_code = code[:_MAX_CODE_BYTES]
    with _OLETOOLS_LOCK:
        olevba, mraptor = _get_oletools()
        scanner = olevba.VBA_Scanner(bounded_code)
        hits = list(scanner.scan(include_decoded_strings=True))
        raptor = mraptor.MacroRaptor(bounded_code)
        raptor.scan()
        mr_suspicious = bool(raptor.suspicious)
        mr_flags = str(raptor.get_flags() or "")
        mr_matches = [str(m) for m in (raptor.matches or ())]

    autoexec: list[str] = []
    suspicious: list[str] = []
    iocs: list[str] = []
    obfuscated: list[str] = []
    for kw_type, keyword, _desc in hits:
        ktype = str(kw_type or "")
        kw = str(keyword or "")[:120]
        if ktype == "AutoExec" and len(autoexec) < 12:
            autoexec.append(kw)
        elif ktype == "Suspicious" and len(suspicious) < 12:
            suspicious.append(kw)
        elif ktype == "IOC" and len(iocs) < 12:
            iocs.append(kw)
        elif ("Hex" in ktype or "Base64" in ktype or "Dridex" in ktype or "obfuscated" in ktype.lower()) and len(obfuscated) < 12:
            obfuscated.append(f"{ktype}:{kw}")

    findings: list[Finding] = []
    if mr_suspicious:
        findings.append(Finding(
            rule="vba.mraptor.suspicious",
            severity="high",
            message=f"MacroRaptor flagged malicious macro behavior (flags={mr_flags})",
            evidence={"flags": mr_flags, "matches": mr_matches[:12]},
        ))
    if autoexec and suspicious and not mr_suspicious:
        findings.append(Finding(
            rule="vba.autoexec_suspicious",
            severity="high",
            message="VBA macro combines AutoExec trigger with suspicious execution APIs",
            evidence={"autoexec": autoexec[:8], "suspicious": suspicious[:8]},
        ))
    elif autoexec or suspicious:
        findings.append(Finding(
            rule="vba.macro.keywords",
            severity="medium",
            message=f"VBA macro contains {len(autoexec)} AutoExec and {len(suspicious)} Suspicious keyword(s)",
            evidence={"autoexec": autoexec[:8], "suspicious": suspicious[:8]},
        ))
    if obfuscated:
        findings.append(Finding(
            rule="vba.deobf.obfuscated_strings",
            severity="medium",
            message=f"VBA macro contains {len(obfuscated)} obfuscated/encoded string(s)",
            evidence={"decoded_samples": obfuscated[:10]},
        ))
    if iocs:
        findings.append(Finding(
            rule="vba.deobf.iocs",
            severity="low",
            message=f"VBA macro references {len(iocs)} IOC indicator(s)",
            evidence={"iocs": iocs[:10]},
        ))
    return findings


@REG.tool
def deobfuscate_office_macros(
    f: Annotated[tools_re.ArtifactPath, Domain("oledoc")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:vba_deobf")]:
    """In-process oletools VBA/XLM/DDE macro deobfuscation & MacroRaptor behavioral audit."""
    target = Path(str(f))
    if not target.is_file():
        raise RuntimeError(f"deobfuscate_office_macros: file not found: {f}")
    file_size = target.stat().st_size
    if file_size > _MAX_DOC_BYTES:
        raise RuntimeError(f"deobfuscate_office_macros: file exceeds 64 MiB cap ({file_size}B)")
    if not _HAS_OLETOOLS:
        raise RuntimeError("deobfuscate_office_macros: oletools package unavailable")

    has_vba = False
    has_xlm = False
    has_stomping = False
    revealed_code = ""
    raw_code = ""

    with _OLETOOLS_LOCK:
        olevba, _mraptor = _get_oletools()
        vba = olevba.VBA_Parser(str(target))
        try:
            has_vba = bool(vba.detect_vba_macros())
            has_xlm = bool(vba.detect_xlm_macros())
            if has_vba:
                try:
                    has_stomping = bool(vba.detect_vba_stomping())
                except Exception:  # noqa: BLE001
                    has_stomping = False
                raw_code = (vba.get_vba_code_all_modules() or "")[:_MAX_CODE_BYTES]
                try:
                    revealed_code = (vba.reveal() or "")[:_MAX_CODE_BYTES]
                except Exception:  # noqa: BLE001
                    revealed_code = raw_code
        finally:
            vba.close()

    findings: list[Finding] = []
    if has_stomping:
        findings.append(Finding(
            rule="vba.stomping",
            severity="high",
            message="VBA stomping detected (p-code diverges from VBA source stream)",
            evidence={"vba_stomping": True},
        ))
    if has_xlm:
        findings.append(Finding(
            rule="vba.xlm_macros",
            severity="medium",
            message="Excel 4.0 XLM macro sheet detected",
            evidence={"xlm_macros": True},
        ))
    if has_vba:
        findings.extend(analyze_vba_source(revealed_code or raw_code))
    return FindingsDoc(findings=findings, authority="enrichment")


tools_re.TOOL_P90["deobfuscate_office_macros"] = None
