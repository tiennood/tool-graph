"""yara_builtin_rules.py -- singleton pre-compiled yara_x.Rules high-signal scanner.

Compiles a curated built-in YARA-X rule set once per process (packers/bundlers,
process injection, high-signal anti-debug evasion, PowerShell/shell droppers,
and PHP/ASPX/JSP webshells) and scans files via bounded zero-copy mmap with
lock-free per-call yara_x.Scanner instances.
"""
import importlib
import mmap
import os
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

MAX_SCAN_BYTES = 64 * 1024 * 1024
DEFAULT_TIMEOUT_S = 10
_VALID_SEVERITIES = frozenset({"info", "low", "medium", "high"})

BUILTIN_YARA_SOURCE = r"""
rule Builtin_Packer_UPX {
    meta:
        severity = "high"
        category = "packer"
        description = "UPX executable packer signature detected"
    strings:
        $upx = "UPX!" ascii
        $s0 = "UPX0" ascii
        $s1 = "UPX1" ascii
        $s2 = "UPX2" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and $upx and any of ($s0, $s1, $s2)
}

rule Builtin_Packer_VMProtect {
    meta:
        severity = "high"
        category = "packer"
        description = "VMProtect virtualization/protector section markers detected"
    strings:
        $v0 = ".vmp0" ascii
        $v1 = ".vmp1" ascii
        $v2 = ".vmp2" ascii
        $brand = "VMProtect" ascii nocase
    condition:
        uint16(0) == 0x5A4D and any of ($v0, $v1, $v2) and $brand
}

rule Builtin_Packer_Themida {
    meta:
        severity = "high"
        category = "packer"
        description = "Themida/WinLicense protector markers detected"
    strings:
        $s0 = ".themida" ascii nocase
        $s1 = ".winlice" ascii nocase
        $s2 = "Oreans Technologies" ascii nocase
        $s3 = "Themida" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule Builtin_Bundler_PyInstaller {
    meta:
        severity = "low"
        category = "bundler"
        description = "PyInstaller frozen executable archive marker detected"
    strings:
        $cookie = { 4D 45 49 0C 0B 0A 0B 0E }
        $pyi = "pyi-runtime-tmpdir" ascii
        $pyi2 = "PYZ-00.pyz" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and $cookie and any of ($pyi, $pyi2)
}

rule Builtin_Bundler_Nuitka {
    meta:
        severity = "low"
        category = "bundler"
        description = "Nuitka compiled Python binary markers detected"
    strings:
        $n1 = "__nuitka_version__" ascii
        $n2 = "NUITKA_ONEFILE_PARENT" ascii
        $n3 = "nuitka_onefile" ascii nocase
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and 2 of them
}

rule Builtin_Bundler_Electron_ASAR {
    meta:
        severity = "low"
        category = "bundler"
        description = "Electron ASAR application runtime markers detected"
    strings:
        $e1 = "ELECTRON_RUN_AS_NODE" ascii
        $e2 = "app.asar" ascii
        $e3 = "electron.asar" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and $e1 and any of ($e2, $e3)
}

rule Builtin_PE_Process_Injection_Triplet {
    meta:
        severity = "high"
        category = "injection"
        description = "PE contains classic remote process injection API triplet"
    strings:
        $alloc = "VirtualAllocEx" ascii
        $write = "WriteProcessMemory" ascii
        $exec1 = "CreateRemoteThread" ascii
        $exec2 = "NtCreateThreadEx" ascii
        $exec3 = "QueueUserAPC" ascii
    condition:
        uint16(0) == 0x5A4D and $alloc and $write and any of ($exec1, $exec2, $exec3)
}

rule Builtin_PE_Process_Hollowing {
    meta:
        severity = "high"
        category = "injection"
        description = "PE contains process hollowing API sequence"
    strings:
        $u1 = "NtUnmapViewOfSection" ascii
        $u2 = "ZwUnmapViewOfSection" ascii
        $w = "WriteProcessMemory" ascii
        $c = "SetThreadContext" ascii
        $r = "ResumeThread" ascii
    condition:
        uint16(0) == 0x5A4D and any of ($u1, $u2) and $w and $c and $r
}

rule Builtin_PE_AntiDebug_Evasion {
    meta:
        severity = "medium"
        category = "anti-analysis"
        description = "PE combines multiple active anti-debugging evasion APIs"
    strings:
        $a1 = "CheckRemoteDebuggerPresent" ascii
        $a2 = "NtSetInformationThread" ascii
        $a3 = "NtQueryInformationProcess" ascii
        $a4 = "OutputDebugStringA" ascii
    condition:
        uint16(0) == 0x5A4D and $a1 and $a2 and any of ($a3, $a4)
}

rule Builtin_Dropper_PowerShell_Encoded {
    meta:
        severity = "high"
        category = "dropper"
        description = "PowerShell encoded or download-and-execute dropper pattern"
    strings:
        $ps1 = "powershell" ascii nocase
        $ps2 = "pwsh" ascii nocase
        $enc1 = "-EncodedCommand" ascii nocase
        $enc2 = "-enc " ascii nocase
        $enc3 = "FromBase64String" ascii nocase
        $act1 = "Invoke-Expression" ascii nocase
        $act2 = "DownloadString(" ascii nocase
        $act3 = "Net.WebClient" ascii nocase
        $act4 = "-WindowStyle Hidden" ascii nocase
    condition:
        filesize < 4MB and any of ($ps1, $ps2) and any of ($enc1, $enc2, $enc3) and any of ($act1, $act2, $act3, $act4)
}

rule Builtin_Dropper_AMSI_Bypass {
    meta:
        severity = "high"
        category = "dropper"
        description = "PowerShell/memory AMSI bypass pattern detected"
    strings:
        $t1 = "amsiInitFailed" ascii nocase
        $t2 = "AmsiScanBuffer" ascii nocase
        $c1 = "AmsiUtils" ascii nocase
        $c2 = "VirtualProtect" ascii nocase
        $c3 = "SetValue" ascii nocase
    condition:
        filesize < 4MB and any of ($t1, $t2) and any of ($c1, $c2, $c3)
}

rule Builtin_Dropper_Shell_PipeExec {
    meta:
        severity = "high"
        category = "dropper"
        description = "Shell download-and-pipe-to-interpreter dropper pattern"
    strings:
        $dl1 = "curl " ascii
        $dl2 = "wget " ascii
        $url1 = "http://" ascii
        $url2 = "https://" ascii
        $pipe1 = "| sh" ascii
        $pipe2 = "| bash" ascii
        $pipe3 = "|sh" ascii
        $pipe4 = "|bash" ascii
    condition:
        filesize < 4MB and any of ($dl1, $dl2) and any of ($url1, $url2) and any of ($pipe1, $pipe2, $pipe3, $pipe4)
}

rule Builtin_Webshell_PHP {
    meta:
        severity = "high"
        category = "webshell"
        description = "PHP webshell direct request execution pattern detected"
    strings:
        $php = "<?php" ascii nocase
        $e1 = "eval($_POST" ascii nocase
        $e2 = "eval($_GET" ascii nocase
        $e3 = "eval($_REQUEST" ascii nocase
        $e4 = "assert($_POST" ascii nocase
        $e5 = "system($_GET" ascii nocase
        $e6 = "system($_POST" ascii nocase
        $e7 = "shell_exec($_" ascii nocase
        $e8 = "passthru($_" ascii nocase
    condition:
        filesize < 4MB and $php and any of ($e1, $e2, $e3, $e4, $e5, $e6, $e7, $e8)
}

rule Builtin_Webshell_ASPX_JSP {
    meta:
        severity = "high"
        category = "webshell"
        description = "ASPX or JSP webshell command execution pattern detected"
    strings:
        $aspx_tag = "<%@" ascii nocase
        $aspx_proc = "ProcessStartInfo" ascii nocase
        $aspx_req1 = "Request[" ascii nocase
        $aspx_req2 = "Request.Form" ascii nocase
        $aspx_req3 = "Request.QueryString" ascii nocase
        $jsp_exec = "Runtime.getRuntime().exec(" ascii
        $jsp_req = "request.getParameter(" ascii
    condition:
        filesize < 4MB and (
            ($aspx_tag and $aspx_proc and any of ($aspx_req1, $aspx_req2, $aspx_req3))
            or ($jsp_exec and $jsp_req)
        )
}
"""

_RULES_LOCK = threading.Lock()
_YARAX_MOD: Any = None
_BUILTIN_RULES: Any = None
_INIT_TRIED = False


def get_builtin_rules() -> Any:
    """Return process-wide singleton pre-compiled yara_x.Rules (or None if yara_x missing)."""
    global _YARAX_MOD, _BUILTIN_RULES, _INIT_TRIED
    if _INIT_TRIED:
        return _BUILTIN_RULES
    with _RULES_LOCK:
        if _INIT_TRIED:
            return _BUILTIN_RULES
        try:
            _YARAX_MOD = importlib.import_module("yara_x")
            try:
                import yara_rule_compiler_cache  # noqa: PLC0415

                _BUILTIN_RULES, _ = yara_rule_compiler_cache.get_or_compile_source(
                    BUILTIN_YARA_SOURCE,
                    namespace="builtin_rules",
                )
            except Exception:
                _BUILTIN_RULES = _YARAX_MOD.compile(BUILTIN_YARA_SOURCE)
        except Exception:
            _YARAX_MOD = None
            _BUILTIN_RULES = None
        _INIT_TRIED = True
    return _BUILTIN_RULES


def prewarm() -> bool:
    """Pre-compile the singleton built-in yara_x.Rules at daemon startup."""
    return get_builtin_rules() is not None


def _read_bounded_mmap(path: Path, max_scan_bytes: int) -> tuple[bytes, bool]:
    file_size = path.stat().st_size
    if file_size <= 0:
        return b"", False
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        if file_size <= max_scan_bytes:
            mm = mmap.mmap(fd, file_size, access=mmap.ACCESS_READ)
            try:
                return bytes(mm[:file_size]), False
            finally:
                mm.close()
        half = max(1, max_scan_bytes // 2)
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        try:
            head = bytes(mm[:half])
            tail = bytes(mm[file_size - half : file_size])
            return head + tail, True
        finally:
            mm.close()
    finally:
        os.close(fd)


def _rule_metadata(matching_rule: Any) -> dict[str, Any]:
    raw_meta = getattr(matching_rule, "metadata", None)
    if not raw_meta:
        return {}
    if isinstance(raw_meta, dict):
        return raw_meta
    out: dict[str, Any] = {}
    for item in raw_meta:
        if isinstance(item, tuple) and len(item) == 2:
            out[str(item[0])] = item[1]
    return out


def _scan_with_limits(
    path: str | Path,
    *,
    max_scan_bytes: int = MAX_SCAN_BYTES,
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> FindingsDoc:
    target = Path(str(path))
    if not target.is_file():
        raise RuntimeError(f"scan_builtin_yarax: expected regular file, got {target}")

    rules = get_builtin_rules()
    if rules is None or _YARAX_MOD is None:
        return FindingsDoc(findings=[], authority="signature")

    data, partial = _read_bounded_mmap(target, max_scan_bytes)
    if not data:
        return FindingsDoc(findings=[], authority="signature")

    scanner = _YARAX_MOD.Scanner(rules)
    scanner.set_timeout(int(timeout_s))
    result = scanner.scan(data)

    findings: list[Finding] = []
    for match in result.matching_rules:
        ident = str(match.identifier)
        meta = _rule_metadata(match)
        sev = str(meta.get("severity") or "medium").lower()
        if sev not in _VALID_SEVERITIES:
            sev = "medium"
        desc = str(meta.get("description") or f"built-in YARA-X rule {ident} matched")
        category = str(meta.get("category") or "signature")
        offsets: list[int] = []
        for pat in getattr(match, "patterns", ()):
            for inst in getattr(pat, "matches", ()):
                offsets.append(int(inst.offset))
                if len(offsets) >= 8:
                    break
            if len(offsets) >= 8:
                break
        findings.append(
            Finding(
                rule=f"yarax.builtin.{ident}",
                severity=sev,
                message=desc,
                evidence={
                    "category": category,
                    "offsets": sorted(offsets),
                    "bytes_scanned": len(data),
                    "partial": partial,
                },
            )
        )

    findings.sort(key=lambda f: (f.rule, f.severity))
    return FindingsDoc(findings=findings, authority="signature")


@REG.tool
def scan_builtin_yarax(
    f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:yarax_builtin")]:
    """Scan a file against singleton pre-compiled yara_x.Rules, returning FindingsDoc."""
    return _scan_with_limits(str(f))


tools_re.TOOL_P90["scan_builtin_yarax"] = None
