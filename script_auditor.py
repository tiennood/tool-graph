"""script_auditor.py -- Python AST + Rust SIMD BytesAhoCorasick script auditor.

Format-authoritative static analyzer for .py, .js, .ps1, .bat/.cmd, and .sh
scripts. Uses exact Python ast.parse (with import-alias resolution, zero
comment/docstring false positives) for Python sources and single-pass Rust
ahocorasick_rs.BytesAhoCorasick prefiltering (with pure-stdlib fallback) for
JavaScript, PowerShell, Batch, and POSIX Shell scripts.
"""
import ast
import importlib
import mmap
import os
import re
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

MAX_SCAN_BYTES = 4 * 1024 * 1024

_INIT_LOCK = threading.Lock()
_AC_MATCHER: Any = None
_IMPORTS_TRIED = False

# Lowercase anchors for single-pass Rust BytesAhoCorasick across JS/PS1/BAT/SH.
_ANCHOR_SPEC: tuple[tuple[bytes, str], ...] = (
    # JavaScript
    (b"eval(", "js_exec"),
    (b"new function(", "js_exec"),
    (b"child_process", "js_exec"),
    (b"wscript.shell", "js_exec"),
    (b"activexobject", "js_exec"),
    (b"string.fromcharcode(", "js_obf"),
    (b"atob(", "js_obf"),
    (b"buffer.from(", "js_obf"),
    # PowerShell
    (b"-encodedcommand", "ps1_exec"),
    (b"-enc ", "ps1_exec"),
    (b"invoke-expression", "ps1_exec"),
    (b"frombase64string", "ps1_exec"),
    (b"downloadstring(", "ps1_exec"),
    (b"downloadfile(", "ps1_exec"),
    (b"amsiinitfailed", "ps1_exec"),
    (b"amsiutils", "ps1_exec"),
    (b"executionpolicy bypass", "ps1_exec"),
    (b"-windowstyle hidden", "ps1_exec"),
    (b"-w hidden", "ps1_exec"),
    # Batch / LOLBins
    (b"certutil", "bat_lolbin"),
    (b"bitsadmin", "bat_lolbin"),
    (b"mshta ", "bat_lolbin"),
    (b"regsvr32", "bat_lolbin"),
    (b"rundll32", "bat_lolbin"),
    (b"schtasks", "bat_lolbin"),
    (b"currentversion\\run", "bat_lolbin"),
    (b"powershell", "bat_lolbin"),
    # POSIX Shell
    (b"/dev/tcp/", "sh_exec"),
    (b"base64 -d", "sh_exec"),
    (b"base64 --decode", "sh_exec"),
    (b"curl ", "sh_exec"),
    (b"wget ", "sh_exec"),
    (b"mkfifo ", "sh_exec"),
    (b"nc -e", "sh_exec"),
    (b"ncat -e", "sh_exec"),
    (b"ld_preload", "sh_persist"),
    (b"crontab", "sh_persist"),
    (b"/etc/rc.local", "sh_persist"),
)
_ANCHOR_PATTERNS: tuple[bytes, ...] = tuple(p for p, _ in _ANCHOR_SPEC)
_ANCHOR_CATS: tuple[str, ...] = tuple(c for _, c in _ANCHOR_SPEC)

# Targeted verification regexes (invoked only when Aho-Corasick category hits).
_JS_EXEC_RE = re.compile(
    r"\b(?:eval\s*\(|new\s+Function\s*\(|require\s*\(\s*['\"](?:node:)?child_process['\"]\s*\)|"
    r"WScript\.Shell|ActiveXObject\s*\()",
    re.IGNORECASE,
)
_JS_OBF_RE = re.compile(
    r"(?:String\.fromCharCode\s*\((?:\s*(?:0x[0-9a-f]+|\d+)\s*,){7,}|"
    r"(?:eval|Function)\s*\([^)]{0,60}(?:atob|Buffer\.from)\s*\(|"
    r"(?:\\x[0-9a-f]{2}){24,})",
    re.IGNORECASE,
)
_PS1_EXEC_RE = re.compile(
    r"(?:-(?:encodedcommand|enc)\s+[A-Za-z0-9+/=]{16,}|"
    r"\b(?:Invoke-Expression|IEX)\b[^\r\n]{0,120}(?:DownloadString|FromBase64String|New-Object|http)|"
    r"\[System\.Convert\]::FromBase64String|"
    r"\b(?:amsiInitFailed|AmsiUtils)\b|"
    r"-ExecutionPolicy\s+Bypass\b[^\r\n]{0,80}-(?:WindowStyle|w)\s+Hidden)",
    re.IGNORECASE,
)
_BAT_LOLBIN_RE = re.compile(
    r"(?:certutil(?:\.exe)?\s+[^\r\n]{0,80}(?:-urlcache|-decode)|"
    r"bitsadmin(?:\.exe)?\s+[^\r\n]{0,80}/transfer|"
    r"mshta(?:\.exe)?\s+[^\r\n]{0,80}https?://|"
    r"regsvr32(?:\.exe)?\s+[^\r\n]{0,80}/i:https?://|"
    r"powershell(?:\.exe)?\s+[^\r\n]{0,80}(?:-enc(?:odedcommand)?|-w\s+hidden|-windowstyle\s+hidden|downloadstring|iex\b)|"
    r"reg\s+add\s+[^\r\n]{0,120}CurrentVersion\\Run|"
    r"schtasks(?:\.exe)?\s+/create)",
    re.IGNORECASE,
)
_SH_REMOTE_RE = re.compile(
    r"(?:(?:curl|wget)\s+[^\r\n|]{4,160}\|\s*(?:sudo\s+)?(?:ba)?sh\b|"
    r"base64\s+(?:-d|--decode)[^\r\n|]{0,40}\|\s*(?:ba)?sh\b|"
    r"/dev/tcp/[0-9a-zA-Z.\-]+/\d+|"
    r"\b(?:nc|ncat)\b[^\r\n]{0,60}\s-e\s+/bin/(?:ba)?sh|"
    r"mkfifo\s+[^\r\n]{0,80}\b(?:nc|ncat|telnet)\b)",
    re.IGNORECASE,
)
_SH_PERSIST_RE = re.compile(
    r"(?:\bLD_PRELOAD\s*=|\bcrontab\s+(?:-l\b[^;\n]*\|\s*crontab|-e)|/etc/rc\.local\b)",
    re.IGNORECASE,
)

_B64_BLOB_RE = re.compile(r"^[A-Za-z0-9+/=]{256,}$")
_PY_INJECT_APIS = frozenset({
    "VirtualAlloc", "VirtualAllocEx", "WriteProcessMemory",
    "CreateRemoteThread", "RtlMoveMemory", "NtAllocateVirtualMemory",
})


def _ensure_matcher() -> Any:
    global _AC_MATCHER, _IMPORTS_TRIED
    if _IMPORTS_TRIED:
        return _AC_MATCHER
    with _INIT_LOCK:
        if _IMPORTS_TRIED:
            return _AC_MATCHER
        try:
            ac_mod = importlib.import_module("ahocorasick_rs")
            _AC_MATCHER = ac_mod.BytesAhoCorasick(list(_ANCHOR_PATTERNS))
        except Exception:
            _AC_MATCHER = None
        _IMPORTS_TRIED = True
    return _AC_MATCHER


def _prefilter(lower_bytes: bytes) -> set[str]:
    matcher = _ensure_matcher()
    cats: set[str] = set()
    if matcher is not None:
        for pat_idx, _start, _end in matcher.find_matches_as_indexes(lower_bytes):
            cats.add(_ANCHOR_CATS[pat_idx])
        return cats
    for pat, cat in _ANCHOR_SPEC:
        if cat not in cats and pat in lower_bytes:
            cats.add(cat)
    return cats


def _detect_language(path: Path, head: bytes) -> str:
    ext = path.suffix.lower()
    if ext in (".py", ".pyw"):
        return "python"
    if ext in (".js", ".mjs", ".cjs", ".ts"):
        return "javascript"
    if ext in (".ps1", ".psm1", ".psd1"):
        return "powershell"
    if ext in (".bat", ".cmd"):
        return "batch"
    if ext in (".sh", ".bash", ".zsh", ".ksh"):
        return "shell"
    first_line = head.split(b"\n", 1)[0].lower()
    if first_line.startswith(b"#!"):
        if b"python" in first_line:
            return "python"
        if b"node" in first_line or b"deno" in first_line:
            return "javascript"
        if b"pwsh" in first_line or b"powershell" in first_line:
            return "powershell"
        if b"sh" in first_line:
            return "shell"
    return "unknown"


def _resolve_call_name(func: ast.AST, aliases: dict[str, str]) -> str:
    if isinstance(func, ast.Name):
        return aliases.get(func.id, func.id)
    if isinstance(func, ast.Attribute):
        parts: list[str] = [func.attr]
        cur: ast.AST = func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            root = aliases.get(cur.id, cur.id)
            parts.append(root)
            return ".".join(reversed(parts))
    return ""


def _audit_python_ast(text: str) -> list[Finding] | None:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return None

    aliases: dict[str, str] = {}
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".")[0])
                aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module.split(".")[0])
            for alias in node.names:
                full = f"{node.module}.{alias.name}"
                aliases[alias.asname or alias.name] = full

    dyn_exec: list[str] = []
    os_cmd_high: list[str] = []
    os_cmd_med: list[str] = []
    obf_markers: list[str] = []
    inject_hits: list[str] = []
    has_decode = False
    has_socket_connect = False
    has_dup2_or_pty = False
    chr_calls = 0

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if len(node.value) >= 256 and _B64_BLOB_RE.match(node.value) and len(obf_markers) < 8:
                obf_markers.append(f"base64_blob(len={len(node.value)})")
            continue
        if (
            isinstance(node, ast.Attribute)
            and node.attr in _PY_INJECT_APIS
            and "ctypes" in imports
            and node.attr not in inject_hits
        ):
            inject_hits.append(node.attr)
        if not isinstance(node, ast.Call):
            continue

        name = _resolve_call_name(node.func, aliases)
        if not name:
            continue

        if name == "chr":
            chr_calls += 1
        elif name in ("eval", "exec", "marshal.loads", "pickle.loads", "pickle.load"):
            if name not in dyn_exec:
                dyn_exec.append(name)
        elif name == "compile":
            if (
                len(node.args) >= 3
                and isinstance(node.args[2], ast.Constant)
                and node.args[2].value == "exec"
                and "compile(exec)" not in dyn_exec
            ):
                dyn_exec.append("compile(exec)")
        elif name == "__import__":
            if node.args and not isinstance(node.args[0], ast.Constant) and "__import__(dynamic)" not in dyn_exec:
                dyn_exec.append("__import__(dynamic)")
        elif name in ("os.system", "os.popen", "os.execl", "os.execv", "os.execve", "os.spawnl", "os.spawnv"):
            if name not in os_cmd_high:
                os_cmd_high.append(name)
        elif name in ("subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_output", "subprocess.check_call"):
            shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if shell_true:
                tag = f"{name}(shell=True)"
                if tag not in os_cmd_high:
                    os_cmd_high.append(tag)
            elif name not in os_cmd_med:
                os_cmd_med.append(name)
        elif name in ("base64.b64decode", "base64.b32decode", "zlib.decompress", "codecs.decode", "bytes.fromhex"):
            has_decode = True
            if name not in obf_markers:
                obf_markers.append(name)
        elif name.endswith(".connect") and "socket" in imports:
            has_socket_connect = True
        elif name in ("os.dup2", "pty.spawn"):
            has_dup2_or_pty = True

    if chr_calls >= 12:
        obf_markers.append(f"chr_chain(count={chr_calls})")

    findings: list[Finding] = []
    if dyn_exec:
        findings.append(
            Finding(
                rule="script.py.dynamic_exec",
                severity="high",
                message=f"Python AST contains dynamic code execution/deserialization: {', '.join(dyn_exec[:5])}",
                evidence={"lang": "python", "calls": dyn_exec[:8]},
            )
        )
    if os_cmd_high:
        findings.append(
            Finding(
                rule="script.py.os_command",
                severity="high",
                message=f"Python AST invokes shell/OS command execution: {', '.join(os_cmd_high[:5])}",
                evidence={"lang": "python", "calls": os_cmd_high[:8]},
            )
        )
    if inject_hits:
        findings.append(
            Finding(
                rule="script.py.native_injection",
                severity="high",
                message=f"Python ctypes references native process-injection APIs: {', '.join(inject_hits[:5])}",
                evidence={"lang": "python", "apis": sorted(inject_hits)[:8]},
            )
        )
    if has_socket_connect and (has_dup2_or_pty or os_cmd_high or os_cmd_med):
        findings.append(
            Finding(
                rule="script.py.reverse_shell",
                severity="high",
                message="Python AST combines outbound socket.connect with shell/pty redirection",
                evidence={"lang": "python", "dup2_or_pty": has_dup2_or_pty, "cmd_calls": (os_cmd_high + os_cmd_med)[:5]},
            )
        )
    if obf_markers and (dyn_exec or (has_decode and chr_calls >= 12) or any(m.startswith("base64_blob") for m in obf_markers)):
        findings.append(
            Finding(
                rule="script.py.obfuscation",
                severity="high" if dyn_exec else "medium",
                message=f"Python AST exhibits payload decoding/obfuscation markers: {', '.join(obf_markers[:5])}",
                evidence={"lang": "python", "markers": obf_markers[:8]},
            )
        )
    return findings


def _audit_non_python(lang: str, data: bytes) -> list[Finding]:
    lower = data.lower()
    cats = _prefilter(lower)
    if not cats:
        return []

    text = data.decode("utf-8", "replace")
    findings: list[Finding] = []

    if lang in ("javascript", "unknown"):
        if "js_exec" in cats:
            hits = sorted({m.group(0).strip()[:64] for m in _JS_EXEC_RE.finditer(text)})
            if hits:
                findings.append(
                    Finding(
                        rule="script.js.dynamic_exec",
                        severity="high",
                        message=f"JavaScript source contains {len(hits)} dynamic/OS execution marker(s)",
                        evidence={"lang": lang, "sample": hits[:6]},
                    )
                )
        if "js_obf" in cats:
            hits = sorted({m.group(0).strip()[:64] for m in _JS_OBF_RE.finditer(text)})
            if hits:
                findings.append(
                    Finding(
                        rule="script.js.obfuscation",
                        severity="medium",
                        message=f"JavaScript source contains {len(hits)} obfuscated payload/decoder pattern(s)",
                        evidence={"lang": lang, "sample": hits[:6]},
                    )
                )

    if lang in ("powershell", "unknown") and "ps1_exec" in cats:
        hits = sorted({m.group(0).strip()[:80] for m in _PS1_EXEC_RE.finditer(text)})
        if hits:
            findings.append(
                Finding(
                    rule="script.ps1.encoded_exec",
                    severity="high",
                    message=f"PowerShell script contains {len(hits)} encoded/download-exec/AMSI-bypass pattern(s)",
                    evidence={"lang": lang, "sample": hits[:6]},
                )
            )
        if lang == "powershell" and text.count("`") >= 15:
            findings.append(
                Finding(
                    rule="script.ps1.obfuscation",
                    severity="medium",
                    message=f"PowerShell script contains heavy backtick obfuscation ({text.count('`')} ticks)",
                    evidence={"lang": lang, "backticks": text.count("`")},
                )
            )

    if lang in ("batch", "unknown") and "bat_lolbin" in cats:
        hits = sorted({m.group(0).strip()[:80] for m in _BAT_LOLBIN_RE.finditer(text)})
        if hits:
            findings.append(
                Finding(
                    rule="script.bat.lolbin_exec",
                    severity="high",
                    message=f"Batch script invokes {len(hits)} LOLBin/persistence command pattern(s)",
                    evidence={"lang": lang, "sample": hits[:6]},
                )
            )

    if lang in ("shell", "unknown"):
        if "sh_exec" in cats:
            hits = sorted({m.group(0).strip()[:80] for m in _SH_REMOTE_RE.finditer(text)})
            if hits:
                findings.append(
                    Finding(
                        rule="script.sh.remote_exec",
                        severity="high",
                        message=f"Shell script contains {len(hits)} remote-exec or reverse-shell pattern(s)",
                        evidence={"lang": lang, "sample": hits[:6]},
                    )
                )
        if "sh_persist" in cats:
            hits = sorted({m.group(0).strip()[:80] for m in _SH_PERSIST_RE.finditer(text)})
            if hits:
                findings.append(
                    Finding(
                        rule="script.sh.persistence",
                        severity="medium",
                        message=f"Shell script references {len(hits)} persistence/preload mechanism(s)",
                        evidence={"lang": lang, "sample": hits[:6]},
                    )
                )

    return findings


@REG.tool
def audit_script_source(
    f: Annotated[tools_re.ArtifactPath, Domain("script")],
) -> Annotated[FindingsDoc, Domain("findings:script")]:
    """Format-authoritative AST + Rust BytesAhoCorasick auditor for .py/.js/.ps1/.bat/.sh."""
    path = Path(str(f))
    if not path.is_file():
        raise RuntimeError(f"audit_script_source: expected regular file, got {path}")
    file_size = path.stat().st_size
    if file_size <= 0:
        return FindingsDoc(findings=[], authority="format")

    scan_len = min(file_size, MAX_SCAN_BYTES)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        mm = mmap.mmap(fd, scan_len, access=mmap.ACCESS_READ)
        try:
            data = bytes(mm[:scan_len])
        finally:
            mm.close()
    finally:
        os.close(fd)

    lang = _detect_language(path, data[:256])
    if lang == "python":
        text = data.decode("utf-8", "replace").lstrip("\ufeff")
        ast_findings = _audit_python_ast(text)
        if ast_findings is not None:
            return FindingsDoc(findings=ast_findings, authority="format")
        return FindingsDoc(findings=_audit_non_python("unknown", data), authority="format")

    return FindingsDoc(findings=_audit_non_python(lang, data), authority="format")


_INPROC_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
)
_INPROC_DISGUISED_SCRIPT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("js_eval_atob", re.compile(r"\beval\s*\(\s*atob\s*\(", re.IGNORECASE)),
    ("ps1_encoded_cmd", re.compile(r"\bpowershell(?:\.exe)?\b[^\r\n]{0,80}-(?:enc|encodedcommand)\b", re.IGNORECASE)),
    (
        "py_subprocess_shell_drop",
        re.compile(
            r"\bsubprocess\.(?:Popen|run|call)\s*\([^\r\n]{0,120}(?:powershell|cmd\.exe|/bin/sh|-enc)",
            re.IGNORECASE,
        ),
    ),
    (
        "os_system_fetch",
        re.compile(r"\bos\.system\s*\([^\r\n]{0,120}(?:curl|wget|powershell|bash|/bin/sh)", re.IGNORECASE),
    ),
)


def scan_inproc_secrets_and_script_lures(
    path: str | Path,
    *,
    max_bytes: int = 512 * 1024,
    check_disguised: bool = True,
) -> list[dict[str, Any]]:
    """Sub-millisecond in-process secret & disguised-script detector for re-entered archive children."""
    p = Path(path)
    if not p.is_file():
        return []
    try:
        with p.open("rb") as fh:
            raw = fh.read(max_bytes)
    except OSError:
        return []
    if not raw or b"\x00" in raw[:1024]:
        return []
    text = raw.decode("utf-8", errors="replace")
    findings: list[dict[str, Any]] = []
    secret_hits = [label for label, pat in _INPROC_SECRET_PATTERNS if pat.search(text)]
    if secret_hits:
        findings.append({
            "rule": "secret.inproc.hardcoded_credential",
            "severity": "high",
            "tool": "script_auditor",
            "message": f"Hardcoded credential material detected ({', '.join(secret_hits)})",
            "evidence": {"mitre": ["T1552.001"], "kinds": secret_hits},
        })
    if check_disguised:
        lure_hits = [label for label, pat in _INPROC_DISGUISED_SCRIPT_PATTERNS if pat.search(text)]
        if lure_hits:
            findings.append({
                "rule": "script.obfuscated_or_disguised_exec",
                "severity": "high",
                "tool": "script_auditor",
                "message": f"Disguised or obfuscated script execution sink detected ({', '.join(lure_hits)})",
                "evidence": {"mitre": ["T1027"], "patterns": lure_hits},
            })
    return findings


tools_re.TOOL_P90["audit_script_source"] = None
