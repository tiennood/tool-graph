"""script_auditor.py -- Python AST + Rust SIMD BytesAhoCorasick script auditor.

Format-authoritative static analyzer for .py, .js, .ps1, .bat/.cmd, .sh,
.lua, .go, .rs, C/C++, and .html/.htm sources. Uses exact Python ast.parse
(with import-alias resolution, zero comment/docstring false positives) for
Python sources and single-pass Rust ahocorasick_rs.BytesAhoCorasick
prefiltering (with pure-stdlib fallback) for the remaining languages.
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
    # Lua
    (b"os.execute", "lua_exec"),
    (b"io.popen", "lua_exec"),
    (b"loadstring(", "lua_load"),
    (b"load(", "lua_load"),
    (b"loadstring (", "lua_load"),
    (b"load (", "lua_load"),
    # Go
    (b"exec.command", "go_exec"),
    # Rust
    (b"command::new", "rust_exec"),
    # C / C++
    (b"system(", "c_exec"),
    (b"system (", "c_exec"),
    (b"popen(", "c_exec"),
    (b"popen (", "c_exec"),
    # HTML (.html/.htm); eval(/new function( reuse the js_exec/js_obf anchors
    (b"<script", "html_active"),
    (b"onload", "html_active"),
    (b"onerror", "html_active"),
    (b"eval (", "js_exec"),
    # JScript encoded (.jse)
    (b"#@~^", "js_obf"),
    # VBScript / WSF / HTA
    (b"createobject", "vbs_exec"),
    (b"wscript.shell", "vbs_exec"),
    (b"shell.application", "vbs_exec"),
    (b"xmlhttp", "vbs_exec"),
    (b"adodb.stream", "vbs_exec"),
    (b"scripting.filesystemobject", "vbs_exec"),
    (b"winmgmts", "vbs_exec"),
    (b"getobject(", "vbs_exec"),
    (b"executeglobal", "vbs_exec"),
    (b"regwrite", "vbs_exec"),
    (b"savetofile", "vbs_exec"),
    (b"downloadfile", "vbs_exec"),
    (b"chr(", "vbs_obf"),
    (b"chrw(", "vbs_obf"),
    (b"strreverse(", "vbs_obf"),
    # PHP
    (b"shell_exec(", "php_exec"),
    (b"shell_exec (", "php_exec"),
    (b"passthru(", "php_exec"),
    (b"passthru (", "php_exec"),
    (b"proc_open(", "php_exec"),
    (b"proc_open (", "php_exec"),
    (b"pcntl_exec(", "php_exec"),
    (b"exec(", "php_exec"),
    (b"exec (", "php_exec"),
    (b"system(", "php_exec"),
    (b"system (", "php_exec"),
    (b"popen(", "php_exec"),
    (b"popen (", "php_exec"),
    (b"create_function(", "php_exec"),
    (b"eval(", "php_exec"),
    (b"assert(", "php_exec"),
    (b"file_put_contents(", "php_exec"),
    (b"curl_exec(", "php_exec"),
    (b"fsockopen(", "php_exec"),
    (b"base64_decode(", "php_obf"),
    (b"gzinflate(", "php_obf"),
    (b"gzuncompress(", "php_obf"),
    (b"str_rot13(", "php_obf"),
    # Ruby
    (b"io.popen(", "ruby_exec"),
    (b"io.popen (", "ruby_exec"),
    (b"open3.", "ruby_exec"),
    (b"%x{", "ruby_exec"),
    (b"%x(", "ruby_exec"),
    (b"%x[", "ruby_exec"),
    (b"process.spawn(", "ruby_exec"),
    (b"instance_eval(", "ruby_exec"),
    (b"class_eval(", "ruby_exec"),
    (b"syscall(", "ruby_exec"),
    (b"exec(", "ruby_exec"),
    (b"exec (", "ruby_exec"),
    (b"system(", "ruby_exec"),
    (b"system (", "ruby_exec"),
    (b"`", "ruby_exec"),
    (b"tcpsocket", "ruby_net"),
    (b"udpsocket", "ruby_net"),
    (b"net::http", "ruby_net"),
    (b"marshal.load(", "ruby_obf"),
    (b"yaml.load(", "ruby_obf"),
    # Perl
    (b"qx{", "perl_exec"),
    (b"qx(", "perl_exec"),
    (b"qx/", "perl_exec"),
    (b"qx[", "perl_exec"),
    (b"readpipe(", "perl_exec"),
    (b"open(", "perl_exec"),
    (b"exec(", "perl_exec"),
    (b"exec (", "perl_exec"),
    (b"system(", "perl_exec"),
    (b"system (", "perl_exec"),
    (b"eval(", "perl_exec"),
    (b"`", "perl_exec"),
    (b"lwp::useragent", "perl_net"),
    (b"lwp::simple", "perl_net"),
    (b"io::socket::inet", "perl_net"),
    (b"net::socket", "perl_net"),
    (b"mime::base64", "perl_obf"),
    (b"decode_base64(", "perl_obf"),
)
# A pattern can belong to more than one category (e.g. "system(" is C, PHP,
# Ruby and Perl). BytesAhoCorasick returns only one index per duplicate pattern,
# so build the matcher from unique patterns and map each back to every category.
_PATTERN_CATS: dict[bytes, tuple[str, ...]] = {}
for _pat, _cat in _ANCHOR_SPEC:
    _PATTERN_CATS[_pat] = (*_PATTERN_CATS.get(_pat, ()), _cat)
_ANCHOR_PATTERNS: tuple[bytes, ...] = tuple(_PATTERN_CATS)
_ANCHOR_CATS: tuple[tuple[str, ...], ...] = tuple(_PATTERN_CATS.values())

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
_PS_ENCODED_CMD_RE = re.compile(
    r"^-(?:encodedcommand|enc)\s+([A-Za-z0-9+/=]{16,})",
    re.IGNORECASE,
)
_PS_DECODED_DANGER_RE = re.compile(
    r"\b(?:iex|invoke-expression|invoke-webrequest|invoke-restmethod|"
    r"downloadstring|downloadfile|start-bitstransfer|start-process|"
    r"webclient|amsiinitfailed|amsiutils|frombase64string|"
    r"executionpolicy\s+bypass|curl|wget|mshta|regsvr32|certutil|bitsadmin|"
    r"shellcode|mimikatz)\b|https?://",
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
_LUA_OS_EXEC_RE = re.compile(r"\b(?:os\.execute|io\.popen)\s*\(", re.IGNORECASE)
_LUA_DYNAMIC_LOAD_RE = re.compile(
    r"(?<![A-Za-z0-9_])load(?:string)?\s*\(",
    re.IGNORECASE,
)
_GO_EXEC_RE = re.compile(r"\bexec\.Command(?:Context)?\s*\(", re.IGNORECASE)
_RUST_EXEC_RE = re.compile(r"\bCommand\s*::\s*new\s*\(", re.IGNORECASE)
_C_OS_EXEC_RE = re.compile(r"(?:\bsystem\s*\(|\b_?popen\s*\()", re.IGNORECASE)
_HTML_EXTERNAL_SCRIPT_RE = re.compile(
    r"<script\b[^>]{0,400}\bsrc\s*=\s*[\"']?(?:https?:)?//[^\s\"'<>]+",
    re.IGNORECASE,
)
_HTML_INLINE_HANDLER_RE = re.compile(
    r"\bon(?:load|error)\s*=\s*([\"'])(.*?)\1",
    re.IGNORECASE | re.DOTALL,
)
_HTML_INLINE_ACTIVE_RE = re.compile(
    r"\beval\s*\(|\bnew\s+Function\s*\(",
    re.IGNORECASE,
)
_HTML_HANDLER_SINK_RE = re.compile(
    r"(?:\beval\s*\(|\bnew\s+Function\s*\(|\batob\s*\(|\bfetch\s*\(|"
    r"XMLHttpRequest|document\.cookie|document\.write|innerHTML|"
    r"\bimport\s*\(|javascript:|\blocation\s*=|window\.location)",
    re.IGNORECASE,
)
_GO_DANGEROUS_ARG_RE = re.compile(
    r"(?:\b(?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|sh|bash|zsh|dash|curl|wget|mshta|"
    r"certutil|bitsadmin|regsvr32|rundll32|osascript|python|perl)\b|"
    r"[\"'](?:/c|-c|-enc|-nop|-e|https?://))",
    re.IGNORECASE,
)
_RUST_DANGEROUS_ARG_RE = re.compile(
    r"(?:\b(?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|sh|bash|zsh|dash|curl|wget|mshta|"
    r"certutil|bitsadmin|regsvr32|rundll32|osascript|python|perl)\b|"
    r"[\"'](?:/c|-c|-enc|-nop|-e|https?://))",
    re.IGNORECASE,
)
_VBS_EXEC_RE = re.compile(
    r"(?:"
    r"\bCreateObject\s*\(\s*['\"](?:WScript\.Shell|Shell\.Application|"
    r"Microsoft\.XMLHTTP|MSXML2\.(?:XMLHTTP|ServerXMLHTTP|DOMDocument|XMLHTTP\.\d+\.\d+)|"
    r"WinHttp\.WinHttpRequest(?:\.\d+)?|ADODB\.Stream|Scripting\.FileSystemObject|"
    r"WbemScripting\.SWbemLocator|InternetExplorer\.Application)['\"]"
    r"|\bGetObject\s*\(\s*['\"]winmgmts:"
    r"|\b(?:ExecuteGlobal|RegWrite|SaveToFile|DownloadFile)\b"
    r"|\.(?:Run|Exec)\s+[^\r\n]{0,200}"
    r"|\bwinmgmts:.*\b(?:Win32_Process|Create\s*\(|Startup\s*\()"
    r"|\b(?:WScript\.Shell|Shell\.Application)\b"
    r")",
    re.IGNORECASE,
)
_VBS_OBF_RE = re.compile(
    r"(?:\bchr[w]?\s*\([^)\r\n]{0,40}\)\s*(?:&|\+)\s*){8,}"
    r"|\bStrReverse\s*\(",
    re.IGNORECASE,
)
_PHP_EXEC_RE = re.compile(
    r"(?:\b(?:eval|assert|create_function|system|exec|shell_exec|passthru|"
    r"popen|proc_open|pcntl_exec)\s*\(|"
    r"\b(?:file_put_contents|move_uploaded_file|curl_exec|fsockopen)\s*\([^)]{0,160}"
    r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\()",
    re.IGNORECASE,
)
_PHP_OBF_RE = re.compile(
    r"(?:\bbase64_decode\s*\(|\bgzinflate\s*\(|\bgzuncompress\s*\(|"
    r"\bstr_rot13\s*\(|\bpreg_replace\s*\(\s*['\"][^'\"]{4,}/[a-z]*e[a-z]*['\"]|"
    r"\bcreate_function\s*\(|\bcall_user_func(?:_array)?\s*\()",
    re.IGNORECASE,
)
_RUBY_EXEC_RE = re.compile(
    r"(?:\b(?:system|exec|spawn|eval|instance_eval|class_eval|syscall)\s*\(|"
    r"\b(?:IO\.popen|Open3\.(?:popen3?|capture[23]?)?|Process\.spawn)\b|"
    r"%x[\(\[\{<]|`[^`\r\n]{2,200}`)",
    re.IGNORECASE,
)
_RUBY_NET_RE = re.compile(
    r"(?:\bTCPSocket\.new\b|\bUDPSocket\.new\b|\bNet::HTTP\b|\bSocket\.new\b)",
    re.IGNORECASE,
)
_RUBY_OBF_RE = re.compile(
    r"(?:\bMarshal\.load\s*\(|\bYAML\.load\s*\(|\beval\s*\(\s*(?:Marshal|Base64|Zlib|IO\.read))",
    re.IGNORECASE,
)
_PERL_EXEC_RE = re.compile(
    r"(?:\b(?:system|exec|eval|readpipe)\s*(?:\(|['\"])|"
    r"\bqx\s*[\(\[\{/]|"
    r"\bopen\s*\(?\s*(?:my\s+)?\$\w+\s*,\s*['\"]\s*(?:\||\|-|-?\|)[^'\"]*['\"]|"
    r"`[^`\r\n]{2,200}`)",
    re.IGNORECASE,
)
_PERL_NET_RE = re.compile(
    r"(?:\bLWP::(?:UserAgent|Simple)\b|\bIO::Socket::INET\b|\bNet::Socket\b|\bsocket\s*\()",
    re.IGNORECASE,
)
_PERL_OBF_RE = re.compile(
    r"(?:\bMIME::Base64\b|\bdecode_base64\s*\(|\bunpack\s*\(\s*['\"][HhCcBbe]|"
    r"\beval\s*\(\s*(?:decode_base64|unpack))",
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
            cats.update(_ANCHOR_CATS[pat_idx])
        return cats
    for pat, pat_cats in _PATTERN_CATS.items():
        if pat in lower_bytes:
            cats.update(pat_cats)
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
    if ext == ".lua":
        return "lua"
    if ext == ".go":
        return "go"
    if ext == ".rs":
        return "rust"
    if ext in (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"):
        return "c"
    if ext in (".html", ".htm"):
        return "html"
    if ext in (".vbs", ".vbe"):
        return "vbscript"
    if ext in (".wsf", ".wsh"):
        return "wsf"
    if ext == ".hta":
        return "hta"
    if ext == ".jse":
        return "jscript"
    if ext in (".php", ".php3", ".php4", ".php5", ".phtml"):
        return "php"
    if ext in (".rb", ".rake", ".gemspec"):
        return "ruby"
    if ext in (".pl", ".pm"):
        return "perl"
    first_line = head.split(b"\n", 1)[0].lower()
    if first_line.startswith(b"#!"):
        if b"python" in first_line:
            return "python"
        if b"node" in first_line or b"deno" in first_line:
            return "javascript"
        if b"pwsh" in first_line or b"powershell" in first_line:
            return "powershell"
        if b"lua" in first_line:
            return "lua"
        if b"php" in first_line:
            return "php"
        if b"ruby" in first_line:
            return "ruby"
        if b"perl" in first_line:
            return "perl"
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

    if lang in ("javascript", "jscript", "unknown", "hta", "wsf"):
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
            jse_encoded = lang == "jscript" and lower.lstrip().startswith(b"#@~^")
            if jse_encoded and "jse_encoded" not in hits:
                hits.append("jse_encoded")
            if hits:
                findings.append(
                    Finding(
                        rule="script.js.obfuscation",
                        severity="high" if jse_encoded else "medium",
                        message=f"JavaScript source contains {len(hits)} obfuscated payload/decoder pattern(s)",
                        evidence={"lang": lang, "sample": hits[:6]},
                    )
                )

    if lang in ("powershell", "unknown") and "ps1_exec" in cats:
        hits = []
        for m in _PS1_EXEC_RE.finditer(text):
            raw = m.group(0).strip()
            enc = _PS_ENCODED_CMD_RE.match(raw)
            if enc:
                # EncodedCommand is only flagged when the decoded payload itself
                # carries a download/exec/AMSI-bypass marker (benign wrappers allow).
                import base64  # noqa: PLC0415

                try:
                    blob = enc.group(1)
                    decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False).decode(
                        "utf-16-le", "ignore"
                    )
                except Exception:  # noqa: BLE001
                    decoded = ""
                if decoded and not _PS_DECODED_DANGER_RE.search(decoded):
                    continue
            if raw[:80] not in hits:
                hits.append(raw[:80])
        hits = sorted(hits)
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

    if lang == "lua":
        if "lua_exec" in cats:
            hits = sorted({m.group(0).strip()[:80] for m in _LUA_OS_EXEC_RE.finditer(text)})
            if hits:
                findings.append(
                    Finding(
                        rule="script.lua.os_exec",
                        severity="high",
                        message=f"Lua source invokes OS command execution: {len(hits)} marker(s)",
                        evidence={"lang": lang, "sample": hits[:6]},
                    )
                )
        if "lua_load" in cats:
            hits = sorted({m.group(0).strip()[:80] for m in _LUA_DYNAMIC_LOAD_RE.finditer(text)})
            if hits:
                findings.append(
                    Finding(
                        rule="script.lua.dynamic_load",
                        severity="high",
                        message=f"Lua source decodes/loads dynamic code: {len(hits)} marker(s)",
                        evidence={"lang": lang, "sample": hits[:6]},
                    )
                )

    if lang == "go" and "go_exec" in cats:
        matches = list(_GO_EXEC_RE.finditer(text))
        hits = sorted({m.group(0).strip()[:80] for m in matches})
        if hits:
            suspicious = any(_GO_DANGEROUS_ARG_RE.search(text[m.end() : m.end() + 240]) for m in matches)
            findings.append(
                Finding(
                    rule="script.go.exec_command",
                    severity="high" if suspicious else "medium",
                    message=f"Go source invokes external command execution: {len(hits)} marker(s)",
                    evidence={"lang": lang, "sample": hits[:6], "suspicious_args": suspicious},
                )
            )

    if lang == "rust" and "rust_exec" in cats:
        matches = list(_RUST_EXEC_RE.finditer(text))
        hits = sorted({m.group(0).strip()[:80] for m in matches})
        if hits:
            suspicious = any(
                _RUST_DANGEROUS_ARG_RE.search(text[m.end() : m.end() + 240]) for m in matches
            )
            findings.append(
                Finding(
                    rule="script.rust.process_command",
                    severity="high" if suspicious else "medium",
                    message=f"Rust source invokes external process execution: {len(hits)} marker(s)",
                    evidence={"lang": lang, "sample": hits[:6], "suspicious_args": suspicious},
                )
            )

    if lang == "c" and "c_exec" in cats:
        hits = sorted({m.group(0).strip()[:80] for m in _C_OS_EXEC_RE.finditer(text)})
        if hits:
            findings.append(
                Finding(
                    rule="script.c.system_exec",
                    severity="high",
                    message=f"C/C++ source invokes shell/process execution: {len(hits)} marker(s)",
                    evidence={"lang": lang, "sample": hits[:6]},
                )
            )

    if lang in ("vbscript", "hta", "wsf") and (
        "vbs_exec" in cats or "vbs_obf" in cats or (lang == "hta" and "js_exec" in cats)
    ):
        rule_family = "hta" if lang == "hta" else "vbs"
        vbs_hits = sorted({m.group(0).strip()[:80] for m in _VBS_EXEC_RE.finditer(text)})
        if lang == "hta" and "js_exec" in cats:
            vbs_hits = sorted(
                set(vbs_hits) | {m.group(0).strip()[:80] for m in _JS_EXEC_RE.finditer(text)}
            )
        if vbs_hits:
            findings.append(
                Finding(
                    rule=f"script.{rule_family}.scripting_exec",
                    severity="high",
                    message=f"{lang.upper()} source invokes {len(vbs_hits)} scripting-host/ActiveX execution pattern(s)",
                    evidence={"lang": lang, "sample": vbs_hits[:6]},
                )
            )
        chr_count = len(re.findall(r"\bchr[w]?\s*\(", text, re.IGNORECASE))
        vbs_obf_hits: list[str] = []
        if chr_count >= 8:
            vbs_obf_hits.append(f"chr_chain(count={chr_count})")
        if _VBS_OBF_RE.search(text):
            vbs_obf_hits.extend(
                sorted({m.group(0).strip()[:64] for m in _VBS_OBF_RE.finditer(text)})[:4]
            )
        if vbs_obf_hits:
            findings.append(
                Finding(
                    rule=f"script.{rule_family}.obfuscation",
                    severity="medium",
                    message=f"{lang.upper()} source contains {len(set(vbs_obf_hits))} char-chain/StrReverse obfuscation marker(s)",
                    evidence={"lang": lang, "sample": sorted(set(vbs_obf_hits))[:6]},
                )
            )

    if lang == "php" and ("php_exec" in cats or "php_obf" in cats):
        php_exec_hits = sorted({m.group(0).strip()[:80] for m in _PHP_EXEC_RE.finditer(text)})
        if php_exec_hits:
            findings.append(
                Finding(
                    rule="script.php.exec",
                    severity="high",
                    message=f"PHP source invokes {len(php_exec_hits)} shell/dynamic-code execution pattern(s)",
                    evidence={"lang": lang, "sample": php_exec_hits[:6]},
                )
            )
        php_obf_hits = sorted({m.group(0).strip()[:80] for m in _PHP_OBF_RE.finditer(text)})
        if php_obf_hits:
            findings.append(
                Finding(
                    rule="script.php.obfuscation",
                    severity="high" if php_exec_hits else "medium",
                    message=f"PHP source contains {len(php_obf_hits)} decoder/obfuscated-payload pattern(s)",
                    evidence={"lang": lang, "sample": php_obf_hits[:6]},
                )
            )

    if lang == "ruby" and ("ruby_exec" in cats or "ruby_net" in cats or "ruby_obf" in cats):
        ruby_exec_hits = sorted({m.group(0).strip()[:80] for m in _RUBY_EXEC_RE.finditer(text)})
        if ruby_exec_hits:
            findings.append(
                Finding(
                    rule="script.rb.exec",
                    severity="high",
                    message=f"Ruby source invokes {len(ruby_exec_hits)} shell/process execution pattern(s)",
                    evidence={"lang": lang, "sample": ruby_exec_hits[:6]},
                )
            )
        ruby_net_hits: list[str] = []
        if "ruby_net" in cats:
            ruby_net_hits = sorted({m.group(0).strip()[:80] for m in _RUBY_NET_RE.finditer(text)})
        if ruby_exec_hits and ruby_net_hits:
            findings.append(
                Finding(
                    rule="script.rb.reverse_shell",
                    severity="high",
                    message="Ruby source combines network socket/HTTP use with shell/process execution",
                    evidence={"lang": lang, "exec": ruby_exec_hits[:4], "net": ruby_net_hits[:4]},
                )
            )
        ruby_obf_hits = sorted({m.group(0).strip()[:80] for m in _RUBY_OBF_RE.finditer(text)})
        if ruby_obf_hits:
            findings.append(
                Finding(
                    rule="script.rb.obfuscation",
                    severity="medium",
                    message=f"Ruby source contains {len(ruby_obf_hits)} unsafe deserialization/eval pattern(s)",
                    evidence={"lang": lang, "sample": ruby_obf_hits[:6]},
                )
            )

    if lang == "perl" and ("perl_exec" in cats or "perl_net" in cats or "perl_obf" in cats):
        perl_exec_hits = sorted({m.group(0).strip()[:80] for m in _PERL_EXEC_RE.finditer(text)})
        if perl_exec_hits:
            findings.append(
                Finding(
                    rule="script.pl.exec",
                    severity="high",
                    message=f"Perl source invokes {len(perl_exec_hits)} shell/process execution pattern(s)",
                    evidence={"lang": lang, "sample": perl_exec_hits[:6]},
                )
            )
        perl_net_hits: list[str] = []
        if "perl_net" in cats:
            perl_net_hits = sorted({m.group(0).strip()[:80] for m in _PERL_NET_RE.finditer(text)})
        if perl_exec_hits and perl_net_hits:
            findings.append(
                Finding(
                    rule="script.pl.reverse_shell",
                    severity="high",
                    message="Perl source combines network socket/HTTP use with shell/process execution",
                    evidence={"lang": lang, "exec": perl_exec_hits[:4], "net": perl_net_hits[:4]},
                )
            )
        perl_obf_hits = sorted({m.group(0).strip()[:80] for m in _PERL_OBF_RE.finditer(text)})
        if perl_obf_hits:
            findings.append(
                Finding(
                    rule="script.pl.obfuscation",
                    severity="high" if perl_exec_hits else "medium",
                    message=f"Perl source contains {len(perl_obf_hits)} base64/eval decoder pattern(s)",
                    evidence={"lang": lang, "sample": perl_obf_hits[:6]},
                )
            )

    if lang == "html" and ({"html_active", "js_exec", "js_obf"} & cats):
        ext_hits = sorted(
            {m.group(0).strip()[:80] for m in _HTML_EXTERNAL_SCRIPT_RE.finditer(text)}
        )
        if ext_hits:
            findings.append(
                Finding(
                    rule="script.html.external_script",
                    severity="medium",
                    message=f"HTML source references {len(ext_hits)} external script include(s)",
                    evidence={"lang": lang, "sample": ext_hits[:6]},
                )
            )
        inline_hits = {
            m.group(0).strip()[:80] for m in _HTML_INLINE_ACTIVE_RE.finditer(text)
        }
        for m in _HTML_INLINE_HANDLER_RE.finditer(text):
            handler_body = m.group(2) or ""
            if _HTML_HANDLER_SINK_RE.search(handler_body):
                inline_hits.add(m.group(0).strip()[:80])
        if inline_hits:
            findings.append(
                Finding(
                    rule="script.html.active_content",
                    severity="high",
                    message=f"HTML source contains {len(inline_hits)} inline-eval/event-handler pattern(s)",
                    evidence={"lang": lang, "sample": sorted(inline_hits)[:6]},
                )
            )

    return findings


@REG.tool
def audit_script_source(
    f: Annotated[tools_re.ArtifactPath, Domain("script")],
) -> Annotated[FindingsDoc, Domain("findings:script")]:
    """Format-authoritative AST + Rust BytesAhoCorasick auditor for script sources."""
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
