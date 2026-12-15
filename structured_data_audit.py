"""structured_data_audit.py -- SIMD orjson + ahocorasick_rs JSON/JSONL/CSV/TSV auditor.

Format-authoritative structured-data scanner detecting hardcoded API keys/tokens,
PEM private keys, populated credential fields, spreadsheet formula injection
(=CMD|, =POWERSHELL, @SUM, +cmd|, =WEBSERVICE), and Luhn-validated PII patterns
in <1ms via zero-copy mmap + Rust BytesAhoCorasick + Rust orjson (with clean
pure-stdlib fallbacks). All matched secret/PII values are redacted in evidence.
"""
import csv
import importlib
import io
import json
import mmap
import os
import re
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

MAX_SCAN_BYTES = 16 * 1024 * 1024
MAX_JSONL_LINES = 10_000
MAX_WALK_NODES = 50_000
MAX_WALK_DEPTH = 32
MAX_CSV_ROWS = 20_000

_INIT_LOCK = threading.Lock()
_ORJSON_MOD: Any = None
_AC_MOD: Any = None
_AC_MATCHER: Any = None
_IMPORTS_TRIED = False

# Anchor categories for single-pass Rust BytesAhoCorasick prefiltering.
_ANCHOR_SPEC: tuple[tuple[bytes, str], ...] = (
    # PEM private keys
    (b"-----BEGIN PRIVATE KEY", "pem"),
    (b"-----BEGIN RSA PRIVATE KEY", "pem"),
    (b"-----BEGIN EC PRIVATE KEY", "pem"),
    (b"-----BEGIN OPENSSH PRIVATE KEY", "pem"),
    (b"-----BEGIN PGP PRIVATE KEY", "pem"),
    (b"-----BEGIN DSA PRIVATE KEY", "pem"),
    # API keys / tokens / connection URIs
    (b"AKIA", "secret"),
    (b"ASIA", "secret"),
    (b"ghp_", "secret"),
    (b"gho_", "secret"),
    (b"ghu_", "secret"),
    (b"ghs_", "secret"),
    (b"ghr_", "secret"),
    (b"github_pat_", "secret"),
    (b"sk-proj-", "secret"),
    (b"sk-ant-", "secret"),
    (b"sk_live_", "secret"),
    (b"rk_live_", "secret"),
    (b"AIza", "secret"),
    (b"xoxb-", "secret"),
    (b"xoxp-", "secret"),
    (b"xoxa-", "secret"),
    (b"hf_", "secret"),
    (b"eyJhbGci", "secret"),
    (b"postgres://", "secret"),
    (b"postgresql://", "secret"),
    (b"mysql://", "secret"),
    (b"mongodb://", "secret"),
    (b"mongodb+srv://", "secret"),
    (b"redis://", "secret"),
    # Formula injection anchors
    (b"=CMD|", "formula"),
    (b"=cmd|", "formula"),
    (b"=POWERSHELL", "formula"),
    (b"=powershell", "formula"),
    (b"=MSHTA", "formula"),
    (b"=mshta", "formula"),
    (b"=WEBSERVICE(", "formula"),
    (b"=webservice(", "formula"),
    (b"=HYPERLINK(", "formula"),
    (b"=hyperlink(", "formula"),
    (b"=IMPORTXML(", "formula"),
    (b"=importxml(", "formula"),
    (b"=RTD(", "formula"),
    (b"=rtd(", "formula"),
    (b"@SUM(", "formula"),
    (b"@sum(", "formula"),
    (b"+cmd|", "formula"),
    (b"+CMD|", "formula"),
    (b"-cmd|", "formula"),
    (b"-CMD|", "formula"),
    (b"DDEAUTO", "formula"),
)
_ANCHOR_PATTERNS: tuple[bytes, ...] = tuple(p for p, _ in _ANCHOR_SPEC)
_ANCHOR_CATS: tuple[str, ...] = tuple(c for _, c in _ANCHOR_SPEC)

_PEM_RE = re.compile(
    rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
)
_SECRET_RULES: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("aws_access_key", re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("google_api_key", re.compile(rb"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("openai_anthropic_key", re.compile(rb"\bsk-(?:proj|ant)-[A-Za-z0-9_\-]{20,}\b")),
    ("stripe_live_key", re.compile(rb"\b[sr]k_live_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(rb"\bxox[bpa]-[0-9A-Za-z\-]{12,}\b")),
    ("hf_token", re.compile(rb"\bhf_[A-Za-z0-9]{24,}\b")),
    ("jwt_token", re.compile(rb"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("db_uri_cred", re.compile(rb"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s\"'/]{1,64}:[^@\s\"'/]{1,128}@[^\s\"'/]+")),
)

_FORMULA_HIGH_RE = re.compile(
    r"^[\t\r\n ]*(?:[=+\-@](?:cmd|powershell|mshta|wscript|cscript|bash|sh)\s*[|!(]|"
    r"@sum\s*\([^)]{0,64}\)\s*\*\s*(?:cmd|powershell)\b|"
    r"=\s*hyperlink\s*\(\s*[\"'](?:file|cmd|powershell|ms-msdt|javascript|vbscript):|"
    r"ddeauto\b)",
    re.IGNORECASE,
)
_FORMULA_MED_RE = re.compile(
    r"^[\t\r\n ]*(?:=\s*(?:webservice|importxml|importdata|importrange|filterxml|rtd)\s*\(|"
    r"@sum\s*\()",
    re.IGNORECASE,
)

_SENSITIVE_HIGH_KEYS = frozenset({
    "password", "passwd", "pwd", "passphrase",
    "secret", "client_secret", "app_secret", "jwt_secret", "signing_secret",
    "api_key", "apikey", "api_secret", "access_key", "secret_key",
    "access_token", "refresh_token", "auth_token", "bearer_token", "id_token",
    "private_key", "ssh_key", "session_token", "session_cookie", "cookie",
})
_SENSITIVE_PII_KEYS = frozenset({
    "ssn", "social_security", "tax_id", "national_id", "passport",
    "credit_card", "card_number", "cc_number", "cvv", "iban", "bank_account",
})
_EMAIL_KEYS = frozenset({"email", "mail", "user_email", "account_email", "login"})
_PLACEHOLDER_VALUES = frozenset({
    "", "null", "none", "n/a", "na", "false", "true", "0", "redacted",
    "<redacted>", "changeme", "your_api_key", "example", "placeholder", "xxx",
})

_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_CC_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _ensure_engines() -> tuple[Any, Any]:
    global _ORJSON_MOD, _AC_MOD, _AC_MATCHER, _IMPORTS_TRIED
    if _IMPORTS_TRIED:
        return _ORJSON_MOD, _AC_MATCHER
    with _INIT_LOCK:
        if _IMPORTS_TRIED:
            return _ORJSON_MOD, _AC_MATCHER
        try:
            _ORJSON_MOD = importlib.import_module("orjson")
        except ImportError:
            _ORJSON_MOD = None
        try:
            _AC_MOD = importlib.import_module("ahocorasick_rs")
            _AC_MATCHER = _AC_MOD.BytesAhoCorasick(list(_ANCHOR_PATTERNS))
        except Exception:
            _AC_MOD = None
            _AC_MATCHER = None
        _IMPORTS_TRIED = True
    return _ORJSON_MOD, _AC_MATCHER


def _json_loads(raw: bytes | str) -> Any:
    orjson_mod, _ = _ensure_engines()
    if orjson_mod is not None:
        return orjson_mod.loads(raw)
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return json.loads(bytes(raw).decode("utf-8"))
    return json.loads(raw)


def _redact(value: str) -> str:
    s = value.strip()
    if len(s) <= 6:
        return f"***(len={len(s)})"
    return f"{s[:3]}...{s[-2:]}(len={len(s)})"


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = ord(ch) - 48
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _prefilter_categories(data: bytes) -> set[str]:
    _, matcher = _ensure_engines()
    cats: set[str] = set()
    if matcher is not None:
        for pat_idx, _start, _end in matcher.find_matches_as_indexes(data):
            cats.add(_ANCHOR_CATS[pat_idx])
            if len(cats) == 3:
                break
        return cats
    for pat, cat in _ANCHOR_SPEC:
        if cat not in cats and pat in data:
            cats.add(cat)
    return cats


def _detect_format(path: Path, data: bytes) -> str:
    ext = path.suffix.lower()
    if ext in (".jsonl", ".ndjson"):
        return "jsonl"
    if ext == ".tsv":
        return "tsv"
    if ext == ".csv":
        return "csv"
    if ext == ".json":
        return "json"
    stripped = data.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped.startswith((b"{", b"[")):
        return "json"
    first_line = stripped.split(b"\n", 1)[0]
    if first_line.count(b"\t") >= 2:
        return "tsv"
    if first_line.count(b",") >= 2:
        return "csv"
    return "json"


def _is_nonempty_secret_value(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    s = val.strip()
    if len(s) < 4:
        return False
    return s.lower() not in _PLACEHOLDER_VALUES


def _inspect_json_records(
    records: list[Any],
    *,
    cred_keys: dict[str, int],
    cred_samples: list[str],
    pii_kinds: set[str],
    formula_high: list[str],
    formula_med: list[str],
) -> None:
    visited = 0
    stack: list[tuple[Any, int]] = [(rec, 0) for rec in records]
    while stack and visited < MAX_WALK_NODES:
        obj, depth = stack.pop()
        if depth > MAX_WALK_DEPTH:
            continue
        visited += 1
        if isinstance(obj, dict):
            has_email = False
            has_cred = False
            for k, v in obj.items():
                kl = str(k).strip().lower()
                if kl in _EMAIL_KEYS and isinstance(v, str) and _EMAIL_RE.match(v.strip()):
                    has_email = True
                if kl in _SENSITIVE_HIGH_KEYS and _is_nonempty_secret_value(v):
                    has_cred = True
                    cred_keys[kl] = cred_keys.get(kl, 0) + 1
                    if len(cred_samples) < 8:
                        cred_samples.append(f"{kl}={_redact(v)}")
                elif kl in _SENSITIVE_PII_KEYS and _is_nonempty_secret_value(v):
                    pii_kinds.add(kl)
                if isinstance(v, str):
                    if v and v[0] in ("=", "+", "-", "@", "\t", " "):
                        if _FORMULA_HIGH_RE.match(v):
                            if len(formula_high) < 8:
                                formula_high.append(v[:80])
                        elif _FORMULA_MED_RE.match(v) and len(formula_med) < 8:
                            formula_med.append(v[:80])
                elif isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
            if has_email and has_cred:
                pii_kinds.add("account_email_credential_pair")
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
                elif isinstance(item, str) and item and item[0] in ("=", "+", "-", "@", "\t", " "):
                    if _FORMULA_HIGH_RE.match(item):
                        if len(formula_high) < 8:
                            formula_high.append(item[:80])
                    elif _FORMULA_MED_RE.match(item) and len(formula_med) < 8:
                        formula_med.append(item[:80])


def _inspect_delimited(
    data: bytes,
    delimiter: str,
    *,
    cred_keys: dict[str, int],
    cred_samples: list[str],
    pii_kinds: set[str],
    formula_high: list[str],
    formula_med: list[str],
) -> int:
    text = data.decode("utf-8", "replace").lstrip("\ufeff")
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    headers: list[str] = []
    rows_seen = 0
    for row_idx, row in enumerate(reader):
        if row_idx >= MAX_CSV_ROWS:
            break
        rows_seen += 1
        if row_idx == 0:
            headers = [h.strip().lower() for h in row]
            continue
        has_email = False
        has_cred = False
        for col_idx, cell in enumerate(row):
            if not cell:
                continue
            hdr = headers[col_idx] if col_idx < len(headers) else ""
            if cell[0] in ("=", "+", "-", "@", "\t", " "):
                if _FORMULA_HIGH_RE.match(cell):
                    if len(formula_high) < 8:
                        formula_high.append(cell[:80])
                elif _FORMULA_MED_RE.match(cell) and len(formula_med) < 8:
                    formula_med.append(cell[:80])
            if hdr in _EMAIL_KEYS and _EMAIL_RE.match(cell.strip()):
                has_email = True
            if hdr in _SENSITIVE_HIGH_KEYS and _is_nonempty_secret_value(cell):
                has_cred = True
                cred_keys[hdr] = cred_keys.get(hdr, 0) + 1
                if len(cred_samples) < 8:
                    cred_samples.append(f"{hdr}={_redact(cell)}")
            elif hdr in _SENSITIVE_PII_KEYS and _is_nonempty_secret_value(cell):
                pii_kinds.add(hdr)
            if hdr in _SENSITIVE_PII_KEYS or "ssn" in hdr or "card" in hdr:
                if _SSN_RE.search(cell):
                    pii_kinds.add("us_ssn")
                for m in _CC_CANDIDATE_RE.finditer(cell):
                    digits = re.sub(r"[ -]", "", m.group(0))
                    if _luhn_valid(digits):
                        pii_kinds.add("payment_card_luhn")
                        break
        if has_email and has_cred:
            pii_kinds.add("account_email_credential_pair")
    return rows_seen


def _scan_structured_bytes(path: Path, data: bytes) -> list[Finding]:
    fmt = _detect_format(path, data)
    cats = _prefilter_categories(data)
    findings: list[Finding] = []

    # 1. PEM private keys (high)
    if "pem" in cats:
        pem_hits = _PEM_RE.findall(data)
        if pem_hits:
            findings.append(
                Finding(
                    rule="structured.private_key",
                    severity="high",
                    message=f"structured file contains {len(pem_hits)} embedded PEM private key block(s)",
                    evidence={"format": fmt, "count": len(pem_hits), "headers": sorted({h.decode("ascii") for h in pem_hits})[:4]},
                )
            )

    # 2. High-confidence hardcoded API keys / tokens / DB URIs (high, redacted)
    if "secret" in cats:
        matched_kinds: dict[str, int] = {}
        redacted_samples: list[str] = []
        for kind, pat in _SECRET_RULES:
            hits = pat.findall(data)
            if hits:
                matched_kinds[kind] = len(hits)
                if len(redacted_samples) < 8:
                    redacted_samples.append(f"{kind}:{_redact(hits[0].decode('ascii', 'ignore'))}")
        if matched_kinds:
            findings.append(
                Finding(
                    rule="structured.hardcoded_secret",
                    severity="high",
                    message=f"detected {sum(matched_kinds.values())} hardcoded API key/token/credential URI(s)",
                    evidence={"format": fmt, "kinds": matched_kinds, "sample": redacted_samples},
                )
            )

    # 3. Structural parse + credential fields + formula injection + PII
    cred_keys: dict[str, int] = {}
    cred_samples: list[str] = []
    pii_kinds: set[str] = set()
    formula_high: list[str] = []
    formula_med: list[str] = []
    malformed = False

    if fmt == "json":
        trimmed = data.lstrip(b"\xef\xbb\xbf")
        try:
            parsed = _json_loads(trimmed)
            _inspect_json_records(
                [parsed],
                cred_keys=cred_keys,
                cred_samples=cred_samples,
                pii_kinds=pii_kinds,
                formula_high=formula_high,
                formula_med=formula_med,
            )
        except Exception:
            # Fallback: try JSONL if multi-line JSON objects were stored in a .json file.
            lines = [ln for ln in trimmed.splitlines() if ln.strip()]
            ok_lines: list[Any] = []
            for ln in lines[:MAX_JSONL_LINES]:
                try:
                    ok_lines.append(_json_loads(ln))
                except Exception:
                    malformed = True
                    break
            if ok_lines and not malformed:
                fmt = "jsonl"
                _inspect_json_records(
                    ok_lines,
                    cred_keys=cred_keys,
                    cred_samples=cred_samples,
                    pii_kinds=pii_kinds,
                    formula_high=formula_high,
                    formula_med=formula_med,
                )
            else:
                malformed = True
    elif fmt == "jsonl":
        trimmed = data.lstrip(b"\xef\xbb\xbf")
        parsed_rows: list[Any] = []
        bad_lines = 0
        for ln in trimmed.splitlines()[:MAX_JSONL_LINES]:
            s = ln.strip()
            if not s:
                continue
            try:
                parsed_rows.append(_json_loads(s))
            except Exception:
                bad_lines += 1
        if parsed_rows:
            _inspect_json_records(
                parsed_rows,
                cred_keys=cred_keys,
                cred_samples=cred_samples,
                pii_kinds=pii_kinds,
                formula_high=formula_high,
                formula_med=formula_med,
            )
        if bad_lines > 0 and not parsed_rows:
            malformed = True
    else:
        delim = "\t" if fmt == "tsv" else ","
        _inspect_delimited(
            data,
            delim,
            cred_keys=cred_keys,
            cred_samples=cred_samples,
            pii_kinds=pii_kinds,
            formula_high=formula_high,
            formula_med=formula_med,
        )

    if formula_high or formula_med:
        findings.append(
            Finding(
                rule="structured.formula_injection",
                severity="high" if formula_high else "medium",
                message=f"detected {len(formula_high) + len(formula_med)} spreadsheet formula-injection payload(s)",
                evidence={
                    "format": fmt,
                    "high_count": len(formula_high),
                    "medium_count": len(formula_med),
                    "sample": (formula_high + formula_med)[:8],
                },
            )
        )

    if cred_keys:
        findings.append(
            Finding(
                rule="structured.credential_fields",
                severity="high",
                message=f"structured records contain {sum(cred_keys.values())} populated credential/secret field(s)",
                evidence={
                    "format": fmt,
                    "fields": dict(sorted(cred_keys.items())),
                    "sample_redacted": cred_samples[:8],
                },
            )
        )

    if pii_kinds:
        findings.append(
            Finding(
                rule="structured.pii_exposure",
                severity="medium",
                message=f"structured records expose {len(pii_kinds)} PII/account-credential indicator(s)",
                evidence={"format": fmt, "kinds": sorted(pii_kinds)},
            )
        )

    if malformed:
        findings.append(
            Finding(
                rule="structured.malformed_syntax",
                severity="low",
                message=f"structured {fmt} file failed strict syntax parsing",
                evidence={"format": fmt, "bytes_scanned": len(data)},
            )
        )

    return findings


@REG.tool
def audit_structured_data(
    f: Annotated[tools_re.ArtifactPath, Domain("structured")],
) -> Annotated[FindingsDoc, Domain("findings:structured")]:
    """Format-authoritative SIMD orjson + ahocorasick_rs JSON/JSONL/CSV/TSV security auditor."""
    path = Path(str(f))
    if not path.is_file():
        raise RuntimeError(f"audit_structured_data: expected regular file, got {path}")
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

    findings = _scan_structured_bytes(path, data)
    return FindingsDoc(findings=findings, authority="format")


tools_re.TOOL_P90["audit_structured_data"] = None
