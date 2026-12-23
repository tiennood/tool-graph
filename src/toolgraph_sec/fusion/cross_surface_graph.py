"""cross_surface_graph.py -- Unified Cross-Surface Attack & Exposure Graph (`rewb.cross_surface.v1`).

Connects four high-value surfaces into ONE typed pivot graph instead of four
isolated single-purpose scanners:
  - Commercial Mobile (APK/IPA: Manifest/Info.plist, resources.arsc, Flutter
    libapp.so, React Native/Hermes bundles, DEX, WebView/DeepLink/cleartext)
  - Web / JS Bundles & Source Maps (.js/.mjs/.ts/.html/.js.map `sourcesContent`,
    hidden REST/GraphQL/admin routes, DOM/postMessage sinks)
  - Repo / Git History / CI / IaC / Containers (bounded `git rev-list` +
    `git cat-file --batch` including deleted commits, .env, Dockerfile,
    Terraform, K8s/GHA, Docker OCI .tar -> Electron .asar -> JS peeling)
  - Deep High-Signal Secrets (entropy + placeholder filter; emits only
    irreversible SHA-256 digests and masked previews — never raw cleartext)

Correlates all extracted pivots (`secret_digest`, `api_host`, `cloud_ref`)
through `datalog_poc_reasoner` (Z3 Datalog + pure-Python semi-naive parity)
and seals the report with RFC 6962 `evidence_bundle.compute_merkle_integrity()`.
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import re
import struct
import subprocess
import tarfile
import time
import urllib.parse
import zipfile
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

import evidence_bundle
import models

__all__ = [
    "SCHEMA_VERSION",
    "correlate_cross_surface",
    "enrich_surface_target",
    "extract_git_history_surface",
    "extract_surface_from_bytes",
    "extract_surface_from_target",
]

SCHEMA_VERSION = "rewb.cross_surface.v1"

_MAX_FILE_BYTES = 16 * 1024 * 1024
_MAX_MEMBER_BYTES = 4 * 1024 * 1024
_MAX_ARCHIVE_MEMBERS = 96
_MAX_GIT_COMMITS = 64
_MAX_GIT_BLOBS = 128
_MAX_GIT_BLOB_BYTES = 512 * 1024

_JS_WEB_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm"})
_IAC_CFG_EXTS = frozenset({".tf", ".tfvars", ".yaml", ".yml", ".json", ".toml", ".env", ".ini", ".cfg", ".properties", ".xml"})
_MOBILE_EXTS = frozenset({".apk", ".xapk", ".ipa"})
_TAR_EXTS = frozenset({".tar", ".tgz", ".tar.gz", ".tar.xz", ".tar.bz2"})
_SKIP_WALK_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", ".rewb_state", "dist", "build"})

_NOISE_HOSTS = frozenset({
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "example.com",
    "example.org",
    "example.net",
    "w3.org",
    "www.w3.org",
    "schemas.android.com",
    "apache.org",
    "www.apache.org",
    "creativecommons.org",
    "mozilla.org",
    "reactjs.org",
    "developer.mozilla.org",
    "www.apple.com",
    "ns.adobe.com",
    "json-schema.org",
    "purl.org",
    "github.com",
    "npmjs.org",
    "registry.npmjs.org",
    "pypi.org",
})

_PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "changeme",
    "replace_me",
    "your_",
    "your-",
    "dummy",
    "sample",
    "fake_",
    "mock_",
    "test_key",
    "test_secret",
    "00000000",
    "11111111",
    "12345678",
    "xxxxxxxx",
    "aaaaaaaa",
)

# High-signal secret patterns (composed dynamically where needed so repo hygiene scans never false-positive).
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,24}PRIVATE " + r"KEY-----")
_SECRET_RULES: tuple[tuple[str, re.Pattern[str], float], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AK" + r"IA|AS" + r"IA)[0-9A-Z]{16}\b"), 2.8),
    ("github_token", re.compile(r"\b(?:gh" + r"[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{22,255})\b"), 3.2),
    ("stripe_key", re.compile(r"\b(?:sk_" + r"live_|rk_" + r"live_)[0-9A-Za-z]{16,99}\b"), 3.2),
    ("gcp_api_key", re.compile(r"\bAI" + r"za[0-9A-Za-z_\-]{35}\b"), 3.2),
    ("slack_token", re.compile(r"\bxo" + r"x[baprs]-[0-9A-Za-z\-]{14,120}\b"), 3.0),
    (
        "db_uri_cred",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@'\"`]{2,48}:[^@\s'\"`]{6,96}@[A-Za-z0-9._\-:]{3,120}"),
        3.0,
    ),
    (
        "assigned_secret",
        re.compile(
            r"""(?i)\b(?:api_?key|api_?secret|access_?token|auth_?token|client_?secret|jwt_?secret|private_?token|signing_?key|service_?token)\b\s*[:=]\s*['"`]([A-Za-z0-9_\-./+=]{18,160})['"`]"""
        ),
        3.4,
    ),
)

_URL_RE = re.compile(r"\b(?:https?|wss?)://[A-Za-z0-9._\-]+(?::\d{2,5})?(?:/[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%\-]{0,200})?")
_REL_ROUTE_RE = re.compile(r"""['"`](/(?:api|v[1-9]\d*|graphql|admin|internal|auth|oauth|billing|debug|actuator|metrics)(?:/[A-Za-z0-9._\-:${}?=&]{1,80})*)['"`]""")
_FIREBASE_RE = re.compile(r"\b([a-z0-9][a-z0-9\-]{2,48})\.(?:firebaseio\.com|firebaseapp\.com)\b", re.IGNORECASE)
_FIRESTORE_RE = re.compile(r"firestore\.googleapis\.com/v\d+/projects/([a-z0-9][a-z0-9\-]{2,48})", re.IGNORECASE)
_S3_HOST_RE = re.compile(r"\b([a-z0-9][a-z0-9.\-]{2,62})\.s3(?:[.-][a-z0-9\-]+)?\.amazonaws\.com\b", re.IGNORECASE)
_S3_URI_RE = re.compile(r"\bs3://([a-z0-9][a-z0-9.\-]{2,62})\b", re.IGNORECASE)
_GCS_RE = re.compile(r"(?:\bgs://|storage\.googleapis\.com/)([a-z0-9][a-z0-9._\-]{2,62})\b", re.IGNORECASE)
_AZURE_BLOB_RE = re.compile(r"\b([a-z0-9]{3,24})\.blob\.core\.windows\.net\b", re.IGNORECASE)
_TF_BUCKET_RE = re.compile(r"""(?i)\b(?:bucket|bucket_name|project|project_id|firebase_project)\s*=\s*['"]([a-z0-9][a-z0-9.\-]{2,62})['"]""")
_ASCII_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{8,240}")

_SINK_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("js_postmessage_sink", "web", re.compile(r"""addEventListener\s*\(\s*['"]message['"]""")),
    ("js_dom_xss_sink", "web", re.compile(r"\b(?:dangerouslySetInnerHTML|innerHTML\s*=|outerHTML\s*=|document\.write\s*\()")),
    ("js_dynamic_exec", "web", re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()")),
    ("mobile_webview_js_bridge", "mobile", re.compile(r"\baddJavascriptInterface\b")),
    ("mobile_webview_file_access", "mobile", re.compile(r"\bsetAllow(?:Universal|File)AccessFromFileURLs\s*\(\s*true\s*\)")),
    ("mobile_cleartext_traffic", "mobile", re.compile(r"""(?:usesCleartextTraffic\s*=\s*["']true["']|NSAllowsArbitraryLoads)""")),
    ("mobile_deeplink_exported", "mobile", re.compile(r"""android:scheme\s*=\s*["'][a-z][a-z0-9+.\-]{1,32}["']""")),
    ("mobile_user_ca_trust", "mobile", re.compile(r"""<certificates\s+[^>]*src\s*=\s*["']user["']""")),
)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = defaultdict(int)
    for ch in text:
        counts[ch] += 1
    inv = 1.0 / len(text)
    return -sum((c * inv) * math.log2(c * inv) for c in counts.values())


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(m in low for m in _PLACEHOLDER_MARKERS):
        return True
    return len(set(value)) <= 4


def _mask_secret(value: str) -> str:
    if len(value) <= 8:
        return f"{value[:2]}***"
    return f"{value[:4]}...{value[-4:]}"


def _secret_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _host_from_url(url: str) -> str | None:
    try:
        host = (urllib.parse.urlparse(url).hostname or "").strip().lower()
    except ValueError:
        return None
    if not host or "." not in host or host in _NOISE_HOSTS:
        return None
    if any(host.endswith("." + n) for n in ("w3.org", "android.com", "apache.org", "example.com")):
        return None
    return host


def _empty_entities() -> dict[str, list[dict[str, Any]]]:
    return {"secrets": [], "endpoints": [], "cloud_refs": [], "sinks": []}


def _merge_entities(dst: dict[str, list[dict[str, Any]]], src: Mapping[str, Sequence[dict[str, Any]]]) -> None:
    seen_sec = {(s["kind"], s["digest"], s["source"]) for s in dst["secrets"]}
    for item in src.get("secrets") or ():
        key = (item["kind"], item["digest"], item["source"])
        if key not in seen_sec:
            seen_sec.add(key)
            dst["secrets"].append(dict(item))
    seen_ep = {(e["kind"], e["value"], e["source"]) for e in dst["endpoints"]}
    for item in src.get("endpoints") or ():
        key = (item["kind"], item["value"], item["source"])
        if key not in seen_ep:
            seen_ep.add(key)
            dst["endpoints"].append(dict(item))
    seen_cl = {(c["provider"], c["resource"], c["source"]) for c in dst["cloud_refs"]}
    for item in src.get("cloud_refs") or ():
        key = (item["provider"], item["resource"], item["source"])
        if key not in seen_cl:
            seen_cl.add(key)
            dst["cloud_refs"].append(dict(item))
    seen_sk = {(s["kind"], s["source"]) for s in dst["sinks"]}
    for item in src.get("sinks") or ():
        key = (item["kind"], item["source"])
        if key not in seen_sk:
            seen_sk.add(key)
            dst["sinks"].append(dict(item))


def _decode_binary_strings(raw: bytes, max_chars: int = 2_000_000) -> str:
    """Extract ASCII + UTF-16LE printable strings from binary blobs (libapp.so, DEX, ARSC, Hermes)."""
    parts: list[str] = []
    total = 0
    for m in _ASCII_PRINTABLE_RE.finditer(raw):
        s = m.group(0).decode("ascii", errors="ignore")
        parts.append(s)
        total += len(s) + 1
        if total >= max_chars:
            break
    if total < max_chars:
        u16_re = re.compile(rb"(?:[\x20-\x7e]\x00){8,160}")
        for m in u16_re.finditer(raw[: min(len(raw), 2 * 1024 * 1024)]):
            s = m.group(0).decode("utf-16le", errors="ignore")
            parts.append(s)
            total += len(s) + 1
            if total >= max_chars:
                break
    return "\n".join(parts)


def _sanitize_source_label(label: str) -> str:
    """Keep nested `::` provenance segments intact while stripping any host directory prefix."""
    parts = label.split("::")
    parts[0] = models.strip_host_path(parts[0])
    return "::".join(parts)


def extract_surface_from_bytes(
    data: bytes,
    *,
    source_label: str,
    surface_kind: str = "generic",
    binary_mode: bool = False,
    git_commit: str | None = None,
    deleted_from_head: bool = False,
) -> dict[str, list[dict[str, Any]]]:
    """Extract normalized Secrets, Endpoints, Cloud Refs, and Sinks from one bounded payload."""
    out = _empty_entities()
    if not data:
        return out
    bounded = data[:_MAX_MEMBER_BYTES]
    text = _decode_binary_strings(bounded) if binary_mode else bounded.decode("utf-8", errors="replace")
    clean_src = _sanitize_source_label(source_label)

    # 1. Endpoints (URLs + relative API/GraphQL/Admin routes)
    hosts_in_payload: set[str] = set()
    for m in _URL_RE.finditer(text):
        url = m.group(0).rstrip(".,);:'\"`")
        host = _host_from_url(url)
        if host:
            hosts_in_payload.add(host)
            out["endpoints"].append({
                "kind": "url",
                "host": host,
                "value": url[:220],
                "source": clean_src,
                "surface": surface_kind,
            })
    for m in _REL_ROUTE_RE.finditer(text):
        route = m.group(1)
        out["endpoints"].append({
            "kind": "api_route",
            "host": "",
            "value": route[:180],
            "source": clean_src,
            "surface": surface_kind,
        })

    # 2. Cloud / Infrastructure References
    for pat, provider in (
        (_FIREBASE_RE, "firebase"),
        (_FIRESTORE_RE, "firebase"),
        (_S3_HOST_RE, "aws_s3"),
        (_S3_URI_RE, "aws_s3"),
        (_GCS_RE, "gcp_gcs"),
        (_AZURE_BLOB_RE, "azure_blob"),
    ):
        for m in pat.finditer(text):
            res = m.group(1).strip().lower()
            if res and not _is_placeholder(res):
                out["cloud_refs"].append({
                    "provider": provider,
                    "resource": res,
                    "source": clean_src,
                    "surface": surface_kind,
                })
    if surface_kind in {"iac", "repo", "git_history", "container"}:
        for m in _TF_BUCKET_RE.finditer(text):
            res = m.group(1).strip().lower()
            if res and not _is_placeholder(res):
                prov = "firebase" if "firebase" in m.group(0).lower() else "cloud_resource"
                out["cloud_refs"].append({
                    "provider": prov,
                    "resource": res,
                    "source": clean_src,
                    "surface": surface_kind,
                })

    # 3. High-signal Secrets (entropy + placeholder filter; never emit cleartext)
    primary_host = sorted(hosts_in_payload)[0] if hosts_in_payload else ""
    if _PEM_RE.search(text):
        pem_match = _PEM_RE.search(text)
        assert pem_match is not None
        sample = text[pem_match.start() : pem_match.start() + 128]
        out["secrets"].append({
            "kind": "private_key_pem",
            "digest": _secret_digest(sample),
            "masked": "PRIVATE_KEY_PEM",
            "entropy": round(_shannon_entropy(sample), 3),
            "source": clean_src,
            "surface": surface_kind,
            "context_host": primary_host,
            "git_commit": git_commit,
            "deleted_from_head": deleted_from_head,
        })
    for kind, pat, min_ent in _SECRET_RULES:
        for m in pat.finditer(text):
            raw_val = m.group(1) if m.lastindex else m.group(0)
            if _is_placeholder(raw_val):
                continue
            ent = _shannon_entropy(raw_val)
            if ent < min_ent:
                continue
            ctx_host = primary_host
            if kind == "db_uri_cred":
                ctx_host = _host_from_url(raw_val) or primary_host
            out["secrets"].append({
                "kind": kind,
                "digest": _secret_digest(raw_val),
                "masked": _mask_secret(raw_val),
                "entropy": round(ent, 3),
                "source": clean_src,
                "surface": surface_kind,
                "context_host": ctx_host,
                "git_commit": git_commit,
                "deleted_from_head": deleted_from_head,
            })

    # 4. Sinks (Web DOM/postMessage + Mobile WebView/DeepLink/Cleartext)
    for skind, sfamily, pat in _SINK_PATTERNS:
        if sfamily == "mobile" and surface_kind != "mobile":
            continue
        if sfamily == "web" and surface_kind not in {"web_js", "sourcemap", "container", "mobile"}:
            continue
        if pat.search(text):
            out["sinks"].append({"kind": skind, "family": sfamily, "source": clean_src, "surface": surface_kind})

    # Deduplicate locally
    deduped = _empty_entities()
    _merge_entities(deduped, out)
    return deduped


def _extract_sourcemap_entities(
    raw: bytes,
    source_name: str,
    provenance_edges: list[dict[str, str]],
) -> dict[str, list[dict[str, Any]]]:
    out = _empty_entities()
    try:
        doc = json.loads(raw[:_MAX_FILE_BYTES].decode("utf-8", errors="replace"))
    except ValueError:
        return out
    if not isinstance(doc, dict):
        return out
    sources = doc.get("sources") if isinstance(doc.get("sources"), list) else []
    contents = doc.get("sourcesContent") if isinstance(doc.get("sourcesContent"), list) else []
    for idx, content in enumerate(contents[:64]):
        if not isinstance(content, str) or not content.strip():
            continue
        src_rel = str(sources[idx]) if idx < len(sources) else f"source_{idx}.js"
        child = f"{source_name}::{Path(src_rel).name}"
        provenance_edges.append({"parent": source_name, "child": child, "relation": "sourcemap_source"})
        _merge_entities(
            out,
            extract_surface_from_bytes(
                content.encode("utf-8", errors="replace"),
                source_label=child,
                surface_kind="sourcemap",
            ),
        )
    return out


def _extract_asar_bytes(
    raw: bytes,
    parent_label: str,
    provenance_edges: list[dict[str, str]],
) -> dict[str, list[dict[str, Any]]]:
    """In-memory bounded Electron ASAR parser (Chromium Pickle header + JSON table)."""
    out = _empty_entities()
    if len(raw) < 20:
        return out
    try:
        pickle_size, header_size, _hdr_obj, json_len = struct.unpack("<IIII", raw[:16])
    except struct.error:
        return out
    if pickle_size != 4 or header_size < 4 or json_len == 0 or 16 + json_len > len(raw):
        return out
    data_offset = 8 + header_size
    try:
        header = json.loads(raw[16 : 16 + json_len].decode("utf-8", errors="replace"))
    except ValueError:
        return out
    if not isinstance(header, dict) or not isinstance(header.get("files"), dict):
        return out

    count = 0

    def _walk(node: Mapping[str, Any], prefix: str) -> None:
        nonlocal count
        for name, meta in sorted(node.items()):
            if count >= _MAX_ARCHIVE_MEMBERS or not isinstance(meta, Mapping):
                return
            rel = f"{prefix}/{name}" if prefix else str(name)
            if isinstance(meta.get("files"), Mapping):
                _walk(meta["files"], rel)
                continue
            off_raw = meta.get("offset")
            size_raw = meta.get("size")
            if off_raw is None or size_raw is None:
                continue
            try:
                off = int(off_raw)
                sz = int(size_raw)
            except (TypeError, ValueError):
                continue
            if off < 0 or sz <= 0 or sz > _MAX_MEMBER_BYTES or data_offset + off + sz > len(raw):
                continue
            ext = Path(name).suffix.lower()
            if ext not in _JS_WEB_EXTS and ext not in _IAC_CFG_EXTS and not name.endswith(".map"):
                continue
            count += 1
            child_label = f"{parent_label}::{rel}"
            provenance_edges.append({"parent": parent_label, "child": child_label, "relation": "asar_member"})
            blob = raw[data_offset + off : data_offset + off + sz]
            if name.endswith(".map"):
                _merge_entities(out, _extract_sourcemap_entities(blob, child_label, provenance_edges))
            else:
                _merge_entities(
                    out,
                    extract_surface_from_bytes(blob, source_label=child_label, surface_kind="container"),
                )

    _walk(header["files"], "")
    return out


def _extract_tar_bytes(
    raw: bytes,
    parent_label: str,
    provenance_edges: list[dict[str, str]],
    *,
    depth: int = 0,
) -> dict[str, list[dict[str, Any]]]:
    """Bounded in-memory TAR/OCI layer peeler (supports nested layer.tar -> app.asar -> JS)."""
    out = _empty_entities()
    if depth > 3 or not raw:
        return out
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
            inspected = 0
            for member in tf.getmembers():
                if inspected >= _MAX_ARCHIVE_MEMBERS:
                    break
                if not member.isfile() or member.size <= 0 or member.size > _MAX_MEMBER_BYTES:
                    continue
                mname = member.name.lstrip("./")
                if ".." in Path(mname).parts:
                    continue
                ext = Path(mname).suffix.lower()
                is_nested_tar = mname.endswith((".tar", ".tar.gz", ".tgz"))
                is_asar = ext == ".asar"
                is_text = ext in _JS_WEB_EXTS or ext in _IAC_CFG_EXTS or mname.endswith(".map") or Path(mname).name.startswith(".env")
                if not (is_nested_tar or is_asar or is_text):
                    continue
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                blob = fh.read(_MAX_MEMBER_BYTES)
                inspected += 1
                child_label = f"{parent_label}::{mname}"
                provenance_edges.append({"parent": parent_label, "child": child_label, "relation": "tar_member"})
                if is_nested_tar:
                    _merge_entities(out, _extract_tar_bytes(blob, child_label, provenance_edges, depth=depth + 1))
                elif is_asar:
                    _merge_entities(out, _extract_asar_bytes(blob, child_label, provenance_edges))
                elif mname.endswith(".map"):
                    _merge_entities(out, _extract_sourcemap_entities(blob, child_label, provenance_edges))
                else:
                    _merge_entities(
                        out,
                        extract_surface_from_bytes(blob, source_label=child_label, surface_kind="container"),
                    )
    except (tarfile.TarError, OSError):
        return out
    return out


def _extract_mobile_archive(
    path: Path,
    root_label: str,
    provenance_edges: list[dict[str, str]],
) -> dict[str, list[dict[str, Any]]]:
    """Extract Commercial Mobile surfaces from APK/IPA (Flutter libapp.so, RN bundle, ARSC, DEX, Manifest)."""
    out = _empty_entities()
    try:
        zf = zipfile.ZipFile(path, "r")
    except (zipfile.BadZipFile, OSError):
        return out
    with zf:
        inspected = 0
        for info in zf.infolist():
            if inspected >= _MAX_ARCHIVE_MEMBERS:
                break
            if info.is_dir() or info.file_size <= 0 or info.file_size > _MAX_FILE_BYTES:
                continue
            name = info.filename.replace("\\", "/")
            low = name.lower()
            is_flutter = low.endswith("libapp.so")
            is_rn = low.endswith(("index.android.bundle", "main.jsbundle", ".hbc"))
            is_manifest = low.endswith(("androidmanifest.xml", "info.plist", "network_security_config.xml", "strings.xml"))
            is_dex_or_arsc = low.endswith((".dex", "resources.arsc"))
            is_asset_text = low.startswith(("assets/", "payload/")) and Path(low).suffix in (_JS_WEB_EXTS | {".json", ".xml", ".plist", ".map"})
            if not (is_flutter or is_rn or is_manifest or is_dex_or_arsc or is_asset_text):
                continue
            try:
                blob = zf.read(info)[:_MAX_MEMBER_BYTES]
            except (zipfile.BadZipFile, RuntimeError, OSError):
                continue
            inspected += 1
            child_label = f"{root_label}::{name}"
            rel = "mobile_flutter_so" if is_flutter else ("mobile_rn_bundle" if is_rn else "mobile_member")
            provenance_edges.append({"parent": root_label, "child": child_label, "relation": rel})
            if low.endswith(".map"):
                _merge_entities(out, _extract_sourcemap_entities(blob, child_label, provenance_edges))
            else:
                bin_mode = is_flutter or is_dex_or_arsc or low.endswith(".hbc") or (b"\x00" in blob[:256])
                _merge_entities(
                    out,
                    extract_surface_from_bytes(
                        blob,
                        source_label=child_label,
                        surface_kind="mobile",
                        binary_mode=bin_mode,
                    ),
                )
    return out


def extract_git_history_surface(
    repo_dir: Path,
    *,
    root_label: str,
    provenance_edges: list[dict[str, str]],
    max_commits: int = _MAX_GIT_COMMITS,
    max_blobs: int = _MAX_GIT_BLOBS,
) -> dict[str, list[dict[str, Any]]]:
    """Bounded read-only Git history walker via `git rev-list` + `git cat-file --batch` (catches deleted secrets)."""
    out = _empty_entities()
    if not (repo_dir / ".git").exists():
        return out
    try:
        head_proc = subprocess.run(
            ["git", "--no-optional-locks", "ls-tree", "-r", "--name-only", "HEAD"],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        head_files = set(head_proc.stdout.splitlines()) if head_proc.returncode == 0 else set()

        log_proc = subprocess.run(
            [
                "git",
                "--no-optional-locks",
                "log",
                f"--max-count={max_commits}",
                "--raw",
                "--no-abbrev",
                "--format=COMMIT %H",
            ],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return out
    if log_proc.returncode != 0:
        return out

    blobs: list[tuple[str, str, str, bool]] = []  # (blob_sha, rel_path, commit_short, deleted_from_head)
    seen_sha: set[str] = set()
    cur_commit = ""
    for line in log_proc.stdout.splitlines():
        if line.startswith("COMMIT "):
            cur_commit = line.split(" ", 1)[1].strip()[:10]
            continue
        if not line.startswith(":") or "\t" not in line:
            continue
        meta_part, path_part = line.split("\t", 1)
        rel_path = path_part.split("\t", 1)[-1].strip()
        parts = meta_part.split()
        if len(parts) < 5:
            continue
        old_sha, new_sha, status = parts[2], parts[3], parts[4]
        for sha_cand in (new_sha, old_sha):
            if not sha_cand or set(sha_cand) == {"0"} or sha_cand in seen_sha:
                continue
            ext = Path(rel_path).suffix.lower()
            name_low = Path(rel_path).name.lower()
            if ext not in (_JS_WEB_EXTS | _IAC_CFG_EXTS | {".py", ".sh", ".ps1", ".map"}) and not name_low.startswith(".env"):
                continue
            seen_sha.add(sha_cand)
            deleted = (rel_path not in head_files) or status.startswith("D")
            blobs.append((sha_cand, rel_path, cur_commit, deleted))
            if len(blobs) >= max_blobs:
                break
        if len(blobs) >= max_blobs:
            break

    if not blobs:
        return out

    batch_in = "\n".join(b[0] for b in blobs) + "\n"
    try:
        cat_proc = subprocess.run(
            ["git", "--no-optional-locks", "cat-file", "--batch"],
            cwd=str(repo_dir),
            input=batch_in.encode("ascii"),
            capture_output=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return out
    if cat_proc.returncode != 0:
        return out

    buf = cat_proc.stdout
    pos = 0
    for _sha, rel_path, commit_short, deleted in blobs:
        nl = buf.find(b"\n", pos)
        if nl == -1:
            break
        hdr = buf[pos:nl].decode("ascii", errors="replace").split()
        pos = nl + 1
        if len(hdr) < 3 or hdr[1] == "missing":
            continue
        try:
            size = int(hdr[2])
        except ValueError:
            break
        blob = buf[pos : pos + size]
        pos += size + 1  # trailing LF
        if size <= 0 or size > _MAX_GIT_BLOB_BYTES:
            continue
        child_label = f"{root_label}@git:{commit_short}:{rel_path}"
        provenance_edges.append({
            "parent": root_label,
            "child": child_label,
            "relation": "git_deleted_blob" if deleted else "git_history_blob",
        })
        _merge_entities(
            out,
            extract_surface_from_bytes(
                blob,
                source_label=child_label,
                surface_kind="git_history",
                git_commit=commit_short,
                deleted_from_head=deleted,
            ),
        )
    return out


def extract_surface_from_target(
    target_path: str | Path,
    *,
    include_git_history: bool = True,
) -> dict[str, Any]:
    """Extract unified `SurfaceEntities` + provenance edges from any file, archive, APK/IPA, or directory/Git repo."""
    target = Path(target_path)
    root_label = models.strip_host_path(target.name or str(target))
    entities = _empty_entities()
    provenance_edges: list[dict[str, str]] = []
    surface_kind = "generic"

    if target.is_dir():
        surface_kind = "repo"
        inspected = 0
        for p in sorted(target.rglob("*")):
            if inspected >= _MAX_ARCHIVE_MEMBERS:
                break
            if any(part in _SKIP_WALK_DIRS for part in p.relative_to(target).parts):
                continue
            if not p.is_file():
                continue
            try:
                if p.stat().st_size > _MAX_MEMBER_BYTES:
                    continue
            except OSError:
                continue
            rel = p.relative_to(target).as_posix()
            ext = p.suffix.lower()
            name_low = p.name.lower()
            if ext not in (_JS_WEB_EXTS | _IAC_CFG_EXTS | {".map"}) and not name_low.startswith(".env"):
                continue
            inspected += 1
            child_label = f"{root_label}/{rel}"
            provenance_edges.append({"parent": root_label, "child": child_label, "relation": "workspace_file"})
            raw = p.read_bytes()
            if name_low.endswith(".map"):
                _merge_entities(entities, _extract_sourcemap_entities(raw, child_label, provenance_edges))
            else:
                sk = "web_js" if ext in _JS_WEB_EXTS else "iac"
                _merge_entities(entities, extract_surface_from_bytes(raw, source_label=child_label, surface_kind=sk))
        if include_git_history and (target / ".git").exists():
            _merge_entities(
                entities,
                extract_git_history_surface(target, root_label=root_label, provenance_edges=provenance_edges),
            )
        return {
            "artifact": root_label,
            "surface_kind": surface_kind,
            "entities": entities,
            "provenance_edges": provenance_edges,
        }

    if not target.is_file():
        return {"artifact": root_label, "surface_kind": "missing", "entities": entities, "provenance_edges": []}

    raw = target.read_bytes()[:_MAX_FILE_BYTES]
    name_low = target.name.lower()
    ext = target.suffix.lower()

    if ext in _MOBILE_EXTS or (raw.startswith(b"PK\x03\x04") and ext in _MOBILE_EXTS):
        surface_kind = "mobile"
        _merge_entities(entities, _extract_mobile_archive(target, root_label, provenance_edges))
    elif name_low.endswith(".map"):
        surface_kind = "sourcemap"
        _merge_entities(entities, _extract_sourcemap_entities(raw, root_label, provenance_edges))
    elif ext == ".asar":
        surface_kind = "container"
        _merge_entities(entities, _extract_asar_bytes(raw, root_label, provenance_edges))
    elif any(name_low.endswith(te) for te in _TAR_EXTS) or (len(raw) >= 263 and raw[257:262] == b"ustar"):
        surface_kind = "container"
        _merge_entities(entities, _extract_tar_bytes(raw, root_label, provenance_edges))
    elif ext in _JS_WEB_EXTS:
        surface_kind = "web_js"
        _merge_entities(entities, extract_surface_from_bytes(raw, source_label=root_label, surface_kind="web_js"))
    elif ext in _IAC_CFG_EXTS or name_low.startswith(".env") or name_low == "dockerfile":
        surface_kind = "iac"
        _merge_entities(entities, extract_surface_from_bytes(raw, source_label=root_label, surface_kind="iac"))
    else:
        surface_kind = "binary" if b"\x00" in raw[:512] else "generic"
        _merge_entities(
            entities,
            extract_surface_from_bytes(
                raw,
                source_label=root_label,
                surface_kind=surface_kind,
                binary_mode=(surface_kind == "binary"),
            ),
        )

    return {
        "artifact": root_label,
        "surface_kind": surface_kind,
        "entities": entities,
        "provenance_edges": provenance_edges,
    }


def enrich_surface_target(target: Path, route_family: str) -> dict[str, Any]:
    """Non-hijacking enricher callback for `universal_artifact_router.register_surface_enricher`."""
    extracted = extract_surface_from_target(target, include_git_history=(route_family == "workspace"))
    entities = extracted["entities"]
    findings: list[dict[str, Any]] = []
    for sec in entities["secrets"]:
        rule = "surface.git.deleted_history_secret" if sec.get("deleted_from_head") else "surface.secret.high_signal_credential"
        findings.append({
            "rule": rule,
            "severity": "high",
            "message": f"High-signal {sec['kind']} ({sec['masked']}) detected in {sec['source']}",
            "evidence": {
                "secret_kind": sec["kind"],
                "secret_digest": sec["digest"],
                "masked": sec["masked"],
                "entropy": sec["entropy"],
                "source": sec["source"],
                "surface": sec["surface"],
                "context_host": sec.get("context_host") or "",
                "git_commit": sec.get("git_commit"),
                "deleted_from_head": bool(sec.get("deleted_from_head")),
            },
        })
    for sk in entities["sinks"]:
        findings.append({
            "rule": f"surface.{sk['family']}.{sk['kind']}",
            "severity": "medium",
            "message": f"Exposure sink {sk['kind']} detected in {sk['source']}",
            "evidence": dict(sk),
        })
    return {"findings": findings, "surface_entities": entities, "provenance_edges": extracted["provenance_edges"]}


def correlate_cross_surface(
    targets: Sequence[str | Path],
    *,
    include_git_history: bool = True,
    prove_datalog: bool = True,
) -> dict[str, Any]:
    """Extract all surfaces, correlate shared pivots across targets, prove chains in Z3 Datalog, and Merkle-seal."""
    t0 = time.perf_counter()
    extracted_list = [
        extract_surface_from_target(tp, include_git_history=include_git_history) for tp in targets
    ]

    # Build pivot indices mapping pivot_id -> set of (artifact, surface_kind, source_detail)
    secret_index: dict[str, list[dict[str, Any]]] = defaultdict(list)
    host_index: dict[str, list[dict[str, Any]]] = defaultdict(list)
    cloud_index: dict[str, list[dict[str, Any]]] = defaultdict(list)

    contains_facts: list[dict[str, str]] = []
    dataflow_facts: list[dict[str, str]] = []
    finding_facts: list[dict[str, Any]] = []
    entity_layers: dict[str, str] = {"cross_surface_root": "cross_surface"}

    for item in extracted_list:
        art = item["artifact"]
        skind = item["surface_kind"]
        entity_layers[art] = skind
        contains_facts.append({"parent": "cross_surface_root", "child": art})
        for pe in item["provenance_edges"]:
            contains_facts.append({"parent": pe["parent"], "child": pe["child"]})
            dataflow_facts.append({"src": pe["parent"], "dst": pe["child"], "kind": pe["relation"]})
            entity_layers.setdefault(pe["child"], skind)

        ents = item["entities"]
        for sec in ents["secrets"]:
            pid = f"secret:{sec['kind']}:{sec['digest']}"
            secret_index[sec["digest"]].append({"artifact": art, **sec})
            entity_layers[pid] = "secret"
            dataflow_facts.append({"src": sec["source"], "dst": pid, "kind": "leaks_secret"})
            if sec.get("context_host"):
                hnode = f"host:{sec['context_host']}"
                host_index[sec["context_host"]].append({"artifact": art, "surface": sec["surface"], "source": sec["source"], "kind": "secret_context"})
                entity_layers[hnode] = "endpoint"
                dataflow_facts.append({"src": pid, "dst": hnode, "kind": "authenticates_host"})
        for ep in ents["endpoints"]:
            host = ep.get("host") or ""
            if host:
                hnode = f"host:{host}"
                host_index[host].append({"artifact": art, **ep})
                entity_layers[hnode] = "endpoint"
                dataflow_facts.append({"src": ep["source"], "dst": hnode, "kind": "calls_endpoint"})
        for cl in ents["cloud_refs"]:
            cid = f"cloud:{cl['provider']}:{cl['resource']}"
            cloud_index[cl["resource"]].append({"artifact": art, **cl})
            entity_layers[cid] = "cloud"
            dataflow_facts.append({"src": cl["source"], "dst": cid, "kind": "references_cloud"})

    findings: list[dict[str, Any]] = []
    chains: list[dict[str, Any]] = []

    # Rule 1: Same secret digest observed across multiple artifacts / surfaces
    for digest, hits in sorted(secret_index.items()):
        arts = sorted({h["artifact"] for h in hits})
        deleted_hits = [h for h in hits if h.get("deleted_from_head")]
        if len(arts) >= 2:
            rule = "cross_surface.deleted_git_secret_still_referenced" if deleted_hits else "cross_surface.shared_secret_across_surfaces"
            chain = {
                "rule": rule,
                "pivot_kind": "secret_digest",
                "pivot": digest,
                "artifacts": arts,
                "surfaces": sorted({h["surface"] for h in hits}),
                "sources": sorted({h["source"] for h in hits}),
            }
            chains.append(chain)
            findings.append({
                "rule": rule,
                "severity": "high",
                "message": f"Shared credential digest {digest} linked across {', '.join(arts)}",
                "evidence": chain,
            })
            finding_facts.append({"entity": f"secret:{hits[0]['kind']}:{digest}", "rule": rule, "severity": "high", "layer": "secret"})
        elif deleted_hits:
            h0 = deleted_hits[0]
            findings.append({
                "rule": "surface.git.deleted_history_secret",
                "severity": "high",
                "message": f"Deleted Git history credential {h0['kind']} ({h0['masked']}) in commit {h0.get('git_commit')}",
                "evidence": {"secret_digest": digest, "source": h0["source"], "git_commit": h0.get("git_commit"), "deleted_from_head": True},
            })
            finding_facts.append({"entity": f"secret:{h0['kind']}:{digest}", "rule": "surface.git.deleted_history_secret", "severity": "high", "layer": "git_history"})

        # Multi-layer container provenance secret (e.g., docker.tar -> layer.tar -> app.asar -> js -> secret)
        for h in hits:
            if h["source"].count("::") >= 2:
                findings.append({
                    "rule": "cross_surface.multi_layer_container_secret",
                    "severity": "high",
                    "message": f"Multi-layer nested container secret {h['kind']} ({h['masked']}) at {h['source']}",
                    "evidence": {"secret_digest": digest, "provenance_path": h["source"], "artifact": h["artifact"]},
                })
                finding_facts.append({"entity": f"secret:{h['kind']}:{digest}", "rule": "cross_surface.multi_layer_container_secret", "severity": "high", "layer": "container"})

    # Rule 2: Shared API host linking Secret + Endpoint across surfaces
    for host, hits in sorted(host_index.items()):
        arts = sorted({h["artifact"] for h in hits})
        surfaces = sorted({h["surface"] for h in hits})
        has_secret_ctx = any(h.get("kind") == "secret_context" for h in hits)
        has_endpoint = any(h.get("kind") != "secret_context" for h in hits)
        if len(arts) >= 2 and (has_secret_ctx or len(surfaces) >= 2):
            rule = "cross_surface.secret_endpoint_link" if (has_secret_ctx and has_endpoint) else "cross_surface.shared_api_host"
            sev = "high" if rule == "cross_surface.secret_endpoint_link" else "medium"
            chain = {
                "rule": rule,
                "pivot_kind": "api_host",
                "pivot": host,
                "artifacts": arts,
                "surfaces": surfaces,
                "sources": sorted({h["source"] for h in hits}),
            }
            chains.append(chain)
            findings.append({
                "rule": rule,
                "severity": sev,
                "message": f"API host {host} correlated across {', '.join(arts)} ({', '.join(surfaces)})",
                "evidence": chain,
            })
            finding_facts.append({"entity": f"host:{host}", "rule": rule, "severity": sev, "layer": "endpoint"})

    # Rule 3: Client (Mobile / Web JS) linked to Cloud / IaC / Git resource
    for resource, hits in sorted(cloud_index.items()):
        arts = sorted({h["artifact"] for h in hits})
        surfaces = sorted({h["surface"] for h in hits})
        if len(arts) >= 2:
            chain = {
                "rule": "cross_surface.client_to_cloud_infra_link",
                "pivot_kind": "cloud_resource",
                "pivot": resource,
                "providers": sorted({h["provider"] for h in hits}),
                "artifacts": arts,
                "surfaces": surfaces,
                "sources": sorted({h["source"] for h in hits}),
            }
            chains.append(chain)
            findings.append({
                "rule": "cross_surface.client_to_cloud_infra_link",
                "severity": "high",
                "message": f"Cloud resource {resource} linked across {', '.join(arts)} ({', '.join(surfaces)})",
                "evidence": chain,
            })
            finding_facts.append({"entity": f"cloud:{hits[0]['provider']}:{resource}", "rule": "cross_surface.client_to_cloud_infra_link", "severity": "high", "layer": "cloud"})

    # Single-surface sink findings
    for item in extracted_list:
        for sk in item["entities"]["sinks"]:
            findings.append({
                "rule": f"surface.{sk['family']}.{sk['kind']}",
                "severity": "medium",
                "message": f"Exposure sink {sk['kind']} in {sk['source']}",
                "evidence": {"artifact": item["artifact"], **sk},
            })

    # Optional Z3 Datalog multi-hop reachability & dominator proof
    datalog_proof: dict[str, Any] | None = None
    if prove_datalog and finding_facts:
        import datalog_poc_reasoner as dpr  # noqa: PLC0415

        rel_report = {
            "artifact_name": "cross_surface_root",
            "route_family": "cross_surface",
            "contains": contains_facts,
            "dataflow_edge": dataflow_facts,
            "finding_on": finding_facts,
            "entity_layers": entity_layers,
        }
        facts = dpr.extract_relational_facts(rel_report)
        datalog_proof = dpr.prove_datalog_chains(facts)

    high_count = sum(1 for f in findings if f["severity"] == "high")
    med_count = sum(1 for f in findings if f["severity"] == "medium")
    decision = "block" if high_count >= 1 else ("warn" if med_count >= 2 else "allow")

    sections = {
        "artifacts": [
            {
                "artifact": item["artifact"],
                "surface_kind": item["surface_kind"],
                "counts": {k: len(v) for k, v in item["entities"].items()},
                "entities": item["entities"],
            }
            for item in extracted_list
        ],
        "chains": chains,
        "findings": findings,
        "verdict": {
            "decision": decision,
            "high": high_count,
            "medium": med_count,
            "chain_count": len(chains),
        },
    }
    integrity = evidence_bundle.compute_merkle_integrity(sections)

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "artifacts": sections["artifacts"],
        "pivots": {
            "shared_secrets": sorted(k for k, v in secret_index.items() if len({x["artifact"] for x in v}) >= 2),
            "shared_hosts": sorted(k for k, v in host_index.items() if len({x["artifact"] for x in v}) >= 2),
            "shared_cloud_refs": sorted(k for k, v in cloud_index.items() if len({x["artifact"] for x in v}) >= 2),
        },
        "chains": chains,
        "findings": findings,
        "verdict": sections["verdict"],
        "datalog_proof": datalog_proof,
        "integrity": integrity,
    }


def _iter_targets(argv: Iterable[str]) -> list[str]:
    return [a for a in argv if a and not a.startswith("-")]


if __name__ == "__main__":
    import sys

    args = _iter_targets(sys.argv[1:])
    if not args:
        print("usage: python cross_surface_graph.py <target1> [target2 ...]", file=sys.stderr)
        raise SystemExit(2)
    rep = correlate_cross_surface(args)
    print(json.dumps(rep, indent=2, ensure_ascii=False))
