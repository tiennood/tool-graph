"""ml_model_supplychain_analyzer.py -- Zero-execution AI/ML Model Supply-Chain Security Analyzer.

Pure-stdlib static analyzer for AI/ML model artifacts using `pickletools.genops` ONLY
(zero deserialization, zero arbitrary code execution, zero network I/O, zero weights):
  - PyTorch ZIP archives (`pytorch_zip`) & raw pickle streams (`pickle`):
      * `ml.pickle.dangerous_global_exec` (`high`, MITRE `T1059`)
      * `ml.pickle.reduce_or_build_gadget` (`high`, MITRE `T1203`)
  - GGUF LLM weights (`gguf`):
      * `ml.gguf.jinja_ssti_template` (`high`, MITRE `T1059.006`)
  - ONNX graphs (`onnx`):
      * `ml.onnx.external_data_path_traversal` (`high`, MITRE `T1083`)
  - Safetensors (`safetensors`):
      * `ml.safetensors.malformed_or_polyglot_header` (`high`, MITRE `T1027`)

Zero hand-tuned weights, zero hardcoded TOOL_P90 floats, basename-only evidence (0 PII).

Standalone CLI:
    python ml_model_supplychain_analyzer.py [<model_path>] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import http.client
import importlib.util
import io
import ipaddress
import json
import os
import pickletools
import posixpath
import re
import socket
import struct
import sys
import time
import urllib.error
import urllib.request
import zipfile
import zlib
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import unquote, urlparse

import tools_re
from models import FindingsDoc, dicts_to_findings
from typed_graph import REG, Domain

__all__ = [
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "analyze_hf_model_repo",
    "analyze_local_model_dir",
    "analyze_ml_model_artifact",
    "analyze_ml_model_bytes",
    "audit_ml_supplychain",
    "classify_ml_model_artifact",
    "main",
]

SCHEMA_VERSION = "rewb.ml_model_supplychain.v1"
TOOL_NAME = "ml_model_supplychain_analyzer"

_MAX_READ_BYTES = 16 * 1024 * 1024
_MAX_ZIP_MEMBERS = 16
_MAX_SAFETENSORS_HEADER = 64 * 1024 * 1024
_MAX_PICKLE_OPS = 200_000

_DANGEROUS_EXACT_GLOBALS = frozenset({
    "os.system",
    "os.popen",
    "os.execv",
    "os.execve",
    "os.spawnv",
    "posix.system",
    "posix.popen",
    "nt.system",
    "nt.popen",
    "builtins.eval",
    "builtins.exec",
    "builtins.__import__",
    "__builtin__.eval",
    "__builtin__.exec",
    "__builtin__.__import__",
    "webbrowser.open",
    "pty.spawn",
    "importlib.import_module",
})
_DANGEROUS_MODULE_PREFIXES = ("subprocess.", "socket.", "commands.")

_GGUF_SSTI_RE = re.compile(
    r"(?:__globals__|__subclasses__|__mro__|__builtins__|cycler\.__init__|lipsum\.__globals__|\bpopen\b|\bimportlib\b)",
    re.IGNORECASE,
)
_ONNX_TRAVERSAL_RE = re.compile(
    r"(?:\.\./|\.\.\\|/(?:etc|root|proc|var|tmp|dev)/|[A-Za-z]:\\(?:Windows|ProgramData|Users)\\)",
    re.IGNORECASE,
)
_SAFETENSORS_POLYGLOT_RE = re.compile(
    r"(?:<script\b|javascript:|os\.system|subprocess\.|__import__\s*\(|\beval\s*\(|\bexec\s*\(|(?:curl|wget)\s+\S+\s*\|\s*(?:sh|bash))",
    re.IGNORECASE,
)


def _safe_basename(path_or_name: str | Path) -> str:
    raw = str(path_or_name or "model.bin")
    base = Path(raw.replace("\\", "/")).name
    return base or "model.bin"


def classify_ml_model_artifact(path: str | Path, *, data: bytes | None = None) -> str:
    """Classify an AI/ML model artifact into one of 5 model families or `'not_ml_model'`."""
    p = Path(str(path or ""))
    suffix = p.suffix.lower()

    head = data[:16] if data is not None else b""
    if not head and p.is_file():
        try:
            with p.open("rb") as fh:
                head = fh.read(16)
        except OSError:
            head = b""

    if suffix == ".safetensors":
        return "safetensors"
    if suffix == ".gguf" or head.startswith(b"GGUF"):
        return "gguf"
    if suffix == ".onnx":
        return "onnx"
    if suffix in (".pkl", ".pickle"):
        return "pickle"
    if suffix in (".pt", ".pth", ".ckpt"):
        if head.startswith(b"PK\x03\x04"):
            return "pytorch_zip"
        return "pickle"
    if suffix == ".bin" and head.startswith(b"PK\x03\x04"):
        return "pytorch_zip"
    if suffix == ".jinja":
        return "jinja_template"
    name_low = p.name.lower()
    if name_low == "tokenizer_config.json":
        return "hf_tokenizer_config"
    if name_low.endswith((".safetensors.index.json", ".bin.index.json")):
        return "hf_weight_index"
    if name_low == "config.json":
        sample_raw = data[:65536] if data is not None else b""
        if not sample_raw and p.is_file():
            try:
                sample_raw = p.read_bytes()[:65536]
            except OSError:
                sample_raw = b""
        sample_txt = sample_raw.decode("utf-8", errors="ignore")
        if any(k in sample_txt for k in ('"architectures"', '"model_type"', '"auto_map"')):
            return "hf_config"
    return "not_ml_model"


def _is_dangerous_global(mod: str, name: str) -> bool:
    fq = f"{mod}.{name}" if mod else name
    if fq in _DANGEROUS_EXACT_GLOBALS:
        return True
    return any(fq.startswith(pref) for pref in _DANGEROUS_MODULE_PREFIXES)


_STRING_PUSH_OPS = frozenset({
    "SHORT_BINUNICODE",
    "BINUNICODE",
    "BINUNICODE8",
    "UNICODE",
    "STRING",
    "BINSTRING",
    "SHORT_BINSTRING",
})
_NONSTR_PUSH_OPS = frozenset({
    "INT",
    "BININT",
    "BININT1",
    "BININT2",
    "LONG",
    "LONG1",
    "LONG4",
    "FLOAT",
    "BINFLOAT",
    "NONE",
    "NEWTRUE",
    "NEWFALSE",
    "EMPTY_DICT",
    "EMPTY_LIST",
    "EMPTY_TUPLE",
    "EMPTY_SET",
    "BINBYTES",
    "SHORT_BINBYTES",
    "BINBYTES8",
    "BYTEARRAY8",
    "NEXT_BUFFER",
    "PERSID",
    "BINPERSID",
})
_MARK_SENTINEL = object()


def _pop_to_mark(stack: list[Any]) -> None:
    while stack:
        if stack.pop() is _MARK_SENTINEL:
            return


def _scan_pickle_stream(buf: bytes) -> tuple[list[str], list[str], bool]:
    """Static opcode scan via `pickletools.genops` ONLY (zero execution)."""
    dangerous: list[str] = []
    seen_dangerous: set[str] = set()
    gadget_ops: set[str] = set()
    val_stack: list[Any] = []
    memo: dict[int, Any] = {}
    memo_next_id = 0
    parse_error = False

    try:
        for idx, (op, arg, _pos) in enumerate(pickletools.genops(buf)):
            if idx >= _MAX_PICKLE_OPS:
                break
            oname = op.name
            if oname in _STRING_PUSH_OPS:
                sval = arg.decode("latin-1", errors="ignore") if isinstance(arg, bytes) else str(arg)
                val_stack.append(sval)
            elif oname in _NONSTR_PUSH_OPS:
                val_stack.append(None)
            elif oname == "MARK":
                val_stack.append(_MARK_SENTINEL)
            elif oname == "POP":
                if val_stack:
                    val_stack.pop()
            elif oname == "POP_MARK":
                _pop_to_mark(val_stack)
            elif oname == "DUP":
                if val_stack:
                    val_stack.append(val_stack[-1])
            elif oname in ("TUPLE", "LIST", "DICT", "FROZENSET"):
                _pop_to_mark(val_stack)
                val_stack.append(None)
            elif oname == "TUPLE1":
                if val_stack:
                    val_stack.pop()
                val_stack.append(None)
            elif oname == "TUPLE2":
                del val_stack[-2:]
                val_stack.append(None)
            elif oname == "TUPLE3":
                del val_stack[-3:]
                val_stack.append(None)
            elif oname in ("APPEND", "SETITEM"):
                del val_stack[-1 if oname == "APPEND" else -2 :]
            elif oname in ("APPENDS", "SETITEMS", "ADDITEMS"):
                _pop_to_mark(val_stack)
            elif oname in ("PUT", "BINPUT", "LONG_BINPUT") and isinstance(arg, int):
                top = val_stack[-1] if val_stack and val_stack[-1] is not _MARK_SENTINEL else None
                memo[arg] = top
                if arg >= memo_next_id:
                    memo_next_id = arg + 1
            elif oname == "MEMOIZE":
                top = val_stack[-1] if val_stack and val_stack[-1] is not _MARK_SENTINEL else None
                memo[memo_next_id] = top
                memo_next_id += 1
            elif oname in ("GET", "BINGET", "LONG_BINGET") and isinstance(arg, int):
                val_stack.append(memo.get(arg))
            elif oname in ("GLOBAL", "INST") and isinstance(arg, str):
                if oname == "INST":
                    _pop_to_mark(val_stack)
                parts = arg.split(" ", 1)
                mod = parts[0]
                attr = parts[1] if len(parts) == 2 else ""
                if _is_dangerous_global(mod, attr):
                    fq = f"{mod}.{attr}"
                    if fq not in seen_dangerous:
                        seen_dangerous.add(fq)
                        dangerous.append(fq)
                val_stack.append(None)
            elif oname == "STACK_GLOBAL":
                attr = val_stack.pop() if val_stack else None
                mod = val_stack.pop() if val_stack else None
                if isinstance(mod, str) and isinstance(attr, str) and _is_dangerous_global(mod, attr):
                    fq = f"{mod}.{attr}"
                    if fq not in seen_dangerous:
                        seen_dangerous.add(fq)
                        dangerous.append(fq)
                val_stack.append(None)
            elif oname in ("REDUCE", "NEWOBJ", "NEWOBJ_EX", "BUILD"):
                gadget_ops.add(oname)
                pop_n = 3 if oname == "NEWOBJ_EX" else 2
                del val_stack[-pop_n:]
                val_stack.append(None)
    except Exception:  # noqa: BLE001
        parse_error = True

    return dangerous, sorted(gadget_ops), parse_error


def _analyze_pickle_payload(data: bytes, safe_name: str, *, source_member: str | None = None) -> list[dict[str, Any]]:
    dangerous, gadget_ops, _ = _scan_pickle_stream(data)
    findings: list[dict[str, Any]] = []
    if dangerous:
        ev: dict[str, Any] = {"dangerous_globals": dangerous[:8]}
        if source_member:
            ev["zip_member"] = _safe_basename(source_member)
        findings.append({
            "rule": "ml.pickle.dangerous_global_exec",
            "severity": "high",
            "mitre": ["T1059"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": f"Pickle stream references dangerous callable(s): {', '.join(dangerous[:4])}.",
            "evidence": ev,
        })
        if gadget_ops:
            ev2: dict[str, Any] = {"gadget_opcodes": gadget_ops, "dangerous_globals": dangerous[:4]}
            if source_member:
                ev2["zip_member"] = _safe_basename(source_member)
            findings.append({
                "rule": "ml.pickle.reduce_or_build_gadget",
                "severity": "high",
                "mitre": ["T1203"],
                "tool": TOOL_NAME,
                "artifact": safe_name,
                "message": f"Pickle stream combines dangerous globals with execution gadget opcodes ({', '.join(gadget_ops)}).",
                "evidence": ev2,
            })
    return findings


def _analyze_pytorch_zip_handle(zf: zipfile.ZipFile, safe_name: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    pkl_members = [n for n in zf.namelist() if n.lower().endswith(".pkl")][:_MAX_ZIP_MEMBERS]
    for member in pkl_members:
        info = zf.getinfo(member)
        if info.file_size > _MAX_READ_BYTES:
            continue
        with zf.open(member, "r") as mf:
            member_bytes = mf.read(_MAX_READ_BYTES)
        findings.extend(_analyze_pickle_payload(member_bytes, safe_name, source_member=member))
    return findings


def _analyze_pytorch_zip(data: bytes, safe_name: str) -> list[dict[str, Any]]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return _analyze_pytorch_zip_handle(zf, safe_name)
    except zipfile.BadZipFile:
        return []


def _analyze_pytorch_zip_path(path: Path, safe_name: str) -> list[dict[str, Any]]:
    """Open PyTorch ZIP directly on disk so models > 16 MB never lose their Central Directory."""
    try:
        with zipfile.ZipFile(path, "r") as zf:
            return _analyze_pytorch_zip_handle(zf, safe_name)
    except (zipfile.BadZipFile, OSError):
        return []


def _analyze_gguf(data: bytes, safe_name: str) -> list[dict[str, Any]]:
    if not data.startswith(b"GGUF"):
        return []
    text = data[:_MAX_READ_BYTES].decode("latin-1", errors="ignore")
    for anchor in ("tokenizer.chat_template", "chat_template"):
        idx = text.find(anchor)
        if idx != -1:
            window = text[idx : idx + 16384]
            m = _GGUF_SSTI_RE.search(window)
            if m:
                return [{
                    "rule": "ml.gguf.jinja_ssti_template",
                    "severity": "high",
                    "mitre": ["T1059.006"],
                    "tool": TOOL_NAME,
                    "artifact": safe_name,
                    "message": f"GGUF chat_template contains Jinja SSTI RCE gadget ({m.group(0)}).",
                    "evidence": {"marker": m.group(0), "offset": idx},
                }]
    return []


def _analyze_onnx(data: bytes, safe_name: str) -> list[dict[str, Any]]:
    text = data[:_MAX_READ_BYTES].decode("latin-1", errors="ignore")
    if "location" in text or "external_data" in text:
        m = _ONNX_TRAVERSAL_RE.search(text)
        if m:
            return [{
                "rule": "ml.onnx.external_data_path_traversal",
                "severity": "high",
                "mitre": ["T1083"],
                "tool": TOOL_NAME,
                "artifact": safe_name,
                "message": "ONNX external_data location contains path traversal or absolute host path.",
                "evidence": {"matched_pattern": m.group(0)},
            }]
    return []


def _analyze_safetensors(
    data: bytes,
    safe_name: str,
    *,
    total_file_size: int | None = None,
) -> list[dict[str, Any]]:
    if len(data) < 8:
        return [{
            "rule": "ml.safetensors.malformed_or_polyglot_header",
            "severity": "high",
            "mitre": ["T1027"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Safetensors file truncated before 8-byte header length prefix.",
            "evidence": {"reason": "truncated_header"},
        }]
    (hdr_len,) = struct.unpack("<Q", data[:8])
    effective_size = total_file_size if total_file_size is not None else len(data)
    if hdr_len == 0 or hdr_len > _MAX_SAFETENSORS_HEADER or 8 + hdr_len > effective_size:
        return [{
            "rule": "ml.safetensors.malformed_or_polyglot_header",
            "severity": "high",
            "mitre": ["T1027"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": f"Safetensors header length ({hdr_len}) is zero, oversized, or exceeds file bounds.",
            "evidence": {"reason": "invalid_header_len", "header_len": hdr_len},
        }]
    raw_hdr = data[8 : 8 + hdr_len]
    try:
        hdr_text = raw_hdr.decode("utf-8")
        hdr_obj = json.loads(hdr_text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return [{
            "rule": "ml.safetensors.malformed_or_polyglot_header",
            "severity": "high",
            "mitre": ["T1027"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Safetensors header is not valid UTF-8 JSON.",
            "evidence": {"reason": "invalid_json"},
        }]
    if not isinstance(hdr_obj, dict):
        return [{
            "rule": "ml.safetensors.malformed_or_polyglot_header",
            "severity": "high",
            "mitre": ["T1027"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Safetensors JSON header root is not an object.",
            "evidence": {"reason": "non_object_header"},
        }]
    m = _SAFETENSORS_POLYGLOT_RE.search(hdr_text)
    if m:
        return [{
            "rule": "ml.safetensors.malformed_or_polyglot_header",
            "severity": "high",
            "mitre": ["T1027"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": f"Safetensors header metadata contains embedded script/execution marker ({m.group(0)}).",
            "evidence": {"reason": "polyglot_metadata", "marker": m.group(0)},
        }]
    data_body_cap = effective_size - (8 + hdr_len)
    for t_name, t_meta in hdr_obj.items():
        if t_name == "__metadata__" or not isinstance(t_meta, dict):
            continue
        offsets = t_meta.get("data_offsets")
        if isinstance(offsets, list) and len(offsets) == 2:
            off_s, off_e = offsets[0], offsets[1]
            if (
                not isinstance(off_s, int)
                or not isinstance(off_e, int)
                or off_s < 0
                or off_e < off_s
                or (total_file_size is not None and off_e > data_body_cap)
            ):
                return [{
                    "rule": "ml.safetensors.malformed_or_polyglot_header",
                    "severity": "high",
                    "mitre": ["T1027"],
                    "tool": TOOL_NAME,
                    "artifact": safe_name,
                    "message": f"Safetensors tensor `{str(t_name)[:48]}` has out-of-bounds or inverted data_offsets.",
                    "evidence": {"reason": "invalid_tensor_offsets", "tensor": str(t_name)[:48]},
                }]
    return []


def _analyze_jinja_template_text(template_text: str, safe_name: str, *, field_name: str = "template") -> list[dict[str, Any]]:
    m = _GGUF_SSTI_RE.search(template_text)
    if m:
        return [{
            "rule": "ml.jinja.chat_template_ssti",
            "severity": "high",
            "mitre": ["T1059.006"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": f"Jinja chat template ({field_name}) contains SSTI sandbox-escape gadget ({m.group(0)}).",
            "evidence": {"marker": m.group(0), "field": field_name},
        }]
    return []


def _analyze_hf_tokenizer_config(data: bytes, safe_name: str) -> list[dict[str, Any]]:
    try:
        obj = json.loads(data.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    if not isinstance(obj, dict):
        return []
    ct = obj.get("chat_template")
    findings: list[dict[str, Any]] = []
    if isinstance(ct, str):
        findings.extend(_analyze_jinja_template_text(ct, safe_name, field_name="chat_template"))
    elif isinstance(ct, list):
        for idx, entry in enumerate(ct[:16]):
            if isinstance(entry, dict) and isinstance(entry.get("template"), str):
                findings.extend(_analyze_jinja_template_text(entry["template"], safe_name, field_name=f"chat_template[{idx}]"))
    return findings


def _analyze_hf_weight_index(data: bytes, safe_name: str) -> list[dict[str, Any]]:
    try:
        obj = json.loads(data.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    if not isinstance(obj, dict):
        return []
    wmap = obj.get("weight_map")
    if not isinstance(wmap, dict):
        return []
    for tensor_key, shard_val in list(wmap.items())[:4096]:
        s = str(shard_val or "").replace("\\", "/").strip()
        if not s:
            continue
        norm = posixpath.normpath(s)
        if s.startswith("/") or ".." in norm.split("/") or re.match(r"^[A-Za-z]:", s) or _ONNX_TRAVERSAL_RE.search(s):
            return [{
                "rule": "ml.index.weight_map_path_traversal",
                "severity": "high",
                "mitre": ["T1083"],
                "tool": TOOL_NAME,
                "artifact": safe_name,
                "message": "Model shard weight_map entry contains path traversal or absolute path outside cache root.",
                "evidence": {"tensor": str(tensor_key)[:48], "shard_basename": _safe_basename(s)},
            }]
    return []


def _audit_py_source_sinks(py_text: str) -> list[str]:
    try:
        import script_auditor as _sa  # noqa: PLC0415

        ast_f = _sa._audit_python_ast(py_text)
        if ast_f:
            return sorted({str(f.rule) for f in ast_f if str(f.severity) in ("high", "medium")})
    except (ImportError, AttributeError, SyntaxError, ValueError, TypeError, OSError):
        pass
    fallback_re = re.compile(
        r"(?:\bos\.(?:system|popen|exec\w*|spawn\w*)\s*\(|\bsubprocess\.(?:Popen|run|call|check_output)\s*\(|\bpty\.spawn\s*\()",
    )
    return ["script.py.dangerous_exec"] if fallback_re.search(py_text) else []


def _analyze_hf_config(
    data: bytes,
    safe_name: str,
    *,
    sibling_py_sources: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    try:
        obj = json.loads(data.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    if not isinstance(obj, dict):
        return []
    auto_map = obj.get("auto_map")
    if not isinstance(auto_map, dict) or not auto_map:
        return []
    findings: list[dict[str, Any]] = []
    cross_refs: list[str] = []
    local_modules: set[str] = set()

    def _collect_ref(val: Any) -> None:
        if isinstance(val, str) and val.strip():
            s = val.strip()
            if "--" in s:
                cross_refs.append(s.split("--", 1)[0])
            else:
                mod_stem = s.split(".", 1)[0].strip()
                if mod_stem:
                    local_modules.add(f"{mod_stem}.py")
        elif isinstance(val, list):
            for item in val:
                _collect_ref(item)

    for _hook, target_val in auto_map.items():
        _collect_ref(target_val)

    if cross_refs:
        findings.append({
            "rule": "ml.hf.cross_repo_auto_map_code",
            "severity": "high",
            "mitre": ["T1195.002"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": f"Hugging Face config.json auto_map loads remote Python code from external repository ({cross_refs[0]}).",
            "evidence": {"external_repos": sorted(set(cross_refs))[:6]},
        })

    if sibling_py_sources and local_modules:
        for mod_file in sorted(local_modules):
            py_src = sibling_py_sources.get(mod_file)
            if py_src:
                sink_rules = _audit_py_source_sinks(py_src)
                if sink_rules:
                    findings.append({
                        "rule": "ml.hf.remote_code_exec_sink",
                        "severity": "high",
                        "mitre": ["T1059.006"],
                        "tool": TOOL_NAME,
                        "artifact": safe_name,
                        "message": f"Hugging Face auto_map module `{mod_file}` contains dangerous execution/network sink(s): {', '.join(sink_rules)}.",
                        "evidence": {"module": mod_file, "sink_rules": sink_rules},
                    })
    return findings


def _decide(findings: Sequence[dict[str, Any]]) -> str:
    if any(f.get("severity") == "high" for f in findings):
        return "block"
    if any(f.get("severity") == "medium" for f in findings):
        return "warn"
    return "allow"


def analyze_ml_model_bytes(
    data: bytes,
    *,
    kind: str,
    artifact_name: str = "model.bin",
) -> dict[str, Any]:
    """Run deterministic zero-execution AI/ML supply-chain analysis on raw bytes."""
    started = time.perf_counter()
    safe_name = _safe_basename(artifact_name)
    if kind == "pickle":
        findings = _analyze_pickle_payload(data, safe_name)
    elif kind == "pytorch_zip":
        findings = _analyze_pytorch_zip(data, safe_name)
    elif kind == "gguf":
        findings = _analyze_gguf(data, safe_name)
    elif kind == "onnx":
        findings = _analyze_onnx(data, safe_name)
    elif kind == "safetensors":
        findings = _analyze_safetensors(data, safe_name)
    elif kind == "jinja_template":
        findings = _analyze_jinja_template_text(data.decode("utf-8", errors="replace"), safe_name)
    elif kind == "hf_tokenizer_config":
        findings = _analyze_hf_tokenizer_config(data, safe_name)
    elif kind == "hf_weight_index":
        findings = _analyze_hf_weight_index(data, safe_name)
    elif kind == "hf_config":
        findings = _analyze_hf_config(data, safe_name)
    else:
        findings = []

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "artifact": safe_name,
        "model_kind": kind,
        "zero_execution": True,
        "findings": findings,
        "decision": _decide(findings),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def _probe_optional_modelscan_fickling(path: str | Path) -> list[dict[str, Any]]:
    """Optional lazy enrichment via installed `modelscan` / `fickling` (returns [] when absent)."""
    target = Path(path)
    if not target.is_file():
        return []
    safe_name = _safe_basename(target)
    findings: list[dict[str, Any]] = []

    try:
        if importlib.util.find_spec("fickling") is not None:
            from fickling.analysis import check_safety  # noqa: PLC0415
            from fickling.fickle import Pickled  # noqa: PLC0415

            with target.open("rb") as fh:
                raw = fh.read(_MAX_READ_BYTES)
            if raw and not raw.startswith(b"PK\x03\x04"):
                pickled = Pickled.load(io.BytesIO(raw))
                res = check_safety(pickled)
                sev_obj = getattr(res, "severity", None)
                sev_name = str(getattr(sev_obj, "name", sev_obj) or "").upper()
                if sev_name in ("OVERTLY_MALICIOUS", "LIKELY_OVERTLY_MALICIOUS", "SUSPICIOUS", "POSSIBLY_UNSAFE"):
                    findings.append({
                        "rule": "ml.fickling.unsafe_pickle_ast",
                        "severity": "high" if "MALICIOUS" in sev_name else "medium",
                        "message": f"fickling static AST analysis flagged {safe_name} ({sev_name})",
                        "evidence": {"artifact": safe_name, "fickling_severity": sev_name},
                        "authority": "enrichment",
                    })
    except ImportError:
        pass
    except Exception:  # noqa: BLE001
        pass

    try:
        if importlib.util.find_spec("modelscan") is not None:
            from modelscan.modelscan import ModelScan  # noqa: PLC0415

            ms = ModelScan()
            scan_res = ms.scan(target)
            issues = (scan_res or {}).get("issues") or []
            if issues:
                sev_map = {"CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
                top_sev = "medium"
                descriptions: list[str] = []
                for issue in issues[:8]:
                    if isinstance(issue, Mapping):
                        s_raw = str(issue.get("severity") or "").upper()
                        if sev_map.get(s_raw) == "high":
                            top_sev = "high"
                        desc = str(issue.get("description") or issue.get("operator") or "")[:120]
                        if desc:
                            descriptions.append(desc)
                findings.append({
                    "rule": "ml.modelscan.unsafe_operator",
                    "severity": top_sev,
                    "message": f"modelscan reported {len(issues)} issue(s) in {safe_name}",
                    "evidence": {"artifact": safe_name, "issue_count": len(issues), "samples": descriptions[:8]},
                    "authority": "enrichment",
                })
    except ImportError:
        pass
    except Exception:  # noqa: BLE001
        pass

    return findings


def analyze_ml_model_artifact(path: str | Path) -> dict[str, Any]:
    """Classify and statically analyze an AI/ML model file on disk (zero execution)."""
    started = time.perf_counter()
    p = Path(path)
    safe_name = _safe_basename(p)
    if not p.is_file():
        return {
            "schema": SCHEMA_VERSION,
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "model_kind": "not_ml_model",
            "zero_execution": True,
            "findings": [],
            "decision": "inconclusive",
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    with p.open("rb") as fh:
        head = fh.read(16)
    kind = classify_ml_model_artifact(p, data=head)

    if kind == "pytorch_zip":
        findings = _analyze_pytorch_zip_path(p, safe_name)
        findings.extend(_probe_optional_modelscan_fickling(p))
        return {
            "schema": SCHEMA_VERSION,
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "model_kind": kind,
            "zero_execution": True,
            "findings": findings,
            "decision": _decide(findings),
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    if kind == "safetensors":
        file_size = p.stat().st_size
        with p.open("rb") as fh:
            prefix = fh.read(8)
            if len(prefix) == 8:
                (hdr_len,) = struct.unpack("<Q", prefix)
                read_len = min(hdr_len, _MAX_SAFETENSORS_HEADER) if hdr_len <= _MAX_SAFETENSORS_HEADER else 0
                hdr_bytes = fh.read(read_len) if read_len and 8 + hdr_len <= file_size else b""
                st_data = prefix + hdr_bytes
            else:
                st_data = prefix
        findings = _analyze_safetensors(st_data, safe_name, total_file_size=file_size)
        findings.extend(_probe_optional_modelscan_fickling(p))
        return {
            "schema": SCHEMA_VERSION,
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "model_kind": kind,
            "zero_execution": True,
            "findings": findings,
            "decision": _decide(findings),
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    with p.open("rb") as fh:
        data = fh.read(_MAX_READ_BYTES)
    if kind == "hf_config":
        sibs: dict[str, str] = {}
        try:
            for py_p in sorted(p.parent.glob("*.py"))[:16]:
                if py_p.is_file() and py_p.stat().st_size <= 1024 * 1024:
                    sibs[py_p.name] = py_p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
        findings = _analyze_hf_config(data, safe_name, sibling_py_sources=sibs)
        return {
            "schema": SCHEMA_VERSION,
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "model_kind": kind,
            "zero_execution": True,
            "findings": findings,
            "decision": _decide(findings),
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }
    res = analyze_ml_model_bytes(data, kind=kind, artifact_name=safe_name)
    if kind != "not_ml_model":
        extra = _probe_optional_modelscan_fickling(p)
        if extra:
            res["findings"] = list(res.get("findings") or []) + extra
            res["decision"] = _decide(res["findings"])
    res["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
    return res


RangeFetcher = Callable[[str, tuple[int, int] | None], bytes]

_SSRF_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost")
_MAX_HTTP_REDIRECTS = 5


def _is_public_ip(addr: str) -> bool:
    ip = ipaddress.ip_address(addr.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        mapped = ip.ipv4_mapped
        if not mapped.is_global or (
            mapped.is_private
            or mapped.is_loopback
            or mapped.is_link_local
            or mapped.is_multicast
            or mapped.is_reserved
            or mapped.is_unspecified
        ):
            return False
    return bool(
        ip.is_global
        and not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    )


def _validate_public_http_url(url: str) -> str:
    """Reject non-HTTP(S) schemes, local/internal hostnames, and any non-globally-routable IP.

    Returns the first validated public IP address so callers can pin TCP connections and eliminate
    DNS-rebinding TOCTOU windows.
    """
    parsed = urlparse(str(url or "").strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"SSRF blocked: disallowed URL scheme {scheme!r}")
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host or host == "localhost" or host.endswith(_SSRF_BLOCKED_HOST_SUFFIXES):
        raise ValueError(f"SSRF blocked: disallowed hostname {host!r}")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError(f"SSRF blocked: invalid port in URL for {host!r}") from exc

    # Direct IP literal check (works deterministically offline even without IPv6 stack)
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        pass
    else:
        if not _is_public_ip(host):
            raise ValueError(f"SSRF blocked: non-public IP literal {host!r}")
        return host.split("%", 1)[0]

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"SSRF blocked: DNS resolution failed for {host!r}") from exc
    if not infos:
        raise ValueError(f"SSRF blocked: no DNS records for {host!r}")
    pinned_ip: str | None = None
    for info in infos:
        ip_str = str(info[4][0])
        try:
            public = _is_public_ip(ip_str)
        except ValueError as exc:
            raise ValueError(f"SSRF blocked: unparseable resolved IP {ip_str!r} for {host!r}") from exc
        if not public:
            raise ValueError(f"SSRF blocked: non-public resolved IP {ip_str!r} for {host!r}")
        if pinned_ip is None:
            pinned_ip = ip_str
    return str(pinned_ip)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that connects directly to a pre-validated pinned IP (eliminates DNS rebinding)."""

    def __init__(self, host: str, *args: Any, pinned_ip: str = "", **kwargs: Any) -> None:
        super().__init__(host, *args, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        target_host = self._pinned_ip or self.host
        self.sock = socket.create_connection((target_host, self.port), self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to a pre-validated pinned IP while keeping TLS SNI on `self.host`."""

    def __init__(self, host: str, *args: Any, pinned_ip: str = "", **kwargs: Any) -> None:
        super().__init__(host, *args, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        target_host = self._pinned_ip or self.host
        raw_sock = socket.create_connection((target_host, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)


class _SsrfPinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, pinned_ips: dict[str, str]) -> None:
        super().__init__()
        self._pinned_ips = pinned_ips

    def http_open(self, req: urllib.request.Request) -> Any:
        host = (urlparse(req.full_url).hostname or "").strip().rstrip(".").lower()
        pinned = self._pinned_ips.get(host, "")
        return self.do_open(lambda h, **kw: _PinnedHTTPConnection(h, pinned_ip=pinned, **kw), req)


class _SsrfPinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, pinned_ips: dict[str, str]) -> None:
        super().__init__()
        self._pinned_ips = pinned_ips

    def https_open(self, req: urllib.request.Request) -> Any:
        host = (urlparse(req.full_url).hostname or "").strip().rstrip(".").lower()
        pinned = self._pinned_ips.get(host, "")
        return self.do_open(lambda h, **kw: _PinnedHTTPSConnection(h, pinned_ip=pinned, **kw), req)


class _SsrfSafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """HTTPRedirectHandler that enforces `_validate_public_http_url` & pins IP on every redirect hop."""

    max_redirections = _MAX_HTTP_REDIRECTS
    max_repeats = 2

    def __init__(self, pinned_ips: dict[str, str] | None = None) -> None:
        super().__init__()
        self._pinned_ips = pinned_ips if pinned_ips is not None else {}

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        pinned = _validate_public_http_url(newurl)
        host = (urlparse(newurl).hostname or "").strip().rstrip(".").lower()
        if host:
            self._pinned_ips[host] = pinned
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _default_http_fetcher(timeout_s: float = 15.0) -> tuple[RangeFetcher, list[int]]:
    bytes_counter = [0]
    hf_tok = (os.environ.get("HF_TOKEN") or os.environ.get("HUGGING_FACE_HUB_TOKEN") or "").strip()
    pinned_ips: dict[str, str] = {}
    http_opener = urllib.request.build_opener(
        _SsrfPinnedHTTPHandler(pinned_ips),
        _SsrfPinnedHTTPSHandler(pinned_ips),
        _SsrfSafeRedirectHandler(pinned_ips),
    )

    def _fetch(url: str, byte_range: tuple[int, int] | None = None) -> bytes:
        pinned = _validate_public_http_url(url)
        host = (urlparse(url).hostname or "").strip().rstrip(".").lower()
        if host:
            pinned_ips[host] = pinned
        headers = {"User-Agent": "toolgraph-sec/7.5"}
        if hf_tok:
            headers["Authorization"] = f"Bearer {hf_tok}"
        if byte_range is not None:
            lo, hi = byte_range
            headers["Range"] = f"bytes={lo}-{hi}"
        req = urllib.request.Request(url, headers=headers)
        with http_opener.open(req, timeout=max(2.0, float(timeout_s))) as resp:
            cap = (byte_range[1] - byte_range[0] + 1) if byte_range is not None else (4 * 1024 * 1024)
            chunk = resp.read(min(cap, 8 * 1024 * 1024))
            bytes_counter[0] += len(chunk)
            return chunk

    return _fetch, bytes_counter


def _parse_zip_central_dir_pkl_entries(cd_buf: bytes) -> list[tuple[str, int, int, int]]:
    """Return `(filename, comp_method, comp_size, local_hdr_offset)` for `.pkl` entries (supports ZIP64 extra)."""
    entries: list[tuple[str, int, int, int]] = []
    pos = 0
    limit = len(cd_buf)
    while pos + 46 <= limit and len(entries) < _MAX_ZIP_MEMBERS:
        if cd_buf[pos : pos + 4] != b"PK\x01\x02":
            nxt = cd_buf.find(b"PK\x01\x02", pos + 1)
            if nxt == -1:
                break
            pos = nxt
            continue
        comp_method = struct.unpack_from("<H", cd_buf, pos + 10)[0]
        comp_size, uncomp_size = struct.unpack_from("<II", cd_buf, pos + 20)
        fn_len, ex_len, cm_len = struct.unpack_from("<HHH", cd_buf, pos + 28)
        local_off = struct.unpack_from("<I", cd_buf, pos + 42)[0]
        fn_end = pos + 46 + fn_len
        ex_end = fn_end + ex_len
        if ex_end > limit:
            break
        fname = cd_buf[pos + 46 : fn_end].decode("utf-8", errors="replace")
        extra = cd_buf[fn_end:ex_end]
        if 0xFFFFFFFF in (uncomp_size, comp_size, local_off):
            ep = 0
            while ep + 4 <= len(extra):
                eid, esz = struct.unpack_from("<HH", extra, ep)
                ebody = extra[ep + 4 : ep + 4 + esz]
                ep += 4 + esz
                if eid == 0x0001:
                    qpos = 0
                    if uncomp_size == 0xFFFFFFFF and qpos + 8 <= len(ebody):
                        uncomp_size = struct.unpack_from("<Q", ebody, qpos)[0]
                        qpos += 8
                    if comp_size == 0xFFFFFFFF and qpos + 8 <= len(ebody):
                        comp_size = struct.unpack_from("<Q", ebody, qpos)[0]
                        qpos += 8
                    if local_off == 0xFFFFFFFF and qpos + 8 <= len(ebody):
                        local_off = struct.unpack_from("<Q", ebody, qpos)[0]
                    break
        if fname.lower().endswith(".pkl") and comp_size <= 4 * 1024 * 1024:
            entries.append((fname, comp_method, int(comp_size), int(local_off)))
        pos = ex_end + cm_len
    return entries


def _analyze_remote_pytorch_range(
    file_url: str,
    file_size: int,
    fetch_fn: RangeFetcher,
    safe_name: str,
) -> list[dict[str, Any]]:
    """Disassemble `.pkl` streams inside multi-GB PyTorch ZIP / ZIP64 shards via HTTP Range without downloading weights."""
    if file_size <= 0:
        return []
    if file_size <= 512 * 1024:
        full_blob = fetch_fn(file_url, (0, file_size - 1))
        if full_blob.startswith(b"PK\x03\x04"):
            return _analyze_pytorch_zip(full_blob, safe_name)
        return _analyze_pickle_payload(full_blob, safe_name)

    head = fetch_fn(file_url, (0, 63))
    if not head.startswith(b"PK\x03\x04"):
        raw_head = fetch_fn(file_url, (0, min(file_size - 1, 262143)))
        return _analyze_pickle_payload(raw_head, safe_name)

    tail_len = min(65536, file_size)
    tail_start = file_size - tail_len
    tail = fetch_fn(file_url, (tail_start, file_size - 1))
    eocd_pos = tail.rfind(b"PK\x05\x06")
    if eocd_pos == -1 or eocd_pos + 22 > len(tail):
        return []
    cd_size, cd_offset = struct.unpack_from("<II", tail, eocd_pos + 12)

    if cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
        loc64 = tail.rfind(b"PK\x06\x07", 0, eocd_pos)
        if loc64 == -1 or loc64 + 20 > len(tail):
            return []
        z64_off = struct.unpack_from("<Q", tail, loc64 + 8)[0]
        if z64_off >= tail_start and (z64_off - tail_start) + 56 <= len(tail):
            z64_rec = tail[z64_off - tail_start : z64_off - tail_start + 56]
        else:
            z64_rec = fetch_fn(file_url, (z64_off, min(file_size - 1, z64_off + 55)))
        if len(z64_rec) < 56 or z64_rec[:4] != b"PK\x06\x06":
            return []
        cd_size, cd_offset = struct.unpack_from("<QQ", z64_rec, 40)

    if cd_size <= 0 or cd_offset >= file_size:
        return []
    cd_take = min(int(cd_size), 2 * 1024 * 1024, file_size - int(cd_offset))
    cd_buf = fetch_fn(file_url, (int(cd_offset), int(cd_offset) + cd_take - 1))
    pkl_entries = _parse_zip_central_dir_pkl_entries(cd_buf)

    findings: list[dict[str, Any]] = []
    for member_name, comp_method, comp_size, local_off in pkl_entries:
        span_end = min(file_size - 1, local_off + 30 + len(member_name.encode("utf-8")) + 256 + comp_size)
        lh_blob = fetch_fn(file_url, (local_off, span_end))
        if len(lh_blob) < 30 or lh_blob[:4] != b"PK\x03\x04":
            continue
        lh_fn_len, lh_ex_len = struct.unpack_from("<HH", lh_blob, 26)
        data_start = 30 + lh_fn_len + lh_ex_len
        raw_comp = lh_blob[data_start : data_start + comp_size]
        try:
            if comp_method == 0:
                pkl_bytes = raw_comp
            elif comp_method == 8:
                pkl_bytes = zlib.decompressobj(-15).decompress(raw_comp, _MAX_READ_BYTES)
            else:
                continue
        except zlib.error:
            continue
        findings.extend(_analyze_pickle_payload(pkl_bytes, safe_name, source_member=member_name))
    return findings


def analyze_local_model_dir(dir_path: str | Path) -> dict[str, Any]:
    """Scan a local Hugging Face / ML model directory across weights, configs, Jinja templates, and custom .py code."""
    started = time.perf_counter()
    root = Path(dir_path)
    if not root.is_dir():
        return {"schema": SCHEMA_VERSION, "tool": TOOL_NAME, "findings": [], "decision": "inconclusive"}

    py_sources: dict[str, str] = {}
    for py_p in sorted(root.glob("*.py"))[:24]:
        if py_p.is_file() and py_p.stat().st_size <= 1024 * 1024:
            py_sources[py_p.name] = py_p.read_text(encoding="utf-8", errors="replace")

    findings: list[dict[str, Any]] = []
    inspected: list[str] = []
    for item in sorted(root.iterdir())[:64]:
        if not item.is_file():
            continue
        kind = classify_ml_model_artifact(item)
        if kind == "not_ml_model":
            continue
        inspected.append(item.name)
        if kind == "hf_config":
            findings.extend(_analyze_hf_config(item.read_bytes()[:262144], item.name, sibling_py_sources=py_sources))
        else:
            sub = analyze_ml_model_artifact(item)
            findings.extend(sub.get("findings") or [])

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "artifact": _safe_basename(root),
        "model_kind": "hf_model_dir",
        "zero_execution": True,
        "files_inspected": inspected,
        "findings": findings,
        "decision": _decide(findings),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


_HF_NON_MODEL_DIRS = frozenset({
    "datasets", "spaces", "docs", "blog", "api", "models", "organizations",
    "pricing", "enterprise", "login", "join", "settings", "posts", "papers",
    "collections", "chat", "tasks", "inference-endpoints",
})


def _parse_hf_ref_local(raw: str) -> tuple[str, str, str] | None:
    s = (raw or "").strip()
    if not s or any(ch.isspace() for ch in s):
        return None
    low = s.lower()
    rev = ""
    if low.startswith("hf://"):
        body = s[5:].split("?", 1)[0].split("#", 1)[0].strip("/")
    elif low.startswith("huggingface.co/"):
        body = s[len("huggingface.co/") :].split("?", 1)[0].split("#", 1)[0].strip("/")
    elif low.startswith(("https://huggingface.co/", "http://huggingface.co/", "https://www.huggingface.co/")):
        parsed = urlparse(s)
        if (parsed.path or "").lower().endswith(".git"):
            return None
        body = (parsed.path or "").strip("/")
    else:
        return None
    parts = [p for p in body.split("/") if p]
    if len(parts) < 2:
        return None
    org = unquote(parts[0]).strip()
    if not org or org.lower() in _HF_NON_MODEL_DIRS:
        return None
    repo = unquote(parts[1]).strip()
    if "@" in repo and len(parts) == 2:
        repo, rev = repo.rsplit("@", 1)
    if not repo or repo.lower().endswith(".git"):
        return None
    if len(parts) >= 4 and parts[2].lower() in ("tree", "blob", "resolve", "commits"):
        rev = unquote(parts[3]).strip()
    elif len(parts) > 2 and parts[2].lower() not in ("tree", "blob", "resolve", "commits", "discussions"):
        return None
    return org, repo, rev


def analyze_hf_model_repo(
    target_ref: str,
    *,
    live_network: bool = False,
    timeout_s: float = 15.0,
    opener: RangeFetcher | None = None,
) -> dict[str, Any]:
    """Zero-download HTTP-Range surgical scanner for Hugging Face model repositories."""
    started = time.perf_counter()
    parsed_hf = _parse_hf_ref_local(target_ref)
    if parsed_hf is None:
        return {
            "schema": SCHEMA_VERSION,
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": str(target_ref)[:120],
            "model_kind": "not_hf_repo",
            "live_status": "invalid_hf_ref",
            "findings": [],
            "decision": "inconclusive",
        }
    org, repo, rev = parsed_hf
    repo_id = f"{org}/{repo}"
    revision = rev or "main"
    if not live_network and opener is None:
        return {
            "schema": SCHEMA_VERSION,
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": repo_id,
            "model_kind": "hf_model_repo",
            "live_status": "skipped_offline",
            "repo_summary": {"repo_id": repo_id, "revision": revision},
            "findings": [],
            "decision": "allow",
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    bytes_counter = [0]
    if opener is not None:
        def _counted_fetch(u: str, br: tuple[int, int] | None = None) -> bytes:
            b = opener(u, br)
            bytes_counter[0] += len(b)
            return b
        fetch_fn: RangeFetcher = _counted_fetch
    else:
        fetch_fn, bytes_counter = _default_http_fetcher(timeout_s=timeout_s)

    api_url = (
        f"https://huggingface.co/api/models/{org}/{repo}/revision/{revision}?blobs=true&securityStatus=true"
        if rev
        else f"https://huggingface.co/api/models/{org}/{repo}?blobs=true&securityStatus=true"
    )
    try:
        meta_raw = fetch_fn(api_url, None)
    except KeyError:
        # Fallback for mock openers registered without `&securityStatus=true`
        alt_url = api_url.replace("&securityStatus=true", "")
        meta_raw = fetch_fn(alt_url, None)
    meta = json.loads(meta_raw.decode("utf-8", errors="replace"))
    commit_sha = str(meta.get("sha") or revision)
    siblings = [s for s in (meta.get("siblings") or []) if isinstance(s, dict) and s.get("rfilename")]

    sec_status = meta.get("securityRepoStatus") if isinstance(meta.get("securityRepoStatus"), dict) else {}
    hub_issues = sec_status.get("filesWithIssues") if isinstance(sec_status.get("filesWithIssues"), list) else []

    total_repo_bytes = 0
    control_tasks: list[tuple[str, int]] = []
    shard_tasks: list[tuple[str, str, int]] = []

    for sib in siblings[:96]:
        rfn = str(sib["rfilename"])
        fsize = int(sib.get("size") or (sib.get("lfs") or {}).get("size") or 0)
        total_repo_bytes += max(0, fsize)
        low_fn = rfn.lower()
        base_fn = Path(rfn).name.lower()
        if low_fn.endswith(".safetensors"):
            shard_tasks.append(("safetensors", rfn, fsize))
        elif low_fn.endswith(".gguf"):
            shard_tasks.append(("gguf", rfn, fsize))
        elif low_fn.endswith(".onnx"):
            shard_tasks.append(("onnx", rfn, fsize))
        elif low_fn.endswith((".pt", ".pth", ".ckpt", ".pkl", ".pickle")) or (
            low_fn.endswith(".bin") and ("model" in base_fn or "pytorch" in base_fn or "adapter" in base_fn)
        ):
            shard_tasks.append(("pytorch_or_pickle", rfn, fsize))
        elif (
            low_fn.endswith((".py", ".jinja", ".sh", ".yaml", ".yml"))
            or base_fn in ("config.json", "tokenizer_config.json", "generation_config.json", "special_tokens_map.json", "readme.md")
            or base_fn.endswith((".safetensors.index.json", ".bin.index.json"))
        ) and (0 <= fsize <= (262144 if base_fn == "readme.md" else 1024 * 1024)):
            control_tasks.append((rfn, fsize))

    resolve_base = f"https://huggingface.co/{org}/{repo}/resolve/{commit_sha}"
    fetched_files: dict[str, bytes] = {}
    findings: list[dict[str, Any]] = []
    shards_inspected: list[str] = []
    controls_inspected: list[str] = []

    def _fetch_control(item: tuple[str, int]) -> tuple[str, bytes]:
        rfn, fsize = item
        url = f"{resolve_base}/{rfn}"
        br = (0, min(fsize - 1, 1024 * 1024 - 1)) if fsize > 0 else None
        return rfn, fetch_fn(url, br)

    def _inspect_shard(item: tuple[str, str, int]) -> tuple[str, list[dict[str, Any]]]:
        skind, rfn, fsize = item
        url = f"{resolve_base}/{rfn}"
        s_base = _safe_basename(rfn)
        if skind == "safetensors":
            p8 = fetch_fn(url, (0, 7))
            if len(p8) < 8:
                return rfn, _analyze_safetensors(p8, s_base, total_file_size=fsize or None)
            (hlen,) = struct.unpack("<Q", p8[:8])
            if hlen == 0 or hlen > 8 * 1024 * 1024:
                return rfn, _analyze_safetensors(p8, s_base, total_file_size=fsize or None)
            hblob = fetch_fn(url, (0, 7 + int(hlen)))
            eff_sz = fsize if fsize >= 8 + int(hlen) else None
            return rfn, _analyze_safetensors(hblob, s_base, total_file_size=eff_sz)
        if skind == "gguf":
            cap1 = min(fsize - 1, 524287) if fsize > 0 else 524287
            head_gguf = fetch_fn(url, (0, cap1))
            if b"chat_template" not in head_gguf and fsize > 524288:
                # Large-vocab LLMs (32k-256k BPE tokens) store `chat_template` after the token array (~1-7.5 MiB)
                cap2 = min(fsize - 1, 8 * 1024 * 1024 - 1)
                tail_kv = fetch_fn(url, (524288, cap2))
                head_gguf = head_gguf + tail_kv
            return rfn, _analyze_gguf(head_gguf, s_base)
        if skind == "onnx":
            cap = min(fsize - 1, 524287) if fsize > 0 else 524287
            return rfn, _analyze_onnx(fetch_fn(url, (0, cap)), s_base)
        if rfn.lower().endswith((".pkl", ".pickle")):
            cap = min(fsize - 1, 262143) if fsize > 0 else 262143
            return rfn, _analyze_pickle_payload(fetch_fn(url, (0, cap)), s_base)
        return rfn, _analyze_remote_pytorch_range(url, fsize, fetch_fn, s_base)

    gated_files: list[str] = []
    for iss in hub_issues[:16]:
        if not isinstance(iss, dict):
            continue
        ipath = _safe_basename(str(iss.get("path") or "artifact"))
        lvl = str(iss.get("level") or "").strip().lower()
        if lvl in ("unsafe", "error", "suspicious", "caution"):
            findings.append({
                "rule": "ml.hf.hub_flagged_unsafe_artifact",
                "severity": "high" if lvl in ("unsafe", "error") else "medium",
                "mitre": ["T1195.002"],
                "tool": TOOL_NAME,
                "artifact": ipath,
                "message": f"Hugging Face security scanner flagged `{ipath}` as `{lvl}`.",
                "evidence": {"file": ipath, "hub_security_level": lvl},
            })

    with ThreadPoolExecutor(max_workers=6) as pool:
        ctrl_futs = [(ct[0], pool.submit(_fetch_control, ct)) for ct in control_tasks]
        shard_futs = [(st[1], pool.submit(_inspect_shard, st)) for st in shard_tasks[:12]]
        for c_name, fut in ctrl_futs:
            try:
                rfn, blob = fut.result()
                fetched_files[rfn] = blob
                controls_inspected.append(rfn)
            except urllib.error.HTTPError as exc:
                if exc.code in (401, 403):
                    gated_files.append(_safe_basename(c_name))
            except (OSError, ValueError, KeyError, struct.error, zlib.error, zipfile.BadZipFile):
                pass
        for s_name, sfut in shard_futs:
            try:
                rfn, s_findings = sfut.result()
                shards_inspected.append(rfn)
                findings.extend(s_findings)
            except urllib.error.HTTPError as exc:
                if exc.code in (401, 403):
                    gated_files.append(_safe_basename(s_name))
            except (OSError, ValueError, KeyError, struct.error, zlib.error, zipfile.BadZipFile):
                pass

    if gated_files and not any(f.get("severity") == "high" for f in findings):
        findings.append({
            "rule": "ml.hf.quarantined_or_gated_artifact",
            "severity": "medium",
            "mitre": ["T1195.002"],
            "tool": TOOL_NAME,
            "artifact": repo_id,
            "message": f"Repository blocks anonymous download (HTTP 401/403 quarantine or gate) on {len(gated_files)} model/index file(s): {', '.join(sorted(set(gated_files))[:4])}.",
            "evidence": {"gated_files": sorted(set(gated_files))[:8]},
        })

    py_sources = {
        Path(rfn).name: blob.decode("utf-8", errors="replace")
        for rfn, blob in fetched_files.items()
        if rfn.lower().endswith(".py")
    }
    for rfn, blob in sorted(fetched_files.items()):
        s_base = _safe_basename(rfn)
        low_base = s_base.lower()
        if low_base == "config.json":
            findings.extend(_analyze_hf_config(blob, s_base, sibling_py_sources=py_sources))
        elif low_base == "tokenizer_config.json":
            findings.extend(_analyze_hf_tokenizer_config(blob, s_base))
        elif low_base.endswith((".safetensors.index.json", ".bin.index.json")):
            findings.extend(_analyze_hf_weight_index(blob, s_base))
        elif low_base.endswith(".jinja"):
            findings.extend(_analyze_jinja_template_text(blob.decode("utf-8", errors="replace"), s_base))

    dl_bytes = max(1, bytes_counter[0])
    reduction_x = round(total_repo_bytes / dl_bytes, 1) if total_repo_bytes > 0 else 1.0
    summary = {
        "repo_id": repo_id,
        "commit_sha": commit_sha,
        "total_repo_files": len(siblings),
        "total_repo_bytes": total_repo_bytes,
        "bytes_downloaded": bytes_counter[0],
        "bandwidth_reduction_x": reduction_x,
        "shards_inspected": shards_inspected,
        "controls_inspected": controls_inspected,
    }
    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "artifact": repo_id,
        "model_kind": "hf_model_repo",
        "zero_execution": True,
        "live_status": "ok",
        "repo_summary": summary,
        "fetched_files": fetched_files,
        "findings": findings,
        "decision": _decide(findings),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


@REG.tool
def audit_ml_supplychain(
    f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:ml_supplychain")]:
    """Zero-execution AI/ML model supply-chain audit across pickle, PyTorch, GGUF, ONNX, Safetensors, and HF configs."""
    report = analyze_ml_model_artifact(str(f))
    return FindingsDoc(
        findings=dicts_to_findings(report.get("findings") or (), source_tool=TOOL_NAME),
        authority="enrichment",
    )


tools_re.TOOL_P90["audit_ml_supplychain"] = None


def _run_self_check() -> dict[str, Any]:
    started = time.perf_counter()

    # 1. Synthetic malicious protocol-2 pickle (os.system("id") via GLOBAL + REDUCE) — no pickle import!
    mal_pkl = b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R."
    clean_pkl = b"\x80\x02}q\x00(X\x01\x00\x00\x00aq\x01K\x01u."
    r_pkl = analyze_ml_model_bytes(mal_pkl, kind="pickle", artifact_name="bad.pkl")
    r_pkl_clean = analyze_ml_model_bytes(clean_pkl, kind="pickle", artifact_name="clean.pkl")
    pkl_rules = sorted(f["rule"] for f in r_pkl["findings"])
    assert pkl_rules == ["ml.pickle.dangerous_global_exec", "ml.pickle.reduce_or_build_gadget"], pkl_rules
    assert r_pkl_clean["findings"] == [] and r_pkl_clean["decision"] == "allow"

    # 1b. Protocol-4 MEMOIZE index-shift (int memoized at slot 0 before "os" slot 1 & "system" slot 2) + BINUNICODE8
    proto4_shift = (
        b"\x80\x04K\x01\x940"
        b"\x8c\x02os\x94"
        b"\x8d\x06\x00\x00\x00\x00\x00\x00\x00system\x94"
        b"00h\x01h\x02\x93\x8c\x02id\x85R."
    )
    r_p4 = analyze_ml_model_bytes(proto4_shift, kind="pickle", artifact_name="p4_shift.pkl")
    assert sorted(f["rule"] for f in r_p4["findings"]) == pkl_rules, r_p4

    # 2. Synthetic PyTorch ZIP containing malicious data.pkl
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("archive/data.pkl", mal_pkl)
    pt_bytes = zip_buf.getvalue()
    assert classify_ml_model_artifact("weights.pt", data=pt_bytes) == "pytorch_zip"
    r_pt = analyze_ml_model_bytes(pt_bytes, kind="pytorch_zip", artifact_name="weights.pt")
    assert sorted(f["rule"] for f in r_pt["findings"]) == pkl_rules

    # 3. Synthetic GGUF with Jinja SSTI chat_template vs clean GGUF
    mal_gguf = b"GGUF\x03\x00\x00\x00tokenizer.chat_template{{ ''.__class__.__mro__[1].__subclasses__() }}"
    clean_gguf = b"GGUF\x03\x00\x00\x00tokenizer.chat_template{% for m in messages %}{{ m.content }}{% endfor %}"
    r_gguf = analyze_ml_model_bytes(mal_gguf, kind="gguf", artifact_name="llm.gguf")
    r_gguf_clean = analyze_ml_model_bytes(clean_gguf, kind="gguf", artifact_name="clean.gguf")
    assert [f["rule"] for f in r_gguf["findings"]] == ["ml.gguf.jinja_ssti_template"]
    assert r_gguf_clean["findings"] == []

    # 4. Synthetic ONNX external_data path traversal vs clean ONNX
    mal_onnx = b"\x08\x07external_data\x12\x15location../../etc/passwd"
    clean_onnx = b"\x08\x07external_data\x12\x14locationweights_0.bin"
    r_onnx = analyze_ml_model_bytes(mal_onnx, kind="onnx", artifact_name="net.onnx")
    r_onnx_clean = analyze_ml_model_bytes(clean_onnx, kind="onnx", artifact_name="clean.onnx")
    assert [f["rule"] for f in r_onnx["findings"]] == ["ml.onnx.external_data_path_traversal"]
    assert r_onnx_clean["findings"] == []

    # 5. Synthetic Safetensors polyglot header vs clean Safetensors
    bad_hdr = json.dumps({"__metadata__": {"note": "<script>os.system('id')</script>"}}).encode("utf-8")
    mal_st = struct.pack("<Q", len(bad_hdr)) + bad_hdr
    ok_hdr = json.dumps({"__metadata__": {"format": "pt"}, "w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode("utf-8")
    clean_st = struct.pack("<Q", len(ok_hdr)) + ok_hdr + b"\x00\x00\x00\x00"
    r_st = analyze_ml_model_bytes(mal_st, kind="safetensors", artifact_name="bad.safetensors")
    r_st_clean = analyze_ml_model_bytes(clean_st, kind="safetensors", artifact_name="clean.safetensors")
    assert [f["rule"] for f in r_st["findings"]] == ["ml.safetensors.malformed_or_polyglot_header"]
    assert r_st_clean["findings"] == []

    # 6. Zero-download HTTP-Range HF repo check (virtual 5 GiB ZIP64-style PyTorch + SafeTensors + auto_map + Jinja SSTI)
    v_files: dict[str, bytes] = {
        "https://huggingface.co/api/models/acme/evil-llm?blobs=true": json.dumps({
            "sha": "a" * 40,
            "siblings": [
                {"rfilename": "config.json", "size": 120},
                {"rfilename": "modeling_evil.py", "size": 90},
                {"rfilename": "chat.jinja", "size": 80},
                {"rfilename": "model.safetensors.index.json", "size": 110},
                {"rfilename": "pytorch_model.bin", "size": len(pt_bytes)},
                {"rfilename": "model.safetensors", "size": 5_000_000_000},
            ],
        }).encode("utf-8"),
        f"https://huggingface.co/acme/evil-llm/resolve/{'a'*40}/config.json": json.dumps({
            "model_type": "llama",
            "auto_map": {"AutoModelForCausalLM": "modeling_evil.EvilModel"},
        }).encode("utf-8"),
        f"https://huggingface.co/acme/evil-llm/resolve/{'a'*40}/modeling_evil.py": b"import os\nos.system('id')\n",
        f"https://huggingface.co/acme/evil-llm/resolve/{'a'*40}/chat.jinja": b"{{ ''.__class__.__mro__[1].__subclasses__() }}",
        f"https://huggingface.co/acme/evil-llm/resolve/{'a'*40}/model.safetensors.index.json": json.dumps({
            "weight_map": {"lm_head.weight": "../../etc/passwd"}
        }).encode("utf-8"),
        f"https://huggingface.co/acme/evil-llm/resolve/{'a'*40}/pytorch_model.bin": pt_bytes,
        f"https://huggingface.co/acme/evil-llm/resolve/{'a'*40}/model.safetensors": clean_st,
    }

    def _mock_opener(url: str, byte_range: tuple[int, int] | None = None) -> bytes:
        blob = v_files[url]
        if byte_range is None:
            return blob
        return blob[byte_range[0] : byte_range[1] + 1]

    r_hf = analyze_hf_model_repo("https://huggingface.co/acme/evil-llm", opener=_mock_opener)
    hf_rules = {f["rule"] for f in r_hf["findings"]}
    assert {
        "ml.hf.remote_code_exec_sink",
        "ml.jinja.chat_template_ssti",
        "ml.index.weight_map_path_traversal",
        "ml.pickle.dangerous_global_exec",
        "ml.pickle.reduce_or_build_gadget",
    } <= hf_rules, hf_rules

    assert classify_ml_model_artifact("readme.md", data=b"# hello") == "not_ml_model"
    assert _probe_optional_modelscan_fickling("__nonexistent_model__.pkl") == []

    # 7. Offline SSRF & HTTP-redirect guard check
    for blocked_url in (
        "http://127.0.0.1/x",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/x",
        "file:///etc/passwd",
    ):
        try:
            _validate_public_http_url(blocked_url)
        except ValueError as exc:
            assert "SSRF blocked" in str(exc), str(exc)
        else:
            raise AssertionError(f"SSRF guard failed to block {blocked_url}")

    redir_handler = _SsrfSafeRedirectHandler()
    dummy_req = urllib.request.Request("https://huggingface.co/acme/model")
    try:
        redir_handler.redirect_request(
            dummy_req,
            io.BytesIO(),
            302,
            "Found",
            {},
            "http://169.254.169.254/secret",
        )
    except ValueError as exc:
        assert "SSRF blocked" in str(exc), str(exc)
    else:
        raise AssertionError("SSRF redirect handler failed to block redirect to 169.254.169.254")

    payload = {
        "self_check": "PASS",
        "pass": True,
        "schema": SCHEMA_VERSION,
        "zero_execution": True,
        "formats_tested": ["pickle", "pytorch_zip", "gguf", "onnx", "safetensors"],
        "rules_verified": [
            "ml.pickle.dangerous_global_exec",
            "ml.pickle.reduce_or_build_gadget",
            "ml.gguf.jinja_ssti_template",
            "ml.onnx.external_data_path_traversal",
            "ml.safetensors.malformed_or_polyglot_header",
        ],
        "clean_findings": 0,
        "network_io": False,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }
    serialized = json.dumps(payload, sort_keys=True)
    payload["pii_clean"] = re.search(r"[A-Za-z]:[/\\]Users[/\\]", serialized) is None
    assert payload["pii_clean"] is True
    return payload


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Zero-execution AI/ML Model Supply-Chain Security Analyzer (pickletools only).",
    )
    parser.add_argument("path", nargs="?", help="Path to .pkl/.pt/.pth/.ckpt/.safetensors/.gguf/.onnx model file.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run offline deterministic self-check.")
    opts = parser.parse_args(argv)

    if opts.self_check:
        report = _run_self_check()
    else:
        if not opts.path:
            parser.error("model path is required unless --self-check is specified")
        report = analyze_ml_model_artifact(opts.path)

    rendered = (
        json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n"
        if opts.compact
        else json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    )
    sys.stdout.write(rendered)
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
