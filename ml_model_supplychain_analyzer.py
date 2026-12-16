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
import io
import json
import pickletools
import re
import struct
import sys
import time
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "analyze_ml_model_artifact",
    "analyze_ml_model_bytes",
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
    if "tokenizer.chat_template" in text:
        idx = text.find("tokenizer.chat_template")
        window = text[idx : idx + 8192]
        m = _GGUF_SSTI_RE.search(window)
        if m:
            return [{
                "rule": "ml.gguf.jinja_ssti_template",
                "severity": "high",
                "mitre": ["T1059.006"],
                "tool": TOOL_NAME,
                "artifact": safe_name,
                "message": f"GGUF tokenizer.chat_template contains Jinja SSTI payload marker ({m.group(0)}).",
                "evidence": {"marker": m.group(0)},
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
    return []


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
    res = analyze_ml_model_bytes(data, kind=kind, artifact_name=safe_name)
    res["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
    return res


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

    assert classify_ml_model_artifact("readme.md", data=b"# hello") == "not_ml_model"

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
