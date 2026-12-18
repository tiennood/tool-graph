"""floss_qpdf_adapter.py -- Pure-stdlib thin JSON adapters for FLARE FLOSS and QPDF.

Discovers optional external `floss` and `qpdf` binaries via environment overrides
(`REWB_FLOSS_BIN` / `REWB_QPDF_BIN`) or `setup_tools.find_installed_binary(...)`.
When a binary is absent, runners return `{"available": False, "findings": []}` cleanly.

Zero network I/O, zero third-party deps, zero host-path PII, `authority="enrichment"`.

Standalone CLI:
    python floss_qpdf_adapter.py --self-check [--compact]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import FindingsDoc, dicts_to_findings
from typed_graph import REG, Domain

__all__ = [
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "audit_floss_strings",
    "audit_qpdf_structure",
    "find_floss_binary",
    "find_qpdf_binary",
    "main",
    "parse_floss_json",
    "parse_qpdf_json",
    "run_floss_scan",
    "run_qpdf_inspect",
]

SCHEMA_VERSION = "rewb.floss_qpdf_adapter.v1"
TOOL_NAME = "floss_qpdf_adapter"

_MAX_FLOSS_SAMPLES = 16
_MAX_QPDF_NODES = 100_000
_MAX_QPDF_DEPTH = 64

_FLOSS_SUSPICIOUS_API_RE = re.compile(
    r"\b(?:"
    r"VirtualAlloc(?:Ex)?|VirtualProtect(?:Ex)?|WriteProcessMemory|CreateRemoteThread|"
    r"NtUnmapViewOfSection|NtCreateThreadEx|QueueUserAPC|SetThreadContext|"
    r"LoadLibrary[AW]?|GetProcAddress|WinExec|ShellExecute[AW]?|CreateProcess[AW]?|"
    r"URLDownloadToFile[AW]?|InternetOpen[AW]?|InternetConnect[AW]?|HttpSendRequest[AW]?|"
    r"CryptDecrypt|RegSetValueEx[AW]?|IsDebuggerPresent|CheckRemoteDebuggerPresent"
    r")\b",
    re.IGNORECASE,
)
_FLOSS_SUSPICIOUS_CMD_RE = re.compile(
    r"(?:"
    r"powershell(?:\.exe)?|cmd(?:\.exe)?\s*/c|mshta(?:\.exe)?|wscript\.shell|"
    r"certutil(?:\.exe)?\s+-urlcache|bitsadmin|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|"
    r"schtasks(?:\.exe)?|vssadmin(?:\.exe)?|/bin/(?:sh|bash)\b|"
    r"(?:curl|wget)\s+\S+"
    r")",
    re.IGNORECASE,
)
_FLOSS_SUSPICIOUS_URL_RE = re.compile(
    r"(?:https?|ftp)://[^\s\"'<>]{4,200}",
    re.IGNORECASE,
)

_QPDF_TARGET_KEYS = frozenset({
    "/Encrypt",
    "/OpenAction",
    "/AA",
    "/JS",
    "/JavaScript",
    "/Launch",
    "/EmbeddedFile",
})
_QPDF_ACTIVE_KEYS = frozenset({"/OpenAction", "/AA", "/JS", "/JavaScript", "/Launch"})
_QPDF_AUTO_KEYS = frozenset({"/OpenAction", "/AA"})
_QPDF_EXEC_KEYS = frozenset({"/JS", "/JavaScript", "/Launch"})


def _safe_basename(raw: str | Path) -> str:
    text = str(raw or "artifact").replace("\\", "/").rstrip("/")
    return text.rsplit("/", 1)[-1] if "/" in text else (text or "artifact")


def _find_binary(env_var: str, tool_name: str) -> str | None:
    if env_var in os.environ:
        override = os.environ.get(env_var, "").strip()
        if not override:
            return None
        cand = Path(override)
        if cand.is_file():
            return str(cand)
        return shutil.which(override)
    try:
        import setup_tools  # noqa: PLC0415

        found = setup_tools.find_installed_binary(tool_name)
        if found:
            return found
    except Exception:  # noqa: BLE001
        pass
    return shutil.which(tool_name)


def find_floss_binary() -> str | None:
    """Locate `floss` via `REWB_FLOSS_BIN` or `setup_tools.find_installed_binary('floss')`."""
    return _find_binary("REWB_FLOSS_BIN", "floss")


def find_qpdf_binary() -> str | None:
    """Locate `qpdf` via `REWB_QPDF_BIN` or `setup_tools.find_installed_binary('qpdf')`."""
    return _find_binary("REWB_QPDF_BIN", "qpdf")


def _coerce_json_dict(raw_json: str | bytes | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(raw_json, Mapping):
        return dict(raw_json)
    if isinstance(raw_json, bytes):
        raw_json = raw_json.decode("utf-8", errors="replace")
    if not isinstance(raw_json, str) or not raw_json.strip():
        return {}
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def parse_floss_json(raw_json: str | bytes | Mapping[str, Any]) -> list[dict[str, Any]]:
    """Parse FLARE FLOSS `--json` output for suspicious decoded/stack/tight strings."""
    data = _coerce_json_dict(raw_json)
    if not data:
        return []
    # QPDF 12.4 wraps [schema-tag, version, objects-or-objects-tagged].
    # Unwrap the envelope so the object walker sees the same keys as qpdf JSON v1.
    schema_version = data.get("version")
    qpdf_value = data.get("qpdf", data)
    if isinstance(schema_version, int) and qpdf_value == ["json", schema_version]:
        data = {k: v for k, v in data.items() if k != "qpdf"}
        if isinstance(enc_block := data.get("encrypt"), Mapping) and "encrypted" not in enc_block and enc_block:
            data["encrypt"] = {"encrypted": True}
    elif not schema_version and isinstance(qpdf_value, list) and len(qpdf_value) > 2 and qpdf_value[:2] == ["json", 2]:
        tail = qpdf_value[2:]
        if len(tail) == 2 and all(isinstance(part, list) for part in tail):
            objects = dict(tail[0])
            objects.update(tail[1])
        elif len(tail) == 1 and isinstance(tail[0], list):
            objects = tail[0]
        else:
            objects = tail
        data = {"version": qpdf_value[1], "qpdf": [{"jsonversion": qpdf_value[1]}, objects, *tail[2:]]}

    strings_root = data.get("strings")
    source_map = strings_root if isinstance(strings_root, Mapping) else data

    buckets = ("decoded_strings", "stack_strings", "tight_strings")
    matched_samples: list[str] = []
    seen_samples: set[str] = set()
    matched_buckets: set[str] = set()
    categories: set[str] = set()
    total_matches = 0

    for bucket in buckets:
        entries = source_map.get(bucket)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if isinstance(entry, Mapping):
                val = str(entry.get("string") or "")
            elif isinstance(entry, str):
                val = entry
            else:
                continue
            val_clean = val.strip()
            if not val_clean:
                continue

            hit_cats: list[str] = []
            if _FLOSS_SUSPICIOUS_API_RE.search(val_clean):
                hit_cats.append("api")
            if _FLOSS_SUSPICIOUS_CMD_RE.search(val_clean):
                hit_cats.append("command")
            if _FLOSS_SUSPICIOUS_URL_RE.search(val_clean):
                hit_cats.append("url")
            if not hit_cats:
                continue

            total_matches += 1
            matched_buckets.add(bucket)
            categories.update(hit_cats)
            snippet = val_clean[:120]
            if snippet not in seen_samples and len(matched_samples) < _MAX_FLOSS_SAMPLES:
                seen_samples.add(snippet)
                matched_samples.append(snippet)

    if not total_matches:
        return []

    severity = "high" if ("api" in categories or "command" in categories) else "medium"
    return [{
        "rule": "binary.floss.decoded_suspicious_strings",
        "severity": severity,
        "authority": "enrichment",
        "message": (
            f"FLOSS extracted {total_matches} suspicious obfuscated string(s) "
            f"({', '.join(sorted(categories))})"
        ),
        "evidence": {
            "source_buckets": sorted(matched_buckets),
            "categories": sorted(categories),
            "matched_count": total_matches,
            "samples": matched_samples,
        },
    }]


def parse_qpdf_json(raw_json: str | bytes | Mapping[str, Any]) -> list[dict[str, Any]]:
    """Parse QPDF `--json` object graph for PDF encryption, active actions, and embedded files."""
    data = _coerce_json_dict(raw_json)
    if not data:
        return []

    hits: set[str] = set()
    enc_block = data.get("encrypt")
    if isinstance(enc_block, Mapping) and enc_block.get("encrypted") is True:
        hits.add("/Encrypt")

    stack: list[tuple[Any, int]] = [(data, 0)]
    visited = 0
    while stack and visited < _MAX_QPDF_NODES:
        node, depth = stack.pop()
        visited += 1
        if depth > _MAX_QPDF_DEPTH:
            continue
        if isinstance(node, Mapping):
            for key, val in node.items():
                kstr = str(key)
                if kstr in _QPDF_TARGET_KEYS:
                    hits.add(kstr)
                if isinstance(val, str) and val in _QPDF_TARGET_KEYS:
                    hits.add(val)
                elif isinstance(val, (Mapping, list)):
                    stack.append((val, depth + 1))
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, str) and item in _QPDF_TARGET_KEYS:
                    hits.add(item)
                elif isinstance(item, (Mapping, list)):
                    stack.append((item, depth + 1))

    if not hits:
        return []

    findings: list[dict[str, Any]] = []
    active_hits = sorted(hits & _QPDF_ACTIVE_KEYS)
    if active_hits:
        auto_exec = bool(hits & _QPDF_AUTO_KEYS) and bool(hits & _QPDF_EXEC_KEYS)
        sev = "high" if (auto_exec or "/Launch" in hits) else "medium"
        findings.append({
            "rule": "doc.pdf.qpdf_active_actions",
            "severity": sev,
            "authority": "enrichment",
            "message": f"QPDF object graph exposes active PDF action(s): {', '.join(active_hits)}",
            "evidence": {"tokens": active_hits, "auto_exec": auto_exec},
        })

    if "/EmbeddedFile" in hits:
        findings.append({
            "rule": "doc.pdf.qpdf_embedded_file",
            "severity": "medium",
            "authority": "enrichment",
            "message": "QPDF object graph contains /EmbeddedFile stream(s)",
            "evidence": {"tokens": ["/EmbeddedFile"]},
        })

    if "/Encrypt" in hits:
        findings.append({
            "rule": "doc.pdf.qpdf_encrypted",
            "severity": "low",
            "authority": "enrichment",
            "message": "QPDF object graph indicates PDF encryption (/Encrypt)",
            "evidence": {"tokens": ["/Encrypt"]},
        })

    return findings


def run_floss_scan(path: str | Path, timeout_s: float = 15.0) -> dict[str, Any]:
    """Run FLARE FLOSS (`--json`) on `path`; gracefully returns available=False when absent."""
    started = time.perf_counter()
    safe_name = _safe_basename(path)
    floss_bin = find_floss_binary()
    if not floss_bin:
        return {
            "schema": SCHEMA_VERSION,
            "tool": "floss",
            "artifact": safe_name,
            "available": False,
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    target = Path(path)
    if not target.is_file():
        return {
            "schema": SCHEMA_VERSION,
            "tool": "floss",
            "artifact": safe_name,
            "available": True,
            "ok": False,
            "error": "file_not_found",
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    try:
        proc = subprocess.run(
            [floss_bin, "--json", str(target)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "schema": SCHEMA_VERSION,
            "tool": "floss",
            "artifact": safe_name,
            "available": True,
            "ok": False,
            "error": "timeout",
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }
    except OSError:
        return {
            "schema": SCHEMA_VERSION,
            "tool": "floss",
            "artifact": safe_name,
            "available": False,
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    stdout = (proc.stdout or "").strip()
    findings = parse_floss_json(stdout) if stdout.startswith("{") else []
    return {
        "schema": SCHEMA_VERSION,
        "tool": "floss",
        "artifact": safe_name,
        "available": True,
        "ok": proc.returncode == 0 or bool(findings),
        "returncode": proc.returncode,
        "findings": findings,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def run_qpdf_inspect(path: str | Path, timeout_s: float = 10.0) -> dict[str, Any]:
    """Run QPDF (`--json`) on `path`; gracefully returns available=False when absent."""
    started = time.perf_counter()
    safe_name = _safe_basename(path)
    qpdf_bin = find_qpdf_binary()
    if not qpdf_bin:
        return {
            "schema": SCHEMA_VERSION,
            "tool": "qpdf",
            "artifact": safe_name,
            "available": False,
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    target = Path(path)
    if not target.is_file():
        return {
            "schema": SCHEMA_VERSION,
            "tool": "qpdf",
            "artifact": safe_name,
            "available": True,
            "ok": False,
            "error": "file_not_found",
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    try:
        proc = subprocess.run(
            [qpdf_bin, "--json", str(target)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "schema": SCHEMA_VERSION,
            "tool": "qpdf",
            "artifact": safe_name,
            "available": True,
            "ok": False,
            "error": "timeout",
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }
    except OSError:
        return {
            "schema": SCHEMA_VERSION,
            "tool": "qpdf",
            "artifact": safe_name,
            "available": False,
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    stdout = (proc.stdout or "").strip()
    try:
        payload = json.loads(stdout) if stdout.startswith("{") else None
    except json.JSONDecodeError:
        payload = None
    findings = parse_qpdf_json(payload) if isinstance(payload, dict) else []
    valid_graph = isinstance(payload, dict) and (
        ("jsonversion" in payload and "encrypt" in payload)
        or ("version" in payload and isinstance(payload.get("qpdf"), list))
    )
    # QPDF 0 = success, 3 = warnings with the complete JSON object graph.
    return {
        "schema": SCHEMA_VERSION,
        "tool": "qpdf",
        "artifact": safe_name,
        "available": True,
        "ok": proc.returncode in (0, 3) and valid_graph,
        "returncode": proc.returncode,
        "findings": findings,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


@REG.tool
def audit_floss_strings(
    f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:floss")]:
    """Enrichment audit extracting decoded/stack/tight suspicious strings via FLARE FLOSS."""
    report = run_floss_scan(str(f))
    return FindingsDoc(
        findings=dicts_to_findings(report.get("findings") or (), source_tool="floss"),
        authority="enrichment",
    )


@REG.tool
def audit_qpdf_structure(
    f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:qpdf")]:
    """Enrichment audit inspecting PDF object graph for encryption, active actions, and embedded files via QPDF."""
    report = run_qpdf_inspect(str(f))
    return FindingsDoc(
        findings=dicts_to_findings(report.get("findings") or (), source_tool="qpdf"),
        authority="enrichment",
    )


tools_re.TOOL_P90["audit_floss_strings"] = None
tools_re.TOOL_P90["audit_qpdf_structure"] = None


def _run_self_check() -> dict[str, Any]:
    started = time.perf_counter()

    # 1. Synthetic FLOSS JSON with decoded/stack/tight suspicious strings vs clean JSON
    floss_mal = json.dumps({
        "strings": {
            "decoded_strings": [
                {"string": "VirtualAllocEx", "address": 4198400},
                {"string": "https://c2.example.invalid/stage2.bin", "address": 4198432},
            ],
            "stack_strings": [
                {"string": "powershell.exe -nop -w hidden", "function": 4198500},
            ],
            "tight_strings": [
                {"string": "WriteProcessMemory", "function": 4198600},
            ],
            "static_strings": [
                {"string": "This program cannot be run in DOS mode.", "offset": 78},
            ],
        },
    })
    floss_hits = parse_floss_json(floss_mal)
    floss_clean = parse_floss_json(json.dumps({"strings": {"decoded_strings": [{"string": "hello world"}]}}))
    assert len(floss_hits) == 1, floss_hits
    assert floss_hits[0]["rule"] == "binary.floss.decoded_suspicious_strings"
    assert floss_hits[0]["authority"] == "enrichment"
    assert floss_hits[0]["severity"] == "high"
    assert floss_hits[0]["evidence"]["matched_count"] == 4
    assert floss_clean == []

    # 2. Synthetic QPDF --json with /Encrypt, /OpenAction, /AA, /JS, /JavaScript, /Launch, /EmbeddedFile
    qpdf_mal = json.dumps({
        "version": 2,
        "encrypt": {"encrypted": True},
        "qpdf": [
            {"jsonversion": 2},
            {
                "trailer": {"value": {"/Encrypt": "5 0 R", "/Root": "1 0 R"}},
                "obj:1 0 R": {"value": {"/Type": "/Catalog", "/OpenAction": "2 0 R", "/AA": {"/O": "3 0 R"}}},
                "obj:2 0 R": {"value": {"/S": "/JavaScript", "/JS": "app.alert(1)"}},
                "obj:3 0 R": {"value": {"/S": "/Launch", "/F": "cmd.exe"}},
                "obj:4 0 R": {"value": {"/Type": "/EmbeddedFile", "/Length": 12}},
            },
        ],
    })
    qpdf_hits = parse_qpdf_json(qpdf_mal)
    qpdf_rules = {f["rule"] for f in qpdf_hits}
    qpdf_clean = parse_qpdf_json(json.dumps({
        "version": 2,
        "qpdf": [{"jsonversion": 2}, {"obj:1 0 R": {"value": {"/Type": "/Catalog"}}}],
    }))
    assert qpdf_rules == {
        "doc.pdf.qpdf_active_actions",
        "doc.pdf.qpdf_embedded_file",
        "doc.pdf.qpdf_encrypted",
    }, qpdf_rules
    assert all(f["authority"] == "enrichment" for f in qpdf_hits)
    assert qpdf_clean == []

    # 3. Graceful missing-binary fallback (offline, deterministic)
    prev_floss = os.environ.get("REWB_FLOSS_BIN")
    prev_qpdf = os.environ.get("REWB_QPDF_BIN")
    try:
        os.environ["REWB_FLOSS_BIN"] = ""
        os.environ["REWB_QPDF_BIN"] = ""
        miss_floss = run_floss_scan("sample.exe")
        miss_qpdf = run_qpdf_inspect("sample.pdf")
    finally:
        if prev_floss is None:
            os.environ.pop("REWB_FLOSS_BIN", None)
        else:
            os.environ["REWB_FLOSS_BIN"] = prev_floss
        if prev_qpdf is None:
            os.environ.pop("REWB_QPDF_BIN", None)
        else:
            os.environ["REWB_QPDF_BIN"] = prev_qpdf

    assert miss_floss["available"] is False and miss_floss["findings"] == []
    assert miss_qpdf["available"] is False and miss_qpdf["findings"] == []

    # 4. REG registration & TOOL_P90 contract
    assert "audit_floss_strings" in REG.nodes
    assert "audit_qpdf_structure" in REG.nodes
    assert tools_re.TOOL_P90.get("audit_floss_strings") is None
    assert tools_re.TOOL_P90.get("audit_qpdf_structure") is None

    payload: dict[str, Any] = {
        "self_check": "PASS",
        "pass": True,
        "schema": SCHEMA_VERSION,
        "floss_rules": [f["rule"] for f in floss_hits],
        "qpdf_rules": sorted(qpdf_rules),
        "missing_binary_fallback_ok": True,
        "reg_nodes": ["audit_floss_strings", "audit_qpdf_structure"],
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
        description="Pure-stdlib thin JSON adapters for FLARE FLOSS and QPDF.",
    )
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run offline deterministic self-check.")
    opts = parser.parse_args(argv)

    if not opts.self_check:
        parser.error("--self-check is required for standalone invocation")

    report = _run_self_check()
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
