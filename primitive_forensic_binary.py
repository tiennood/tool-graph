"""primitive_forensic_binary.py -- Primitive 4: Pure-stdlib forensic binary analyzer.

Classifies and analyzes forensic binary containers strictly via Python stdlib
(`sqlite3` + `struct`, zero external dependencies, zero network I/O):
  - SQLite 3 databases (`SQLite format 3\\x00`):
      `forensic.sqlite.credential_or_c2_table` (`high`, MITRE `T1555`)
  - Windows Registry hives (`regf`):
      `forensic.reg.run_key_or_ifeo_persistence` (`high`, MITRE `T1547.001`, `T1546.012`)
  - Windows Minidumps (`MDMP`):
      `forensic.dmp.lsass_or_credential_dump` (`high`, MITRE `T1003.001`)

Zero hand-tuned weights, basename-only evidence (0 PII), immediate handle close.

Standalone CLI:
    python primitive_forensic_binary.py [<path>] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import struct
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Any, Literal

import tools_re
from models import Finding, FindingsDoc, strip_host_path
from typed_graph import REG, Domain

__all__ = [
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "analyze_forensic_binary",
    "audit_forensic_binary_primitive",
    "classify_forensic_binary",
    "main",
]

SCHEMA_VERSION = "rewb.primitive_forensic.v1"
TOOL_NAME = "primitive_forensic_binary"

_SQLITE_MAGIC = b"SQLite format 3\x00"
_REGF_MAGIC = b"regf"
_MDMP_MAGIC = b"MDMP"

_MAX_FORENSIC_SCAN_BYTES = 16 * 1024 * 1024
_MAX_SQLITE_TABLES = 128
_MAX_SQLITE_TABLES_SCAN = 16
_MAX_SQLITE_ROWS_PER_TABLE = 32
_MAX_CELL_CHARS = 512
_MAX_EVIDENCE_SAMPLES = 8

_SQLITE_SUSPICIOUS_TABLES = frozenset({
    "logins",
    "cookies",
    "c2_config",
    "credentials",
    "creds",
    "passwords",
    "tokens",
    "web_data",
    "moz_logins",
    "moz_cookies",
    "beacon_config",
    "implant_config",
})

_SQLITE_SUSPICIOUS_CELL_TOKENS = (
    "http://",
    "https://",
    "discord.com/api/webhooks",
    "powershell",
    "cmd.exe",
    "bash -c",
    "/bin/sh -c",
    "curl ",
    "wget ",
    "invoke-expression",
    "iex(",
)


def _dual_encode_patterns(items: Sequence[tuple[str, str]]) -> tuple[tuple[str, bytes, bytes], ...]:
    out: list[tuple[str, bytes, bytes]] = []
    for label, text in items:
        low = text.lower()
        out.append((label, low.encode("ascii"), low.encode("utf-16le")))
    return tuple(out)


_REGF_PERSISTENCE_PATTERNS = _dual_encode_patterns((
    ("CurrentVersion\\Run", "currentversion\\run"),
    ("Image File Execution Options", "image file execution options"),
    ("AppInit_DLLs", "appinit_dlls"),
    ("CurrentVersion\\RunOnce", "currentversion\\runonce"),
))

_MDMP_CRED_PATTERNS = _dual_encode_patterns((
    ("lsass.exe", "lsass.exe"),
    ("wdigest", "wdigest"),
    ("sekurlsa", "sekurlsa"),
    ("mimikatz", "mimikatz"),
    ("lsasrv.dll", "lsasrv.dll"),
))


def classify_forensic_binary(
    path: str | os.PathLike[str] | None = None,
    *,
    header: bytes | None = None,
) -> str:
    """Classify a forensic binary by magic bytes: sqlite_db | registry_hive | minidump | not_forensic."""
    buf = header
    if buf is None:
        if path is None:
            return "not_forensic"
        p = Path(path)
        if not p.is_file():
            return "not_forensic"
        try:
            with p.open("rb") as fp:
                buf = fp.read(16)
        except OSError:
            return "not_forensic"

    if buf.startswith(_SQLITE_MAGIC):
        return "sqlite_db"
    if buf.startswith(_REGF_MAGIC):
        return "registry_hive"
    if buf.startswith(_MDMP_MAGIC):
        return "minidump"
    return "not_forensic"


def _analyze_sqlite(path: Path) -> dict[str, Any]:
    """Read-only bounded inspection of SQLite tables and cell values."""
    tables: list[str] = []
    matched_tables: list[str] = []
    suspicious_cells: list[dict[str, Any]] = []

    uri = f"{path.resolve().as_uri()}?mode=ro"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(uri, uri=True)
        cur = conn.cursor()
        rows = cur.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' LIMIT ?",
            (_MAX_SQLITE_TABLES,),
        ).fetchall()
        tables = [str(r[0]) for r in rows if r and r[0]]
        for tname in tables:
            if tname.lower() in _SQLITE_SUSPICIOUS_TABLES:
                matched_tables.append(tname)

        for tname in tables[:_MAX_SQLITE_TABLES_SCAN]:
            if len(suspicious_cells) >= _MAX_EVIDENCE_SAMPLES:
                break
            escaped = tname.replace('"', '""')
            try:
                sample_rows = cur.execute(
                    f'SELECT * FROM "{escaped}" LIMIT ?',  # noqa: S608
                    (_MAX_SQLITE_ROWS_PER_TABLE,),
                ).fetchall()
            except sqlite3.Error:
                continue
            for row in sample_rows:
                if len(suspicious_cells) >= _MAX_EVIDENCE_SAMPLES:
                    break
                for cell in row:
                    if isinstance(cell, bytes):
                        text = cell[:_MAX_CELL_CHARS].decode("ascii", errors="ignore")
                    elif isinstance(cell, str):
                        text = cell[:_MAX_CELL_CHARS]
                    else:
                        continue
                    low = text.lower()
                    hit_toks = [tok for tok in _SQLITE_SUSPICIOUS_CELL_TOKENS if tok in low]
                    if hit_toks:
                        suspicious_cells.append({
                            "table": tname,
                            "tokens": hit_toks,
                            "preview": text[:96],
                        })
                        break
    except sqlite3.Error as exc:
        return {
            "ok": False,
            "error": f"sqlite_error:{type(exc).__name__}",
            "metadata": {"table_count": 0, "tables": []},
            "findings": [],
        }
    finally:
        if conn is not None:
            conn.close()

    findings: list[dict[str, Any]] = []
    if matched_tables or suspicious_cells:
        msg = f"SQLite database `{path.name}` contains credential/C2 tables or suspicious entries"
        findings.append({
            "rule": "forensic.sqlite.credential_or_c2_table",
            "severity": "high",
            "mitre": ["T1555"],
            "title": msg,
            "message": msg,
            "evidence": {
                "artifact": path.name,
                "matched_tables": matched_tables[:_MAX_EVIDENCE_SAMPLES],
                "suspicious_cells": suspicious_cells[:_MAX_EVIDENCE_SAMPLES],
            },
            "tool": TOOL_NAME,
        })

    return {
        "ok": True,
        "metadata": {
            "table_count": len(tables),
            "tables": tables[:32],
            "matched_tables": matched_tables,
            "suspicious_cell_count": len(suspicious_cells),
        },
        "findings": findings,
    }


def _scan_dual_encoding(
    buf: bytes,
    patterns: tuple[tuple[str, bytes, bytes], ...],
) -> list[str]:
    """Scan bounded binary buffer for ASCII or UTF-16LE case-insensitive markers."""
    low = buf.lower()
    matched: list[str] = []
    for label, ascii_pat, utf16_pat in patterns:
        if ascii_pat in low or utf16_pat in low:
            matched.append(label)
    return matched


def _extract_regf_nk_keys(buf: bytes) -> set[str]:
    """Extract lowercase key names from Windows `regf` `nk` (key-node) cells."""
    keys: set[str] = set()
    pos = 4096
    limit = len(buf) - 78
    while pos < limit:
        idx = buf.find(b"nk", pos, limit)
        if idx == -1:
            break
        flags = struct.unpack_from("<H", buf, idx + 2)[0]
        name_len = struct.unpack_from("<H", buf, idx + 72)[0]
        if 1 <= name_len <= 128 and idx + 76 + name_len <= len(buf):
            raw_name = buf[idx + 76 : idx + 76 + name_len]
            if flags & 0x0020:  # KEY_COMP_NAME (ASCII)
                if all(32 <= b < 127 for b in raw_name):
                    keys.add(raw_name.decode("ascii").lower())
            elif name_len % 2 == 0:
                try:
                    decoded = raw_name.decode("utf-16le")
                    if decoded.isprintable():
                        keys.add(decoded.lower())
                except UnicodeDecodeError:
                    pass
        pos = idx + 2
    return keys


def _analyze_registry_hive(path: Path) -> dict[str, Any]:
    """Bounded inspection of Windows `regf` Registry hive for persistence keys."""
    try:
        with path.open("rb") as fp:
            buf = fp.read(_MAX_FORENSIC_SCAN_BYTES)
    except OSError as exc:
        return {
            "ok": False,
            "error": f"io_error:{type(exc).__name__}",
            "metadata": {},
            "findings": [],
        }

    if len(buf) < 48 or not buf.startswith(_REGF_MAGIC):
        return {
            "ok": False,
            "error": "invalid_regf_header",
            "metadata": {"bytes_scanned": len(buf)},
            "findings": [],
        }

    seq1, seq2 = struct.unpack_from("<II", buf, 4)
    root_cell_off, hive_bins_size = struct.unpack_from("<II", buf, 36)
    matched_keys = _scan_dual_encoding(buf, _REGF_PERSISTENCE_PATTERNS)
    nk_keys = _extract_regf_nk_keys(buf)
    if "currentversion" in nk_keys:
        if "run" in nk_keys and "CurrentVersion\\Run" not in matched_keys:
            matched_keys.append("CurrentVersion\\Run")
        if "runonce" in nk_keys and "CurrentVersion\\RunOnce" not in matched_keys:
            matched_keys.append("CurrentVersion\\RunOnce")
    if "image file execution options" in nk_keys and "Image File Execution Options" not in matched_keys:
        matched_keys.append("Image File Execution Options")

    findings: list[dict[str, Any]] = []
    if matched_keys:
        msg = f"Registry hive `{path.name}` references Run/IFEO/AppInit persistence key(s)"
        findings.append({
            "rule": "forensic.reg.run_key_or_ifeo_persistence",
            "severity": "high",
            "mitre": ["T1547.001", "T1546.012"],
            "title": msg,
            "message": msg,
            "evidence": {
                "artifact": path.name,
                "matched_keys": matched_keys[:_MAX_EVIDENCE_SAMPLES],
                "hive_bins_size": hive_bins_size,
            },
            "tool": TOOL_NAME,
        })

    return {
        "ok": True,
        "metadata": {
            "bytes_scanned": len(buf),
            "seq_primary": seq1,
            "seq_secondary": seq2,
            "root_cell_offset": root_cell_off,
            "hive_bins_size": hive_bins_size,
            "matched_keys": matched_keys,
        },
        "findings": findings,
    }


def _analyze_minidump(path: Path) -> dict[str, Any]:
    """Bounded inspection of Windows `MDMP` minidump for LSASS/credential dump indicators."""
    try:
        with path.open("rb") as fp:
            buf = fp.read(_MAX_FORENSIC_SCAN_BYTES)
    except OSError as exc:
        return {
            "ok": False,
            "error": f"io_error:{type(exc).__name__}",
            "metadata": {},
            "findings": [],
        }

    if len(buf) < 32 or not buf.startswith(_MDMP_MAGIC):
        return {
            "ok": False,
            "error": "invalid_mdmp_header",
            "metadata": {"bytes_scanned": len(buf)},
            "findings": [],
        }

    version, num_streams, stream_dir_rva, _checksum, timestamp = struct.unpack_from("<IIIII", buf, 4)
    matched_indicators = _scan_dual_encoding(buf, _MDMP_CRED_PATTERNS)

    findings: list[dict[str, Any]] = []
    if matched_indicators:
        msg = f"Minidump `{path.name}` contains LSASS or credential-dump indicators"
        findings.append({
            "rule": "forensic.dmp.lsass_or_credential_dump",
            "severity": "high",
            "mitre": ["T1003.001"],
            "title": msg,
            "message": msg,
            "evidence": {
                "artifact": path.name,
                "matched_indicators": matched_indicators[:_MAX_EVIDENCE_SAMPLES],
                "num_streams": num_streams,
            },
            "tool": TOOL_NAME,
        })

    return {
        "ok": True,
        "metadata": {
            "bytes_scanned": len(buf),
            "version": version,
            "num_streams": num_streams,
            "stream_dir_rva": stream_dir_rva,
            "timestamp": timestamp,
            "matched_indicators": matched_indicators,
        },
        "findings": findings,
    }


def analyze_forensic_binary(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Classify and analyze a forensic binary (SQLite DB, Registry hive, or Minidump)."""
    p = Path(path)
    if not p.is_file():
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": p.name,
            "forensic_kind": "not_forensic",
            "ok": False,
            "error": "file_not_found",
            "metadata": {},
            "findings": [],
        }

    kind = classify_forensic_binary(p)
    if kind == "sqlite_db":
        res = _analyze_sqlite(p)
    elif kind == "registry_hive":
        res = _analyze_registry_hive(p)
    elif kind == "minidump":
        res = _analyze_minidump(p)
    else:
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": p.name,
            "forensic_kind": "not_forensic",
            "ok": True,
            "metadata": {"size_bytes": p.stat().st_size},
            "findings": [],
        }

    out: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "artifact": p.name,
        "forensic_kind": kind,
        "ok": bool(res.get("ok")),
        "metadata": res.get("metadata", {}),
        "findings": res.get("findings", []),
    }
    if "error" in res:
        out["error"] = res["error"]
    return out


_SEV_NORM: dict[str, Literal["info", "low", "medium", "high"]] = {
    "critical": "high",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}
_HOST_LEAK_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])[A-Za-z]:[/\\][^\s'\"<>|]*|(?<![A-Za-z0-9_.:])/(?:home|Users)/[^\s'\"<>|]*)",
    re.IGNORECASE,
)


def _clean_ev(val: Any) -> Any:
    if isinstance(val, str):
        return _HOST_LEAK_RE.sub(lambda m: strip_host_path(m.group(0)), val)
    if isinstance(val, dict):
        return {str(k): _clean_ev(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_clean_ev(v) for v in val]
    return val


def _to_findings(raw_findings: Sequence[dict[str, Any]]) -> list[Finding]:
    out: list[Finding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        rule = str(item.get("rule") or "unknown").strip() or "unknown"
        sev = _SEV_NORM.get(str(item.get("severity") or "info").strip().lower(), "info")
        raw_msg = str(item.get("message") or item.get("title") or rule).strip() or rule
        msg = _HOST_LEAK_RE.sub(lambda m: strip_host_path(m.group(0)), raw_msg) or rule
        raw_ev = item.get("evidence")
        ev: dict[str, Any] = _clean_ev(raw_ev) if isinstance(raw_ev, dict) else {}
        if "mitre" in item and "mitre" not in ev:
            ev["mitre"] = _clean_ev(item["mitre"])
        if "artifact" in item and "artifact" not in ev:
            ev["artifact"] = strip_host_path(str(item["artifact"]))
        elif "artifact" in ev and isinstance(ev["artifact"], str):
            ev["artifact"] = strip_host_path(ev["artifact"])
        out.append(Finding(rule=rule, severity=sev, message=msg, evidence=ev))
    return out


@REG.tool
def audit_forensic_binary_primitive(
    f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:forensic_primitive")]:
    """Classify and analyze forensic binary containers (SQLite DB, Windows Registry hive, Minidump)."""
    rep = analyze_forensic_binary(str(f))
    return FindingsDoc(findings=_to_findings(rep.get("findings") or []), authority="enrichment")


tools_re.TOOL_P90["audit_forensic_binary_primitive"] = None


def _run_self_check() -> dict[str, Any]:
    """Offline self-check covering SQLite (suspicious + clean), regf hive, MDMP, and non-forensic."""
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)

        # 1. Suspicious SQLite DB
        bad_db = base / "stolen_profile.sqlite"
        conn = sqlite3.connect(bad_db)
        try:
            conn.execute("PRAGMA synchronous = OFF")
            conn.execute("PRAGMA journal_mode = MEMORY")
            conn.execute("CREATE TABLE logins (origin TEXT, username TEXT)")
            conn.execute("CREATE TABLE c2_config (endpoint TEXT)")
            conn.execute("INSERT INTO c2_config VALUES ('https://c2.invalid/beacon')")
            conn.commit()
        finally:
            conn.close()
        sqlite_bad = analyze_forensic_binary(bad_db)

        # 2. Clean SQLite DB (0 FP)
        clean_db = base / "catalog.sqlite"
        conn2 = sqlite3.connect(clean_db)
        try:
            conn2.execute("PRAGMA synchronous = OFF")
            conn2.execute("PRAGMA journal_mode = MEMORY")
            conn2.execute("CREATE TABLE items (id INTEGER, label TEXT)")
            conn2.execute("INSERT INTO items VALUES (1, 'notebook')")
            conn2.commit()
        finally:
            conn2.close()
        sqlite_clean = analyze_forensic_binary(clean_db)

        # 3. Synthetic regf Registry hive
        reg_path = base / "NTUSER.DAT"
        reg_hdr = _REGF_MAGIC + struct.pack("<II", 1, 1) + (b"\x00" * 24) + struct.pack("<II", 0x20, 0x1000) + (b"\x00" * 4)
        reg_payload = (
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run".encode("utf-16le")
            + b"\x00\x00"
            + b"Image File Execution Options\x00"
        )
        reg_path.write_bytes(reg_hdr + reg_payload)
        reg_res = analyze_forensic_binary(reg_path)

        # 4. Synthetic MDMP minidump
        dmp_path = base / "proc.dmp"
        dmp_hdr = _MDMP_MAGIC + struct.pack("<IIIII", 0xA793, 2, 32, 0, 1700000000) + (b"\x00" * 8)
        dmp_payload = "C:\\Windows\\System32\\lsass.exe".encode("utf-16le") + b"\x00\x00sekurlsa\x00"
        dmp_path.write_bytes(dmp_hdr + dmp_payload)
        dmp_res = analyze_forensic_binary(dmp_path)

        # 5. Non-forensic file
        plain_path = base / "notes.txt"
        plain_path.write_bytes(b"ordinary plain text artifact")
        plain_res = analyze_forensic_binary(plain_path)

    sqlite_bad_rules = [f["rule"] for f in sqlite_bad["findings"]]
    sqlite_clean_rules = [f["rule"] for f in sqlite_clean["findings"]]
    reg_rules = [f["rule"] for f in reg_res["findings"]]
    dmp_rules = [f["rule"] for f in dmp_res["findings"]]

    ok = (
        sqlite_bad["forensic_kind"] == "sqlite_db"
        and sqlite_bad_rules == ["forensic.sqlite.credential_or_c2_table"]
        and sqlite_clean["forensic_kind"] == "sqlite_db"
        and sqlite_clean_rules == []
        and reg_res["forensic_kind"] == "registry_hive"
        and reg_rules == ["forensic.reg.run_key_or_ifeo_persistence"]
        and dmp_res["forensic_kind"] == "minidump"
        and dmp_rules == ["forensic.dmp.lsass_or_credential_dump"]
        and plain_res["forensic_kind"] == "not_forensic"
        and plain_res["findings"] == []
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "pass": ok,
        "sqlite_bad_rules": sqlite_bad_rules,
        "sqlite_clean_rules": sqlite_clean_rules,
        "reg_rules": reg_rules,
        "dmp_rules": dmp_rules,
        "plain_kind": plain_res["forensic_kind"],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Primitive 4: Pure-stdlib forensic binary analyzer (SQLite, Registry hive, Minidump).",
    )
    parser.add_argument("path", nargs="?", help="Path to target binary file")
    parser.add_argument("--compact", action="store_true", help="Emit single-line JSON")
    parser.add_argument("--self-check", action="store_true", help="Run built-in offline self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _run_self_check()
        print(json.dumps(report, indent=None if args.compact else 2, sort_keys=True))
        return 0 if report["pass"] else 1

    if not args.path:
        parser.error("path is required unless --self-check is specified")

    report = analyze_forensic_binary(args.path)
    print(json.dumps(report, indent=None if args.compact else 2, sort_keys=True))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
