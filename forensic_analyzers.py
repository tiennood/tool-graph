"""forensic_analyzers.py -- Sub-2ms Windows Minidump, SQLite, and zero-copy mmap PCAP/PCAPNG analyzers.

Provides three format-authoritative forensic @REG.tool nodes:
  1. audit_minidump(ArtifactPath@memdump) -> FindingsDoc@findings:memdump
     Uses installed `minidump` (lazy-imported) with strict handle cleanup to detect
     LSASS credential dumps, RWX memory regions, suspicious module staging paths,
     and crash exception context.
  2. audit_sqlite_db(ArtifactPath@sqlite) -> FindingsDoc@findings:sqlite
     Uses C `sqlite3` in read-only immutable URI mode (`?mode=ro&immutable=1`, never
     creating WAL/SHM sidecar files) to audit freelist pages, triggers, virtual tables,
     credential/browser tables, and bounded row IOC payloads.
  3. audit_pcap_capture(ArtifactPath@pcap) -> FindingsDoc@findings:pcap
     Zero-copy `mmap` + `struct.unpack_from` parser supporting classic PCAP (LE/BE,
     usec/nsec) and PCAPNG (`0x0A0D0D0A`) for DNS queries/tunneling, HTTP cleartext
     requests/credentials, TLS ClientHello SNI, suspicious ports, and payload carving.
"""
import importlib
import mmap
import os
import re
import sqlite3
import struct
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

# Register fast content-first magic prefixes (<= 8 bytes to match planner_runtime.guard_check).
tools_re.MAGIC.setdefault("memdump", (b"MDMP",))
tools_re.MAGIC.setdefault("sqlite", (b"SQLite f",))
tools_re.MAGIC.setdefault(
    "pcap",
    (
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
        b"\x0a\x0d\x0d\x0a",
    ),
)

# --------------------------------------------------------------------------- #
# 1. Windows Minidump (MDMP) forensic analyzer
# --------------------------------------------------------------------------- #

_MDMP_MAGIC = b"MDMP"
_MINIDUMP_LOCK = threading.Lock()
_MINIDUMP_CLS: Any = None
_MINIDUMP_PROBED = False

_PAGE_EXECUTE_READWRITE = 0x40
_PAGE_EXECUTE_WRITECOPY = 0x80
_RWX_MASKS = _PAGE_EXECUTE_READWRITE | _PAGE_EXECUTE_WRITECOPY

_LSASS_AUTH_DLLS = frozenset({
    "lsasrv.dll",
    "wdigest.dll",
    "kerberos.dll",
    "msv1_0.dll",
    "tspkg.dll",
    "dpapisrv.dll",
    "samsrv.dll",
})
_SUSPICIOUS_MOD_PATHS = (
    "\\temp\\",
    "\\appdata\\local\\temp\\",
    "\\users\\public\\",
    "\\programdata\\",
    "\\downloads\\",
    "/tmp/",
)
_MDMP_HDR = struct.Struct("<4sIIIIIQ")
_MDMP_DIR = struct.Struct("<III")


def _get_minidump_cls() -> Any:
    global _MINIDUMP_CLS, _MINIDUMP_PROBED
    if _MINIDUMP_PROBED:
        return _MINIDUMP_CLS
    with _MINIDUMP_LOCK:
        if not _MINIDUMP_PROBED:
            try:
                mod = importlib.import_module("minidump.minidumpfile")
                _MINIDUMP_CLS = getattr(mod, "MinidumpFile", None)
            except ImportError:
                _MINIDUMP_CLS = None
            _MINIDUMP_PROBED = True
    return _MINIDUMP_CLS


def _prot_int(val: Any) -> int:
    if val is None:
        return 0
    if isinstance(val, int):
        return val
    return int(getattr(val, "value", 0) or 0)


def _audit_minidump_fallback(path: Path) -> FindingsDoc:
    """Minimal pure-stdlib MDMP header & directory bounds check when `minidump` is absent."""
    with path.open("rb") as fh:
        head = fh.read(32)
        if len(head) < 32 or head[:4] != _MDMP_MAGIC:
            raise RuntimeError(f"audit_minidump: {path.name} is not a valid MDMP minidump")
        _sig, _ver, num_streams, dir_rva, _chk, _ts, _flags = _MDMP_HDR.unpack(head)
        file_size = path.stat().st_size
        if num_streams > 4096 or dir_rva + num_streams * 12 > file_size:
            raise RuntimeError(f"audit_minidump: stream directory out of bounds in {path.name}")
        fh.seek(dir_rva)
        stream_types: list[int] = []
        for _ in range(num_streams):
            raw = fh.read(12)
            if len(raw) < 12:
                break
            stype, _dsize, _rva = _MDMP_DIR.unpack(raw)
            stream_types.append(stype)
    findings: list[Finding] = []
    if 6 in stream_types:  # ExceptionStream
        findings.append(Finding(
            rule="memdump.exception",
            severity="info",
            message="minidump contains an ExceptionStream record",
            evidence={"stream_count": len(stream_types)},
        ))
    return FindingsDoc(findings=findings, authority="format")


@REG.tool
def audit_minidump(
    f: Annotated[tools_re.ArtifactPath, Domain("memdump")],
) -> Annotated[FindingsDoc, Domain("findings:memdump")]:
    """Format-authoritative Windows Minidump (MDMP) forensic audit."""
    path = Path(str(f))
    if not path.is_file():
        raise RuntimeError(f"audit_minidump: file not found: {path}")
    size = path.stat().st_size
    if size < 32:
        raise RuntimeError(f"audit_minidump: {path.name} too small ({size}B < 32B)")
    with path.open("rb") as fh:
        if fh.read(4) != _MDMP_MAGIC:
            raise RuntimeError(f"audit_minidump: {path.name} missing MDMP magic")

    md_cls = _get_minidump_cls()
    if md_cls is None:
        return _audit_minidump_fallback(path)

    with path.open("rb") as fh:
        try:
            mf = md_cls.parse_buff(fh)
        except Exception as exc:
            raise RuntimeError(f"audit_minidump: failed to parse {path.name}: {exc}") from exc

    findings: list[Finding] = []
    mod_names_low: set[str] = set()
    suspicious_mods: list[str] = []

    modules_stream = getattr(mf, "modules", None)
    if modules_stream is not None:
        for mod in getattr(modules_stream, "modules", None) or ():
            raw_name = str(getattr(mod, "name", "") or "")
            if not raw_name:
                continue
            low = raw_name.lower()
            base = low.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
            mod_names_low.add(base)
            if any(tok in low for tok in _SUSPICIOUS_MOD_PATHS):
                suspicious_mods.append(raw_name)

    auth_hits = sorted(_LSASS_AUTH_DLLS & mod_names_low)
    if "lsass.exe" in mod_names_low or ("lsasrv.dll" in mod_names_low and len(auth_hits) >= 2):
        findings.append(Finding(
            rule="memdump.lsass_target",
            severity="high",
            message="minidump targets LSASS / Windows credential authority process",
            evidence={
                "lsass_exe": "lsass.exe" in mod_names_low,
                "auth_modules": auth_hits,
            },
        ))

    if suspicious_mods:
        findings.append(Finding(
            rule="memdump.suspicious_module_path",
            severity="medium",
            message=f"{len(suspicious_mods)} module(s) loaded from user-writable/temp staging path",
            evidence={"count": len(suspicious_mods), "sample": sorted(set(suspicious_mods))[:10]},
        ))

    rwx_bases: list[str] = []
    rwx_bytes = 0
    mem_info = getattr(mf, "memory_info", None)
    if mem_info is not None:
        for info in getattr(mem_info, "infos", None) or ():
            prot = _prot_int(getattr(info, "Protect", None))
            alloc_prot = _prot_int(getattr(info, "AllocationProtect", None))
            if (prot & _RWX_MASKS) or (alloc_prot & _RWX_MASKS):
                rwx_bases.append(hex(int(getattr(info, "BaseAddress", 0) or 0)))
                rwx_bytes += int(getattr(info, "RegionSize", 0) or 0)
    if rwx_bases:
        findings.append(Finding(
            rule="memdump.rwx_memory",
            severity="high",
            message=f"{len(rwx_bases)} writable+executable (RWX) memory region(s) present",
            evidence={"count": len(rwx_bases), "total_bytes": rwx_bytes, "sample": rwx_bases[:10]},
        ))

    exc_stream = getattr(mf, "exception", None)
    if exc_stream is not None:
        records = getattr(exc_stream, "exception_records", None) or ()
        if records:
            rec = records[0]
            exc_rec = getattr(rec, "ExceptionRecord", None)
            code = getattr(exc_rec, "ExceptionCode", None) if exc_rec is not None else None
            addr = getattr(exc_rec, "ExceptionAddress", None) if exc_rec is not None else None
            findings.append(Finding(
                rule="memdump.exception",
                severity="info",
                message="minidump captures a process exception record",
                evidence={
                    "code": hex(code) if isinstance(code, int) else str(code or ""),
                    "address": hex(addr) if isinstance(addr, int) else str(addr or ""),
                },
            ))

    return FindingsDoc(findings=findings, authority="format")


# --------------------------------------------------------------------------- #
# 2. SQLite 3 forensic analyzer (strict read-only immutable URI, 0 WAL/SHM)
# --------------------------------------------------------------------------- #

_SQLITE_MAGIC = b"SQLite format 3\x00"
_SQLITE_MAX_TABLES = 20
_SQLITE_MAX_ROWS_PER_TABLE = 50
_SQLITE_MAX_TEXT_BUDGET = 65536

_SENSITIVE_TABLE_NAMES = frozenset({
    "logins",
    "cookies",
    "moz_cookies",
    "moz_logins",
    "credit_cards",
    "autofill",
    "tokens",
    "api_keys",
    "credentials",
    "passwords",
    "secrets",
    "sessions",
    "keychain",
})
_SENSITIVE_COL_RE = re.compile(
    r"\b(?:password_value|encrypted_value|secret_key|private_key|access_token|refresh_token|api_key|auth_token)\b",
    re.IGNORECASE,
)
_SQLITE_DANGEROUS_TRIGGER_RE = re.compile(r"\b(?:load_extension|fts3_tokenizer)\s*\(", re.IGNORECASE)
_SQLITE_VTAB_USING_RE = re.compile(r"\bUSING\s+([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)
_BENIGN_VTAB_MODULES = frozenset({"fts3", "fts4", "fts5", "rtree", "rtree_i32", "geopoly"})
_SQLITE_PAYLOAD_HIGH_RE = re.compile(
    r"(?:powershell(?:\.exe)?|cmd\.exe|/bin/(?:ba)?sh\b|mshta(?:\.exe)?|rundll32(?:\.exe)?"
    r"|certutil\s+-urlcache|-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----)",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s'\"<>]{4,160}", re.IGNORECASE)


@REG.tool
def audit_sqlite_db(
    f: Annotated[tools_re.ArtifactPath, Domain("sqlite")],
) -> Annotated[FindingsDoc, Domain("findings:sqlite")]:
    """Format-authoritative read-only SQLite 3 forensic audit (never writes WAL/SHM)."""
    path = Path(str(f))
    if not path.is_file():
        raise RuntimeError(f"audit_sqlite_db: file not found: {path}")
    size = path.stat().st_size
    if size < 100:
        raise RuntimeError(f"audit_sqlite_db: {path.name} too small ({size}B < 100B)")
    with path.open("rb") as fh:
        hdr = fh.read(100)
    if hdr[:16] != _SQLITE_MAGIC:
        raise RuntimeError(f"audit_sqlite_db: {path.name} missing SQLite format 3 magic")

    raw_psize = struct.unpack_from(">H", hdr, 16)[0]
    page_size = 65536 if raw_psize == 1 else raw_psize
    freelist_pages = struct.unpack_from(">I", hdr, 36)[0]

    findings: list[Finding] = []
    if freelist_pages > 0:
        findings.append(Finding(
            rule="sqlite.freelist_pages",
            severity="info",
            message=f"database contains {freelist_pages} freelist page(s) (deleted/recoverable space)",
            evidence={"freelist_pages": freelist_pages, "page_size": page_size},
        ))

    uri = f"{path.resolve().as_uri()}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True, timeout=2.0)
    try:
        cur = conn.cursor()
        cur.execute("SELECT type, name, tbl_name, sql FROM sqlite_master LIMIT 500")
        rows = cur.fetchall()

        user_tables: list[str] = []
        triggers: list[str] = []
        dangerous_triggers: list[str] = []
        suspicious_vtabs: list[str] = []
        sensitive_tables: set[str] = set()

        for obj_type, obj_name, _tbl_name, obj_sql in rows:
            name_str = str(obj_name or "")
            sql_str = str(obj_sql or "")
            low_name = name_str.lower()
            if obj_type == "table":
                if not low_name.startswith("sqlite_"):
                    user_tables.append(name_str)
                if low_name in _SENSITIVE_TABLE_NAMES or _SENSITIVE_COL_RE.search(sql_str):
                    sensitive_tables.add(name_str)
                if "virtual table" in sql_str.lower():
                    m = _SQLITE_VTAB_USING_RE.search(sql_str)
                    mod_name = m.group(1).lower() if m else "unknown"
                    if mod_name not in _BENIGN_VTAB_MODULES:
                        suspicious_vtabs.append(f"{name_str}({mod_name})")
            elif obj_type == "trigger":
                triggers.append(name_str)
                if _SQLITE_DANGEROUS_TRIGGER_RE.search(sql_str):
                    dangerous_triggers.append(name_str)

        if dangerous_triggers:
            findings.append(Finding(
                rule="sqlite.trigger.dangerous",
                severity="high",
                message="SQLite trigger invokes load_extension or fts3_tokenizer",
                evidence={"triggers": sorted(dangerous_triggers)[:10]},
            ))
        elif triggers:
            findings.append(Finding(
                rule="sqlite.triggers.present",
                severity="info",
                message=f"database defines {len(triggers)} SQL trigger(s)",
                evidence={"count": len(triggers), "sample": sorted(triggers)[:10]},
            ))

        if suspicious_vtabs:
            findings.append(Finding(
                rule="sqlite.virtual_table",
                severity="medium",
                message="database declares non-standard virtual table module(s)",
                evidence={"tables": sorted(suspicious_vtabs)[:10]},
            ))

        if sensitive_tables:
            findings.append(Finding(
                rule="sqlite.sensitive_tables",
                severity="medium",
                message=f"database contains {len(sensitive_tables)} credential/secret/browser store table(s)",
                evidence={"tables": sorted(sensitive_tables)[:10]},
            ))

        # Bounded row sampling across up to 20 user tables (<= 64 KB total text scanned).
        payload_hits: set[str] = set()
        url_hits: set[str] = set()
        text_scanned = 0
        for tbl in user_tables[:_SQLITE_MAX_TABLES]:
            if text_scanned >= _SQLITE_MAX_TEXT_BUDGET:
                break
            quoted = '"' + tbl.replace('"', '""') + '"'
            try:
                cur.execute(f"SELECT * FROM {quoted} LIMIT {_SQLITE_MAX_ROWS_PER_TABLE}")
                sample_rows = cur.fetchall()
            except sqlite3.Error:
                continue
            for row in sample_rows:
                if text_scanned >= _SQLITE_MAX_TEXT_BUDGET:
                    break
                for cell in row:
                    if isinstance(cell, str) and cell:
                        chunk = cell[:4096]
                        text_scanned += len(chunk)
                        for m in _SQLITE_PAYLOAD_HIGH_RE.finditer(chunk):
                            payload_hits.add(m.group(0))
                        if len(url_hits) < 10:
                            for m in _URL_RE.finditer(chunk):
                                url_hits.add(m.group(0))
                    elif (
                        isinstance(cell, (bytes, bytearray))
                        and len(cell) >= 4
                        and (cell[:2] == b"MZ" or cell[:4] == b"\x7fELF")
                    ):
                        payload_hits.add(f"embedded_binary:{tbl}")

        if payload_hits:
            findings.append(Finding(
                rule="sqlite.ioc.suspicious_payload",
                severity="high",
                message="SQLite table cells contain shell execution, private key, or binary markers",
                evidence={"markers": sorted(payload_hits)[:10]},
            ))
        if url_hits:
            findings.append(Finding(
                rule="sqlite.ioc.urls",
                severity="info",
                message=f"SQLite sampled rows reference {len(url_hits)} URL(s)",
                evidence={"sample": sorted(url_hits)[:5]},
            ))
    finally:
        conn.close()

    return FindingsDoc(findings=findings, authority="format")


# --------------------------------------------------------------------------- #
# 3. Zero-copy mmap PCAP / PCAPNG forensic analyzer
# --------------------------------------------------------------------------- #

_PCAP_MAGICS: dict[bytes, str] = {
    b"\xd4\xc3\xb2\xa1": "<",  # LE microsecond
    b"\xa1\xb2\xc3\xd4": ">",  # BE microsecond
    b"\x4d\x3c\xb2\xa1": "<",  # LE nanosecond
    b"\xa1\xb2\x3c\x4d": ">",  # BE nanosecond
}
_PCAPNG_SHB_MAGIC = b"\x0a\x0d\x0d\x0a"
_PCAP_GHDR = {"<": struct.Struct("<IHHiIII"), ">": struct.Struct(">IHHiIII")}
_PCAP_PHDR = {"<": struct.Struct("<4I"), ">": struct.Struct(">4I")}
_U16_BE = struct.Struct(">H")
_U16_U16_BE = struct.Struct(">HH")
_U32_PAIR = {"<": struct.Struct("<II"), ">": struct.Struct(">II")}
_U32_LE_BE = {"<": struct.Struct("<I"), ">": struct.Struct(">I")}
_U16_LE_BE = {"<": struct.Struct("<H"), ">": struct.Struct(">H")}
_PCAPNG_EPB = {"<": struct.Struct("<5I"), ">": struct.Struct(">5I")}

_PCAP_MAX_PACKETS = 20_000
_PCAP_MAX_BYTES = 32 * 1024 * 1024
_SUSPICIOUS_PORTS = frozenset({23, 1337, 4444, 5555, 6667, 31337})

_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"CONNECT ")
_HTTP_SUSPICIOUS_URI_RE = re.compile(
    r"(?:\.(?:exe|dll|ps1|bat|vbs|hta|sh|elf)\b|/(?:cmd|shell|beacon|stage)\b|powershell|wget|curl)",
    re.IGNORECASE,
)
_HTTP_CREDS_RE = re.compile(
    r"(?:^authorization:\s*basic\s+[A-Za-z0-9+/=]{4,}|(?:^|[&\s])(?:password|passwd|pwd)=[^&\s]{1,})",
    re.IGNORECASE | re.MULTILINE,
)
_PCAP_SHELL_RE = re.compile(
    rb"(?:powershell(?:\.exe)?|cmd\.exe|/bin/(?:ba)?sh\b|nc\s+-e\s+|bash\s+-i)",
    re.IGNORECASE,
)


def _extract_ip_bounds(mm: mmap.mmap, pkt_off: int, pkt_len: int, link_type: int) -> tuple[int, int, int] | None:
    """Return (ip_version, ip_off, ip_end) from link-layer frame, or None."""
    pkt_end = pkt_off + pkt_len
    if link_type == 1:  # Ethernet
        if pkt_len < 14:
            return None
        etype = _U16_BE.unpack_from(mm, pkt_off + 12)[0]
        off = pkt_off + 14
        while etype in (0x8100, 0x88A8) and off + 4 <= pkt_end:
            etype = _U16_BE.unpack_from(mm, off + 2)[0]
            off += 4
        if etype == 0x0800:
            return 4, off, pkt_end
        if etype == 0x86DD:
            return 6, off, pkt_end
        return None
    if link_type == 101:  # Raw IP
        if pkt_len < 1:
            return None
        ver = mm[pkt_off] >> 4
        return (ver, pkt_off, pkt_end) if ver in (4, 6) else None
    if link_type == 113:  # Linux SLL
        if pkt_len < 16:
            return None
        etype = _U16_BE.unpack_from(mm, pkt_off + 14)[0]
        if etype == 0x0800:
            return 4, pkt_off + 16, pkt_end
        if etype == 0x86DD:
            return 6, pkt_off + 16, pkt_end
        return None
    if link_type == 276:  # Linux SLL2
        if pkt_len < 20:
            return None
        etype = _U16_BE.unpack_from(mm, pkt_off)[0]
        if etype == 0x0800:
            return 4, pkt_off + 20, pkt_end
        if etype == 0x86DD:
            return 6, pkt_off + 20, pkt_end
        return None
    if link_type == 0:  # BSD Loopback
        if pkt_len < 4:
            return None
        fam = struct.unpack_from("<I", mm, pkt_off)[0]
        if fam == 2:
            return 4, pkt_off + 4, pkt_end
        if fam in (24, 28, 30):
            return 6, pkt_off + 4, pkt_end
        return None
    return None


def _parse_dns_qname(mm: mmap.mmap, payload_off: int, payload_end: int) -> str | None:
    """Decode first DNS question QNAME from a DNS message payload."""
    if payload_end - payload_off < 14:
        return None
    qdcount = _U16_BE.unpack_from(mm, payload_off + 4)[0]
    if qdcount == 0 or qdcount > 64:
        return None
    pos = payload_off + 12
    labels: list[str] = []
    steps = 0
    while pos < payload_end and steps < 128:
        steps += 1
        ln = mm[pos]
        if ln == 0:
            break
        if ln & 0xC0:
            break  # compression pointer not expected in first QNAME
        pos += 1
        if ln > 63 or pos + ln > payload_end:
            return None
        labels.append(mm[pos : pos + ln].decode("ascii", "replace"))
        pos += ln
    if not labels:
        return None
    return ".".join(labels)


def _parse_tls_sni(mm: mmap.mmap, payload_off: int, payload_end: int) -> str | None:
    """Extract TLS ClientHello SNI hostname directly from mmap buffer."""
    plen = payload_end - payload_off
    if plen < 48:
        return None
    # Record: ContentType=0x16 (Handshake), Version=0x03 0x00..0x04; HandshakeType=0x01 (ClientHello)
    if mm[payload_off] != 0x16 or mm[payload_off + 1] != 0x03 or mm[payload_off + 5] != 0x01:
        return None
    pos = payload_off + 5 + 4 + 2 + 32  # record(5) + hs_hdr(4) + client_ver(2) + random(32)
    if pos >= payload_end:
        return None
    sid_len = mm[pos]
    pos += 1 + sid_len
    if pos + 2 > payload_end:
        return None
    cs_len = _U16_BE.unpack_from(mm, pos)[0]
    pos += 2 + cs_len
    if pos + 1 > payload_end:
        return None
    comp_len = mm[pos]
    pos += 1 + comp_len
    if pos + 2 > payload_end:
        return None
    ext_total = _U16_BE.unpack_from(mm, pos)[0]
    pos += 2
    ext_end = min(payload_end, pos + ext_total)
    while pos + 4 <= ext_end:
        ext_type, ext_len = _U16_U16_BE.unpack_from(mm, pos)
        pos += 4
        if pos + ext_len > ext_end:
            break
        if ext_type == 0x0000 and ext_len >= 5:  # server_name
            list_len = _U16_BE.unpack_from(mm, pos)[0]
            spos = pos + 2
            send = min(pos + ext_len, spos + list_len)
            if spos + 3 <= send and mm[spos] == 0:
                name_len = _U16_BE.unpack_from(mm, spos + 1)[0]
                if 0 < name_len <= 255 and spos + 3 + name_len <= send:
                    return mm[spos + 3 : spos + 3 + name_len].decode("ascii", "replace")
        pos += ext_len
    return None


def _has_embedded_pe_bytes(buf: bytes) -> bool:
    idx = buf.find(b"MZ")
    if idx < 0 or idx + 64 > len(buf):
        return False
    pe_off = struct.unpack_from("<I", buf, idx + 60)[0]
    return 64 <= pe_off <= 4096 and idx + pe_off + 4 <= len(buf) and buf[idx + pe_off : idx + pe_off + 4] == b"PE\x00\x00"


class _PcapAccumulator:
    __slots__ = (
        "packets",
        "dns_domains",
        "dns_tunnels",
        "http_hosts",
        "http_suspicious",
        "http_creds",
        "tls_snis",
        "suspicious_ports",
        "exec_payloads",
        "shell_payloads",
    )

    def __init__(self) -> None:
        self.packets = 0
        self.dns_domains: set[str] = set()
        self.dns_tunnels: set[str] = set()
        self.http_hosts: set[str] = set()
        self.http_suspicious: set[str] = set()
        self.http_creds = False
        self.tls_snis: set[str] = set()
        self.suspicious_ports: set[int] = set()
        self.exec_payloads: set[str] = set()
        self.shell_payloads: set[str] = set()

    def inspect_packet(self, mm: mmap.mmap, pkt_off: int, pkt_len: int, link_type: int) -> None:
        self.packets += 1
        ip = _extract_ip_bounds(mm, pkt_off, pkt_len, link_type)
        if ip is None:
            return
        ver, ip_off, pkt_end = ip
        if ver == 4:
            if ip_off + 20 > pkt_end:
                return
            ihl = (mm[ip_off] & 0x0F) * 4
            if ihl < 20 or ip_off + ihl > pkt_end:
                return
            total_len = _U16_BE.unpack_from(mm, ip_off + 2)[0]
            l4_end = min(pkt_end, ip_off + total_len) if total_len >= ihl else pkt_end
            proto = mm[ip_off + 9]
            l4_off = ip_off + ihl
        else:
            if ip_off + 40 > pkt_end:
                return
            proto = mm[ip_off + 6]
            l4_off = ip_off + 40
            l4_end = pkt_end

        if proto == 6:  # TCP
            if l4_off + 20 > l4_end:
                return
            sport, dport = _U16_U16_BE.unpack_from(mm, l4_off)
            doff = ((mm[l4_off + 12] >> 4) & 0x0F) * 4
            if doff < 20 or l4_off + doff > l4_end:
                return
            pay_off = l4_off + doff
            pay_end = l4_end
        elif proto == 17:  # UDP
            if l4_off + 8 > l4_end:
                return
            sport, dport = _U16_U16_BE.unpack_from(mm, l4_off)
            ulen = _U16_BE.unpack_from(mm, l4_off + 4)[0]
            pay_off = l4_off + 8
            pay_end = min(l4_end, l4_off + ulen) if ulen >= 8 else l4_end
        else:
            return

        if dport in _SUSPICIOUS_PORTS:
            self.suspicious_ports.add(dport)
        elif sport in _SUSPICIOUS_PORTS:
            self.suspicious_ports.add(sport)

        plen = pay_end - pay_off
        if plen <= 0:
            return

        # 1. DNS (UDP/53 or TCP/53 with 2-byte length prefix)
        if proto == 17 and (dport == 53 or sport == 53):
            qname = _parse_dns_qname(mm, pay_off, pay_end)
            if qname:
                if len(self.dns_domains) < 200:
                    self.dns_domains.add(qname)
                if len(qname) >= 100 or any(len(lbl) >= 48 for lbl in qname.split(".")):
                    self.dns_tunnels.add(qname[:120])
        elif proto == 6 and (dport == 53 or sport == 53) and plen >= 16:
            qname = _parse_dns_qname(mm, pay_off + 2, pay_end)
            if qname:
                if len(self.dns_domains) < 200:
                    self.dns_domains.add(qname)
                if len(qname) >= 100 or any(len(lbl) >= 48 for lbl in qname.split(".")):
                    self.dns_tunnels.add(qname[:120])

        # 2. TLS ClientHello SNI
        if proto == 6 and plen >= 48 and mm[pay_off] == 0x16 and mm[pay_off + 1] == 0x03:
            sni = _parse_tls_sni(mm, pay_off, pay_end)
            if sni and len(self.tls_snis) < 200:
                self.tls_snis.add(sni)

        # 3. HTTP cleartext requests
        head16 = mm[pay_off : min(pay_end, pay_off + 16)]
        if proto == 6 and any(head16.startswith(m) for m in _HTTP_METHODS):
            snippet = mm[pay_off : min(pay_end, pay_off + 1024)].decode("latin-1", "replace")
            first_line = snippet.split("\r\n", 1)[0].split("\n", 1)[0]
            parts = first_line.split(" ", 2)
            uri = parts[1] if len(parts) >= 2 else ""
            host = ""
            for line in snippet.splitlines()[1:20]:
                if line.lower().startswith("host:"):
                    host = line.split(":", 1)[1].strip()
                    break
            if host and len(self.http_hosts) < 100:
                self.http_hosts.add(host)
            if uri and _HTTP_SUSPICIOUS_URI_RE.search(uri):
                self.http_suspicious.add(f"{host}{uri}"[:160])
            if _HTTP_CREDS_RE.search(snippet):
                self.http_creds = True

        # 4. Embedded PE/ELF/shell payload carving (bounded 4 KB per packet)
        sample_bytes = mm[pay_off : min(pay_end, pay_off + 4096)]
        if b"\x7fELF" in sample_bytes:
            self.exec_payloads.add("elf")
        if b"MZ" in sample_bytes and _has_embedded_pe_bytes(sample_bytes):
            self.exec_payloads.add("pe")
        m_sh = _PCAP_SHELL_RE.search(sample_bytes)
        if m_sh:
            self.shell_payloads.add(m_sh.group(0).decode("ascii", "replace"))

    def to_findings(self) -> FindingsDoc:
        findings: list[Finding] = []
        if self.exec_payloads:
            findings.append(Finding(
                rule="pcap.payload.executable",
                severity="high",
                message=f"cleartext executable payload(s) carved from capture: {', '.join(sorted(self.exec_payloads))}",
                evidence={"formats": sorted(self.exec_payloads), "packets": self.packets},
            ))
        if self.shell_payloads:
            findings.append(Finding(
                rule="pcap.payload.shell_ioc",
                severity="high",
                message="cleartext shell/command execution markers detected in packet payload",
                evidence={"markers": sorted(self.shell_payloads)[:10]},
            ))
        if self.http_creds:
            findings.append(Finding(
                rule="pcap.http.cleartext_creds",
                severity="high",
                message="cleartext HTTP Basic authentication or password parameter detected",
                evidence={"hosts": sorted(self.http_hosts)[:5]},
            ))
        if self.http_suspicious:
            findings.append(Finding(
                rule="pcap.http.suspicious_request",
                severity="high",
                message="HTTP request targets executable/script download or shell endpoint",
                evidence={"requests": sorted(self.http_suspicious)[:10]},
            ))
        if self.dns_tunnels:
            findings.append(Finding(
                rule="pcap.dns.tunnel_suspect",
                severity="medium",
                message="unusually long DNS query label(s) consistent with DNS tunneling",
                evidence={"sample": sorted(self.dns_tunnels)[:5]},
            ))
        if self.suspicious_ports:
            findings.append(Finding(
                rule="pcap.port.suspicious",
                severity="medium",
                message=f"traffic observed on suspicious/cleartext-admin port(s): {sorted(self.suspicious_ports)}",
                evidence={"ports": sorted(self.suspicious_ports)},
            ))
        if self.dns_domains:
            findings.append(Finding(
                rule="pcap.dns.queries",
                severity="info",
                message=f"capture contains {len(self.dns_domains)} unique DNS query domain(s)",
                evidence={"count": len(self.dns_domains), "sample": sorted(self.dns_domains)[:10]},
            ))
        if self.http_hosts:
            findings.append(Finding(
                rule="pcap.http.requests",
                severity="info",
                message=f"capture contains cleartext HTTP requests to {len(self.http_hosts)} host(s)",
                evidence={"count": len(self.http_hosts), "hosts": sorted(self.http_hosts)[:10]},
            ))
        if self.tls_snis:
            findings.append(Finding(
                rule="pcap.tls.sni",
                severity="info",
                message=f"capture contains {len(self.tls_snis)} unique TLS ClientHello SNI hostname(s)",
                evidence={"count": len(self.tls_snis), "sample": sorted(self.tls_snis)[:10]},
            ))
        return FindingsDoc(findings=findings, authority="format")


def _parse_classic_pcap(mm: mmap.mmap, file_size: int, endian: str, name_hint: str) -> FindingsDoc:
    if file_size < 24:
        raise RuntimeError(f"audit_pcap_capture: truncated PCAP header in {name_hint}")
    _magic, _vmaj, _vmin, _tz, _sig, _snap, link_type = _PCAP_GHDR[endian].unpack_from(mm, 0)
    link_type &= 0x0FFFFFFF  # mask FCS/extension bits
    unpack_phdr = _PCAP_PHDR[endian].unpack_from
    acc = _PcapAccumulator()
    limit = min(file_size, _PCAP_MAX_BYTES)
    off = 24
    while off + 16 <= limit and acc.packets < _PCAP_MAX_PACKETS:
        _sec, _usec, incl_len, _orig_len = unpack_phdr(mm, off)
        off += 16
        if incl_len > file_size - off:
            break
        acc.inspect_packet(mm, off, incl_len, link_type)
        off += incl_len
    return acc.to_findings()


def _parse_pcapng(mm: mmap.mmap, file_size: int, name_hint: str) -> FindingsDoc:
    if file_size < 28:
        raise RuntimeError(f"audit_pcap_capture: truncated PCAPNG SHB in {name_hint}")
    bom = mm[8:12]
    if bom == b"\x4d\x3c\x2b\x1a":
        endian = "<"
    elif bom == b"\x1a\x2b\x3c\x4d":
        endian = ">"
    else:
        raise RuntimeError(f"audit_pcap_capture: invalid PCAPNG byte-order magic in {name_hint}")

    acc = _PcapAccumulator()
    if_linktypes: list[int] = []
    limit = min(file_size, _PCAP_MAX_BYTES)
    off = 0
    while off + 12 <= limit and acc.packets < _PCAP_MAX_PACKETS:
        # SHB resets section endianness
        if mm[off : off + 4] == _PCAPNG_SHB_MAGIC and off + 12 <= file_size:
            sbom = mm[off + 8 : off + 12]
            if sbom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif sbom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            if_linktypes = []
        btype, blen = _U32_PAIR[endian].unpack_from(mm, off)
        if blen < 12 or blen % 4 != 0 or off + blen > file_size:
            raise RuntimeError(f"audit_pcap_capture: malformed PCAPNG block length={blen} in {name_hint}")
        trail_len = _U32_LE_BE[endian].unpack_from(mm, off + blen - 4)[0]
        if trail_len != blen:
            raise RuntimeError(f"audit_pcap_capture: PCAPNG trailing length mismatch in {name_hint}")

        if btype == 0x00000001 and blen >= 20:  # IDB
            lt = _U16_LE_BE[endian].unpack_from(mm, off + 8)[0]
            if_linktypes.append(lt)
        elif btype == 0x00000006 and blen >= 32:  # EPB
            if_id, _thi, _tlo, cap_len, _orig = _PCAPNG_EPB[endian].unpack_from(mm, off + 8)
            if 28 + cap_len + 4 <= blen:
                lt = if_linktypes[if_id] if if_id < len(if_linktypes) else 1
                acc.inspect_packet(mm, off + 28, cap_len, lt)
        elif btype == 0x00000003 and blen >= 16:  # SPB
            cap_len = blen - 16
            lt = if_linktypes[0] if if_linktypes else 1
            acc.inspect_packet(mm, off + 12, cap_len, lt)

        off += blen
    return acc.to_findings()


@REG.tool
def audit_pcap_capture(
    f: Annotated[tools_re.ArtifactPath, Domain("pcap")],
) -> Annotated[FindingsDoc, Domain("findings:pcap")]:
    """Format-authoritative zero-copy mmap PCAP / PCAPNG forensic audit."""
    path = Path(str(f))
    fd = os.open(os.fspath(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        file_size = os.fstat(fd).st_size
        if file_size < 24:
            raise RuntimeError(f"audit_pcap_capture: {path.name} too small ({file_size}B < 24B)")
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
    except Exception:
        os.close(fd)
        raise

    try:
        magic = mm[:4]
        endian = _PCAP_MAGICS.get(magic)
        if endian is not None:
            return _parse_classic_pcap(mm, file_size, endian, path.name)
        if magic == _PCAPNG_SHB_MAGIC:
            return _parse_pcapng(mm, file_size, path.name)
        raise RuntimeError(f"audit_pcap_capture: unrecognized PCAP/PCAPNG magic {magic.hex()} in {path.name}")
    finally:
        mm.close()
        os.close(fd)


# Measured empirically in latency_ledger.jsonl (zero hardcoded p90s).
tools_re.TOOL_P90["audit_minidump"] = None
tools_re.TOOL_P90["audit_sqlite_db"] = None
tools_re.TOOL_P90["audit_pcap_capture"] = None
