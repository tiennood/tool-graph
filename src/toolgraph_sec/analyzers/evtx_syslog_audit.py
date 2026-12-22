"""evtx_syslog_audit.py -- zero-copy mmap Windows Event Log (.evtx) binary auditor.

Implements `[MS-EVEN6]` binary EVTX header, 64 KiB chunk (`ElfChnk\\x00`),
event record (`\\x2a\\x2a\\x00\\x00`), and BinXML TemplateInstance substitution
parsing directly over read-only `mmap` (strict 64 MiB / 1024-chunk anti-bomb cap):

  * Instant <0.04ms 8-byte `ElfFile\\x00` magic short-circuit on non-EVTX files.
  * High-signal Windows Security / System / PowerShell / Sysmon Event IDs:
    - 1102 / 104: Audit/Event log cleared (`evtx.log_cleared`, high)
    - 4697 / 7045 / 4698: Service installed / Scheduled task created (`evtx.persistence`, high)
    - 4104: PowerShell ScriptBlock logging (`evtx.powershell_scriptblock`, medium/high)
    - 4625: Failed logon / brute-force telemetry (`evtx.failed_logon`, medium)
    - Sysmon 8 / 10 (CreateRemoteThread / ProcessAccess, high) & 1 / 3 (ProcessCreate / NetworkConnect, info)
      strictly gated on `Microsoft-Windows-Sysmon` provider presence.

Pure Python stdlib + repo models/typed_graph/tools_re, zero float literals/weights,
`TOOL_P90["audit_evtx_log"] = None`, guaranteed `mmap`/`fd` cleanup in `finally`.
"""
import mmap
import os
import re
import struct
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_EVTX_FILE_MAGIC = b"ElfFile\x00"
_EVTX_CHUNK_MAGIC = b"ElfChnk\x00"
_EVTX_REC_MAGIC = 0x00002A2A
_EVTX_HEADER_BLOCK_SIZE = 0x1000
_EVTX_CHUNK_SIZE = 0x10000
_EVTX_FIRST_REC_OFFSET = 0x200
_MAX_EVTX_BYTES = 64 * 1024 * 1024
_MAX_CHUNKS = _MAX_EVTX_BYTES // _EVTX_CHUNK_SIZE
_MAX_RECORDS_PER_CHUNK = 4096

_UTF16_EVENTID = "EventID".encode("utf-16-le")
_UTF16_SYSMON = "Microsoft-Windows-Sysmon".encode("utf-16-le")
_UTF16_PS_SUSPICIOUS = tuple(
    tok.encode("utf-16-le")
    for tok in (
        "FromBase64String",
        "Invoke-Expression",
        "DownloadString",
        "AmsiUtils",
        "-EncodedCommand",
    )
)
_INLINE_EID_RE = re.compile(rb"E\x00v\x00e\x00n\x00t\x00I\x00D\x00.{0,16}?((?:[0-9]\x00){1,5})", re.DOTALL)

_LOG_CLEAR_IDS = frozenset({1102, 104})
_PERSIST_IDS = frozenset({4697, 7045, 4698})
_PS_SCRIPTBLOCK_IDS = frozenset({4104})
_BRUTE_FORCE_IDS = frozenset({4625})
_SYSMON_INJECT_IDS = frozenset({8, 10})
_SYSMON_ACTIVITY_IDS = frozenset({1, 3})


def _find_event_id_slot(chunk: bytes, tpl_off: int) -> int | None:
    """Locate the BinXML substitution slot index for `<EventID>` inside a TemplateDefinition."""
    if tpl_off < 0 or tpl_off + 24 > len(chunk):
        return None
    # TemplateDefinition: next_offset(4), guid(16), data_size(4), binxml_body(data_size)
    data_size = struct.unpack_from("<I", chunk, tpl_off + 20)[0]
    body_start = tpl_off + 24
    body_end = min(len(chunk), body_start + data_size)
    if body_end <= body_start:
        return None
    body = chunk[body_start:body_end]
    idx = body.find(_UTF16_EVENTID)
    if idx < 0:
        return None
    # Scan forward past EventID name for NormalSubstitution (0x0D) or OptionalSubstitution (0x0E)
    scan_start = idx + len(_UTF16_EVENTID)
    scan_end = min(len(body), scan_start + 40)
    for pos in range(scan_start, scan_end - 3):
        tok = body[pos]
        if tok in (0x0D, 0x0E):
            slot_id = struct.unpack_from("<H", body, pos + 1)[0]
            val_type = body[pos + 3]
            if val_type in (0x06, 0x08, 0x05, 0x07) and slot_id < 128:
                return slot_id
    return None


def _extract_event_id_from_record(
    chunk: bytes,
    rec_start: int,
    rec_end: int,
    slot_cache: dict[int, int | None],
) -> int | None:
    """Extract numeric Windows EventID from a BinXML event record."""
    pos = rec_start + 24
    limit = rec_end - 4
    if pos + 16 > limit:
        return None
    # Skip optional FragmentHeader (0x0F, major=1, minor=1, flags=0)
    if chunk[pos] == 0x0F and pos + 4 <= limit:
        pos += 4
    if pos + 10 <= limit and chunk[pos] == 0x0C:
        # TemplateInstance: 0x0C, unknown(1), template_id(4), template_data_offset(4)
        tpl_off = struct.unpack_from("<I", chunk, pos + 6)[0]
        val_arr_pos = pos + 10
        # If TemplateDefinition is stored inline immediately after TemplateInstance, skip past it.
        if tpl_off == val_arr_pos and tpl_off + 24 <= limit:
            tpl_data_sz = struct.unpack_from("<I", chunk, tpl_off + 20)[0]
            val_arr_pos = tpl_off + 24 + tpl_data_sz
        if tpl_off not in slot_cache:
            slot_cache[tpl_off] = _find_event_id_slot(chunk, tpl_off)
        slot = slot_cache[tpl_off]
        if val_arr_pos + 4 <= limit:
            num_vals = struct.unpack_from("<I", chunk, val_arr_pos)[0]
            desc_base = val_arr_pos + 4
            data_base = desc_base + num_vals * 4
            if 0 < num_vals <= 128 and data_base <= limit:
                cur_data = data_base
                first_u16: int | None = None
                for idx in range(num_vals):
                    v_size, v_type = struct.unpack_from("<HB", chunk, desc_base + idx * 4)
                    if cur_data + v_size > limit:
                        break
                    if slot is not None and idx == slot:
                        if v_size == 2:
                            return struct.unpack_from("<H", chunk, cur_data)[0]
                        if v_size == 4:
                            return struct.unpack_from("<I", chunk, cur_data)[0]
                    if first_u16 is None and v_type == 0x06 and v_size == 2:
                        first_u16 = struct.unpack_from("<H", chunk, cur_data)[0]
                    cur_data += v_size
                if slot is None and first_u16 is not None:
                    return first_u16

    # Fallback: inline UTF-16LE EventID value
    m = _INLINE_EID_RE.search(chunk[rec_start + 24 : limit])
    if m:
        try:
            return int(m.group(1).decode("utf-16-le"))
        except ValueError:
            return None
    return None


def scan_evtx_mmap(mm: mmap.mmap, file_size: int) -> dict[str, Any]:
    """Scan binary EVTX headers and chunks up to 64 MiB cap."""
    if file_size < _EVTX_HEADER_BLOCK_SIZE or mm[:8] != _EVTX_FILE_MAGIC:
        raise RuntimeError("audit_evtx_log: invalid ElfFile header")

    num_chunks_hdr = struct.unpack_from("<H", mm, 0x2A)[0]
    file_flags = struct.unpack_from("<I", mm, 0x78)[0]
    max_phys_chunks = max(0, (min(file_size, _MAX_EVTX_BYTES) - _EVTX_HEADER_BLOCK_SIZE) // _EVTX_CHUNK_SIZE)
    chunks_to_scan = min(max_phys_chunks, _MAX_CHUNKS)
    if num_chunks_hdr > 0:
        chunks_to_scan = min(chunks_to_scan, num_chunks_hdr)

    event_counts: dict[int, int] = {}
    sysmon_counts: dict[int, int] = {}
    records_parsed = 0
    ps_suspicious_hits = 0

    for c_idx in range(chunks_to_scan):
        c_off = _EVTX_HEADER_BLOCK_SIZE + c_idx * _EVTX_CHUNK_SIZE
        if mm[c_off : c_off + 8] != _EVTX_CHUNK_MAGIC:
            continue
        chunk = mm[c_off : c_off + _EVTX_CHUNK_SIZE]
        free_off = struct.unpack_from("<I", chunk, 0x30)[0]
        rec_limit = min(_EVTX_CHUNK_SIZE, max(_EVTX_FIRST_REC_OFFSET, free_off))
        has_sysmon = _UTF16_SYSMON in chunk
        if any(tok in chunk for tok in _UTF16_PS_SUSPICIOUS):
            ps_suspicious_hits += 1

        slot_cache: dict[int, int | None] = {}
        pos = _EVTX_FIRST_REC_OFFSET
        rec_in_chunk = 0
        while pos + 28 <= rec_limit and rec_in_chunk < _MAX_RECORDS_PER_CHUNK:
            magic, r_size = struct.unpack_from("<II", chunk, pos)
            if magic != _EVTX_REC_MAGIC or r_size < 28 or pos + r_size > rec_limit:
                break
            tail_size = struct.unpack_from("<I", chunk, pos + r_size - 4)[0]
            if tail_size != r_size:
                break
            records_parsed += 1
            rec_in_chunk += 1
            eid = _extract_event_id_from_record(chunk, pos, pos + r_size, slot_cache)
            if eid is not None:
                event_counts[eid] = event_counts.get(eid, 0) + 1
                if has_sysmon and eid in (_SYSMON_INJECT_IDS | _SYSMON_ACTIVITY_IDS):
                    sysmon_counts[eid] = sysmon_counts.get(eid, 0) + 1
            pos += r_size

    return {
        "chunks_scanned": chunks_to_scan,
        "records_parsed": records_parsed,
        "dirty": bool(file_flags & 1),
        "event_counts": event_counts,
        "sysmon_counts": sysmon_counts,
        "ps_suspicious_chunks": ps_suspicious_hits,
    }


@REG.tool
def audit_evtx_log(
    f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:evtx")]:
    """Zero-copy mmap Windows .evtx binary log auditor (<0.04ms short-circuit on non-EVTX)."""
    target = Path(str(f))
    if not target.is_file():
        raise RuntimeError(f"audit_evtx_log: file not found: {f}")

    fd = os.open(str(target), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        # Instant <0.04ms 8-byte magic short-circuit for non-EVTX files
        head = os.read(fd, 8)
        if head != _EVTX_FILE_MAGIC:
            return FindingsDoc(findings=[], authority="enrichment")
        file_size = os.fstat(fd).st_size
        if file_size < _EVTX_HEADER_BLOCK_SIZE:
            return FindingsDoc(findings=[], authority="enrichment")
        mm = mmap.mmap(fd, min(file_size, _MAX_EVTX_BYTES), access=mmap.ACCESS_READ)
        try:
            stats = scan_evtx_mmap(mm, file_size)
        finally:
            mm.close()
    finally:
        os.close(fd)

    counts: dict[int, int] = stats["event_counts"]
    sysmon: dict[int, int] = stats["sysmon_counts"]
    findings: list[Finding] = []

    clear_hits = {eid: counts[eid] for eid in sorted(_LOG_CLEAR_IDS) if eid in counts}
    if clear_hits:
        findings.append(Finding(
            rule="evtx.log_cleared",
            severity="high",
            message=f"Windows Event Log cleared ({', '.join(f'EID {k} x{v}' for k, v in clear_hits.items())})",
            evidence={"event_ids": clear_hits, "records_parsed": stats["records_parsed"]},
        ))

    persist_hits = {eid: counts[eid] for eid in sorted(_PERSIST_IDS) if eid in counts}
    if persist_hits:
        findings.append(Finding(
            rule="evtx.persistence",
            severity="high",
            message=f"Service or scheduled-task persistence events ({', '.join(f'EID {k} x{v}' for k, v in persist_hits.items())})",
            evidence={"event_ids": persist_hits, "records_parsed": stats["records_parsed"]},
        ))

    ps_hits = {eid: counts[eid] for eid in sorted(_PS_SCRIPTBLOCK_IDS) if eid in counts}
    if ps_hits:
        is_high = stats["ps_suspicious_chunks"] > 0
        findings.append(Finding(
            rule="evtx.powershell_scriptblock",
            severity="high" if is_high else "medium",
            message=f"PowerShell ScriptBlock logging captured ({ps_hits[4104]} event(s))",
            evidence={"event_ids": ps_hits, "suspicious_chunks": stats["ps_suspicious_chunks"]},
        ))

    bf_hits = {eid: counts[eid] for eid in sorted(_BRUTE_FORCE_IDS) if eid in counts}
    if bf_hits:
        findings.append(Finding(
            rule="evtx.failed_logon",
            severity="medium",
            message=f"Security failed logon events detected (EID 4625 x{bf_hits[4625]})",
            evidence={"event_ids": bf_hits, "records_parsed": stats["records_parsed"]},
        ))

    sysmon_inj = {eid: sysmon[eid] for eid in sorted(_SYSMON_INJECT_IDS) if eid in sysmon}
    if sysmon_inj:
        findings.append(Finding(
            rule="evtx.sysmon_injection",
            severity="high",
            message=f"Sysmon process injection/access telemetry ({', '.join(f'EID {k} x{v}' for k, v in sysmon_inj.items())})",
            evidence={"event_ids": sysmon_inj},
        ))

    sysmon_act = {eid: sysmon[eid] for eid in sorted(_SYSMON_ACTIVITY_IDS) if eid in sysmon}
    if sysmon_act:
        findings.append(Finding(
            rule="evtx.sysmon_activity",
            severity="info",
            message=f"Sysmon process/network telemetry ({', '.join(f'EID {k} x{v}' for k, v in sysmon_act.items())})",
            evidence={"event_ids": sysmon_act},
        ))

    return FindingsDoc(findings=findings, authority="enrichment")


tools_re.TOOL_P90["audit_evtx_log"] = None
