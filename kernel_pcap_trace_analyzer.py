"""kernel_pcap_trace_analyzer.py -- Pure-stdlib Layer 12 PCAP & kernel strace analyzer.

Parses classic PCAP binary captures (`0xa1b2c3d4`/`0xd4c3b2a1`, Ethernet/Raw/Linux-SLL)
and Linux/Android `strace` kernel syscall logs in-memory (bounded reads, zero external deps,
zero hand-tuned weights, basename-only evidence, zero PII):
  * `network.pcap.c2_sni_or_beacon` (`high`, MITRE `T1071`): non-benign TLS ClientHello
    SNI hostnames, DNS queries, HTTP `Host:` headers, or raw public IPv4:port beacons.
  * `kernel.syscall.raw_exec_or_ptrace` (`high`, MITRE `T1106`): raw `memfd_create`,
    `ptrace(PTRACE_ATTACH|PTRACE_POKETEXT|...)`, `mprotect(..., PROT_EXEC)`, staging
    `execve("/data/local/tmp/..."|"/tmp/..."|"/dev/shm/...")`, or `connect()` to
    external public IPv4 addresses.

CLI:
    python kernel_pcap_trace_analyzer.py [<file.pcap|trace.strace>] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import struct
import time
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "analyze_kernel_or_pcap",
    "analyze_pcap_bytes",
    "analyze_pcap_file",
    "analyze_strace_file",
    "analyze_strace_text",
    "main",
]

SCHEMA_VERSION = "rewb.kernel_pcap.v1"

_PCAP_MAGICS: dict[bytes, str] = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\x3c\x4d": ">",
}

_MAX_PCAP_BYTES = 16 * 1024 * 1024
_MAX_STRACE_BYTES = 8 * 1024 * 1024
_MAX_PACKETS = 8192

_BENIGN_HOST_SUFFIXES = (
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "android.com",
    "schemas.android.com",
    "apple.com",
    "icloud.com",
    "microsoft.com",
    "cloudflare.com",
    "cloudflare-dns.com",
    "akamai.net",
    "fastly.net",
    "w3.org",
    "example.com",
    "example.org",
    "localhost",
    "local",
)

_HTTP_HOST_RE = re.compile(rb"(?:^|\r\n)Host:\s*([A-Za-z0-9.-]{3,160})(?::\d{1,5})?\r\n", re.IGNORECASE)
_HTTP_METHOD_PREFIXES = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")

_STRACE_MEMFD_RE = re.compile(r"\bmemfd_create\s*\(")
_STRACE_PTRACE_RE = re.compile(
    r"\bptrace\s*\([^)]*\b(?:PTRACE_ATTACH|PTRACE_SEIZE|PTRACE_POKETEXT|PTRACE_POKEDATA|PTRACE_SETREGS)\b"
)
_STRACE_MPROTECT_EXEC_RE = re.compile(r"\bmprotect\s*\([^)]*\bPROT_EXEC\b")
_STRACE_EXECVE_STAGING_RE = re.compile(
    r'\bexecve(?:at)?\s*\([^)]*"(/(?:data/local/tmp|tmp|dev/shm|proc/self/fd)/[^"]{1,160})"'
)
_STRACE_CONNECT_IPV4_RE = re.compile(
    r'\bconnect\s*\(.*?inet_addr\(\s*"((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})"\s*\)'
)
_STRACE_SIN_PORT_RE = re.compile(r"htons\(\s*(\d{1,5})\s*\)")


def _safe_basename(raw: str | Path, default: str = "trace.bin") -> str:
    text = str(raw).replace("\\", "/").rstrip("/")
    return text.rsplit("/", 1)[-1] if "/" in text else (text or default)


def _is_benign_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h or "." not in h:
        return True
    return any(h == suf or h.endswith(f".{suf}") for suf in _BENIGN_HOST_SUFFIXES)


def _is_public_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _parse_tls_client_hello_sni(payload: bytes) -> str:
    """Extract SNI hostname from a TLS ClientHello record, or empty string."""
    if len(payload) < 48 or payload[0] != 0x16 or payload[5] != 0x01:
        return ""
    pos = 5 + 4 + 2 + 32  # record(5) + hs_hdr(4) + client_ver(2) + random(32)
    if pos >= len(payload):
        return ""
    sid_len = payload[pos]
    pos += 1 + sid_len
    if pos + 2 > len(payload):
        return ""
    cs_len = struct.unpack_from("!H", payload, pos)[0]
    pos += 2 + cs_len
    if pos >= len(payload):
        return ""
    comp_len = payload[pos]
    pos += 1 + comp_len
    if pos + 2 > len(payload):
        return ""
    ext_total = struct.unpack_from("!H", payload, pos)[0]
    pos += 2
    ext_end = min(len(payload), pos + ext_total)
    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack_from("!HH", payload, pos)
        pos += 4
        if pos + ext_len > ext_end:
            break
        if ext_type == 0x0000 and ext_len >= 5:
            # server_name_list: list_len(2) + name_type(1) + name_len(2) + name
            spos = pos + 2
            send = pos + ext_len
            while spos + 3 <= send:
                ntype = payload[spos]
                nlen = struct.unpack_from("!H", payload, spos + 1)[0]
                spos += 3
                if spos + nlen > send:
                    break
                if ntype == 0x00 and 3 <= nlen <= 253:
                    return payload[spos : spos + nlen].decode("ascii", errors="ignore").strip().lower()
                spos += nlen
        pos += ext_len
    return ""


def _parse_dns_qname(payload: bytes) -> str:
    """Extract the first DNS question QNAME from a DNS query packet."""
    if len(payload) < 17:
        return ""
    flags, qdcount = struct.unpack_from("!HH", payload, 2)
    if (flags & 0x8000) != 0 or qdcount == 0 or qdcount > 16:
        return ""
    labels: list[str] = []
    pos = 12
    steps = 0
    while pos < len(payload) and steps < 64:
        steps += 1
        llen = payload[pos]
        pos += 1
        if llen == 0:
            break
        if (llen & 0xC0) != 0 or pos + llen > len(payload):
            return ""
        labels.append(payload[pos : pos + llen].decode("ascii", errors="ignore").lower())
        pos += llen
    return ".".join(labels) if len(labels) >= 2 else ""


def _ipv4_offset_from_linktype(pkt: bytes, linktype: int) -> int:
    """Return byte offset of IPv4 header for Ethernet, Raw IP, or Linux SLL frames, else -1."""
    if linktype == 1:  # DLT_EN10MB (Ethernet)
        if len(pkt) < 14:
            return -1
        ethertype = struct.unpack_from("!H", pkt, 12)[0]
        off = 14
        if ethertype == 0x8100 and len(pkt) >= 18:
            ethertype = struct.unpack_from("!H", pkt, 16)[0]
            off = 18
        return off if ethertype == 0x0800 else -1
    if linktype in (12, 101):  # DLT_RAW
        return 0 if pkt and (pkt[0] >> 4) == 4 else -1
    if linktype == 113:  # DLT_LINUX_SLL
        if len(pkt) < 16:
            return -1
        proto = struct.unpack_from("!H", pkt, 14)[0]
        return 16 if proto == 0x0800 else -1
    return -1


def analyze_pcap_bytes(
    data: bytes,
    *,
    artifact_name: str = "capture.pcap",
    max_packets: int = _MAX_PACKETS,
) -> dict[str, Any]:
    """Parse classic PCAP bytes and extract DNS, TLS SNI, HTTP Host, and public IPv4 beacons."""
    started = time.perf_counter()
    basename = _safe_basename(artifact_name, "capture.pcap")
    if len(data) < 24 or data[:4] not in _PCAP_MAGICS:
        raise ValueError(f"Not a classic PCAP stream: {basename}")

    endian = _PCAP_MAGICS[data[:4]]
    _v_maj, _v_min, _tz, _sigfigs, _snaplen, linktype = struct.unpack_from(f"{endian}HHiiii", data, 4)

    packets_parsed = 0
    ipv4_packets = 0
    sni_hosts: set[str] = set()
    dns_queries: set[str] = set()
    http_hosts: set[str] = set()
    public_beacons: set[str] = set()

    pos = 24
    total = len(data)
    while pos + 16 <= total and packets_parsed < max_packets:
        _ts_sec, _ts_sub, incl_len, _orig_len = struct.unpack_from(f"{endian}IIII", data, pos)
        pos += 16
        if incl_len == 0 or pos + incl_len > total:
            break
        pkt = data[pos : pos + incl_len]
        pos += incl_len
        packets_parsed += 1

        ip_off = _ipv4_offset_from_linktype(pkt, linktype)
        if ip_off < 0 or ip_off + 20 > len(pkt):
            continue
        ver = pkt[ip_off] >> 4
        ihl = (pkt[ip_off] & 0x0F) * 4
        if ver != 4 or ihl < 20 or ip_off + ihl > len(pkt):
            continue
        ipv4_packets += 1
        proto = pkt[ip_off + 9]
        dst_ip = ".".join(str(b) for b in pkt[ip_off + 16 : ip_off + 20])
        l4 = ip_off + ihl

        if proto == 6 and l4 + 20 <= len(pkt):  # TCP
            _src_port, dst_port = struct.unpack_from("!HH", pkt, l4)
            data_off = ((pkt[l4 + 12] >> 4) & 0x0F) * 4
            if data_off < 20 or l4 + data_off > len(pkt):
                continue
            payload = pkt[l4 + data_off :]
            if not payload:
                continue
            sni = _parse_tls_client_hello_sni(payload)
            if sni and not _is_benign_host(sni):
                sni_hosts.add(sni)
            http_host = ""
            if payload.startswith(_HTTP_METHOD_PREFIXES):
                hm = _HTTP_HOST_RE.search(payload[:2048])
                if hm:
                    http_host = hm.group(1).decode("ascii", errors="ignore").strip().lower()
                    if http_host and not _is_benign_host(http_host):
                        http_hosts.add(http_host)
            if _is_public_ipv4(dst_ip) and 1 <= dst_port <= 65535:
                explained_benign = (bool(sni) and _is_benign_host(sni)) or (
                    bool(http_host) and _is_benign_host(http_host)
                )
                if not explained_benign and (dst_port not in (80, 443) or bool(sni_hosts) or bool(http_hosts)):
                    public_beacons.add(f"{dst_ip}:{dst_port}")

        elif proto == 17 and l4 + 8 <= len(pkt):  # UDP
            src_port, dst_port = struct.unpack_from("!HH", pkt, l4)
            payload = pkt[l4 + 8 :]
            if not payload:
                continue
            qname = ""
            if dst_port == 53 or src_port == 53:
                qname = _parse_dns_qname(payload)
                if qname and not _is_benign_host(qname):
                    dns_queries.add(qname)
            elif _is_public_ipv4(dst_ip) and 1 <= dst_port <= 65535 and dst_port not in (53, 123, 443):
                public_beacons.add(f"{dst_ip}:{dst_port}")

    findings: list[dict[str, Any]] = []
    if sni_hosts or dns_queries or http_hosts or public_beacons:
        ev: dict[str, Any] = {"mitre": ["T1071"]}
        if sni_hosts:
            ev["tls_sni_hosts"] = sorted(sni_hosts)[:16]
        if dns_queries:
            ev["dns_queries"] = sorted(dns_queries)[:16]
        if http_hosts:
            ev["http_hosts"] = sorted(http_hosts)[:16]
        if public_beacons:
            ev["public_ipv4_beacons"] = sorted(public_beacons)[:16]
        findings.append({
            "rule": "network.pcap.c2_sni_or_beacon",
            "severity": "high",
            "message": f"PCAP {basename} contains suspicious external SNI/DNS/HTTP host(s) or public IPv4 beacon(s)",
            "evidence": ev,
        })

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "mode": "pcap",
        "artifact_name": basename,
        "linktype": linktype,
        "packets_parsed": packets_parsed,
        "ipv4_packets": ipv4_packets,
        "tls_sni_hosts": sorted(sni_hosts)[:16],
        "dns_queries": sorted(dns_queries)[:16],
        "http_hosts": sorted(http_hosts)[:16],
        "public_ipv4_beacons": sorted(public_beacons)[:16],
        "findings": findings,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def analyze_strace_text(text: str, *, artifact_name: str = "trace.strace") -> dict[str, Any]:
    """Parse Linux/Android strace output for high-risk raw kernel syscalls."""
    started = time.perf_counter()
    basename = _safe_basename(artifact_name, "trace.strace")
    lines = text.splitlines()

    memfd_hits = 0
    ptrace_hits = 0
    mprotect_exec_hits = 0
    staging_execs: set[str] = set()
    external_connects: set[str] = set()

    for line in lines:
        if _STRACE_MEMFD_RE.search(line):
            memfd_hits += 1
        if _STRACE_PTRACE_RE.search(line):
            ptrace_hits += 1
        if _STRACE_MPROTECT_EXEC_RE.search(line):
            mprotect_exec_hits += 1
        em = _STRACE_EXECVE_STAGING_RE.search(line)
        if em:
            staging_execs.add(_safe_basename(em.group(1), "stage"))
        cm = _STRACE_CONNECT_IPV4_RE.search(line)
        if cm:
            ip_s = cm.group(1)
            if _is_public_ipv4(ip_s):
                pm = _STRACE_SIN_PORT_RE.search(line)
                port_s = pm.group(1) if pm else "0"
                external_connects.add(f"{ip_s}:{port_s}")

    categories: list[str] = []
    ev: dict[str, Any] = {"mitre": ["T1106"]}
    if memfd_hits:
        categories.append("memfd_create")
        ev["memfd_create_count"] = memfd_hits
    if ptrace_hits:
        categories.append("ptrace_inject")
        ev["ptrace_count"] = ptrace_hits
    if mprotect_exec_hits:
        categories.append("mprotect_prot_exec")
        ev["mprotect_exec_count"] = mprotect_exec_hits
    if staging_execs:
        categories.append("execve_staging_tmp")
        ev["staging_exec_basenames"] = sorted(staging_execs)[:16]
    if external_connects:
        categories.append("connect_external_ipv4")
        ev["external_connect_endpoints"] = sorted(external_connects)[:16]

    findings: list[dict[str, Any]] = []
    if categories:
        ev["syscall_categories"] = categories
        findings.append({
            "rule": "kernel.syscall.raw_exec_or_ptrace",
            "severity": "high",
            "message": f"Syscall trace {basename} observed high-risk kernel activity ({', '.join(categories)})",
            "evidence": ev,
        })

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "mode": "strace",
        "artifact_name": basename,
        "lines_scanned": len(lines),
        "syscall_categories": categories,
        "findings": findings,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def analyze_pcap_file(
    path: str | Path,
    *,
    max_bytes: int = _MAX_PCAP_BYTES,
    max_packets: int = _MAX_PACKETS,
) -> dict[str, Any]:
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"PCAP not found: {target.name}")
    with target.open("rb") as fh:
        raw = fh.read(max_bytes)
    return analyze_pcap_bytes(raw, artifact_name=target.name, max_packets=max_packets)


def analyze_strace_file(path: str | Path, *, max_bytes: int = _MAX_STRACE_BYTES) -> dict[str, Any]:
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"Strace log not found: {target.name}")
    with target.open("rb") as fh:
        raw = fh.read(max_bytes)
    return analyze_strace_text(raw.decode("utf-8", errors="replace"), artifact_name=target.name)


def analyze_kernel_or_pcap(path: str | Path) -> dict[str, Any]:
    """Auto-detect classic PCAP vs strace text file and run the corresponding analyzer."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"Input file not found: {target.name}")
    with target.open("rb") as fh:
        head = fh.read(4)
    if head in _PCAP_MAGICS:
        return analyze_pcap_file(target)
    return analyze_strace_file(target)


def _build_synthetic_pcap(frames: list[bytes]) -> bytes:
    """Build a minimal classic little-endian Ethernet PCAP byte stream."""
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, frame in enumerate(frames):
        out.extend(struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)))
        out.extend(frame)
    return bytes(out)


def _wrap_eth_ipv4_tcp(dst_ip: str, dst_port: int, payload: bytes) -> bytes:
    eth = b"\x00" * 12 + b"\x08\x00"
    src = b"\x0a\x00\x02\x0f"
    dst = bytes(int(x) for x in dst_ip.split("."))
    ip_total = 20 + 20 + len(payload)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 1, 0, 64, 6, 0, src, dst)
    tcp_hdr = struct.pack("!HHIIBBHHH", 51234, dst_port, 1, 0, 0x50, 0x18, 65535, 0, 0)
    return eth + ip_hdr + tcp_hdr + payload


def _wrap_eth_ipv4_udp(dst_ip: str, dst_port: int, payload: bytes) -> bytes:
    eth = b"\x00" * 12 + b"\x08\x00"
    src = b"\x0a\x00\x02\x0f"
    dst = bytes(int(x) for x in dst_ip.split("."))
    udp_len = 8 + len(payload)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 2, 0, 64, 17, 0, src, dst)
    udp_hdr = struct.pack("!HHHH", 53000, dst_port, udp_len, 0)
    return eth + ip_hdr + udp_hdr + payload


def _build_tls_client_hello(sni: str) -> bytes:
    host_b = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(host_b)) + host_b
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    exts = struct.pack("!H", len(ext_sni)) + ext_sni
    body = b"\x03\x03" + (b"\x11" * 32) + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x01\x00" + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _build_dns_query(domain: str) -> bytes:
    qname = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in domain.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def _self_check() -> dict[str, Any]:
    mal_pcap = _build_synthetic_pcap([
        _wrap_eth_ipv4_tcp("93.184.216.34", 4444, _build_tls_client_hello("c2.dropper.invalid")),
        _wrap_eth_ipv4_udp("8.8.8.8", 53, _build_dns_query("beacon.dropper.invalid")),
        _wrap_eth_ipv4_tcp("93.184.216.34", 8080, b"GET /gate HTTP/1.1\r\nHost: gate.dropper.invalid\r\n\r\n"),
    ])
    mal_pcap_res = analyze_pcap_bytes(mal_pcap, artifact_name="synthetic_c2.pcap")
    mal_pcap_rules = {f["rule"] for f in mal_pcap_res["findings"]}

    clean_pcap = _build_synthetic_pcap([
        _wrap_eth_ipv4_tcp("142.250.190.46", 443, _build_tls_client_hello("www.google.com")),
        _wrap_eth_ipv4_udp("8.8.8.8", 53, _build_dns_query("www.google.com")),
    ])
    clean_pcap_res = analyze_pcap_bytes(clean_pcap, artifact_name="synthetic_clean.pcap")

    mal_strace = "\n".join([
        'memfd_create("stage2", MFD_CLOEXEC) = 7',
        "ptrace(PTRACE_ATTACH, 1337, NULL, NULL) = 0",
        "mprotect(0x7f001000, 4096, PROT_READ|PROT_WRITE|PROT_EXEC) = 0",
        'execve("/data/local/tmp/stage2_bin", ["stage2_bin"], 0x0) = 0',
        'connect(5, {sa_family=AF_INET, sin_port=htons(4444), sin_addr=inet_addr("93.184.216.34")}, 16) = 0',
    ])
    mal_strace_res = analyze_strace_text(mal_strace, artifact_name="synthetic_mal.strace")
    mal_strace_rules = {f["rule"] for f in mal_strace_res["findings"]}

    clean_strace = "\n".join([
        'openat(AT_FDCWD, "/system/lib64/libc.so", O_RDONLY) = 3',
        "read(3, \"\\x7fELF\", 4) = 4",
        'connect(4, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
        "close(3) = 0",
    ])
    clean_strace_res = analyze_strace_text(clean_strace, artifact_name="synthetic_clean.strace")

    ok = (
        mal_pcap_res["schema"] == SCHEMA_VERSION
        and "network.pcap.c2_sni_or_beacon" in mal_pcap_rules
        and "c2.dropper.invalid" in mal_pcap_res["tls_sni_hosts"]
        and "beacon.dropper.invalid" in mal_pcap_res["dns_queries"]
        and "gate.dropper.invalid" in mal_pcap_res["http_hosts"]
        and len(clean_pcap_res["findings"]) == 0
        and "kernel.syscall.raw_exec_or_ptrace" in mal_strace_rules
        and len(mal_strace_res["syscall_categories"]) == 5
        and len(clean_strace_res["findings"]) == 0
    )
    return {
        "schema": SCHEMA_VERSION,
        "pass": ok,
        "mal_pcap_rules": sorted(mal_pcap_rules),
        "clean_pcap_findings": len(clean_pcap_res["findings"]),
        "mal_strace_rules": sorted(mal_strace_rules),
        "mal_strace_categories": mal_strace_res["syscall_categories"],
        "clean_strace_findings": len(clean_strace_res["findings"]),
        "elapsed_ms": round(mal_pcap_res["elapsed_ms"] + mal_strace_res["elapsed_ms"], 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pure-stdlib PCAP & kernel strace analyzer.")
    parser.add_argument("target", nargs="?", default=None, help="Path to classic .pcap or strace log")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON")
    parser.add_argument("--self-check", action="store_true", help="Run built-in synthetic PCAP + strace self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        res = _self_check()
        print(json.dumps(res, indent=None if args.compact else 2))
        return 0 if res["pass"] else 1

    if not args.target:
        parser.error("target path is required unless --self-check is passed")

    res = analyze_kernel_or_pcap(args.target)
    print(json.dumps(res, indent=None if args.compact else 2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
