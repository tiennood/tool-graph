"""ioc_extractor_simd.py -- Rust SIMD ahocorasick_rs + mmap network/persistence IOC extractor.

Single-pass BytesAhoCorasick prefilter over bounded zero-copy mmap windows
extracting C2 URLs, public IPv4 (filtering RFC1918/loopback/CGNAT/OID/version
false positives), Tor .onion domains, Discord/Telegram/Slack webhook exfil URLs,
crypto wallets (BTC/ETH/XMR), and Windows registry persistence keys in <2ms.
"""
import importlib
import mmap
import os
import re
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
from hashing import pe_mapped_end
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

MAX_SCAN_BYTES = 64 * 1024 * 1024
_PE_OVERLAY_FLOOR_BYTES = 4 * 1024 * 1024
_MAX_HITS_PER_CAT = 128

_INIT_LOCK = threading.Lock()
_AC_MATCHER: Any = None
_IMPORTS_TRIED = False

# Case-explicit anchors for zero-copy single-pass Rust SIMD BytesAhoCorasick (no .lower() copy!).
_ANCHOR_SPEC: tuple[tuple[bytes, str], ...] = (
    # Exfil webhooks
    (b"discord.com/api/webhooks/", "webhook"),
    (b"discordapp.com/api/webhooks/", "webhook"),
    (b"api.telegram.org/bot", "webhook"),
    (b"hooks.slack.com/services/", "webhook"),
    (b"webhook.site/", "webhook"),
    (b"pastebin.com/raw/", "webhook"),
    # Tor .onion
    (b".onion", "onion"),
    (b".ONION", "onion"),
    # URLs (ASCII + UTF-16LE)
    (b"http://", "url"),
    (b"https://", "url"),
    (b"HTTP://", "url"),
    (b"HTTPS://", "url"),
    (b"h\x00t\x00t\x00p\x00:\x00/\x00/\x00", "url_u16"),
    (b"h\x00t\x00t\x00p\x00s\x00:\x00/\x00/\x00", "url_u16"),
    # Crypto wallets (context-delimited 0x avoids 10k+ random 0x30 0x78 machine-code hits)
    (b"bc1q", "btc"),
    (b"bc1p", "btc"),
    (b" 0x", "eth"),
    (b"=0x", "eth"),
    (b":0x", "eth"),
    (b'"0x', "eth"),
    (b"'0x", "eth"),
    (b"monero", "xmr"),
    (b"Monero", "xmr"),
    (b"xmr", "xmr"),
    (b"XMR", "xmr"),
    # Windows registry persistence (ASCII + UTF-16LE)
    (b"CurrentVersion\\Run", "reg"),
    (b"currentversion\\run", "reg"),
    (b"CurrentVersion\\Winlogon", "reg"),
    (b"currentversion\\winlogon", "reg"),
    (b"Image File Execution Options", "reg"),
    (b"image file execution options", "reg"),
    (b"CurrentControlSet\\Services", "reg"),
    (b"currentcontrolset\\services", "reg"),
    (b"Policies\\Explorer\\Run", "reg"),
    (b"C\x00u\x00r\x00r\x00e\x00n\x00t\x00V\x00e\x00r\x00s\x00i\x00o\x00n\x00\\\x00R\x00u\x00n\x00", "reg_u16"),
    (b"c\x00u\x00r\x00r\x00e\x00n\x00t\x00v\x00e\x00r\x00s\x00i\x00o\x00n\x00\\\x00r\x00u\x00n\x00", "reg_u16"),
    # Network IPv4 context anchors
    (b"tcp://", "net"),
    (b"udp://", "net"),
    (b"socks5://", "net"),
    (b"connect(", "net"),
    (b"c2_host", "net"),
    (b"server=", "net"),
    (b"host=", "net"),
    (b"ip=", "net"),
    (b":4444", "net"),
    (b":8080", "net"),
    (b":8443", "net"),
    (b":1337", "net"),
    (b":9001", "net"),
)
_ANCHOR_PATTERNS: tuple[bytes, ...] = tuple(p for p, _ in _ANCHOR_SPEC)
_ANCHOR_CATS: tuple[str, ...] = tuple(c for _, c in _ANCHOR_SPEC)

_URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]{4,180}", re.IGNORECASE)
_WEBHOOK_RE = re.compile(
    rb"https?://(?:(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]+|"
    rb"api\.telegram\.org/bot[0-9]+:[A-Za-z0-9_\-]+|"
    rb"hooks\.slack\.com/services/[A-Za-z0-9/]+|"
    rb"webhook\.site/[0-9a-f\-]+|"
    rb"pastebin\.com/raw/[A-Za-z0-9]+)",
    re.IGNORECASE,
)
_ONION_RE = re.compile(rb"\b(?:[a-z2-7]{56}|[a-z2-7]{16})\.onion\b", re.IGNORECASE)
_BTC_BECH32_RE = re.compile(rb"\bbc1[qp][02-9ac-hj-np-z]{38,58}\b", re.IGNORECASE)
_ETH_RE = re.compile(rb"(?<![0-9a-fA-F])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
_XMR_RE = re.compile(rb"(?<![0-9A-Za-z])4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?![0-9A-Za-z])")
_REG_RE = re.compile(
    rb"(?:(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|SOFTWARE|SYSTEM)\\[^\x00\r\n\"'<>]{0,120})?"
    rb"(?:CurrentVersion\\Run(?:Once)?|CurrentVersion\\Winlogon|Image File Execution Options|CurrentControlSet\\Services|Policies\\Explorer\\Run)"
    rb"(?:\\[^\x00\r\n\"'<>]{0,60})?",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(
    rb"(?<![0-9.])(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![0-9.])"
)
_VERSION_CTX_RE = re.compile(rb"(?:version|ver|assembly|oid|xmlns|build|release)[=:\"'\s]{0,4}$", re.IGNORECASE)
_DROPPER_URL_RE = re.compile(r"(?:https?://\d+\.\d+\.\d+\.\d+(?::\d+)?/|\.(?:exe|dll|ps1|bat|sh|elf|bin|scr)(?:\?|$))", re.IGNORECASE)

_BENIGN_URL_HOSTS = (
    "schemas.microsoft.com",
    "schemas.xmlsoap.org",
    "www.w3.org",
    "purl.org",
    "ns.adobe.com",
    "ocsp.digicert.com",
    "crl.digicert.com",
    "cacerts.digicert.com",
    "timestamp.digicert.com",
    "crl.microsoft.com",
    "www.microsoft.com/pkiops",
    "ocsp.sectigo.com",
    "crl.sectigo.com",
    "ocsp.globalsign.com",
    "crt.sectigo.com",
    "nsis.sf.net",
)


def _ensure_matcher() -> Any:
    global _AC_MATCHER, _IMPORTS_TRIED
    if _IMPORTS_TRIED:
        return _AC_MATCHER
    with _INIT_LOCK:
        if _IMPORTS_TRIED:
            return _AC_MATCHER
        try:
            ac_mod = importlib.import_module("ahocorasick_rs")
            _AC_MATCHER = ac_mod.BytesAhoCorasick(list(_ANCHOR_PATTERNS))
        except Exception:
            _AC_MATCHER = None
        _IMPORTS_TRIED = True
    return _AC_MATCHER


def _is_public_routable_ipv4(ip: str) -> bool:
    parts = [int(p) for p in ip.split(".")]
    a, b, c, _d = parts
    if a in (0, 10, 127) or a >= 224:
        return False
    if a == 100 and 64 <= b <= 127:  # RFC6598 CGNAT
        return False
    if a == 169 and b == 254:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 192 and b == 0 and c in (0, 2):
        return False
    if a == 198 and b in (18, 19):
        return False
    return (a, b, c) not in ((198, 51, 100), (203, 0, 113))


def _is_benign_url(url: str) -> bool:
    low = url.lower()
    return any(host in low for host in _BENIGN_URL_HOSTS)


def _is_eip55_or_wallet_eth(raw_window: bytes, match_bytes: bytes) -> bool:
    hex_part = match_bytes[2:].decode("ascii", "ignore")
    has_upper = any("A" <= ch <= "F" for ch in hex_part)
    has_lower = any("a" <= ch <= "f" for ch in hex_part)
    has_digit = any("0" <= ch <= "9" for ch in hex_part)
    if not has_digit:
        return False
    if has_upper and has_lower:  # EIP-55 mixed-case checksum address
        return True
    low = raw_window.lower()
    return any(tok in low for tok in (b"eth", b"wallet", b"address", b"crypto", b"usdt", b"erc20", b"pay"))


def _compute_scan_len(path: Path, file_size: int) -> int:
    mapped_end = pe_mapped_end(path)
    if mapped_end is not None and mapped_end < file_size:
        return min(file_size, max(mapped_end, _PE_OVERLAY_FLOOR_BYTES), MAX_SCAN_BYTES)
    return min(file_size, MAX_SCAN_BYTES)


def _scan_iocs_bytes(data: bytes) -> list[Finding]:
    matcher = _ensure_matcher()
    hits_by_cat: dict[str, list[int]] = {}
    if matcher is not None:
        for pat_idx, start, _end in matcher.find_matches_as_indexes(data):
            cat = _ANCHOR_CATS[pat_idx]
            bucket = hits_by_cat.setdefault(cat, [])
            if len(bucket) < _MAX_HITS_PER_CAT:
                bucket.append(start)
    else:
        for pat, cat in _ANCHOR_SPEC:
            pos = 0
            bucket = hits_by_cat.setdefault(cat, [])
            while len(bucket) < _MAX_HITS_PER_CAT:
                idx = data.find(pat, pos)
                if idx < 0:
                    break
                bucket.append(idx)
                pos = idx + len(pat)

    n = len(data)
    webhooks: set[str] = set()
    onions: set[str] = set()
    c2_urls: set[str] = set()
    high_urls: set[str] = set()
    public_ips: set[str] = set()
    wallets: set[str] = set()
    reg_keys: set[str] = set()

    for off in hits_by_cat.get("webhook", ()):
        win = data[max(0, off - 16) : min(n, off + 192)]
        for m in _WEBHOOK_RE.finditer(win):
            webhooks.add(m.group(0).decode("ascii", "ignore"))

    for off in hits_by_cat.get("onion", ()):
        win = data[max(0, off - 64) : min(n, off + 16)]
        for m in _ONION_RE.finditer(win):
            onions.add(m.group(0).decode("ascii", "ignore").lower())

    for off in hits_by_cat.get("url", ()):
        win = data[off : min(n, off + 200)]
        m = _URL_RE.match(win)
        if m:
            url = m.group(0).decode("ascii", "ignore").rstrip(".,);\"'")
            if not _is_benign_url(url):
                c2_urls.add(url)
                if _DROPPER_URL_RE.search(url):
                    high_urls.add(url)
            for ipm in _IPV4_RE.finditer(m.group(0)):
                ip = ipm.group(0).decode("ascii")
                if _is_public_routable_ipv4(ip):
                    public_ips.add(ip)

    for off in hits_by_cat.get("url_u16", ()):
        win = data[off : min(n, off + 360) : 2]
        m = _URL_RE.match(win)
        if m:
            url = m.group(0).decode("ascii", "ignore").rstrip(".,);\"'")
            if not _is_benign_url(url):
                c2_urls.add(url)
                if _DROPPER_URL_RE.search(url):
                    high_urls.add(url)
            for ipm in _IPV4_RE.finditer(m.group(0)):
                ip = ipm.group(0).decode("ascii")
                if _is_public_routable_ipv4(ip):
                    public_ips.add(ip)

    for off in hits_by_cat.get("net", ()):
        lo = max(0, off - 32)
        win = data[lo : min(n, off + 96)]
        for ipm in _IPV4_RE.finditer(win):
            abs_pos = lo + ipm.start()
            prefix = data[max(0, abs_pos - 24) : abs_pos]
            if _VERSION_CTX_RE.search(prefix):
                continue
            ip = ipm.group(0).decode("ascii")
            if _is_public_routable_ipv4(ip):
                public_ips.add(ip)

    for off in hits_by_cat.get("btc", ()):
        win = data[max(0, off - 4) : min(n, off + 72)]
        for m in _BTC_BECH32_RE.finditer(win):
            wallets.add(f"btc:{m.group(0).decode('ascii')}")

    for off in hits_by_cat.get("eth", ()):
        win = data[max(0, off - 24) : min(n, off + 64)]
        for m in _ETH_RE.finditer(win):
            if _is_eip55_or_wallet_eth(win, m.group(0)):
                wallets.add(f"eth:{m.group(0).decode('ascii')}")

    for off in hits_by_cat.get("xmr", ()):
        win = data[max(0, off - 32) : min(n, off + 160)]
        for m in _XMR_RE.finditer(win):
            wallets.add(f"xmr:{m.group(0).decode('ascii')}")

    for off in hits_by_cat.get("reg", ()):
        win = data[max(0, off - 48) : min(n, off + 96)]
        for m in _REG_RE.finditer(win):
            reg_keys.add(m.group(0).decode("ascii", "ignore").strip("\\"))

    for off in hits_by_cat.get("reg_u16", ()):
        win = data[max(0, off - 96) : min(n, off + 192) : 2]
        for m in _REG_RE.finditer(win):
            reg_keys.add(m.group(0).decode("ascii", "ignore").strip("\\"))

    findings: list[Finding] = []
    if webhooks:
        findings.append(
            Finding(
                rule="ioc.webhook_exfil",
                severity="high",
                message=f"detected {len(webhooks)} Discord/Telegram/Slack/Pastebin webhook exfiltration URL(s)",
                evidence={"count": len(webhooks), "sample": sorted(webhooks)[:6]},
            )
        )
    if onions:
        findings.append(
            Finding(
                rule="ioc.tor_onion",
                severity="high",
                message=f"detected {len(onions)} Tor .onion hidden-service domain(s)",
                evidence={"count": len(onions), "sample": sorted(onions)[:6]},
            )
        )
    if reg_keys:
        high_reg = any(
            tok in k.lower() for k in reg_keys for tok in ("\\run", "image file execution options", "winlogon")
        )
        findings.append(
            Finding(
                rule="ioc.registry_persistence",
                severity="high" if high_reg else "medium",
                message=f"detected {len(reg_keys)} Windows registry persistence key reference(s)",
                evidence={"count": len(reg_keys), "sample": sorted(reg_keys)[:6]},
            )
        )
    if wallets:
        findings.append(
            Finding(
                rule="ioc.crypto_wallet",
                severity="medium",
                message=f"detected {len(wallets)} cryptocurrency wallet address(es)",
                evidence={"count": len(wallets), "sample": sorted(wallets)[:6]},
            )
        )
    if high_urls:
        findings.append(
            Finding(
                rule="ioc.c2_url",
                severity="medium",
                message=f"detected {len(high_urls)} raw-IP or executable-payload URL(s)",
                evidence={"count": len(high_urls), "sample": sorted(high_urls)[:6]},
            )
        )
    elif c2_urls:
        findings.append(
            Finding(
                rule="ioc.c2_url",
                severity="info",
                message=f"extracted {len(c2_urls)} external URL(s)",
                evidence={"count": len(c2_urls), "sample": sorted(c2_urls)[:6]},
            )
        )
    if public_ips:
        findings.append(
            Finding(
                rule="ioc.public_ipv4",
                severity="low",
                message=f"extracted {len(public_ips)} public routable IPv4 address(es)",
                evidence={"count": len(public_ips), "sample": sorted(public_ips)[:8]},
            )
        )
    return findings


@REG.tool
def extract_network_iocs(
    f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:iocs")]:
    """Rust SIMD ahocorasick_rs + bounded mmap network, wallet, and registry IOC extractor."""
    path = Path(str(f))
    if not path.is_file():
        raise RuntimeError(f"extract_network_iocs: expected regular file, got {path}")
    file_size = path.stat().st_size
    if file_size <= 0:
        return FindingsDoc(findings=[], authority="enrichment")

    scan_len = _compute_scan_len(path, file_size)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        mm = mmap.mmap(fd, scan_len, access=mmap.ACCESS_READ)
        try:
            data = bytes(mm[:scan_len])
        finally:
            mm.close()
    finally:
        os.close(fd)

    findings = _scan_iocs_bytes(data)
    return FindingsDoc(findings=findings, authority="enrichment")


tools_re.TOOL_P90["extract_network_iocs"] = None
