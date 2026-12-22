"""ip_domain_recon_analyzer.py -- Pure-stdlib IP, Domain & DNS Reconnaissance Analyzer.

Zero third-party dependencies (`ipaddress`, `socket`, `ssl`, `math`, `urllib.parse`).
Classifies network targets (`url`, `ipv4`, `ipv6`, `domain`, `not_network`),
audits IP address scope (RFC1918/loopback/link-local/multicast/bogon/public),
and performs deterministic offline (or opt-in bounded `--live`) DNS/domain
analysis for:
  - DNS tunneling / DGA high-entropy long labels (`net.dns.tunneling_or_dga`, `high`, `T1071.004`),
  - Fast-flux DNS (`ttl <= 60` & `>= 6` distinct A records) and missing SPF/DMARC on
    mail-enabled domains (`net.dns.fast_flux_or_missing_auth`, `medium`),
  - High-abuse TLDs & raw public IP C2 endpoints (`net.ip.untrusted_public_c2_endpoint`, `medium`).

Zero hand-tuned weights, zero hardcoded TOOL_P90 floats, zero PII, strictly
read-only & offline by default (`live_probe=False` in `--self-check`).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import math
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unicodedata
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlparse

import tools_re
from models import FindingsDoc, dicts_to_findings
from typed_graph import REG, Domain

__all__ = [
    "SCHEMA_VERSION",
    "analyze_dns_records",
    "analyze_ioc_text",
    "analyze_ip_target",
    "analyze_network_target",
    "audit_ip_domain_recon",
    "classify_network_target",
    "discover_dnsx_binary",
    "discover_subfinder_binary",
    "discover_tlsx_binary",
    "extract_iocs",
    "refang_ioc_text",
    "run_dnsx_probe",
    "run_subfinder_probe",
    "run_tlsx_probe",
    "shannon_entropy_bits",
]

SCHEMA_VERSION = "rewb.ip_domain_recon.v1"

_URL_SCHEMES = frozenset({"http", "https", "ftp", "ws", "wss"})
_DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})$")

_FILE_LIKE_EXTS = frozenset({
    "ai", "apk", "bin", "cc", "cfg", "ckpt", "cpp", "crx", "csv", "db", "deb", "dll",
    "doc", "docm", "docx", "dylib", "elf", "eml", "env", "evm", "evtx", "exe", "fw",
    "gguf", "gif", "go", "gz", "img", "ini", "jar", "jpg", "jpeg", "js", "json", "jsonl",
    "lnk", "md", "mht", "mhtml", "ml", "msi", "nupkg", "onnx", "pcap", "pcapng", "pdf",
    "php", "pkl", "pl", "pm", "png", "pptx", "ps1", "pt", "pth", "py", "rb", "rom", "rs",
    "rtf", "safetensors", "sarif", "sh", "so", "sol", "sql", "sqlite", "sys", "tar",
    "tf", "tgz", "toml", "ts", "tsv", "txt", "vsix", "vy", "wasm", "webp", "whl", "xapk",
    "xlsx", "xml", "xz", "yaml", "yml", "zip", "zst",
})

_DANGLING_CNAME_SUFFIXES: tuple[str, ...] = (
    ".github.io",
    ".herokuapp.com",
    ".s3.amazonaws.com",
    ".azurewebsites.net",
    ".cloudfront.net",
    ".pantheonsite.io",
    ".surge.sh",
    ".bitbucket.io",
    ".ghost.io",
    ".zendesk.com",
)

_SUSPICIOUS_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "icu", "buzz", "click", "onion",
    "zip", "mov", "rest", "country", "stream", "download", "racing", "win", "bid",
    "loan", "work", "date", "party", "trade", "review", "faith", "science",
    "cricket", "kim", "men", "gdn", "link", "pw", "cc", "sx", "su", "ws",
})
_HIGH_ABUSE_TLDS = _SUSPICIOUS_TLDS

_METADATA_IPS = frozenset({"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254"})
_METADATA_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
})

_MAX_IOC_SCAN_CHARS = 1_000_000
_MAX_IOC_ITEMS = 256

_DEFANG_HXXP_RE = re.compile(r"(?i)\bhxxps\b")
_DEFANG_HXXP_ONLY_RE = re.compile(r"(?i)\bhxxp\b")
_DEFANG_SCHEME_SEP_RE = re.compile(r"(?:\[|\(|\{)\s*://\s*(?:\]|\)|\})")
_DEFANG_DOT_WORD_RE = re.compile(r"(?i)(?:\[|\(|\{)\s*dot\s*(?:\]|\)|\})")
_DEFANG_DOT_RE = re.compile(r"(?:\[|\(|\{)\s*\.\s*(?:\]|\)|\})")
_DEFANG_AT_RE = re.compile(r"(?:\[|\(|\{)\s*@\s*(?:\]|\)|\})")
_DEFANG_COLON_RE = re.compile(r"(?:\[|\(|\{)\s*:\s*(?:\]|\)|\})")

_IOC_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>`\\]{1,2048}", re.IGNORECASE)
_IOC_DOMAIN_RE = re.compile(
    r"(?<![\w.@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})(?![A-Za-z0-9-])",
    re.IGNORECASE,
)
_IOC_IPV4_RE = re.compile(
    r"(?<![\w.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\w.])"
)
_IOC_IPV6_RE = re.compile(
    r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])"
)
_IOC_FILE_LIKE_TLDS = _FILE_LIKE_EXTS | frozenset({"html", "htm", "lua", "svg", "xls"})


def refang_ioc_text(text: str) -> str:
    """Bounded refang of common defensive notation (`hxxp`, `[.]`, `[:]`, `[at]`)."""
    if not isinstance(text, str):
        return ""
    s = text[:_MAX_IOC_SCAN_CHARS]
    s = _DEFANG_HXXP_RE.sub("https", s)
    s = _DEFANG_HXXP_ONLY_RE.sub("http", s)
    s = _DEFANG_SCHEME_SEP_RE.sub("://", s)
    s = _DEFANG_DOT_WORD_RE.sub(".", s)
    s = _DEFANG_DOT_RE.sub(".", s)
    s = _DEFANG_AT_RE.sub("@", s)
    s = _DEFANG_COLON_RE.sub(":", s)
    s = s.replace("[at]", "@").replace("(at)", "@").replace("{at}", "@")
    return s.replace("\u3002", ".")


def _canonical_ip(value: str) -> str:
    try:
        obj = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return ""
    if isinstance(obj, ipaddress.IPv6Address) and obj.ipv4_mapped is not None:
        return str(obj.ipv4_mapped)
    return str(obj)


def _is_metadata_value(value: str, *, is_ip: bool = False) -> bool:
    low = value.strip().lower().rstrip(".")
    if is_ip:
        canon = _canonical_ip(low)
        return bool(canon and canon in _METADATA_IPS)
    return low in _METADATA_HOSTS


def _char_script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    for script in ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "HAN", "HIRAGANA", "KATAKANA"):
        if script in name:
            return script
    return "OTHER"


def _host_scripts(host: str) -> list[str]:
    scripts: set[str] = set()
    for ch in host:
        sc = _char_script(ch)
        if sc is not None:
            scripts.add(sc)
    return sorted(scripts)


def _decode_punycode_label(label: str) -> str:
    if not label.lower().startswith("xn--"):
        return label
    try:
        return label.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return label


def _analyze_domain_surface(host: str) -> dict[str, Any]:
    clean = (host or "").strip().lower().rstrip(".")
    labels = [lbl for lbl in clean.split(".") if lbl]
    tld = labels[-1] if labels else ""
    punycode_labels = [lbl for lbl in labels if lbl.lower().startswith("xn--")]
    decoded = ".".join(_decode_punycode_label(lbl) for lbl in labels) if labels else ""
    scripts = sorted(set(_host_scripts(clean)) | set(_host_scripts(decoded)))
    mixed_script = len(scripts) > 1 and "LATIN" in scripts
    homoglyph = bool(mixed_script or punycode_labels or any(ord(ch) > 127 for ch in clean))
    return {
        "host": clean,
        "labels": labels,
        "tld": tld,
        "punycode_labels": punycode_labels,
        "decoded_host": decoded,
        "scripts": scripts,
        "mixed_script_homograph": mixed_script,
        "homoglyph_or_punycode": homoglyph,
        "suspicious_tld": tld in _SUSPICIOUS_TLDS,
    }


def _refang_url_host(value: str) -> str:
    raw = refang_ioc_text(value or "").strip()
    if raw.startswith("//"):
        raw = f"https:{raw}"
    try:
        return (urlparse(raw).hostname or "").strip(".").lower()
    except ValueError:
        return ""


def extract_iocs(text: str, *, max_items: int = _MAX_IOC_ITEMS) -> dict[str, Any]:
    """Bounded offline IOC extraction for raw/defanged URLs, domains, IPs, and hostile indicators."""
    cap = max(1, min(int(max_items) if isinstance(max_items, int) else _MAX_IOC_ITEMS, 1024))
    raw = text if isinstance(text, str) else ""
    truncated = len(raw) > _MAX_IOC_SCAN_CHARS
    raw = raw[:_MAX_IOC_SCAN_CHARS]
    refanged = refang_ioc_text(raw)
    defanged = refanged != raw

    urls: set[str] = set()
    domains: set[str] = set()
    ipv4s: set[str] = set()
    ipv6s: set[str] = set()

    for m in _IOC_URL_RE.finditer(refanged):
        url = m.group(0).strip().rstrip(".,;:!?)]}'\"`>")
        if not url:
            continue
        urls.add(url)
        host = _refang_url_host(url)
        if host and "." in host and not _canonical_ip(host) and all(ch.isprintable() for ch in host):
            domains.add(host.lower())
        if len(urls) >= cap:
            break

    for m in _IOC_DOMAIN_RE.finditer(refanged):
        cand = m.group(0).lower().strip(".")
        labels = cand.split(".")
        tld = labels[-1] if labels else ""
        if len(labels) >= 2 and tld and tld not in _IOC_FILE_LIKE_TLDS:
            domains.add(cand)
            if len(domains) >= cap:
                break

    for m in _IOC_IPV4_RE.finditer(refanged):
        canon = _canonical_ip(m.group(0))
        if canon and "." in canon:
            ipv4s.add(canon)
            if len(ipv4s) >= cap:
                break

    for m in _IOC_IPV6_RE.finditer(refanged):
        cand = m.group(0).strip(":")
        if ":" not in cand:
            continue
        canon = _canonical_ip(cand)
        if canon and ":" in canon:
            ipv6s.add(canon)
            if len(ipv6s) >= cap:
                break

    metadata_ips = sorted(ip for ip in (ipv4s | ipv6s) if _is_metadata_value(ip, is_ip=True))
    metadata_hosts = sorted(d for d in domains if _is_metadata_value(d))
    metadata_targets = sorted(set(metadata_ips) | set(metadata_hosts))

    suspicious: set[str] = set()
    puny: set[str] = set()
    homoglyph: set[str] = set()
    for dom in domains:
        surf = _analyze_domain_surface(dom)
        if surf["suspicious_tld"]:
            suspicious.add(dom)
        if surf["punycode_labels"]:
            puny.add(dom)
        if surf["homoglyph_or_punycode"]:
            homoglyph.add(dom)

    public_ips: set[str] = set()
    for ip_str in ipv4s | ipv6s:
        try:
            obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if ip_str not in _METADATA_IPS and obj.is_global:
            public_ips.add(ip_str)

    all_ips = sorted(ipv4s | ipv6s, key=lambda x: (":" in x, x))
    result: dict[str, Any] = {
        "urls": sorted(urls),
        "domains": sorted(domains),
        "ipv4": sorted(ipv4s),
        "ipv6": sorted(ipv6s),
        "ips": all_ips,
        "public_ips": sorted(public_ips),
        "metadata_targets": metadata_targets,
        "metadata_ips": metadata_ips,
        "metadata_hosts": metadata_hosts,
        "suspicious_tld_domains": sorted(suspicious),
        "punycode_domains": sorted(puny),
        "homoglyph_domains": sorted(homoglyph),
        "defanged": defanged,
        "truncated": truncated,
        "counts": {
            "urls": len(urls),
            "domains": len(domains),
            "ips": len(all_ips),
            "public_ips": len(public_ips),
            "metadata_targets": len(metadata_targets),
            "suspicious_tld_domains": len(suspicious),
            "homoglyph_domains": len(homoglyph),
        },
    }
    result["iocs"] = {
        "urls": result["urls"],
        "domains": result["domains"],
        "ipv4": result["ipv4"],
        "ipv6": result["ipv6"],
        "ips": result["ips"],
        "metadata_targets": result["metadata_targets"],
        "suspicious_tld_domains": result["suspicious_tld_domains"],
        "punycode_domains": result["punycode_domains"],
        "homoglyph_domains": result["homoglyph_domains"],
    }
    return result


def _ioc_findings(iocs: Mapping[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    metadata = list(iocs.get("metadata_targets") or [])
    if metadata:
        findings.append({
            "rule": "net.ip.metadata_service_target",
            "severity": "high",
            "mitre": ["T1552.005"],
            "message": f"Cloud instance metadata endpoint referenced: {', '.join(metadata[:5])}",
            "evidence": {"metadata_targets": metadata[:10]},
        })
    homoglyph = list(iocs.get("homoglyph_domains") or [])
    puny = list(iocs.get("punycode_domains") or [])
    if homoglyph or puny:
        findings.append({
            "rule": "net.domain.homoglyph_or_punycode",
            "severity": "high",
            "mitre": ["T1566.002"],
            "message": f"IDN/homoglyph domain indicator(s): {', '.join((homoglyph or puny)[:5])}",
            "evidence": {"homoglyph_domains": homoglyph[:10], "punycode_domains": puny[:10]},
        })
    suspicious = list(iocs.get("suspicious_tld_domains") or [])
    if suspicious:
        findings.append({
            "rule": "net.domain.suspicious_tld",
            "severity": "medium",
            "mitre": ["T1583.001"],
            "message": f"Domain(s) use high-abuse/suspicious TLD: {', '.join(suspicious[:5])}",
            "evidence": {"domains": suspicious[:10]},
        })
    public_ips = list(iocs.get("public_ips") or [])
    if public_ips:
        findings.append({
            "rule": "net.ip.untrusted_public_c2_endpoint",
            "severity": "medium",
            "mitre": ["T1071"],
            "message": f"Raw public IP indicator(s) without domain attribution: {', '.join(public_ips[:5])}",
            "evidence": {"public_ips": public_ips[:10]},
        })
    if iocs.get("defanged") and (iocs.get("urls") or iocs.get("domains") or iocs.get("ips")):
        findings.append({
            "rule": "net.ioc.defanged_indicators",
            "severity": "medium",
            "message": "Defanged indicator notation was present and normalized for analysis",
            "evidence": {"counts": dict(iocs.get("counts") or {}), "urls": list(iocs.get("urls") or [])[:5]},
        })
    return findings


def analyze_ioc_text(text: str, *, max_items: int = _MAX_IOC_ITEMS) -> dict[str, Any]:
    """Offline IOC surface analyzer over arbitrary text (raw or defanged)."""
    iocs = extract_iocs(text, max_items=max_items)
    findings = _ioc_findings(iocs)
    return {
        "schema_version": SCHEMA_VERSION,
        "iocs": iocs,
        "findings": findings,
        "decision": _decide(findings),
    }


def shannon_entropy_bits(text: str) -> float:
    """Exact Shannon entropy H(X) in bits per character."""
    if not text:
        return 0.0
    n = len(text)
    counts = Counter(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _discover_pd_binary(env_var: str, base_name: str) -> str | None:
    """Discover a ProjectDiscovery binary via env var, user local bin dir, or PATH."""
    env_override = os.environ.get(env_var, "").strip()
    if env_override and Path(env_override).is_file():
        return str(Path(env_override))

    candidates: list[Path] = []
    try:
        import setup_tools  # noqa: PLC0415

        tdir = Path(setup_tools.default_bin_dir())
        candidates.append(tdir / f"{base_name}.exe")
        candidates.append(tdir / base_name)
    except (ImportError, OSError, AttributeError, TypeError, ValueError) as exc:
        logging.getLogger(__name__).debug("setup_tools bin dir lookup skipped: %s", exc)
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        candidates.append(Path(local_app) / "tool-graph" / "bin" / f"{base_name}.exe")
        candidates.append(Path(local_app) / "tool-graph" / "bin" / base_name)
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    xdg_base = Path(xdg) if xdg else (Path.home() / ".local" / "share")
    candidates.append(xdg_base / "tool-graph" / "bin" / base_name)
    candidates.append(Path.home() / ".local" / "bin" / base_name)
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return shutil.which(base_name)


def discover_subfinder_binary() -> str | None:
    """Locate optional `subfinder` binary without hardcoded user paths."""
    return _discover_pd_binary("REWB_SUBFINDER_BIN", "subfinder")


def discover_dnsx_binary() -> str | None:
    """Locate optional `dnsx` binary without hardcoded user paths."""
    return _discover_pd_binary("REWB_DNSX_BIN", "dnsx")


def discover_tlsx_binary() -> str | None:
    """Locate optional `tlsx` binary without hardcoded user paths."""
    return _discover_pd_binary("REWB_TLSX_BIN", "tlsx")


def run_subfinder_probe(
    domain: str,
    *,
    live_network: bool = False,
    timeout_s: float = 10,
    max_subdomains: int = 50,
) -> dict[str, Any]:
    """Run opt-in bounded passive subdomain enumeration via `subfinder` (disabled offline)."""
    bin_path = discover_subfinder_binary()
    if not live_network:
        return {"status": "skipped_offline", "available": bin_path is not None, "subdomains": []}
    if not bin_path:
        return {"status": "skipped_missing_binary", "available": False, "subdomains": []}
    host = str(domain or "").strip().lower().rstrip(".")
    if not host or classify_network_target(host) != "domain":
        return {"status": "skipped_invalid_domain", "available": True, "subdomains": []}
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            [bin_path, "-d", host, "-silent", "-json"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "status": f"error:{type(exc).__name__}",
            "available": True,
            "subdomains": [],
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
        }
    subs: set[str] = set()
    for line in proc.stdout.splitlines():
        raw = line.strip()
        if not raw:
            continue
        if raw.startswith("{"):
            try:
                obj = json.loads(raw)
                cand = str(obj.get("host") or "").strip().lower()
            except json.JSONDecodeError:
                cand = ""
        else:
            cand = raw.lower()
        if cand:
            subs.add(cand)
            if len(subs) >= max_subdomains:
                break
    return {
        "status": "ok" if proc.returncode == 0 else f"rc:{proc.returncode}",
        "available": True,
        "subdomains": sorted(subs),
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
    }


def run_dnsx_probe(
    domain: str,
    *,
    live_network: bool = False,
    timeout_s: float = 10,
) -> dict[str, Any]:
    """Run opt-in bounded DNS record resolution via `dnsx` (disabled offline)."""
    bin_path = discover_dnsx_binary()
    if not live_network:
        return {"status": "skipped_offline", "available": bin_path is not None, "records": {}}
    if not bin_path:
        return {"status": "skipped_missing_binary", "available": False, "records": {}}
    host = str(domain or "").strip().lower().rstrip(".")
    if not host or classify_network_target(host) != "domain":
        return {"status": "skipped_invalid_domain", "available": True, "records": {}}
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            [bin_path, "-silent", "-json", "-a", "-aaaa", "-cname", "-mx", "-txt", "-resp"],
            input=host + "\n",
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "status": f"error:{type(exc).__name__}",
            "available": True,
            "records": {},
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
        }
    parsed: dict[str, Any] = {}
    for line in proc.stdout.splitlines():
        raw = line.strip()
        if raw.startswith("{"):
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    parsed = obj
                    break
            except json.JSONDecodeError:
                continue
    records: dict[str, Any] = {}
    for src_k, dst_k in (("a", "A"), ("aaaa", "AAAA"), ("cname", "CNAME"), ("mx", "MX"), ("txt", "TXT")):
        vals = parsed.get(src_k)
        if isinstance(vals, list) and vals:
            records[dst_k] = [str(v) for v in vals]
    if isinstance(parsed.get("ttl"), int):
        records["ttl"] = parsed["ttl"]
    if isinstance(parsed.get("status_code"), str):
        records["status_code"] = parsed["status_code"]
    return {
        "status": "ok" if proc.returncode == 0 else f"rc:{proc.returncode}",
        "available": True,
        "records": records,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
    }


def run_tlsx_probe(
    target: str,
    *,
    live_network: bool = False,
    timeout_s: float = 8,
) -> dict[str, Any]:
    """Run opt-in bounded TLS/JA3/JARM certificate inspection via `tlsx` (disabled offline)."""
    bin_path = discover_tlsx_binary()
    if not live_network:
        return {"status": "skipped_offline", "available": bin_path is not None, "tls": {}}
    if not bin_path:
        return {"status": "skipped_missing_binary", "available": False, "tls": {}}
    raw_target = str(target or "").strip()
    kind = classify_network_target(raw_target)
    if kind == "url":
        host = (urlparse(raw_target).hostname or "").strip().lower().rstrip(".")
        kind = classify_network_target(host)
    else:
        host = raw_target.lower().rstrip(".")
    if not host or kind not in ("domain", "ipv4", "ipv6"):
        return {"status": "skipped_invalid_target", "available": True, "tls": {}}
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            [bin_path, "-u", host, "-silent", "-json", "-jarm", "-ja3", "-tls-version", "-cipher"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "status": f"error:{type(exc).__name__}",
            "available": True,
            "tls": {},
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
        }
    parsed: dict[str, Any] = {}
    for line in proc.stdout.splitlines():
        raw = line.strip()
        if raw.startswith("{"):
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    parsed = obj
                    break
            except json.JSONDecodeError:
                continue
    tls_info: dict[str, Any] = {}
    for key in (
        "subject_cn",
        "issuer_org",
        "subject_an",
        "tls_version",
        "cipher",
        "jarm_hash",
        "ja3s",
        "expired",
        "self_signed",
        "mismatched",
    ):
        if key in parsed and parsed[key] not in (None, "", []):
            tls_info[key] = parsed[key]
    return {
        "status": "ok" if proc.returncode == 0 else f"rc:{proc.returncode}",
        "available": True,
        "tls": tls_info,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
    }


def classify_network_target(target: str) -> str:
    """Classify `target` into 'url', 'ipv4', 'ipv6', 'domain', or 'not_network' (handles defanged notation)."""
    if not isinstance(target, str):
        return "not_network"
    raw = target.strip()
    if not raw:
        return "not_network"
    refanged = refang_ioc_text(raw)
    if refanged != raw:
        raw = refanged.strip()
    if not raw or any(ch.isspace() for ch in raw):
        return "not_network"
    if "\\" in raw or raw.startswith(("/", "./", "../")):
        return "not_network"

    # URL check (explicit scheme://netloc)
    if "://" in raw:
        try:
            parsed = urlparse(raw)
        except ValueError:
            return "not_network"
        if parsed.scheme.lower() in _URL_SCHEMES and parsed.netloc and (parsed.hostname or ""):
            return "url"
        return "not_network"

    # Reject Windows drive-letter paths (e.g. "C:foo")
    if len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":" and raw.count(":") == 1:
        return "not_network"

    # IPv4 / IPv6 check (handle optional bracketed IPv6)
    ip_cand = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
    try:
        ip_obj = ipaddress.ip_address(ip_cand)
        return "ipv4" if ip_obj.version == 4 else "ipv6"
    except ValueError:
        pass

    # Domain name check (RFC 1035/1123; exclude common file extensions)
    host = raw.rstrip(".")
    if len(host) > 253 or "." not in host:
        return "not_network"
    labels = host.split(".")
    if len(labels) < 2:
        return "not_network"
    tld = labels[-1].lower()
    if tld in _FILE_LIKE_EXTS or (tld.isascii() and not _TLD_RE.match(tld)):
        return "not_network"

    def _label_ok(lbl: str) -> bool:
        if not lbl:
            return False
        if lbl.isascii():
            return bool(_DOMAIN_LABEL_RE.match(lbl))
        return all(ch.isalnum() or ch == "-" or unicodedata.category(ch).startswith("M") for ch in lbl)

    if all(_label_ok(lbl) for lbl in labels):
        return "domain"
    return "not_network"


def _classify_ip_scope(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_link_local:
        return "link_local"
    if ip_obj.is_multicast:
        return "multicast"
    if ip_obj.is_unspecified:
        return "unspecified"
    if ip_obj.is_private:
        return "private_rfc1918"
    if ip_obj.is_reserved:
        return "reserved_bogon"
    if ip_obj.is_global:
        return "public"
    return "reserved_bogon"


def _probe_tls_cert(host: str, port: int = 443, timeout_s: float = 3) -> dict[str, Any] | None:
    ctx = ssl.create_default_context()
    try:
        with (
            socket.create_connection((host, port), timeout=timeout_s) as sock,
            ctx.wrap_socket(sock, server_hostname=host) as ssock,
        ):
                cert = ssock.getpeercert()
                return {
                    "subject": cert.get("subject", ()),
                    "issuer": cert.get("issuer", ()),
                    "notAfter": cert.get("notAfter"),
                    "version": ssock.version(),
                }
    except Exception as exc:  # noqa: BLE001
        return {"error": type(exc).__name__}


def analyze_ip_target(
    ip_str: str,
    *,
    live_probe: bool = False,
    timeout_s: float = 3,
) -> dict[str, Any]:
    """Classify an IPv4/IPv6 target and flag untrusted public C2 endpoints."""
    started = time.perf_counter()
    cleaned = refang_ioc_text(ip_str).strip() if isinstance(ip_str, str) else ""
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    ip_obj = ipaddress.ip_address(cleaned)
    scope = _classify_ip_scope(ip_obj)
    is_metadata = _is_metadata_value(str(ip_obj), is_ip=True)

    findings: list[dict[str, Any]] = []
    if is_metadata:
        findings.append({
            "rule": "net.ip.metadata_service_target",
            "severity": "high",
            "mitre": ["T1552.005"],
            "message": f"Cloud instance metadata service endpoint ({ip_obj})",
            "evidence": {
                "ip": str(ip_obj),
                "version": ip_obj.version,
                "scope": scope,
                "metadata": True,
            },
        })
    if scope == "public":
        findings.append({
            "rule": "net.ip.untrusted_public_c2_endpoint",
            "severity": "medium",
            "mitre": ["T1071"],
            "message": f"Raw public IPv{ip_obj.version} endpoint ({ip_obj}) without domain attribution",
            "evidence": {
                "ip": str(ip_obj),
                "version": ip_obj.version,
                "scope": scope,
            },
        })

    ptr_host: str | None = None
    tls_info: dict[str, Any] | None = None
    if live_probe and scope == "public":
        old_to = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout_s)
        try:
            ptr_host = socket.gethostbyaddr(str(ip_obj))[0]
        except OSError:
            ptr_host = None
        finally:
            socket.setdefaulttimeout(old_to)
        tls_info = _probe_tls_cert(str(ip_obj), 443, timeout_s)

    tlsx_probe = run_tlsx_probe(str(ip_obj), live_network=live_probe, timeout_s=max(timeout_s, 8))

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "target": str(ip_obj),
        "target_kind": f"ipv{ip_obj.version}",
        "ip_info": {
            "version": ip_obj.version,
            "scope": scope,
            "is_metadata": is_metadata,
            "is_private": ip_obj.is_private,
            "is_loopback": ip_obj.is_loopback,
            "is_link_local": ip_obj.is_link_local,
            "is_multicast": ip_obj.is_multicast,
            "is_reserved": ip_obj.is_reserved,
            "is_global": ip_obj.is_global,
            "ptr": ptr_host,
            "tls": tls_info,
        },
        "external_probes": {
            "tlsx": tlsx_probe,
        },
        "findings": findings,
        "decision": _decide(findings),
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
    }


def analyze_dns_records(
    domain: str,
    records: Mapping[str, Any] | None = None,
    *,
    live_probe: bool = False,
    live_network: bool = False,
    timeout_s: float = 3,
) -> dict[str, Any]:
    """Analyze a domain name and its DNS records for tunneling/DGA, fast-flux, and auth gaps."""
    started = time.perf_counter()
    eff_live = bool(live_probe or live_network)
    host = refang_ioc_text(str(domain or "")).strip().lower().rstrip(".")
    if "://" in host:
        host = _refang_url_host(host) or host
    if "@" in host and "://" not in host:
        host = host.rsplit("@", 1)[-1]
    labels = [lbl for lbl in host.split(".") if lbl]
    tld = labels[-1] if labels else ""
    surf = _analyze_domain_surface(host)

    findings: list[dict[str, Any]] = []

    # 0. IDN / homoglyph / punycode and cloud metadata hostname
    if _is_metadata_value(host):
        findings.append({
            "rule": "net.ip.metadata_service_target",
            "severity": "high",
            "mitre": ["T1552.005"],
            "message": f"Cloud instance metadata hostname referenced ({host[:64]})",
            "evidence": {"host": host[:128]},
        })
    if surf["homoglyph_or_punycode"] and labels:
        findings.append({
            "rule": "net.domain.homoglyph_or_punycode",
            "severity": "high",
            "mitre": ["T1566.002"],
            "message": f"IDN/homoglyph domain indicator(s) on {host[:64]}",
            "evidence": {
                "host": host[:128],
                "decoded_host": surf["decoded_host"][:128],
                "punycode_labels": surf["punycode_labels"][:8],
                "scripts": surf["scripts"],
                "mixed_script_homograph": surf["mixed_script_homograph"],
            },
        })

    # 1. DNS tunneling / DGA: high-entropy long label (>= 40 chars, H >= 3 bits/char)
    tunnel_labels: list[dict[str, Any]] = []
    for lbl in labels[:-1]:
        ent = shannon_entropy_bits(lbl)
        if len(lbl) >= 40 and ent >= 3:
            tunnel_labels.append({"label_len": len(lbl), "entropy_bits": round(ent, 3)})
    if tunnel_labels or (len(labels) >= 6 and len(host) >= 120):
        findings.append({
            "rule": "net.dns.tunneling_or_dga",
            "severity": "high",
            "mitre": ["T1071.004"],
            "message": f"High-entropy long DNS label or deep subdomain tunneling pattern in {host[:64]}",
            "evidence": {
                "domain_len": len(host),
                "label_count": len(labels),
                "suspect_labels": tunnel_labels[:4],
            },
        })

    # 2. High-abuse TLD
    if tld in _SUSPICIOUS_TLDS:
        findings.append({
            "rule": "net.ip.untrusted_public_c2_endpoint",
            "severity": "medium",
            "mitre": ["T1583.001"],
            "message": f"Domain uses high-abuse TLD '.{tld}'",
            "evidence": {"tld": tld},
        })
        findings.append({
            "rule": "net.domain.suspicious_tld",
            "severity": "medium",
            "mitre": ["T1583.001"],
            "message": f"Domain uses suspicious/high-abuse TLD '.{tld}'",
            "evidence": {"tld": tld, "host": host[:128]},
        })

    rec_map: dict[str, Any] = dict(records) if isinstance(records, Mapping) else {}
    dnsx_probe = run_dnsx_probe(host, live_network=eff_live and not rec_map, timeout_s=max(timeout_s, 5))
    subfinder_probe = run_subfinder_probe(host, live_network=eff_live, timeout_s=max(timeout_s, 5))
    tlsx_probe = run_tlsx_probe(host, live_network=eff_live, timeout_s=max(timeout_s, 8))
    if eff_live and not rec_map and isinstance(dnsx_probe.get("records"), Mapping) and dnsx_probe["records"]:
        rec_map = dict(dnsx_probe["records"])
    if eff_live and not rec_map and host:
        old_to = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout_s)
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            a_ips = sorted({str(info[4][0]) for info in infos if info[0] == socket.AF_INET})
            aaaa_ips = sorted({str(info[4][0]) for info in infos if info[0] == socket.AF_INET6})
            rec_map = {"A": a_ips, "AAAA": aaaa_ips}
        except OSError:
            rec_map = {}
        finally:
            socket.setdefaulttimeout(old_to)

    # 3. Fast-flux check (ttl <= 60 with >= 6 distinct A records)
    a_records = sorted({str(x).strip() for x in (rec_map.get("A") or []) if str(x).strip()})
    raw_ttl = rec_map.get("ttl")
    ttl_val = int(raw_ttl) if isinstance(raw_ttl, int) and not isinstance(raw_ttl, bool) else None
    fast_flux = ttl_val is not None and ttl_val <= 60 and len(a_records) >= 6

    # 4. Missing SPF / DMARC on mail-enabled domains
    mx_records = [str(x).strip() for x in (rec_map.get("MX") or []) if str(x).strip()]
    has_txt_field = "TXT" in rec_map
    txt_records = [str(x).strip().lower() for x in (rec_map.get("TXT") or []) if str(x).strip()]
    has_spf = any("v=spf1" in t for t in txt_records)
    has_dmarc = any("v=dmarc1" in t for t in txt_records)
    missing_mail_auth = bool(mx_records) and has_txt_field and (not has_spf or not has_dmarc)

    if fast_flux or missing_mail_auth:
        reasons: list[str] = []
        if fast_flux:
            reasons.append(f"fast_flux(ttl={ttl_val},a_count={len(a_records)})")
        if missing_mail_auth:
            missing_parts = [p for p, ok in (("spf", has_spf), ("dmarc", has_dmarc)) if not ok]
            reasons.append(f"missing_mail_auth({','.join(missing_parts)})")
        findings.append({
            "rule": "net.dns.fast_flux_or_missing_auth",
            "severity": "medium",
            "mitre": ["T1568.001"] if fast_flux else [],
            "message": f"DNS anomaly detected on {host[:64]}: {', '.join(reasons)}",
            "evidence": {
                "fast_flux": fast_flux,
                "ttl": ttl_val,
                "a_count": len(a_records),
                "missing_mail_auth": missing_mail_auth,
                "has_spf": has_spf,
                "has_dmarc": has_dmarc,
            },
        })

    # 5. Dangling CNAME / subdomain takeover check
    raw_cnames = rec_map.get("CNAME") or rec_map.get("cname") or []
    cname_list = [str(c).strip().lower().rstrip(".") for c in raw_cnames if str(c).strip()]
    status_code = str(rec_map.get("status_code") or "").strip().upper()
    dangling_targets = [
        c for c in cname_list if any(c.endswith(sfx) for sfx in _DANGLING_CNAME_SUFFIXES)
    ]
    if dangling_targets and (not a_records or status_code == "NXDOMAIN" or bool(rec_map.get("dangling"))):
        findings.append({
            "rule": "net.dns.dangling_cname_or_takeover",
            "severity": "high",
            "mitre": ["T1584.001"],
            "message": f"Dangling CNAME takeover surface on {host[:64]} -> {dangling_targets[0]}",
            "evidence": {
                "cnames": dangling_targets[:5],
                "a_count": len(a_records),
                "status_code": status_code or "UNRESOLVED",
            },
        })

    # 6. TLS SAN/CN SNI mismatch or rogue JA3/JARM check
    tls_meta: Mapping[str, Any] = (
        rec_map["tls"]
        if isinstance(rec_map.get("tls"), Mapping)
        else (tlsx_probe.get("tls") if isinstance(tlsx_probe.get("tls"), Mapping) else {})
    )
    if tls_meta:
        tls_reasons: list[str] = []
        if tls_meta.get("mismatched") is True:
            tls_reasons.append("sni_mismatched")
        if tls_meta.get("self_signed") is True:
            tls_reasons.append("self_signed_tls")
        if tls_meta.get("rogue_ja3") is True or tls_meta.get("rogue_jarm") is True:
            tls_reasons.append("rogue_ja3_or_jarm")

        cert_names: list[str] = []
        raw_san = tls_meta.get("subject_an") or tls_meta.get("san")
        if isinstance(raw_san, list):
            cert_names.extend(str(n).strip().lower().rstrip(".") for n in raw_san if str(n).strip())
        raw_cn = tls_meta.get("subject_cn") or tls_meta.get("cn")
        if isinstance(raw_cn, str) and raw_cn.strip():
            cert_names.append(raw_cn.strip().lower().rstrip("."))
        if cert_names and host:
            matched_host = any(
                cn == host or (cn.startswith("*.") and host.endswith(cn[1:]) and host.count(".") == cn.count("."))
                for cn in cert_names
            )
            if not matched_host and "sni_mismatched" not in tls_reasons:
                tls_reasons.append("san_cn_mismatch")

        if tls_reasons:
            findings.append({
                "rule": "net.tls.rogue_ja3_or_mismatched_sni",
                "severity": "high",
                "mitre": ["T1573.002"],
                "message": f"Rogue TLS / SNI mismatch on {host[:64]}: {', '.join(tls_reasons)}",
                "evidence": {
                    "reasons": tls_reasons,
                    "subject_cn": tls_meta.get("subject_cn"),
                    "ja3s": tls_meta.get("ja3s"),
                    "jarm_hash": tls_meta.get("jarm_hash"),
                },
            })

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "target": host,
        "target_kind": "domain",
        "dns_summary": {
            "tld": tld,
            "label_count": len(labels),
            "a_count": len(a_records),
            "mx_count": len(mx_records),
            "ttl": ttl_val,
            "punycode_labels": surf["punycode_labels"][:8],
            "scripts": surf["scripts"],
            "mixed_script_homograph": surf["mixed_script_homograph"],
        },
        "domain_surface": surf,
        "iocs": extract_iocs(host),
        "external_probes": {
            "subfinder": subfinder_probe,
            "dnsx": dnsx_probe,
            "tlsx": tlsx_probe,
        },
        "findings": findings,
        "decision": _decide(findings),
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
    }


def _decide(findings: list[dict[str, Any]]) -> str:
    highs = sum(1 for f in findings if f.get("severity") == "high")
    meds = sum(1 for f in findings if f.get("severity") == "medium")
    if highs >= 1:
        return "block"
    if meds >= 2:
        return "warn"
    return "allow"


def analyze_network_target(
    target: str,
    *,
    records: Mapping[str, Any] | None = None,
    live_probe: bool = False,
    live_network: bool = False,
    timeout_s: float = 3,
) -> dict[str, Any]:
    """Classify and analyze any URL, IPv4, IPv6, or domain target."""
    eff_live = bool(live_probe or live_network)
    norm_target = refang_ioc_text(target if isinstance(target, str) else str(target or "")).strip()
    kind = classify_network_target(norm_target)
    if kind == "url":
        try:
            parsed = urlparse(norm_target)
            host = parsed.hostname or ""
        except ValueError:
            host = ""
        sub_kind = classify_network_target(host)
        if sub_kind in ("ipv4", "ipv6"):
            res = analyze_ip_target(host, live_probe=eff_live, timeout_s=timeout_s)
            res["target_kind"] = "url"
            return res
        if sub_kind == "domain":
            res = analyze_dns_records(host, records=records, live_network=eff_live, timeout_s=timeout_s)
            res["target_kind"] = "url"
            return res
        if host and "." in host:
            res = analyze_dns_records(host, records=records, live_network=eff_live, timeout_s=timeout_s)
            res["target_kind"] = "url"
            return res
    if kind in ("ipv4", "ipv6"):
        return analyze_ip_target(norm_target, live_probe=eff_live, timeout_s=timeout_s)
    if kind == "domain":
        return analyze_dns_records(norm_target, records=records, live_network=eff_live, timeout_s=timeout_s)
    safe_target = str(target).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or "artifact"
    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "target": safe_target,
        "target_kind": "not_network",
        "findings": [],
        "decision": "inconclusive",
        "elapsed_ms": 0,
    }


def _extract_network_target(raw_input: str) -> str:
    candidate = str(raw_input or "").strip()
    if not candidate:
        return "example.com"
    p = Path(candidate)
    try:
        is_reg = p.is_file()
    except OSError:
        is_reg = False
    if not is_reg:
        return candidate
    try:
        with p.open("rb") as fh:
            raw_head = fh.read(1024)
    except OSError:
        return "example.com"
    if b"\x00" in raw_head:
        return "example.com"
    tokens = raw_head.decode("utf-8", errors="ignore").split()
    if tokens:
        tok = refang_ioc_text(tokens[0].strip("\"'<>.,;")).strip()
        if tok and all(ch >= " " for ch in tok):
            return tok
    return "example.com"


@REG.tool
def audit_ip_domain_recon(
    f: Annotated[tools_re.ArtifactPath, Domain("domain")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:net_recon")]:
    """Offline IP, domain, and DNS reconnaissance analyzer (`live_network=False`)."""
    target_str = _extract_network_target(str(f))
    report = analyze_network_target(target_str, live_network=False)
    return FindingsDoc(
        findings=dicts_to_findings(report.get("findings") or (), source_tool="ip_domain_recon_analyzer"),
        authority="enrichment",
    )


tools_re.TOOL_P90["audit_ip_domain_recon"] = None


def _run_self_check() -> dict[str, Any]:
    started = time.perf_counter()

    # 1. Target classification (zero network I/O)
    assert classify_network_target("https://example.org/login") == "url"
    assert classify_network_target("198.51.100.42") == "ipv4"
    assert classify_network_target("2001:db8::1") == "ipv6"
    assert classify_network_target("api.example.org") == "domain"
    assert classify_network_target("sample.exe") == "not_network"
    assert classify_network_target("/var/data/file.pdf") == "not_network"
    assert classify_network_target("hxxps://evil[.]tk/login") == "url"
    assert classify_network_target("evil[.]tk") == "domain"
    assert classify_network_target("169[.]254[.]169[.]254") == "ipv4"
    assert classify_network_target("xn--pple-43d.com") == "domain"

    # 2. IP scope checks (RFC1918 vs loopback vs public)
    r_priv = analyze_ip_target("10.0.0.5", live_probe=False)
    assert r_priv["ip_info"]["scope"] == "private_rfc1918" and r_priv["findings"] == []
    r_loop = analyze_ip_target("127.0.0.1", live_probe=False)
    assert r_loop["ip_info"]["scope"] == "loopback" and r_loop["findings"] == []
    r_pub = analyze_ip_target("1.1.1.1", live_probe=False)
    assert r_pub["ip_info"]["scope"] == "public"
    assert [f["rule"] for f in r_pub["findings"]] == ["net.ip.untrusted_public_c2_endpoint"]

    # 3. DNS tunneling + high-abuse TLD + fast-flux + missing SPF/DMARC (offline!)
    tunnel_dom = "a9f4c2e8b1d7036f5a2c8e1d9b4f7a0e3c6d8b2f1a9e.beacon.xyz"
    ff_records = {
        "A": [f"198.51.100.{i}" for i in range(1, 8)],
        "ttl": 30,
        "MX": ["10 mail.beacon.xyz"],
        "TXT": ["google-site-verification=none"],
    }
    r_dns = analyze_dns_records(tunnel_dom, records=ff_records, live_probe=False)
    rules = sorted({f["rule"] for f in r_dns["findings"]})
    assert r_dns["decision"] == "block", r_dns
    assert "net.dns.tunneling_or_dga" in rules
    assert "net.dns.fast_flux_or_missing_auth" in rules
    assert "net.ip.untrusted_public_c2_endpoint" in rules

    # 4. Clean domain with valid SPF+DMARC and normal TTL
    clean_records = {
        "A": ["93.184.216.34"],
        "ttl": 3600,
        "MX": ["10 mx.example.org"],
        "TXT": ["v=spf1 -all", "v=DMARC1; p=reject"],
    }
    r_clean = analyze_dns_records("example.org", records=clean_records, live_probe=False)
    assert r_clean["decision"] == "allow" and r_clean["findings"] == []

    # 4b. Metadata IP/hostname + defanged/IOC/homoglyph surface (offline, bounded)
    r_meta = analyze_ip_target("169[.]254[.]169[.]254", live_probe=False)
    assert r_meta["ip_info"]["is_metadata"] is True
    assert "net.ip.metadata_service_target" in {f["rule"] for f in r_meta["findings"]}
    assert r_meta["decision"] == "block"
    r_meta_host = analyze_dns_records("metadata.google.internal", records={}, live_probe=False)
    assert "net.ip.metadata_service_target" in {f["rule"] for f in r_meta_host["findings"]}
    r_idn = analyze_dns_records("p\u0430ypal.com", records={}, live_probe=False)
    assert "net.domain.homoglyph_or_punycode" in {f["rule"] for f in r_idn["findings"]}
    assert r_idn["decision"] == "block"
    r_puny = analyze_dns_records("xn--pple-43d.com", records={}, live_probe=False)
    assert "net.domain.homoglyph_or_punycode" in {f["rule"] for f in r_puny["findings"]}
    r_url_meta = analyze_network_target("hxxps://169[.]254[.]169[.]254/latest/meta-data/", live_probe=False)
    assert r_url_meta["target_kind"] == "url"
    assert "net.ip.metadata_service_target" in {f["rule"] for f in r_url_meta["findings"]}
    ioc_res = analyze_ioc_text(
        "hxxps://evil[.]tk/a 169[.]254[.]169[.]254 198[.]51[.]100[.]42 "
        "https://xn--pple-43d.example.com https://p\u0430ypal.invalid/x"
    )
    assert "https://evil.tk/a" in ioc_res["iocs"]["urls"]
    assert "evil.tk" in ioc_res["iocs"]["suspicious_tld_domains"]
    assert "169.254.169.254" in ioc_res["iocs"]["metadata_targets"]
    assert "198.51.100.42" in ioc_res["iocs"]["ipv4"]
    assert bool(ioc_res["iocs"]["homoglyph_domains"])
    ioc_bounded = extract_iocs("https://a.invalid/x " * 500, max_items=5)
    assert len(ioc_bounded["urls"]) <= 5 and len(ioc_bounded["domains"]) <= 5

    # 5. Offline external probe safety checks (zero network I/O when live_network=False)
    assert r_clean["external_probes"]["subfinder"]["status"] == "skipped_offline"
    assert r_clean["external_probes"]["dnsx"]["status"] == "skipped_offline"
    assert r_clean["external_probes"]["tlsx"]["status"] == "skipped_offline"
    assert r_pub["external_probes"]["tlsx"]["status"] == "skipped_offline"

    assert "audit_ip_domain_recon" in REG.nodes
    assert "audit_ip_domain_recon" in tools_re.TOOL_P90
    with tempfile.TemporaryDirectory() as tmp_d:
        dom_file = Path(tmp_d) / "target.domain"
        dom_file.write_text(f"{tunnel_dom}\n", encoding="utf-8")
        bin_file = Path(tmp_d) / "probe.bin"
        bin_file.write_bytes(b"\x00\xff\xfe")
        doc_dom = audit_ip_domain_recon(tools_re.ArtifactPath(str(dom_file)))
        doc_bin = audit_ip_domain_recon(tools_re.ArtifactPath(str(bin_file)))
        doc_raw = audit_ip_domain_recon(tools_re.ArtifactPath(tunnel_dom))
        assert getattr(doc_dom, "authority", None) == "enrichment"
        assert any(f.rule == "net.dns.tunneling_or_dga" for f in doc_dom.findings)
        assert doc_bin.findings == []
        assert any(f.rule == "net.dns.tunneling_or_dga" for f in doc_raw.findings)

    return {
        "self_check": "PASS",
        "schema": SCHEMA_VERSION,
        "classifications_ok": True,
        "ip_scopes_ok": True,
        "dns_rules_fired": rules,
        "clean_findings": len(r_clean["findings"]),
        "subfinder_available": r_clean["external_probes"]["subfinder"]["available"],
        "dnsx_available": r_clean["external_probes"]["dnsx"]["available"],
        "tlsx_available": r_clean["external_probes"]["tlsx"]["available"],
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pure-stdlib IP, Domain & DNS Reconnaissance Analyzer.",
    )
    parser.add_argument("target", nargs="?", help="URL, IPv4, IPv6, or domain name to analyze.")
    parser.add_argument("--live", action="store_true", help="Enable bounded live DNS/PTR/TLS probes (off by default).")
    parser.add_argument("--timeout", type=float, default=3, help="Socket timeout in seconds for --live probes.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run offline deterministic self-check.")
    opts = parser.parse_args(argv)

    if opts.self_check:
        report = _run_self_check()
    else:
        if not opts.target:
            parser.error("target IP or domain is required unless --self-check is specified")
        report = analyze_network_target(opts.target, live_probe=opts.live, timeout_s=opts.timeout)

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
