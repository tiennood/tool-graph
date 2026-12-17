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
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlparse

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

__all__ = [
    "SCHEMA_VERSION",
    "analyze_dns_records",
    "analyze_ip_target",
    "analyze_network_target",
    "audit_ip_domain_recon",
    "classify_network_target",
    "discover_dnsx_binary",
    "discover_subfinder_binary",
    "discover_tlsx_binary",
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

_HIGH_ABUSE_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "icu", "buzz", "click", "onion",
})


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
    except Exception:  # noqa: BLE001
        pass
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
    """Classify `target` into 'url', 'ipv4', 'ipv6', 'domain', or 'not_network'."""
    if not isinstance(target, str):
        return "not_network"
    raw = target.strip()
    if not raw or any(ch.isspace() for ch in raw):
        return "not_network"
    if "\\" in raw or raw.startswith(("/", "./", "../")):
        return "not_network"

    # URL check (explicit scheme://netloc)
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme.lower() in _URL_SCHEMES and parsed.netloc:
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
    if tld in _FILE_LIKE_EXTS or not _TLD_RE.match(tld):
        return "not_network"
    if all(_DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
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
    cleaned = ip_str.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    ip_obj = ipaddress.ip_address(cleaned)
    scope = _classify_ip_scope(ip_obj)

    findings: list[dict[str, Any]] = []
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
    host = str(domain or "").strip().lower().rstrip(".")
    labels = [lbl for lbl in host.split(".") if lbl]
    tld = labels[-1] if labels else ""

    findings: list[dict[str, Any]] = []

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
    if tld in _HIGH_ABUSE_TLDS:
        findings.append({
            "rule": "net.ip.untrusted_public_c2_endpoint",
            "severity": "medium",
            "mitre": ["T1583.001"],
            "message": f"Domain uses high-abuse TLD '.{tld}'",
            "evidence": {"tld": tld},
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
        },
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
    kind = classify_network_target(target)
    if kind == "url":
        parsed = urlparse(target.strip())
        host = parsed.hostname or ""
        sub_kind = classify_network_target(host)
        if sub_kind in ("ipv4", "ipv6"):
            res = analyze_ip_target(host, live_probe=eff_live, timeout_s=timeout_s)
            res["target_kind"] = "url"
            return res
        if sub_kind == "domain":
            res = analyze_dns_records(host, records=records, live_network=eff_live, timeout_s=timeout_s)
            res["target_kind"] = "url"
            return res
    if kind in ("ipv4", "ipv6"):
        return analyze_ip_target(target, live_probe=eff_live, timeout_s=timeout_s)
    if kind == "domain":
        return analyze_dns_records(target, records=records, live_network=eff_live, timeout_s=timeout_s)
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


_VALID_SEVERITIES = frozenset({"info", "low", "medium", "high"})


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
        tok = tokens[0].strip("\"'<>.,;")
        if tok and all(ch >= " " for ch in tok):
            return tok
    return "example.com"


def _to_findings(raw_items: Any) -> list[Finding]:
    out: list[Finding] = []
    for item in raw_items or ():
        if not isinstance(item, dict):
            continue
        rule = str(item.get("rule") or "net.unknown").strip() or "net.unknown"
        raw_sev = str(item.get("severity") or "info").strip().lower()
        sev = "high" if raw_sev == "critical" else (raw_sev if raw_sev in _VALID_SEVERITIES else "info")
        msg = str(item.get("message") or "").strip() or f"{rule} matched"
        raw_ev = item.get("evidence")
        ev: dict[str, Any] = dict(raw_ev) if isinstance(raw_ev, dict) else {}
        if item.get("mitre") and "mitre" not in ev:
            ev["mitre"] = item["mitre"]
        out.append(Finding(rule=rule, severity=sev, message=msg, evidence=ev))
    return out


@REG.tool
def audit_ip_domain_recon(
    f: Annotated[tools_re.ArtifactPath, Domain("domain")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:net_recon")]:
    """Offline IP, domain, and DNS reconnaissance analyzer (`live_network=False`)."""
    target_str = _extract_network_target(str(f))
    report = analyze_network_target(target_str, live_network=False)
    return FindingsDoc(findings=_to_findings(report.get("findings")), authority="enrichment")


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
