"""apk_cert_c2_extractor.py -- APK X.509 signing certificate & DEX/.so C2 endpoint extractor.

Inspects Android APK signing metadata (`META-INF/*.RSA|*.DSA|*.EC` PKCS#7 DER + APK Signing
Block v2/v3 magic `"APK Sig Block 42"`) and scans all `classes*.dex` and `lib/*/*.so` entries
in-memory (bounded reads, zero unbounded disk extraction, zero hand-tuned weights, zero PII):
  * `apk.cert.debug_or_resigned` (`medium`): Android Debug signing key (`CN=Android Debug`)
    or v1-only APK missing APK Signing Block v2/v3 with self-signed dev certificate.
  * `apk.cert.suspicious_self_signed_repackage` (`high`, MITRE `T1553.002`): self-signed
    certificate whose Subject/Org contradicts a known official vendor package namespace
    from `AndroidManifest.xml`, or a debug signing key on a release-named package.
  * `apk.c2.hardcoded_endpoint_or_webhook` (`high`): Discord webhooks, Telegram bot API URLs,
    raw non-private IPv4:port C2 endpoints, or hardcoded executor/key-bypass API endpoints
    embedded inside `.dex` or `.so` binaries (filtering standard Android/W3C/Google namespaces).

CLI:
    python apk_cert_c2_extractor.py [<file.apk>] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import struct
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "extract_apk_cert_and_c2",
    "main",
]

SCHEMA_VERSION = "rewb.apk_cert_c2.v1"

_APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
_MAX_DEX_FILES = 16
_MAX_SO_FILES = 32
_MAX_MEMBER_BYTES = 16 * 1024 * 1024
_MAX_CERT_BYTES = 512 * 1024
_MAX_MANIFEST_BYTES = 2 * 1024 * 1024

_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_PLAIN_MANIFEST_PKG_RE = re.compile(
    rb'<manifest\b[^>]*\bpackage\s*=\s*["\']([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)["\']'
)
_FALLBACK_DN_RE = re.compile(r"(CN=[A-Za-z0-9 ._-]{2,64}(?:,[A-Z]{1,2}=[A-Za-z0-9 ._-]{1,64}){0,5})")

_KNOWN_VENDOR_CERT_TOKENS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("com.roblox.", ("roblox",)),
    ("com.google.", ("google", "android")),
    ("com.whatsapp", ("whatsapp", "meta", "facebook")),
    ("com.facebook.", ("facebook", "meta")),
    ("com.instagram.", ("instagram", "facebook", "meta")),
    ("com.microsoft.", ("microsoft",)),
    ("com.mojang.", ("mojang", "microsoft")),
    ("com.supercell.", ("supercell",)),
    ("com.tencent.", ("tencent",)),
    ("com.garena.", ("garena", "sea")),
    ("com.activision.", ("activision", "blizzard")),
    ("com.spotify.", ("spotify",)),
    ("org.telegram.", ("telegram",)),
    ("com.discord", ("discord",)),
)
_DEBUG_PKG_TOKENS = ("debug", "example", "sample", "demo", "dev", "local", "sandbox")

_URL_RE = re.compile(rb"(?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,220}")
_RAW_IPV4_PORT_RE = re.compile(
    rb"(?<![0-9.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}):([1-9]\d{1,4})(?![0-9])"
)
_DISCORD_WEBHOOK_RE = re.compile(rb"discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{8,}", re.IGNORECASE)
_TELEGRAM_BOT_RE = re.compile(rb"api\.telegram\.org/bot[0-9A-Za-z:_-]{8,}", re.IGNORECASE)
_EXECUTOR_API_RE = re.compile(
    rb"https?://[A-Za-z0-9.-]{3,120}/(?:api/)?(?:keyless|bypass|executor|checkkey|getkey|hwids?)\b",
    re.IGNORECASE,
)

_BENIGN_HOST_SUFFIXES = (
    "schemas.android.com",
    "www.w3.org",
    "w3.org",
    "ns.adobe.com",
    "xml.org",
    "apache.org",
    "googleapis.com",
    "google.com",
    "gstatic.com",
    "android.com",
    "ietf.org",
    "openssl.org",
    "example.com",
    "example.org",
    "localhost",
    "java.sun.com",
    "xmlns.com",
    "purl.org",
)


def _safe_basename(raw: str | Path) -> str:
    text = str(raw).replace("\\", "/").rstrip("/")
    return text.rsplit("/", 1)[-1] if "/" in text else (text or "app.apk")


def _check_apk_sig_block_v2_v3(path: Path) -> bool:
    """Check for APK Signing Block v2/v3 magic immediately before the ZIP Central Directory."""
    try:
        file_size = path.stat().st_size
        if file_size < 64:
            return False
        tail_len = min(file_size, 65557)
        with path.open("rb") as fh:
            fh.seek(file_size - tail_len)
            tail = fh.read(tail_len)
            eocd_pos = tail.rfind(b"PK\x05\x06")
            if eocd_pos < 0 or eocd_pos + 22 > len(tail):
                return False
            cd_offset = struct.unpack_from("<I", tail, eocd_pos + 16)[0]
            if cd_offset < 24 or cd_offset > file_size:
                return False
            fh.seek(cd_offset - 16)
            return fh.read(16) == _APK_SIG_BLOCK_MAGIC
    except OSError:
        return False


def _decode_axml_string_pool(raw: bytes, chunk_start: int, header_size: int, chunk_size: int) -> list[str]:
    """Decode Android binary XML (AXML) ResStringPool chunk into a list of strings."""
    if chunk_start + 28 > len(raw) or chunk_size < 28:
        return []
    str_count, _style_count, flags, strings_start = struct.unpack_from("<IIII", raw, chunk_start + 8)
    if str_count > 200_000:
        return []
    offsets_pos = chunk_start + header_size
    if offsets_pos + str_count * 4 > len(raw):
        return []
    is_utf8 = bool(flags & 0x0100)
    data_base = chunk_start + strings_start
    chunk_end = min(len(raw), chunk_start + chunk_size)
    out: list[str] = []
    for i in range(str_count):
        rel_off = struct.unpack_from("<I", raw, offsets_pos + i * 4)[0]
        pos = data_base + rel_off
        if pos >= chunk_end:
            out.append("")
            continue
        if is_utf8:
            b0 = raw[pos]
            pos += 2 if (b0 & 0x80) else 1
            if pos >= chunk_end:
                out.append("")
                continue
            b1 = raw[pos]
            if b1 & 0x80:
                if pos + 1 >= chunk_end:
                    out.append("")
                    continue
                byte_len = ((b1 & 0x7F) << 8) | raw[pos + 1]
                pos += 2
            else:
                byte_len = b1
                pos += 1
            out.append(raw[pos : min(chunk_end, pos + byte_len)].decode("utf-8", errors="replace"))
        else:
            if pos + 2 > chunk_end:
                out.append("")
                continue
            c0 = struct.unpack_from("<H", raw, pos)[0]
            if c0 & 0x8000:
                if pos + 4 > chunk_end:
                    out.append("")
                    continue
                c1 = struct.unpack_from("<H", raw, pos + 2)[0]
                char_len = ((c0 & 0x7FFF) << 16) | c1
                pos += 4
            else:
                char_len = c0
                pos += 2
            out.append(raw[pos : min(chunk_end, pos + char_len * 2)].decode("utf-16-le", errors="replace"))
    return out


def _extract_package_from_manifest(raw: bytes) -> str:
    """Extract `<manifest package="...">` from Android binary XML (AXML) or plain XML."""
    if not raw or len(raw) < 8:
        return ""
    if raw[:4] == b"\x03\x00\x08\x00":
        strings: list[str] = []
        pos = 8
        total = len(raw)
        while pos + 8 <= total:
            ctype, chdr, csize = struct.unpack_from("<HHI", raw, pos)
            if csize < 8 or pos + csize > total:
                break
            if ctype == 0x0001 and not strings:
                strings = _decode_axml_string_pool(raw, pos, chdr, csize)
            elif ctype == 0x0102 and strings and pos + 36 <= total:
                name_idx = struct.unpack_from("<i", raw, pos + 20)[0]
                if 0 <= name_idx < len(strings) and strings[name_idx] == "manifest":
                    attr_start, attr_size, attr_count = struct.unpack_from("<HHH", raw, pos + 24)
                    if attr_size >= 20 and attr_count <= 256:
                        abase = pos + 16 + attr_start
                        for idx in range(attr_count):
                            aoff = abase + idx * attr_size
                            if aoff + 20 > pos + csize:
                                break
                            aname_idx = struct.unpack_from("<i", raw, aoff + 4)[0]
                            if 0 <= aname_idx < len(strings) and strings[aname_idx] == "package":
                                raw_val = struct.unpack_from("<i", raw, aoff + 8)[0]
                                dtype = raw[aoff + 15]
                                data_val = struct.unpack_from("<i", raw, aoff + 16)[0]
                                cand = ""
                                if 0 <= raw_val < len(strings):
                                    cand = strings[raw_val].strip()
                                elif dtype == 3 and 0 <= data_val < len(strings):
                                    cand = strings[data_val].strip()
                                if _PKG_RE.fullmatch(cand):
                                    return cand
            pos += csize
        return ""
    m = _PLAIN_MANIFEST_PKG_RE.search(raw[:8192])
    if m:
        cand = m.group(1).decode("ascii", errors="ignore").strip()
        if _PKG_RE.fullmatch(cand):
            return cand
    return ""


def _check_repackage_mismatch(package_name: str, cert_info: dict[str, Any]) -> dict[str, Any] | None:
    """Return structured evidence if cert Subject/Org contradicts vendor package or uses debug cert on release pkg."""
    pkg = package_name.strip().lower()
    if not pkg:
        return None
    subj = str(cert_info.get("subject") or "")
    iss = str(cert_info.get("issuer") or "")
    cert_text = f"{subj} {iss}".lower()
    if cert_info.get("present") and cert_info.get("is_self_signed"):
        for prefix, expected_tokens in _KNOWN_VENDOR_CERT_TOKENS:
            if pkg == prefix.rstrip(".") or pkg.startswith(prefix):
                if not any(tok in cert_text for tok in expected_tokens):
                    return {
                        "reason": "self_signed_vendor_mismatch",
                        "package_name": package_name,
                        "matched_prefix": prefix,
                        "expected_vendor_tokens": list(expected_tokens),
                        "subject": subj,
                        "sha256": str(cert_info.get("sha256") or "")[:32],
                        "mitre": ["T1553.002"],
                    }
                break
    if cert_info.get("is_debug_cert") and not any(tok in pkg for tok in _DEBUG_PKG_TOKENS):
        return {
            "reason": "debug_cert_on_release_package",
            "package_name": package_name,
            "subject": subj,
            "sha256": str(cert_info.get("sha256") or "")[:32],
            "mitre": ["T1553.002"],
        }
    return None


def _parse_pkcs7_cert(raw_cert: bytes) -> dict[str, Any]:
    """Parse DER PKCS#7 certificate block via cryptography (with pure-stdlib fallback)."""
    cert_sha256 = hashlib.sha256(raw_cert).hexdigest()
    subject = ""
    issuer = ""
    is_self_signed = False
    is_debug_cert = False

    try:
        from cryptography.hazmat.primitives import hashes  # noqa: PLC0415
        from cryptography.hazmat.primitives.serialization import pkcs7  # noqa: PLC0415

        certs = pkcs7.load_der_pkcs7_certificates(raw_cert)
        if certs:
            c0 = certs[0]
            subject = c0.subject.rfc4514_string()
            issuer = c0.issuer.rfc4514_string()
            cert_sha256 = c0.fingerprint(hashes.SHA256()).hex()
            is_self_signed = subject == issuer
    except Exception:
        # Pure-stdlib fallback: inspect printable ASCII tokens in DER bytes
        ascii_blob = raw_cert.decode("latin-1", errors="ignore")
        dn_match = _FALLBACK_DN_RE.search(ascii_blob)
        if dn_match:
            subject = dn_match.group(1)
            issuer = subject
            is_self_signed = True
        elif "Android Debug" in ascii_blob:
            subject = "CN=Android Debug"
            issuer = "CN=Android Debug"
            is_self_signed = True

    low_subj = subject.lower()
    if "android debug" in low_subj or "cn=debug" in low_subj or "ou=debug" in low_subj:
        is_debug_cert = True

    return {
        "present": True,
        "subject": subject,
        "issuer": issuer,
        "sha256": cert_sha256,
        "is_self_signed": is_self_signed,
        "is_debug_cert": is_debug_cert,
    }


def _is_benign_url(url: str) -> bool:
    m = re.match(r"^(?:https?|wss?)://([^/:?#]+)", url, re.IGNORECASE)
    if not m:
        return True
    host = m.group(1).lower().strip(".")
    return any(host == suf or host.endswith(f".{suf}") for suf in _BENIGN_HOST_SUFFIXES)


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


def _scan_blob_endpoints(blob: bytes) -> dict[str, set[str]]:
    webhooks: set[str] = set()
    telegram_urls: set[str] = set()
    executor_urls: set[str] = set()
    public_ip_ports: set[str] = set()
    external_urls: set[str] = set()

    for m in _DISCORD_WEBHOOK_RE.finditer(blob):
        # Redact trailing webhook token segment to avoid leaking credentials
        raw = m.group(0).decode("ascii", errors="replace")
        parts = raw.split("/")
        if len(parts) >= 4:
            webhooks.add("/".join(parts[:4]) + "/<redacted>")
    for _m in _TELEGRAM_BOT_RE.finditer(blob):
        telegram_urls.add("api.telegram.org/bot<redacted>")
    for m in _EXECUTOR_API_RE.finditer(blob):
        executor_urls.add(m.group(0).decode("ascii", errors="replace"))
    for m in _RAW_IPV4_PORT_RE.finditer(blob):
        ip_s = m.group(1).decode("ascii", errors="replace")
        port_s = m.group(2).decode("ascii", errors="replace")
        port_i = int(port_s)
        if 1 <= port_i <= 65535 and _is_public_ipv4(ip_s):
            public_ip_ports.add(f"{ip_s}:{port_i}")
    for m in _URL_RE.finditer(blob):
        u = m.group(0).decode("ascii", errors="replace").rstrip(".,;'\")")
        if _is_benign_url(u):
            continue
        u = re.sub(r"(discord(?:app)?\.com/api/webhooks/\d+)/[A-Za-z0-9_-]+", r"\1/<redacted>", u, flags=re.IGNORECASE)
        u = re.sub(r"(api\.telegram\.org/bot)[0-9A-Za-z:_-]+", r"\1<redacted>", u, flags=re.IGNORECASE)
        external_urls.add(u[:160])

    return {
        "webhooks": webhooks,
        "telegram_urls": telegram_urls,
        "executor_urls": executor_urls,
        "public_ip_ports": public_ip_ports,
        "external_urls": external_urls,
    }


def extract_apk_cert_and_c2(
    apk_path: str | Path,
    *,
    max_dex: int = _MAX_DEX_FILES,
    max_so: int = _MAX_SO_FILES,
) -> dict[str, Any]:
    """Extract APK signing certificate metadata and scan DEX/.so entries for C2/webhook endpoints."""
    started = time.perf_counter()
    target = Path(apk_path)
    if not target.is_file():
        raise FileNotFoundError(f"APK not found: {target.name}")

    basename = _safe_basename(target)
    has_v2_v3 = _check_apk_sig_block_v2_v3(target)

    cert_info: dict[str, Any] = {
        "present": False,
        "subject": "",
        "issuer": "",
        "sha256": "",
        "is_self_signed": False,
        "is_debug_cert": False,
        "has_v2_v3_block": has_v2_v3,
    }

    all_webhooks: set[str] = set()
    all_telegram: set[str] = set()
    all_executor: set[str] = set()
    all_ip_ports: set[str] = set()
    all_ext_urls: set[str] = set()
    dex_scanned = 0
    so_scanned = 0
    dex_total = 0
    so_total = 0
    package_name = ""

    with zipfile.ZipFile(target, "r") as zf:
        infos = zf.infolist()
        for info in infos:
            norm = info.filename.replace("\\", "/")
            if ".." in norm.split("/"):
                continue
            if not package_name and norm == "AndroidManifest.xml" and 0 < info.file_size <= _MAX_MANIFEST_BYTES:
                package_name = _extract_package_from_manifest(zf.read(info)[:_MAX_MANIFEST_BYTES])
            up = norm.upper()
            if (
                not cert_info["present"]
                and up.startswith("META-INF/")
                and up.endswith((".RSA", ".DSA", ".EC"))
                and 0 < info.file_size <= _MAX_CERT_BYTES
            ):
                parsed = _parse_pkcs7_cert(zf.read(info)[:_MAX_CERT_BYTES])
                cert_info.update(parsed)
                cert_info["has_v2_v3_block"] = has_v2_v3

        for info in infos:
            norm = info.filename.replace("\\", "/")
            if ".." in norm.split("/") or info.file_size <= 0 or info.file_size > _MAX_MEMBER_BYTES:
                continue
            low = norm.lower()
            dex_member = low.endswith(".dex") and "/" not in low
            so_member = low.startswith("lib/") and low.endswith(".so")
            if dex_member:
                dex_total += 1
            if so_member:
                so_total += 1
            is_dex = dex_member and dex_scanned < max_dex
            is_so = so_member and so_scanned < max_so
            if not (is_dex or is_so):
                continue
            if is_dex:
                dex_scanned += 1
            else:
                so_scanned += 1
            blob = zf.read(info)[:_MAX_MEMBER_BYTES]
            hits = _scan_blob_endpoints(blob)
            all_webhooks.update(hits["webhooks"])
            all_telegram.update(hits["telegram_urls"])
            all_executor.update(hits["executor_urls"])
            all_ip_ports.update(hits["public_ip_ports"])
            all_ext_urls.update(hits["external_urls"])

    findings: list[dict[str, Any]] = []

    if cert_info["is_debug_cert"] or (cert_info["present"] and not has_v2_v3 and cert_info["is_self_signed"]):
        findings.append({
            "rule": "apk.cert.debug_or_resigned",
            "severity": "medium",
            "message": f"APK {basename} uses a debug signing key or v1-only self-signed certificate",
            "evidence": {
                "subject": cert_info["subject"],
                "sha256": cert_info["sha256"][:32],
                "is_debug_cert": cert_info["is_debug_cert"],
                "has_v2_v3_block": has_v2_v3,
            },
        })

    repack_ev = _check_repackage_mismatch(package_name, cert_info)
    if repack_ev is not None:
        findings.append({
            "rule": "apk.cert.suspicious_self_signed_repackage",
            "severity": "high",
            "message": f"APK {basename} ({package_name}) signed with suspicious self-signed or debug certificate mismatching vendor",
            "evidence": repack_ev,
        })

    if all_webhooks or all_telegram or all_executor or all_ip_ports:
        ev: dict[str, Any] = {}
        if all_webhooks:
            ev["discord_webhooks"] = sorted(all_webhooks)[:8]
        if all_telegram:
            ev["telegram_bots"] = sorted(all_telegram)[:8]
        if all_executor:
            ev["executor_endpoints"] = sorted(all_executor)[:8]
        if all_ip_ports:
            ev["raw_ipv4_endpoints"] = sorted(all_ip_ports)[:12]
        findings.append({
            "rule": "apk.c2.hardcoded_endpoint_or_webhook",
            "severity": "high",
            "message": f"APK {basename} embeds hardcoded C2/webhook/executor endpoint(s) in DEX or native .so",
            "evidence": ev,
        })

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "artifact_name": basename,
        "package_name": package_name,
        "certificate": cert_info,
        "dex_scanned": dex_scanned,
        "so_scanned": so_scanned,
        "external_url_count": len(all_ext_urls),
        "external_urls": sorted(all_ext_urls),
        "external_urls_sample": sorted(all_ext_urls)[:16],
        "coverage": {
            "dex_total": dex_total,
            "dex_scanned": dex_scanned,
            "dex_scan_complete": dex_scanned == dex_total,
            "so_total": so_total,
            "so_scanned": so_scanned,
            "so_scan_complete": so_scanned == so_total,
            "max_dex": max_dex,
            "max_so": max_so,
        },
        "findings": findings,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def _self_check() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="apk_cert_c2_sc_") as td:
        tmp = Path(td)

        # 1. Malicious debug-signed APK with Discord webhook + raw public IPv4 C2 + executor API
        mal_apk = tmp / "modded_c2.apk"
        dex_blob = (
            b"dex\n035\x00"
            + b"\x00" * 64
            + b"https://discord.com/api/webhooks/1234567890/syntheticPlaceholderToken\x00"
            + b"https://api.modexec.invalid/api/getkey\x00"
            + b"http://schemas.android.com/apk/res/android\x00"
        )
        so_blob = b"\x7fELF\x02\x01\x01" + b"\x00" * 32 + b"198.51.100.42:4444\x00127.0.0.1:8080\x00"
        with zipfile.ZipFile(mal_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b'<manifest package="com.vendor.releaseapp"></manifest>')
            zf.writestr("META-INF/CERT.RSA", b"\x30\x82\x00\x20CN=Android Debug\x00")
            zf.writestr("classes.dex", dex_blob)
            zf.writestr("lib/arm64-v8a/libnet.so", so_blob)
        mal_res = extract_apk_cert_and_c2(mal_apk)
        mal_rules = {f["rule"] for f in mal_res["findings"]}

        # 2. Repackaged official-vendor APK signed by unrelated self-signed cert
        repack_apk = tmp / "repackaged_vendor.apk"
        with zipfile.ZipFile(repack_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b'<manifest package="com.roblox.client"></manifest>')
            zf.writestr("META-INF/CERT.RSA", b"\x30\x82\x00\x20CN=Unofficial Modder,O=ModOrg\x00")
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
        repack_res = extract_apk_cert_and_c2(repack_apk)
        repack_rules = {f["rule"] for f in repack_res["findings"]}

        # 3. Clean APK matching official vendor org (0 FP)
        clean_apk = tmp / "clean_release.apk"
        with zipfile.ZipFile(clean_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b'<manifest package="com.roblox.client"></manifest>')
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32 + b"http://schemas.android.com/apk/res/android\x00")
        clean_res = extract_apk_cert_and_c2(clean_apk)

        pii_clean = td not in json.dumps(mal_res) and "syntheticPlaceholderToken" not in json.dumps(mal_res)
        ok = (
            mal_res["schema"] == SCHEMA_VERSION
            and {
                "apk.cert.debug_or_resigned",
                "apk.cert.suspicious_self_signed_repackage",
                "apk.c2.hardcoded_endpoint_or_webhook",
            }
            <= mal_rules
            and "apk.cert.suspicious_self_signed_repackage" in repack_rules
            and repack_res["package_name"] == "com.roblox.client"
            and len(clean_res["findings"]) == 0
            and pii_clean
            and len(mal_res["external_urls"]) == mal_res["external_url_count"]
            and mal_res["coverage"]["dex_scan_complete"]
            and mal_res["coverage"]["so_scan_complete"]
        )
        return {
            "schema": SCHEMA_VERSION,
            "pass": ok,
            "malicious_rules": sorted(mal_rules),
            "repack_rules": sorted(repack_rules),
            "clean_findings": len(clean_res["findings"]),
            "pii_clean": pii_clean,
            "elapsed_ms": mal_res["elapsed_ms"],
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="APK X.509 signing certificate & DEX/.so C2 endpoint extractor.")
    parser.add_argument("apk", nargs="?", default=None, help="Path to APK file")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON")
    parser.add_argument("--self-check", action="store_true", help="Run built-in synthetic APK self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        res = _self_check()
        print(json.dumps(res, indent=None if args.compact else 2))
        return 0 if res["pass"] else 1

    if not args.apk:
        parser.error("apk path is required unless --self-check is passed")

    res = extract_apk_cert_and_c2(args.apk)
    print(json.dumps(res, indent=None if args.compact else 2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
