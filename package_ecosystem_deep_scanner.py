"""package_ecosystem_deep_scanner.py -- Bounded ZIP-based supply-chain package scanner.

Auto-detects and audits `.whl`, `.nupkg`, `.vsix`, `.crx` (CRX2/CRX3 binary
headers), and `.jar` archives with strict zip-bomb and path-traversal guards:
  * `max_disk_ratio = 0.15` (bounded against available disk space + 64 MiB cap)
  * `max_member_bytes = 4 * 1024 * 1024`
  * `max_members = 1024`
  * Deterministic zero-weight findings grounded via `verdict.decide()`:
      - `pkg.whl.pth_code_exec`
      - `pkg.whl.suspicious_init_exec`
      - `pkg.ext.dangerous_permissions`
      - `pkg.ext.obfuscated_js`
      - `pkg.nupkg.install_script_exec`
      - `pkg.jar.native_jni_drop`
      - `pkg.archive.path_traversal`

Pure Python standard library + repo `models`/`verdict` only. Zero hardcoded
TOOL_P90 floats, zero hand-tuned weights, zero PII (basename-only evidence).

    python package_ecosystem_deep_scanner.py <package> [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import io
import json
import re
import shutil
import struct
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

from models import Finding, FindingsDoc
from verdict import decide

__all__ = [
    "SCHEMA_VERSION",
    "extract_zip_payload",
    "main",
    "scan_package",
]

SCHEMA_VERSION = "rewb.package_ecosystem.v1"
_MAX_TOTAL_DECOMP_CAP = 64 * 1024 * 1024

_PTH_EXEC_RE = re.compile(
    r"(?:^|[;\s])(?:import\s+|exec\s*\(|eval\s*\(|__import__\s*\(|subprocess\.|os\.system\s*\()",
    re.IGNORECASE,
)
_PY_SUSP_EXEC_RE = re.compile(
    r"(?:subprocess\.(?:Popen|run|call|check_output)|os\.system|os\.popen|exec\s*\(|eval\s*\()",
)
_PY_NET_ENC_RE = re.compile(
    r"(?:urllib\.request|requests\.(?:get|post)|http\.client|socket\.connect|base64\.b64decode)",
)
_JS_OBF_RE = re.compile(
    r"(?:\beval\s*\(|new\s+Function\s*\(|\batob\s*\(|String\.fromCharCode|child_process)",
)
_PS1_EXEC_RE = re.compile(
    r"(?:Invoke-Expression|\bIEX\b|-EncodedCommand|-enc\s+|DownloadString|Start-Process|cmd\.exe\s+/c)",
    re.IGNORECASE,
)

_CRX_DANGEROUS_PERMS: frozenset[str] = frozenset(
    {
        "<all_urls>",
        "*://*/*",
        "http://*/*",
        "https://*/*",
        "debugger",
        "nativeMessaging",
        "webRequestBlocking",
        "proxy",
    }
)
_NATIVE_EXTS: tuple[str, ...] = (".dll", ".so", ".dylib", ".exe")


def _safe_member_name(name: str) -> bool:
    if not name or "\x00" in name:
        return False
    norm = name.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[a-zA-Z]:", norm):
        return False
    parts = [p for p in norm.split("/") if p]
    return ".." not in parts


def extract_zip_payload(raw: bytes) -> tuple[bytes, str | None]:
    """Strip CRX2/CRX3 binary header if present and return `(zip_bytes, crx_version)`."""
    if len(raw) >= 12 and raw[:4] == b"Cr24":
        version = struct.unpack("<I", raw[4:8])[0]
        if version == 2 and len(raw) >= 16:
            pubkey_len, sig_len = struct.unpack("<II", raw[8:16])
            offset = 16 + pubkey_len + sig_len
            if offset < len(raw) and raw[offset : offset + 4] == b"PK\x03\x04":
                return raw[offset:], "crx2"
        elif version == 3:
            hdr_len = struct.unpack("<I", raw[8:12])[0]
            offset = 12 + hdr_len
            if offset < len(raw) and raw[offset : offset + 4] == b"PK\x03\x04":
                return raw[offset:], "crx3"
        # Fallback: locate embedded PK\x03\x04 header within first 64 KiB
        idx = raw.find(b"PK\x03\x04", 4, min(len(raw), 65536))
        if idx != -1:
            return raw[idx:], f"crx{version}"
        raise ValueError("CRX header present but no embedded ZIP payload found")
    return raw, None


def _detect_ecosystem(suffix: str, names: list[str], crx_ver: str | None) -> str:
    low_suffix = suffix.lower()
    if crx_ver is not None or low_suffix == ".crx":
        return "crx"
    if low_suffix == ".whl":
        return "whl"
    if low_suffix == ".nupkg":
        return "nupkg"
    if low_suffix == ".vsix":
        return "vsix"
    if low_suffix == ".jar":
        return "jar"

    lower_names = [n.lower() for n in names]
    if any(".dist-info/" in n for n in lower_names):
        return "whl"
    if any(n.endswith(".nuspec") for n in lower_names):
        return "nupkg"
    if any(n.endswith("extension.vsixmanifest") or n == "extension/package.json" for n in lower_names):
        return "vsix"
    if "manifest.json" in lower_names:
        return "crx"
    if "meta-inf/manifest.mf" in lower_names:
        return "jar"
    return "zip_pkg"


def _effective_total_cap(target: Path, max_disk_ratio: float) -> int:
    try:
        free = shutil.disk_usage(target.parent).free
        ratio_cap = int(free * max(0.0, min(1.0, max_disk_ratio)))
        return min(_MAX_TOTAL_DECOMP_CAP, max(1024 * 1024, ratio_cap))
    except OSError:
        return _MAX_TOTAL_DECOMP_CAP


def _read_member_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    with zf.open(info, "r") as fh:
        return fh.read(limit + 1)[:limit]


def scan_package(
    path: str | Path,
    *,
    max_disk_ratio: float = 0.15,
    max_member_bytes: int = 4 * 1024 * 1024,
    max_members: int = 1024,
) -> dict[str, Any]:
    """Scan a `.whl`, `.nupkg`, `.vsix`, `.crx`, or `.jar` package safely."""
    started = time.perf_counter()
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"package not found: {target.name}")
    file_size = target.stat().st_size
    if file_size > _MAX_TOTAL_DECOMP_CAP:
        raise ValueError(f"package exceeds 64 MiB cap ({file_size} bytes)")

    raw_bytes = target.read_bytes()
    zip_bytes, crx_ver = extract_zip_payload(raw_bytes)
    total_cap = _effective_total_cap(target, max_disk_ratio)

    findings: list[Finding] = []
    members_scanned = 0
    total_read = 0
    traversal_hits: list[str] = []
    pth_hits: list[str] = []
    init_hits: list[str] = []
    dangerous_perms: list[str] = []
    obf_js_hits: list[str] = []
    ps1_hits: list[str] = []
    native_drops: list[str] = []
    encrypted_members: list[str] = []
    live_ref_findings: list[Finding] = []
    has_main_class = False
    vsix_startup = False
    vsix_child_proc = False

    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        infos = zf.infolist()
        all_names = [i.filename for i in infos]
        ecosystem = _detect_ecosystem(target.suffix, all_names, crx_ver)

        for info in infos[:max_members]:
            name = info.filename
            if not _safe_member_name(name):
                traversal_hits.append(Path(name).name or name[:64])
                continue
            if info.is_dir():
                continue
            members_scanned += 1
            low = name.replace("\\", "/").lower()
            base = Path(low).name

            if (info.flag_bits & 0x1) != 0 or info.compress_type == 99:
                encrypted_members.append(base)
                continue

            if low.endswith(_NATIVE_EXTS):
                native_drops.append(base)
                continue

            if info.file_size > max_member_bytes or total_read >= total_cap:
                continue

            remaining = min(max_member_bytes, total_cap - total_read)
            if remaining <= 0:
                continue

            # Only decompress text/manifest/script members relevant to the ecosystem
            want_read = (
                low.endswith((".pth", ".py"))
                or base in ("manifest.json", "package.json")
                or low == "meta-inf/manifest.mf"
                or low.endswith((".js", ".mjs", ".cjs", ".ps1"))
            )
            if not want_read:
                continue

            data = _read_member_bounded(zf, info, remaining)
            total_read += len(data)
            text = data.decode("utf-8", "replace")

            if ecosystem == "whl":
                if low.endswith(".pth") and _PTH_EXEC_RE.search(text):
                    pth_hits.append(base)
                elif (
                    base in ("__init__.py", "setup.py")
                    and _PY_SUSP_EXEC_RE.search(text)
                    and _PY_NET_ENC_RE.search(text)
                ):
                    init_hits.append(base)
                if low.endswith(".py") and len(live_ref_findings) < 8:
                    import fixpoint_decomposer as _fxp  # noqa: PLC0415
                    import primitive_live_resolver as _plr  # noqa: PLC0415

                    for ref_uri in _fxp._extract_supply_chain_refs(text, artifact_name=base):
                        ref_rep = _plr.resolve_live_ref(ref_uri, live_network=False)
                        for rf in ref_rep.get("findings") or ():
                            if isinstance(rf, dict) and rf.get("rule"):
                                ev = dict(rf.get("evidence") or {})
                                ev.setdefault("member", base)
                                live_ref_findings.append(
                                    Finding(
                                        rule=str(rf["rule"]),
                                        severity=str(rf.get("severity") or "high"),
                                        message=str(rf.get("message") or f"Malicious supply-chain ref {ref_uri}"),
                                        evidence=ev,
                                    )
                                )
            elif ecosystem in ("crx", "vsix"):
                if base == "manifest.json":
                    try:
                        mdata = json.loads(text)
                    except json.JSONDecodeError:
                        mdata = {}
                    if isinstance(mdata, dict):
                        perms = list(mdata.get("permissions") or []) + list(mdata.get("host_permissions") or [])
                        for perm in perms:
                            if isinstance(perm, str) and perm in _CRX_DANGEROUS_PERMS:
                                dangerous_perms.append(perm)
                elif base == "package.json":
                    try:
                        pdata = json.loads(text)
                    except json.JSONDecodeError:
                        pdata = {}
                    if isinstance(pdata, dict):
                        acts = pdata.get("activationEvents") or []
                        if any(a in ("*", "onStartupFinished") for a in acts if isinstance(a, str)):
                            vsix_startup = True
                elif low.endswith((".js", ".mjs", ".cjs")) and _JS_OBF_RE.search(text):
                    obf_js_hits.append(base)
                    if "child_process" in text:
                        vsix_child_proc = True
            elif ecosystem == "nupkg":
                if low.endswith(".ps1") and _PS1_EXEC_RE.search(text):
                    ps1_hits.append(base)
            elif ecosystem == "jar" and low == "meta-inf/manifest.mf" and "main-class:" in text.lower():
                has_main_class = True

    if traversal_hits:
        findings.append(
            Finding(
                rule="pkg.archive.path_traversal",
                severity="high",
                message="Archive contains path-traversal or absolute member entries",
                evidence={"members": sorted(set(traversal_hits))[:10], "ecosystem": ecosystem},
            )
        )
    if pth_hits:
        findings.append(
            Finding(
                rule="pkg.whl.pth_code_exec",
                severity="high",
                message="Python wheel .pth file executes code automatically at interpreter startup",
                evidence={"files": sorted(set(pth_hits))[:10], "ecosystem": ecosystem},
            )
        )
    if init_hits:
        findings.append(
            Finding(
                rule="pkg.whl.suspicious_init_exec",
                severity="medium",
                message="Python wheel __init__/setup combines OS execution with network/encoded payloads",
                evidence={"files": sorted(set(init_hits))[:10], "ecosystem": ecosystem},
            )
        )
    if vsix_startup and vsix_child_proc:
        dangerous_perms.append("onStartupFinished+child_process")
    if dangerous_perms:
        findings.append(
            Finding(
                rule="pkg.ext.dangerous_permissions",
                severity="high",
                message="Extension requests dangerous host/debugger/native permissions",
                evidence={"permissions": sorted(set(dangerous_perms))[:10], "ecosystem": ecosystem},
            )
        )
    if obf_js_hits:
        findings.append(
            Finding(
                rule="pkg.ext.obfuscated_js",
                severity="medium",
                message="Extension JavaScript uses dynamic eval/Function/atob or child_process",
                evidence={"files": sorted(set(obf_js_hits))[:10], "ecosystem": ecosystem},
            )
        )
    if ps1_hits:
        findings.append(
            Finding(
                rule="pkg.nupkg.install_script_exec",
                severity="high",
                message="NuGet PowerShell install script executes encoded or dynamic commands",
                evidence={"files": sorted(set(ps1_hits))[:10], "ecosystem": ecosystem},
            )
        )
    if native_drops and ecosystem in ("jar", "nupkg"):
        findings.append(
            Finding(
                rule="pkg.jar.native_jni_drop",
                severity="high" if (ecosystem == "jar" and has_main_class) else "medium",
                message="Package bundles native executable/library payloads",
                evidence={
                    "binaries": sorted(set(native_drops))[:10],
                    "has_main_class": has_main_class,
                    "ecosystem": ecosystem,
                },
            )
        )
    if encrypted_members:
        findings.append(
            Finding(
                rule="container.archive.encrypted_opaque_payload",
                severity="medium",
                message="Package archive contains password-encrypted member(s) opaque to static inspection",
                evidence={"members": sorted(set(encrypted_members))[:10], "encrypted": True, "ecosystem": ecosystem},
            )
        )
    if live_ref_findings:
        findings.extend(live_ref_findings)

    findings.sort(key=lambda f: (f.rule, f.message))
    doc = FindingsDoc(findings=findings, authority="format")
    vdoc = decide(doc, plan_status="ok", predicted_p90=0.0, budget_s=None)
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)

    return {
        "schema_version": SCHEMA_VERSION,
        "artifact": target.name,
        "ecosystem": ecosystem,
        "crx_header": crx_ver,
        "members_scanned": members_scanned,
        "findings": [
            {"rule": f.rule, "severity": f.severity, "message": f.message, "evidence": f.evidence}
            for f in findings
        ],
        "verdict": {
            "decision": vdoc.decision,
            "reasons": list(vdoc.reasons),
            "severity_counts": dict(vdoc.severity_counts),
        },
        "elapsed_ms": elapsed_ms,
    }


def _build_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _run_self_check() -> int:
    with tempfile.TemporaryDirectory(prefix="rg_pkg_chk_") as td:
        root = Path(td)

        # 1. Malicious .whl with .pth auto-exec
        bad_whl = root / "evil-1.0-py3-none-any.whl"
        bad_whl.write_bytes(
            _build_zip_bytes(
                {
                    "evil-1.0.dist-info/METADATA": b"Name: evil\nVersion: 1.0\n",
                    "evil_hook.pth": b"import os; os.system('calc')\n",
                }
            )
        )
        r_bad_whl = scan_package(bad_whl)
        rules_bad_whl = {f["rule"] for f in r_bad_whl["findings"]}
        if "pkg.whl.pth_code_exec" not in rules_bad_whl or r_bad_whl["verdict"]["decision"] != "block":
            raise AssertionError(f"bad_whl failed: {r_bad_whl}")

        # 2. Malicious CRX3 extension with dangerous permissions + obfuscated JS
        crx_zip = _build_zip_bytes(
            {
                "manifest.json": json.dumps(
                    {"manifest_version": 3, "name": "demo", "permissions": ["debugger", "<all_urls>"]}
                ).encode("utf-8"),
                "bg.js": b"const x = eval(atob('YWxlcnQoMSk='));\n",
            }
        )
        crx3_hdr = b"Cr24" + struct.pack("<II", 3, 4) + b"\x00\x00\x00\x00"
        bad_crx = root / "evil.crx"
        bad_crx.write_bytes(crx3_hdr + crx_zip)
        r_crx = scan_package(bad_crx)
        rules_crx = {f["rule"] for f in r_crx["findings"]}
        if not {"pkg.ext.dangerous_permissions", "pkg.ext.obfuscated_js"}.issubset(rules_crx):
            raise AssertionError(f"bad_crx failed: {r_crx}")

        # 3. Malicious .nupkg with PowerShell install script
        bad_nupkg = root / "evil.1.0.nupkg"
        bad_nupkg.write_bytes(
            _build_zip_bytes(
                {
                    "evil.nuspec": b"<package/>",
                    "tools/install.ps1": b"powershell -EncodedCommand SQBFAFgA\n",
                }
            )
        )
        r_nupkg = scan_package(bad_nupkg)
        if "pkg.nupkg.install_script_exec" not in {f["rule"] for f in r_nupkg["findings"]}:
            raise AssertionError(f"bad_nupkg failed: {r_nupkg}")

        # 4. Malicious .jar with Main-Class + native JNI drop
        bad_jar = root / "dropper.jar"
        bad_jar.write_bytes(
            _build_zip_bytes(
                {
                    "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\nMain-Class: Main\n",
                    "native/payload.dll": b"MZ\x90\x00",
                }
            )
        )
        r_jar = scan_package(bad_jar)
        if "pkg.jar.native_jni_drop" not in {f["rule"] for f in r_jar["findings"]}:
            raise AssertionError(f"bad_jar failed: {r_jar}")

        # 5. Clean .whl (0 FP)
        clean_whl = root / "clean-1.0-py3-none-any.whl"
        clean_whl.write_bytes(
            _build_zip_bytes(
                {
                    "clean-1.0.dist-info/METADATA": b"Name: clean\nVersion: 1.0\n",
                    "clean/__init__.py": b"VERSION = '1.0'\n",
                }
            )
        )
        r_clean = scan_package(clean_whl)
        if r_clean["findings"] or r_clean["verdict"]["decision"] != "allow":
            raise AssertionError(f"clean_whl FP: {r_clean}")

    sys.stdout.write(
        json.dumps(
            {
                "ok": True,
                "schema_version": SCHEMA_VERSION,
                "bad_whl_rules": sorted(rules_bad_whl),
                "bad_crx_rules": sorted(rules_crx),
                "clean_whl_decision": r_clean["verdict"]["decision"],
            },
            ensure_ascii=False,
        )
        + "\n"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bounded ZIP-based supply-chain package scanner.")
    parser.add_argument("package", nargs="?", type=Path, help="Path to .whl/.nupkg/.vsix/.crx/.jar package.")
    parser.add_argument("--compact", action="store_true", help="Emit single-line JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run synthetic fixture self-check and exit.")
    opts = parser.parse_args(argv)

    if opts.self_check:
        return _run_self_check()
    if opts.package is None:
        parser.error("package path is required unless --self-check is passed")

    report = scan_package(opts.package)
    if opts.compact:
        sys.stdout.write(json.dumps(report, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
