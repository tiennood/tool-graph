"""apk_jadx_sast_bridge.py -- Bounded JADX decompilation -> Opengrep Java AST SAST bridge for APKs.

Decompiles Android APKs into an ephemeral temporary directory using JADX (`--no-res --deobf-min 3
--threads-count 2`) with a strict wall-clock timeout, scans the decompiled Java sources with
`opengrep_ast_scanner.scan_opengrep_ast()` (with deterministic pure-stdlib fallback when Opengrep
is absent on CI), and optionally fuses results with `convergent_apk_fusion.fuse_apk_branches()`
to trigger `killchain.apk.decompiled_rce_hook`.

Standalone CLI:
    python apk_jadx_sast_bridge.py <file.apk | java_dir> [--java-dir] [--timeout-s 25] [--compact]
    python apk_jadx_sast_bridge.py --self-check
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

import convergent_apk_fusion
import opengrep_ast_scanner

from ..core._paths import TOOLGRAPH_ROOT

SCHEMA_VERSION = "rewb.apk_jadx_sast.v1"
TOOL_NAME = "apk_jadx_sast_bridge"
_MAX_FALLBACK_JAVA_FILES = 256
_MAX_FALLBACK_FILE_BYTES = 2 * 1024 * 1024
_MAX_DEX_EXTRACT_BYTES = 32 * 1024 * 1024


def find_jadx_binary() -> str | None:
    """Locate JADX CLI binary via env override, user tool dir, or PATH (0 hardcoded user paths)."""
    env_bin = os.environ.get("REWB_JADX_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin

    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        base_bin = Path(local_app_data) / "tool-graph" / "bin"
        for sub in (base_bin / "jadx" / "bin", base_bin):
            for exe in ("jadx.bat", "jadx.exe", "jadx"):
                cand = sub / exe
                if cand.is_file():
                    return str(cand)

    vendor_jadx = TOOLGRAPH_ROOT / "vendor" / "jadx" / "bin"
    for exe in ("jadx.bat", "jadx.exe", "jadx"):
        cand = vendor_jadx / exe
        if cand.is_file():
            return str(cand)

    for name in ("jadx", "jadx.bat", "jadx.cmd"):
        found = shutil.which(name)
        if found:
            return str(found)
    return None


def _count_java_files(java_dir: Path) -> list[Path]:
    found: list[Path] = []
    for root, _dirs, files in os.walk(java_dir, followlinks=False):
        for fname in sorted(files):
            if fname.lower().endswith(".java"):
                found.append(Path(root) / fname)
    return found


def _fallback_scan_java_files(java_files: list[Path]) -> list[dict[str, Any]]:
    """Deterministic pure-stdlib fallback when external Opengrep binary is unavailable."""
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for path in java_files[:_MAX_FALLBACK_JAVA_FILES]:
        try:
            text = path.read_bytes()[:_MAX_FALLBACK_FILE_BYTES].decode("utf-8", "replace")
        except OSError:
            continue
        base = path.name
        if "Runtime.getRuntime().exec(" in text and ("sast.opengrep.command_injection", base) not in seen:
            seen.add(("sast.opengrep.command_injection", base))
            msg = f"OS command execution via Runtime.getRuntime().exec() in `{base}`"
            findings.append({
                "rule": "sast.opengrep.command_injection",
                "severity": "high",
                "title": msg,
                "message": msg,
                "evidence": {"file": base, "engine": "stdlib_fallback"},
                "tool": TOOL_NAME,
            })
        if (
            ("new DexClassLoader(" in text or "new PathClassLoader(" in text)
            and ("sast.opengrep.dynamic_class_loading", base) not in seen
        ):
            seen.add(("sast.opengrep.dynamic_class_loading", base))
            msg = f"Dynamic Android DEX/class loading in `{base}`"
            findings.append({
                "rule": "sast.opengrep.dynamic_class_loading",
                "severity": "medium",
                "title": msg,
                "message": msg,
                "evidence": {"file": base, "engine": "stdlib_fallback"},
                "tool": TOOL_NAME,
            })
    return findings


def scan_decompiled_java_dir(
    java_dir: str | Path,
    *,
    timeout_s: float = 30.0,
    extra_findings: list[dict[str, Any]] | None = None,
    artifact_name: str = "",
) -> dict[str, Any]:
    """Scan a directory of decompiled Java sources with Opengrep AST SAST + convergent fusion."""
    t0 = time.perf_counter()
    root = Path(java_dir)
    if not root.is_dir():
        raise NotADirectoryError(f"Java directory not found: {root.name}")

    java_files = _count_java_files(root)
    og_res = opengrep_ast_scanner.scan_opengrep_ast(root, timeout_s=timeout_s)
    opengrep_available = bool(og_res.get("available"))
    if opengrep_available:
        sast_findings = list(og_res.get("findings") or [])
        sast_engine = "opengrep"
    else:
        sast_findings = _fallback_scan_java_files(java_files)
        sast_engine = "stdlib_fallback"

    combined_input = list(sast_findings) + list(extra_findings or [])
    fused = convergent_apk_fusion.fuse_apk_branches(combined_input)
    killchains = [
        f for f in fused.get("findings", []) if str(f.get("rule", "")).startswith("killchain.")
    ]
    all_findings = list(sast_findings) + killchains

    return {
        "schema": SCHEMA_VERSION,
        "artifact_name": artifact_name or root.name,
        "java_files": len(java_files),
        "opengrep_available": opengrep_available,
        "sast_engine": sast_engine,
        "findings": all_findings,
        "killchains_fired": sorted({str(f["rule"]) for f in killchains}),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


def _select_multidex_target(apk_path: Path, stage_dir: Path) -> tuple[Path, str | None, int]:
    """For multi-DEX APKs (>1 classes*.dex), extract only the smallest non-empty DEX for fast JADX SAST."""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            dex_infos = [
                info
                for info in zf.infolist()
                if not info.is_dir()
                and "/" not in info.filename
                and "\\" not in info.filename
                and info.filename.lower().startswith("classes")
                and info.filename.lower().endswith(".dex")
                and 0 < info.file_size <= _MAX_DEX_EXTRACT_BYTES
            ]
            if len(dex_infos) <= 1:
                return apk_path, None, len(dex_infos)
            dex_infos.sort(key=lambda i: (i.file_size, i.filename))
            chosen = dex_infos[0]
            with zf.open(chosen, "r") as fh:
                raw = fh.read(_MAX_DEX_EXTRACT_BYTES + 1)
            if len(raw) > _MAX_DEX_EXTRACT_BYTES or not raw.startswith(b"dex\n"):
                return apk_path, None, len(dex_infos)
            stage_dir.mkdir(parents=True, exist_ok=True)
            out_dex = stage_dir / Path(chosen.filename).name
            out_dex.write_bytes(raw)
            return out_dex, chosen.filename, len(dex_infos)
    except (OSError, zipfile.BadZipFile):
        return apk_path, None, 0


def decompile_and_scan_apk(
    apk_path: str | Path,
    *,
    jadx_timeout_s: float = 25.0,
    sast_timeout_s: float = 30.0,
    threads: int = 4,
    extra_findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Decompile APK into an ephemeral temp dir with JADX and run Opengrep Java AST SAST."""
    t0 = time.perf_counter()
    path = Path(apk_path)
    if not path.is_file():
        raise FileNotFoundError(f"APK file not found: {path.name}")

    jadx_bin = find_jadx_binary()
    if not jadx_bin:
        return {
            "schema": SCHEMA_VERSION,
            "available": False,
            "jadx_available": False,
            "opengrep_available": opengrep_ast_scanner.find_opengrep_bin() is not None,
            "artifact_name": path.name,
            "java_files": 0,
            "sast_engine": "unavailable",
            "findings": [],
            "killchains_fired": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    with tempfile.TemporaryDirectory(prefix="rewb_jadx_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        out_dir = tmp_root / "out"
        out_dir.mkdir(parents=True, exist_ok=True)
        jadx_target, selected_dex, dex_count = _select_multidex_target(path, tmp_root / "dex")
        cmd = [
            jadx_bin,
            "--no-res",
            "--no-imports",
            "--no-debug-info",
            "-j",
            str(max(1, threads)),
            "-d",
            str(out_dir),
            str(jadx_target),
        ]
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=jadx_timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {
                "schema": SCHEMA_VERSION,
                "available": True,
                "jadx_available": True,
                "error": "jadx_timeout",
                "artifact_name": path.name,
                "selected_dex": selected_dex,
                "dex_count": dex_count,
                "java_files": 0,
                "sast_engine": "unavailable",
                "findings": [],
                "killchains_fired": [],
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }
        except OSError as exc:
            return {
                "schema": SCHEMA_VERSION,
                "available": False,
                "jadx_available": False,
                "error": str(exc),
                "artifact_name": path.name,
                "selected_dex": selected_dex,
                "dex_count": dex_count,
                "java_files": 0,
                "sast_engine": "unavailable",
                "findings": [],
                "killchains_fired": [],
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

        scan_res = scan_decompiled_java_dir(
            out_dir,
            timeout_s=sast_timeout_s,
            extra_findings=extra_findings,
            artifact_name=path.name,
        )
        scan_res["available"] = True
        scan_res["jadx_available"] = True
        scan_res["jadx_rc"] = proc.returncode
        scan_res["jadx_usable"] = proc.returncode in (0, 3) and scan_res["java_files"] > 0
        scan_res["selected_dex"] = selected_dex
        scan_res["dex_count"] = dex_count
        if proc.returncode not in (0, 3) and scan_res["java_files"] == 0:
            scan_res["error"] = f"jadx_exit_{proc.returncode}"
        scan_res["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        return scan_res


def _self_check() -> dict[str, Any]:
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="rewb_jadx_sc_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        sample_java = tmp_path / "MaliciousLoader.java"
        sample_java.write_text(
            "import dalvik.system.DexClassLoader;\n"
            "public class MaliciousLoader {\n"
            "    public void run(String dexPath, String optDir) throws Exception {\n"
            "        DexClassLoader cl = new DexClassLoader(dexPath, optDir, null, getClass().getClassLoader());\n"
            "        Runtime.getRuntime().exec(\"sh -c id\");\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        corroborating = [
            {
                "rule": "apk.native.trampoline_or_hook",
                "severity": "high",
                "title": "Synthetic native hook library",
                "message": "Synthetic native hook library",
                "evidence": {"member": "lib/arm64-v8a/libtrampoline.so"},
                "tool": "apk_native_so_analyzer",
            }
        ]
        res = scan_decompiled_java_dir(
            tmp_path,
            extra_findings=corroborating,
            artifact_name="synthetic_mod.apk",
        )
        rules = sorted({str(f["rule"]) for f in res["findings"]})
        expected = [
            "killchain.apk.decompiled_rce_hook",
            "sast.opengrep.command_injection",
            "sast.opengrep.dynamic_class_loading",
        ]
        serialized = json.dumps(res)
        pii_clean = tmp_dir not in serialized and tmp_dir.replace("\\", "/") not in serialized
        ok = (
            res["schema"] == SCHEMA_VERSION
            and res["java_files"] == 1
            and all(req in rules for req in expected)
            and pii_clean
        )
        return {
            "ok": ok,
            "schema": SCHEMA_VERSION,
            "jadx_available": find_jadx_binary() is not None,
            "opengrep_available": res["opengrep_available"],
            "sast_engine": res["sast_engine"],
            "rules_fired": rules,
            "killchains_fired": res["killchains_fired"],
            "pii_clean": pii_clean,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bounded JADX -> Opengrep Java AST SAST bridge for APKs")
    parser.add_argument("target", nargs="?", help="Path to APK file (or Java directory with --java-dir)")
    parser.add_argument("--java-dir", action="store_true", help="Scan an already-decompiled Java directory directly")
    parser.add_argument("--timeout-s", type=float, default=25.0, help="JADX/SAST timeout in seconds")
    parser.add_argument("--threads", type=int, default=2, help="JADX worker thread count")
    parser.add_argument("--compact", action="store_true", help="Emit compact JSON")
    parser.add_argument("--self-check", action="store_true", help="Run built-in self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        res = _self_check()
        print(json.dumps(res, indent=None if args.compact else 2))
        return 0 if res["ok"] else 1

    if not args.target:
        parser.error("target path required unless --self-check is specified")

    if args.java_dir:
        res = scan_decompiled_java_dir(args.target, timeout_s=args.timeout_s)
    else:
        res = decompile_and_scan_apk(args.target, jadx_timeout_s=args.timeout_s, threads=args.threads)
    print(json.dumps(res, indent=None if args.compact else 2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
