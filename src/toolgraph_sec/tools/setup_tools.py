"""setup_tools.py -- Cross-OS Pinned SHA-256 External Tool Installer for tool-graph.

Pure-stdlib installer (`urllib.request`, `hashlib`, `zipfile`, `tarfile`, `stat`) that
reads `tool_manifest.json`, downloads standalone security binaries into the user's
local `tool-graph/bin` directory, verifies SHA-256 checksums BEFORE extraction
(strictly aborting and deleting the temp file on mismatch), and extracts executables
with `0o755` permissions on POSIX.

Zero third-party dependencies, zero hand-tuned weights, zero PII in JSON output,
zero network I/O in `--check` and `--self-check`.

Standalone CLI:
    python setup_tools.py [--check] [--only rg,fd,...] [--with-jadx | --with-extended | --all]
                          [--latest] [--force] [--dest <dir>] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .. import __version__
from ..core._paths import TOOLGRAPH_ROOT

__all__ = [
    "MANIFEST_PATH",
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "check_installed_tools",
    "current_platform_key",
    "default_bin_dir",
    "extract_binary_from_archive",
    "find_installed_binary",
    "install_tools",
    "load_manifest",
    "main",
    "verify_file_sha256",
]

SCHEMA_VERSION = "rewb.setup_tools.v1"
TOOL_NAME = "setup_tools"

MANIFEST_PATH = TOOLGRAPH_ROOT / "tool_manifest.json"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_USER_AGENT = f"tool-graph-setup-tools/{__version__}"


def default_bin_dir() -> Path:
    """Return cross-OS default user bin directory for external binaries."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA", "").strip()
        root = Path(base) if base else (Path.home() / "AppData" / "Local")
        return root / "tool-graph" / "bin"
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    root = Path(xdg) if xdg else (Path.home() / ".local" / "share")
    return root / "tool-graph" / "bin"


def current_platform_key() -> str:
    """Map current OS + CPU architecture to manifest platform key."""
    mach = platform.machine().lower()
    arch = "arm64" if mach in ("arm64", "aarch64") else "amd64"
    if os.name == "nt" or sys.platform.startswith("win"):
        return f"windows_{arch}"
    if sys.platform == "darwin":
        return f"darwin_{arch}"
    return f"linux_{arch}"


def _exe_name(name: str) -> str:
    if os.name == "nt" and not name.lower().endswith((".exe", ".bat", ".cmd")):
        return f"{name}.exe"
    return name


def load_manifest(manifest_path: Path | None = None) -> dict[str, Any]:
    """Load `tool_manifest.json` from disk (empty skeleton if absent)."""
    p = manifest_path if manifest_path is not None else MANIFEST_PATH
    if not p.is_file():
        return {"schema": "rewb.tool_manifest.v1", "tools": {}}
    data = json.loads(p.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {"schema": "rewb.tool_manifest.v1", "tools": {}}


def _normalize_tools_map(manifest: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    raw_tools = manifest.get("tools")
    if isinstance(raw_tools, Mapping):
        return {str(k): dict(v) for k, v in raw_tools.items() if isinstance(v, Mapping)}
    if isinstance(raw_tools, list):
        out: dict[str, dict[str, Any]] = {}
        for item in raw_tools:
            if isinstance(item, Mapping) and item.get("name"):
                out[str(item["name"])] = dict(item)
        return out
    return {}


def find_installed_binary(name: str, *, bin_dir: Path | None = None) -> str | None:
    """Locate a managed binary in `bin_dir` (or `default_bin_dir()`) or `PATH`."""
    bdir = bin_dir if bin_dir is not None else default_bin_dir()
    if name == "jadx":
        jadx_bin = "jadx.bat" if os.name == "nt" else "jadx"
        for cand in (bdir / "jadx" / "bin" / jadx_bin, bdir / jadx_bin):
            if cand.is_file():
                return str(cand)
        return shutil.which("jadx")

    exe = _exe_name(name)
    for cand in (bdir / exe, bdir / name, bdir / name / "bin" / exe, bdir / name / "bin" / name):
        if cand.is_file():
            return str(cand)
    return shutil.which(name)


def check_installed_tools(
    *,
    dest: Path | None = None,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Return PII-free inventory of installed vs missing external tools."""
    manifest = load_manifest(manifest_path)
    tools_map = _normalize_tools_map(manifest)
    bdir = dest if dest is not None else default_bin_dir()
    plat = current_platform_key()

    installed: list[str] = []
    missing: list[str] = []
    details: dict[str, dict[str, Any]] = {}
    for name in sorted(tools_map):
        entry = tools_map[name]
        found = find_installed_binary(name, bin_dir=bdir) is not None
        if found:
            installed.append(name)
        else:
            missing.append(name)
        details[name] = {
            "installed": found,
            "version": str(entry.get("version") or ""),
            "group": str(entry.get("group") or "core"),
        }

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "platform": plat,
        "installed_count": len(installed),
        "missing_count": len(missing),
        "installed": installed,
        "missing": missing,
        "tools": details,
    }


def verify_file_sha256(path: Path, expected_sha256: str) -> tuple[bool, str]:
    """Compute streaming SHA-256 of `path` and compare strictly against `expected_sha256`."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    actual = h.hexdigest().lower()
    expected = str(expected_sha256 or "").strip().lower()
    if not _SHA256_RE.match(expected):
        return False, actual
    return actual == expected, actual


def _chmod_exec(path: Path) -> None:
    if os.name != "nt":
        mode = path.stat().st_mode
        path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH | stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)


def _is_safe_member_path(member_name: str) -> bool:
    norm = member_name.replace("\\", "/")
    if norm.startswith("/") or ".." in norm.split("/"):
        return False
    return not re.match(r"^[A-Za-z]:", norm)


def extract_binary_from_archive(
    archive_path: Path,
    *,
    binary_names: Sequence[str],
    dest_dir: Path,
    is_dir_tool: bool = False,
    dir_name: str = "",
    extract_globs: Sequence[str] = (),
) -> Path:
    """Safely extract target executable (or full directory tool like `jadx`) into `dest_dir`."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    lname = archive_path.name.lower()
    want_set = {b.replace("\\", "/").rsplit("/", 1)[-1].lower() for b in binary_names}
    primary_base = binary_names[0].replace("\\", "/").rsplit("/", 1)[-1]
    primary_target = dest_dir / _exe_name(primary_base)

    if lname.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            if is_dir_tool:
                target_root = dest_dir / (dir_name or primary_base)
                target_root.mkdir(parents=True, exist_ok=True)
                for info in zf.infolist():
                    if info.is_dir() or not _is_safe_member_path(info.filename):
                        continue
                    out_p = target_root / Path(info.filename.replace("\\", "/"))
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info, "r") as src, out_p.open("wb") as dst:
                        shutil.copyfileobj(src, dst)
                    if out_p.name.lower() in want_set:
                        _chmod_exec(out_p)
                if (dir_name or primary_base) == "jadx":
                    return target_root / "bin" / ("jadx.bat" if os.name == "nt" else "jadx")
                return target_root / "bin" / _exe_name(primary_base)

            matched_primary: Path | None = None
            for info in zf.infolist():
                if info.is_dir() or not _is_safe_member_path(info.filename):
                    continue
                base = info.filename.replace("\\", "/").rsplit("/", 1)[-1]
                base_low = base.lower()
                if base_low in want_set:
                    tmp_out = primary_target.with_suffix(primary_target.suffix + ".tmp")
                    with zf.open(info, "r") as src, tmp_out.open("wb") as dst:
                        shutil.copyfileobj(src, dst)
                    _chmod_exec(tmp_out)
                    tmp_out.replace(primary_target)
                    matched_primary = primary_target
                    if not extract_globs:
                        return primary_target
                elif extract_globs and any(fnmatch.fnmatch(base_low, g.lower()) for g in extract_globs):
                    aux_target = dest_dir / base
                    tmp_out = aux_target.with_suffix(aux_target.suffix + ".tmp")
                    with zf.open(info, "r") as src, tmp_out.open("wb") as dst:
                        shutil.copyfileobj(src, dst)
                    _chmod_exec(tmp_out)
                    tmp_out.replace(aux_target)
            if matched_primary is not None:
                return matched_primary
        raise FileNotFoundError(f"Binary {binary_names[0]!r} not found in zip archive")

    if lname.endswith((".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".tar")):
        with tarfile.open(archive_path, "r:*") as tf:
            for member in tf.getmembers():
                if not member.isfile() or not _is_safe_member_path(member.name):
                    continue
                base = member.name.replace("\\", "/").rsplit("/", 1)[-1].lower()
                if base in want_set:
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        continue
                    tmp_out = primary_target.with_suffix(primary_target.suffix + ".tmp")
                    with extracted, tmp_out.open("wb") as dst:
                        shutil.copyfileobj(extracted, dst)
                    _chmod_exec(tmp_out)
                    tmp_out.replace(primary_target)
                    return primary_target
        raise FileNotFoundError(f"Binary {binary_names[0]!r} not found in tar archive")

    # Raw standalone executable binary
    tmp_out = primary_target.with_suffix(primary_target.suffix + ".tmp")
    shutil.copy2(archive_path, tmp_out)
    _chmod_exec(tmp_out)
    tmp_out.replace(primary_target)
    return primary_target


def _resolve_platform_asset(entry: Mapping[str, Any], plat: str) -> dict[str, Any] | None:
    assets = entry.get("platforms") or entry.get("assets") or {}
    if isinstance(assets, Mapping):
        if plat in assets and isinstance(assets[plat], Mapping):
            return dict(assets[plat])
        if "any" in assets and isinstance(assets["any"], Mapping):
            return dict(assets["any"])
    return None


def _download_to_temp(url: str, dest_dir: Path, *, timeout_s: float, max_attempts: int = 4) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    url_tail = url.split("?", 1)[0].rsplit("/", 1)[-1] or "download.bin"
    suffix = ""
    for ext in (".tar.gz", ".tar.xz", ".tgz", ".zip", ".exe"):
        if url_tail.lower().endswith(ext):
            suffix = ext
            break
    fd, tmp_name = tempfile.mkstemp(prefix="tg_dl_", suffix=suffix, dir=str(dest_dir))
    os.close(fd)
    tmp_path = Path(tmp_name)
    headers = {"User-Agent": _USER_AGENT}
    gh_tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if gh_tok and url.startswith("https://github.com/"):
        headers["Authorization"] = f"Bearer {gh_tok}"

    last_exc: Exception | None = None
    for attempt in range(1, max(1, max_attempts) + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout_s) as resp, tmp_path.open("wb") as out:  # noqa: S310
                shutil.copyfileobj(resp, out)
            return tmp_path
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code not in {429, 500, 502, 503, 504} or attempt >= max_attempts:
                tmp_path.unlink(missing_ok=True)
                raise
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            if attempt >= max_attempts or url.startswith("file:"):
                tmp_path.unlink(missing_ok=True)
                raise
        time.sleep(min(8.0, float(2 ** (attempt - 1))))
    tmp_path.unlink(missing_ok=True)
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("download failed")


def install_tools(
    *,
    only: Sequence[str] | None = None,
    with_jadx: bool = False,
    with_extended: bool = False,
    use_latest: bool = False,
    force: bool = False,
    dest: Path | None = None,
    verify_sha256: bool = True,
    manifest_path: Path | None = None,
    timeout_s: float = 60.0,
) -> dict[str, Any]:
    """Download, SHA-256 verify, and install pinned external tools into `dest`."""
    started = time.perf_counter()
    manifest = load_manifest(manifest_path)
    tools_map = _normalize_tools_map(manifest)
    bdir = dest if dest is not None else default_bin_dir()
    plat = current_platform_key()

    if only:
        requested = [str(n).strip() for n in only if str(n).strip()]
    else:
        requested = [
            name
            for name in sorted(tools_map)
            if (
                (with_jadx or str(tools_map[name].get("group") or "core") != "java")
                and (with_extended or str(tools_map[name].get("group") or "core") != "extended")
            )
        ]

    results: dict[str, dict[str, Any]] = {}
    ok_all = True

    for name in requested:
        entry = tools_map.get(name)
        if entry is None:
            results[name] = {"status": "unknown_tool"}
            ok_all = False
            continue

        if not force and find_installed_binary(name, bin_dir=bdir) is not None:
            results[name] = {
                "status": "already_installed",
                "version": str(entry.get("version") or ""),
            }
            continue

        asset = _resolve_platform_asset(entry, plat)
        if asset is None or not asset.get("url"):
            results[name] = {"status": "unsupported_platform", "platform": plat}
            ok_all = False
            continue

        url = str(asset["url"])
        expected_sha = str(asset.get("sha256") or "").strip().lower()
        bin_name = str(asset.get("binary") or entry.get("binary") or name)
        candidates = [bin_name, _exe_name(bin_name), name, _exe_name(name)]
        is_dir_tool = bool(entry.get("dir_tool") or asset.get("archive_format") == "zip_dir" or name == "jadx")
        extract_globs = tuple(str(g) for g in (asset.get("extract_globs") or ()))

        tmp_archive: Path | None = None
        try:
            tmp_archive = _download_to_temp(url, bdir, timeout_s=timeout_s)
            if verify_sha256 and not use_latest:
                matched, actual_sha = verify_file_sha256(tmp_archive, expected_sha)
                if not matched:
                    tmp_archive.unlink(missing_ok=True)
                    tmp_archive = None
                    results[name] = {
                        "status": "sha256_mismatch",
                        "expected_sha256": expected_sha[:16],
                        "actual_sha256": actual_sha[:16],
                    }
                    ok_all = False
                    continue

            extract_binary_from_archive(
                tmp_archive,
                binary_names=candidates,
                dest_dir=bdir,
                is_dir_tool=is_dir_tool,
                dir_name=name,
                extract_globs=extract_globs,
            )
            results[name] = {
                "status": "installed",
                "version": str(entry.get("version") or ""),
                "sha256_verified": bool(verify_sha256 and not use_latest),
            }
        except (urllib.error.URLError, OSError, zipfile.BadZipFile, tarfile.TarError, FileNotFoundError) as exc:
            results[name] = {"status": f"error:{type(exc).__name__}"}
            ok_all = False
        finally:
            if tmp_archive is not None:
                tmp_archive.unlink(missing_ok=True)

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "platform": plat,
        "ok": ok_all,
        "results": results,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def _run_self_check() -> dict[str, Any]:
    started = time.perf_counter()
    plat = current_platform_key()

    with tempfile.TemporaryDirectory(prefix="tg_setup_sc_") as td:
        tdir = Path(td)
        dest_dir = tdir / "bin"
        bin_fname = _exe_name("mocktool")
        archive_path = tdir / "mocktool.zip"
        payload_bytes = b"#!/bin/sh\necho ok\n" if os.name != "nt" else b"MZ\x90\x00mock"
        with zipfile.ZipFile(archive_path, "w") as zf:
            zf.writestr(f"pkg/{bin_fname}", payload_bytes)
        good_sha = hashlib.sha256(archive_path.read_bytes()).hexdigest()
        bad_sha = ("0" if good_sha[0] != "0" else "1") + good_sha[1:]

        manifest_ok = tdir / "manifest_ok.json"
        manifest_ok.write_text(
            json.dumps({
                "schema": "rewb.tool_manifest.v1",
                "tools": {
                    "mocktool": {
                        "version": "1.0.0",
                        "group": "core",
                        "binary": bin_fname,
                        "platforms": {
                            plat: {"url": archive_path.as_uri(), "sha256": good_sha},
                        },
                    },
                },
            }),
            encoding="utf-8",
        )

        # 1. Verified install from local file:// URI (zero network I/O)
        res1 = install_tools(only=["mocktool"], dest=dest_dir, manifest_path=manifest_ok)
        assert res1["ok"] is True and res1["results"]["mocktool"]["status"] == "installed", res1
        assert (dest_dir / bin_fname).is_file()

        # 2. Second call skips already-installed binary
        res2 = install_tools(only=["mocktool"], dest=dest_dir, manifest_path=manifest_ok)
        assert res2["ok"] is True and res2["results"]["mocktool"]["status"] == "already_installed", res2

        # 3. Tampered SHA-256 must be strictly rejected & temp file cleaned
        manifest_bad = tdir / "manifest_bad.json"
        manifest_bad.write_text(
            json.dumps({
                "schema": "rewb.tool_manifest.v1",
                "tools": {
                    "mocktool": {
                        "version": "1.0.0",
                        "group": "core",
                        "binary": bin_fname,
                        "platforms": {
                            plat: {"url": archive_path.as_uri(), "sha256": bad_sha},
                        },
                    },
                },
            }),
            encoding="utf-8",
        )
        tamper_dest = tdir / "tamper_bin"
        res_bad = install_tools(only=["mocktool"], force=True, dest=tamper_dest, manifest_path=manifest_bad)
        tamper_rejected = (
            res_bad["ok"] is False
            and res_bad["results"]["mocktool"]["status"] == "sha256_mismatch"
            and not (tamper_dest / bin_fname).exists()
        )
        assert tamper_rejected, res_bad

        # 4. --check inventory
        inv = check_installed_tools(dest=dest_dir, manifest_path=manifest_ok)
        assert inv["installed"] == ["mocktool"] and inv["missing"] == [], inv

    payload = {
        "self_check": "PASS",
        "pass": True,
        "schema": SCHEMA_VERSION,
        "platform": plat,
        "install_ok": True,
        "skip_existing_ok": True,
        "tamper_rejected": tamper_rejected,
        "inventory_ok": True,
        "manifest_present": MANIFEST_PATH.is_file(),
        "network_io": False,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }
    serialized = json.dumps(payload, sort_keys=True)
    payload["pii_clean"] = re.search(r"[A-Za-z]:[/\\]Users[/\\]", serialized) is None
    assert payload["pii_clean"] is True
    return payload


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Cross-OS pinned SHA-256 external tool installer for tool-graph.",
    )
    parser.add_argument("--check", action="store_true", help="Report installed vs missing tools without downloading.")
    parser.add_argument("--only", default="", help="Comma-separated list of tools to install (e.g. rg,fd,tlsx,katana).")
    parser.add_argument("--with-jadx", action="store_true", help="Include optional Java-based jadx decompiler.")
    parser.add_argument("--with-extended", action="store_true", help="Include extended Tier-S security and binary analysis tools.")
    parser.add_argument("--all", dest="install_all", action="store_true", help="Install all tools including jadx and extended Tier-S binaries.")
    parser.add_argument("--latest", action="store_true", help="Skip pinned SHA-256 verification (opt-in).")
    parser.add_argument("--force", action="store_true", help="Re-download and overwrite already-installed binaries.")
    parser.add_argument("--dest", type=Path, default=None, help="Override destination bin directory.")
    parser.add_argument("--best-effort", action="store_true", help="Exit 0 even on transient upstream network download failure ( never bypasses SHA-256 tamper rejection ).")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run offline zero-network self-check.")
    opts = parser.parse_args(argv)

    if opts.self_check:
        report = _run_self_check()
        rc = 0 if report.get("pass") else 1
    elif opts.check:
        report = check_installed_tools(dest=opts.dest)
        rc = 0
    else:
        only_list = [s.strip() for s in opts.only.split(",") if s.strip()] if opts.only else None
        report = install_tools(
            only=only_list,
            with_jadx=bool(opts.with_jadx or opts.install_all),
            with_extended=bool(opts.with_extended or opts.install_all),
            use_latest=bool(opts.latest),
            force=bool(opts.force),
            dest=opts.dest,
        )
        has_tamper = any(
            isinstance(v, Mapping) and v.get("status") == "sha256_mismatch"
            for v in (report.get("results") or {}).values()
        )
        rc = 0 if (report.get("ok") or (opts.best_effort and not has_tamper)) else 1

    rendered = (
        json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n"
        if opts.compact
        else json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    )
    sys.stdout.write(rendered)
    sys.stdout.flush()
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
