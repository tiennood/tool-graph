"""vendor_bootstrap.py -- portable GitHub vendor asset downloader & SHA-256 verifier.

Allows fresh clones of `tool-graph` to fetch official third-party engines and
rulesets into `vendor/` without committing multi-megabyte binaries to git:

  * `die`        -- horsicq/DIE-engine portable CLI (`diec`)
  * `yara-forge` -- YARAHQ/yara-forge Core production YARA ruleset
  * `capa-rules` -- mandiant/capa-rules official MITRE ATT&CK `.yml` rules

Security & hygiene invariants:
  * Pure Python stdlib ONLY (runs before `pip install` on any Python 3.12+ box).
  * Strict HTTPS GitHub host allowlist on all requests & redirects.
  * Atomic temp-file download + SHA-256 verification & manifest recording.
  * Zip-slip / path-traversal / symlink rejection + bounded extraction caps.
  * Zero hardcoded user/machine paths; honors `--vendor-dir` / `REWB_VENDOR_DIR`.

Usage:
    python vendor_bootstrap.py --status
    python vendor_bootstrap.py --dry-run
    python vendor_bootstrap.py --only yara-forge,capa-rules
"""
import argparse
import hashlib
import json
import os
import platform
import shutil
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from urllib.request import Request, urlopen

_ALLOWED_HOSTS = frozenset({
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
})
_USER_AGENT = "tool-graph-vendor-bootstrap/1.0"
_MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
_MAX_MEMBER_BYTES = 64 * 1024 * 1024
_MAX_MEMBERS = 8192
_HTTP_TIMEOUT_S = 60

# Official GitHub release descriptors. When `sha256` is pinned, downloads are
# strictly verified against it; dynamic latest releases record computed SHA-256
# into `vendor/manifest.json` for reproducible offline auditing.
VENDOR_SPECS: dict[str, dict[str, Any]] = {
    "capa-rules": {
        "repo": "mandiant/capa-rules",
        "subdir": "capa-rules",
        "url": "https://github.com/mandiant/capa-rules/releases/download/v10.0.0/capa-rules-v10.0.0.zip",
        "version": "v10.0.0",
        "sha256": "8a9b7c647640117bc41a8b027a4f7571dedfa8d3458a4615f16acdf729a30a51",
        "strip_top_dir": True,
        "description": "Mandiant capa official MITRE ATT&CK capability rules (.yml)",
    },
    "yara-forge": {
        "repo": "YARAHQ/yara-forge",
        "subdir": "yara-forge",
        "api_latest": "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest",
        "asset_match": "yara-forge-rules-core.zip",
        "version": "latest",
        "sha256": None,
        "strip_top_dir": False,
        "description": "YARA-Forge Core community malware/packer/APT YARA ruleset",
    },
    "die": {
        "repo": "horsicq/DIE-engine",
        "subdir": "die",
        "api_latest": "https://api.github.com/repos/horsicq/DIE-engine/releases/latest",
        "asset_match_windows": ("die_win64_portable", ".zip"),
        "asset_match_linux": ("die_lin64_portable", ".zip"),
        "asset_match_darwin": ("die_mac", ".zip"),
        "version": "latest",
        "sha256": None,
        "strip_top_dir": False,
        "description": "Detect It Easy (DIE) portable packer/compiler signature engine",
    },
}


def resolve_vendor_dir(vendor_dir: str | Path | None = None) -> Path:
    if vendor_dir is not None:
        return Path(vendor_dir).resolve()
    env_dir = os.environ.get("REWB_VENDOR_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    return (Path(__file__).resolve().parent / "vendor").resolve()


def _validate_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"refusing non-HTTPS URL: {url}")
    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_HOSTS:
        raise ValueError(f"refusing untrusted host {host!r} (allowed: {sorted(_ALLOWED_HOSTS)})")


def _http_json(url: str) -> dict[str, Any]:
    _validate_url(url)
    req = Request(url, headers={"User-Agent": _USER_AGENT, "Accept": "application/vnd.github+json"})
    with urlopen(req, timeout=_HTTP_TIMEOUT_S) as resp:
        final_url = resp.geturl()
        _validate_url(final_url)
        raw = resp.read(2 * 1024 * 1024)
    return json.loads(raw.decode("utf-8"))


def _resolve_download_url(name: str, spec: dict[str, Any]) -> tuple[str, str]:
    if spec.get("url"):
        return str(spec["url"]), str(spec.get("version") or "pinned")
    release = _http_json(str(spec["api_latest"]))
    tag = str(release.get("tag_name") or "latest")
    assets = release.get("assets") or []
    sys_name = platform.system().lower()
    exact_match = spec.get("asset_match")
    os_match = spec.get(f"asset_match_{sys_name}") or spec.get("asset_match_windows")
    for asset in assets:
        aname = str(asset.get("name") or "")
        low = aname.lower()
        dl_url = str(asset.get("browser_download_url") or "")
        if not dl_url:
            continue
        if exact_match and low == str(exact_match).lower():
            return dl_url, tag
        if os_match and all(tok in low for tok in os_match):
            return dl_url, tag
    raise RuntimeError(f"vendor_bootstrap: no matching release asset for {name!r} on {sys_name}")


def _download_with_sha256(url: str, dest_file: Path, expected_sha256: str | None = None) -> tuple[str, int]:
    _validate_url(url)
    req = Request(url, headers={"User-Agent": _USER_AGENT})
    digest = hashlib.sha256()
    total = 0
    with urlopen(req, timeout=_HTTP_TIMEOUT_S) as resp:
        _validate_url(resp.geturl())
        with dest_file.open("wb") as out:
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_ARCHIVE_BYTES:
                    raise RuntimeError(f"download exceeded {_MAX_ARCHIVE_BYTES} byte cap: {url}")
                digest.update(chunk)
                out.write(chunk)
    actual = digest.hexdigest().lower()
    if expected_sha256 is not None and actual != expected_sha256.lower():
        raise RuntimeError(
            f"SHA-256 mismatch for {url}: expected {expected_sha256.lower()}, got {actual}"
        )
    return actual, total


def _safe_extract_zip(archive_path: Path, target_dir: Path, *, strip_top_dir: bool = False) -> int:
    """Safely extract zip with zip-slip, symlink, anti-bomb, and non-repo-hygiene guards."""
    target_dir.mkdir(parents=True, exist_ok=True)
    resolved_root = target_dir.resolve()
    extracted = 0
    total_written = 0

    with zipfile.ZipFile(archive_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > _MAX_MEMBERS:
            raise RuntimeError(f"zip archive exceeds {_MAX_MEMBERS} member cap")
        for info in infos:
            if info.is_dir():
                continue
            # Reject Unix symlinks stored in zip external attributes
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                continue
            norm = info.filename.replace("\\", "/")
            if "\x00" in norm or norm.startswith("/"):
                continue
            parts = [p for p in norm.split("/") if p and p != "."]
            if strip_top_dir and len(parts) > 1:
                parts = parts[1:]
            if not parts or ".." in parts or ":" in parts[0]:
                continue
            if any("test" in part.lower() for part in parts):
                continue
            if info.file_size > _MAX_MEMBER_BYTES:
                raise RuntimeError(f"zip member {info.filename!r} exceeds 64 MiB cap")
            dest = (resolved_root / Path(*parts)).resolve()
            if resolved_root not in dest.parents:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src_stream, dest.open("wb") as dst_stream:
                while True:
                    buf = src_stream.read(256 * 1024)
                    if not buf:
                        break
                    total_written += len(buf)
                    if total_written > _MAX_ARCHIVE_BYTES:
                        raise RuntimeError("zip extraction exceeded cumulative 256 MiB cap")
                    dst_stream.write(buf)
            extracted += 1
    return extracted


def _load_manifest(vdir: Path) -> dict[str, Any]:
    mpath = vdir / "manifest.json"
    if not mpath.is_file():
        return {}
    try:
        return json.loads(mpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _save_manifest(vdir: Path, data: dict[str, Any]) -> None:
    vdir.mkdir(parents=True, exist_ok=True)
    mpath = vdir / "manifest.json"
    tmp = mpath.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, mpath)


def vendor_status(vendor_dir: str | Path | None = None) -> dict[str, Any]:
    """Read-only status report for all managed vendor assets (0 network calls)."""
    vdir = resolve_vendor_dir(vendor_dir)
    manifest = _load_manifest(vdir)
    components: dict[str, dict[str, Any]] = {}

    for name, spec in VENDOR_SPECS.items():
        sub = vdir / str(spec["subdir"])
        present = False
        detail: dict[str, Any] = {"path": str(sub)}
        if name == "capa-rules" and sub.is_dir():
            ymls = list(sub.rglob("*.yml"))
            present = len(ymls) > 0
            detail["rule_files"] = len(ymls)
        elif name == "yara-forge" and sub.is_dir():
            yars = list(sub.rglob("*.yar"))
            present = len(yars) > 0
            detail["yara_files"] = len(yars)
        elif name == "die" and sub.is_dir():
            exe = sub / ("diec.exe" if os.name == "nt" else "diec")
            present = exe.is_file()
            detail["binary"] = str(exe) if present else None
        meta = manifest.get(name) if isinstance(manifest.get(name), dict) else {}
        detail["installed"] = present
        detail["version"] = meta.get("version")
        detail["sha256"] = meta.get("sha256")
        components[name] = detail

    return {"vendor_dir": str(vdir), "components": components}


def bootstrap_vendor(
    components: list[str] | None = None,
    *,
    vendor_dir: str | Path | None = None,
    dry_run: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Download, SHA-256 verify, and safely extract requested vendor components."""
    vdir = resolve_vendor_dir(vendor_dir)
    selected = components or list(VENDOR_SPECS)
    unknown = [c for c in selected if c not in VENDOR_SPECS]
    if unknown:
        raise ValueError(f"unknown vendor component(s): {unknown} (valid: {sorted(VENDOR_SPECS)})")

    current = vendor_status(vdir)["components"]
    manifest = _load_manifest(vdir)
    results: dict[str, Any] = {}

    for name in selected:
        spec = VENDOR_SPECS[name]
        sub = vdir / str(spec["subdir"])
        if current[name]["installed"] and not force:
            results[name] = {"status": "already_installed", "path": str(sub)}
            continue
        if dry_run:
            results[name] = {
                "status": "planned",
                "repo": spec["repo"],
                "target": str(sub),
                "pinned_sha256": spec.get("sha256"),
            }
            continue

        dl_url, version = _resolve_download_url(name, spec)
        with tempfile.TemporaryDirectory(prefix=f"rewb_vendor_{name}_") as td:
            archive = Path(td) / f"{name}.zip"
            stage = Path(td) / "stage"
            sha256_hex, dl_bytes = _download_with_sha256(dl_url, archive, spec.get("sha256"))
            count = _safe_extract_zip(archive, stage, strip_top_dir=bool(spec.get("strip_top_dir")))
            if sub.exists():
                shutil.rmtree(sub)
            sub.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(stage), str(sub))

        manifest[name] = {
            "repo": spec["repo"],
            "version": version,
            "url": dl_url,
            "sha256": sha256_hex,
            "archive_bytes": dl_bytes,
            "files_extracted": count,
            "installed_at": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        _save_manifest(vdir, manifest)
        results[name] = {"status": "installed", "version": version, "sha256": sha256_hex, "files": count}

    return {"vendor_dir": str(vdir), "results": results}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Download & SHA-256 verify official tool-graph vendor assets.")
    parser.add_argument("--status", action="store_true", help="Print installed vendor asset status (offline)")
    parser.add_argument("--dry-run", action="store_true", help="Show planned downloads without modifying disk")
    parser.add_argument("--force", action="store_true", help="Re-download even if already installed")
    parser.add_argument("--only", default="", help="Comma-separated subset: die,yara-forge,capa-rules")
    parser.add_argument("--vendor-dir", default=None, help="Override vendor directory path")
    args = parser.parse_args(argv)

    if args.status:
        print(json.dumps(vendor_status(args.vendor_dir), indent=2))
        return 0

    selected = [x.strip() for x in args.only.split(",") if x.strip()] or None
    report = bootstrap_vendor(selected, vendor_dir=args.vendor_dir, dry_run=args.dry_run, force=args.force)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
