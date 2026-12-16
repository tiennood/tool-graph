"""verify_wave67.py -- Wave 67 v6.3.0 (Cross-OS `tool-graph setup-tools`, Pinned SHA-256 `tool_manifest.json`, `ci_runner.py` & 93/93 Suite) lock.

Locks every Wave 67 v6.3.0 invariant (offline, zero network I/O, zero `pickle` import, zero PII, zero local paths):
  1. `tool_manifest.json` schema (`rewb.tool_manifest.v1`, >= 13 tools, valid 64-hex SHA-256 digests
     across `windows_amd64` and `linux_amd64`, zero PII).
  2. `setup_tools.py --self-check` (`tamper_rejected=true`, `network_io=false`, `pii_clean=true`),
     `entrypoint.py setup-tools --check`, and `plugin_loader.CORE_NAMES` registration.
  3. `universal_artifact_router.auto_deep_scan(..., auto_setup=False)` emits `setup_hint` and
     `missing_optional_tools` when optional external binaries are absent (zero silent network I/O).
  4. `ci_runner.py --self-check` (`PASS=True`), `--dry-run` (`rc=0`), `"verify_wave67.py"` registered
     in `ci_runner.CI_CHECKS`, and `pyproject.toml >= 6.3.0`.

    python verify_wave67.py
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ci_runner
import plugin_loader
import universal_artifact_router

PY = sys.executable
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _run_cmd(args: list[str], cli_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        env=cli_env,
        cwd=str(HERE),
    )


def case_manifest_and_setup_tools(cli_env: dict[str, str]) -> dict:
    manifest_path = HERE / "tool_manifest.json"
    manifest_raw = manifest_path.read_text(encoding="utf-8") if manifest_path.is_file() else ""
    win_home = "C:" + "\\Users\\"
    posix_home = "C:" + "/Users/"
    manifest = json.loads(manifest_raw) if manifest_raw else {}
    tools = manifest.get("tools") or {}
    sha_count = 0
    all_sha_valid = True
    for _name, spec in tools.items():
        plats = (spec or {}).get("platforms") or {}
        for pk in ("windows_amd64", "linux_amd64"):
            if pk not in plats:
                all_sha_valid = False
        for _pk, pspec in plats.items():
            digest = str((pspec or {}).get("sha256") or "").lower()
            url = str((pspec or {}).get("url") or "")
            if not _HEX64_RE.fullmatch(digest) or not url.startswith("https://"):
                all_sha_valid = False
            else:
                sha_count += 1
    manifest_ok = (
        manifest.get("schema_version") == "rewb.tool_manifest.v1"
        and len(tools) >= 13
        and all_sha_valid
        and sha_count >= 26
        and win_home not in manifest_raw
        and posix_home not in manifest_raw
    )

    st_sc = _run_cmd([PY, str(HERE / "setup_tools.py"), "--self-check", "--compact"], cli_env)
    st_payload = json.loads(st_sc.stdout.strip().splitlines()[-1]) if st_sc.returncode == 0 and st_sc.stdout.strip() else {}
    setup_sc_ok = (
        st_sc.returncode == 0
        and st_payload.get("pass") is True
        and st_payload.get("tamper_rejected") is True
        and st_payload.get("network_io") is False
        and st_payload.get("pii_clean") is True
    )

    st_cli = _run_cmd([PY, str(HERE / "entrypoint.py"), "setup-tools", "--check", "--compact"], cli_env)
    core_ok = "setup_tools.py" in set(plugin_loader.CORE_NAMES)
    return {
        "manifest_tools": len(tools),
        "sha_count": sha_count,
        "manifest_ok": manifest_ok,
        "setup_sc_ok": setup_sc_ok,
        "setup_cli_ok": st_cli.returncode == 0,
        "core_ok": core_ok,
        "pass": manifest_ok and setup_sc_ok and st_cli.returncode == 0 and core_ok,
    }


def case_auto_deep_setup_hint(tmp_dir: Path) -> dict:
    empty_bin = tmp_dir / "empty_bin"
    empty_bin.mkdir(parents=True, exist_ok=True)
    prev_local = os.environ.get("LOCALAPPDATA")
    prev_xdg = os.environ.get("XDG_DATA_HOME")
    prev_path = os.environ.get("PATH")
    os.environ["LOCALAPPDATA"] = str(empty_bin)
    os.environ["XDG_DATA_HOME"] = str(empty_bin)
    os.environ["PATH"] = str(empty_bin)
    try:
        res = universal_artifact_router.auto_deep_scan(
            "https://xn--pple-43d.com/login",
            live_network=False,
            auto_setup=False,
        )
    finally:
        if prev_local is None:
            os.environ.pop("LOCALAPPDATA", None)
        else:
            os.environ["LOCALAPPDATA"] = prev_local
        if prev_xdg is None:
            os.environ.pop("XDG_DATA_HOME", None)
        else:
            os.environ["XDG_DATA_HOME"] = prev_xdg
        if prev_path is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = prev_path

    missing = res.get("missing_optional_tools") or []
    hint = str(res.get("setup_hint") or "")
    hint_ok = len(missing) >= 1 and "setup-tools" in hint
    return {
        "missing_count": len(missing),
        "hint_ok": hint_ok,
        "pass": hint_ok,
    }


def case_ci_runner_and_version(cli_env: dict[str, str]) -> dict:
    ci_sc = _run_cmd([PY, str(HERE / "ci_runner.py"), "--self-check"], cli_env)
    ci_dry = _run_cmd([PY, str(HERE / "ci_runner.py"), "--dry-run"], cli_env)
    ci_ok = (
        ci_sc.returncode == 0
        and "PASS=True" in ci_sc.stdout
        and ci_dry.returncode == 0
        and "verify_wave67.py" in ci_runner.CI_CHECKS
    )

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (6, 3, 0)

    return {
        "ci_checks": len(ci_runner.CI_CHECKS),
        "ci_ok": ci_ok,
        "ver_ok": ver_ok,
        "pass": ci_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave67_"))
    try:
        tmp_ledger = tmp_dir / "latency_ledger.jsonl"
        live_ledger = HERE / "latency_ledger.jsonl"
        if live_ledger.is_file():
            shutil.copy2(live_ledger, tmp_ledger)
        tmp_state = tmp_dir / "rewb_state"
        tmp_state.mkdir(parents=True, exist_ok=True)
        cli_env = dict(os.environ)
        cli_env["REWB_LATENCY_LEDGER"] = str(tmp_ledger)
        cli_env["REWB_STATE_DIR"] = str(tmp_state)

        results = {
            "manifest_and_setup_tools": case_manifest_and_setup_tools(cli_env),
            "auto_deep_setup_hint": case_auto_deep_setup_hint(tmp_dir),
            "ci_runner_and_version": case_ci_runner_and_version(cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
