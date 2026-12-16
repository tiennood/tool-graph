"""verify_wave50.py -- Wave 50 MAJOR RELEASE v4.0.0 (Proof-Carrying Verdicts, Universal auto-deep Router, Community Health Auditor & V4 Architecture Guide) lock.

Locks every Wave 50 v4.0.0 invariant (zero PII, zero hardcoded local paths):
  1. `policy_proof_carrying_verdict.py --self-check` + CLI `entrypoint.py pcv-prove --self-check`.
  2. `universal_artifact_router.py --self-check` + CLI `entrypoint.py auto-deep --self-check`.
  3. `community_health_audit.py --self-check` + CLI `entrypoint.py health-audit --self-check`.
  4. `docs/V4_ARCHITECTURE_GUIDE.md` exists (non-empty) + `pyproject.toml >= 4.0.0`.

    python verify_wave50.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

PY = sys.executable


def _run_self_check(args: list[str], cli_env: dict[str, str]) -> bool:
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        env=cli_env,
    )
    return proc.returncode == 0


def case_wave50_modules(cli_env: dict[str, str]) -> dict:
    pcv_ok = _run_self_check([PY, str(HERE / "policy_proof_carrying_verdict.py"), "--self-check"], cli_env) and _run_self_check(
        [PY, str(HERE / "entrypoint.py"), "pcv-prove", "--self-check"], cli_env
    )
    router_ok = _run_self_check([PY, str(HERE / "universal_artifact_router.py"), "--self-check"], cli_env) and _run_self_check(
        [PY, str(HERE / "entrypoint.py"), "auto-deep", "--self-check"], cli_env
    )
    health_ok = _run_self_check([PY, str(HERE / "community_health_audit.py"), "--self-check"], cli_env) and _run_self_check(
        [PY, str(HERE / "entrypoint.py"), "health-audit", "--self-check"], cli_env
    )
    return {
        "pcv_ok": pcv_ok,
        "router_ok": router_ok,
        "health_ok": health_ok,
        "pass": pcv_ok and router_ok and health_ok,
    }


def case_docs_and_version() -> dict:
    guide = HERE / "docs" / "V4_ARCHITECTURE_GUIDE.md"
    guide_ok = guide.is_file() and guide.stat().st_size > 200

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (4, 0, 0)

    return {
        "guide_ok": guide_ok,
        "ver_ok": ver_ok,
        "pass": guide_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave50_"))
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
            "wave50_modules": case_wave50_modules(cli_env),
            "docs_and_version": case_docs_and_version(),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
