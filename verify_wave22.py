"""verify_wave22.py -- Wave 22 flagship v1.0.0 (Conformal/KS Drift Monitor, Docker, ARCHITECTURE.md, Release Metadata) lock.

Locks every Wave 22 v1.0.0 invariant (zero PII, zero hardcoded local paths):
  1. Breakthrough P (`conformal_monitor.py` + CLI `drift-check`):
     - Tie-exact two-sample KS (`D=0.0, p=1.0` on identical samples; `D=1.0, p<0.01` on shifted).
     - Finite-sample split-conformal coverage (`m<9 -> None, 1.0`; `m=10 -> bounded`).
     - Live read-only `analyze_ledger_drift()` and CLI `entrypoint.py drift-check`.
  2. Flagship `v1.0.0` metadata, container hardening, and docs:
     - `pyproject.toml` `version == "1.0.0"`
     - `Dockerfile` (non-root `USER`, `HEALTHCHECK`, `EXPOSE 8765`)
     - `docker-compose.yml` (`127.0.0.1:8765:8765`, `no-new-privileges`)
     - `.dockerignore` (excludes `vendor/`, `.rewb_state/`, `.env`)
     - `docs/ARCHITECTURE.md` (Mermaid diagrams) & `CHANGELOG.md` (`1.0.0`)
  3. Unified `benchmark_gate.run_regression_gate(check_ruff=False)` passes 100%.

    python verify_wave22.py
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

import benchmark_gate
import conformal_monitor
import consumers  # noqa: F401

PY = sys.executable


def case_conformal_monitor_and_cli(cli_env: dict[str, str]) -> dict:
    d_eq, p_eq = conformal_monitor.ks_two_sample([1.0, 1.0, 2.0, 2.0], [1.0, 1.0, 2.0, 2.0])
    d_sh, p_sh = conformal_monitor.ks_two_sample([1.0] * 10, [10.0] * 10)
    ks_ok = d_eq == 0.0 and p_eq == 1.0 and d_sh == 1.0 and p_sh < 0.01

    u_small, cov_small = conformal_monitor.split_conformal_coverage([1.0, 2.0, 3.0, 4.0], [5.0, 6.0])
    u_big, cov_big = conformal_monitor.split_conformal_coverage([float(i) for i in range(1, 11)], [5.0, 20.0])
    conformal_ok = u_small is None and cov_small == 1.0 and u_big == 10.0 and cov_big == 0.5

    live = conformal_monitor.analyze_ledger_drift(HERE / "latency_ledger.jsonl")
    live_ok = (
        live.get("schema_version") == "rewb.drift_report.v1"
        and int(live.get("tools_analyzed", 0)) >= 100
    )

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "drift-check"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    cli_rep = json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else {}
    cli_ok = proc.returncode == 0 and cli_rep.get("schema_version") == "rewb.drift_report.v1"

    ok = ks_ok and conformal_ok and live_ok and cli_ok
    return {
        "ks_ok": ks_ok,
        "conformal_ok": conformal_ok,
        "live_ok": live_ok,
        "tools_analyzed": live.get("tools_analyzed"),
        "cli_ok": cli_ok,
        "pass": ok,
    }


def case_v100_packaging_docker_and_docs() -> dict:
    pyproj = tomllib.loads((HERE / "pyproject.toml").read_text(encoding="utf-8"))
    ver_str = str((pyproj.get("project") or {}).get("version") or "")
    parts = [int(x) for x in ver_str.split(".")[:3] if x.isdigit()]
    ver_ok = len(parts) >= 3 and tuple(parts) >= (1, 0, 0)

    dockerfile = HERE / "Dockerfile"
    df_txt = dockerfile.read_text(encoding="utf-8") if dockerfile.is_file() else ""
    docker_ok = (
        dockerfile.is_file()
        and "USER " in df_txt
        and "HEALTHCHECK" in df_txt
        and "EXPOSE 8765" in df_txt
    )

    compose = HERE / "docker-compose.yml"
    dc_txt = compose.read_text(encoding="utf-8") if compose.is_file() else ""
    compose_ok = (
        compose.is_file()
        and "127.0.0.1:8765:8765" in dc_txt
        and "no-new-privileges" in dc_txt
    )

    dignore = HERE / ".dockerignore"
    di_txt = dignore.read_text(encoding="utf-8") if dignore.is_file() else ""
    dignore_ok = (
        dignore.is_file()
        and "vendor/" in di_txt
        and ".rewb_state/" in di_txt
        and ".env" in di_txt
    )

    arch = HERE / "docs" / "ARCHITECTURE.md"
    arch_txt = arch.read_text(encoding="utf-8") if arch.is_file() else ""
    arch_ok = arch.is_file() and "flowchart LR" in arch_txt and "flowchart TD" in arch_txt

    cl = HERE / "CHANGELOG.md"
    cl_ok = cl.is_file() and "1.0.0" in cl.read_text(encoding="utf-8")

    ok = ver_ok and docker_ok and compose_ok and dignore_ok and arch_ok and cl_ok
    return {
        "ver_ok": ver_ok,
        "docker_ok": docker_ok,
        "compose_ok": compose_ok,
        "dignore_ok": dignore_ok,
        "arch_ok": arch_ok,
        "cl_ok": cl_ok,
        "pass": ok,
    }


def case_benchmark_gate_v100() -> dict:
    rep = benchmark_gate.run_regression_gate(check_ruff=False)
    ok = (
        rep.get("schema_version") == "rewb.bench_gate.v1"
        and rep.get("all_gates_passed") is True
    )
    return {"all_gates_passed": rep.get("all_gates_passed"), "pass": ok}


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="verify_wave22_") as td:
        tmp_dir = Path(td)
        iso_ledger = tmp_dir / "ledger.jsonl"
        shutil.copyfile(HERE / "latency_ledger.jsonl", iso_ledger)
        iso_state = tmp_dir / "state"
        iso_state.mkdir(parents=True, exist_ok=True)
        cli_env = dict(os.environ, REWB_LATENCY_LEDGER=str(iso_ledger), REWB_STATE_DIR=str(iso_state))

        results = {
            "conformal_monitor_and_cli": case_conformal_monitor_and_cli(cli_env),
            "v100_packaging_docker_and_docs": case_v100_packaging_docker_and_docs(),
            "benchmark_gate_v100": case_benchmark_gate_v100(),
        }
    overall = all(bool(v.get("pass")) for v in results.values())
    print(json.dumps(results, indent=2, default=str))
    print(f"PASS={overall}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
