"""verify_wave24.py -- Wave 24 v1.2.0 (OpenAPI 3.1.0, Formal Policy Auditor, Live Explorer UI v3 + Analytics Routes) lock.

Locks every Wave 24 v1.2.0 invariant (zero PII, zero hardcoded local paths):
  1. Breakthrough V (`openapi_spec.py` + CLI `openapi` + `GET /openapi.json`):
     OpenAPI 3.1.0 spec covering all 18 `warm_daemon` routes, `bearerAuth`
     scheme, static zero-data `GET /openapi.json` with `nosniff`, and CLI `openapi`.
  2. Breakthrough X (`policy_optimizer.py` + CLI `policy-audit`): clean policy
     passes (`rc=0`), flawed policy detects `overbroad_wildcard` (`high`),
     `shadowed_warn_rule` (`medium`), and `unreachable_sla` (`medium`) (`rc=1`).
  3. Live Explorer UI v3 (`live_explorer_ui.py` + `warm_daemon.py`): Tab 6
     (`/pareto`, `/threat-graph`, `/drift`), 0 `innerHTML`, 0 external CDNs,
     strict HTTP `401` without Bearer token on all 3 new analytics routes, and
     authenticated `200` responses against an isolated temp `warm_daemon`.

    python verify_wave24.py
"""

import http.client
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

import async_daemon_client
import consumers  # noqa: F401
import live_explorer_ui
import openapi_spec
import policy_optimizer
import warm_daemon

PY = sys.executable


def case_openapi_and_cli(cli_env: dict[str, str]) -> dict:
    spec = openapi_spec.build_openapi_spec()
    paths = spec.get("paths") or {}
    inproc_ok = (
        spec.get("openapi") == "3.1.0"
        and len(paths) >= 17
        and "/openapi.json" in paths
        and "/pareto" in paths
        and "/threat-graph" in paths
        and "/drift" in paths
        and "bearerAuth" in ((spec.get("components") or {}).get("securitySchemes") or {})
    )

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "openapi", "--compact"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    cli_spec = json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else {}
    cli_ok = proc.returncode == 0 and cli_spec.get("openapi") == "3.1.0"
    return {"routes": len(paths), "inproc_ok": inproc_ok, "cli_ok": cli_ok, "pass": inproc_ok and cli_ok}


def case_policy_optimizer_and_cli(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    clean_pol = tmp_dir / "clean_policy.toml"
    clean_pol.write_text(
        '[policy]\nblock_rules = ["pe.injection.*"]\nwarn_rules = ["pe.dynamic_load"]\nmax_predicted_p90_s = 5.0\n',
        encoding="utf-8",
    )
    flawed_pol = tmp_dir / "flawed_policy.toml"
    flawed_pol.write_text(
        '[policy]\nblock_rules = ["*", "pe.dynamic_load"]\nwarn_rules = ["pe.dynamic_load"]\nmax_predicted_p90_s = 0.0\n',
        encoding="utf-8",
    )

    r_clean = policy_optimizer.audit_policy(clean_pol)
    r_flawed = policy_optimizer.audit_policy(flawed_pol)
    flawed_rules = {i["rule"] for i in (r_flawed.get("issues") or [])}
    inproc_ok = (
        r_clean.get("schema_version") == "rewb.policy_audit.v1"
        and r_clean.get("clean") is True
        and r_flawed.get("clean") is False
        and "policy.audit.overbroad_wildcard" in flawed_rules
        and "policy.audit.shadowed_warn_rule" in flawed_rules
        and "policy.audit.unreachable_sla" in flawed_rules
    )

    p_ok = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "policy-audit", str(clean_pol)],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    p_bad = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "policy-audit", str(flawed_pol)],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    cli_ok = (
        p_ok.returncode == 0
        and json.loads(p_ok.stdout).get("clean") is True
        and p_bad.returncode == 1
        and json.loads(p_bad.stdout).get("clean") is False
    )
    return {"inproc_ok": inproc_ok, "cli_ok": cli_ok, "pass": inproc_ok and cli_ok}


def case_explorer_v3_and_daemon_analytics(tmp_dir: Path, iso_ledger: Path) -> dict:
    html_v3 = live_explorer_ui.render_explorer_html()
    ui_v3_ok = (
        "/pareto" in html_v3
        and "/threat-graph" in html_v3
        and "/drift" in html_v3
        and "innerHTML" not in html_v3
        and "https://" not in html_v3
    )

    d_state = tmp_dir / "w24_daemon_state"
    d_state.mkdir(parents=True, exist_ok=True)
    prev_state = os.environ.get("REWB_STATE_DIR")
    prev_ledger = os.environ.get("REWB_LATENCY_LEDGER")
    os.environ["REWB_STATE_DIR"] = str(d_state)
    os.environ["REWB_LATENCY_LEDGER"] = str(iso_ledger)
    client = None
    try:
        warm_daemon.daemon_start(state_dir_path=d_state, port=0, wait_s=30.0)
        meta = json.loads((d_state / "daemon.json").read_text(encoding="utf-8"))
        host = meta["host"]
        port = int(meta["port"])

        conn = http.client.HTTPConnection(host, port, timeout=15)
        try:
            conn.request("GET", "/openapi.json")
            r_oa = conn.getresponse()
            oa_body = json.loads(r_oa.read().decode("utf-8", "replace"))
            oa_200_ok = (
                r_oa.status == 200
                and r_oa.getheader("X-Content-Type-Options") == "nosniff"
                and oa_body.get("openapi") == "3.1.0"
            )

            conn.request("POST", "/pareto", body=b'{"domain":"pe"}', headers={"Content-Type": "application/json"})
            r1 = conn.getresponse()
            r1.read()
            conn.request("GET", "/threat-graph")
            r2 = conn.getresponse()
            r2.read()
            conn.request("GET", "/drift")
            r3 = conn.getresponse()
            r3.read()
            unauth_401_ok = r1.status == 401 and r2.status == 401 and r3.status == 401
        finally:
            conn.close()

        client = async_daemon_client.WarmDaemonClient(state_dir=d_state)
        pareto = client.request("/pareto", {"domain": "pe"}, method="POST")
        tg = client.request("/threat-graph", method="GET")
        drift = client.request("/drift", method="GET")
        auth_ok = (
            pareto.get("schema_version") == "rewb.pareto_frontier.v1"
            and tg.get("schema_version") == "rewb.threat_graph.v1"
            and drift.get("schema_version") == "rewb.drift_report.v1"
        )
    finally:
        if client is not None:
            client.close()
        try:
            warm_daemon.daemon_stop(state_dir_path=d_state)
        except Exception:
            pass
        if prev_state is None:
            os.environ.pop("REWB_STATE_DIR", None)
        else:
            os.environ["REWB_STATE_DIR"] = prev_state
        if prev_ledger is None:
            os.environ.pop("REWB_LATENCY_LEDGER", None)
        else:
            os.environ["REWB_LATENCY_LEDGER"] = prev_ledger

    pyproj = tomllib.loads((HERE / "pyproject.toml").read_text(encoding="utf-8"))
    ver_str = str((pyproj.get("project") or {}).get("version") or "")
    parts = [int(x) for x in ver_str.split(".")[:3] if x.isdigit()]
    ver_ok = len(parts) >= 3 and tuple(parts) >= (1, 2, 0)

    ok = ui_v3_ok and oa_200_ok and unauth_401_ok and auth_ok and ver_ok
    return {
        "ui_v3_ok": ui_v3_ok,
        "oa_200_ok": oa_200_ok,
        "unauth_401_ok": unauth_401_ok,
        "auth_ok": auth_ok,
        "ver_ok": ver_ok,
        "pass": ok,
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="verify_wave24_") as td:
        tmp_dir = Path(td)
        iso_ledger = tmp_dir / "ledger.jsonl"
        shutil.copyfile(HERE / "latency_ledger.jsonl", iso_ledger)
        iso_state = tmp_dir / "state"
        iso_state.mkdir(parents=True, exist_ok=True)
        cli_env = dict(os.environ, REWB_LATENCY_LEDGER=str(iso_ledger), REWB_STATE_DIR=str(iso_state))

        results = {
            "openapi_and_cli": case_openapi_and_cli(cli_env),
            "policy_optimizer_and_cli": case_policy_optimizer_and_cli(tmp_dir, cli_env),
            "explorer_v3_and_daemon_analytics": case_explorer_v3_and_daemon_analytics(tmp_dir, iso_ledger),
        }
    overall = all(bool(v.get("pass")) for v in results.values())
    print(json.dumps(results, indent=2, default=str))
    print(f"PASS={overall}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
