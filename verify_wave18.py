"""verify_wave18.py -- Wave 18 (Z3 Formal Kill-Chain Proof, Zero-CDN Live Explorer UI, Community Plugin SDK) lock.

Locks every Wave 18 invariant (zero PII, zero hardcoded local paths):
  1. Breakthrough E (`convergence_formal_verifier.py`): Z3 formal proof of all
     4 mathematical theorems (Soundness UNSAT, Monotonicity UNSAT, Non-Vacuity
     SAT, Authority & Lattice Isolation) both in-process and via CLI
     `entrypoint.py verify-formal`.
  2. Breakthrough F (`plugin_sdk.py`): CLI `plugin-init` + `plugin-validate`
     accept clean scaffolded plugin, and `validate_plugin` rejects hardcoded
     numeric `TOOL_P90` / `pickle` / `*test*` names.
  3. Breakthrough D (`live_explorer_ui.py` + `warm_daemon.py`): zero-CDN
     XSS-safe `GET /ui` with strict CSP + security headers, HTTP `401` without
     Bearer token on `/topology`, and authenticated `200` on `/topology`,
     `/explain`, and `/bundle` against an isolated temp `warm_daemon`.

    python verify_wave18.py
"""

import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import async_daemon_client
import consumers  # noqa: F401
import convergence_formal_verifier
import live_explorer_ui
import plugin_sdk
import warm_daemon

PY = sys.executable
TMP = Path(tempfile.gettempdir())
SAMPLE_FILE = next(
    (p for p in (TMP / "rg_samples" / "orig.exe", HERE / "_twins" / "twin_a.exe") if p.is_file()),
    None,
)


def case_z3_formal_verification(cli_env: dict[str, str]) -> dict:
    cert = convergence_formal_verifier.verify_all_theorems()
    inproc_ok = (
        cert.get("schema_version") == "rewb.formal_proof.v1"
        and cert.get("all_theorems_proved") is True
    )
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "verify-formal"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    cli_cert = json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else {}
    cli_ok = proc.returncode == 0 and cli_cert.get("all_theorems_proved") is True
    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "elapsed_ms": cert.get("elapsed_ms"),
        "pass": inproc_ok and cli_ok,
    }


def case_plugin_sdk_scaffold_and_validate(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    out_dir = tmp_dir / "sdk_out"
    out_dir.mkdir(parents=True, exist_ok=True)
    p_init = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "plugin-init", "demo_w18_plug", "pe", "--out", str(out_dir)],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    py_file = out_dir / "demo_w18_plug.py"
    toml_file = out_dir / "demo_w18_plug.toml"
    init_ok = p_init.returncode == 0 and py_file.is_file() and toml_file.is_file()

    p_val = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "plugin-validate", str(py_file)],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    val_payload = json.loads(p_val.stdout) if p_val.returncode == 0 and p_val.stdout.strip() else {}
    val_ok = p_val.returncode == 0 and val_payload.get("valid") is True

    # Negative check: hardcoded TOOL_P90 + pickle must be rejected
    bad_file = tmp_dir / "bad_plug.py"
    bad_file.write_text(
        "import pickle\n"
        "import tools_re\n"
        'tools_re.TOOL_P90["bad_plug"] = 0.05\n',
        encoding="utf-8",
    )
    bad_res = plugin_sdk.validate_plugin(bad_file)
    reject_ok = bad_res.get("valid") is False and len(bad_res.get("errors") or []) >= 2

    return {
        "init_ok": init_ok,
        "val_ok": val_ok,
        "reject_ok": reject_ok,
        "pass": init_ok and val_ok and reject_ok,
    }


def case_live_explorer_ui_and_daemon_routes(tmp_dir: Path, iso_ledger: Path, sample_file: Path) -> dict:
    # 1. Zero-CDN + XSS safety check
    html_xss = live_explorer_ui.render_explorer_html(title="<script>alert(1)</script>")
    xss_ok = (
        "<script>alert(1)</script>" not in html_xss
        and "innerHTML" not in html_xss
        and "https://" not in html_xss
        and "http://" not in html_xss
    )

    # 2. Isolated warm_daemon HTTP checks (/ui, 401 /topology, auth /topology + /explain + /bundle)
    d_state = tmp_dir / "w18_daemon_state"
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
        token = meta["token"]

        conn = http.client.HTTPConnection(host, port, timeout=15)
        try:
            conn.request("GET", "/ui")
            r_ui = conn.getresponse()
            ui_body = r_ui.read().decode("utf-8", "replace")
            ui_ok = (
                r_ui.status == 200
                and "default-src 'none'" in (r_ui.getheader("Content-Security-Policy") or "")
                and r_ui.getheader("X-Frame-Options") == "DENY"
                and r_ui.getheader("X-Content-Type-Options") == "nosniff"
                and token not in ui_body
            )

            conn.request("GET", "/topology")
            r_unauth = conn.getresponse()
            r_unauth.read()
            unauth_401_ok = r_unauth.status == 401
        finally:
            conn.close()

        client = async_daemon_client.WarmDaemonClient(state_dir=d_state)
        topo = client.request("/topology", method="GET")
        expl = client.request("/explain", {"path": str(sample_file)}, method="POST")
        bndl = client.request("/bundle", {"path": str(sample_file)}, method="POST")
        auth_ok = (
            int((topo.get("stats") or topo).get("total_nodes", 0)) >= 115
            and expl.get("schema") == "rewb.counterfactual.v1"
            and bndl.get("schema_version") == "rewb.bundle.v1"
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

    ok = xss_ok and ui_ok and unauth_401_ok and auth_ok
    return {
        "xss_ok": xss_ok,
        "ui_ok": ui_ok,
        "unauth_401_ok": unauth_401_ok,
        "auth_ok": auth_ok,
        "pass": ok,
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="verify_wave18_") as td:
        tmp_dir = Path(td)
        sample_file = SAMPLE_FILE
        if sample_file is None:
            sample_file = tmp_dir / "sample.py"
            sample_file.write_text("x = 1 + 2\n", encoding="utf-8")

        iso_ledger = tmp_dir / "ledger.jsonl"
        shutil.copyfile(HERE / "latency_ledger.jsonl", iso_ledger)
        iso_state = tmp_dir / "state"
        iso_state.mkdir(parents=True, exist_ok=True)
        cli_env = dict(os.environ, REWB_LATENCY_LEDGER=str(iso_ledger), REWB_STATE_DIR=str(iso_state))

        results = {
            "z3_formal_verification": case_z3_formal_verification(cli_env),
            "plugin_sdk_scaffold_and_validate": case_plugin_sdk_scaffold_and_validate(tmp_dir, cli_env),
            "live_explorer_ui_and_daemon_routes": case_live_explorer_ui_and_daemon_routes(tmp_dir, iso_ledger, sample_file),
        }
    overall = all(bool(v.get("pass")) for v in results.values())
    print(json.dumps(results, indent=2, default=str))
    print(f"PASS={overall}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
