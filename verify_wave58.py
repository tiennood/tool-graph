"""verify_wave58.py -- Wave 58 v5.3.0 (26-Tool MCP v6, 30-Route OpenAPI, Explorer v7 11 Tabs, Subfinder/Dnsx, Sub-Second Memoized Suite & 54/54 Z3) lock.

Locks every Wave 58 v5.3.0 invariant (offline, zero network I/O, zero PII, zero hardcoded local paths):
  1. `ip_domain_recon_analyzer.py --self-check` + offline-safe `run_subfinder_probe` / `run_dnsx_probe` (`skipped_offline`).
  2. `mcp_server_stdio.py --self-check` (`tools >= 26`, `protocol == "2024-11-05"`).
  3. `openapi_spec.build_openapi_spec()` (`len(paths) >= 30`, `/web-scan`, `/net-recon`) + ephemeral
     `WarmDaemonServer` (`127.0.0.1`) HTTP `401` unauth / `200` auth on `POST /web-scan` and `POST /net-recon`.
  4. `live_explorer_ui.py --self-check` (`UI_VERSION >= "v7"`, `len(TAB_IDS) >= 11`, `"web_network"` tab, zero `innerHTML`).
  5. `convergent_apk_fusion.py` (`killchain.web.ssrf_or_open_redirect_chain` +
     `killchain.net.subdomain_takeover_or_dangling_dns`) + Z3 `54/54` `convergence_formal_verifier`.
  6. `run_suite.py` persisted `file_ast` memoization in isolated `REWB_SUITE_CACHE` + `pyproject.toml >= 5.3.0`.

    python verify_wave58.py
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
import convergence_formal_verifier
import convergent_apk_fusion
import ip_domain_recon_analyzer
import live_explorer_ui
import mcp_server_stdio
import openapi_spec
import warm_daemon

PY = sys.executable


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


def case_recon_mcp_and_ui(cli_env: dict[str, str]) -> dict:
    recon_sc = _run_cmd([PY, str(HERE / "ip_domain_recon_analyzer.py"), "--self-check"], cli_env).returncode == 0
    sf_off = ip_domain_recon_analyzer.run_subfinder_probe("example.com", live_network=False)
    dx_off = ip_domain_recon_analyzer.run_dnsx_probe("example.com", live_network=False)
    offline_probes_ok = sf_off.get("status") == "skipped_offline" and dx_off.get("status") == "skipped_offline"

    mcp_proc = _run_cmd([PY, str(HERE / "mcp_server_stdio.py"), "--self-check"], cli_env)
    mcp_payload = json.loads(mcp_proc.stdout.strip().splitlines()[-1]) if mcp_proc.returncode == 0 else {}
    tool_names = {t.get("name") for t in mcp_server_stdio.TOOL_DEFINITIONS}
    mcp_ok = (
        mcp_proc.returncode == 0
        and mcp_payload.get("ok") is True
        and int(mcp_payload.get("tools", 0)) >= 26
        and {"rewb_web_scan", "rewb_net_recon"} <= tool_names
        and mcp_payload.get("protocol") == "2024-11-05"
    )

    ui_sc = _run_cmd([PY, str(HERE / "live_explorer_ui.py"), "--self-check"], cli_env).returncode == 0
    html_v7 = live_explorer_ui.render_explorer_html()
    ui_ok = (
        ui_sc
        and live_explorer_ui.UI_VERSION >= "v7"
        and len(live_explorer_ui.TAB_IDS) >= 11
        and "web_network" in live_explorer_ui.TAB_IDS
        and "innerHTML" not in html_v7
        and "outerHTML" not in html_v7
        and "document.write" not in html_v7
        and "/web-scan" in html_v7
        and "/net-recon" in html_v7
    )
    return {
        "recon_sc": recon_sc,
        "offline_probes_ok": offline_probes_ok,
        "mcp_tools": int(mcp_payload.get("tools", 0)),
        "mcp_ok": mcp_ok,
        "ui_version": live_explorer_ui.UI_VERSION,
        "ui_tabs": len(live_explorer_ui.TAB_IDS),
        "ui_ok": ui_ok,
        "pass": recon_sc and offline_probes_ok and mcp_ok and ui_ok,
    }


def case_openapi_and_daemon(tmp_dir: Path, iso_ledger: Path) -> dict:
    spec = openapi_spec.build_openapi_spec()
    paths = spec.get("paths") or {}
    openapi_ok = (
        spec.get("openapi") == "3.1.0"
        and len(paths) >= 30
        and {"/web-scan", "/net-recon"} <= set(paths)
    )

    d_state = tmp_dir / "w58_daemon_state"
    d_state.mkdir(parents=True, exist_ok=True)
    prev_state = os.environ.get("REWB_STATE_DIR")
    prev_ledger = os.environ.get("REWB_LATENCY_LEDGER")
    os.environ["REWB_STATE_DIR"] = str(d_state)
    os.environ["REWB_LATENCY_LEDGER"] = str(iso_ledger)
    client = None
    unauth_401_ok = False
    auth_200_ok = False
    try:
        warm_daemon.daemon_start(state_dir_path=d_state, port=0, wait_s=30.0)
        meta = json.loads((d_state / "daemon.json").read_text(encoding="utf-8"))
        host = meta["host"]
        port = int(meta["port"])

        conn = http.client.HTTPConnection(host, port, timeout=15)
        try:
            conn.request("POST", "/web-scan", body=b"{}", headers={"Content-Type": "application/json"})
            r1 = conn.getresponse()
            r1.read()
            conn.request("POST", "/net-recon", body=b"{}", headers={"Content-Type": "application/json"})
            r2 = conn.getresponse()
            r2.read()
            unauth_401_ok = r1.status == 401 and r2.status == 401
        finally:
            conn.close()

        client = async_daemon_client.WarmDaemonClient(state_dir=d_state)
        ws = client.request("/web-scan", {"url": "https://xn--pple-43d.com/login", "live_fetch": False}, method="POST")
        nr = client.request("/net-recon", {"target": "evil-c2.tk", "live_probe": False}, method="POST")
        auth_200_ok = (
            (ws.get("schema") or ws.get("schema_version")) == "rewb.web_url_surface.v1"
            and (nr.get("schema") or nr.get("schema_version")) == "rewb.ip_domain_recon.v1"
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

    return {
        "routes": len(paths),
        "openapi_ok": openapi_ok,
        "unauth_401_ok": unauth_401_ok,
        "auth_200_ok": auth_200_ok,
        "pass": openapi_ok and unauth_401_ok and auth_200_ok,
    }


def case_fusion_z3_memo_and_version(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    findings = [
        {"rule": "web.url.ssrf_or_internal_target", "severity": "high", "message": "ssrf"},
        {"rule": "web.http.weak_security_headers", "severity": "medium", "message": "weak hdrs"},
        {"rule": "net.dns.dangling_cname_or_takeover", "severity": "high", "message": "dangling cname"},
        {"rule": "web.tls.self_signed_or_expired", "severity": "high", "message": "expired tls"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    fusion_ok = (
        "killchain.web.ssrf_or_open_redirect_chain" in fired
        and "killchain.net.subdomain_takeover_or_dangling_dns" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 54

    cache_file = tmp_dir / "w58_suite_cache.json"
    cache_env = dict(cli_env)
    cache_env["REWB_SUITE_CACHE"] = str(cache_file)
    r_cold = _run_cmd([PY, str(HERE / "run_suite.py"), "--only", "cache_ttl", "--workers", "4"], cache_env)
    r_warm = _run_cmd([PY, str(HERE / "run_suite.py"), "--only", "cache_ttl", "--workers", "4"], cache_env)
    cache_data = json.loads(cache_file.read_text(encoding="utf-8")) if cache_file.is_file() else {}
    memo_ok = (
        r_cold.returncode == 0
        and r_warm.returncode == 0
        and "[CACHED]" in r_warm.stdout
        and isinstance(cache_data.get("file_ast"), dict)
        and len(cache_data["file_ast"]) > 0
    )

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (5, 3, 0)

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "memo_ok": memo_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and memo_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave58_"))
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
            "recon_mcp_and_ui": case_recon_mcp_and_ui(cli_env),
            "openapi_and_daemon": case_openapi_and_daemon(tmp_dir, tmp_ledger),
            "fusion_z3_memo_and_version": case_fusion_z3_memo_and_version(tmp_dir, cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
