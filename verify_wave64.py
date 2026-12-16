"""verify_wave64.py -- Wave 64 v6.0.0 MAJOR RELEASE (90/90 Milestone: 30-Tool MCP, 34-Route OpenAPI & SDK v3, 66/66 Z3 & V6 Omni Architecture) lock.

Locks every Wave 64 v6.0.0 invariant (offline, zero network I/O, zero `pickle` import, zero PII, zero local paths):
  1. `mcp_server_stdio.py --self-check` (`tools >= 30`, `rewb_evm_scan`, `rewb_auto_deep`,
     `SERVER_VERSION >= "6.0.0"`, `protocol == "2024-11-05"`).
  2. `openapi_spec.build_openapi_spec()` (`len(paths) >= 34`, `/evm-scan`, `/auto-deep`) +
     ephemeral `WarmDaemonServer` (`127.0.0.1`) HTTP `401` unauth / `200` auth on `POST /evm-scan`
     and `POST /auto-deep`.
  3. `sdk_client_generator.py --self-check` (`generator_version >= "3.0.0"`, `route_count >= 34`,
     `34/34` Python & TypeScript parity).
  4. `convergent_apk_fusion.py` (`killchain.omni.cross_surface_c2_exfil` +
     `killchain.omni.supply_chain_backdoor_deploy`) + Z3 `66/66` `convergence_formal_verifier`.
  5. `docs/V6_OMNI_ARCHITECTURE.md` exists (zero PII) & `pyproject.toml >= 6.0.0`.

    python verify_wave64.py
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


def _parse_json_out(stdout: str) -> dict:
    raw = (stdout or "").strip()
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        for line in reversed(raw.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    return json.loads(line)
                except json.JSONDecodeError:
                    continue
    return {}


def case_mcp_and_sdk_v3(cli_env: dict[str, str]) -> dict:
    mcp_proc = _run_cmd([PY, str(HERE / "mcp_server_stdio.py"), "--self-check"], cli_env)
    mcp_payload = _parse_json_out(mcp_proc.stdout) if mcp_proc.returncode == 0 else {}
    tool_names = {t.get("name") for t in mcp_server_stdio.TOOL_DEFINITIONS}
    mcp_ok = (
        mcp_proc.returncode == 0
        and mcp_payload.get("ok") is True
        and int(mcp_payload.get("tools", 0)) >= 30
        and {"rewb_evm_scan", "rewb_auto_deep"} <= tool_names
        and mcp_server_stdio.SERVER_VERSION >= "6.0.0"
        and mcp_payload.get("protocol") == "2024-11-05"
    )

    sdk_proc = _run_cmd([PY, str(HERE / "sdk_client_generator.py"), "--self-check"], cli_env)
    sdk_payload = _parse_json_out(sdk_proc.stdout) if sdk_proc.returncode == 0 else {}
    sdk_ok = (
        sdk_proc.returncode == 0
        and sdk_payload.get("pass") is True
        and str(sdk_payload.get("generator_version") or "") >= "3.0.0"
        and int(sdk_payload.get("route_count", 0)) >= 34
        and sdk_payload.get("py_route_parity") == f"{sdk_payload.get('route_count')}/{sdk_payload.get('route_count')}"
        and sdk_payload.get("ts_route_parity") == f"{sdk_payload.get('route_count')}/{sdk_payload.get('route_count')}"
    )
    return {
        "mcp_tools": int(mcp_payload.get("tools", 0)),
        "mcp_ok": mcp_ok,
        "sdk_routes": int(sdk_payload.get("route_count", 0)),
        "sdk_ok": sdk_ok,
        "pass": mcp_ok and sdk_ok,
    }


def case_openapi_and_daemon(tmp_dir: Path, iso_ledger: Path) -> dict:
    spec = openapi_spec.build_openapi_spec()
    paths = spec.get("paths") or {}
    openapi_ok = spec.get("openapi") == "3.1.0" and len(paths) >= 34 and {"/evm-scan", "/auto-deep"} <= set(paths)

    sol = tmp_dir / "Vault.sol"
    sol.write_text(
        "pragma solidity ^0.8.0;\n"
        "contract Vault {\n"
        "  function nuke(address payable to) external { selfdestruct(to); }\n"
        "}\n",
        encoding="utf-8",
    )

    d_state = tmp_dir / "w64_daemon_state"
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
            conn.request("POST", "/evm-scan", body=b"{}", headers={"Content-Type": "application/json"})
            r1 = conn.getresponse()
            r1.read()
            conn.request("POST", "/auto-deep", body=b"{}", headers={"Content-Type": "application/json"})
            r2 = conn.getresponse()
            r2.read()
            unauth_401_ok = r1.status == 401 and r2.status == 401
        finally:
            conn.close()

        client = async_daemon_client.WarmDaemonClient(state_dir=d_state)
        ev_resp = client.request("/evm-scan", {"path": str(sol)}, method="POST")
        ad_resp = client.request("/auto-deep", {"target": "https://xn--pple-43d.com/login", "live_network": False}, method="POST")
        auth_200_ok = (
            (ev_resp.get("schema") or ev_resp.get("schema_version")) == "rewb.smart_contract_evm.v1"
            and bool(ev_resp.get("findings"))
            and ad_resp.get("route_family") == "web_url"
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


def case_fusion_z3_docs_and_version() -> dict:
    findings = [
        {"rule": "net.ip.untrusted_public_c2_endpoint", "severity": "medium", "message": "c2 ip"},
        {"rule": "ml.pickle.dangerous_global_exec", "severity": "high", "message": "os.system"},
        {"rule": "cicd.gha.pull_request_target_injection", "severity": "high", "message": "pr target"},
        {"rule": "evm.sol.delegatecall_untrusted_target", "severity": "high", "message": "delegatecall"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    fusion_ok = (
        "killchain.omni.cross_surface_c2_exfil" in fired
        and "killchain.omni.supply_chain_backdoor_deploy" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 66

    doc_path = HERE / "docs" / "V6_OMNI_ARCHITECTURE.md"
    doc_text = doc_path.read_text(encoding="utf-8") if doc_path.is_file() else ""
    win_home_marker = "C:" + "\\Users\\"
    posix_home_marker = "C:" + "/Users/"
    doc_ok = len(doc_text) > 500 and "66/66" in doc_text and win_home_marker not in doc_text and posix_home_marker not in doc_text

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (6, 0, 0)

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "doc_ok": doc_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and doc_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave64_"))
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
            "mcp_and_sdk_v3": case_mcp_and_sdk_v3(cli_env),
            "openapi_and_daemon": case_openapi_and_daemon(tmp_dir, tmp_ledger),
            "fusion_z3_docs_and_version": case_fusion_z3_docs_and_version(),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
