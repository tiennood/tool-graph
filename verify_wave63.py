"""verify_wave63.py -- Wave 63 v5.8.0 (Smart Contract/EVM Surface, 28-Tool MCP, 32-Route OpenAPI, 64/64 Z3 & 89/89 Suite) lock.

Locks every Wave 63 v5.8.0 invariant (offline, zero network I/O, zero `pickle` import, zero PII, zero local paths):
  1. `smart_contract_evm_analyzer.py --self-check`, `entrypoint.py evm-scan --self-check`,
     `plugin_loader.CORE_NAMES` registration, and `universal_artifact_router.auto_deep_scan()`
     routing `.sol` / `.vy` / `.evm` -> `route_family == "smart_contract_evm"`.
  2. `mcp_server_stdio.py --self-check` (`tools >= 28`, `rewb_ml_scan`, `protocol == "2024-11-05"`).
  3. `openapi_spec.build_openapi_spec()` (`len(paths) >= 32`, `/ml-scan`) + ephemeral `WarmDaemonServer`
     (`127.0.0.1`) HTTP `401` unauth / `200` auth on `POST /ml-scan`.
  4. `convergent_apk_fusion.py` (`killchain.evm.reentrancy_or_delegatecall_drain` +
     `killchain.evm.owner_rugpull_or_tx_origin_hijack`) + Z3 `64/64` `convergence_formal_verifier` +
     `pyproject.toml >= 5.8.0`.

    python verify_wave63.py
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
import plugin_loader
import universal_artifact_router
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


def case_evm_cli_router_and_mcp(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    evm_mod = _run_cmd([PY, str(HERE / "smart_contract_evm_analyzer.py"), "--self-check"], cli_env).returncode == 0
    evm_cli = _run_cmd([PY, str(HERE / "entrypoint.py"), "evm-scan", "--self-check"], cli_env).returncode == 0
    core_ok = "smart_contract_evm_analyzer.py" in set(plugin_loader.CORE_NAMES)

    sol = tmp_dir / "Vault.sol"
    sol.write_text(
        "pragma solidity ^0.8.0;\n"
        "contract Vault {\n"
        "  mapping(address => uint) balances;\n"
        "  function withdraw(uint amt) external {\n"
        "    require(tx.origin == msg.sender);\n"
        "    (bool ok,) = msg.sender.call{value: amt}(\"\");\n"
        "    require(ok);\n"
        "    balances[msg.sender] -= amt;\n"
        "  }\n"
        "  function nuke(address payable to) external { selfdestruct(to); }\n"
        "}\n",
        encoding="utf-8",
    )
    vy = tmp_dir / "Token.vy"
    vy.write_text("# @version ^0.3.9\n@external\ndef destroy():\n    selfdestruct(msg.sender)\n", encoding="utf-8")
    evm = tmp_dir / "code.evm"
    evm.write_text("0x6080604052f4ff\n", encoding="utf-8")

    r_sol = universal_artifact_router.auto_deep_scan(str(sol), live_network=False)
    r_vy = universal_artifact_router.auto_deep_scan(str(vy), live_network=False)
    r_evm = universal_artifact_router.auto_deep_scan(str(evm), live_network=False)
    sol_items = (r_sol.get("findings") or {}).get("items") or []
    sol_rules = {str(f.get("rule") or "") for f in sol_items if isinstance(f, dict)}
    route_ok = (
        r_sol.get("route_family") == "smart_contract_evm"
        and "killchain.evm.reentrancy_or_delegatecall_drain" in sol_rules
        and r_vy.get("route_family") == "smart_contract_evm"
        and r_evm.get("route_family") == "smart_contract_evm"
    )

    mcp_proc = _run_cmd([PY, str(HERE / "mcp_server_stdio.py"), "--self-check"], cli_env)
    mcp_payload = json.loads(mcp_proc.stdout.strip().splitlines()[-1]) if mcp_proc.returncode == 0 else {}
    tool_names = {t.get("name") for t in mcp_server_stdio.TOOL_DEFINITIONS}
    mcp_ok = (
        mcp_proc.returncode == 0
        and mcp_payload.get("ok") is True
        and int(mcp_payload.get("tools", 0)) >= 28
        and "rewb_ml_scan" in tool_names
        and mcp_payload.get("protocol") == "2024-11-05"
    )
    return {
        "evm_mod": evm_mod,
        "evm_cli": evm_cli,
        "core_ok": core_ok,
        "route_ok": route_ok,
        "mcp_tools": int(mcp_payload.get("tools", 0)),
        "mcp_ok": mcp_ok,
        "pass": evm_mod and evm_cli and core_ok and route_ok and mcp_ok,
    }


def case_openapi_and_daemon(tmp_dir: Path, iso_ledger: Path) -> dict:
    spec = openapi_spec.build_openapi_spec()
    paths = spec.get("paths") or {}
    openapi_ok = spec.get("openapi") == "3.1.0" and len(paths) >= 32 and "/ml-scan" in paths

    sample_pkl = tmp_dir / "payload.pkl"
    sample_pkl.write_bytes(b"\x80\x02cos\nsystem\nq\x00X\x02\x00\x00\x00idq\x01\x85q\x02Rq\x03.")

    d_state = tmp_dir / "w63_daemon_state"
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
            conn.request("POST", "/ml-scan", body=b"{}", headers={"Content-Type": "application/json"})
            r1 = conn.getresponse()
            r1.read()
            unauth_401_ok = r1.status == 401
        finally:
            conn.close()

        client = async_daemon_client.WarmDaemonClient(state_dir=d_state)
        resp = client.request("/ml-scan", {"path": str(sample_pkl)}, method="POST")
        auth_200_ok = (resp.get("schema") or resp.get("schema_version")) == "rewb.ml_model_supplychain.v1" and bool(
            resp.get("findings")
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


def case_fusion_z3_and_version() -> dict:
    findings = [
        {"rule": "evm.sol.reentrancy_external_call_before_state", "severity": "high", "message": "reentrancy"},
        {"rule": "evm.sol.selfdestruct_or_arbitrary_suicide", "severity": "high", "message": "selfdestruct"},
        {"rule": "evm.sol.hidden_mint_or_owner_drain", "severity": "high", "message": "owner drain"},
        {"rule": "evm.sol.tx_origin_auth_bypass", "severity": "high", "message": "tx.origin"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    fusion_ok = (
        "killchain.evm.reentrancy_or_delegatecall_drain" in fired
        and "killchain.evm.owner_rugpull_or_tx_origin_hijack" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 64

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (5, 8, 0)

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave63_"))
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
            "evm_cli_router_and_mcp": case_evm_cli_router_and_mcp(tmp_dir, cli_env),
            "openapi_and_daemon": case_openapi_and_daemon(tmp_dir, tmp_ledger),
            "fusion_z3_and_version": case_fusion_z3_and_version(),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
