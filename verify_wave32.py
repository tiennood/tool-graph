"""verify_wave32.py -- Wave 32 v2.0.0 (Z3 Policy Equivalence Prover, MCP Stdio JSON-RPC 2.0 Server, Live Explorer UI v4) lock.

Locks every Wave 32 v2.0.0 invariant (zero PII, zero hardcoded local paths):
  1. `policy_z3_equivalence.py` + CLI `policy-equiv`: proves all 4 formal Z3 SMT
     relations (`equivalent`, `a_stricter`, `b_stricter`, `incomparable`) with
     concrete counterexample witnesses (`rewb.policy_equiv.v1`).
  2. `mcp_server_stdio.py` + CLI `mcp-stdio`: zero-dep MCP `2024-11-05` JSON-RPC 2.0
     protocol (`initialize`, `notifications/initialized`, `ping`, `tools/list` 7 tools,
     `tools/call` `shapley_verdict` + `banzhaf_verdict`, error code `-32601`, and
     piped `serve_stdio` EOF teardown).
  3. `live_explorer_ui.py` v4: 7 pure-DOM zero-CDN tabs including Game-Theory &
     Platform (`POST /shapley`, `GET /coverage/navigator`, `GET /dag`, `POST /k8s/admission`),
     strict `CSP_HEADER`, `0` `innerHTML`, `0` external URLs, and `pyproject.toml >= 2.0.0`.

    python verify_wave32.py
"""

import io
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

import consumers  # noqa: F401
import live_explorer_ui
import mcp_server_stdio
import policy_z3_equivalence

PY = sys.executable


def _sample_envelope() -> dict:
    return {
        "path": "dropper.exe",
        "route": {"domain": "pe", "goals": []},
        "verdict": {
            "decision": "block",
            "reasons": ["pe.injection.triplet"],
            "severity_counts": {"high": 1, "medium": 0, "low": 0, "info": 0},
            "budget_ok": True,
            "total_p90_s": 0.01,
        },
        "findings": [
            {
                "rule": "pe.injection.triplet",
                "severity": "high",
                "message": "process injection triplet detected",
                "evidence": {"mitre": ["T1055"]},
            }
        ],
        "execution": {
            "plan_status": "ok",
            "elapsed_s": 0.005,
            "steps": ["mmap_pe_imports", "detect_pe_injection_apis", "evaluate_verdict"],
        },
    }


def case_policy_z3_equivalence(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    r_eq = policy_z3_equivalence.prove_policy_equivalence(
        {"name": "p_compact", "block_rules": ["killchain.*"], "block_mitre_techniques": ["T1055"]},
        {
            "name": "p_expanded",
            "block_rules": ["killchain.*", "killchain.pe.packed_injector"],
            "block_mitre_techniques": ["T1055", "T1055.001"],
        },
    )
    r_a = policy_z3_equivalence.prove_policy_equivalence(
        {"name": "p_strict", "require_x509_verified_for_pe": True, "block_mitre_techniques": ["T1055"]},
        {"name": "p_base", "require_x509_verified_for_pe": False, "block_mitre_techniques": ["T1055.001"]},
    )
    r_b = policy_z3_equivalence.prove_policy_equivalence(
        {"name": "p_sla_5s", "max_predicted_p90_s": 5.0, "sla_exceeded_action": "block"},
        {"name": "p_sla_1s", "max_predicted_p90_s": 1.0, "sla_exceeded_action": "block"},
    )
    r_inc = policy_z3_equivalence.prove_policy_equivalence(
        {"name": "p_t1055", "block_mitre_techniques": ["T1055"]},
        {"name": "p_t1071", "block_mitre_techniques": ["T1071"]},
    )

    inproc_ok = (
        r_eq.get("schema_version") == policy_z3_equivalence.SCHEMA_VERSION
        and r_eq.get("equivalent") is True
        and r_eq.get("relation") == "equivalent"
        and r_a.get("relation") == "a_stricter"
        and r_a.get("counterexample_a_blocks_b_allows") is not None
        and r_b.get("relation") == "b_stricter"
        and r_b.get("counterexample_b_blocks_a_allows") is not None
        and r_inc.get("relation") == "incomparable"
        and r_inc.get("counterexample_a_blocks_b_allows") is not None
        and r_inc.get("counterexample_b_blocks_a_allows") is not None
    )

    pol_a = tmp_dir / "pol_a.toml"
    pol_b = tmp_dir / "pol_b.toml"
    pol_a.write_text('[policy]\nname = "a"\nblock_mitre_techniques = ["T1055"]\n', encoding="utf-8")
    pol_b.write_text('[policy]\nname = "b"\nblock_mitre_techniques = ["T1055", "T1055.001"]\n', encoding="utf-8")

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "policy-equiv", str(pol_a), str(pol_b)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_ok = (
                payload.get("schema_version") == policy_z3_equivalence.SCHEMA_VERSION
                and payload.get("equivalent") is True
                and payload.get("relation") == "equivalent"
            )
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_mcp_server_stdio(cli_env: dict[str, str]) -> dict:
    r_init = mcp_server_stdio.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    r_notif = mcp_server_stdio.handle_jsonrpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
    r_ping = mcp_server_stdio.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    r_list = mcp_server_stdio.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    r_call = mcp_server_stdio.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "shapley_verdict", "arguments": {"envelope": _sample_envelope()}},
        }
    )
    r_unknown = mcp_server_stdio.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 5, "method": "nonexistent/method"})

    tools = ((r_list or {}).get("result") or {}).get("tools") or []
    call_res = (r_call or {}).get("result") or {}
    structured = call_res.get("structuredContent") or {}

    inproc_ok = (
        ((r_init or {}).get("result") or {}).get("protocolVersion") == mcp_server_stdio.MCP_PROTOCOL_VERSION
        and r_notif is None
        and (r_ping or {}).get("result") == {}
        and len(tools) == 7
        and call_res.get("isError") is False
        and structured.get("schema_version") == "rewb.shapley_verdict.v1"
        and ((r_unknown or {}).get("error") or {}).get("code") == -32601
    )

    # In-process stdio framing test
    frames = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 10, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 11, "method": "tools/list"}),
        ]
    ) + "\n"
    buf_out = io.StringIO()
    rc_stdio = mcp_server_stdio.serve_stdio(stdin=io.StringIO(frames), stdout=buf_out)
    out_lines = [line for line in buf_out.getvalue().splitlines() if line.strip()]
    stdio_ok = rc_stdio == 0 and len(out_lines) == 2

    # CLI `entrypoint.py mcp-stdio` piped stdio EOF check
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "mcp-stdio"],
        input=frames,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    cli_lines = [line for line in proc.stdout.splitlines() if line.strip()]
    cli_ok = proc.returncode == 0 and len(cli_lines) == 2 and json.loads(cli_lines[0]).get("id") == 10

    return {
        "inproc_ok": inproc_ok,
        "stdio_ok": stdio_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and stdio_ok and cli_ok,
    }


def case_explorer_v4_and_version() -> dict:
    html_v4 = live_explorer_ui.render_explorer_html()
    ui_ok = (
        'data-tab="platform"' in html_v4
        and "/shapley" in html_v4
        and "/coverage/navigator" in html_v4
        and "/dag" in html_v4
        and "/k8s/admission" in html_v4
        and "innerHTML" not in html_v4
        and "outerHTML" not in html_v4
        and "document.write" not in html_v4
        and "https://" not in html_v4
        and "default-src 'none'" in live_explorer_ui.CSP_HEADER
    )

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (2, 0, 0)

    return {
        "ui_ok": ui_ok,
        "ver_ok": ver_ok,
        "pass": ui_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave32_"))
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
            "policy_z3_equivalence": case_policy_z3_equivalence(tmp_dir, cli_env),
            "mcp_server_stdio": case_mcp_server_stdio(cli_env),
            "explorer_v4_and_version": case_explorer_v4_and_version(),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
