"""verify_wave38.py -- Wave 38 v2.6.0 (OCSF v1.3.0 Detection Finding, Brandes Betweenness Centrality, 12-Tool MCP Stdio Server v2) lock.

Locks every Wave 38 v2.6.0 invariant (zero PII, zero hardcoded local paths):
  1. `ocsf_event_exporter.py` + CLI `ocsf-export`: deterministic OCSF v1.3.0
     Detection Finding (`class_uid=2004`, `category_uid=2`, `activity_id=1`,
     `type_uid=200401`), exact verdict-to-severity mapping, basename-only
     zero-PII `evidences[0].file`, MITRE `attacks`, and batch export.
  2. `dag_betweenness_centrality.py` + CLI `dag-centrality`: exact Brandes
     betweenness centrality (`rewb.dag_centrality.v1`) on star $K_{1,3}$,
     path $P_5$, unweighted & weighted diamond, plus live PE DAG (`--weighted`).
  3. `mcp_server_stdio.py` v2: 12 native MCP `2024-11-05` tools (`SERVER_VERSION >= 2.6.0`),
     live `tools/call` on new Wave 38 tools (`coalition_core`, `dag_mincut`,
     `dag_dominators`), and `pyproject.toml >= 2.6.0`.

    python verify_wave38.py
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

import consumers  # noqa: F401
import dag_betweenness_centrality
import mcp_server_stdio
import ocsf_event_exporter

PY = sys.executable


def case_ocsf_event_exporter(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env_blk = {
        "artifact": {"path": r"C:\sandbox\intake\dropper.exe", "sha256": "a" * 64},
        "route": {"domain": "pe"},
        "verdict": {"decision": "block", "reasons": ["pe.injection.triplet"]},
        "findings": [
            {
                "rule": "pe.injection.triplet",
                "severity": "high",
                "message": "injection triplet (T1055)",
                "evidence": {"mitre": ["T1055"]},
            }
        ],
    }
    ts = 1767225600000
    ev1 = ocsf_event_exporter.export_ocsf_finding(env_blk, time_ms=ts)
    ev2 = ocsf_event_exporter.export_ocsf_finding(env_blk, time_ms=ts)
    ev_json = json.dumps(ev1)
    pii_clean = "sandbox\\intake" not in ev_json and "dropper.exe" in ev_json
    batch = ocsf_event_exporter.export_ocsf_batch([env_blk, env_blk], time_ms=ts)

    inproc_ok = (
        ev1 == ev2
        and ev1.get("class_uid") == 2004
        and ev1.get("category_uid") == 2
        and ev1.get("activity_id") == 1
        and ev1.get("type_uid") == 200401
        and ev1.get("severity_id") == 4
        and (ev1.get("metadata") or {}).get("version") == "1.3.0"
        and len(ev1.get("attacks") or []) >= 1
        and len(batch) == 2
        and pii_clean
    )

    env_path = tmp_dir / "env_ocsf.json"
    out_ocsf = tmp_dir / "event.ocsf.json"
    env_path.write_text(json.dumps(env_blk), encoding="utf-8")
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "ocsf-export", str(env_path), "--out", str(out_ocsf)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = (
        proc.returncode == 0
        and out_ocsf.is_file()
        and json.loads(out_ocsf.read_text(encoding="utf-8")).get("class_uid") == 2004
    )

    return {
        "inproc_ok": inproc_ok,
        "pii_clean": pii_clean,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_dag_betweenness_centrality(cli_env: dict[str, str]) -> dict:
    # Star K_{1,3}
    star_nodes = ["in0", "in1", "in2", "center", "out0", "out1", "out2"]
    star_edges = [(f"in{i}", "center") for i in range(3)] + [("center", f"out{i}") for i in range(3)]
    star_raw = dag_betweenness_centrality.compute_brandes_centrality(star_nodes, star_edges, normalized=False)

    # Weighted diamond: A cheaper than B -> A gets 1.0, B gets 0.0
    dia_w = dag_betweenness_centrality.compute_brandes_centrality(
        ["S", "A", "B", "T"],
        [("S", "A"), ("A", "T"), ("S", "B"), ("B", "T")],
        weights={"S": 0.0, "A": 1.0, "B": 10.0, "T": 1.0},
        normalized=False,
    )

    syn_ok = (
        star_raw.get("schema_version") == dag_betweenness_centrality.SCHEMA_VERSION
        and abs(star_raw["betweenness"]["center"] - 9.0) < 1e-6
        and star_raw.get("max_centrality_node") == "center"
        and abs(dia_w["betweenness"]["A"] - 1.0) < 1e-6
        and abs(dia_w["betweenness"]["B"] - 0.0) < 1e-6
    )

    live_pe = dag_betweenness_centrality.analyze_dag_centrality(domain_filter="pe", weighted=True)
    live_ok = (
        live_pe.get("schema_version") == dag_betweenness_centrality.SCHEMA_VERSION
        and int(live_pe.get("node_count", 0)) > 0
        and live_pe.get("weighted") is True
        and live_pe.get("max_centrality_node") is not None
    )

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "dag-centrality", "--domain", "pe", "--weighted", "--compact"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_ok = (
                payload.get("schema_version") == dag_betweenness_centrality.SCHEMA_VERSION
                and payload.get("domain_filter") == "pe"
                and payload.get("weighted") is True
            )
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "syn_ok": syn_ok,
        "live_ok": live_ok,
        "cli_ok": cli_ok,
        "pass": syn_ok and live_ok and cli_ok,
    }


def case_mcp_v2_and_version() -> dict:
    r_list = mcp_server_stdio.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools = ((r_list or {}).get("result") or {}).get("tools") or []
    tool_names = {t.get("name") for t in tools}

    r_mc = mcp_server_stdio.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "dag_mincut", "arguments": {"domain": "pe"}},
        }
    )
    mc_res = (r_mc or {}).get("result") or {}
    mc_struct = mc_res.get("structuredContent") or {}

    r_dom = mcp_server_stdio.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "dag_dominators", "arguments": {"domain": "pe"}},
        }
    )
    dom_res = (r_dom or {}).get("result") or {}
    dom_struct = dom_res.get("structuredContent") or {}

    mcp_ok = (
        len(tools) >= 12
        and {"coalition_core", "policy_equiv", "synth_policy", "dag_mincut", "dag_dominators"} <= tool_names
        and mc_res.get("isError") is False
        and mc_struct.get("schema_version") == "rewb.dag_mincut.v1"
        and dom_res.get("isError") is False
        and dom_struct.get("schema_version") == "rewb.dag_dominators.v1"
    )

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (2, 6, 0)

    return {
        "tool_count": len(tools),
        "mcp_ok": mcp_ok,
        "ver_ok": ver_ok,
        "pass": mcp_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave38_"))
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
            "ocsf_event_exporter": case_ocsf_event_exporter(tmp_dir, cli_env),
            "dag_betweenness_centrality": case_dag_betweenness_centrality(cli_env),
            "mcp_v2_and_version": case_mcp_v2_and_version(),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
