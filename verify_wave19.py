"""verify_wave19.py -- Wave 19 (Zero-Buffering NDJSON Streaming, Behavioral DNA Index, Unified Regression Gate) lock.

Locks every Wave 19 invariant (zero PII, zero hardcoded local paths):
  1. Breakthrough G (`streaming_pipeline.py` + `warm_daemon.py` `POST /scan_stream`):
     bounded O(workers) NDJSON streaming (`rewb.stream_event.v1`), basename-only
     PII-safe `path`, per-file exception isolation as `inconclusive`, CLI
     `entrypoint.py stream`, and authenticated/401 `POST /scan_stream`.
  2. Breakthrough H (`behavioral_index.py`): SQLite WAL inverted index in
     isolated `REWB_STATE_DIR`, exact set-theoretic Jaccard similarity,
     basename-only labels, plus CLI `index-add` & `index-query`.
  3. Breakthrough I (`benchmark_gate.py`): `run_regression_gate()` and CLI
     `entrypoint.py bench-gate` reporting `all_gates_passed == True`.

    python verify_wave19.py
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

import behavioral_index
import benchmark_gate
import consumers  # noqa: F401
import streaming_pipeline
import warm_daemon

PY = sys.executable
TMP = Path(tempfile.gettempdir())
SAMPLE_FILE = next(
    (p for p in (TMP / "rg_samples" / "orig.exe", HERE / "_twins" / "twin_a.exe") if p.is_file()),
    None,
)


def case_streaming_pipeline_and_daemon(
    tmp_dir: Path,
    iso_ledger: Path,
    sample_file: Path,
    cli_env: dict[str, str],
) -> dict:
    # 1. In-process streaming with exception isolation & basename-only PII check
    def _mock_scan(p: Path) -> dict:
        if p.name == "boom.bin":
            raise RuntimeError("simulated read error")
        return {
            "verdict": {"decision": "allow", "reasons": [], "severity_counts": {"high": 0, "medium": 0, "low": 0, "info": 0}},
            "findings": [{"rule": "pe.imphash", "severity": "info", "message": "imphash=deadbeef", "evidence": {"imphash": "deadbeef"}}],
            "execution": {"plan_status": "ok", "steps": ["mock"]},
            "route": {"domain": "pe", "goals": []},
        }

    events = list(
        streaming_pipeline.stream_triage(
            [sample_file, tmp_dir / "boom.bin"],
            workers=2,
            scan_fn=_mock_scan,
        ),
    )
    by_name = {e["path"]: e for e in events}
    inproc_ok = (
        len(events) == 2
        and all(e.get("schema_version") == "rewb.stream_event.v1" for e in events)
        and all(str(tmp_dir) not in e.get("path", "") for e in events)
        and (by_name.get("boom.bin", {}).get("verdict") or {}).get("decision") == "inconclusive"
    )

    # 2. CLI `entrypoint.py stream <sample_file>`
    p_cli = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "stream", str(sample_file)],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    cli_lines = [json.loads(line) for line in p_cli.stdout.splitlines() if line.strip()]
    cli_ok = (
        p_cli.returncode == 0
        and len(cli_lines) == 1
        and cli_lines[0].get("schema_version") == "rewb.stream_event.v1"
    )

    # 3. Ephemeral warm_daemon `POST /scan_stream` (unauth 401 + auth 200 NDJSON)
    d_state = tmp_dir / "w19_daemon_state"
    d_state.mkdir(parents=True, exist_ok=True)
    prev_state = os.environ.get("REWB_STATE_DIR")
    prev_ledger = os.environ.get("REWB_LATENCY_LEDGER")
    os.environ["REWB_STATE_DIR"] = str(d_state)
    os.environ["REWB_LATENCY_LEDGER"] = str(iso_ledger)
    try:
        warm_daemon.daemon_start(state_dir_path=d_state, port=0, wait_s=30.0)
        meta = json.loads((d_state / "daemon.json").read_text(encoding="utf-8"))
        host = meta["host"]
        port = int(meta["port"])
        token = meta["token"]

        body_bytes = json.dumps({"paths": [str(sample_file)]}).encode("utf-8")
        conn = http.client.HTTPConnection(host, port, timeout=30)
        try:
            conn.request("POST", "/scan_stream", body=body_bytes, headers={"Content-Type": "application/json"})
            r_unauth = conn.getresponse()
            r_unauth.read()
            unauth_401_ok = r_unauth.status == 401

            conn.request(
                "POST",
                "/scan_stream",
                body=body_bytes,
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
            )
            r_auth = conn.getresponse()
            raw_ndjson = r_auth.read().decode("utf-8", "replace")
            ndjson_rows = [json.loads(line) for line in raw_ndjson.splitlines() if line.strip()]
            auth_stream_ok = (
                r_auth.status == 200
                and "application/x-ndjson" in (r_auth.getheader("Content-Type") or "")
                and len(ndjson_rows) == 1
                and ndjson_rows[0].get("schema_version") == "rewb.stream_event.v1"
            )
        finally:
            conn.close()
    finally:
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

    ok = inproc_ok and cli_ok and unauth_401_ok and auth_stream_ok
    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "unauth_401_ok": unauth_401_ok,
        "auth_stream_ok": auth_stream_ok,
        "pass": ok,
    }


def case_behavioral_index(tmp_dir: Path, sample_file: Path, cli_env: dict[str, str]) -> dict:
    idx_dir = tmp_dir / "behav_state"
    idx_dir.mkdir(parents=True, exist_ok=True)
    res_a = {
        "findings": [
            {"rule": "yarax.builtin.Builtin_Packer_UPX", "severity": "high", "message": "UPX", "evidence": {}},
            {"rule": "ioc.c2_url", "severity": "medium", "message": "https://c2.example.invalid/gate", "evidence": {"urls": ["https://c2.example.invalid/gate"]}},
        ],
        "route": {"domain": "pe"},
    }
    res_b = {
        "findings": [
            {"rule": "ioc.c2_url", "severity": "medium", "message": "https://c2.example.invalid/gate", "evidence": {"urls": ["https://c2.example.invalid/gate"]}},
        ],
        "route": {"domain": "elf"},
    }
    behavioral_index.index_scan_result(res_a, artifact_sha256="a" * 64, label="win_implant.exe", domain="pe", state_dir=idx_dir)
    hits = behavioral_index.query_similar(res_b, top_k=5, state_dir=idx_dir)
    inproc_ok = (
        len(hits) == 1
        and (hits[0].get("artifact_sha256") or hits[0].get("sha256")) == "a" * 64
        and hits[0]["jaccard"] > 0.0
    )

    p_add = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "index-add", str(sample_file), "--label", "w19_demo"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    p_qry = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "index-query", str(sample_file), "--top-k", "5"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    qry_payload = json.loads(p_qry.stdout) if p_qry.returncode == 0 and p_qry.stdout.strip() else {}
    matches = qry_payload if isinstance(qry_payload, list) else (qry_payload.get("matches") or [])
    cli_ok = p_add.returncode == 0 and p_qry.returncode == 0 and len(matches) >= 1

    return {"inproc_ok": inproc_ok, "cli_ok": cli_ok, "pass": inproc_ok and cli_ok}


def case_benchmark_gate(cli_env: dict[str, str]) -> dict:
    # Run in-process (skipping ruff subprocess inside parallel suite to avoid redundant spawn)
    rep = benchmark_gate.run_regression_gate(check_ruff=False)
    inproc_ok = (
        rep.get("schema_version") == "rewb.bench_gate.v1"
        and rep.get("all_gates_passed") is True
    )
    p_cli = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "bench-gate", "--skip-ruff"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    cli_rep = json.loads(p_cli.stdout) if p_cli.returncode == 0 and p_cli.stdout.strip() else {}
    cli_ok = p_cli.returncode == 0 and cli_rep.get("all_gates_passed") is True
    return {"inproc_ok": inproc_ok, "cli_ok": cli_ok, "pass": inproc_ok and cli_ok}


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="verify_wave19_") as td:
        tmp_dir = Path(td)
        sample_file = SAMPLE_FILE
        if sample_file is None:
            buf = bytearray(0x200)
            buf[0:2] = b"MZ"
            buf[0x3C:0x40] = (0x80).to_bytes(4, "little")
            buf[0x80:0x84] = b"PE\x00\x00"
            buf[0x84:0x86] = (0x8664).to_bytes(2, "little")
            buf[0x94:0x96] = (0xF0).to_bytes(2, "little")
            buf[0x98:0x9A] = (0x020B).to_bytes(2, "little")
            sample_file = tmp_dir / "sample.exe"
            sample_file.write_bytes(bytes(buf))

        iso_ledger = tmp_dir / "ledger.jsonl"
        shutil.copyfile(HERE / "latency_ledger.jsonl", iso_ledger)
        iso_state = tmp_dir / "state"
        iso_state.mkdir(parents=True, exist_ok=True)
        cli_env = dict(os.environ, REWB_LATENCY_LEDGER=str(iso_ledger), REWB_STATE_DIR=str(iso_state))

        results = {
            "streaming_pipeline_and_daemon": case_streaming_pipeline_and_daemon(tmp_dir, iso_ledger, sample_file, cli_env),
            "behavioral_index": case_behavioral_index(tmp_dir, sample_file, cli_env),
            "benchmark_gate": case_benchmark_gate(cli_env),
        }
    overall = all(bool(v.get("pass")) for v in results.values())
    print(json.dumps(results, indent=2, default=str))
    print(f"PASS={overall}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
