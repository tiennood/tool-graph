"""verify_wave28.py -- Wave 28 v1.6.0 (Sigma 2.0 Synthesizer, Exact SEPT/EDF Triage Scheduler, Transparency Log) lock.

Locks every Wave 28 v1.6.0 invariant (zero PII, zero hardcoded local paths):
  1. `sigma_rule_synthesizer.py` + CLI `synth-sigma`: synthesizes deterministic
     SigmaHQ v2.0 YAML (`rewb.sigma_synth.v1`), passes `yaml.safe_load()` when
     PyYAML is present, maps domain->logsource & decision->level, extracts MITRE
     `attack.t1xxx` tags, and strips local paths/PII.
  2. `triage_queue_scheduler.py` + CLI `schedule-triage`: exact Smith's Rule
     SEPT optimality + EDF with `missed_deadlines` + `budget_s` deferral +
     parallel `workers` makespan + basename-only zero-PII output.
  3. `evidence_transparency_log.py` + CLI `tlog-append` / `tlog-verify`:
     append-only SQLite WAL (`rewb.tlog.v1`) hash chain, inclusion proofs,
     1-byte payload tamper detection + deleted-row sequence-gap detection
     (`tlog-verify` exits 0 valid / 1 tampered), and `pyproject.toml >= 1.6.0`.

    python verify_wave28.py
"""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import consumers  # noqa: F401
import evidence_transparency_log
import sigma_rule_synthesizer
import triage_queue_scheduler

PY = sys.executable


def _sample_envelope() -> dict:
    return {
        "path": "dropper.exe",
        "artifact": {
            "domain": "pe",
            "sha256": "a" * 64,
        },
        "route": {"domain": "pe", "goals": []},
        "verdict": {
            "decision": "block",
            "reasons": ["pe.injection.triplet"],
            "severity_counts": {"high": 1, "medium": 1, "low": 0, "info": 0},
            "budget_ok": True,
            "total_p90_s": 0.01,
        },
        "findings": [
            {
                "rule": "pe.injection.triplet",
                "severity": "high",
                "message": "process injection triplet detected (T1055)",
                "evidence": {
                    "apis": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
                    "sample": ["C:\\Users\\analyst\\secret\\dropper.exe", "powershell -enc"],
                    "mitre": ["T1055"],
                },
            },
            {
                "rule": "ioc.c2_url",
                "severity": "medium",
                "message": "external C2 URL extracted (T1071.001)",
                "evidence": {
                    "imphash": "0123456789abcdef0123456789abcdef",
                    "mitre": ["T1071.001"],
                },
            },
        ],
        "execution": {
            "plan_status": "ok",
            "elapsed_s": 0.005,
            "steps": ["mmap_pe_imports", "detect_pe_injection_apis", "evaluate_verdict"],
        },
    }


def case_sigma_rule_synthesizer(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env = _sample_envelope()
    res1 = sigma_rule_synthesizer.synthesize_sigma_rule(env, date="2026/12/16")
    res2 = sigma_rule_synthesizer.synthesize_sigma_rule(env, date="2026/12/16")

    yaml_text = str(res1.get("yaml") or "")
    yaml_roundtrip_ok = True
    try:
        import yaml  # type: ignore[import-not-found]

        parsed = yaml.safe_load(yaml_text)
        yaml_roundtrip_ok = (
            isinstance(parsed, dict)
            and parsed.get("id") == res1.get("id")
            and parsed.get("level") == "high"
            and parsed.get("logsource", {}).get("product") == "windows"
            and "selection_hash" in (parsed.get("detection") or {})
        )
    except ImportError:
        yaml_roundtrip_ok = (
            "status: experimental" in yaml_text
            and "product: windows" in yaml_text
            and "level: high" in yaml_text
        )

    pii_stripped = "C:\\Users\\" not in yaml_text and "/Users/" not in yaml_text

    inproc_ok = (
        res1.get("schema") == sigma_rule_synthesizer.SCHEMA_VERSION
        and res1.get("id") == res2.get("id")
        and res1.get("yaml") == res2.get("yaml")
        and res1.get("level") == "high"
        and res1.get("sha256") == "a" * 64
        and "attack.t1055" in (res1.get("tags") or [])
        and "attack.t1071.001" in (res1.get("tags") or [])
        and yaml_roundtrip_ok
        and pii_stripped
    )

    env_path = tmp_dir / "env_sigma.json"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    out_yml = tmp_dir / "rule.yml"
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "synth-sigma", str(env_path), "--out", str(out_yml)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and out_yml.is_file():
        written = out_yml.read_text(encoding="utf-8")
        cli_ok = (
            f"SHA256={'a' * 64}" in written
            and "level: high" in written
            and "attack.t1055" in written
        )

    return {
        "inproc_ok": inproc_ok,
        "yaml_roundtrip_ok": yaml_roundtrip_ok,
        "pii_stripped": pii_stripped,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_triage_queue_scheduler(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    # 1. Exact SEPT ordering + Smith's Rule mean flow time + basename-only zero-PII
    items = [
        {"path": "C:\\Users\\analyst\\slow.bin", "domain": "pe", "predicted_p90_s": 5.0, "deadline_s": 6.0},
        {"path": "/home/victim/fast.bin", "domain": "pe", "predicted_p90_s": 1.0, "deadline_s": 2.0},
        {"path": "C:\\temp\\mid.bin", "domain": "pe", "predicted_p90_s": 2.0, "deadline_s": 3.5},
    ]
    sept = triage_queue_scheduler.schedule_triage_queue(items, policy="sept", workers=1)
    sept_names = [row["basename"] for row in sept.get("selected") or []]
    sept_json = json.dumps(sept)
    pii_clean = "C:\\Users\\" not in sept_json and "/home/victim/" not in sept_json
    # Optimal flow times: 1.0, 3.0, 8.0 -> mean = 4.0
    sept_ok = (
        sept.get("schema_version") == triage_queue_scheduler.SCHEMA_VERSION
        and sept_names == ["fast.bin", "mid.bin", "slow.bin"]
        and abs(float(sept.get("mean_flow_time_s", 0.0)) - 4.0) < 1e-6
        and abs(float(sept.get("makespan_s", 0.0)) - 8.0) < 1e-6
        and pii_clean
    )

    # 2. EDF with missed deadline + budget deferral + multi-worker makespan
    edf_items = [
        {"basename": "urgent.bin", "domain": "pe", "predicted_p90_s": 3.0, "deadline_s": 2.5},
        {"basename": "later.bin", "domain": "pe", "predicted_p90_s": 1.0, "deadline_s": 10.0},
    ]
    edf = triage_queue_scheduler.schedule_triage_queue(edf_items, policy="edf", workers=1)
    edf_ok = (
        [r["basename"] for r in edf.get("selected") or []] == ["urgent.bin", "later.bin"]
        and edf.get("missed_deadlines") == 1
    )

    budgeted = triage_queue_scheduler.schedule_triage_queue(items, policy="sept", budget_s=3.5, workers=1)
    budget_ok = (
        budgeted.get("selected_count") == 2
        and budgeted.get("deferred_count") == 1
        and budgeted["deferred"][0]["defer_reason"] == "exceeds_budget"
    )

    # 3. CLI `entrypoint.py schedule-triage` on real tiny files
    f1 = tmp_dir / "a.bin"
    f2 = tmp_dir / "b.bin"
    f1.write_bytes(b"MZ" + b"\x00" * 128)
    f2.write_bytes(b"\x7fELF" + b"\x00" * 128)
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "schedule-triage", str(f1), str(f2), "--policy", "sept", "--workers", "2"],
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
                payload.get("schema_version") == triage_queue_scheduler.SCHEMA_VERSION
                and payload.get("total_items") == 2
                and payload.get("workers") == 2
                and str(tmp_dir) not in proc.stdout
            )
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "sept_ok": sept_ok,
        "edf_ok": edf_ok,
        "budget_ok": budget_ok,
        "cli_ok": cli_ok,
        "pass": sept_ok and edf_ok and budget_ok and cli_ok,
    }


def case_transparency_log_and_version(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    db_path = tmp_dir / "tlog.sqlite"
    tlog = evidence_transparency_log.TransparencyLog(db_path)

    r1 = tlog.append({"verdict": {"decision": "allow"}, "id": 1}, artifact_sha256="1" * 64, verdict="allow")
    r2 = tlog.append({"verdict": {"decision": "block"}, "id": 2}, artifact_sha256="2" * 64, verdict="block")
    r3 = tlog.append({"verdict": {"decision": "warn"}, "id": 3}, artifact_sha256="3" * 64, verdict="warn")

    proof = tlog.inclusion_proof(2)
    valid_res = tlog.verify_chain()
    inproc_valid = (
        r1["seq"] == 1
        and r2["prev_hash"] == r1["entry_hash"]
        and r3["prev_hash"] == r2["entry_hash"]
        and proof.get("found") is True
        and proof.get("chain_head_seq") == 3
        and proof.get("chain_head_hash") == r3["entry_hash"]
        and valid_res.get("valid") is True
        and valid_res.get("checked_entries") == 3
    )

    # CLI `tlog-append` + `tlog-verify` (valid -> rc=0)
    cli_db = tmp_dir / "cli_tlog.sqlite"
    rec_json = tmp_dir / "tlog_record.json"
    rec_json.write_text(json.dumps(_sample_envelope()), encoding="utf-8")

    p_app = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "tlog-append", str(rec_json), "--db", str(cli_db)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    p_ver_ok = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "tlog-verify", "--db", str(cli_db)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )

    # 1-byte payload tamper -> verify_chain valid=False AND CLI `tlog-verify` exits 1
    conn = sqlite3.connect(str(cli_db))
    try:
        conn.execute("UPDATE tlog_entries SET payload_json = payload_json || ' ' WHERE seq = 1")
        conn.commit()
    finally:
        conn.close()

    p_ver_bad = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "tlog-verify", "--db", str(cli_db)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    cli_ok = p_app.returncode == 0 and p_ver_ok.returncode == 0 and p_ver_bad.returncode == 1

    # Deleted middle row -> sequence gap caught
    conn2 = sqlite3.connect(str(db_path))
    try:
        conn2.execute("DELETE FROM tlog_entries WHERE seq = 2")
        conn2.commit()
    finally:
        conn2.close()
    gap_res = tlog.verify_chain()
    gap_caught = (
        gap_res.get("valid") is False
        and any("sequence_gap" in err for err in (gap_res.get("errors") or []))
    )

    # pyproject.toml version >= 1.6.0
    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (1, 6, 0)

    return {
        "inproc_valid": inproc_valid,
        "gap_caught": gap_caught,
        "cli_ok": cli_ok,
        "ver_ok": ver_ok,
        "pass": inproc_valid and gap_caught and cli_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave28_"))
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
            "sigma_rule_synthesizer": case_sigma_rule_synthesizer(tmp_dir, cli_env),
            "triage_queue_scheduler": case_triage_queue_scheduler(tmp_dir, cli_env),
            "transparency_log": case_transparency_log_and_version(tmp_dir, cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
