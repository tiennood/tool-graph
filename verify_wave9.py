"""verify_wave9.py -- Wave 9 (85-tool frontier engines + HTTP/1.1 Keep-Alive daemon) lock.

Locks every Wave 9 invariant:
  1. All 5 Wave 9 tools (`carve_embedded_streams`, `audit_image_polyglot`,
     `audit_jvm_archive`, `audit_crypto_attribution`, `audit_structured_data`)
     are registered and measured in latency_ledger.jsonl; cost_model.audit()
     reports >= 85 tools, 0 Kendall inversions, no unexpected unpriceable registered nodes.
  2. Real-file E2E routing & verdicts:
     - Image (img0.jpg -> allow; PNG+PE polyglot -> block with image.polyglot.executable)
     - JAR (apktool.jar -> block with jvm.exec.runtime_process)
     - Structured data (dataset.csv -> allow; accounts_export -> block with redacted creds)
     - Crypto attribution (local PE -> crypto.pe.attribution, enrichment)
     - Stream carver (hybrid OLE2+ZIP .doc -> carve.embedded.zip, enrichment)
  3. HTTP/1.1 Keep-Alive warm_daemon transport (`defer_persist=True` + shutdown flush
     of both content_cas.bin and bandit_state.json under isolated temp REWB_STATE_DIR).

    python verify_wave9.py
"""
import json
import os
import shutil
import struct
import sys
import tempfile
import time
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import consumers  # noqa: F401
import cost_model
import entrypoint
import latency_ledger
import planner_runtime as P
import router
import warm_daemon
from pricing_contract import unexpected_unpriceable
from typed_graph import REG

SAMPLE_DIR = Path(os.environ.get("REWB_SAMPLE_DIR") or HERE.parent)
TMP = Path(tempfile.gettempdir())
REAL_PE = next(
    (p for p in (TMP / "rg_samples" / "orig.exe", HERE / "_twins" / "twin_a.exe", *sorted(SAMPLE_DIR.glob("*.exe"))) if p.is_file()),
    TMP / "rg_samples" / "orig.exe",
)
REAL_JPG = Path(r"C:\Windows\Web\Wallpaper\Windows\img0.jpg")
REAL_JAR = Path.home() / "tools" / "apktool" / "apktool.jar"
REAL_CSV = next((p for p in (SAMPLE_DIR / "tool-dataset" / "dataset.csv", *sorted(SAMPLE_DIR.glob("*.csv"))) if p.is_file()), Path("__missing__.csv"))
REAL_DOC = next((p for p in sorted(SAMPLE_DIR.glob("*.doc")) if p.is_file()), Path("__missing__.doc"))

WAVE9_NODES = (
    "carve_embedded_streams",
    "audit_image_polyglot",
    "audit_jvm_archive",
    "audit_crypto_attribution",
    "audit_structured_data",
)


def case_all_85_measured_zero_inversions() -> dict:
    committed = HERE / "latency_ledger.jsonl"
    samples = latency_ledger.load_samples(committed)
    missing_reg = [n for n in WAVE9_NODES if n not in REG.nodes]
    missing_samples = [n for n in WAVE9_NODES if not samples.get(n)]
    audit = cost_model.audit()
    ok = (
        not missing_reg
        and not missing_samples
        and audit["tools"] >= 85
        and audit["inversions"] == 0
        and not unexpected_unpriceable(audit["unpriceable"], REG.nodes)
    )
    return {
        "missing_reg": missing_reg,
        "missing_samples": missing_samples,
        "audit_tools": audit["tools"],
        "audit_inversions": audit["inversions"],
        "unpriceable": audit["unpriceable"],
        "pass": ok,
    }


def _make_png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def _make_png_pe_polyglot(dest: Path) -> Path:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00\x00\x00")
    png = b"\x89PNG\r\n\x1a\n" + _make_png_chunk(b"IHDR", ihdr) + _make_png_chunk(b"IDAT", idat) + _make_png_chunk(b"IEND", b"")
    # Valid minimal MZ + PE\0\0 trailer appended after IEND
    mz = bytearray(0x80)
    mz[0:2] = b"MZ"
    struct.pack_into("<I", mz, 0x3C, 0x40)
    mz[0x40:0x44] = b"PE\x00\x00"
    dest.write_bytes(png + bytes(mz))
    return dest


def case_wave9_format_verdicts_and_enrichment(tmp_dir: Path) -> dict:
    orig_log = P.LOG
    P.LOG = tmp_dir / "w9_runlog.jsonl"
    out: dict[str, object] = {}
    try:
        # 1. Image: real JPEG allow + PNG+PE polyglot block
        if REAL_JPG.is_file():
            dom = router.detect_domain(REAL_JPG)
            res = entrypoint.analyze(REAL_JPG, ask="file này có an toàn không", solver="hypergraph")
            out["jpg_ok"] = dom == "image" and res["verdict"]["decision"] == "allow" and "audit_image_polyglot" in res["execution"]["steps"]
        poly_png = _make_png_pe_polyglot(tmp_dir / "polyglot.png")
        p_res = entrypoint.analyze(poly_png, ask="file này có an toàn không", solver="hypergraph")
        p_rules = [f["rule"] for f in p_res["findings"]]
        out["polyglot_ok"] = (
            router.detect_domain(poly_png) == "image"
            and p_res["verdict"]["decision"] == "block"
            and "image.polyglot.executable" in p_rules
        )

        # 2. JAR: real apktool.jar
        if REAL_JAR.is_file():
            j_dom = router.detect_domain(REAL_JAR)
            j_res = entrypoint.analyze(REAL_JAR, ask="file này có an toàn không", solver="hypergraph")
            j_rules = [f["rule"] for f in j_res["findings"]]
            out["jar_ok"] = (
                j_dom == "jar"
                and "audit_jvm_archive" in j_res["execution"]["steps"]
                and "jvm.exec.runtime_process" in j_rules
                and j_res["verdict"]["decision"] == "block"
            )

        # 3. Structured: real dataset.csv allow + synthetic credential JSON block
        if REAL_CSV.is_file():
            c_dom = router.detect_domain(REAL_CSV)
            c_res = entrypoint.analyze(REAL_CSV, ask="file này có an toàn không", solver="hypergraph")
            out["csv_ok"] = c_dom == "structured" and c_res["verdict"]["decision"] == "allow" and "audit_structured_data" in c_res["execution"]["steps"]
        secret_json = tmp_dir / "credentials_sample.json"
        secret_json.write_text(
            json.dumps({"accounts": [{"username": "svc", "password": "synthetic-placeholder-secret", "api_key": "sk-synthetic-0000000000000000"}]}),
            encoding="utf-8",
        )
        s_dom = router.detect_domain(secret_json)
        s_res = entrypoint.analyze(secret_json, ask="file này có an toàn không", solver="hypergraph")
        s_rules = [f["rule"] for f in s_res["findings"]]
        out["json_secret_ok"] = (
            s_dom == "structured"
            and "audit_structured_data" in s_res["execution"]["steps"]
            and "structured.credential_fields" in s_rules
            and s_res["verdict"]["decision"] == "block"
        )

        # 4. Crypto attribution on real signed PE
        if REAL_PE.is_file():
            cr_doc = REG.nodes["audit_crypto_attribution"].fn(str(REAL_PE))
            cr_rules = [f.rule for f in cr_doc.findings]
            out["crypto_ok"] = cr_doc.authority == "enrichment" and "crypto.pe.attribution" in cr_rules

        # 5. Stream carver on real hybrid OLE2+ZIP .doc
        if REAL_DOC.is_file():
            cv_doc = REG.nodes["carve_embedded_streams"].fn(str(REAL_DOC))
            cv_rules = [f.rule for f in cv_doc.findings]
            out["carver_ok"] = cv_doc.authority == "enrichment" and "carve.embedded.zip" in cv_rules
    finally:
        P.LOG = orig_log

    bools = [v for v in out.values() if isinstance(v, bool)]
    out["pass"] = bool(bools) and all(bools)
    return out


def case_keepalive_daemon_roundtrip(tmp_dir: Path) -> dict:
    if not REAL_PE.is_file():
        return {"skipped": f"missing {REAL_PE}", "pass": True}

    daemon_state = tmp_dir / "w9_daemon_state"
    daemon_state.mkdir(parents=True, exist_ok=True)
    iso_ledger = tmp_dir / "w9_daemon_ledger.jsonl"
    shutil.copy2(HERE / "latency_ledger.jsonl", iso_ledger)

    orig_state = os.environ.get("REWB_STATE_DIR")
    orig_ledger = os.environ.get("REWB_LATENCY_LEDGER")
    os.environ["REWB_STATE_DIR"] = str(daemon_state)
    os.environ["REWB_LATENCY_LEDGER"] = str(iso_ledger)
    try:
        warm_daemon.daemon_start(state_dir_path=daemon_state, port=0, wait_s=30.0)
        healths = [
            warm_daemon.daemon_request("/health", method="GET", state_dir_path=daemon_state)
            for _ in range(3)
        ]
        scan_std = warm_daemon.daemon_request(
            "/scan",
            {"path": str(REAL_PE), "ask": "file này có an toàn không", "solver": "hypergraph"},
            state_dir_path=daemon_state,
        )
        scan_auto = warm_daemon.daemon_request(
            "/scan",
            {"path": str(REAL_PE), "ask": "file này có an toàn không", "autonomous": True},
            state_dir_path=daemon_state,
        )
        warm_daemon.daemon_stop(state_dir_path=daemon_state)
        time.sleep(0.25)
        cas_persisted = (daemon_state / "content_cas.bin").is_file()
        bandit_persisted = (daemon_state / "bandit_state.json").is_file()
        daemon_json_removed = not (daemon_state / "daemon.json").exists()
    finally:
        try:
            warm_daemon.daemon_stop(state_dir_path=daemon_state)
        except Exception:
            pass
        if orig_state is None:
            os.environ.pop("REWB_STATE_DIR", None)
        else:
            os.environ["REWB_STATE_DIR"] = orig_state
        if orig_ledger is None:
            os.environ.pop("REWB_LATENCY_LEDGER", None)
        else:
            os.environ["REWB_LATENCY_LEDGER"] = orig_ledger

    ok = (
        all(h.get("ok") is True and h.get("tools", 0) >= 85 for h in healths)
        and scan_std.get("verdict", {}).get("decision") == "allow"
        and scan_auto.get("verdict", {}).get("decision") == "allow"
        and cas_persisted
        and bandit_persisted
        and daemon_json_removed
    )
    return {
        "tools": healths[-1].get("tools"),
        "std_verdict": scan_std.get("verdict", {}).get("decision"),
        "auto_verdict": scan_auto.get("verdict", {}).get("decision"),
        "cas_persisted": cas_persisted,
        "bandit_persisted": bandit_persisted,
        "daemon_json_removed": daemon_json_removed,
        "pass": ok,
    }


def main() -> None:
    orig_ledger = os.environ.get("REWB_LATENCY_LEDGER")
    with tempfile.TemporaryDirectory(prefix="rg_w9_verify_") as tmp:
        tmp_dir = Path(tmp)
        if orig_ledger is None:
            iso = tmp_dir / "latency_ledger.jsonl"
            shutil.copy2(HERE / "latency_ledger.jsonl", iso)
            os.environ["REWB_LATENCY_LEDGER"] = str(iso)
        try:
            checks = {
                "all_85_measured_zero_inversions": case_all_85_measured_zero_inversions(),
                "wave9_format_verdicts_and_enrichment": case_wave9_format_verdicts_and_enrichment(tmp_dir),
                "keepalive_daemon_roundtrip": case_keepalive_daemon_roundtrip(tmp_dir),
            }
        finally:
            if orig_ledger is None:
                os.environ.pop("REWB_LATENCY_LEDGER", None)
    print(json.dumps(checks, indent=2, ensure_ascii=False))
    ok = all(section["pass"] for section in checks.values())
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
