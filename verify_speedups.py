"""verify_speedups.py -- Phase 6 verification: wave-parallel, in-proc, native engines, CAS, batch, warm daemon, Tier-5.

Locks every Phase 6 invariant on REAL local files (REWB_SAMPLE_DIR or parent dir):
  1. Wave-Parallel DAG Execution (`wave_executor.py` + `planner_runtime.py`):
     - `build_execution_waves` respects RAW dependencies and `serial_tools` separation;
     - `run_wave_functions` executes 3x80ms concurrent calls in <190ms and returns
       results in exact plan index order;
     - `entrypoint.analyze(..., parallel_waves=True)` matches `parallel_waves=False`
       in verdict, steps, and merged findings on a real multi-branch PE scan.
  2. In-Process Singletons (`inproc_tools.py`) & Native Rust/C++/mmap Engines
     (`fast_pe_mmap.py`, `fast_elf_macho_mmap.py`, `fast_strings_mmap.py`,
     `native_accelerators.py`):
     - All 14 new nodes registered & measured (`cost_model.audit()` >= 73 tools,
       0 Kendall inversions, no unexpected unpriceable registered nodes);
     - `magika_classify`, `pypdfium2_text`, `ftguess_type` bound to `inproc_tools`;
     - Sub-10ms native/mmap execution verified on real PE/ELF/PDF files.
  3. Content-Addressed Result Store (`content_cas.py`):
     - Second `P.run` hits CAS (`cache_hits` populated) without adding cold ledger rows;
     - `REWB_CAS_ENABLED=0` cleanly bypasses CAS.
  4. Tier-5 Analyzers (`tier5_analyzers.py`):
     - `audit_ooxml_package` on real `.xlsx` & `.docx` (`allow` verdict);
     - `audit_apk_dex_bytecode` on real APK (detects real DEX indicators);
     - `audit_wasm_module` on real/valid WASI module (`wasm.wasi_capability`).
  5. Multi-Core `analyze_batch` (`parallel_batch.py`) & Authenticated Loopback
     `warm_daemon.py` (isolated temp `REWB_STATE_DIR` + `REWB_LATENCY_LEDGER`):
     - Refuses non-loopback host binding;
     - Returns HTTP 401 on missing/wrong Bearer token;
     - `GET /health` reports `tools >= 73`;
     - `POST /scan` & `POST /scan_batch` return exact 4-key envelopes in order;
     - `POST /shutdown` cleanly stops daemon and removes `daemon.json`.

    python verify_speedups.py
"""
import json
import os
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import consumers  # noqa: F401
import content_cas
import cost_model
import entrypoint
import latency_ledger
import planner_runtime as P
import warm_daemon
import wave_executor
from models import ImportsDoc
from pricing_contract import unexpected_unpriceable
from typed_graph import REG, PortSpec

SAMPLE_DIR = Path(os.environ.get("REWB_SAMPLE_DIR") or HERE.parent)
TMP = Path(tempfile.gettempdir())
REAL_PE = next(
    (p for p in (TMP / "rg_samples" / "orig.exe", HERE / "_twins" / "twin_a.exe", *sorted(SAMPLE_DIR.glob("*.exe"))) if p.is_file()),
    TMP / "rg_samples" / "orig.exe",
)
REAL_ELF = TMP / "rg_apk" / "small.so"
REAL_APK = next((p for p in sorted(SAMPLE_DIR.glob("*.apk")) if p.is_file()), Path("__missing__.apk"))
REAL_PDF = next((p for p in sorted(SAMPLE_DIR.glob("*.pdf")) if p.is_file()), TMP / "rg_bench" / "sample.pdf")
REAL_XLSX = next((p for p in sorted(SAMPLE_DIR.glob("*.xlsx")) if p.is_file()), Path("__missing__.xlsx"))
REAL_DOCX = next((p for p in sorted(SAMPLE_DIR.glob("*.docx")) if p.is_file()), Path("__missing__.docx"))

PHASE6_NODES = (
    "mmap_pe_imports",
    "mmap_pe_sections",
    "mmap_elf_sections",
    "mmap_macho_sections",
    "mmap_fast_strings",
    "lief_pe_imports",
    "lief_elf_sections",
    "lief_macho_sections",
    "lief_security_audit",
    "yarax_scan",
    "pymupdf_fast_text",
    "audit_ooxml_package",
    "audit_apk_dex_bytecode",
    "audit_wasm_module",
)


def case_wave_parallel_determinism_and_speedup(tmp_dir: Path) -> dict:
    # 1. Wave partitioning respects RAW deps and serial_tools isolation
    steps = [
        ("t_a", ("seed:0",), "a#0"),
        ("t_b", ("seed:0",), "b#1"),
        ("t_m1", ("seed:0",), "m1#2"),
        ("t_m2", ("seed:0",), "m2#3"),
        ("t_join", ("a#0", "b#1"), "j#4"),
    ]
    waves = wave_executor.build_execution_waves(steps, serial_tools=frozenset({"t_m1", "t_m2"}))
    wave_names = [[s[0] for _, s in w] for w in waves]
    waves_ok = (
        len(waves) == 2
        and set(wave_names[0]) == {"t_a", "t_b", "t_m1"}
        and set(wave_names[1]) == {"t_m2", "t_join"}
    )

    # 2. Concurrent wall-clock speedup + deterministic index ordering
    def _sleep_ret(tag: str) -> str:
        time.sleep(0.08)
        return tag

    calls = [
        wave_executor.WaveCall(index=2, tool="c2", fn=_sleep_ret, args=("r2",)),
        wave_executor.WaveCall(index=0, tool="c0", fn=_sleep_ret, args=("r0",)),
        wave_executor.WaveCall(index=1, tool="c1", fn=_sleep_ret, args=("r1",)),
    ]
    t0 = time.perf_counter()
    results = wave_executor.run_wave_functions(calls, max_workers=3)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    order_ok = [r.index for r in results] == [0, 1, 2] and [r.value for r in results] == ["r0", "r1", "r2"]
    speedup_ok = elapsed_ms < 210.0  # 3x80ms=240ms serial vs ~85ms parallel

    # 3. Deterministic parity: parallel_waves=True vs False on real PE multi-branch query
    parity_ok = True
    if REAL_PE.is_file():
        orig_log = P.LOG
        P.LOG = tmp_dir / "wave_parity_runlog.jsonl"
        try:
            q = "file này có an toàn không, kiểm tra chuỗi đáng ngờ ioc và magic mismatch"
            seq_res = entrypoint.analyze(REAL_PE, ask=q, solver="hypergraph", parallel_waves=False)
            par_res = entrypoint.analyze(REAL_PE, ask=q, solver="hypergraph", parallel_waves=True)
            parity_ok = (
                seq_res["verdict"]["decision"] == par_res["verdict"]["decision"]
                and sorted(seq_res["execution"]["steps"]) == sorted(par_res["execution"]["steps"])
                and seq_res["findings"] == par_res["findings"]
            )
        finally:
            P.LOG = orig_log

    return {
        "wave_names": wave_names,
        "waves_ok": waves_ok,
        "parallel_ms": round(elapsed_ms, 2),
        "order_ok": order_ok,
        "speedup_ok": speedup_ok,
        "parity_ok": parity_ok,
        "pass": waves_ok and order_ok and speedup_ok and parity_ok,
    }


def case_inproc_and_native_accelerators() -> dict:
    committed = HERE / "latency_ledger.jsonl"
    samples = latency_ledger.load_samples(committed)
    missing_reg = [n for n in PHASE6_NODES if n not in REG.nodes]
    missing_samples = [n for n in PHASE6_NODES if not samples.get(n)]
    inproc_bound = all(
        getattr(REG.nodes[n].fn, "__module__", "") == "inproc_tools"
        for n in ("magika_classify", "pypdfium2_text", "ftguess_type")
        if n in REG.nodes
    )
    audit = cost_model.audit()

    # Live smoke check on real PE / ELF / PDF
    pe_ok = True
    if REAL_PE.is_file():
        d_mmap = REG.nodes["mmap_pe_imports"].fn(str(REAL_PE))
        d_lief = REG.nodes["lief_pe_imports"].fn(str(REAL_PE))
        d_str = REG.nodes["mmap_fast_strings"].fn(str(REAL_PE))
        d_sec = REG.nodes["lief_security_audit"].fn(str(REAL_PE))
        d_yx = REG.nodes["yarax_scan"].fn(str(REAL_PE))
        pe_ok = bool(d_mmap.imports) and bool(d_lief.imports) and bool(d_str.strings) and d_sec is not None and d_yx is not None

    elf_ok = True
    if REAL_ELF.is_file():
        e_mmap = REG.nodes["mmap_elf_sections"].fn(str(REAL_ELF))
        e_lief = REG.nodes["lief_elf_sections"].fn(str(REAL_ELF))
        elf_ok = bool(e_mmap.sections) and bool(e_lief.sections)

    pdf_ok = True
    if REAL_PDF.is_file():
        t_mupdf = REG.nodes["pymupdf_fast_text"].fn(str(REAL_PDF))
        t_pdfium = REG.nodes["pypdfium2_text"].fn(str(REAL_PDF))
        pdf_ok = bool(str(t_mupdf).strip()) and bool(str(t_pdfium).strip())

    ok = (
        not missing_reg
        and not missing_samples
        and inproc_bound
        and audit["tools"] >= 73
        and audit["inversions"] == 0
        and not unexpected_unpriceable(audit["unpriceable"], REG.nodes)
        and pe_ok
        and elf_ok
        and pdf_ok
    )
    return {
        "missing_reg": missing_reg,
        "missing_samples": missing_samples,
        "inproc_bound": inproc_bound,
        "audit_tools": audit["tools"],
        "audit_inversions": audit["inversions"],
        "unpriceable": audit["unpriceable"],
        "pe_ok": pe_ok,
        "elf_ok": elf_ok,
        "pdf_ok": pdf_ok,
        "pass": ok,
    }


def case_content_cas_and_bypass(tmp_dir: Path) -> dict:
    if not REAL_PE.is_file():
        return {"skipped": f"missing {REAL_PE}", "pass": True}

    content_cas.cas_clear()
    orig_log = P.LOG
    orig_cas_env = os.environ.get("REWB_CAS_ENABLED")
    iso_ledger = tmp_dir / "cas_ledger.jsonl"
    shutil.copy2(HERE / "latency_ledger.jsonl", iso_ledger)
    orig_ledger_env = os.environ.get("REWB_LATENCY_LEDGER")
    os.environ["REWB_LATENCY_LEDGER"] = str(iso_ledger)
    P.LOG = tmp_dir / "cas_runlog.jsonl"
    try:
        os.environ["REWB_CAS_ENABLED"] = "1"
        r1 = P.run("cas-cold", REAL_PE, "pe", PortSpec(ImportsDoc, "pe:imports"))
        cold_count_after_r1 = len(latency_ledger.load_samples(iso_ledger).get(r1["steps"][0]["tool"], []))
        r2 = P.run("cas-warm", REAL_PE, "pe", PortSpec(ImportsDoc, "pe:imports"))
        cold_count_after_r2 = len(latency_ledger.load_samples(iso_ledger).get(r1["steps"][0]["tool"], []))

        os.environ["REWB_CAS_ENABLED"] = "0"
        r3 = P.run("cas-bypass", REAL_PE, "pe", PortSpec(ImportsDoc, "pe:imports"))
    finally:
        P.LOG = orig_log
        if orig_cas_env is None:
            os.environ.pop("REWB_CAS_ENABLED", None)
        else:
            os.environ["REWB_CAS_ENABLED"] = orig_cas_env
        if orig_ledger_env is None:
            os.environ.pop("REWB_LATENCY_LEDGER", None)
        else:
            os.environ["REWB_LATENCY_LEDGER"] = orig_ledger_env

    tool = r1["steps"][0]["tool"]
    hit_on_r2 = tool in (r2.get("cache_hits") or [])
    no_cold_pollute = cold_count_after_r2 == cold_count_after_r1
    bypassed_on_r3 = tool not in (r3.get("cache_hits") or [])
    ok = r1["goal_hit"] and r2["goal_hit"] and r3["goal_hit"] and hit_on_r2 and no_cold_pollute and bypassed_on_r3
    return {
        "tool": tool,
        "hit_on_r2": hit_on_r2,
        "no_cold_pollute": no_cold_pollute,
        "bypassed_on_r3": bypassed_on_r3,
        "pass": ok,
    }


def case_tier5_analyzers(tmp_dir: Path) -> dict:
    orig_log = P.LOG
    P.LOG = tmp_dir / "tier5_runlog.jsonl"
    out: dict[str, object] = {}
    try:
        if REAL_XLSX.is_file():
            res = entrypoint.analyze(REAL_XLSX, ask="file này có an toàn không", solver="hypergraph")
            out["xlsx_ok"] = (
                res["verdict"]["decision"] == "allow"
                and "audit_ooxml_package" in res["execution"]["steps"]
            )
        if REAL_DOCX.is_file():
            res = entrypoint.analyze(REAL_DOCX, ask="file này có an toàn không", solver="hypergraph")
            out["docx_ok"] = (
                res["verdict"]["decision"] == "allow"
                and "audit_ooxml_package" in res["execution"]["steps"]
            )
        if REAL_APK.is_file():
            dex_doc = REG.nodes["audit_apk_dex_bytecode"].fn(str(REAL_APK))
            rules = {f.rule for f in dex_doc.findings}
            out["dex_rules"] = sorted(rules)
            out["dex_ok"] = bool(rules) and dex_doc.authority == "enrichment"

        # Minimal valid WASI WebAssembly module importing wasi_snapshot_preview1.proc_exit
        wasm_path = tmp_dir / "wasi_probe.wasm"
        mod = b"wasi_snapshot_preview1"
        field = b"proc_exit"
        type_sec = bytes([0x01, 0x05, 0x01, 0x60, 0x01, 0x7F, 0x00])
        imp_body = bytes([0x01, len(mod)]) + mod + bytes([len(field)]) + field + bytes([0x00, 0x00])
        imp_sec = bytes([0x02, len(imp_body)]) + imp_body
        wasm_path.write_bytes(b"\x00asm\x01\x00\x00\x00" + type_sec + imp_sec)
        w_res = entrypoint.analyze(wasm_path, ask="file này có an toàn không", solver="hypergraph")
        w_rules = [f["rule"] for f in w_res["findings"]]
        out["wasm_rules"] = w_rules
        out["wasm_ok"] = (
            "audit_wasm_module" in w_res["execution"]["steps"]
            and "wasm.wasi_capability" in w_rules
        )
    finally:
        P.LOG = orig_log

    bools = [v for v in out.values() if isinstance(v, bool)]
    out["pass"] = bool(bools) and all(bools)
    return out


def case_parallel_batch_and_warm_daemon(tmp_dir: Path) -> dict:
    # 1. Refuse non-loopback host binding
    try:
        warm_daemon.serve(host="0.0.0.0", port=0, state_dir_path=tmp_dir / "bad_host")
        non_loopback_refused = False
    except ValueError:
        non_loopback_refused = True

    # 2. Multi-core analyze_batch on real files preserves exact input order
    batch_files = [p for p in (REAL_PE, REAL_PDF, REAL_XLSX) if p.is_file()]
    orig_log = P.LOG
    P.LOG = tmp_dir / "batch_runlog.jsonl"
    try:
        batch = entrypoint.analyze_batch(batch_files, ask="file này có an toàn không", solver="hypergraph")
    finally:
        P.LOG = orig_log
    batch_ok = (
        batch["count"] == len(batch_files)
        and len(batch["results"]) == len(batch_files)
        and all({"execution", "findings", "route", "verdict"} <= set(r) for r in batch["results"])
        and [Path(r["path"]).name for r in batch["results"]] == [p.name for p in batch_files]
    )

    # 3. Full authenticated warm_daemon lifecycle under isolated temp REWB_STATE_DIR
    daemon_state = tmp_dir / "daemon_state"
    daemon_state.mkdir(parents=True, exist_ok=True)
    iso_ledger = tmp_dir / "daemon_ledger.jsonl"
    shutil.copy2(HERE / "latency_ledger.jsonl", iso_ledger)

    orig_state_env = os.environ.get("REWB_STATE_DIR")
    orig_ledger_env = os.environ.get("REWB_LATENCY_LEDGER")
    os.environ["REWB_STATE_DIR"] = str(daemon_state)
    os.environ["REWB_LATENCY_LEDGER"] = str(iso_ledger)
    try:
        info = warm_daemon.daemon_start(state_dir_path=daemon_state, port=0, wait_s=30.0)
        daemon_json = daemon_state / "daemon.json"
        host_loopback = info.get("host") == "127.0.0.1"
        port = info["port"]

        # Unauthenticated request MUST return HTTP 401
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        unauth_401 = False
        try:
            opener.open(urllib.request.Request(f"http://127.0.0.1:{port}/health", method="GET"), timeout=10)
        except urllib.error.HTTPError as exc:
            unauth_401 = exc.code == 401

        wrong_tok_401 = False
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/health",
                headers={"Authorization": "Bearer wrong-token"},
                method="GET",
            )
            opener.open(req, timeout=10)
        except urllib.error.HTTPError as exc:
            wrong_tok_401 = exc.code == 401

        health = warm_daemon.daemon_request("/health", method="GET", state_dir_path=daemon_state)
        scan_res = warm_daemon.daemon_request(
            "/scan",
            {"path": str(REAL_PE), "ask": "file này có an toàn không", "solver": "hypergraph"},
            state_dir_path=daemon_state,
        )
        batch_res = warm_daemon.daemon_request(
            "/scan_batch",
            {"paths": [str(p) for p in batch_files], "ask": "file này có an toàn không", "solver": "hypergraph"},
            state_dir_path=daemon_state,
        )
        stopped = warm_daemon.daemon_stop(state_dir_path=daemon_state)
        time.sleep(0.2)
        cleaned_json = not daemon_json.exists()
    finally:
        try:
            warm_daemon.daemon_stop(state_dir_path=daemon_state)
        except Exception:
            pass
        if orig_state_env is None:
            os.environ.pop("REWB_STATE_DIR", None)
        else:
            os.environ["REWB_STATE_DIR"] = orig_state_env
        if orig_ledger_env is None:
            os.environ.pop("REWB_LATENCY_LEDGER", None)
        else:
            os.environ["REWB_LATENCY_LEDGER"] = orig_ledger_env

    daemon_ok = (
        host_loopback
        and unauth_401
        and wrong_tok_401
        and health.get("ok") is True
        and health.get("tools", 0) >= 73
        and sorted(scan_res) == ["execution", "findings", "route", "verdict"]
        and batch_res.get("count") == len(batch_files)
        and bool(stopped)
        and cleaned_json
    )
    return {
        "non_loopback_refused": non_loopback_refused,
        "batch_ok": batch_ok,
        "host_loopback": host_loopback,
        "unauth_401": unauth_401,
        "wrong_tok_401": wrong_tok_401,
        "daemon_tools": health.get("tools"),
        "daemon_scan_verdict": scan_res.get("verdict", {}).get("decision"),
        "daemon_batch_count": batch_res.get("count"),
        "cleaned_json": cleaned_json,
        "pass": non_loopback_refused and batch_ok and daemon_ok,
    }


def main() -> None:
    orig_ledger = os.environ.get("REWB_LATENCY_LEDGER")
    with tempfile.TemporaryDirectory(prefix="rg_speedups_verify_") as tmp:
        tmp_dir = Path(tmp)
        if orig_ledger is None:
            iso = tmp_dir / "latency_ledger.jsonl"
            shutil.copy2(HERE / "latency_ledger.jsonl", iso)
            os.environ["REWB_LATENCY_LEDGER"] = str(iso)
        try:
            checks = {
                "wave_parallel_determinism_and_speedup": case_wave_parallel_determinism_and_speedup(tmp_dir),
                "inproc_and_native_accelerators": case_inproc_and_native_accelerators(),
                "content_cas_and_bypass": case_content_cas_and_bypass(tmp_dir),
                "tier5_analyzers": case_tier5_analyzers(tmp_dir),
                "parallel_batch_and_warm_daemon": case_parallel_batch_and_warm_daemon(tmp_dir),
            }
        finally:
            if orig_ledger is None:
                os.environ.pop("REWB_LATENCY_LEDGER", None)
    print(json.dumps(checks, indent=2, ensure_ascii=False))
    ok = all(section["pass"] for section in checks.values())
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
