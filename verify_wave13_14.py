"""verify_wave13_14.py -- Unified Wave 13 + Wave 14 (107-tool engines, HTML dashboard, graph visualizer, YARA disk cache, Batch-Turbo) lock.

Locks every Wave 13 + Wave 14 invariant:
  1. All 8 new `@REG.tool` nodes (`audit_raw_shellcode`, `audit_rtf_eml_document`,
     `audit_firmware_image`, `audit_evtx_log`, `profile_entropy_windows`,
     `audit_pe_overlay`, `audit_binary_toolchain`, `audit_pdf_active_streams`)
     are registered and measured in latency_ledger.jsonl;
     no unexpected router or registered pricing gaps; cost_model.audit() reports
     >= 107 tools, 0 Kendall inversions.
  2. Real-file & synthetic verification of all 8 new engines + `evtx`/`rtf`/`eml`
     domain detection.
  3. `html_report_generator` (CLI `--format html`, 0 external CDN, XSS-safe),
     `graph_visualizer` (CLI `graph --format mermaid`), `yara_rule_compiler_cache`
     disk cache hit, and `#270` Batch-Turbo (`latency_ledger` stat-cache +
     `parallel_batch` warm pool).

    python verify_wave13_14.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import binary_toolchain_fp
import consumers  # noqa: F401
import cost_model
import entropy_heatmap_simd
import evtx_syslog_audit
import firmware_rom_audit
import graph_visualizer
import html_report_generator
import latency_ledger
import office_rtf_ole_audit
import parallel_batch
import pdf_active_streams
import pe_overlay_carver
import router
import shellcode_sifter
import tools_re
import yara_rule_compiler_cache
from models import FindingsDoc
from pricing_contract import unexpected_router_issues, unexpected_unpriceable
from typed_graph import REG

PY = sys.executable
SAMPLE_DIR = Path(os.environ.get("REWB_SAMPLE_DIR") or HERE.parent)
TMP = Path(tempfile.gettempdir())
REAL_ORIG_PE = TMP / "rg_samples" / "orig.exe"
REAL_PACKED_PE = TMP / "rg_samples" / "packed.exe"
REAL_PE = next(
    (p for p in (REAL_ORIG_PE, HERE / "_twins" / "twin_a.exe", *sorted(SAMPLE_DIR.glob("*.exe"))) if p.is_file()),
    REAL_ORIG_PE,
)
REAL_PDF = next((p for p in sorted(SAMPLE_DIR.glob("*.pdf")) if p.is_file()), TMP / "rg_bench" / "sample.pdf")

WAVE13_14_NODES = (
    "audit_raw_shellcode",
    "audit_rtf_eml_document",
    "audit_firmware_image",
    "audit_evtx_log",
    "profile_entropy_windows",
    "audit_pe_overlay",
    "audit_binary_toolchain",
    "audit_pdf_active_streams",
)


def case_all_107_measured_zero_inversions() -> dict:
    committed = HERE / "latency_ledger.jsonl"
    samples = latency_ledger.load_samples(committed)
    missing_reg = [n for n in WAVE13_14_NODES if n not in REG.nodes]
    missing_samples = [n for n in WAVE13_14_NODES if not samples.get(n)]
    inconsistencies = unexpected_router_issues(router._registry_is_consistent(), REG.nodes, tools_re)
    audit = cost_model.audit()
    ok = (
        not missing_reg
        and not missing_samples
        and inconsistencies == []
        and audit["tools"] >= 107
        and audit["inversions"] == 0
        and not unexpected_unpriceable(audit["unpriceable"], REG.nodes)
    )
    return {
        "missing_reg": missing_reg,
        "missing_samples": missing_samples,
        "inconsistencies": inconsistencies,
        "audit_tools": audit["tools"],
        "audit_inversions": audit["inversions"],
        "unpriceable": audit["unpriceable"],
        "pass": ok,
    }


def case_wave13_14_engines_and_domain_detection(tmp_dir: Path) -> dict:
    out: dict[str, object] = {}

    # 1. Shellcode sifter: NOP sled + x64 gs:[0x60] PEB walk
    sc_path = tmp_dir / "sc.bin"
    sc_path.write_bytes(b"\x90" * 40 + b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00\xc3")
    sc_doc = shellcode_sifter.audit_raw_shellcode(str(sc_path))
    sc_rules = {f.rule for f in sc_doc.findings}
    out["shellcode_ok"] = "shellcode.nop_sled" in sc_rules and "shellcode.peb_walk" in sc_rules

    # 2. RTF / EML auditor + domain detection
    rtf_path = tmp_dir / "exploit.rtf"
    rtf_path.write_bytes(b"{\\rtf1{\\object\\objemb{\\*\\objclass Equation.3}{\\*\\objdata 02ce020000000000c000000000000046}}}")
    out["rtf_detect_ok"] = router.detect_domain(rtf_path) == "rtf"
    rtf_doc = office_rtf_ole_audit.audit_rtf_eml_document(str(rtf_path))
    out["rtf_audit_ok"] = any(f.rule == "rtf.equation_editor_exploit" for f in rtf_doc.findings)

    eml_path = tmp_dir / "phish.eml"
    eml_path.write_bytes(b"From: ceo@corp.example\r\nReply-To: attacker@evil.example\r\nSubject: Invoice\r\n\r\nSee attached.\r\n")
    out["eml_detect_ok"] = router.detect_domain(eml_path) == "eml"

    # 3. Firmware ROM auditor
    fw_path = tmp_dir / "rom.bin"
    fw_path.write_bytes(b"\x00" * 64 + b"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n")
    fw_doc = firmware_rom_audit.audit_firmware_image(str(fw_path))
    out["firmware_ok"] = any(f.rule == "firmware.secret.private_key" for f in fw_doc.findings)

    # 4. EVTX domain detection + non-EVTX short-circuit
    evtx_path = tmp_dir / "sec.evtx"
    evtx_path.write_bytes(b"ElfFile\x00" + b"\x00" * 4088)
    out["evtx_detect_ok"] = router.detect_domain(evtx_path) == "evtx"
    if REAL_PE.is_file():
        ev_pe = evtx_syslog_audit.audit_evtx_log(str(REAL_PE))
        out["evtx_0fp_ok"] = isinstance(ev_pe, FindingsDoc) and len(ev_pe.findings) == 0

    # 5. Entropy heatmap SIMD
    if REAL_PACKED_PE.is_file():
        ent_pack = entropy_heatmap_simd.profile_entropy_windows(str(REAL_PACKED_PE))
        out["entropy_packed_ok"] = any(f.rule == "entropy.packed_image" for f in ent_pack.findings)
    if REAL_ORIG_PE.is_file():
        ent_clean = entropy_heatmap_simd.profile_entropy_windows(str(REAL_ORIG_PE))
        out["entropy_0fp_ok"] = isinstance(ent_clean, FindingsDoc) and len(ent_clean.findings) == 0

    # 6. PE overlay carver + Binary toolchain fingerprinter + PDF active streams
    if REAL_PE.is_file():
        ov_doc = pe_overlay_carver.audit_pe_overlay(str(REAL_PE))
        tc_doc = binary_toolchain_fp.audit_binary_toolchain(str(REAL_PE))
        out["pe_overlay_ok"] = isinstance(ov_doc, FindingsDoc) and ov_doc.authority == "enrichment"
        out["toolchain_ok"] = isinstance(tc_doc, FindingsDoc) and tc_doc.authority == "enrichment"
    if REAL_PDF.is_file():
        pdf_doc = pdf_active_streams.audit_pdf_active_streams(str(REAL_PDF))
        out["pdf_active_ok"] = isinstance(pdf_doc, FindingsDoc) and pdf_doc.authority == "enrichment"

    out["pass"] = all(bool(v) for v in out.values())
    return out


def case_html_graph_yara_cache_and_batch_turbo(tmp_dir: Path) -> dict:
    iso_ledger = tmp_dir / "ledger.jsonl"
    shutil.copyfile(HERE / "latency_ledger.jsonl", iso_ledger)
    iso_state = tmp_dir / "state"
    iso_state.mkdir(parents=True, exist_ok=True)
    cli_env = dict(os.environ, REWB_LATENCY_LEDGER=str(iso_ledger), REWB_STATE_DIR=str(iso_state))

    sample = REAL_ORIG_PE if REAL_ORIG_PE.is_file() else REAL_PE

    # 1. HTML dashboard XSS safety + CLI --format html
    xss_html = html_report_generator.render_html_report({
        "verdict": {"decision": "block", "reasons": ["<script>alert(1)</script>"], "severity_counts": {"high": 1}},
        "findings": [{"rule": "r.1", "severity": "high", "message": "<img src=x onerror=alert(2)>", "evidence": {}}],
        "execution": {"plan_status": "ok", "steps": ["s1"], "dag_layers": []},
        "route": {"domain": "pe", "goals": []},
    })
    xss_safe = "<script>alert(1)</script>" not in xss_html and "<img src=x onerror=alert(2)>" not in xss_html
    p_html = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "scan", str(sample), "--ask", "file này có an toàn không", "--format", "html"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    cli_html_ok = (
        p_html.returncode == 0
        and "<!DOCTYPE html>" in p_html.stdout
        and "<script src=" not in p_html.stdout
        and "<link href=" not in p_html.stdout
    )

    # 2. Graph visualizer + CLI graph --format mermaid
    stats = graph_visualizer.export_topology_stats()
    p_graph = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "graph", "--format", "mermaid"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    graph_ok = (
        p_graph.returncode == 0
        and "flowchart LR" in p_graph.stdout
        and int(stats.get("total_nodes", 0)) >= 107
    )

    # 3. YARA-X disk compiler cache hit in isolated temp REWB_STATE_DIR
    prev_state = os.environ.get("REWB_STATE_DIR")
    os.environ["REWB_STATE_DIR"] = str(iso_state)
    try:
        src = 'rule Verify_W14_Cache { strings: $a = "VERIFY_W14_MARKER" condition: $a }'
        yara_rule_compiler_cache.clear_memory_cache()
        _r1, m1 = yara_rule_compiler_cache.get_or_compile_source(src, namespace="w14_verify")
        on_disk_masked = b"VERIFY_W14_MARKER" not in Path(str(m1["cache_path"])).read_bytes()
        yara_rule_compiler_cache.clear_memory_cache()
        _r2, m2 = yara_rule_compiler_cache.get_or_compile_source(src, namespace="w14_verify")
        yara_cache_ok = (
            m2.get("source") == "disk"
            and _r1 is not None
            and _r2 is not None
            and on_disk_masked
        )
    finally:
        if prev_state is None:
            os.environ.pop("REWB_STATE_DIR", None)
        else:
            os.environ["REWB_STATE_DIR"] = prev_state

    # 4. #270 Batch-Turbo: latency_ledger stat-cache + O(1) append-through + parallel_batch warm pool
    rows1 = latency_ledger.load_records(iso_ledger)
    n_before = len(rows1)
    latency_ledger.record("_w14_cache_probe", 0.001, ok=True, path=iso_ledger)
    rows2 = latency_ledger.load_records(iso_ledger)
    ledger_cache_ok = len(rows2) == n_before + 1 and rows2[-1]["tool"] == "_w14_cache_probe"

    batch_out = parallel_batch.run_parallel_batch(
        [tmp_dir / f"f{i}.bin" for i in range(6)],
        lambda p: {"name": p.name},
    )
    batch_ok = [r["name"] for r in batch_out["results"]] == [f"f{i}.bin" for i in range(6)]

    ok = xss_safe and cli_html_ok and graph_ok and yara_cache_ok and ledger_cache_ok and batch_ok
    return {
        "xss_safe": xss_safe,
        "cli_html_ok": cli_html_ok,
        "graph_ok": graph_ok,
        "graph_nodes": stats.get("total_nodes"),
        "yara_cache_ok": yara_cache_ok,
        "ledger_cache_ok": ledger_cache_ok,
        "batch_ok": batch_ok,
        "pass": ok,
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="verify_wave13_14_") as td:
        tmp_dir = Path(td)
        results = {
            "all_107_measured_zero_inversions": case_all_107_measured_zero_inversions(),
            "wave13_14_engines_and_domain_detection": case_wave13_14_engines_and_domain_detection(tmp_dir),
            "html_graph_yara_cache_and_batch_turbo": case_html_graph_yara_cache_and_batch_turbo(tmp_dir),
        }
    overall = all(bool(v.get("pass")) for v in results.values())
    print(json.dumps(results, indent=2, default=str))
    print(f"PASS={overall}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
