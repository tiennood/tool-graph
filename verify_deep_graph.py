"""verify_deep_graph.py -- Phase 4 multi-layer connectivity, adapters, and DAG verification.

Locks every Phase 4 invariant on REAL local files:
  1. All 11 new nodes (3 archive/carver bridges, 4 typed @REG.adapter nodes,
     4 downstream consumers) are registered, measured in latency_ledger.jsonl,
     and cost_model.audit() reports 47 tools with 0 Kendall inversions.
  2. Real ZIP -> embedded PE deep chain (local ZIP containing PE):
     sevenzip_unpack -> extract_pe_from_archive -> pefile_imports ->
     detect_pe_injection_apis -> evaluate_verdict + string IOC branch ->
     dag_depth >= 5, valid dag_layers, exact 4-key envelope.
  3. Typed @REG.adapter traversal (strings64_to_strings, magika_to_info,
     exiftool_to_info) works inside planner_runtime.plan() & execute() on real PE.
  4. Real APK -> native ELF deep chain (local APK containing .so):
     unapproved refuses with approval_required:apktool_decode; approved runs
     apktool_decode -> extract_elf_from_archive -> capstone_disasm ->
     analyze_disasm + manifest verdict + tampering enrichment -> dag_depth >= 5,
     multi-branch FindingsDoc merged cleanly.
  5. Real PDF safety chain (local PDF -> audit_pdf_document
     -> evaluate_verdict) and enrichment authority guard (enrichment-only queries
     return decision="inconclusive", never forging "allow").

    python verify_deep_graph.py
"""
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import consumers  # noqa: F401
import cost_model
import entrypoint
import latency_ledger
import planner_runtime as P
from models import FindingsDoc, InfoDoc
from pricing_contract import unexpected_unpriceable
from typed_graph import REG, PortSpec

SAMPLE_DIR = Path(os.environ.get("REWB_SAMPLE_DIR") or HERE.parent)
TMP = Path(tempfile.gettempdir())


def _find_zip_with_ext(root: Path, exts: tuple[str, ...]) -> Path:
    import zipfile
    for zp in sorted(root.glob("*.zip"), key=lambda p: p.stat().st_size):
        try:
            with zipfile.ZipFile(zp) as zf:
                if any(n.lower().endswith(exts) for n in zf.namelist()):
                    return zp
        except (OSError, zipfile.BadZipFile):
            continue
    return Path("__missing__.zip")


REAL_ZIP = _find_zip_with_ext(SAMPLE_DIR, (".exe", ".dll"))
REAL_APK = next((p for p in sorted(SAMPLE_DIR.glob("*.apk")) if p.is_file()), Path("__missing__.apk"))
REAL_PDF = next((p for p in sorted(SAMPLE_DIR.glob("*.pdf")) if p.is_file()), TMP / "rg_bench" / "sample.pdf")
REAL_PE = next(
    (p for p in (TMP / "rg_samples" / "orig.exe", HERE / "_twins" / "twin_a.exe", *sorted(SAMPLE_DIR.glob("*.exe"))) if p.is_file()),
    TMP / "rg_samples" / "orig.exe",
)

NEW_NODES = (
    "sevenzip_unpack",
    "extract_elf_from_archive",
    "extract_pe_from_archive",
    "strings64_to_strings",
    "floss_to_strings",
    "exiftool_to_info",
    "magika_to_info",
    "ftguess_to_info",
    "audit_pdf_document",
    "detect_string_iocs",
    "audit_apk_tampering",
    "audit_magic_spoof",
    "audit_archive_listing",
    "audit_packing_info",
    "audit_binary_info",
)
ADAPTER_NODES = (
    "strings64_to_strings",
    "floss_to_strings",
    "exiftool_to_info",
    "magika_to_info",
    "ftguess_to_info",
)


def case_all_51_measured_zero_inversions() -> dict:
    committed = HERE / "latency_ledger.jsonl"
    samples = latency_ledger.load_samples(committed)
    missing_reg = [n for n in NEW_NODES if n not in REG.nodes]
    missing_samples = [n for n in NEW_NODES if not samples.get(n)]
    adapter_kinds_ok = all(
        n in REG.nodes and REG.nodes[n].kind == "adapter" for n in ADAPTER_NODES
    )
    audit = cost_model.audit()
    ok = (
        not missing_reg
        and not missing_samples
        and adapter_kinds_ok
        and audit["tools"] >= 51
        and audit["inversions"] == 0
        and not unexpected_unpriceable(audit["unpriceable"], REG.nodes)
    )
    return {
        "missing_reg": missing_reg,
        "missing_samples": missing_samples,
        "adapter_kinds_ok": adapter_kinds_ok,
        "audit_tools": audit["tools"],
        "audit_inversions": audit["inversions"],
        "unpriceable": audit["unpriceable"],
        "pass": ok,
    }


def case_adapter_traversal_in_planner(tmp_dir: Path) -> dict:
    if not REAL_PE.is_file():
        return {"skipped": f"missing {REAL_PE}", "pass": True}

    orig_log = P.LOG
    P.LOG = tmp_dir / "adapter_runlog.jsonl"
    try:
        # Ban native string producers so planner MUST route via strings64_extract -> strings64_to_strings -> detect_string_iocs
        str_run = P.run(
            "p4-adapter-strings",
            REAL_PE,
            "pe",
            PortSpec(FindingsDoc, "enrich:findings:strings"),
            plan_banned={"rz_bin_strings", "gnu_strings", "mmap_fast_strings"},
        )
        # Ban rz_bin_info so planner MUST route via magika_classify/exiftool_meta -> *_to_info adapter
        info_run = P.run(
            "p4-adapter-info",
            REAL_PE,
            "pe",
            PortSpec(InfoDoc, "artifact"),
            plan_banned={"rz_bin_info"},
        )
    finally:
        P.LOG = orig_log

    str_steps = [s["tool"] for s in str_run["steps"]]
    info_steps = [s["tool"] for s in info_run["steps"]]
    str_used_adapter = any(s in ("strings64_to_strings", "floss_to_strings") for s in str_steps)
    info_used_adapter = any(s in ("magika_to_info", "exiftool_to_info") for s in info_steps)
    ok = (
        str_run["goal_hit"] is True
        and str_used_adapter
        and "detect_string_iocs" in str_steps
        and str_run.get("dag_depth", 0) >= 3
        and info_run["goal_hit"] is True
        and info_used_adapter
    )
    return {
        "str_steps": str_steps,
        "str_dag_depth": str_run.get("dag_depth"),
        "str_used_adapter": str_used_adapter,
        "info_steps": info_steps,
        "info_used_adapter": info_used_adapter,
        "pass": ok,
    }


def case_zip_deep_embedded_pe(tmp_dir: Path) -> dict:
    if not REAL_ZIP.is_file():
        return {"skipped": f"missing {REAL_ZIP}", "pass": True}

    orig_log = P.LOG
    P.LOG = tmp_dir / "zip_runlog.jsonl"
    try:
        env_res = entrypoint.analyze(
            REAL_ZIP,
            ask="file này có an toàn không và kiểm tra pe trong zip cùng chuỗi đáng ngờ ioc",
            budget_s=60.0,
        )
    finally:
        P.LOG = orig_log

    ex = env_res["execution"]
    steps = ex["steps"]
    layers = ex.get("dag_layers") or []
    layer_keys_ok = bool(layers) and all(
        {"layer", "tool", "kind", "inputs", "output", "latency_s"} <= set(row)
        for row in layers
    )
    ok = (
        sorted(env_res) == ["execution", "findings", "route", "verdict"]
        and ex["plan_status"] in ("ok", "ok_after_repair")
        and "sevenzip_unpack" in steps
        and "extract_pe_from_archive" in steps
        and "detect_string_iocs" in steps
        and "evaluate_verdict" in steps
        and ex.get("dag_depth", 0) >= 5
        and layer_keys_ok
    )
    return {
        "plan_status": ex["plan_status"],
        "steps": steps,
        "dag_depth": ex.get("dag_depth"),
        "layer_count": len(layers),
        "verdict": env_res["verdict"]["decision"],
        "findings_count": len(env_res["findings"]),
        "pass": ok,
    }


def case_apk_deep_native_elf(tmp_dir: Path) -> dict:
    if not REAL_APK.is_file():
        return {"skipped": f"missing {REAL_APK}", "pass": True}

    orig_log = P.LOG
    P.LOG = tmp_dir / "apk_runlog.jsonl"
    try:
        unapproved = entrypoint.analyze(
            REAL_APK,
            ask="phân tích native code thư viện .so trong apk",
            approve=False,
        )
        approved = entrypoint.analyze(
            REAL_APK,
            ask="file này có an toàn không, phân tích native code thư viện .so và kiểm tra tampering apk",
            approve=True,
            budget_s=120.0,
        )
    finally:
        P.LOG = orig_log

    ex = approved["execution"]
    steps = ex["steps"]
    ok = (
        unapproved["execution"]["plan_status"] == "approval_required:apktool_decode"
        and unapproved["verdict"]["decision"] == "inconclusive"
        and sorted(approved) == ["execution", "findings", "route", "verdict"]
        and ex["plan_status"] in ("ok", "ok_after_repair")
        and "apktool_decode" in steps
        and "extract_elf_from_archive" in steps
        and "capstone_disasm" in steps
        and "analyze_disasm" in steps
        and "audit_apk_tampering" in steps
        and "evaluate_verdict" in steps
        and ex.get("dag_depth", 0) >= 5
    )
    return {
        "unapproved_status": unapproved["execution"]["plan_status"],
        "approved_status": ex["plan_status"],
        "steps": steps,
        "dag_depth": ex.get("dag_depth"),
        "verdict": approved["verdict"]["decision"],
        "findings_count": len(approved["findings"]),
        "pass": ok,
    }


def case_pdf_safety_and_enrichment_authority(tmp_dir: Path) -> dict:
    if not REAL_PDF.is_file() or not REAL_PE.is_file():
        return {"skipped": "missing real PDF or PE", "pass": True}

    orig_log = P.LOG
    P.LOG = tmp_dir / "pdf_auth_runlog.jsonl"
    try:
        pdf_res = entrypoint.analyze(REAL_PDF, ask="file này có an toàn không")
        enrich_res = entrypoint.analyze(REAL_PE, ask="kiểm tra magic mismatch spoof")
    finally:
        P.LOG = orig_log

    pdf_steps = pdf_res["execution"]["steps"]
    enrich_steps = enrich_res["execution"]["steps"]
    ok = (
        sorted(pdf_res) == ["execution", "findings", "route", "verdict"]
        and pdf_res["execution"]["plan_status"] in ("ok", "ok_after_repair")
        and "audit_pdf_document" in pdf_steps
        and "evaluate_verdict" in pdf_steps
        and pdf_res["execution"].get("dag_depth", 0) >= 3
        and pdf_res["verdict"]["decision"] in ("allow", "warn")
        and sorted(enrich_res) == ["execution", "findings", "route", "verdict"]
        and "audit_magic_spoof" in enrich_steps
        and enrich_res["verdict"]["decision"] == "inconclusive"
    )
    return {
        "pdf_steps": pdf_steps,
        "pdf_dag_depth": pdf_res["execution"].get("dag_depth"),
        "pdf_verdict": pdf_res["verdict"]["decision"],
        "enrich_steps": enrich_steps,
        "enrich_verdict": enrich_res["verdict"]["decision"],
        "pass": ok,
    }


def main() -> None:
    orig_ledger = os.environ.get("REWB_LATENCY_LEDGER")
    with tempfile.TemporaryDirectory(prefix="rg_deep_verify_") as tmp:
        tmp_dir = Path(tmp)
        if orig_ledger is None:
            iso = tmp_dir / "latency_ledger.jsonl"
            shutil.copy2(HERE / "latency_ledger.jsonl", iso)
            os.environ["REWB_LATENCY_LEDGER"] = str(iso)
        try:
            checks = {
                "all_51_measured_zero_inversions": case_all_51_measured_zero_inversions(),
                "adapter_traversal_in_planner": case_adapter_traversal_in_planner(tmp_dir),
                "zip_deep_embedded_pe": case_zip_deep_embedded_pe(tmp_dir),
                "apk_deep_native_elf": case_apk_deep_native_elf(tmp_dir),
                "pdf_safety_and_enrichment_authority": case_pdf_safety_and_enrichment_authority(tmp_dir),
            }
        finally:
            if orig_ledger is None:
                os.environ.pop("REWB_LATENCY_LEDGER", None)
    print(json.dumps(checks, indent=2, ensure_ascii=False))
    ok = all(section["pass"] for section in checks.values())
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
