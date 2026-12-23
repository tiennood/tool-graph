"""verify_tier45_hypergraph.py -- Phase 5 verification: hypergraph_plan + Tier 3-4.5 real inputs.

Locks every Phase 5 invariant on REAL local files (REWB_SAMPLE_DIR or parent dir):
  1. All 7 new Phase 5 nodes (5 index-first bridges + 2 format consumers) are
     registered and measured in latency_ledger.jsonl; cost_model.audit() reports
     >= 58 tools with 0 Kendall inversions.
  2. solver="hypergraph" (Generalized And-Or Hypergraph Dijkstra + Backward
     Steiner DAG Extraction) solves multi-goal 5-layer APK & 4-goal PE plans
     in <250ms, enforces UPX packed policy gates, and strictly refuses p90=None.
  3. PE mapped-section vs overlay distinction: UPX packed.exe stays is_packed=True,
     orig.exe and real large PE installers are is_packed=False and complete real
     PE verdicts without failing on upx_unpack; sevenzip_pe_unpack selectively
     carves an NSIS/SFX installer's inner PE.
  4. All Tier 4.5 real formats produce real verdicts via hypergraph:
     - MSI -> msi_extract_pe -> PE verdict
     - XAPK -> cross-shard base APK + native .so disasm
     - .app.tar.gz -> targz_extract_macho -> Mach-O audit
     - Hybrid OLE2+ZIP .doc -> audit_office_document
     - Real PDF raw object structure -> audit_pdf_document

    python verify_tier45_hypergraph.py
"""
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Annotated

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import consumers  # noqa: F401
import cost_model
import entrypoint
import latency_ledger
import planner_runtime as P
import router
import tools_re
from models import ExecutionContext
from pricing_contract import unexpected_unpriceable
from typed_graph import REG, Domain, PortSpec
from verdict import VerdictDoc

SAMPLE_DIR = Path(os.environ.get("REWB_SAMPLE_DIR") or HERE.parent)
TMP = Path(tempfile.gettempdir())
SAMPLES = TMP / "rg_samples"

PACKED_PE = SAMPLES / "packed.exe"
ORIG_PE = SAMPLES / "orig.exe"
_LOCAL_PES = [p for p in sorted(SAMPLE_DIR.glob("*.exe")) if p.is_file() and p.stat().st_size > 2 * 1024 * 1024]
LARGE_PE_SAMPLES = _LOCAL_PES[:4]
REAL_MSI = next((p for p in sorted(SAMPLE_DIR.glob("*.msi")) if p.is_file()), Path("__missing__.msi"))
REAL_XAPK = next((p for p in sorted(SAMPLE_DIR.glob("*.xapk")) if p.is_file()), Path("__missing__.xapk"))
REAL_TARGZ = next((p for p in sorted(SAMPLE_DIR.glob("*.tar.gz")) if p.is_file()), Path("__missing__.tar.gz"))
REAL_DOC = next((p for p in sorted(SAMPLE_DIR.glob("*.doc")) if p.is_file()), Path("__missing__.doc"))
REAL_PDF = next((p for p in sorted(SAMPLE_DIR.glob("*.pdf")) if p.is_file()), TMP / "rg_bench" / "sample.pdf")

PHASE5_NODES = (
    "sevenzip_pe_unpack",
    "msi_extract_pe",
    "xapk_extract_base_apk",
    "xapk_extract_native_elf",
    "targz_extract_macho",
    "audit_macho_sections",
    "audit_office_document",
)


def case_all_58_measured_zero_inversions() -> dict:
    committed = HERE / "latency_ledger.jsonl"
    samples = latency_ledger.load_samples(committed)
    missing_reg = [n for n in PHASE5_NODES if n not in REG.nodes]
    missing_samples = [n for n in PHASE5_NODES if not samples.get(n)]
    audit = cost_model.audit()
    ok = (
        not missing_reg
        and not missing_samples
        and audit["tools"] >= 58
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


def case_hypergraph_speed_and_soundness() -> dict:
    allow = lambda _t, _s: True  # noqa: E731
    ctx_port = PortSpec(ExecutionContext, "artifact")

    # 1. APK 3-goal (verdict + native disasm + tampering)
    apk_seeds = {
        "seed:0": P.Sym("seed:0", PortSpec(tools_re.ArtifactPath, "apk")),
        "ctx:0": P.Sym("ctx:0", ctx_port),
    }
    apk_goals = (
        PortSpec(VerdictDoc, "artifact"),
        router.TARGETS["native_disasm"],
        router.TARGETS["apk_tampering"],
    )
    t0 = time.perf_counter()
    apk_plan = P.plan(apk_goals, dict(apk_seeds), allow, solver="hypergraph", cache_context="p5-hg-apk")
    apk_ms = (time.perf_counter() - t0) * 1000.0

    # 2. PE 4-goal (verdict + string IOCs + magic spoof + hash)
    pe_seeds = {
        "seed:0": P.Sym("seed:0", PortSpec(tools_re.ArtifactPath, "pe")),
        "ctx:0": P.Sym("ctx:0", ctx_port),
    }
    pe_goals = (
        PortSpec(VerdictDoc, "artifact"),
        router.TARGETS["string_iocs"],
        router.TARGETS["magic_spoof"],
        router.TARGETS["hashes"],
    )
    t0 = time.perf_counter()
    pe_plan = P.plan(pe_goals, dict(pe_seeds), allow, solver="hypergraph", cache_context="p5-hg-pe")
    pe_ms = (time.perf_counter() - t0) * 1000.0

    # 3. UPX packed policy gate respected (must unpack before static readers)
    readers = P.static_readers()
    packed_policy = lambda tool, sym: not (sym.key == "seed:0" and tool in readers)  # noqa: E731
    packed_plan = P.plan(
        PortSpec(VerdictDoc, "artifact"),
        dict(pe_seeds),
        packed_policy,
        solver="hypergraph",
        cache_context="p5-hg-packed",
    )
    packed_tools = [s[0] for s in packed_plan[0]] if packed_plan else []
    packed_ok = bool(packed_tools) and packed_tools[0] == "upx_unpack" and "evaluate_verdict" in packed_tools

    # 4. Strict p90=None refusal (non-vacuous: reachable when measured, None when unmeasured)
    class _HgUnmeasDoc:
        pass

    u_goal = PortSpec(_HgUnmeasDoc, "meta:hg_unmeas")

    @REG.tool(tier="fast_static")
    def _hg_unmeas_tool(
        f: Annotated[tools_re.ArtifactPath, Domain("pe")],
    ) -> Annotated[_HgUnmeasDoc, Domain("meta:hg_unmeas")]:
        return _HgUnmeasDoc()

    try:
        tools_re.TOOL_P90["_hg_unmeas_tool"] = 0.05
        tools_re.TOOL_COST["_hg_unmeas_tool"] = cost_model.derive_cost(0.05)
        meas_ok = P.plan(u_goal, dict(pe_seeds), allow, solver="hypergraph", cache_context="p5-m") is not None
        tools_re.TOOL_P90["_hg_unmeas_tool"] = None
        tools_re.TOOL_COST.pop("_hg_unmeas_tool", None)
        unmeas_refused = P.plan(u_goal, dict(pe_seeds), allow, solver="hypergraph", cache_context="p5-u") is None
    finally:
        REG.nodes.pop("_hg_unmeas_tool", None)
        tools_re.TOOL_P90.pop("_hg_unmeas_tool", None)
        tools_re.TOOL_COST.pop("_hg_unmeas_tool", None)

    ok = (
        apk_plan is not None
        and apk_ms < 250.0
        and pe_plan is not None
        and pe_ms < 250.0
        and packed_ok
        and meas_ok
        and unmeas_refused
    )
    return {
        "apk_ms": round(apk_ms, 2),
        "apk_steps": [s[0] for s in apk_plan[0]] if apk_plan else None,
        "pe_ms": round(pe_ms, 2),
        "pe_steps": [s[0] for s in pe_plan[0]] if pe_plan else None,
        "packed_tools": packed_tools,
        "packed_ok": packed_ok,
        "meas_ok": meas_ok,
        "unmeas_refused": unmeas_refused,
        "pass": ok,
    }


def case_pe_section_vs_overlay(tmp_dir: Path) -> dict:
    checks: dict[str, object] = {}
    if PACKED_PE.is_file():
        checks["upx_packed_is_true"] = tools_re.is_packed(PACKED_PE) is True
    if ORIG_PE.is_file():
        checks["orig_is_false"] = tools_re.is_packed(ORIG_PE) is False
    for idx, path in enumerate(LARGE_PE_SAMPLES):
        if path.is_file():
            checks[f"large_pe_{idx}_unpacked"] = tools_re.is_packed(path) is False

    orig_log = P.LOG
    P.LOG = tmp_dir / "pe_overlay_runlog.jsonl"
    try:
        if LARGE_PE_SAMPLES:
            first_pe = LARGE_PE_SAMPLES[0]
            c_res = entrypoint.analyze(first_pe, ask="file này có an toàn không", solver="hypergraph")
            checks["large_pe_verdict"] = c_res["verdict"]["decision"]
            checks["large_pe_not_inconclusive"] = c_res["verdict"]["decision"] in ("allow", "warn", "block")
        # Check selective sevenzip_pe_unpack on first local NSIS/SFX installer (if present)
        sfx_pe = next((p for p in LARGE_PE_SAMPLES if b"NullsoftInst" in p.read_bytes()[:2 * 1024 * 1024]), None)
        if sfx_pe is not None:
            n_res = entrypoint.analyze(
                sfx_pe,
                ask="kiểm tra installer payload bên trong",
                solver="hypergraph",
                budget_s=60.0,
            )
            checks["sfx_steps"] = n_res["execution"]["steps"]
            checks["sfx_payload_ok"] = (
                n_res["execution"]["plan_status"] in ("ok", "ok_after_repair")
                and "sevenzip_pe_unpack" in n_res["execution"]["steps"]
            )
    finally:
        P.LOG = orig_log

    bool_keys = [k for k, v in checks.items() if isinstance(v, bool)]
    checks["pass"] = bool(bool_keys) and all(checks[k] for k in bool_keys)
    return checks


def case_tier45_real_formats(tmp_dir: Path) -> dict:
    out: dict[str, dict] = {}
    orig_log = P.LOG
    P.LOG = tmp_dir / "tier45_runlog.jsonl"
    try:
        if REAL_MSI.is_file():
            dom = router.detect_domain(REAL_MSI)
            res = entrypoint.analyze(REAL_MSI, ask="file này có an toàn không", solver="hypergraph", budget_s=60.0)
            ex = res["execution"]
            out["msi"] = {
                "domain": dom,
                "steps": ex["steps"],
                "dag_depth": ex.get("dag_depth"),
                "verdict": res["verdict"]["decision"],
                "pass": (
                    dom == "msi"
                    and sorted(res) == ["execution", "findings", "route", "verdict"]
                    and "msi_extract_pe" in ex["steps"]
                    and "evaluate_verdict" in ex["steps"]
                    and ex.get("dag_depth", 0) >= 4
                    and res["verdict"]["decision"] in ("allow", "warn", "block")
                ),
            }

        if REAL_XAPK.is_file():
            dom = router.detect_domain(REAL_XAPK)
            res = entrypoint.analyze(
                REAL_XAPK,
                ask="file này có an toàn không và phân tích native code thư viện .so",
                solver="hypergraph",
                budget_s=60.0,
            )
            ex = res["execution"]
            out["xapk"] = {
                "domain": dom,
                "steps": ex["steps"],
                "dag_depth": ex.get("dag_depth"),
                "verdict": res["verdict"]["decision"],
                "pass": (
                    dom == "xapk"
                    and sorted(res) == ["execution", "findings", "route", "verdict"]
                    and "xapk_extract_native_elf" in ex["steps"]
                    and "capstone_disasm" in ex["steps"]
                    and "evaluate_verdict" in ex["steps"]
                    and ex.get("dag_depth", 0) >= 4
                    and res["verdict"]["decision"] in ("allow", "warn", "block")
                ),
            }

        if REAL_TARGZ.is_file():
            dom = router.detect_domain(REAL_TARGZ)
            res = entrypoint.analyze(REAL_TARGZ, ask="file này có an toàn không", solver="hypergraph", budget_s=60.0)
            ex = res["execution"]
            out["targz_macho"] = {
                "domain": dom,
                "steps": ex["steps"],
                "dag_depth": ex.get("dag_depth"),
                "verdict": res["verdict"]["decision"],
                "pass": (
                    dom == "targz"
                    and sorted(res) == ["execution", "findings", "route", "verdict"]
                    and "targz_extract_macho" in ex["steps"]
                    and "audit_macho_sections" in ex["steps"]
                    and "evaluate_verdict" in ex["steps"]
                    and ex.get("dag_depth", 0) >= 4
                    and res["verdict"]["decision"] in ("allow", "warn", "block")
                ),
            }

        if REAL_DOC.is_file():
            dom = router.detect_domain(REAL_DOC)
            res = entrypoint.analyze(REAL_DOC, ask="file này có an toàn không", solver="hypergraph", budget_s=60.0)
            ex = res["execution"]
            out["oledoc"] = {
                "domain": dom,
                "steps": ex["steps"],
                "dag_depth": ex.get("dag_depth"),
                "verdict": res["verdict"]["decision"],
                "findings": [f["rule"] for f in res["findings"]],
                "pass": (
                    dom == "oledoc"
                    and sorted(res) == ["execution", "findings", "route", "verdict"]
                    and "audit_office_document" in ex["steps"]
                    and "evaluate_verdict" in ex["steps"]
                    and res["verdict"]["decision"] in ("allow", "warn", "block")
                ),
            }

        if REAL_PDF.is_file():
            dom = router.detect_domain(REAL_PDF)
            res = entrypoint.analyze(REAL_PDF, ask="file này có an toàn không", solver="hypergraph", budget_s=30.0)
            ex = res["execution"]
            out["pdf_struct"] = {
                "domain": dom,
                "steps": ex["steps"],
                "dag_depth": ex.get("dag_depth"),
                "verdict": res["verdict"]["decision"],
                "pass": (
                    dom == "pdf"
                    and sorted(res) == ["execution", "findings", "route", "verdict"]
                    and "audit_pdf_document" in ex["steps"]
                    and "evaluate_verdict" in ex["steps"]
                    and ex.get("dag_depth", 0) >= 3
                    and res["verdict"]["decision"] in ("allow", "warn")
                ),
            }
    finally:
        P.LOG = orig_log

    return {"formats": out, "pass": bool(out) and all(v["pass"] for v in out.values())}


def main() -> None:
    orig_ledger = os.environ.get("REWB_LATENCY_LEDGER")
    with tempfile.TemporaryDirectory(prefix="rg_tier45_verify_") as tmp:
        tmp_dir = Path(tmp)
        if orig_ledger is None:
            iso = tmp_dir / "latency_ledger.jsonl"
            shutil.copy2(HERE / "latency_ledger.jsonl", iso)
            os.environ["REWB_LATENCY_LEDGER"] = str(iso)
        try:
            checks = {
                "all_58_measured_zero_inversions": case_all_58_measured_zero_inversions(),
                "hypergraph_speed_and_soundness": case_hypergraph_speed_and_soundness(),
                "pe_section_vs_overlay": case_pe_section_vs_overlay(tmp_dir),
                "tier45_real_formats": case_tier45_real_formats(tmp_dir),
            }
        finally:
            if orig_ledger is None:
                os.environ.pop("REWB_LATENCY_LEDGER", None)
    print(json.dumps(checks, indent=2, ensure_ascii=False))
    ok = all(section["pass"] for section in checks.values())
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
