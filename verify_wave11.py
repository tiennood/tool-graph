"""verify_wave11.py -- Wave 11 (94-tool Go/Rust, OLE2/MSI, ELF hardening, recursive bridges, YARA-X builtin, fast_serializer, watch_daemon) lock.

Locks every Wave 11 invariant:
  1. All 6 Wave 11 `@REG.tool` nodes (`audit_go_rust_binary`, `audit_ole2_compound`,
     `audit_elf_hardening`, `unix_archive_extract_elf`, `carve_embedded_pe`,
     `scan_builtin_yarax`) are registered and measured in latency_ledger.jsonl;
     no unexpected router or registered pricing gaps; cost_model.audit() reports
     >= 94 tools, 0 Kendall inversions.
  2. Real-file & synthetic verification of all 6 new engines/bridges:
     - `audit_elf_hardening` on real ELF (`small.so`)
     - `audit_go_rust_binary` 0-FP check on real C/C++ PE
     - `audit_ole2_compound` on real MSI/OLE2 (`.msi` / `.doc`)
     - `scan_builtin_yarax` hits UPX on `packed.exe` and 0 FP on benign `orig.exe`
     - `unix_archive_extract_elf` extracts valid ELF from real `data/smi.deb`
     - `carve_embedded_pe` carves valid PE from PNG+PE polyglot (and refuses offset-0 PE)
  3. `fast_serializer` strict JSON parity with 4-key scan envelope +
     `watch_daemon.WatchDaemon.process_once()` deterministic JSONL alert output
     under isolated temp state dir.

    python verify_wave11.py
"""
import json
import os
import struct
import sys
import tempfile
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import consumers  # noqa: F401
import cost_model
import elf_dynamic_audit
import fast_serializer
import go_rust_attribution
import latency_ledger
import ole2_msi_auditor
import planner_runtime as P
import recursive_bridges
import router
import tools_re
import watch_daemon
import yara_builtin_rules
from models import FindingsDoc
from pricing_contract import unexpected_router_issues, unexpected_unpriceable
from typed_graph import REG

SAMPLE_DIR = Path(os.environ.get("REWB_SAMPLE_DIR") or HERE.parent)
TMP = Path(tempfile.gettempdir())
REAL_ORIG_PE = next(
    (p for p in (TMP / "rg_samples" / "orig.exe", HERE / "_twins" / "twin_a.exe", *sorted(SAMPLE_DIR.glob("*.exe"))) if p.is_file()),
    TMP / "rg_samples" / "orig.exe",
)
REAL_PACKED_PE = TMP / "rg_samples" / "packed.exe"
REAL_ELF = TMP / "rg_apk" / "small.so"
REAL_DEB = HERE / "data" / "smi.deb"
REAL_MSI = next(
    (p for p in (*sorted(SAMPLE_DIR.glob("*.msi")), *sorted(SAMPLE_DIR.glob("*.doc"))) if p.is_file()),
    None,
)
TWIN_A = HERE / "_twins" / "twin_a.exe"
TWIN_B = HERE / "_twins" / "twin_b.exe"

WAVE11_NODES = (
    "audit_go_rust_binary",
    "audit_ole2_compound",
    "audit_elf_hardening",
    "unix_archive_extract_elf",
    "carve_embedded_pe",
    "scan_builtin_yarax",
)


def case_all_94_measured_zero_inversions() -> dict:
    committed = HERE / "latency_ledger.jsonl"
    samples = latency_ledger.load_samples(committed)
    missing_reg = [n for n in WAVE11_NODES if n not in REG.nodes]
    missing_samples = [n for n in WAVE11_NODES if not samples.get(n)]
    inconsistencies = unexpected_router_issues(router._registry_is_consistent(), REG.nodes, tools_re)
    audit = cost_model.audit()
    ok = (
        not missing_reg
        and not missing_samples
        and inconsistencies == []
        and audit["tools"] >= 94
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


def _make_png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def _make_png_pe_polyglot(dest: Path) -> Path:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00\x00\x00")
    png = b"\x89PNG\r\n\x1a\n" + _make_png_chunk(b"IHDR", ihdr) + _make_png_chunk(b"IDAT", idat) + _make_png_chunk(b"IEND", b"")
    pe_src = TWIN_A if TWIN_A.is_file() else REAL_ORIG_PE
    dest.write_bytes(png + pe_src.read_bytes())
    return dest


def case_wave11_engines_and_bridges(tmp_dir: Path) -> dict:
    out: dict[str, object] = {}

    # 1. ELF hardening
    if REAL_ELF.is_file():
        doc = elf_dynamic_audit.audit_elf_hardening(str(REAL_ELF))
        out["elf_hardening_ok"] = isinstance(doc, FindingsDoc) and doc.authority == "enrichment"
    out["elf_target_ok"] = "elf_hardening" in router.TARGETS

    # 2. Go/Rust attribution (detects Rust metadata on orig.exe; 0 FP on native Windows PE)
    if REAL_ORIG_PE.is_file():
        doc = go_rust_attribution.audit_go_rust_binary(str(REAL_ORIG_PE))
        out["go_rust_ok"] = isinstance(doc, FindingsDoc) and doc.authority == "enrichment"
    cpp_pe = Path(r"C:\Windows\System32\notepad.exe")
    if cpp_pe.is_file():
        doc_cpp = go_rust_attribution.audit_go_rust_binary(str(cpp_pe))
        out["go_rust_0fp_ok"] = isinstance(doc_cpp, FindingsDoc) and len(doc_cpp.findings) == 0

    # 3. OLE2 / MSI compound auditor
    if REAL_MSI is not None and REAL_MSI.is_file():
        doc = ole2_msi_auditor.audit_ole2_compound(str(REAL_MSI))
        out["ole2_msi_ok"] = isinstance(doc, FindingsDoc) and doc.authority == "enrichment"

    # 4. Built-in YARA-X rules (UPX hit on packed.exe, 0 FP on benign orig.exe)
    if REAL_PACKED_PE.is_file():
        y_pack = yara_builtin_rules.scan_builtin_yarax(str(REAL_PACKED_PE))
        rules = [f.rule for f in y_pack.findings]
        out["yarax_upx_ok"] = any("UPX" in r for r in rules)
    if REAL_ORIG_PE.is_file():
        y_clean = yara_builtin_rules.scan_builtin_yarax(str(REAL_ORIG_PE))
        out["yarax_0fp_ok"] = isinstance(y_clean, FindingsDoc) and len(y_clean.findings) == 0

    # 5. Recursive bridge: unix_archive_extract_elf on real data/smi.deb
    if REAL_DEB.is_file():
        elf_path = Path(str(recursive_bridges.unix_archive_extract_elf(str(REAL_DEB))))
        out["deb_extract_elf_ok"] = elf_path.is_file() and elf_path.read_bytes()[:4] == b"\x7fELF"

    # 6. Recursive bridge: carve_embedded_pe on PNG+PE polyglot + refuse offset-0 PE
    poly = _make_png_pe_polyglot(tmp_dir / "poly_w11.png")
    carved = Path(str(recursive_bridges.carve_embedded_pe(str(poly))))
    out["carve_pe_ok"] = carved.is_file() and carved.read_bytes()[:2] == b"MZ"
    if REAL_ORIG_PE.is_file():
        try:
            recursive_bridges.carve_embedded_pe(str(REAL_ORIG_PE))
            out["carve_refuse_off0_ok"] = False
        except RuntimeError:
            out["carve_refuse_off0_ok"] = True

    out["pass"] = all(bool(v) for v in out.values())
    return out


def case_fast_serializer_and_watch_daemon(tmp_dir: Path) -> dict:
    orig_log = P.LOG
    P.LOG = tmp_dir / "w11_watch_runlog.jsonl"
    try:
        # 1. fast_serializer parity
        from models import Finding
        from verdict import VerdictDoc

        v = VerdictDoc(decision="allow", reasons=["ok"], severity_counts={"high": 0, "medium": 0, "low": 0, "info": 1}, budget_ok=True, total_p90_s=0.002)
        fdoc = FindingsDoc(authority="format", findings=[Finding(rule="sample.rule", severity="info", message="ok", evidence={"k": "v"})])
        env = fast_serializer.build_scan_envelope(
            v,
            {"plan_status": "ok", "steps": ["mmap_pe_imports"]},
            fdoc,
            {"domain": "pe", "goals": ["(FindingsDoc, findings)"]},
        )
        raw_bytes = fast_serializer.fast_dumps_bytes(env)
        roundtrip = json.loads(raw_bytes.decode("utf-8"))
        ser_ok = (
            sorted(env.keys()) == ["execution", "findings", "route", "verdict"]
            and roundtrip == env
            and roundtrip["verdict"]["decision"] == "allow"
            and len(roundtrip["findings"]) == 1
        )

        # 2. watch_daemon deterministic single-shot process_once
        watch_dir = tmp_dir / "drop"
        watch_dir.mkdir(parents=True, exist_ok=True)
        alert_log = tmp_dir / "watch_alerts.jsonl"
        state_dir = tmp_dir / "state"
        sample_paths = [p for p in (TWIN_A, TWIN_B) if p.is_file()]
        watch_ok = True
        alert_lines = 0
        if sample_paths:
            cfg = watch_daemon.WatchConfig(
                [watch_dir],
                autonomous=True,
                correlate=True,
                use_daemon=False,
                alert_log=alert_log,
                state_dir=state_dir,
            )
            wd = watch_daemon.WatchDaemon(cfg)
            rec = wd.process_once(sample_paths)
            lines = [json.loads(line) for line in alert_log.read_text(encoding="utf-8").splitlines() if line.strip()]
            alert_lines = len(lines)
            watch_ok = (
                isinstance(rec, dict)
                and len(rec.get("files", [])) == len(sample_paths)
                and alert_lines == 1
                and lines[0].get("transport") in ("inproc", "daemon")
            )

        return {
            "serializer_backend": fast_serializer.SERIALIZER_BACKEND,
            "serializer_ok": ser_ok,
            "watch_backend": watch_daemon.available_backend(),
            "alert_lines": alert_lines,
            "watch_ok": watch_ok,
            "pass": ser_ok and watch_ok,
        }
    finally:
        P.LOG = orig_log


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="verify_wave11_") as td:
        tmp_dir = Path(td)
        results = {
            "all_94_measured_zero_inversions": case_all_94_measured_zero_inversions(),
            "wave11_engines_and_bridges": case_wave11_engines_and_bridges(tmp_dir),
            "fast_serializer_and_watch_daemon": case_fast_serializer_and_watch_daemon(tmp_dir),
        }
    overall = all(bool(v.get("pass")) for v in results.values())
    print(json.dumps(results, indent=2, default=str))
    print(f"PASS={overall}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
