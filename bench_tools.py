"""bench_tools.py -- measure real p50/p90 per tool and optionally record to ledger.

Separates the two tables:
  TOOL_COST -- plan-ranking price derived from log2(1 + p90) when [cost].derive_from_p90=true.
  TOOL_P90  -- empirical cold latency budget (exact ceil(0.9 * n)) fed to the ACI calibrator.

Warmup & cache isolation:
  * Non-heavy tools discard 1 warmup call (disk cache + lazy imports).
  * Disk-cached tools (node.cache_probe is not None) run every timed rep inside
    an isolated temporary directory so real uncached durations are measured
    without hitting or wiping %TEMP%\\rg_cache.
  * Exact empirical p90 comes from latency_ledger.empirical_p90 (ceil(0.9*n)),
    with zero artificial floor.

    python bench_tools.py <packed.exe> <clean.exe> <sample.apk> <sample.so>
    python bench_tools.py --record --tools die_scan,pypdf_text,ghidra_functions,apktool_decode \\
        --pdf <real.pdf> <packed.exe> <clean.exe> <sample.apk> <sample.so>
"""

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_src = _tg_Path(__file__).resolve().parent / "src"
if _tg_src.is_dir() and str(_tg_src) not in _tg_sys.path:
    _tg_sys.path.insert(0, str(_tg_src))
__import__("toolgraph_sec")

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import consumers  # noqa: F401 -- registers the vertical nodes
import latency_ledger
import planner_runtime as P  # noqa: F401 -- registers all tool modules
import tools_re
from typed_graph import REG


def _samples(positional: list[str]) -> dict[str, Path]:
    out = {
        "packed": Path(positional[0]) if len(positional) > 0 else None,
        "clean": Path(positional[1]) if len(positional) > 1 else None,
        "apk": Path(positional[2]) if len(positional) > 2 else None,
        "so": Path(positional[3]) if len(positional) > 3 else None,
    }
    return {key: value for key, value in out.items() if value and value.exists()}


def _find_real_pdf() -> Path | None:
    """Locate the smallest real PDF on disk (never fabricate a synthetic PDF)."""
    candidates: list[tuple[int, Path]] = []
    for root in (Path(__file__).resolve().parent / "data", Path(__file__).resolve().parent.parent):
        if not root.is_dir():
            continue
        try:
            for item in root.iterdir():
                if not item.is_file() or item.suffix.lower() != ".pdf":
                    continue
                try:
                    with item.open("rb") as handle:
                        if handle.read(5) == b"%PDF-":
                            size = item.stat().st_size
                            if size > 0:
                                candidates.append((size, item))
                except OSError:
                    continue
        except OSError:
            continue
    if not candidates:
        return None
    candidates.sort()
    return candidates[0][1]


def _elf_x64_fixture(candidate: Path | None = None) -> Path | None:
    """Return a real x86-64 ELF binary for objdump_disasm.

    WSL Ubuntu's binutils only ships x86-64 targets, so ARM .so samples fail
    with 'machine 0x28 unsupported'. When no x86-64 ELF is passed, extract a
    real system binary (/usr/bin/ls) from the configured WSL distro once.
    """
    if candidate is not None and candidate.is_file():
        return candidate
    target = Path(tempfile.gettempdir()) / "rg_bench" / "x86_64_ls.elf"
    if target.is_file() and target.stat().st_size > 0:
        return target
    try:
        import wsl_tools  # noqa: PLC0415

        proc = subprocess.run(
            ["wsl", "-d", wsl_tools.DISTRO, "--", "cat", "/usr/bin/ls"],
            capture_output=True,
            timeout=15,
            stdin=subprocess.DEVNULL,
        )
        if proc.returncode == 0 and proc.stdout.startswith(b"\x7fELF"):
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(proc.stdout)
            return target
    except Exception:
        return None
    return None


def _is_elf_x64(path: Path) -> bool:
    try:
        head = path.read_bytes()[:20]
    except OSError:
        return False
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return False
    endian = "little" if head[5] == 1 else "big"
    return int.from_bytes(head[18:20], endian) == 0x3E


def _inputs(
    files: dict[str, Path],
    *,
    pdf_path: Path | None = None,
    elf_x64_path: Path | None = None,
    zip_path: Path | None = None,
    nsis_pe_path: Path | None = None,
    msi_path: Path | None = None,
    xapk_path: Path | None = None,
    targz_path: Path | None = None,
    oledoc_path: Path | None = None,
    ooxml_path: Path | None = None,
    wasm_path: Path | None = None,
    dotnet_path: Path | None = None,
    memdump_path: Path | None = None,
    sqlite_path: Path | None = None,
    pcap_path: Path | None = None,
    image_path: Path | None = None,
    jar_path: Path | None = None,
    structured_path: Path | None = None,
    unix_archive_path: Path | None = None,
    script_path: Path | None = None,
    carve_pe_path: Path | None = None,
    lnk_path: Path | None = None,
    blob_path: Path | None = None,
    rtf_eml_path: Path | None = None,
    evtx_path: Path | None = None,
    ole2_embed_path: Path | None = None,
    doc_embed_path: Path | None = None,
    eml_path: Path | None = None,
    selected: set[str] | None = None,
) -> dict[str, tuple]:
    """One ready-made argument tuple per tool, built from real samples."""
    def want(name):
        return (selected is None or name in selected)
    cases: dict[str, tuple] = {}
    clean, packed, apk, so = files.get("clean"), files.get("packed"), files.get("apk"), files.get("so")

    if clean:
        cases["die_scan"] = (str(clean),)
        if "capa_scan" in REG.nodes:
            cases["capa_scan"] = (str(clean),)
        if "yara_scan" in REG.nodes:
            cases["yara_scan"] = (str(clean),)
        if "magika_classify" in REG.nodes:
            cases["magika_classify"] = (str(clean),)
        if "exiftool_meta" in REG.nodes:
            cases["exiftool_meta"] = (str(clean),)
        if "strings64_extract" in REG.nodes:
            cases["strings64_extract"] = (str(clean),)
        if "floss_static_strings" in REG.nodes:
            cases["floss_static_strings"] = (str(clean),)
        for fast_pe in (
            "mmap_pe_imports", "mmap_pe_sections", "mmap_fast_strings",
            "lief_pe_imports", "lief_security_audit", "yarax_scan",
            "emulate_binary_micro", "deobfuscate_smt_strings",
            "carve_embedded_streams", "audit_crypto_attribution",
            "audit_go_rust_binary", "scan_builtin_yarax",
            "audit_pe_authenticode", "extract_network_iocs",
            "profile_entropy_windows", "audit_pe_overlay", "audit_binary_toolchain",
            "pe_overlay_extract_payload", "scan_yaraforge_rules", "verify_pe_x509_chain",
        ):
            if fast_pe in REG.nodes:
                cases[fast_pe] = (str(clean),)
        if "compare_binary_similarity" in REG.nodes:
            twin_a = Path(__file__).resolve().parent / "_twins" / "twin_a.exe"
            twin_b = Path(__file__).resolve().parent / "_twins" / "twin_b.exe"
            if twin_a.is_file() and twin_b.is_file():
                cases["compare_binary_similarity"] = (str(twin_a), str(twin_b))
            else:
                cases["compare_binary_similarity"] = (str(clean), str(packed or clean))
        if "audit_dotnet_clr" in REG.nodes:
            dotnet_src = dotnet_path if (dotnet_path is not None and dotnet_path.is_file()) else clean
            cases["audit_dotnet_clr"] = (str(dotnet_src),)
        if "audit_dotnet_il_opcodes" in REG.nodes:
            dotnet_src = dotnet_path if (dotnet_path is not None and dotnet_path.is_file()) else clean
            cases["audit_dotnet_il_opcodes"] = (str(dotnet_src),)
        cases["rz_bin_info"] = (str(clean),)
        cases["rz_bin_sections"] = (str(clean),)
        cases["rz_bin_imports"] = (str(clean),)
        cases["rz_bin_strings"] = (str(clean),)
        cases["rz_asm_disasm"] = (str(clean),)
        cases["rz_diff"] = (str(clean), str(clean))
        cases["rz_find_pattern"] = ("MZ", str(clean))
        cases["pefile_imports"] = (str(clean),)
    if packed:
        cases["python_entropy"] = (str(packed),)
        cases["rz_hash_sha256"] = (str(packed),)
        cases["upx_unpack"] = (str(packed),)
        cases["binwalk_extract"] = (str(packed),)
    if apk:
        cases["androguard_manifest"] = (str(apk),)
        cases["apktool_decode"] = (str(apk),)
        if "audit_apk_dex_bytecode" in REG.nodes:
            cases["audit_apk_dex_bytecode"] = (str(apk),)
    if so:
        cases["pyelftools_sections"] = (str(so),)
        if "mmap_elf_sections" in REG.nodes:
            cases["mmap_elf_sections"] = (str(so),)
        if "lief_elf_sections" in REG.nodes:
            cases["lief_elf_sections"] = (str(so),)
        if "audit_elf_hardening" in REG.nodes:
            cases["audit_elf_hardening"] = (str(so),)
        if "capstone_disasm" in REG.nodes:
            cases["capstone_disasm"] = (str(so),)
        for name in ("readelf_sections", "gnu_strings"):
            if name in REG.nodes:
                cases[name] = (str(so),)
    if "objdump_disasm" in REG.nodes and want("objdump_disasm"):
        x64 = so if (so and _is_elf_x64(so)) else _elf_x64_fixture(elf_x64_path)
        if x64 is not None:
            cases["objdump_disasm"] = (str(x64),)

    resolved_pdf = pdf_path if (pdf_path is not None and pdf_path.is_file()) else _find_real_pdf()
    if resolved_pdf is not None:
        if want("pypdf_text"):
            cases["pypdf_text"] = (str(resolved_pdf),)
        if want("pypdfium2_text") and "pypdfium2_text" in REG.nodes:
            cases["pypdfium2_text"] = (str(resolved_pdf),)
        if want("pymupdf_fast_text") and "pymupdf_fast_text" in REG.nodes:
            cases["pymupdf_fast_text"] = (str(resolved_pdf),)
        if want("extract_pdf_ocr_text") and "extract_pdf_ocr_text" in REG.nodes:
            cases["extract_pdf_ocr_text"] = (str(resolved_pdf),)
        if want("audit_pdf_active_streams") and "audit_pdf_active_streams" in REG.nodes:
            cases["audit_pdf_active_streams"] = (str(resolved_pdf),)
        if want("ftguess_type") and "ftguess_type" in REG.nodes:
            cases["ftguess_type"] = (str(resolved_pdf),)
        if want("audit_pdf_document") and "audit_pdf_document" in REG.nodes:
            pdf_text = REG.nodes["pypdf_text"].fn(str(resolved_pdf))
            if len(REG.nodes["audit_pdf_document"].ins) >= 2:
                cases["audit_pdf_document"] = (pdf_text, str(resolved_pdf))
            else:
                cases["audit_pdf_document"] = (pdf_text,)

    if nsis_pe_path is not None and nsis_pe_path.is_file() and want("sevenzip_pe_unpack") and "sevenzip_pe_unpack" in REG.nodes:
        cases["sevenzip_pe_unpack"] = (str(nsis_pe_path),)
    if msi_path is not None and msi_path.is_file() and want("msi_extract_pe") and "msi_extract_pe" in REG.nodes:
        cases["msi_extract_pe"] = (str(msi_path),)
    if xapk_path is not None and xapk_path.is_file():
        if want("xapk_extract_base_apk") and "xapk_extract_base_apk" in REG.nodes:
            cases["xapk_extract_base_apk"] = (str(xapk_path),)
        if want("xapk_extract_native_elf") and "xapk_extract_native_elf" in REG.nodes:
            cases["xapk_extract_native_elf"] = (str(xapk_path),)
    if targz_path is not None and targz_path.is_file():
        if want("targz_extract_macho") and "targz_extract_macho" in REG.nodes:
            cases["targz_extract_macho"] = (str(targz_path),)
        if (want("audit_macho_sections") or want("mmap_macho_sections") or want("lief_macho_sections") or want("audit_macho_codesign")) and "targz_extract_macho" in REG.nodes:
            macho_file = REG.nodes["targz_extract_macho"].fn(str(targz_path))
            if want("mmap_macho_sections") and "mmap_macho_sections" in REG.nodes:
                cases["mmap_macho_sections"] = (macho_file,)
            if want("lief_macho_sections") and "lief_macho_sections" in REG.nodes:
                cases["lief_macho_sections"] = (macho_file,)
            if want("audit_macho_codesign") and "audit_macho_codesign" in REG.nodes:
                cases["audit_macho_codesign"] = (macho_file,)
            if want("audit_macho_sections") and "audit_macho_sections" in REG.nodes:
                from typed_graph import post_assert  # noqa: PLC0415

                raw_sec = REG.nodes["rz_bin_sections"].fn(macho_file)
                cases["audit_macho_sections"] = (post_assert(REG.nodes["rz_bin_sections"], raw_sec),)
    if oledoc_path is not None and oledoc_path.is_file():
        if want("audit_office_document") and "audit_office_document" in REG.nodes:
            cases["audit_office_document"] = (str(oledoc_path),)
        if want("deobfuscate_office_macros") and "deobfuscate_office_macros" in REG.nodes:
            cases["deobfuscate_office_macros"] = (str(oledoc_path),)
    ole2_src = oledoc_path if (oledoc_path is not None and oledoc_path.is_file()) else msi_path
    if ole2_src is not None and ole2_src.is_file() and want("audit_ole2_compound") and "audit_ole2_compound" in REG.nodes:
        cases["audit_ole2_compound"] = (str(ole2_src),)
    if ooxml_path is not None and ooxml_path.is_file() and want("audit_ooxml_package") and "audit_ooxml_package" in REG.nodes:
        cases["audit_ooxml_package"] = (str(ooxml_path),)
    if wasm_path is not None and wasm_path.is_file() and want("audit_wasm_module") and "audit_wasm_module" in REG.nodes:
        cases["audit_wasm_module"] = (str(wasm_path),)
    if memdump_path is not None and memdump_path.is_file() and want("audit_minidump") and "audit_minidump" in REG.nodes:
        cases["audit_minidump"] = (str(memdump_path),)
    if sqlite_path is not None and sqlite_path.is_file() and want("audit_sqlite_db") and "audit_sqlite_db" in REG.nodes:
        cases["audit_sqlite_db"] = (str(sqlite_path),)
    if pcap_path is not None and pcap_path.is_file() and want("audit_pcap_capture") and "audit_pcap_capture" in REG.nodes:
        cases["audit_pcap_capture"] = (str(pcap_path),)
    if image_path is not None and image_path.is_file() and want("audit_image_polyglot") and "audit_image_polyglot" in REG.nodes:
        cases["audit_image_polyglot"] = (str(image_path),)
    if jar_path is not None and jar_path.is_file() and want("audit_jvm_archive") and "audit_jvm_archive" in REG.nodes:
        cases["audit_jvm_archive"] = (str(jar_path),)
    if structured_path is not None and structured_path.is_file() and want("audit_structured_data") and "audit_structured_data" in REG.nodes:
        cases["audit_structured_data"] = (str(structured_path),)
    if unix_archive_path is not None and unix_archive_path.is_file():
        if want("audit_unix_archive") and "audit_unix_archive" in REG.nodes:
            cases["audit_unix_archive"] = (str(unix_archive_path),)
        if want("unix_archive_extract_elf") and "unix_archive_extract_elf" in REG.nodes:
            cases["unix_archive_extract_elf"] = (str(unix_archive_path),)
    carve_src = carve_pe_path if (carve_pe_path is not None and carve_pe_path.is_file()) else xapk_path
    if carve_src is not None and carve_src.is_file() and want("carve_embedded_pe") and "carve_embedded_pe" in REG.nodes:
        cases["carve_embedded_pe"] = (str(carve_src),)
    if lnk_path is not None and lnk_path.is_file() and want("audit_lnk_shortcut") and "audit_lnk_shortcut" in REG.nodes:
        cases["audit_lnk_shortcut"] = (str(lnk_path),)
    blob_src = blob_path if (blob_path is not None and blob_path.is_file()) else clean
    if blob_src is not None and blob_src.is_file():
        if want("audit_raw_shellcode") and "audit_raw_shellcode" in REG.nodes:
            cases["audit_raw_shellcode"] = (str(blob_src),)
        if want("audit_firmware_image") and "audit_firmware_image" in REG.nodes:
            cases["audit_firmware_image"] = (str(blob_src),)
        if want("extract_malware_configs") and "extract_malware_configs" in REG.nodes:
            cases["extract_malware_configs"] = (str(blob_src),)
    if ole2_embed_path is not None and ole2_embed_path.is_file() and want("ole2_extract_embedded") and "ole2_extract_embedded" in REG.nodes:
        cases["ole2_extract_embedded"] = (str(ole2_embed_path),)
    if doc_embed_path is not None and doc_embed_path.is_file() and want("extract_doc_embedded_payload") and "extract_doc_embedded_payload" in REG.nodes:
        cases["extract_doc_embedded_payload"] = (str(doc_embed_path),)
    if eml_path is not None and eml_path.is_file() and want("extract_eml_attachment") and "extract_eml_attachment" in REG.nodes:
        cases["extract_eml_attachment"] = (str(eml_path),)
    rtf_src = rtf_eml_path if (rtf_eml_path is not None and rtf_eml_path.is_file()) else clean
    if rtf_src is not None and rtf_src.is_file() and want("audit_rtf_eml_document") and "audit_rtf_eml_document" in REG.nodes:
        cases["audit_rtf_eml_document"] = (str(rtf_src),)
    evtx_src = evtx_path if (evtx_path is not None and evtx_path.is_file()) else clean
    if evtx_src is not None and evtx_src.is_file() and want("audit_evtx_log") and "audit_evtx_log" in REG.nodes:
        cases["audit_evtx_log"] = (str(evtx_src),)
    if script_path is not None and script_path.is_file() and want("audit_script_source") and "audit_script_source" in REG.nodes:
        cases["audit_script_source"] = (str(script_path),)

    if zip_path is not None and zip_path.is_file() and "sevenzip_unpack" in REG.nodes:
        if want("sevenzip_unpack"):
            cases["sevenzip_unpack"] = (str(zip_path),)
        if want("extract_pe_from_archive") and "extract_pe_from_archive" in REG.nodes:
            unpacked_zip = REG.nodes["sevenzip_unpack"].fn(str(zip_path))
            cases["extract_pe_from_archive"] = (unpacked_zip,)

    if apk and want("extract_elf_from_archive") and "extract_elf_from_archive" in REG.nodes:
        # Use sevenzip_unpack on the APK (ZIP container) to obtain extracted dir fast.
        if "sevenzip_unpack" in REG.nodes:
            extracted_apk = REG.nodes["sevenzip_unpack"].fn(str(apk))
        else:
            extracted_apk = REG.nodes["apktool_decode"].fn(str(apk))
        cases["extract_elf_from_archive"] = (extracted_apk,)

    # Document consumers & typed adapters: build their input only when selected.
    if want("detect_pe_injection_apis") and "pefile_imports" in cases:
        cases["detect_pe_injection_apis"] = (REG.nodes["pefile_imports"].fn(str(clean)),)
    if want("audit_elf_sections") and "pyelftools_sections" in cases:
        cases["audit_elf_sections"] = (REG.nodes["pyelftools_sections"].fn(str(so)),)
    if want("audit_apk_manifest") and "androguard_manifest" in cases:
        cases["audit_apk_manifest"] = (REG.nodes["androguard_manifest"].fn(str(apk)),)
    if want("analyze_disasm") and "capstone_disasm" in cases and "analyze_disasm" in REG.nodes:
        cases["analyze_disasm"] = (REG.nodes["capstone_disasm"].fn(str(so)),)
    if want("detect_string_iocs") and "detect_string_iocs" in REG.nodes and clean:
        from typed_graph import post_assert  # noqa: PLC0415

        raw_strings = REG.nodes["rz_bin_strings"].fn(str(clean))
        cases["detect_string_iocs"] = (post_assert(REG.nodes["rz_bin_strings"], raw_strings),)
    if want("audit_apk_tampering") and "audit_apk_tampering" in REG.nodes and "apkinspector_scan" in REG.nodes and apk:
        cases["audit_apk_tampering"] = (REG.nodes["apkinspector_scan"].fn(str(apk)),)
    if want("audit_magic_spoof") and "audit_magic_spoof" in REG.nodes and "magika_classify" in REG.nodes and clean:
        cases["audit_magic_spoof"] = (REG.nodes["magika_classify"].fn(str(clean)),)
    if want("strings64_to_strings") and "strings64_to_strings" in REG.nodes and "strings64_extract" in REG.nodes and clean:
        cases["strings64_to_strings"] = (REG.nodes["strings64_extract"].fn(str(clean)),)
    if want("floss_to_strings") and "floss_to_strings" in REG.nodes and "floss_static_strings" in REG.nodes and clean:
        cases["floss_to_strings"] = (REG.nodes["floss_static_strings"].fn(str(clean)),)
    if want("exiftool_to_info") and "exiftool_to_info" in REG.nodes and "exiftool_meta" in REG.nodes and clean:
        cases["exiftool_to_info"] = (REG.nodes["exiftool_meta"].fn(str(clean)),)
    if want("magika_to_info") and "magika_to_info" in REG.nodes and "magika_classify" in REG.nodes and clean:
        cases["magika_to_info"] = (REG.nodes["magika_classify"].fn(str(clean)),)
    if want("ftguess_to_info") and "ftguess_to_info" in REG.nodes and "ftguess_type" in REG.nodes and resolved_pdf is not None:
        cases["ftguess_to_info"] = (REG.nodes["ftguess_type"].fn(str(resolved_pdf)),)
    if want("audit_archive_listing") and "audit_archive_listing" in REG.nodes and "sevenzip_list" in REG.nodes and apk:
        cases["audit_archive_listing"] = (REG.nodes["sevenzip_list"].fn(str(apk)),)
    if want("audit_packing_info") and "audit_packing_info" in REG.nodes and "die_scan" in REG.nodes and clean:
        cases["audit_packing_info"] = (REG.nodes["die_scan"].fn(str(clean)),)
    if want("audit_binary_info") and "audit_binary_info" in REG.nodes and clean:
        from typed_graph import post_assert  # noqa: PLC0415

        raw_info = REG.nodes["rz_bin_info"].fn(str(clean))
        cases["audit_binary_info"] = (post_assert(REG.nodes["rz_bin_info"], raw_info),)

    from models import ExecutionContext, FindingsDoc

    if "ghidra_functions" in REG.nodes and so:
        cases["ghidra_functions"] = (str(so),)
        if want("detect_ghidra_suspicious_functions"):
            ghidra_doc = REG.nodes["ghidra_functions"].fn(str(so))
            cases["detect_ghidra_suspicious_functions"] = (ghidra_doc,)
    if want("evaluate_verdict") and "evaluate_verdict" in REG.nodes:
        cases["evaluate_verdict"] = (
            FindingsDoc(findings=[]),
            ExecutionContext(plan_status="ok", predicted_p90_s=0.1, budget_s=10.0),
        )
    empty_fmt = FindingsDoc(findings=[], authority="format")
    empty_enr = FindingsDoc(findings=[], authority="enrichment")
    empty_sig = FindingsDoc(findings=[], authority="signature")
    convergent_inputs: dict[str, tuple] = {
        "converge_pe_threat": (empty_fmt, empty_enr, empty_enr, empty_enr),
        "converge_pe_attribution": (empty_fmt, empty_enr, empty_enr, empty_sig),
        "converge_pe_supreme": (empty_fmt, empty_sig, empty_enr),
        "converge_elf_threat": (empty_fmt, empty_enr, empty_enr, empty_enr),
        "converge_macho_threat": (empty_fmt, empty_enr, empty_enr, empty_enr),
        "converge_pdf_threat": (empty_enr, empty_enr, empty_sig),
        "converge_office_threat": (empty_enr, empty_enr, empty_sig),
        "converge_rtf_eml_threat": (empty_enr, empty_enr, empty_sig),
        "converge_dynamic_proof": (empty_enr, empty_enr, empty_enr),
        "converge_blob_shellcode": (empty_enr, empty_enr, empty_enr),
        "evaluate_converged_verdict": (
            empty_fmt,
            ExecutionContext(plan_status="ok", predicted_p90_s=0.1, budget_s=10.0),
        ),
    }
    for cname, cargs in convergent_inputs.items():
        if want(cname) and cname in REG.nodes:
            cases[cname] = cargs
    if selected is not None:
        cases = {name: args for name, args in cases.items() if name in selected}
    return cases


@contextmanager
def _isolated_tempdir():
    """Redirect tempfile.gettempdir() to a fresh directory so disk caches are cold."""
    prev = tempfile.tempdir
    with tempfile.TemporaryDirectory(prefix="rg_bench_cold_") as tmp:
        tempfile.tempdir = tmp
        try:
            yield Path(tmp)
        finally:
            tempfile.tempdir = prev


def _input_bytes(args: tuple) -> int | None:
    if not args:
        return None
    first = args[0]
    if isinstance(first, (str, os.PathLike)):
        try:
            p = Path(first)
            if p.is_file():
                return p.stat().st_size
        except OSError:
            return None
    return None


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Benchmark RE tools and record empirical latency.")
    parser.add_argument("samples", nargs="*", help="<packed.exe> <clean.exe> <sample.apk> <sample.so>")
    parser.add_argument("--pdf", type=Path, default=None, help="Real PDF file for pypdf_text")
    parser.add_argument("--elf-x64", type=Path, default=None, help="Real x86-64 ELF for objdump_disasm")
    parser.add_argument("--zip", type=Path, default=None, help="Real ZIP archive with embedded PE for sevenzip_unpack / extract_pe_from_archive")
    parser.add_argument("--nsis-pe", type=Path, default=None, help="Real NSIS/SFX PE installer for sevenzip_pe_unpack")
    parser.add_argument("--msi", type=Path, default=None, help="Real MSI installer for msi_extract_pe")
    parser.add_argument("--xapk", type=Path, default=None, help="Real XAPK bundle for xapk_extract_base_apk / xapk_extract_native_elf")
    parser.add_argument("--targz", type=Path, default=None, help="Real .tar.gz with Mach-O for targz_extract_macho / audit_macho_sections")
    parser.add_argument("--oledoc", type=Path, default=None, help="Real OLE2 .doc for audit_office_document")
    parser.add_argument("--ooxml", type=Path, default=None, help="Real OOXML .xlsx/.docx for audit_ooxml_package")
    parser.add_argument("--wasm", type=Path, default=None, help="Real .wasm module for audit_wasm_module")
    parser.add_argument("--dotnet", type=Path, default=None, help="Real .NET PE/DLL for audit_dotnet_clr")
    parser.add_argument("--memdump", type=Path, default=None, help="Real Windows minidump (.dmp) for audit_minidump")
    parser.add_argument("--sqlite", type=Path, default=None, help="Real SQLite DB for audit_sqlite_db")
    parser.add_argument("--pcap", type=Path, default=None, help="Real PCAP/PCAPNG capture for audit_pcap_capture")
    parser.add_argument("--image", type=Path, default=None, help="Real PNG/JPEG/GIF/BMP/WebP image for audit_image_polyglot")
    parser.add_argument("--jar", type=Path, default=None, help="Real JAR/WAR/.class for audit_jvm_archive")
    parser.add_argument("--structured", type=Path, default=None, help="Real JSON/JSONL/CSV/TSV for audit_structured_data")
    parser.add_argument("--unix-archive", type=Path, default=None, help="Real .deb/.tar.xz/.tar.zst for audit_unix_archive")
    parser.add_argument("--script", type=Path, default=None, help="Real .py/.js/.ps1/.bat/.sh for audit_script_source")
    parser.add_argument("--carve-pe", type=Path, default=None, help="Real file with embedded PE at offset>0 for carve_embedded_pe")
    parser.add_argument("--lnk", type=Path, default=None, help="Real Windows .lnk shortcut for audit_lnk_shortcut")
    parser.add_argument("--blob", type=Path, default=None, help="Real binary blob for audit_raw_shellcode / audit_firmware_image")
    parser.add_argument("--rtf-eml", type=Path, default=None, help="Real .rtf/.eml file for audit_rtf_eml_document")
    parser.add_argument("--evtx", type=Path, default=None, help="Real Windows .evtx log for audit_evtx_log")
    parser.add_argument("--ole2-embed", type=Path, default=None, help="OLE2 file with embedded Ole10Native for ole2_extract_embedded")
    parser.add_argument("--doc-embed", type=Path, default=None, help="PDF/RTF with embedded payload for extract_doc_embedded_payload")
    parser.add_argument("--eml", type=Path, default=None, help="EML message with attachment for extract_eml_attachment")
    parser.add_argument(
        "--tools",
        default="",
        help="Comma-separated subset of tool names to benchmark (default: all available)",
    )
    parser.add_argument(
        "--record",
        action="store_true",
        help="Append uncached successful samples to the latency ledger",
    )
    parser.add_argument(
        "--ledger",
        type=Path,
        default=None,
        help="Override ledger JSONL path (default: latency_ledger.resolve_ledger_path())",
    )
    parser.add_argument(
        "--reps",
        type=int,
        default=None,
        help="Override timed repetition count for selected tools",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    os.environ["REWB_CAS_ENABLED"] = "0"
    opts = _parse_args(sys.argv[1:] if argv is None else argv)
    selected = {t.strip() for t in opts.tools.split(",") if t.strip()} or None
    files = _samples(opts.samples)
    cases = _inputs(
        files,
        pdf_path=opts.pdf,
        elf_x64_path=opts.elf_x64,
        zip_path=opts.zip,
        nsis_pe_path=opts.nsis_pe,
        msi_path=opts.msi,
        xapk_path=opts.xapk,
        targz_path=opts.targz,
        oledoc_path=opts.oledoc,
        ooxml_path=opts.ooxml,
        wasm_path=opts.wasm,
        dotnet_path=opts.dotnet,
        memdump_path=opts.memdump,
        sqlite_path=opts.sqlite,
        pcap_path=opts.pcap,
        image_path=opts.image,
        jar_path=opts.jar,
        structured_path=opts.structured,
        unix_archive_path=opts.unix_archive,
        script_path=opts.script,
        carve_pe_path=opts.carve_pe,
        lnk_path=opts.lnk,
        blob_path=opts.blob,
        rtf_eml_path=opts.rtf_eml,
        evtx_path=opts.evtx,
        ole2_embed_path=opts.ole2_embed,
        doc_embed_path=opts.doc_embed,
        eml_path=opts.eml,
        selected=selected,
    )
    cases = {name: args for name, args in cases.items() if name in REG.nodes}

    rows = []
    recorded_count = 0
    for name, args in sorted(cases.items()):
        node = REG.nodes[name]
        fn = node.fn
        default_reps = {
            "apktool_decode": 1,
            "ghidra_functions": 1,
            "capa_scan": 1,
            "sevenzip_unpack": 2,
            "sevenzip_pe_unpack": 2,
            "msi_extract_pe": 2,
            "xapk_extract_base_apk": 2,
            "xapk_extract_native_elf": 2,
            "targz_extract_macho": 2,
            "audit_office_document": 2,
            "extract_pdf_ocr_text": 3,
            "die_scan": 3,
            "binwalk_extract": 2,
            "readelf_sections": 2,
            "gnu_strings": 2,
            "objdump_disasm": 2,
        }.get(name, 7)
        reps = opts.reps if opts.reps is not None else default_reps
        has_cache = node.cache_probe is not None
        size_bytes = _input_bytes(args)
        samples: list[float] = []
        cached_path = False

        try:
            # Discard 1 warmup for fast tools so lazy imports / OS page cache settle.
            if node.execution_tier != "heavy_static" and name != "capa_scan":
                if has_cache:
                    with _isolated_tempdir():
                        fn(*args)
                else:
                    fn(*args)

            for _ in range(reps):
                if has_cache:
                    with _isolated_tempdir():
                        hit = bool(args and node.cache_probe(args[0]))
                        cached_path = cached_path or hit
                        started = time.perf_counter()
                        fn(*args)
                        elapsed = time.perf_counter() - started
                else:
                    started = time.perf_counter()
                    fn(*args)
                    elapsed = time.perf_counter() - started
                samples.append(elapsed)
                if opts.record and not cached_path:
                    latency_ledger.record(
                        name,
                        elapsed,
                        cached=False,
                        ok=True,
                        input_bytes=size_bytes,
                        source="bench_tools",
                        path=opts.ledger,
                    )
                    recorded_count += 1
        except Exception as exc:  # noqa: BLE001 -- a failing tool is a measurement too
            rows.append({"tool": name, "error": type(exc).__name__, "detail": str(exc)[:80]})
            continue

        p50 = statistics.median(samples)
        p90 = latency_ledger.empirical_p90(samples)
        declared = tools_re.TOOL_P90.get(name)
        rows.append({
            "tool": name,
            "reps": len(samples),
            "p50": round(p50, 4),
            "p90": round(p90, 6) if p90 is not None else None,
            "cached_path": cached_path,
            "declared_p90": declared,
            "cost_units": tools_re.TOOL_COST.get(name),
            "ratio": round(declared / p90, 1) if (declared is not None and p90) else None,
        })

    measured = {r["tool"]: r["p90"] for r in rows if r.get("p90") is not None}
    errored = {r["tool"]: r.get("detail", "") for r in rows if r.get("error")}
    accounted = set(measured) | set(errored)
    print(json.dumps(rows, indent=2, ensure_ascii=False))
    if opts.record:
        target = latency_ledger.resolve_ledger_path(opts.ledger)
        print(f"\n# recorded {recorded_count} cold sample(s) to {target}")
    print("\n# empirical TOOL_P90 (exact ceil(0.9*n), no artificial floor)")
    print("TOOL_P90.update({")
    for name in sorted(measured):
        print(f'    "{name}": {measured[name]:.6f},')
    print("})")

    expected = selected if selected is not None else set(REG.nodes)
    missing = sorted(expected - accounted)
    print(f"\nmeasured {len(measured)}/{len(expected)} tools ({missing})")
    for name, detail in sorted(errored.items()):
        print(f"  errored {name}: {detail[:100]}")
    complete = not missing and (not errored if opts.record else True)
    print("PASS=True" if complete else "PASS=False")


if __name__ == "__main__":
    main()
