"""verify_datalog_poc.py -- End-to-end verification gate for v75 Z3 Datalog & PoC Reasoner.

Verifies:
  1. C++ `z3.Fixedpoint(engine="datalog")` 4-layer transitive chain
     (`outer.zip -> app.apk -> classes.dex -> libhook.so`), 100% set parity
     against pure-Python semi-naive Datalog (`reaches`, `subtree_finding`,
     `cross_layer_chain`), exact Root-Cause Dominator Cut (`libhook.so` /
     `app.apk` cutting downstream findings), and non-empty deterministic
     `proof_steps`.
  2. Real standalone Python PoC reproducer generation and live subprocess
     execution (`exit=1` `VULNERABILITY_PROVEN` before fix vs `exit=0`
     `CLEAN_VERIFIED` after fix) across temporary vulnerable vs patched
     fixtures:
       - Nested ZipSlip (`archive_sandbox`)
       - PDF `/OpenAction` + `/JS` (`pdf_action_proof`)
       - Solidity reentrancy (`solidity_foundry`) + Foundry `.t.sol` companion
  3. CLI `entrypoint.py gen-poc`, HTTP `POST /v1/reason/poc` across both
     `granian_server` ASGI and live `warm_daemon` loopback, MCP
     `rewb_datalog_poc` (`tools/list` + `tools/call` + live stdio JSON-RPC),
     `ci_runner.CI_CHECKS` registration (62 checks), and `0` host-path PII leaks.
"""
from __future__ import annotations

import asyncio
import getpass
import io
import json
import os
import secrets
import struct
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import ci_runner
import datalog_poc_reasoner as dpr
import granian_server as gs
import mcp_server_stdio as mcp_stdio
import warm_daemon

HERE = Path(__file__).resolve().parent


def _pii_needles(extra_paths: tuple[Path, ...] = ()) -> tuple[str, ...]:
    win_users = "C:" + "\\Users\\"
    win_users_slash = "C:/" + "Users/"
    needles: list[str] = [
        win_users,
        win_users_slash,
        "/home/",
        "/Users/",
    ]
    home = str(Path.home())
    if len(home) >= 4:
        needles.append(home)
        needles.append(home.replace("\\", "/"))
    try:
        user = getpass.getuser().strip()
        if len(user) >= 3 and user.lower() not in {"root", "user", "runner"}:
            needles.append(f"\\{user}\\")
            needles.append(f"/{user}/")
    except Exception:
        pass
    for ep in extra_paths:
        s = str(ep)
        if len(s) >= 4:
            needles.append(s)
            needles.append(s.replace("\\", "/"))
        if len(ep.name) >= 6:
            needles.append(ep.name)
    return tuple(dict.fromkeys(needles))


def _assert_no_pii(obj: Any, label: str, extra_paths: tuple[Path, ...] = ()) -> None:
    txt = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
    for bad in _pii_needles(extra_paths):
        assert bad not in txt, f"PII leak {bad!r} in {label}: {txt[:300]}"


def _build_elf64_stub(*, rwx: bool, extra_payload: bytes) -> bytes:
    hdr = bytearray(128)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # ELFCLASS64
    hdr[5] = 1  # ELFDATA2LSB
    hdr[6] = 1  # EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", hdr, 16, 3, 0xB7, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    p_flags = 0x7 if rwx else 0x5
    struct.pack_into(
        "<IIQQQQQQ",
        hdr,
        64,
        1,
        p_flags,
        0,
        0,
        0,
        128 + len(extra_payload),
        128 + len(extra_payload),
        0x1000,
    )
    return bytes(hdr) + extra_payload


def _run_reproducer_subprocess(repro_script: Path, target_file: Path) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(
        [sys.executable, str(repro_script), str(target_file)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60.0,
        check=False,
    )
    out = (proc.stdout or "").strip()
    assert out, f"empty stdout from reproducer {repro_script.name}: stderr={proc.stderr!r}"
    payload = json.loads(out.splitlines()[-1])
    return proc.returncode, payload


def _verify_z3_datalog_4layer_and_dominators(tdir: Path) -> dict[str, Any]:
    # 1. Build 4-layer archive -> APK -> DEX -> native .so chain + patched clean counterpart
    apk_vuln_buf = io.BytesIO()
    with zipfile.ZipFile(apk_vuln_buf, "w", compression=zipfile.ZIP_DEFLATED) as apk_zf:
        apk_zf.writestr("classes.dex", b'dex\n035\x00System.loadLibrary("hook");DexClassLoader')
        apk_zf.writestr(
            "lib/arm64-v8a/libhook.so",
            _build_elf64_stub(rwx=True, extra_payload=b"\x00ptrace\x00frida\x00inline_hook\x00"),
        )
    outer_vuln = tdir / "outer.zip"
    with zipfile.ZipFile(outer_vuln, "w", compression=zipfile.ZIP_DEFLATED) as out_zf:
        out_zf.writestr("app.apk", apk_vuln_buf.getvalue())

    apk_clean_buf = io.BytesIO()
    with zipfile.ZipFile(apk_clean_buf, "w", compression=zipfile.ZIP_DEFLATED) as apk_clean_zf:
        apk_clean_zf.writestr("classes.dex", b"dex\n035\x00MainActivity")
        apk_clean_zf.writestr(
            "lib/arm64-v8a/libclean.so",
            _build_elf64_stub(rwx=False, extra_payload=b"\x00libc\x00"),
        )
    outer_clean = tdir / "outer_clean.zip"
    with zipfile.ZipFile(outer_clean, "w", compression=zipfile.ZIP_DEFLATED) as out_clean_zf:
        out_clean_zf.writestr("app.apk", apk_clean_buf.getvalue())

    res = dpr.reason_and_generate_poc(outer_vuln)
    _assert_no_pii(res, "4layer_reason_output", (tdir,))

    assert res["schema_version"] == dpr.SCHEMA_VERSION
    assert res["engine"] == "z3-datalog", f"expected z3-datalog engine, got {res['engine']!r}"
    assert res["z3_available"] is True, "expected C++ z3-solver Fixedpoint available"
    assert res["parity_verified"] is True, "expected 100% Z3 vs Python semi-naive parity"

    # Direct explicit set-level equivalence check between Z3 Fixedpoint(engine="datalog") & Python semi-naive
    facts = res["facts"]
    py_res = dpr.prove_datalog_python_seminaive(facts)
    z3_decoded, z3_ms = dpr._prove_with_z3_fixedpoint(facts, py_res["entity_layers"])
    assert z3_decoded["reaches"] == py_res["reaches"], "reaches parity mismatch"
    assert z3_decoded["subtree_finding"] == py_res["subtree_finding"], "subtree_finding parity mismatch"
    assert z3_decoded["cross_layer_chain"] == py_res["cross_layer_chain"], "cross_layer_chain parity mismatch"

    # Verify 4-layer transitive chain: outer.zip -> app.apk -> classes.dex -> libhook.so
    expected_chain = ["outer.zip", "app.apk", "classes.dex", "libhook.so"]
    matching_chains = [
        ch for ch in res["multi_hop_chains"] if ch.get("path") == expected_chain and ch.get("hops") == 3
    ]
    assert matching_chains, f"4-layer transitive chain missing from {res['multi_hop_chains']}"
    assert res["max_hops"] >= 3, f"expected max_hops >= 3, got {res['max_hops']}"

    # Verify exact Root-Cause Dominator Cut (`app.apk` and `libhook.so`)
    cuts_by_ent = {c["entity"]: c for c in res["root_cause_cuts"]}
    assert "libhook.so" in cuts_by_ent, f"libhook.so missing from cuts: {cuts_by_ent}"
    assert "app.apk" in cuts_by_ent, f"app.apk missing from cuts: {cuts_by_ent}"
    apk_cut = cuts_by_ent["app.apk"]
    hook_cut = cuts_by_ent["libhook.so"]
    assert apk_cut["is_dominator"] is True and apk_cut["is_root"] is False
    assert apk_cut["eliminated_findings_count"] >= 2 and apk_cut["cut_ratio"] == 1.0
    assert "libhook.so" in apk_cut["eliminated_entities"]
    assert hook_cut["is_dominator"] is True and hook_cut["is_minimal_leaf_cut"] is True
    assert hook_cut["eliminated_findings_count"] >= 1

    # Also verify synthetic multi-sink fan-out where `libhook.so` dominates 2 downstream native sinks
    multi_sink_facts = {
        "root_entity": "outer.zip",
        "contains": [
            ["outer.zip", "app.apk"],
            ["app.apk", "classes.dex"],
        ],
        "dataflow_edge": [
            ["classes.dex", "libhook.so", "jni_load_library"],
            ["libhook.so", "elf:ptrace_sink", "native_hook"],
            ["libhook.so", "elf:rwx_trampoline", "mprotect_rwx"],
        ],
        "finding_on": [
            ["elf:ptrace_sink", "apk.native.inline_hook_or_frida", "high", "native_so"],
            ["elf:rwx_trampoline", "elf.segment.rwx_memory", "high", "native_so"],
        ],
    }
    multi_proof = dpr.prove_datalog_chains(multi_sink_facts)
    assert multi_proof["engine"] == "z3-datalog" and multi_proof["parity_verified"] is True
    ms_cuts = {c["entity"]: c for c in multi_proof["root_cause_cuts"]}
    assert "libhook.so" in ms_cuts and ms_cuts["libhook.so"]["eliminated_findings_count"] == 2
    assert ms_cuts["libhook.so"]["cut_ratio"] == 1.0

    # Verify non-empty deterministic proof_steps (exact byte-identical replay)
    steps = res["proof_steps"]
    assert isinstance(steps, list) and len(steps) >= 6, f"expected >= 6 proof_steps, got {len(steps)}"
    for idx, st in enumerate(steps, start=1):
        assert st["step"] == idx, f"non-sequential proof step {st}"
        assert st.get("rule") and st.get("premises") and st.get("derived_fact")

    replay_a = dpr.prove_datalog_chains(facts)["proof_steps"]
    replay_b = dpr.prove_datalog_chains(facts)["proof_steps"]
    assert json.dumps(replay_a, sort_keys=True) == json.dumps(replay_b, sort_keys=True), (
        "proof_steps must be 100% deterministic across runs"
    )

    # Execute generated 4-layer APK/native PoC reproducer before vs after fix
    assert res["poc_harnesses"], "expected >= 1 PoC harness for 4-layer artifact"
    repro_apk = tdir / "repro_4layer_apk.py"
    repro_apk.write_text(res["poc_harnesses"][0]["reproducer_py"], encoding="utf-8")
    _assert_no_pii(res["poc_harnesses"][0]["reproducer_py"], "4layer_reproducer_py", (tdir,))
    rc_vuln, out_vuln = _run_reproducer_subprocess(repro_apk, outer_vuln)
    rc_clean, out_clean = _run_reproducer_subprocess(repro_apk, outer_clean)
    assert rc_vuln == 1 and out_vuln.get("status") == "VULNERABILITY_PROVEN", f"4layer vuln failed: {rc_vuln} {out_vuln}"
    assert rc_clean == 0 and out_clean.get("status") == "CLEAN_VERIFIED", f"4layer clean failed: {rc_clean} {out_clean}"
    _assert_no_pii(out_vuln, "4layer_repro_vuln_stdout", (tdir,))
    _assert_no_pii(out_clean, "4layer_repro_clean_stdout", (tdir,))

    return {
        "engine": res["engine"],
        "z3_solve_ms": z3_ms,
        "parity_relations_verified": ["reaches", "subtree_finding", "cross_layer_chain"],
        "chain_hops": matching_chains[0]["hops"],
        "proof_step_count": len(steps),
        "apk_cut_eliminated": apk_cut["eliminated_findings_count"],
        "libhook_multi_sink_cut_eliminated": ms_cuts["libhook.so"]["eliminated_findings_count"],
        "apk_poc_exit_codes": [rc_vuln, rc_clean],
    }


def _build_fixture_pair_files(tdir: Path) -> dict[str, Path]:
    # 1. Nested ZipSlip (2-layer archive: outer -> inner.zip -> ../../etc/cron.d/pwn) vs patched archive
    inner_vuln_buf = io.BytesIO()
    with zipfile.ZipFile(inner_vuln_buf, "w", compression=zipfile.ZIP_DEFLATED) as izf:
        izf.writestr("readme.txt", "benign header\n")
        izf.writestr("../../etc/cron.d/escaped_job", "* * * * * root id\n")
    zip_vuln = tdir / "nested_zipslip_vuln.zip"
    with zipfile.ZipFile(zip_vuln, "w", compression=zipfile.ZIP_DEFLATED) as ozf:
        ozf.writestr("inner_bundle.zip", inner_vuln_buf.getvalue())

    inner_fixed_buf = io.BytesIO()
    with zipfile.ZipFile(inner_fixed_buf, "w", compression=zipfile.ZIP_DEFLATED) as izf_ok:
        izf_ok.writestr("readme.txt", "benign header\n")
        izf_ok.writestr("jobs/scheduled_job", "safe relative path\n")
    zip_fixed = tdir / "nested_zipslip_patched.zip"
    with zipfile.ZipFile(zip_fixed, "w", compression=zipfile.ZIP_DEFLATED) as ozf_ok:
        ozf_ok.writestr("inner_bundle.zip", inner_fixed_buf.getvalue())

    # 2. PDF /OpenAction + /JS vs patched benign PDF
    pdf_vuln = tdir / "openaction_js_vuln.pdf"
    pdf_vuln.write_bytes(
        b"%PDF-1.4\n"
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS (app.alert('poc')) >> >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
        b"xref\n0 3\n0000000000 65535 f \n"
        b"trailer\n<< /Root 1 0 R /Size 3 >>\n%%EOF\n"
    )
    pdf_fixed = tdir / "openaction_js_patched.pdf"
    pdf_fixed.write_bytes(
        b"%PDF-1.4\n"
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
        b"xref\n0 3\n0000000000 65535 f \n"
        b"trailer\n<< /Root 1 0 R /Size 3 >>\n%%EOF\n"
    )

    # 3. Solidity reentrancy (external call before state update) vs CEI-patched Solidity
    sol_vuln = tdir / "TreasuryVuln.sol"
    sol_vuln.write_text(
        "pragma solidity ^0.8.20;\n"
        "contract Treasury {\n"
        "    mapping(address => uint256) public balances;\n"
        "    function deposit() external payable { balances[msg.sender] += msg.value; }\n"
        "    function withdraw(uint256 amount) external {\n"
        "        require(balances[msg.sender] >= amount, 'insufficient');\n"
        '        (bool ok, ) = msg.sender.call{value: amount}("");\n'
        "        require(ok, 'send failed');\n"
        "        balances[msg.sender] -= amount;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    sol_fixed = tdir / "TreasuryPatched.sol"
    sol_fixed.write_text(
        "pragma solidity ^0.8.20;\n"
        "contract Treasury {\n"
        "    mapping(address => uint256) public balances;\n"
        "    function deposit() external payable { balances[msg.sender] += msg.value; }\n"
        "    function withdraw(uint256 amount) external {\n"
        "        require(balances[msg.sender] >= amount, 'insufficient');\n"
        "        balances[msg.sender] -= amount;\n"
        '        (bool ok, ) = msg.sender.call{value: amount}("");\n'
        "        require(ok, 'send failed');\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    return {
        "zip_vuln": zip_vuln,
        "zip_fixed": zip_fixed,
        "pdf_vuln": pdf_vuln,
        "pdf_fixed": pdf_fixed,
        "sol_vuln": sol_vuln,
        "sol_fixed": sol_fixed,
    }


def _verify_domain_poc_harnesses(tdir: Path, fixtures: dict[str, Path]) -> dict[str, Any]:
    # 1. Nested ZipSlip
    res_zip = dpr.reason_and_generate_poc(fixtures["zip_vuln"])
    _assert_no_pii(res_zip, "zipslip_reason", (tdir,))
    assert res_zip["engine"] == "z3-datalog" and res_zip["parity_verified"] is True
    assert res_zip["max_hops"] >= 2, f"expected nested ZipSlip max_hops >= 2, got {res_zip['max_hops']}"
    h_zip = next((h for h in res_zip["poc_harnesses"] if h["kind"] == "archive_sandbox"), None)
    assert h_zip is not None, f"missing archive_sandbox harness: {res_zip['poc_harnesses']}"
    repro_zip = tdir / "repro_nested_zipslip.py"
    repro_zip.write_text(h_zip["reproducer_py"], encoding="utf-8")
    _assert_no_pii(h_zip["reproducer_py"], "zipslip_reproducer_py", (tdir,))
    rc_zv, out_zv = _run_reproducer_subprocess(repro_zip, fixtures["zip_vuln"])
    rc_zf, out_zf = _run_reproducer_subprocess(repro_zip, fixtures["zip_fixed"])
    assert rc_zv == 1 and out_zv.get("status") == "VULNERABILITY_PROVEN", f"zipslip vuln: {rc_zv} {out_zv}"
    assert rc_zf == 0 and out_zf.get("status") == "CLEAN_VERIFIED", f"zipslip fixed: {rc_zf} {out_zf}"

    # 1b. CVE ZIP Symbolic Link Escape (`/etc/passwd`) before vs after fix
    sym_vuln = tdir / "symlink_escape_vuln.zip"
    with zipfile.ZipFile(sym_vuln, "w") as szf:
        szi = zipfile.ZipInfo("link")
        szi.create_system = 3
        szi.external_attr = 0o120777 << 16
        szf.writestr(szi, b"/etc/passwd")
    res_sym = dpr.reason_and_generate_poc(sym_vuln)
    _assert_no_pii(res_sym, "symlink_reason", (tdir,))
    assert res_sym["engine"] == "z3-datalog" and res_sym["parity_verified"] is True
    h_sym = next((h for h in res_sym["poc_harnesses"] if h["rule"] == "container.archive.symlink_escape"), None)
    assert h_sym is not None, f"missing symlink_escape harness: {res_sym['poc_harnesses']}"
    repro_sym = tdir / "repro_symlink_escape.py"
    repro_sym.write_text(h_sym["reproducer_py"], encoding="utf-8")
    rc_sym_v, out_sym_v = _run_reproducer_subprocess(repro_sym, sym_vuln)
    rc_sym_f, out_sym_f = _run_reproducer_subprocess(repro_sym, fixtures["zip_fixed"])
    assert rc_sym_v == 1 and out_sym_v.get("status") == "VULNERABILITY_PROVEN", f"symlink vuln: {rc_sym_v} {out_sym_v}"
    assert rc_sym_f == 0 and out_sym_f.get("status") == "CLEAN_VERIFIED", f"symlink fixed: {rc_sym_f} {out_sym_f}"

    # 2. PDF /OpenAction + /JS
    res_pdf = dpr.reason_and_generate_poc(fixtures["pdf_vuln"])
    _assert_no_pii(res_pdf, "pdf_reason", (tdir,))
    assert res_pdf["engine"] == "z3-datalog" and res_pdf["parity_verified"] is True
    h_pdf = next((h for h in res_pdf["poc_harnesses"] if h["kind"] == "pdf_action_proof"), None)
    assert h_pdf is not None, f"missing pdf_action_proof harness: {res_pdf['poc_harnesses']}"
    repro_pdf = tdir / "repro_pdf_action.py"
    repro_pdf.write_text(h_pdf["reproducer_py"], encoding="utf-8")
    _assert_no_pii(h_pdf["reproducer_py"], "pdf_reproducer_py", (tdir,))
    rc_pv, out_pv = _run_reproducer_subprocess(repro_pdf, fixtures["pdf_vuln"])
    rc_pf, out_pf = _run_reproducer_subprocess(repro_pdf, fixtures["pdf_fixed"])
    assert rc_pv == 1 and out_pv.get("status") == "VULNERABILITY_PROVEN", f"pdf vuln: {rc_pv} {out_pv}"
    assert rc_pf == 0 and out_pf.get("status") == "CLEAN_VERIFIED", f"pdf fixed: {rc_pf} {out_pf}"

    # 3. Solidity reentrancy + Foundry .t.sol companion
    res_sol = dpr.reason_and_generate_poc(fixtures["sol_vuln"])
    _assert_no_pii(res_sol, "solidity_reason", (tdir,))
    assert res_sol["engine"] == "z3-datalog" and res_sol["parity_verified"] is True
    h_sol = next((h for h in res_sol["poc_harnesses"] if h["kind"] == "solidity_foundry"), None)
    assert h_sol is not None, f"missing solidity_foundry harness: {res_sol['poc_harnesses']}"
    comp_name = str(h_sol.get("domain_companion_filename") or "")
    comp_code = str(h_sol.get("domain_companion") or "")
    assert comp_name.endswith(".t.sol"), f"expected Foundry .t.sol companion filename, got {comp_name!r}"
    assert "pragma solidity" in comp_code and "Treasury" in comp_code, (
        f"Foundry companion missing contract skeleton: {comp_code[:200]!r}"
    )
    _assert_no_pii(comp_code, "solidity_foundry_companion", (tdir,))

    repro_sol = tdir / "repro_solidity_reentrancy.py"
    repro_sol.write_text(h_sol["reproducer_py"], encoding="utf-8")
    _assert_no_pii(h_sol["reproducer_py"], "solidity_reproducer_py", (tdir,))
    rc_sv, out_sv = _run_reproducer_subprocess(repro_sol, fixtures["sol_vuln"])
    rc_sf, out_sf = _run_reproducer_subprocess(repro_sol, fixtures["sol_fixed"])
    assert rc_sv == 1 and out_sv.get("status") == "VULNERABILITY_PROVEN", f"sol vuln: {rc_sv} {out_sv}"
    assert rc_sf == 0 and out_sf.get("status") == "CLEAN_VERIFIED", f"sol fixed: {rc_sf} {out_sf}"

    # 4. Cross-File Hugging Face / ML Model Repo (`config.json` auto_map -> `modeling_evil.py` -> exec sink)
    hf_vuln_dir = tdir / "hf_model_vuln"
    hf_vuln_dir.mkdir(parents=True, exist_ok=True)
    (hf_vuln_dir / "config.json").write_text(
        json.dumps({"model_type": "llama", "auto_map": {"AutoModelForCausalLM": "modeling_evil.EvilModel"}}),
        encoding="utf-8",
    )
    (hf_vuln_dir / "modeling_evil.py").write_text("import os\ndef load():\n    os.system('id')\n", encoding="utf-8")

    hf_clean_dir = tdir / "hf_model_clean"
    hf_clean_dir.mkdir(parents=True, exist_ok=True)
    (hf_clean_dir / "config.json").write_text(
        json.dumps({"model_type": "llama", "architectures": ["LlamaForCausalLM"]}),
        encoding="utf-8",
    )
    (hf_clean_dir / "modeling_clean.py").write_text("def load():\n    return 42\n", encoding="utf-8")

    res_ml = dpr.reason_and_generate_poc(hf_vuln_dir)
    _assert_no_pii(res_ml, "hf_ml_reason", (tdir,))
    assert res_ml["engine"] == "z3-datalog" and res_ml["parity_verified"] is True
    assert res_ml["max_hops"] >= 3, f"expected >= 3 hops on HF auto_map chain, got {res_ml['max_hops']}"
    h_ml = next((h for h in res_ml["poc_harnesses"] if h["kind"] == "ml_supplychain_proof"), None)
    assert h_ml is not None, f"missing ml_supplychain_proof harness: {res_ml['poc_harnesses']}"
    repro_ml = tdir / "repro_hf_ml.py"
    repro_ml.write_text(h_ml["reproducer_py"], encoding="utf-8")
    rc_mlv, out_mlv = _run_reproducer_subprocess(repro_ml, hf_vuln_dir)
    rc_mlf, out_mlf = _run_reproducer_subprocess(repro_ml, hf_clean_dir)
    assert rc_mlv == 1 and out_mlv.get("status") == "VULNERABILITY_PROVEN", f"hf ml vuln: {rc_mlv} {out_mlv}"
    assert rc_mlf == 0 and out_mlf.get("status") == "CLEAN_VERIFIED", f"hf ml clean: {rc_mlf} {out_mlf}"

    for label, payload in (
        ("zip_v", out_zv),
        ("zip_f", out_zf),
        ("pdf_v", out_pv),
        ("pdf_f", out_pf),
        ("sol_v", out_sv),
        ("sol_f", out_sf),
    ):
        _assert_no_pii(payload, label, (tdir,))

    return {
        "nested_zipslip": {"kind": h_zip["kind"], "hops": res_zip["max_hops"], "exits": [rc_zv, rc_zf]},
        "pdf_openaction_js": {"kind": h_pdf["kind"], "hops": res_pdf["max_hops"], "exits": [rc_pv, rc_pf]},
        "solidity_reentrancy": {
            "kind": h_sol["kind"],
            "companion_filename": comp_name,
            "exits": [rc_sv, rc_sf],
        },
    }


def _http_post_json(url: str, payload: dict[str, Any], token: str | None = None) -> tuple[int, dict[str, Any]]:
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        body = json.loads(raw) if raw.strip().startswith("{") else {"raw": raw}
        return int(exc.code), body


def _verify_cli_http_mcp_surfaces(tdir: Path, fixtures: dict[str, Path]) -> dict[str, Any]:
    synthetic_report = {
        "root_entity": "outer.zip",
        "contains": [["outer.zip", "app.apk"], ["app.apk", "classes.dex"]],
        "dataflow_edge": [["classes.dex", "libhook.so", "jni_dlopen"]],
        "finding_on": [["libhook.so", "apk.native.inline_hook_or_frida", "high", "native_so"]],
    }

    # 1. CLI `entrypoint.py gen-poc` with `--write-dir` and `--json`
    cli_bundle_dir = tdir / "cli_poc_bundle"
    cli_proc = subprocess.run(
        [
            sys.executable,
            str(HERE / "entrypoint.py"),
            "gen-poc",
            str(fixtures["sol_vuln"]),
            "--profile",
            "balanced",
            "--budget-s",
            "15",
            "--write-dir",
            str(cli_bundle_dir),
            "--json",
        ],
        cwd=str(HERE),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60.0,
        check=False,
    )
    assert cli_proc.returncode == 0, f"CLI gen-poc failed ({cli_proc.returncode}): {cli_proc.stderr}"
    cli_doc = json.loads(cli_proc.stdout)
    _assert_no_pii(cli_doc, "cli_gen_poc_stdout", (tdir, cli_bundle_dir))
    assert cli_doc["schema_version"] == dpr.SCHEMA_VERSION
    assert cli_doc["engine"] == "z3-datalog" and cli_doc["parity_verified"] is True

    written_files = (cli_doc.get("written_bundle") or {}).get("files_written") or []
    assert "proof_trace.json" in written_files and "reproducer_0.py" in written_files
    assert any(fn.endswith(".t.sol") for fn in written_files), f"missing .t.sol in {written_files}"
    for fname in written_files:
        fpath = cli_bundle_dir / fname
        assert fpath.is_file(), f"expected written bundle file {fpath}"
        _assert_no_pii(fpath.read_text(encoding="utf-8"), f"cli_bundle:{fname}", (tdir, cli_bundle_dir))

    rc_cli_v, _ = _run_reproducer_subprocess(cli_bundle_dir / "reproducer_0.py", fixtures["sol_vuln"])
    rc_cli_f, _ = _run_reproducer_subprocess(cli_bundle_dir / "reproducer_0.py", fixtures["sol_fixed"])
    assert (rc_cli_v, rc_cli_f) == (1, 0), f"CLI written reproducer unexpected exits: {(rc_cli_v, rc_cli_f)}"

    # 2. HTTP `POST /v1/reason/poc` via `granian_server` ASGI
    prev_tok = os.environ.get(gs.TOKEN_ENV)
    asgi_tok = secrets.token_hex(32)
    os.environ[gs.TOKEN_ENV] = asgi_tok
    try:

        async def _check_granian_asgi() -> dict[str, Any]:
            assert ("POST", "/v1/reason/poc") in gs.SUPPORTED_ROUTES
            s_401_no, b_401_no = await gs._call_asgi(
                "POST",
                "/v1/reason/poc",
                body={"target": str(fixtures["pdf_vuln"])},
            )
            s_401_bad, b_401_bad = await gs._call_asgi(
                "POST",
                "/v1/reason/poc",
                body={"target": str(fixtures["pdf_vuln"])},
                token="invalid-token",
            )
            s_400, b_400 = await gs._call_asgi("POST", "/v1/reason/poc", body={}, token=asgi_tok)
            s_400_nf, b_400_nf = await gs._call_asgi(
                "POST",
                "/v1/reason/poc",
                body={"target": str(tdir / "missing_artifact.bin")},
                token=asgi_tok,
            )
            s_200_t, b_200_t = await gs._call_asgi(
                "POST",
                "/v1/reason/poc",
                body={"target": str(fixtures["pdf_vuln"]), "budget_s": 15.0, "profile": "balanced"},
                token=asgi_tok,
            )
            s_200_r, b_200_r = await gs._call_asgi(
                "POST",
                "/v1/reason/poc",
                body={"report": synthetic_report, "profile": "balanced"},
                token=asgi_tok,
            )
            assert (s_401_no, s_401_bad) == (401, 401), f"expected 401s, got {(s_401_no, s_401_bad)}"
            assert (s_400, s_400_nf) == (400, 400), f"expected 400s, got {(s_400, s_400_nf)}"
            assert s_200_t == 200 and b_200_t.get("engine") == "z3-datalog" and b_200_t.get("poc_harnesses")
            assert s_200_r == 200 and b_200_r.get("parity_verified") is True and b_200_r.get("max_hops") == 3

            for lbl, doc in (
                ("granian_401_no", b_401_no),
                ("granian_401_bad", b_401_bad),
                ("granian_400", b_400),
                ("granian_400_nf", b_400_nf),
                ("granian_200_target", b_200_t),
                ("granian_200_report", b_200_r),
            ):
                _assert_no_pii(doc, lbl, (tdir,))

            return {
                "statuses": [s_401_no, s_400, s_200_t, s_200_r],
                "report_hops": b_200_r["max_hops"],
            }

        granian_summary = asyncio.run(_check_granian_asgi())
    finally:
        if prev_tok is None:
            os.environ.pop(gs.TOKEN_ENV, None)
        else:
            os.environ[gs.TOKEN_ENV] = prev_tok

    # 3. HTTP `POST /v1/reason/poc` via live `warm_daemon.WarmDaemonServer` loopback
    httpd = warm_daemon.WarmDaemonServer(0)
    http_port = int(httpd.server_address[1])
    http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    http_thread.start()
    try:
        url = f"http://127.0.0.1:{http_port}/v1/reason/poc"
        wd_401, wd_b401 = _http_post_json(url, {"target": str(fixtures["zip_vuln"])}, token=None)
        wd_400, wd_b400 = _http_post_json(url, {}, token=httpd.auth_token)
        wd_400_nf, wd_b400_nf = _http_post_json(
            url,
            {"target": str(tdir / "nonexistent_sample.zip")},
            token=httpd.auth_token,
        )
        wd_200_t, wd_b200_t = _http_post_json(
            url,
            {"target": str(fixtures["zip_vuln"]), "budget_s": 15.0, "profile": "balanced"},
            token=httpd.auth_token,
        )
        wd_200_r, wd_b200_r = _http_post_json(
            url,
            {"report": synthetic_report, "profile": "balanced"},
            token=httpd.auth_token,
        )
        assert wd_401 == 401, f"warm_daemon expected 401, got {wd_401}"
        assert (wd_400, wd_400_nf) == (400, 400), f"warm_daemon expected 400s, got {(wd_400, wd_400_nf)}"
        assert wd_200_t == 200 and wd_b200_t.get("engine") == "z3-datalog"
        assert wd_b200_t["poc_harnesses"][0]["kind"] == "archive_sandbox"
        assert wd_200_r == 200 and wd_b200_r.get("parity_verified") is True

        for lbl, doc in (
            ("wd_401", wd_b401),
            ("wd_400", wd_b400),
            ("wd_400_nf", wd_b400_nf),
            ("wd_200_target", wd_b200_t),
            ("wd_200_report", wd_b200_r),
        ):
            _assert_no_pii(doc, lbl, (tdir,))
    finally:
        httpd.shutdown()
        httpd.server_close()
        http_thread.join(timeout=5.0)

    # 4. MCP `rewb_datalog_poc` (in-process JSON-RPC + live stdio subprocess)
    list_resp = mcp_stdio.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
    assert list_resp is not None
    mcp_tools = (list_resp.get("result") or {}).get("tools") or []
    tool_names = {t.get("name") for t in mcp_tools if isinstance(t, dict)}
    assert "rewb_datalog_poc" in tool_names, f"rewb_datalog_poc missing from MCP tools: {sorted(tool_names)}"
    assert len(mcp_tools) >= 32, f"expected >= 32 MCP tools, got {len(mcp_tools)}"

    mcp_bundle_dir = tdir / "mcp_poc_bundle"
    call_resp = mcp_stdio.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "rewb_datalog_poc",
                "arguments": {
                    "target": str(fixtures["sol_vuln"]),
                    "profile": "balanced",
                    "budget_s": 15.0,
                    "write_dir": str(mcp_bundle_dir),
                },
            },
        }
    )
    assert call_resp is not None and not call_resp["result"].get("isError"), f"MCP call error: {call_resp}"
    mcp_doc = json.loads(call_resp["result"]["content"][0]["text"])
    _assert_no_pii(mcp_doc, "mcp_target_call", (tdir, mcp_bundle_dir))
    assert mcp_doc["engine"] == "z3-datalog" and mcp_doc["parity_verified"] is True
    assert (mcp_bundle_dir / "proof_trace.json").is_file()
    assert (mcp_bundle_dir / "reproducer_0.py").is_file()

    stdio_reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "rewb_datalog_poc", "arguments": {"report": synthetic_report}},
        },
    ]
    stdio_input = "\n".join(json.dumps(r) for r in stdio_reqs) + "\n"
    mcp_proc = subprocess.run(
        [sys.executable, str(HERE / "mcp_server_stdio.py")],
        cwd=str(HERE),
        input=stdio_input,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60.0,
        check=False,
    )
    assert mcp_proc.returncode == 0, f"mcp_server_stdio subprocess failed: {mcp_proc.stderr}"
    stdio_lines = [json.loads(line) for line in mcp_proc.stdout.splitlines() if line.strip()]
    call_line = next((m for m in stdio_lines if m.get("id") == 2), None)
    assert call_line is not None and not (call_line.get("result") or {}).get("isError"), f"stdio bad reply: {stdio_lines}"
    stdio_doc = json.loads(call_line["result"]["content"][0]["text"])
    _assert_no_pii(stdio_doc, "mcp_stdio_subprocess", (tdir,))
    assert stdio_doc["engine"] == "z3-datalog" and stdio_doc["max_hops"] == 3

    # 5. `ci_runner.CI_CHECKS` registration check (62 checks)
    assert "verify_datalog_poc.py" in ci_runner.CI_CHECKS, "verify_datalog_poc.py must be in ci_runner.CI_CHECKS"
    assert len(ci_runner.CI_CHECKS) >= 62, f"expected >= 62 CI_CHECKS, got {len(ci_runner.CI_CHECKS)}"

    return {
        "cli_written_files": written_files,
        "cli_repro_exits": [rc_cli_v, rc_cli_f],
        "granian_asgi": granian_summary,
        "warm_daemon_statuses": [wd_401, wd_400, wd_200_t, wd_200_r],
        "mcp_tool_count": len(mcp_tools),
        "mcp_stdio_hops": stdio_doc["max_hops"],
        "ci_checks_count": len(ci_runner.CI_CHECKS),
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="tg_v75_verify_") as td:
        tdir = Path(td)
        fixtures = _build_fixture_pair_files(tdir)
        report = {
            "schema": "rewb.verify_datalog_poc.v1",
            "z3_datalog_4layer": _verify_z3_datalog_4layer_and_dominators(tdir),
            "live_poc_reproducers": _verify_domain_poc_harnesses(tdir, fixtures),
            "surfaces_and_hygiene": _verify_cli_http_mcp_surfaces(tdir, fixtures),
        }
        _assert_no_pii(report, "final_verify_report", (tdir,))

    print(json.dumps(report, indent=2, sort_keys=True))
    print("PASS=True")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
