"""verify_wave66.py -- Wave 66 v6.2.0 (Hardening Wave: All 6 P0 + 14 P1 Fixes, Permanent fusion_parity Gate #6 & 92/92 Suite) lock.

Locks every P0/P1 regression and permanent invariant from the v6.2.0 Hardening Wave
(offline, zero network I/O, zero `pickle` import, RFC 2606 `@example.*` only, zero PII):
  1. ML Model P0/P1: 17 MB PyTorch ZIP (>16 MB), Protocol-4 `MEMOIZE` int-shift + `BINUNICODE8`,
     17 MB Safetensors valid header (0 FP).
  2. Router & Net P0/P1: local `.sol`/`.tf`/`.pkl` never hijacked as domains, renamed PE as `.pdf`
     -> `native_binary`, ASCII `.pth` -> `source_code`, 4 previously-phantom predicates live.
  3. EVM / Email / IaC P1: Vyper `#` comment (0 FP), Solidity string literal (0 FP), CEI + `receive()`
     (0 FP), EVM `0xFE`+CBOR (0 FP), uppercase `HTTPS://`, inline HTML `filename=`, subdomain
     `Return-Path` (0 FP), TF `egress` (0 FP), YAML `#` comment (0 FP), multi-stage Dockerfile `USER`.
  4. Fusion / Gate #6 / Cache: `concolic_c2` -> `convergent_apk_fusion` fires `killchain.concolic.unlocked_c2_trigger`,
     `benchmark_gate.check_fusion_parity_gate()` (`passed=True`, `0` phantom predicates),
     `run_suite.compute_shared_inputs_hash()` invalidates on `rewb_config.toml` edit.
  5. Parity & Version: 31-tool MCP (`rewb_email_scan`), 35-route OpenAPI & SDK (`35/35`),
     Explorer v8 (`68/68` + `/email-scan`), `pyproject.toml >= 6.2.0`.

    python verify_wave66.py
"""

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import benchmark_gate
import concolic_c2_protocol_fuzzer
import consumers  # noqa: F401
import convergent_apk_fusion
import email_phishing_forensics
import iac_cicd_supplychain_analyzer
import ip_domain_recon_analyzer
import live_explorer_ui
import mcp_server_stdio
import ml_model_supplychain_analyzer
import openapi_spec
import run_suite
import smart_contract_evm_analyzer
import universal_artifact_router
import web_url_surface_analyzer

PY = sys.executable


def _run_cmd(args: list[str], cli_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        env=cli_env,
        cwd=str(HERE),
    )


def case_ml_p0_p1(tmp_dir: Path) -> dict:
    # 1. >16 MB PyTorch ZIP with malicious archive/data.pkl
    big_pt = tmp_dir / "big_model.pt"
    pkl_payload = b"\x80\x02cos\nsystem\nq\x00X\x02\x00\x00\x00idq\x01\x85q\x02Rq\x03."
    with zipfile.ZipFile(big_pt, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("archive/data/0", b"\x00" * (17 * 1024 * 1024))
        zf.writestr("archive/data.pkl", pkl_payload)
    r_pt = ml_model_supplychain_analyzer.analyze_ml_model_artifact(big_pt)
    pt_rules = {str(f.get("rule") or "") for f in (r_pt.get("findings") or [])}
    big_pt_ok = {"ml.pickle.dangerous_global_exec", "ml.pickle.reduce_or_build_gadget"} <= pt_rules

    # 2. Protocol-4 MEMOIZE int-shift (K\x01\x94) + BINUNICODE8 + BINGET + STACK_GLOBAL + REDUCE
    p4_bytes = (
        b"\x80\x04"
        b"K\x01\x94"  # int 1 -> memo[0]
        b"\x8d\x02\x00\x00\x00\x00\x00\x00\x00os\x94"  # BINUNICODE8 "os" -> memo[1]
        b"\x8c\x06system\x94"  # SHORT_BINUNICODE "system" -> memo[2]
        b"000"  # pop 3
        b"h\x01h\x02\x93"  # BINGET 1, BINGET 2, STACK_GLOBAL -> os.system
        b"\x8c\x02id\x85R."
    )
    r_p4 = ml_model_supplychain_analyzer.analyze_ml_model_bytes(p4_bytes, kind="pickle", artifact_name="p4.pkl")
    p4_rules = {str(f.get("rule") or "") for f in (r_p4.get("findings") or [])}
    p4_ok = {"ml.pickle.dangerous_global_exec", "ml.pickle.reduce_or_build_gadget"} <= p4_rules

    # 3. >16 MB Safetensors valid header (0 FP)
    big_st = tmp_dir / "big_valid.safetensors"
    pad_len = 16 * 1024 * 1024 + 4096
    hdr_bytes = b'{"__metadata__":{"pad":"' + (b"a" * pad_len) + b'"}}'
    big_st.write_bytes(struct.pack("<Q", len(hdr_bytes)) + hdr_bytes)
    r_st = ml_model_supplychain_analyzer.analyze_ml_model_artifact(big_st)
    big_st_ok = len(r_st.get("findings") or []) == 0

    return {
        "big_pt_ok": big_pt_ok,
        "p4_ok": p4_ok,
        "big_st_ok": big_st_ok,
        "pass": big_pt_ok and p4_ok and big_st_ok,
    }


def case_router_and_net_p0_p1(tmp_dir: Path) -> dict:
    ext_deny_ok = all(
        ip_domain_recon_analyzer.classify_network_target(f"sample.{ext}") == "not_network"
        for ext in ("sol", "tf", "pkl", "gguf", "mhtml", "go", "ts", "env")
    )

    # Renamed PE as .pdf -> native_binary
    fake_pdf = tmp_dir / "disguised.pdf"
    pe_hdr = bytearray(0x100)
    pe_hdr[0:2] = b"MZ"
    struct.pack_into("<I", pe_hdr, 0x3C, 0x80)
    pe_hdr[0x80:0x84] = b"PE\x00\x00"
    fake_pdf.write_bytes(bytes(pe_hdr))
    pe_cls = universal_artifact_router.classify_artifact(str(fake_pdf))
    pe_magic_ok = (pe_cls[0] if isinstance(pe_cls, tuple) else pe_cls.get("route_family")) == "native_binary"

    # ASCII Python .pth -> source_code
    ascii_pth = tmp_dir / "sitecustomize.pth"
    ascii_pth.write_text("import os; os.system('id')\n", encoding="utf-8")
    pth_cls = universal_artifact_router.classify_artifact(str(ascii_pth))
    ascii_pth_ok = (pth_cls[0] if isinstance(pth_cls, tuple) else pth_cls.get("route_family")) == "source_code"

    # Offline probes
    httpx_off = web_url_surface_analyzer.run_httpx_probe("https://example.com", live_fetch=False)
    nuclei_off = web_url_surface_analyzer.run_nuclei_scan("https://example.com", live_fetch=False)
    offline_ok = httpx_off.get("status") == "skipped_offline" and nuclei_off.get("status") == "skipped_offline"

    # 4 previously-phantom predicates emitted in production
    ssrf_res = web_url_surface_analyzer.inspect_url("http://169.254.169.254/latest/meta-data/", live_fetch=False)
    ssrf_ok = any(f.get("rule") == "web.url.ssrf_or_internal_target" for f in (ssrf_res.get("findings") or []))
    js_res = web_url_surface_analyzer.analyze_http_response(
        {}, '<script>fetch("/api/internal/admin/export")</script>', url="https://example.com"
    )
    js_ok = any(f.get("rule") == "web.crawl.hidden_js_endpoint" for f in (js_res.get("findings") or []))
    cname_res = ip_domain_recon_analyzer.analyze_dns_records(
        "app.example.com", records={"CNAME": ["old-app.herokuapp.com"], "A": []}
    )
    cname_ok = any(f.get("rule") == "net.dns.dangling_cname_or_takeover" for f in (cname_res.get("findings") or []))
    tls_res = ip_domain_recon_analyzer.analyze_dns_records(
        "api.example.com", records={"tls": {"cn": "other.invalid", "san": ["other.invalid"], "self_signed": True}}
    )
    tls_ok = any(f.get("rule") == "net.tls.rogue_ja3_or_mismatched_sni" for f in (tls_res.get("findings") or []))

    return {
        "ext_deny_ok": ext_deny_ok,
        "pe_magic_ok": pe_magic_ok,
        "ascii_pth_ok": ascii_pth_ok,
        "offline_ok": offline_ok,
        "predicates_4_ok": ssrf_ok and js_ok and cname_ok and tls_ok,
        "pass": ext_deny_ok and pe_magic_ok and ascii_pth_ok and offline_ok and ssrf_ok and js_ok and cname_ok and tls_ok,
    }


def case_evm_email_iac_p1() -> dict:
    # EVM P1 fixes
    vy_clean = smart_contract_evm_analyzer.analyze_evm_text(
        "# @version ^0.3.9\n# selfdestruct(msg.sender)\n# assert tx.origin == msg.sender\n@external\ndef ping() -> uint256:\n    return 1\n",
        kind="vyper",
        artifact_name="Clean.vy",
    )
    sol_str = smart_contract_evm_analyzer.analyze_evm_text(
        'pragma solidity ^0.8.0;\ncontract Note { string public s = "never use selfdestruct() or tx.origin == owner"; }\n',
        kind="solidity",
        artifact_name="Note.sol",
    )
    sol_cei = smart_contract_evm_analyzer.analyze_evm_text(
        'pragma solidity ^0.8.0;\ncontract Safe {\n  mapping(address => uint) b;\n'
        '  function withdraw(uint a) external { b[msg.sender] -= a; (bool ok,) = msg.sender.call{value: a}(""); require(ok); }\n'
        '  receive() external payable { b[msg.sender] += msg.value; }\n}\n',
        kind="solidity",
        artifact_name="Safe.sol",
    )
    evm_cbor = smart_contract_evm_analyzer.analyze_evm_text(
        "0x6001600201fe" + "a264697066735822f4ff3214",
        kind="evm_bytecode",
        artifact_name="Clean.evm",
    )
    evm_ok = (
        len(vy_clean.get("findings") or []) == 0
        and len(sol_str.get("findings") or []) == 0
        and len(sol_cei.get("findings") or []) == 0
        and len(evm_cbor.get("findings") or []) == 0
    )

    # Email P1 fixes
    em_upper_inline = email_phishing_forensics.analyze_email_bytes(
        (
            b"From: <a@example.org>\n"
            b"Return-Path: <bounce@mail.example.org>\n"
            b"To: <b@example.net>\n"
            b"Subject: Test\n"
            b"MIME-Version: 1.0\n"
            b'Content-Type: text/html; charset="utf-8"\n'
            b'Content-Disposition: inline; filename="body.html"\n\n'
            b"<a href='HTTPS://xn--pple-43d.com/login'>click</a>\n"
        ),
        kind="eml",
        artifact_name="inline.eml",
    )
    em_rules = {str(f.get("rule") or "") for f in (em_upper_inline.get("findings") or [])}
    email_ok = (
        "email.body.phishing_link_or_homograph" in em_rules
        and "email.header.display_name_or_replyto_spoof" not in em_rules
    )

    # IaC P1 fixes
    tf_egress = iac_cicd_supplychain_analyzer.analyze_iac_text(
        'resource "aws_security_group" "sg" {\n'
        '  ingress { cidr_blocks = ["10.0.0.0/8"] }\n'
        '  egress { cidr_blocks = ["0.0.0.0/0"] }\n'
        "}\n",
        kind="terraform",
        artifact_name="main.tf",
    )
    k8s_comment = iac_cicd_supplychain_analyzer.analyze_iac_text(
        "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: app\n      image: alpine:3.19\n      # privileged: true\n      # runAsUser: 0\n",
        kind="kubernetes",
        artifact_name="pod.yaml",
    )
    df_multistage = iac_cicd_supplychain_analyzer.analyze_iac_text(
        "FROM python:3.12-slim AS builder\nUSER appuser\nFROM python:3.12-slim AS runtime\nCMD ['python']\n",
        kind="dockerfile",
        artifact_name="Dockerfile",
    )
    df_rules = {str(f.get("rule") or "") for f in (df_multistage.get("findings") or [])}
    iac_ok = (
        len(tf_egress.get("findings") or []) == 0
        and len(k8s_comment.get("findings") or []) == 0
        and "iac.container.root_user_or_latest_tag" in df_rules
    )
    return {
        "evm_ok": evm_ok,
        "email_ok": email_ok,
        "iac_ok": iac_ok,
        "pass": evm_ok and email_ok and iac_ok,
    }


def case_fusion_gate_and_cache(tmp_dir: Path) -> dict:
    # 1. concolic_c2 -> convergent_apk_fusion
    c2_res = concolic_c2_protocol_fuzzer.analyze_concolic_c2(
        raw_bytes=b'magic == 0x52455742\nhttps://c2.example.invalid/api/checkin\n{"status":"ok","key":"valid"}\n',
        artifact_name="syn_c2.bin",
    )
    fused = convergent_apk_fusion.fuse_apk_branches(c2_res)
    concolic_fusion_ok = "killchain.concolic.unlocked_c2_trigger" in set(fused.get("killchain_rules_fired") or [])

    # 2. Permanent Gate #6: fusion_parity (0 phantom predicates)
    fp_gate = benchmark_gate.check_fusion_parity_gate(HERE)
    fusion_parity_ok = fp_gate.get("passed") is True and len(fp_gate.get("phantom_predicates") or []) == 0

    # 3. run_suite shared config hash invalidation
    syn_root = tmp_dir / "syn_cfg_root"
    syn_root.mkdir(parents=True, exist_ok=True)
    cfg = syn_root / "rewb_config.toml"
    cfg.write_text("a = 1\n", encoding="utf-8")
    h1 = run_suite.compute_shared_inputs_hash(root=syn_root)
    cfg.write_text("a = 2\n", encoding="utf-8")
    h2 = run_suite.compute_shared_inputs_hash(root=syn_root)
    cache_cfg_ok = bool(h1) and bool(h2) and h1 != h2

    return {
        "concolic_fusion_ok": concolic_fusion_ok,
        "fusion_parity_ok": fusion_parity_ok,
        "predicates_checked": fp_gate.get("predicates_checked", 0),
        "cache_cfg_ok": cache_cfg_ok,
        "pass": concolic_fusion_ok and fusion_parity_ok and cache_cfg_ok,
    }


def case_parity_and_version(cli_env: dict[str, str]) -> dict:
    mcp_proc = _run_cmd([PY, str(HERE / "mcp_server_stdio.py"), "--self-check"], cli_env)
    mcp_payload = json.loads(mcp_proc.stdout.strip().splitlines()[-1]) if mcp_proc.returncode == 0 else {}
    tool_names = {t.get("name") for t in mcp_server_stdio.TOOL_DEFINITIONS}
    mcp_ok = mcp_proc.returncode == 0 and int(mcp_payload.get("tools", 0)) >= 31 and "rewb_email_scan" in tool_names

    spec = openapi_spec.build_openapi_spec()
    paths = spec.get("paths") or {}
    openapi_ok = len(paths) >= 35 and "/email-scan" in paths

    sdk_proc = _run_cmd([PY, str(HERE / "sdk_client_generator.py"), "--self-check"], cli_env)
    sdk_ok = sdk_proc.returncode == 0 and '"35/35"' in sdk_proc.stdout

    html = live_explorer_ui.render_explorer_html()
    ui_ok = "68/68" in html and "/email-scan" in html and "innerHTML" not in html

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (6, 2, 0)

    return {
        "mcp_ok": mcp_ok,
        "openapi_ok": openapi_ok,
        "sdk_ok": sdk_ok,
        "ui_ok": ui_ok,
        "ver_ok": ver_ok,
        "pass": mcp_ok and openapi_ok and sdk_ok and ui_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave66_"))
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
            "ml_p0_p1": case_ml_p0_p1(tmp_dir),
            "router_and_net_p0_p1": case_router_and_net_p0_p1(tmp_dir),
            "evm_email_iac_p1": case_evm_email_iac_p1(),
            "fusion_gate_and_cache": case_fusion_gate_and_cache(tmp_dir),
            "parity_and_version": case_parity_and_version(cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
