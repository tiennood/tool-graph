"""verify_wave12.py -- Wave 12 (99-tool Authenticode, .NET IL, Mach-O codesign, SIMD IOC, LNK, SARIF/STIX, Keep-Alive WarmDaemonClient) lock.

Locks every Wave 12 invariant:
  1. All 5 Wave 12 `@REG.tool` nodes (`audit_pe_authenticode`,
     `audit_dotnet_il_opcodes`, `audit_macho_codesign`,
     `extract_network_iocs`, `audit_lnk_shortcut`) are registered and measured
     in latency_ledger.jsonl; no unexpected router or registered pricing gaps;
     cost_model.audit() reports >= 99 tools, 0 Kendall inversions.
  2. Real-file & synthetic verification of all 5 new engines:
     - `audit_pe_authenticode` on real PE (`orig.exe` / local PE)
     - `audit_dotnet_il_opcodes` non-CLR PE fast short-circuit (`orig.exe`)
     - `audit_macho_codesign` registered target & safe non-Mach-O handling
     - `extract_network_iocs` catches Discord webhook + `.onion` while filtering RFC1918
     - `audit_lnk_shortcut` + `router.detect_domain` 20B MS-SHLLINK detection (`"lnk"`)
  3. `sarif_stix_exporter` (OASIS SARIF 2.1.0 + STIX 2.1 bundle + CLI `--format sarif|stix`)
     and `async_daemon_client.WarmDaemonClient` (strict 127.0.0.1 guard + live
     Keep-Alive `/health` & `/scan` round-trip against isolated temp `warm_daemon`).

    python verify_wave12.py
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import async_daemon_client
import consumers  # noqa: F401
import cost_model
import dotnet_il_decompiler
import entrypoint
import ioc_extractor_simd
import latency_ledger
import macho_entitlements_audit
import pe_authenticode_audit
import planner_runtime as P
import router
import sarif_stix_exporter
import tools_re
import warm_daemon
import windows_lnk_pe_resource
from models import FindingsDoc
from pricing_contract import unexpected_router_issues, unexpected_unpriceable
from typed_graph import REG

PY = sys.executable
SAMPLE_DIR = Path(os.environ.get("REWB_SAMPLE_DIR") or HERE.parent)
TMP = Path(tempfile.gettempdir())
REAL_PE = next(
    (p for p in (TMP / "rg_samples" / "orig.exe", HERE / "_twins" / "twin_a.exe", *sorted(SAMPLE_DIR.glob("*.exe"))) if p.is_file()),
    TMP / "rg_samples" / "orig.exe",
)
REAL_ORIG_PE = TMP / "rg_samples" / "orig.exe"

WAVE12_NODES = (
    "audit_pe_authenticode",
    "audit_dotnet_il_opcodes",
    "audit_macho_codesign",
    "extract_network_iocs",
    "audit_lnk_shortcut",
)


def case_all_99_measured_zero_inversions() -> dict:
    committed = HERE / "latency_ledger.jsonl"
    samples = latency_ledger.load_samples(committed)
    missing_reg = [n for n in WAVE12_NODES if n not in REG.nodes]
    missing_samples = [n for n in WAVE12_NODES if not samples.get(n)]
    inconsistencies = unexpected_router_issues(router._registry_is_consistent(), REG.nodes, tools_re)
    audit = cost_model.audit()
    ok = (
        not missing_reg
        and not missing_samples
        and inconsistencies == []
        and audit["tools"] >= 99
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


def _make_minimal_lnk(dest: Path, args: str = "-EncodedCommand ZQBjAGgAbwAgADEA") -> Path:
    # 76-byte ShellLinkHeader: HeaderSize=0x4C, LinkCLSID, LinkFlags=HasArguments|IsUnicode
    hdr = bytearray(0x4C)
    struct.pack_into("<I", hdr, 0, 0x4C)
    hdr[4:20] = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
    # LinkFlags: HasArguments (0x20) | IsUnicode (0x80)
    struct.pack_into("<I", hdr, 20, 0x20 | 0x80)
    # StringData COMMAND_LINE_ARGUMENTS: CountCharacters (uint16) + UTF-16LE chars
    arg_bytes = args.encode("utf-16-le")
    sd = struct.pack("<H", len(args)) + arg_bytes
    dest.write_bytes(bytes(hdr) + sd)
    return dest


def case_wave12_engines_and_lnk(tmp_dir: Path) -> dict:
    out: dict[str, object] = {}

    # 1. PE Authenticode
    if REAL_PE.is_file():
        doc = pe_authenticode_audit.audit_pe_authenticode(str(REAL_PE))
        out["pe_auth_ok"] = isinstance(doc, FindingsDoc) and doc.authority == "enrichment"
    out["pe_auth_target_ok"] = "pe_authenticode" in router.TARGETS

    # 2. .NET IL decompiler (fast short-circuit on non-CLR PE)
    if REAL_ORIG_PE.is_file():
        doc = dotnet_il_decompiler.audit_dotnet_il_opcodes(str(REAL_ORIG_PE))
        out["dotnet_il_ok"] = isinstance(doc, FindingsDoc) and doc.authority == "enrichment"
    out["dotnet_il_target_ok"] = "dotnet_il" in router.TARGETS

    # 3. Mach-O codesign target + strict rejection of non-Mach-O magic
    out["macho_target_ok"] = "macho_codesign" in router.TARGETS
    if REAL_ORIG_PE.is_file():
        try:
            macho_entitlements_audit.audit_macho_codesign(str(REAL_ORIG_PE))
            out["macho_safe_ok"] = False
        except RuntimeError:
            out["macho_safe_ok"] = True

    # 4. SIMD IOC extractor (catches Discord webhook + .onion, filters RFC1918)
    ioc_blob = tmp_dir / "ioc_sample.bin"
    ioc_blob.write_bytes(
        b"exfil https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz "
        b"tor http://abcdefghijklmnop.onion/c2 "
        b"lan 192.168.1.42 10.0.0.5 127.0.0.1 "
    )
    ioc_doc = ioc_extractor_simd.extract_network_iocs(str(ioc_blob))
    ioc_rules = {f.rule for f in ioc_doc.findings}
    ioc_ips = [ip for f in ioc_doc.findings if f.rule == "ioc.public_ipv4" for ip in (f.evidence.get("ips") or [])]
    out["ioc_webhook_ok"] = "ioc.webhook_exfil" in ioc_rules
    out["ioc_onion_ok"] = "ioc.tor_onion" in ioc_rules
    out["ioc_rfc1918_filtered_ok"] = not any(ip.startswith(("192.168.", "10.", "127.")) for ip in ioc_ips)

    # 5. Windows LNK 20B magic detection + audit_lnk_shortcut
    lnk_path = _make_minimal_lnk(tmp_dir / "dropper.lnk")
    out["lnk_detect_ok"] = router.detect_domain(lnk_path) == "lnk"
    lnk_doc = windows_lnk_pe_resource.audit_lnk_shortcut(str(lnk_path))
    out["lnk_audit_ok"] = isinstance(lnk_doc, FindingsDoc) and lnk_doc.authority == "enrichment"

    out["pass"] = all(bool(v) for v in out.values())
    return out


def case_sarif_stix_and_keepalive_client(tmp_dir: Path) -> dict:
    orig_log = P.LOG
    P.LOG = tmp_dir / "w12_runlog.jsonl"
    try:
        # 1. SARIF 2.1.0 & STIX 2.1 exporter (in-process + CLI)
        sample = REAL_ORIG_PE if REAL_ORIG_PE.is_file() else REAL_PE
        env = entrypoint.analyze(sample, ask="file này có an toàn không", solver="hypergraph")
        sarif = sarif_stix_exporter.export_sarif(env)
        stix = sarif_stix_exporter.export_stix(env)
        sarif_ok = sarif.get("version") == "2.1.0" and isinstance(sarif.get("runs"), list) and len(sarif["runs"]) >= 1
        stix_ok = (
            stix.get("type") == "bundle"
            and isinstance(stix.get("objects"), list)
            and len(stix["objects"]) >= 1
        )

        # CLI --format sarif & --format stix
        iso_ledger = tmp_dir / "ledger.jsonl"
        shutil.copyfile(HERE / "latency_ledger.jsonl", iso_ledger)
        iso_state = tmp_dir / "cli_state"
        cli_env = dict(os.environ, REWB_LATENCY_LEDGER=str(iso_ledger), REWB_STATE_DIR=str(iso_state))
        p_sarif = subprocess.run(
            [PY, str(HERE / "entrypoint.py"), "scan", str(sample), "--ask", "file này có an toàn không", "--format", "sarif"],
            capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
        )
        p_stix = subprocess.run(
            [PY, str(HERE / "entrypoint.py"), "scan", str(sample), "--ask", "file này có an toàn không", "--format", "stix"],
            capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
        )
        cli_sarif_ok = p_sarif.returncode == 0 and json.loads(p_sarif.stdout).get("version") == "2.1.0"
        cli_stix_ok = p_stix.returncode == 0 and json.loads(p_stix.stdout).get("type") == "bundle"

        # 2. WarmDaemonClient strict 127.0.0.1 loopback guard
        try:
            async_daemon_client.WarmDaemonClient(host="0.0.0.0", port=9999, token="x")
            loopback_guard_ok = False
        except ValueError:
            loopback_guard_ok = True

        # 3. Live Keep-Alive WarmDaemonClient round-trip against isolated temp warm_daemon
        d_state = tmp_dir / "daemon_state"
        d_state.mkdir(parents=True, exist_ok=True)
        prev_state = os.environ.get("REWB_STATE_DIR")
        prev_ledger = os.environ.get("REWB_LATENCY_LEDGER")
        os.environ["REWB_STATE_DIR"] = str(d_state)
        os.environ["REWB_LATENCY_LEDGER"] = str(iso_ledger)
        client = None
        try:
            warm_daemon.daemon_start(state_dir_path=d_state, port=0, wait_s=30.0)
            client = async_daemon_client.WarmDaemonClient(state_dir=d_state)
            health = client.health()
            scan_res = client.scan(str(sample), ask="file này có an toàn không")
            pstats = client.pool_stats()
            daemon_ok = (
                health.get("ok") is True
                and int(health.get("tools", 0)) >= 99
                and sorted(scan_res.keys()) == ["execution", "findings", "route", "verdict"]
                and pstats.get("pool_hits", 0) >= 1
            )
        finally:
            if client is not None:
                client.close()
            try:
                warm_daemon.daemon_stop(state_dir_path=d_state)
            except Exception:
                pass
            if prev_state is None:
                os.environ.pop("REWB_STATE_DIR", None)
            else:
                os.environ["REWB_STATE_DIR"] = prev_state
            if prev_ledger is None:
                os.environ.pop("REWB_LATENCY_LEDGER", None)
            else:
                os.environ["REWB_LATENCY_LEDGER"] = prev_ledger

        ok = sarif_ok and stix_ok and cli_sarif_ok and cli_stix_ok and loopback_guard_ok and daemon_ok
        return {
            "sarif_ok": sarif_ok,
            "stix_ok": stix_ok,
            "cli_sarif_ok": cli_sarif_ok,
            "cli_stix_ok": cli_stix_ok,
            "loopback_guard_ok": loopback_guard_ok,
            "daemon_ok": daemon_ok,
            "pass": ok,
        }
    finally:
        P.LOG = orig_log


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="verify_wave12_") as td:
        tmp_dir = Path(td)
        results = {
            "all_99_measured_zero_inversions": case_all_99_measured_zero_inversions(),
            "wave12_engines_and_lnk": case_wave12_engines_and_lnk(tmp_dir),
            "sarif_stix_and_keepalive_client": case_sarif_stix_and_keepalive_client(tmp_dir),
        }
    overall = all(bool(v.get("pass")) for v in results.values())
    print(json.dumps(results, indent=2, default=str))
    print(f"PASS={overall}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
