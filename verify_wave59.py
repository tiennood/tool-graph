"""verify_wave59.py -- Wave 59 v5.4.0 (85/85 Milestone: tlsx v1.5.0, katana v1.9.0, ripgrep 16.0.0 AVX2, SUITE-Append-Safe AST Cache & 56/56 Z3) lock.

Locks every Wave 59 v5.4.0 invariant (offline, zero network I/O, zero PII, zero hardcoded local paths):
  1. `workspace_sept_deep_scanner.py --self-check` + `ripgrep_fast_prefilter` (with fallback parity).
  2. `ip_domain_recon_analyzer.py --self-check` + offline `run_tlsx_probe` (`skipped_offline`).
  3. `web_url_surface_analyzer.py --self-check` + offline `run_katana_crawl` (`skipped_offline`).
  4. `run_suite.compute_runner_logic_hash()` SUITE-append invariance + logic-edit invalidation.
  5. `convergent_apk_fusion.py` (`killchain.web.hidden_js_endpoint_exfil` +
     `killchain.net.rogue_tls_ja3_c2_channel`) + Z3 `56/56` `convergence_formal_verifier` +
     `pyproject.toml >= 5.4.0`.

    python verify_wave59.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import consumers  # noqa: F401
import convergence_formal_verifier
import convergent_apk_fusion
import ip_domain_recon_analyzer
import run_suite
import web_url_surface_analyzer
import workspace_sept_deep_scanner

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


def case_external_adapters_offline(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    ws_sc = _run_cmd([PY, str(HERE / "workspace_sept_deep_scanner.py"), "--self-check"], cli_env).returncode == 0
    syn_ws = tmp_dir / "syn_rg_ws"
    syn_ws.mkdir(parents=True, exist_ok=True)
    (syn_ws / "a.py").write_text("TOKEN = 'needle_marker_59'\n", encoding="utf-8")
    (syn_ws / "b.py").write_text("VALUE = 42\n", encoding="utf-8")
    pf_rg = workspace_sept_deep_scanner.ripgrep_fast_prefilter(syn_ws, ["needle_marker_59"])
    pf_py = workspace_sept_deep_scanner.ripgrep_fast_prefilter(syn_ws, ["needle_marker_59"], force_fallback=True)
    rg_hits = set(pf_rg.get("matched_files") or [])
    py_hits = set(pf_py.get("matched_files") or [])
    rg_ok = ws_sc and rg_hits == {"a.py"} and py_hits == {"a.py"}

    net_sc = _run_cmd([PY, str(HERE / "ip_domain_recon_analyzer.py"), "--self-check"], cli_env).returncode == 0
    tlsx_off = ip_domain_recon_analyzer.run_tlsx_probe("example.com", live_network=False)
    tlsx_ok = net_sc and tlsx_off.get("status") == "skipped_offline"

    web_sc = _run_cmd([PY, str(HERE / "web_url_surface_analyzer.py"), "--self-check"], cli_env).returncode == 0
    katana_off = web_url_surface_analyzer.run_katana_crawl("https://example.com", live_fetch=False)
    katana_ok = web_sc and katana_off.get("status") == "skipped_offline"

    return {
        "rg_ok": rg_ok,
        "tlsx_ok": tlsx_ok,
        "katana_ok": katana_ok,
        "pass": rg_ok and tlsx_ok and katana_ok,
    }


def case_suite_append_safe_hash(tmp_dir: Path) -> dict:
    r1 = tmp_dir / "runner_a.py"
    r2 = tmp_dir / "runner_b.py"
    r3 = tmp_dir / "runner_c.py"
    r1.write_text('SUITE = [("a.py", [])]\nFULL_SUITE = []\ndef run():\n    return 1\n', encoding="utf-8")
    r2.write_text(
        'SUITE = [("a.py", []), ("verify_wave59.py", [])]\nFULL_SUITE = [("b.py", [])]\ndef run():\n    return 1\n',
        encoding="utf-8",
    )
    r3.write_text('SUITE = [("a.py", [])]\nFULL_SUITE = []\ndef run():\n    return 2\n', encoding="utf-8")
    h1 = run_suite.compute_runner_logic_hash(r1)
    h2 = run_suite.compute_runner_logic_hash(r2)
    h3 = run_suite.compute_runner_logic_hash(r3)
    append_invariant = bool(h1) and h1 == h2
    logic_invalidates = bool(h3) and h1 != h3
    return {
        "append_invariant": append_invariant,
        "logic_invalidates": logic_invalidates,
        "pass": append_invariant and logic_invalidates,
    }


def case_fusion_z3_and_version() -> dict:
    findings = [
        {"rule": "web.crawl.hidden_js_endpoint", "severity": "high", "message": "hidden js"},
        {"rule": "web.http.credential_harvester_or_obf_js", "severity": "high", "message": "obf js"},
        {"rule": "net.tls.rogue_ja3_or_mismatched_sni", "severity": "high", "message": "rogue ja3"},
        {"rule": "web.tls.self_signed_or_expired", "severity": "high", "message": "self-signed tls"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    fusion_ok = (
        "killchain.web.hidden_js_endpoint_exfil" in fired
        and "killchain.net.rogue_tls_ja3_c2_channel" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 56

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (5, 4, 0)

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave59_"))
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
            "external_adapters_offline": case_external_adapters_offline(tmp_dir, cli_env),
            "suite_append_safe_hash": case_suite_append_safe_hash(tmp_dir),
            "fusion_z3_and_version": case_fusion_z3_and_version(),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
