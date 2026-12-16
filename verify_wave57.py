"""verify_wave57.py -- Wave 57 v5.2.0 (Web/URL/Domain/IP Surface, Network Auto-Deep, 52/52 Z3 & AST-Cached Fast Suite) lock.

Locks every Wave 57 v5.2.0 invariant (offline, zero network I/O, zero PII, zero hardcoded local paths):
  1. `web_url_surface_analyzer.py --self-check`, `ip_domain_recon_analyzer.py --self-check`,
     `entrypoint.py web-scan --self-check`, and `entrypoint.py net-recon --self-check`.
  2. `universal_artifact_router.auto_deep_scan()` offline routing for URL, domain, and IPv4
     without `FileNotFoundError`.
  3. `convergent_apk_fusion.py` (`killchain.web.phishing_credential_harvester` +
     `killchain.net.malicious_c2_infrastructure`) + Z3 formal proof across `>= 52` rules
     (`all_theorems_proved=True`).
  4. `run_suite.py` AST-hash cache hit (`[CACHED]`), transitive-import invalidation,
     and `--workers` CLI flag (using isolated `REWB_SUITE_CACHE`).
  5. `pyproject.toml >= 5.2.0`.

    python verify_wave57.py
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
import plugin_loader
import run_suite
import universal_artifact_router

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


def case_web_and_net_cli(cli_env: dict[str, str]) -> dict:
    web_mod = _run_cmd([PY, str(HERE / "web_url_surface_analyzer.py"), "--self-check"], cli_env).returncode == 0
    net_mod = _run_cmd([PY, str(HERE / "ip_domain_recon_analyzer.py"), "--self-check"], cli_env).returncode == 0
    web_cli = _run_cmd([PY, str(HERE / "entrypoint.py"), "web-scan", "--self-check"], cli_env).returncode == 0
    net_cli = _run_cmd([PY, str(HERE / "entrypoint.py"), "net-recon", "--self-check"], cli_env).returncode == 0
    core_ok = {"web_url_surface_analyzer.py", "ip_domain_recon_analyzer.py"} <= set(plugin_loader.CORE_NAMES)
    return {
        "web_mod": web_mod,
        "net_mod": net_mod,
        "web_cli": web_cli,
        "net_cli": net_cli,
        "core_ok": core_ok,
        "pass": web_mod and net_mod and web_cli and net_cli and core_ok,
    }


def case_auto_deep_network_routing() -> dict:
    url_res = universal_artifact_router.auto_deep_scan("https://xn--pple-43d.com/login", live_network=False)
    dom_res = universal_artifact_router.auto_deep_scan("evil-c2.tk", live_network=False)
    ip_res = universal_artifact_router.auto_deep_scan("198.51.100.42", live_network=False)
    ip6_res = universal_artifact_router.auto_deep_scan("2001:db8::1", live_network=False)

    url_ok = url_res.get("route_family") == "web_url" and bool(url_res.get("findings"))
    dom_ok = dom_res.get("route_family") == "network_target" and bool(dom_res.get("findings"))
    ip_ok = ip_res.get("route_family") == "network_target" and "verdict" in ip_res
    ip6_ok = ip6_res.get("route_family") == "network_target" and "verdict" in ip6_res
    return {
        "url_ok": url_ok,
        "dom_ok": dom_ok,
        "ip_ok": ip_ok,
        "ip6_ok": ip6_ok,
        "pass": url_ok and dom_ok and ip_ok and ip6_ok,
    }


def case_fusion_z3_and_version() -> dict:
    findings = [
        {"rule": "web.http.credential_harvester_or_obf_js", "severity": "high", "message": "harvester"},
        {"rule": "web.url.phishing_or_homograph", "severity": "high", "message": "homograph"},
        {"rule": "net.dns.tunneling_or_dga", "severity": "high", "message": "dga"},
        {"rule": "net.ip.untrusted_public_c2_endpoint", "severity": "medium", "message": "c2 ip"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    fusion_ok = (
        "killchain.web.phishing_credential_harvester" in fired
        and "killchain.net.malicious_c2_infrastructure" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 52

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (5, 2, 0)

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and ver_ok,
    }


def case_suite_ast_cache(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    # 1. Verify transitive AST import-closure invalidation in an isolated temp root
    syn_root = tmp_dir / "syn_suite_root"
    syn_root.mkdir(parents=True, exist_ok=True)
    (syn_root / "run_suite.py").write_text("# runner\n", encoding="utf-8")
    (syn_root / "dep_mod.py").write_text("VALUE = 1\n", encoding="utf-8")
    (syn_root / "check_mod.py").write_text("import dep_mod\nprint(dep_mod.VALUE)\n", encoding="utf-8")
    h1 = run_suite.compute_check_hash("check_mod.py", [], root=syn_root)
    (syn_root / "dep_mod.py").write_text("VALUE = 2\n", encoding="utf-8")
    h2 = run_suite.compute_check_hash("check_mod.py", [], root=syn_root)
    invalidation_ok = bool(h1) and bool(h2) and h1 != h2

    # 2. Verify live cold -> warm [CACHED] + --workers flag with isolated REWB_SUITE_CACHE
    cache_env = dict(cli_env)
    cache_env["REWB_SUITE_CACHE"] = str(tmp_dir / "isolated_suite_cache.json")
    cold = _run_cmd([PY, str(HERE / "run_suite.py"), "--only", "cache_ttl", "--workers", "4"], cache_env)
    warm = _run_cmd([PY, str(HERE / "run_suite.py"), "--only", "cache_ttl", "--workers", "4"], cache_env)
    nocache = _run_cmd(
        [PY, str(HERE / "run_suite.py"), "--only", "cache_ttl", "--workers", "4", "--no-cache"], cache_env
    )
    cold_ok = cold.returncode == 0 and "PASS" in cold.stdout and "[CACHED]" not in cold.stdout
    warm_ok = warm.returncode == 0 and "[CACHED]" in warm.stdout
    nocache_ok = nocache.returncode == 0 and "PASS" in nocache.stdout and "[CACHED]" not in nocache.stdout
    return {
        "invalidation_ok": invalidation_ok,
        "cold_ok": cold_ok,
        "warm_ok": warm_ok,
        "nocache_ok": nocache_ok,
        "pass": invalidation_ok and cold_ok and warm_ok and nocache_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave57_"))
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
            "web_and_net_cli": case_web_and_net_cli(cli_env),
            "auto_deep_network_routing": case_auto_deep_network_routing(),
            "fusion_z3_and_version": case_fusion_z3_and_version(),
            "suite_ast_cache": case_suite_ast_cache(tmp_dir, cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
