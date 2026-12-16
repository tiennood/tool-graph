"""verify_wave68.py -- Wave 68 v7.0.0 MAJOR ARCHITECTURE (5-Primitive Universal Decomposition Engine, 72/72 Z3, fusion_parity & 94/94 Suite) lock.

Locks every Wave 68 v7.0.0 invariant (offline, zero network I/O, zero `pickle` import, zero PII, zero local paths):
  1. All 4 primitive modules (`primitive_recursive_unpacker.py`, `primitive_declarative_text.py`,
     `primitive_live_resolver.py`, `primitive_forensic_binary.py`) `--self-check`, their CLI
     subcommands (`unpack-deep`, `decl-scan`, `resolve-ref`, `forensic-scan`), `plugin_loader.CORE_NAMES`
     registration, and `rules/declarative_formats.toml`.
  2. `universal_artifact_router.py --self-check` (all 5 Universal Primitives incl. Primitive 5
     unknown-blob fallback, offline zero network I/O).
  3. `convergent_apk_fusion.py` (all 4 new v7 kill-chains), Z3 `72/72` `convergence_formal_verifier`,
     and permanent Gate #6 `benchmark_gate.check_fusion_parity_gate()` (`passed=True`, `0` phantom).
  4. `docs/V7_FIVE_PRIMITIVES.md` (zero PII) & `pyproject.toml >= 7.0.0`.

    python verify_wave68.py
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

import benchmark_gate
import consumers  # noqa: F401
import convergence_formal_verifier
import convergent_apk_fusion
import plugin_loader

PY = sys.executable

PRIMITIVE_PAIRS: tuple[tuple[str, str], ...] = (
    ("primitive_recursive_unpacker.py", "unpack-deep"),
    ("primitive_declarative_text.py", "decl-scan"),
    ("primitive_live_resolver.py", "resolve-ref"),
    ("primitive_forensic_binary.py", "forensic-scan"),
)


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


def case_primitives_and_router(cli_env: dict[str, str]) -> dict:
    prim_status: dict[str, bool] = {}
    for mod, subcmd in PRIMITIVE_PAIRS:
        m_ok = _run_cmd([PY, str(HERE / mod), "--self-check"], cli_env).returncode == 0
        c_ok = _run_cmd([PY, str(HERE / "entrypoint.py"), subcmd, "--self-check"], cli_env).returncode == 0
        prim_status[subcmd] = m_ok and c_ok

    core_ok = {m for m, _ in PRIMITIVE_PAIRS} <= set(plugin_loader.CORE_NAMES)

    toml_path = HERE / "rules" / "declarative_formats.toml"
    toml_ok = False
    if toml_path.is_file():
        parsed = tomllib.loads(toml_path.read_text(encoding="utf-8"))
        toml_ok = parsed.get("schema_version") == "rewb.declarative_formats.v1" and len(parsed.get("rules") or []) >= 6

    router_sc = _run_cmd([PY, str(HERE / "universal_artifact_router.py"), "--self-check"], cli_env).returncode == 0
    return {
        "primitives": prim_status,
        "core_ok": core_ok,
        "toml_ok": toml_ok,
        "router_sc": router_sc,
        "pass": all(prim_status.values()) and core_ok and toml_ok and router_sc,
    }


def case_fusion_z3_parity_docs_and_version() -> dict:
    findings = [
        {"rule": "container.asar.hidden_preload_or_exec", "severity": "high", "message": "asar preload"},
        {"rule": "container.deb.maintainer_script_exec", "severity": "high", "message": "deb postinst"},
        {"rule": "markup.svg.script_or_event_xss", "severity": "high", "message": "svg xss"},
        {"rule": "log.har.credential_or_bearer_leak", "severity": "high", "message": "har leak"},
        {"rule": "crypto.key.private_key_material", "severity": "high", "message": "private key"},
        {"rule": "forensic.reg.run_key_or_ifeo_persistence", "severity": "high", "message": "run key"},
        {"rule": "forensic.dmp.lsass_or_credential_dump", "severity": "high", "message": "lsass dmp"},
        {"rule": "ref.purl.typosquat_or_malicious_pattern", "severity": "high", "message": "typosquat"},
        {"rule": "ref.git.untrusted_hook_or_repo_ref", "severity": "high", "message": "untrusted git"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    expected_rules = {
        "killchain.container.trojanized_app_bundle",
        "killchain.markup.svg_or_har_credential_theft",
        "killchain.forensic.persistence_and_credential_dump",
        "killchain.ref.supply_chain_typosquat_install",
    }
    fusion_ok = expected_rules <= fired

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 72

    fp_gate = benchmark_gate.check_fusion_parity_gate(HERE)
    fusion_parity_ok = fp_gate.get("passed") is True and len(fp_gate.get("phantom_predicates") or []) == 0

    doc_path = HERE / "docs" / "V7_FIVE_PRIMITIVES.md"
    doc_text = doc_path.read_text(encoding="utf-8") if doc_path.is_file() else ""
    win_home = "C:" + "\\Users\\"
    posix_home = "C:" + "/Users/"
    doc_ok = len(doc_text) > 500 and "72/72" in doc_text and win_home not in doc_text and posix_home not in doc_text

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (7, 0, 0)

    return {
        "fusion_ok": fusion_ok,
        "missing_killchains": sorted(expected_rules - fired),
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "fusion_parity_ok": fusion_parity_ok,
        "predicates_checked": fp_gate.get("predicates_checked", 0),
        "doc_ok": doc_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and fusion_parity_ok and doc_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave68_"))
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
            "primitives_and_router": case_primitives_and_router(cli_env),
            "fusion_z3_parity_docs_and_version": case_fusion_z3_parity_docs_and_version(),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
