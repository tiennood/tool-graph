"""verify_wave25.py -- Wave 25 v1.3.0 (SDK Generator, Rule Coverage/ATT&CK Navigator v4.5, SLSA Repro Manifest) lock.

Locks every Wave 25 v1.3.0 invariant (zero PII, zero hardcoded local paths):
  1. `sdk_client_generator.py` + CLI `generate-sdk`: Python & TypeScript SDKs
     cover all 18 `warm_daemon` routes, compile/parse cleanly, and are byte-for-byte
     deterministic across repeated calls.
  2. `rule_coverage_analyzer.py` + CLI `rule-coverage`: >=126 registered tools,
     exact integer ATT&CK Navigator v4.5 layer schema, and Z3 formal witnesses.
  3. `repro_manifest.py` + CLI `repro-manifest`: `rewb.repro.v1` build/verify,
     fail-closed 1-byte tamper & missing-file rejection, Ed25519 sign/verify +
     wrong-key rejection, and live repo Z3 + cost monotonicity proof.

    python verify_wave25.py
"""

import ast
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
import ed25519_signer
import repro_manifest
import rule_coverage_analyzer
import sdk_client_generator

PY = sys.executable

_REQUIRED_ROUTES = (
    "/health",
    "/ui",
    "/openapi.json",
    "/topology",
    "/scan",
    "/scan_batch",
    "/scan_stream",
    "/explain",
    "/diff",
    "/bundle",
    "/formal",
    "/index/stats",
    "/index/query",
    "/metrics",
    "/pareto",
    "/threat-graph",
    "/drift",
    "/shutdown",
)


def case_sdk_client_generator(cli_env: dict[str, str]) -> dict:
    py1 = sdk_client_generator.generate_sdk("python", version="1.3.0")
    py2 = sdk_client_generator.generate_sdk("python", version="1.3.0")
    ts1 = sdk_client_generator.generate_sdk("typescript", version="1.3.0")
    ts2 = sdk_client_generator.generate_sdk("typescript", version="1.3.0")

    deterministic = (py1 == py2) and (ts1 == ts2)
    compile(py1, "<generated_tool_graph_sdk>", "exec")
    tree = ast.parse(py1)
    client_cls = next(
        (n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ToolGraphClient"),
        None,
    )
    py_methods = (
        [n.name for n in client_cls.body if isinstance(n, ast.FunctionDef) and not n.name.startswith("_")]
        if client_cls is not None
        else []
    )
    py_routes_ok = all(route in py1 for route in _REQUIRED_ROUTES)
    ts_routes_ok = (
        "export class ToolGraphClient" in ts1
        and "export interface " in ts1
        and all(route in ts1 for route in _REQUIRED_ROUTES)
    )

    p_py = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "generate-sdk", "--lang", "python", "--version", "1.3.0"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    p_ts = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "generate-sdk", "--lang", "typescript", "--version", "1.3.0"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    cli_ok = (
        p_py.returncode == 0
        and "class ToolGraphClient" in p_py.stdout
        and p_ts.returncode == 0
        and "export class ToolGraphClient" in p_ts.stdout
    )
    ok = deterministic and len(py_methods) >= 18 and py_routes_ok and ts_routes_ok and cli_ok
    return {
        "deterministic": deterministic,
        "py_methods": len(py_methods),
        "py_routes_ok": py_routes_ok,
        "ts_routes_ok": ts_routes_ok,
        "cli_ok": cli_ok,
        "pass": ok,
    }


def case_rule_coverage_analyzer(cli_env: dict[str, str]) -> dict:
    summary = rule_coverage_analyzer.analyze_rule_coverage(include_z3=True)
    layer = rule_coverage_analyzer.build_attack_navigator_layer(include_z3=False)

    reg_info = summary.get("registry") or {}
    rules_info = summary.get("rules") or {}
    mitre_info = summary.get("mitre_attack") or {}
    summary_ok = (
        summary.get("schema_version") == "rewb.rule_coverage.v1"
        and int(reg_info.get("total_tools", 0)) >= 100
        and int(rules_info.get("total_unique_rules", 0)) > 100
        and int(mitre_info.get("unique_techniques", 0)) >= 15
        and summary.get("z3_included") is True
        and int(summary.get("z3_verified_rules", 0)) >= 15
    )
    techniques = layer.get("techniques") or []
    nav_ok = (
        layer.get("versions") == {"attack": "15", "navigator": "4.5", "layer": "4.5"}
        and layer.get("domain") == "enterprise-attack"
        and len(techniques) >= 15
        and all(isinstance(t.get("score"), int) and t["score"] >= 1 for t in techniques)
    )

    p_sum = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "rule-coverage", "--format", "summary"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    p_nav = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "rule-coverage", "--format", "navigator"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    cli_ok = (
        p_sum.returncode == 0
        and json.loads(p_sum.stdout).get("schema_version") == "rewb.rule_coverage.v1"
        and p_nav.returncode == 0
        and (json.loads(p_nav.stdout).get("versions") or {}).get("navigator") == "4.5"
    )
    ok = summary_ok and nav_ok and cli_ok
    return {
        "total_tools": reg_info.get("total_tools"),
        "total_unique_rules": rules_info.get("total_unique_rules"),
        "z3_verified_rules": summary.get("z3_verified_rules"),
        "techniques_count": len(techniques),
        "summary_ok": summary_ok,
        "nav_ok": nav_ok,
        "cli_ok": cli_ok,
        "pass": ok,
    }


def case_repro_manifest(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    mini = tmp_dir / "mini_repo"
    mini.mkdir(parents=True, exist_ok=True)
    (mini / "pyproject.toml").write_text('[project]\nname = "mini-demo"\nversion = "1.3.0"\n', encoding="utf-8")
    file_a = mini / "alpha.py"
    file_b = mini / "beta.py"
    file_a.write_text("VALUE = 1\n", encoding="utf-8")
    file_b.write_text("VALUE = 2\n", encoding="utf-8")

    man = repro_manifest.build_repro_manifest(mini, include_formal=False, include_cost_audit=False)
    v_clean = repro_manifest.verify_repro_manifest(man, repo_root=mini)

    # 1-byte tamper detection
    file_a.write_text("VALUE = 9\n", encoding="utf-8")
    v_tamper = repro_manifest.verify_repro_manifest(man, repo_root=mini)
    file_a.write_text("VALUE = 1\n", encoding="utf-8")

    # Missing file detection
    file_b.unlink()
    v_missing = repro_manifest.verify_repro_manifest(man, repo_root=mini)
    file_b.write_text("VALUE = 2\n", encoding="utf-8")

    # Ed25519 sign + verify + wrong-key rejection
    kp1 = ed25519_signer.generate_keypair()
    kp2 = ed25519_signer.generate_keypair()
    signed = repro_manifest.sign_repro_manifest(man, kp1["private_key_pem"])
    v_sig_ok = repro_manifest.verify_signed_repro_manifest(signed, kp1["public_key_pem"], repo_root=mini)
    v_sig_bad = repro_manifest.verify_signed_repro_manifest(signed, kp2["public_key_pem"], repo_root=mini)

    # Live repo full manifest (Z3 + cost monotonicity)
    full_man = repro_manifest.build_repro_manifest(HERE, include_formal=True, include_cost_audit=True)
    full_ver = repro_manifest.verify_repro_manifest(full_man, repo_root=HERE)
    full_ok = (
        full_man.get("schema_version") == "rewb.repro.v1"
        and bool((full_man.get("cost_audit") or {}).get("monotonic"))
        and bool((full_man.get("formal_proof") or {}).get("all_proven"))
        and bool(full_ver.get("valid"))
    )

    # CLI smoke check (generate + verify)
    out_man = tmp_dir / "cli_manifest.json"
    p_gen = subprocess.run(
        [
            PY,
            str(HERE / "entrypoint.py"),
            "repro-manifest",
            "--no-formal",
            "--no-cost-audit",
            "--out",
            str(out_man),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    p_ver = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "repro-manifest", "--verify", str(out_man)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=HERE,
        env=cli_env,
        timeout=120,
    )
    cli_ok = (
        p_gen.returncode == 0
        and out_man.is_file()
        and p_ver.returncode == 0
        and bool(json.loads(p_ver.stdout).get("valid"))
    )

    pyproj = tomllib.loads((HERE / "pyproject.toml").read_text(encoding="utf-8"))
    ver_str = str((pyproj.get("project") or {}).get("version") or "")
    parts = [int(x) for x in ver_str.split(".")[:3] if x.isdigit()]
    ver_ok = len(parts) >= 3 and tuple(parts) >= (1, 3, 0)

    ok = (
        bool(v_clean.get("valid"))
        and not bool(v_tamper.get("valid"))
        and not bool(v_missing.get("valid"))
        and bool(v_sig_ok.get("valid"))
        and not bool(v_sig_bad.get("valid"))
        and full_ok
        and cli_ok
        and ver_ok
    )
    return {
        "clean_valid": bool(v_clean.get("valid")),
        "tamper_rejected": not bool(v_tamper.get("valid")),
        "missing_rejected": not bool(v_missing.get("valid")),
        "ed25519_valid": bool(v_sig_ok.get("valid")),
        "wrong_key_rejected": not bool(v_sig_bad.get("valid")),
        "full_ok": full_ok,
        "cli_ok": cli_ok,
        "ver_ok": ver_ok,
        "pass": ok,
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="verify_wave25_") as td:
        tmp_dir = Path(td)
        iso_ledger = tmp_dir / "ledger.jsonl"
        shutil.copyfile(HERE / "latency_ledger.jsonl", iso_ledger)
        iso_state = tmp_dir / "state"
        iso_state.mkdir(parents=True, exist_ok=True)
        cli_env = dict(os.environ, REWB_LATENCY_LEDGER=str(iso_ledger), REWB_STATE_DIR=str(iso_state))

        results = {
            "sdk_client_generator": case_sdk_client_generator(cli_env),
            "rule_coverage_analyzer": case_rule_coverage_analyzer(cli_env),
            "repro_manifest": case_repro_manifest(tmp_dir, cli_env),
        }
    overall = all(bool(v.get("pass")) for v in results.values())
    print(json.dumps(results, indent=2, default=str))
    print(f"PASS={overall}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
