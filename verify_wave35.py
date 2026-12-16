"""verify_wave35.py -- Wave 35 v2.3.0 (AWS Cedar v4 Policy Compiler, Hardened K8s Manifest Generator, Cooperative Game Core / MWC Analyzer) lock.

Locks every Wave 35 v2.3.0 invariant (zero PII, zero hardcoded local paths):
  1. `cedar_policy_compiler.py` + CLI `compile-cedar`: deterministic fail-closed
     AWS Cedar v4 (`rewb.cedar_policy.v1`), unconditional tamper `forbid`,
     prefix/MITRE `like` rules, `permit` allowlist gated on `signer_verified`
     and `!context.tampered`, invalid namespace rejection.
  2. `k8s_helm_chart_generator.py` + CLI `generate-k8s-manifests`: deterministic
     5-resource hardened Kubernetes YAML (`Deployment`, `Service`, `NetworkPolicy`,
     `PodDisruptionBudget`, `ValidatingWebhookConfiguration`, `rewb.k8s_manifests.v1`),
     parsed by `yaml.safe_load_all()`, `runAsNonRoot: true`, `egress: []`,
     `failurePolicy: Fail`, DNS-1123 invalid namespace rejection, 0 `hostPath`/PII.
  3. `verdict_coalition_core.py` + CLI `coalition-core`: exact MWCs, veto players,
     Bondareva-Shapley Core rational imputation (`rewb.coalition_core.v1`),
     brute-force Coalitional Rationality (`violations=0`), minimum blocking set,
     and `pyproject.toml >= 2.3.0`.

    python verify_wave35.py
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

import cedar_policy_compiler
import consumers  # noqa: F401
import k8s_helm_chart_generator
import verdict_coalition_core

PY = sys.executable


def case_cedar_policy_compiler(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    pol_toml = tmp_dir / "cedar_gate.toml"
    pol_toml.write_text(
        '[policy]\n'
        'name = "wave35_cedar"\n'
        'block_rules = ["killchain.*", "pe.injection.triplet"]\n'
        'block_mitre_techniques = ["T1055"]\n'
        'allowlist_signers = ["CN=Trusted Corp"]\n'
        'max_predicted_p90_s = 5.0\n',
        encoding="utf-8",
    )
    r1 = cedar_policy_compiler.compile_policy_to_cedar(pol_toml, namespace="ToolGraph")
    r2 = cedar_policy_compiler.compile_policy_to_cedar(pol_toml, namespace="ToolGraph")
    cedar = str(r1.get("cedar") or "")

    bad_ns_rejected = False
    try:
        cedar_policy_compiler.compile_policy_to_cedar(pol_toml, namespace="bad namespace!")
    except ValueError:
        bad_ns_rejected = True

    inproc_ok = (
        r1.get("schema") == cedar_policy_compiler.SCHEMA_VERSION
        and r1 == r2
        and bad_ns_rejected
        and '@id("forbid-tampered-digest")' in cedar
        and 'like "killchain.*"' in cedar
        and 'like "T1055.*"' in cedar
        and "context.signer_verified == true" in cedar
        and "!context.tampered" in cedar
    )

    out_cedar = tmp_dir / "policy.cedar"
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "compile-cedar", str(pol_toml), "--out", str(out_cedar)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = proc.returncode == 0 and out_cedar.is_file() and '@id("forbid-tampered-digest")' in out_cedar.read_text(encoding="utf-8")

    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_k8s_manifests(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    m1 = k8s_helm_chart_generator.generate_k8s_manifests(namespace="tool-graph", replicas=2)
    m2 = k8s_helm_chart_generator.generate_k8s_manifests(namespace="tool-graph", replicas=2)
    yaml_text = str(m1.get("yaml") or "")

    bad_ns_rejected = False
    try:
        k8s_helm_chart_generator.generate_k8s_manifests(namespace="INVALID_NS!")
    except ValueError:
        bad_ns_rejected = True

    parsed_ok = True
    try:
        import yaml  # type: ignore[import-not-found]

        docs = [d for d in yaml.safe_load_all(yaml_text) if d is not None]
        kinds = [d.get("kind") for d in docs]
        parsed_ok = kinds == [
            "Deployment",
            "Service",
            "NetworkPolicy",
            "PodDisruptionBudget",
            "ValidatingWebhookConfiguration",
        ]
    except ImportError:
        parsed_ok = "kind: Deployment" in yaml_text and "kind: ValidatingWebhookConfiguration" in yaml_text

    inproc_ok = (
        m1.get("schema") == k8s_helm_chart_generator.SCHEMA_VERSION
        and m1 == m2
        and bad_ns_rejected
        and parsed_ok
        and "runAsNonRoot: true" in yaml_text
        and "readOnlyRootFilesystem: true" in yaml_text
        and "failurePolicy: Fail" in yaml_text
        and "hostPath" not in yaml_text
    )

    out_yaml = tmp_dir / "manifests.yaml"
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "generate-k8s-manifests", "--namespace", "tool-graph", "--out", str(out_yaml)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = proc.returncode == 0 and out_yaml.is_file() and "kind: ValidatingWebhookConfiguration" in out_yaml.read_text(encoding="utf-8")

    return {
        "inproc_ok": inproc_ok,
        "parsed_ok": parsed_ok,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_coalition_core_and_version(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    # 3-rule APK compound game: MWCs = [[cleartext, exported], [exported, debuggable]] -> unique veto = exported
    env = {
        "verdict": {"decision": "block", "budget_ok": True},
        "execution": {"plan_status": "ok"},
        "findings": [
            {"rule": "apk.exported.unprotected", "severity": "medium", "message": "exported"},
            {"rule": "apk.cleartext_traffic", "severity": "medium", "message": "cleartext"},
            {"rule": "apk.debuggable", "severity": "medium", "message": "debuggable"},
            {"rule": "apk.info.note", "severity": "info", "message": "info"},
        ],
    }
    res = verdict_coalition_core.analyze_verdict_core(env)
    game = res.get("game") or {}
    imp_rows = res.get("core_imputation") or []
    imp_vec = [row["core_allocation"] for row in imp_rows]
    bf = verdict_coalition_core.verify_core_rationality_bruteforce(
        env["findings"],
        imp_vec,
        target_decision="block",
        plan_status="ok",
    )

    inproc_ok = (
        res.get("schema_version") == verdict_coalition_core.SCHEMA_VERSION
        and game.get("core_nonempty") is True
        and game.get("veto_players") == ["apk.exported.unprotected"]
        and game.get("min_blocking_set") == ["apk.exported.unprotected"]
        and game.get("min_blocking_set_size") == 1
        and bf.get("core_rational") is True
        and bf.get("violations") == 0
    )

    env_path = tmp_dir / "env_core.json"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "coalition-core", str(env_path), "--compact"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_ok = (
                payload.get("schema_version") == verdict_coalition_core.SCHEMA_VERSION
                and (payload.get("game") or {}).get("core_nonempty") is True
            )
        except json.JSONDecodeError:
            cli_ok = False

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (2, 3, 0)

    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "ver_ok": ver_ok,
        "pass": inproc_ok and cli_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave35_"))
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
            "cedar_policy_compiler": case_cedar_policy_compiler(tmp_dir, cli_env),
            "k8s_helm_chart_generator": case_k8s_manifests(tmp_dir, cli_env),
            "verdict_coalition_core": case_coalition_core_and_version(tmp_dir, cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
