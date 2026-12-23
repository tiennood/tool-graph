"""verify_wave62.py -- Wave 62 v5.7.0 (AI/ML Model Supply-Chain Surface, Explorer v8 12 Tabs, 62/62 Z3 & 88/88 Suite) lock.

Locks every Wave 62 v5.7.0 invariant (offline, zero network I/O, zero `pickle` import, zero PII, zero local paths):
  1. `ml_model_supplychain_analyzer.py --self-check`, `entrypoint.py ml-scan --self-check`,
     `plugin_loader.CORE_NAMES` registration, and AST verification that `pickle` is never imported.
  2. `universal_artifact_router.auto_deep_scan()` routing synthetic `.pkl` -> `route_family == "ml_model"`
     and firing `killchain.ml.pickle_deserialization_rce`.
  3. `live_explorer_ui.py --self-check` (`UI_VERSION >= "v8"`, `len(TAB_IDS) >= 12`,
     `"iac_ml_supplychain"` tab, zero `innerHTML`/`outerHTML`/`document.write`).
  4. `convergent_apk_fusion.py` (`killchain.ml.pickle_deserialization_rce` +
     `killchain.ml.model_template_or_path_escape`) + Z3 `62/62` `convergence_formal_verifier` +
     `pyproject.toml >= 5.7.0`.

    python verify_wave62.py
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
import convergence_formal_verifier
import convergent_apk_fusion
import live_explorer_ui
import plugin_loader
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


def _imports_pickle(py_path: Path) -> bool:
    tree = ast.parse(py_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "pickle" or alias.name.startswith("pickle."):
                    return True
        elif isinstance(node, ast.ImportFrom) and node.module and (
            node.module == "pickle" or node.module.startswith("pickle.")
        ):
            return True
    return False


def case_ml_cli_and_router(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    ml_mod = _run_cmd([PY, str(HERE / "ml_model_supplychain_analyzer.py"), "--self-check"], cli_env).returncode == 0
    ml_cli = _run_cmd([PY, str(HERE / "entrypoint.py"), "ml-scan", "--self-check"], cli_env).returncode == 0
    core_ok = "ml_model_supplychain_analyzer.py" in set(plugin_loader.CORE_NAMES)
    no_pickle_import = not _imports_pickle(HERE / "src/toolgraph_sec/analyzers/ml_model_supplychain_analyzer.py")

    # Raw protocol-2 pickle opcode bytes calling os.system("id") -- never imports or executes pickle
    syn_pkl = tmp_dir / "payload.pkl"
    syn_pkl.write_bytes(b"\x80\x02cos\nsystem\nq\x00X\x02\x00\x00\x00idq\x01\x85q\x02Rq\x03.")
    r_pkl = universal_artifact_router.auto_deep_scan(str(syn_pkl), live_network=False)
    pkl_items = (r_pkl.get("findings") or {}).get("items") or []
    pkl_rules = {str(f.get("rule") or "") for f in pkl_items if isinstance(f, dict)}

    syn_gguf = tmp_dir / "chat.gguf"
    syn_gguf.write_bytes(b"GGUF\x03\x00\x00\x00" + b"tokenizer.chat_template {{ ''.__class__.__mro__[1].__subclasses__() }}")
    r_gguf = universal_artifact_router.auto_deep_scan(str(syn_gguf), live_network=False)

    syn_onnx = tmp_dir / "ext.onnx"
    syn_onnx.write_bytes(b"\x08\x07\x12\x04onnx external_data location ../../../etc/passwd")
    r_onnx = universal_artifact_router.auto_deep_scan(str(syn_onnx), live_network=False)

    syn_st = tmp_dir / "bad.safetensors"
    syn_st.write_bytes(b"\xff\xff\xff\x7f\x00\x00\x00\x00{not-json")
    r_st = universal_artifact_router.auto_deep_scan(str(syn_st), live_network=False)

    route_ok = (
        r_pkl.get("route_family") == "ml_model"
        and "killchain.ml.pickle_deserialization_rce" in pkl_rules
        and r_gguf.get("route_family") == "ml_model"
        and r_onnx.get("route_family") == "ml_model"
        and r_st.get("route_family") == "ml_model"
    )
    return {
        "ml_mod": ml_mod,
        "ml_cli": ml_cli,
        "core_ok": core_ok,
        "no_pickle_import": no_pickle_import,
        "route_ok": route_ok,
        "pass": ml_mod and ml_cli and core_ok and no_pickle_import and route_ok,
    }


def case_explorer_v8(cli_env: dict[str, str]) -> dict:
    ui_sc = _run_cmd([PY, str(HERE / "live_explorer_ui.py"), "--self-check"], cli_env).returncode == 0
    html_v8 = live_explorer_ui.render_explorer_html()
    ui_ok = (
        ui_sc
        and live_explorer_ui.UI_VERSION >= "v8"
        and len(live_explorer_ui.TAB_IDS) >= 12
        and "iac_ml_supplychain" in live_explorer_ui.TAB_IDS
        and "innerHTML" not in html_v8
        and "outerHTML" not in html_v8
        and "document.write" not in html_v8
        and "/iac-scan" in html_v8
    )
    return {
        "ui_version": live_explorer_ui.UI_VERSION,
        "ui_tabs": len(live_explorer_ui.TAB_IDS),
        "ui_ok": ui_ok,
        "pass": ui_ok,
    }


def case_fusion_z3_and_version() -> dict:
    findings = [
        {"rule": "ml.pickle.dangerous_global_exec", "severity": "high", "message": "os.system"},
        {"rule": "ml.pickle.reduce_or_build_gadget", "severity": "high", "message": "REDUCE"},
        {"rule": "ml.gguf.jinja_ssti_template", "severity": "high", "message": "jinja ssti"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    fusion_ok = (
        "killchain.ml.pickle_deserialization_rce" in fired
        and "killchain.ml.model_template_or_path_escape" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 62

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (5, 7, 0)

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave62_"))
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
            "ml_cli_and_router": case_ml_cli_and_router(tmp_dir, cli_env),
            "explorer_v8": case_explorer_v8(cli_env),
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
