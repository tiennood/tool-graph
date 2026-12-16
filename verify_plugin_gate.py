"""verify_plugin_gate.py -- the two locks the auto-generated plugin bypassed.

1. WRITE JAIL: a generator may only put files under plugins/auto/, atomically,
   and never on a core module. It previously rewrote config.py / typed_graph.py
   while they were being imported, which produced a torn read and lost whole
   config sections.
2. AUTHORITY GATE: a generated plugin must declare an authority that is not
   "format". Without it, selfcheck_scan produced FindingsDoc@artifact and won
   every verdict plan, turning the WePlay APK and a UPX-packed PE into "allow".

    python verify_plugin_gate.py
"""
import json
import sys
import tempfile
from pathlib import Path

import consumers  # noqa: F401 -- registers evaluate_verdict
import plugin_loader
import tools_re
from models import FindingsDoc
from typed_graph import REG

HERE = Path(__file__).resolve().parent
CORE = ("config.py", "typed_graph.py", "router.py", "verdict.py", "rewb_config.toml")

PLUGIN_OK = """
[tool]
name = "{name}"
command = [{py}, "-c", "import json;print(json.dumps({{'findings':[{{'rule':'x.demo','severity':'low','message':'ok'}}]}}))", "{{input}}"]
probe = ["-c", "print(1)"]
cost = 0.3
p90 = 1.0
out_py = "FindingsDoc"
out_domain = "{out_domain}"
{extra}
"""


def _write_plugin(directory: Path, name: str, extra: str,
                  out_domain: str = "findings:probe") -> Path:
    target = directory / f"{name}.toml"
    target.write_text(
        PLUGIN_OK.format(name=name, py=json.dumps(sys.executable), extra=extra, out_domain=out_domain),
        encoding="utf-8",
    )
    return target


def main() -> None:
    checks: dict[str, object] = {}
    core_before = {name: (HERE / name).stat().st_mtime_ns for name in CORE
                   if (HERE / name).exists()}

    with tempfile.TemporaryDirectory() as tmp:
        auto = Path(tmp) / "auto"
        auto.mkdir()
        original = plugin_loader.AUTO_DIR, plugin_loader.PLUGIN_DIR
        plugin_loader.AUTO_DIR = auto
        plugin_loader.PLUGIN_DIR = Path(tmp)
        try:
            # --- write jail -------------------------------------------------
            refusals = []
            for target in (HERE / "config.py", auto / ".." / ".." / "rewb_config.toml",
                           auto / "payload.exe"):
                try:
                    plugin_loader.write_gate(target)
                    refusals.append(f"ALLOWED {target}")
                except PermissionError:
                    pass
            checks["core_writes_refused"] = not refusals
            checks["refusal_detail"] = refusals

            written = plugin_loader.install_plugin("generated_ok", "[tool]\nname = 'x'\n")
            checks["auto_install_lands_in_auto"] = written.parent == auto.resolve()
            checks["atomic_no_tmp_left"] = not list(auto.glob("*.tmp"))

            # --- authority gate ---------------------------------------------
            no_auth = plugin_loader.load_toml(_write_plugin(auto, "no_auth", ""))
            checks["missing_authority_rejected"] = no_auth["status"].startswith("rejected")

            fake_format = plugin_loader.load_toml(
                _write_plugin(auto, "claims_format", 'authority = "format"'))
            checks["format_authority_rejected"] = fake_format["status"].startswith("rejected")

            # The loader also refuses a FindingsDoc that does not name its lane:
            # an unlabelled findings document is one more way to reach the
            # verdict with evidence nobody classified.
            no_lane = plugin_loader.load_toml(
                _write_plugin(auto, "no_lane", 'authority = "auto_plugin"',
                              out_domain="artifact"))
            checks["findings_needs_lane"] = no_lane["status"].startswith("rejected")

            stamped = plugin_loader.load_toml(
                _write_plugin(auto, "declares_plugin", 'authority = "auto_plugin"'))
            checks["valid_plugin_loads"] = stamped["status"] == "loaded"
            checks["valid_plugin_status"] = stamped["status"]
            if "declares_plugin" in REG.nodes:
                doc = REG.nodes["declares_plugin"].fn(str(HERE / "config.py"))
                checks["authority_stamped"] = doc.authority == "auto_plugin"
                # The whole point: such a document cannot ground a verdict.
                try:
                    consumers.evaluate_verdict(doc, None)
                    checks["verdict_refuses_plugin_findings"] = False
                except RuntimeError:
                    checks["verdict_refuses_plugin_findings"] = True
                REG.nodes.pop("declares_plugin", None)
                tools_re.TOOL_COST.pop("declares_plugin", None)
                tools_re.TOOL_P90.pop("declares_plugin", None)
            else:
                checks["authority_stamped"] = False
                checks["verdict_refuses_plugin_findings"] = False

            # A hand-written plugin may still be a real analyser.
            checks["core_analysis_still_allowed"] = getattr(
                FindingsDoc(findings=[]), "authority", "format") == "format"
        finally:
            plugin_loader.AUTO_DIR, plugin_loader.PLUGIN_DIR = original

    core_after = {name: (HERE / name).stat().st_mtime_ns for name in CORE
                  if (HERE / name).exists()}
    checks["core_files_untouched"] = core_before == core_after

    # The reflexion log is the durable half of the gate: a rejection that is not
    # recorded teaches the loop nothing.
    log = plugin_loader.LESSONS
    checks["lesson_recorded"] = log.is_file() and "missing authority" in log.read_text(
        encoding="utf-8")

    print(json.dumps(checks, indent=2, ensure_ascii=False))
    informational = {"refusal_detail", "valid_plugin_status"}
    print(f"\nPASS={all(v for k, v in checks.items() if k not in informational)}")


if __name__ == "__main__":
    main()
