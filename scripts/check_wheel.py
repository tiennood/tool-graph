"""Compare the built wheel to the checkout, or smoke-test an isolated install/build."""
import contextlib
import json
import os
import subprocess
import sys
import sysconfig
import tempfile
import tomllib
from email.parser import BytesParser
from importlib.metadata import distribution
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
ASSETS = (
    "latency_ledger.jsonl",
    "rewb_config.toml",
    "tool_manifest.json",
    "rules/declarative_formats.toml",
    "rules/yara/baseline.yar",
    "plugins/magika_classify.toml",
    "integrations/squid-icap.conf",
)


def clean_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k != "PYTHONPATH" and not k.startswith("REWB_")}


def check_installed(expected: str, build_lib: Path | None = None) -> None:
    if build_lib is None:
        lib = Path(sysconfig.get_path("purelib")).resolve()
        cli = [Path(sysconfig.get_path("scripts")) / ("tool-graph.exe" if os.name == "nt" else "tool-graph")]
    else:
        lib = build_lib.resolve()
        sys.path.insert(0, str(lib))  # -I excludes the working directory and PYTHONPATH.
        cli = [sys.executable, str(lib / "entrypoint.py")]

    dist = distribution("toolgraph-sec")
    if lib == ROOT or dist.locate_file("").resolve() != lib or dist.version != expected:
        raise SystemExit("Wrong toolgraph-sec distribution location or version")
    for name in (*ASSETS, "pricing_contract.py", "entrypoint.py", "benchmark_gate.py", "toolgraph_sec/servers/mcp_server_stdio.py", "toolgraph_sec_compat.pth"):
        if not (lib / name).is_file() or not (lib / name).resolve().is_relative_to(lib):
            raise SystemExit(f"Missing or non-local installation member: {name}")

    import toolgraph_sec  # noqa: I001 -- registers flat-import compat loader before flat imports
    import cost_model
    import planner_runtime
    import pricing_contract
    from toolgraph_sec.core import latency_ledger
    from toolgraph_sec.exporters import openapi_spec

    for module in (toolgraph_sec, pricing_contract, cost_model, planner_runtime, latency_ledger, openapi_spec):
        if not Path(module.__file__).resolve().is_relative_to(lib):
            raise SystemExit(f"Non-local import: {module.__name__}")
    if latency_ledger.resolve_ledger_path().resolve() != lib / "latency_ledger.jsonl":
        raise SystemExit("Pricing did not use the bundled ledger")
    nodes = planner_runtime.REG.nodes
    audit = cost_model.audit()
    unpriced = sorted(set(nodes).intersection(audit["unpriceable"]))
    priced = len(nodes) - len(unpriced)
    unexpected = pricing_contract.unexpected_unpriceable(unpriced, nodes)
    print(f"priced={priced} registered={len(nodes)} unpriced={unpriced} inversions={audit['inversions']}")
    if not priced or unexpected or audit["inversions"]:
        raise SystemExit("Installed wheel pricing audit failed")

    def run(*args: str, stdin: str = "", code: int = 0) -> subprocess.CompletedProcess:
        result = subprocess.run([*cli, *args], input=stdin, capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=60)
        if result.returncode != code or (code == 0 and result.stderr.strip()) or "Traceback" in result.stdout + result.stderr:
            raise SystemExit(f"Unexpected exit or diagnostics from {' '.join(args)} (exit {result.returncode})")
        return result

    if toolgraph_sec.__version__ != expected or openapi_spec.build_openapi_spec()["info"]["version"] != expected:
        raise SystemExit(f"Expected {expected} in the API and OpenAPI info")
    if run("--version").stdout.strip() != f"tool-graph {expected}":
        raise SystemExit(f"Expected CLI version {expected}")
    help_text = run("--help").stdout
    if "usage: tool-graph <command>" not in help_text or "auto-deep" not in help_text or "doctor" not in help_text:
        raise SystemExit("Unexpected CLI help")
    report = json.loads(run("doctor", "--json").stdout)
    if report["ok"] is not True or report["layout"] != "wheel" or report["version"] != expected:
        raise SystemExit("Unexpected installed doctor status, layout or version")
    for name in ("python", "pydantic", "pydantic-settings", *(Path(asset).name for asset in ASSETS)):
        if report["checks"][name]["ok"] is not True:
            raise SystemExit(f"Installed doctor check failed: {name}")
    for cmd in ("mcp-stdio", "--mcp"):
        response = run(cmd, stdin='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
        try:
            reply = json.loads(response.stdout)
            if reply["id"] != 1 or reply["result"]["serverInfo"]["version"] != expected:
                raise SystemExit(f"Expected {cmd} initialize version {expected}")
        except (ValueError, KeyError, TypeError):
            raise SystemExit(f"Invalid {cmd} initialize response") from None
    if "source checkout" not in run("bench-gate", "--help").stdout:
        raise SystemExit("bench-gate help must explain the source checkout requirement")
    if "source checkout" not in run("bench-gate", code=2).stderr:
        raise SystemExit("Missing bench-gate source checkout diagnostic")
    print(f"version={expected} API, CLI, doctor, OpenAPI, MCP and bench-gate checks passed")


def check(dist: Path, project: dict) -> None:
    wheels = list(dist.glob("*.whl"))
    if len(wheels) != 1:
        raise SystemExit(f"Expected one wheel, found {len(wheels)}")
    with ZipFile(wheels[0]) as wheel:
        names = set(wheel.namelist())
        (metadata,) = (p for p in names if p.endswith(".dist-info/METADATA"))
        info = BytesParser().parsebytes(wheel.read(metadata), headersonly=True)
        if (info["Name"], info["Version"]) != (project["name"], project["version"]):
            raise SystemExit("Wheel name/version differs from pyproject.toml")
        required = set(ASSETS) | {"entrypoint.py"}
        for pattern in ("plugins/*.toml", "rules/yara/*.yar", "integrations/*"):
            required.update(p.relative_to(ROOT).as_posix() for p in ROOT.glob(pattern) if p.is_file())
        files = {name: ROOT / name for name in sorted(required)}
        files["toolgraph_sec/py.typed"] = ROOT / "src/toolgraph_sec/py.typed"
        # Include root-only runtime modules and canonical package modules.
        for module in ("benchmark_gate", "community_health_audit", "corpus_diff_report", "generate_arch_map",
                       "ledger_recalibrator", "mcp_installer", "pricing_contract", "repro_manifest",
                       "rule_coverage_analyzer", "vendor_bootstrap"):
            files[f"{module}.py"] = ROOT / f"{module}.py"
        if "toolgraph_sec_compat.pth" not in names:
            raise SystemExit("Missing wheel member: toolgraph_sec_compat.pth")
        for path in sorted((ROOT / "src/toolgraph_sec").rglob("*.py")):
            files[path.relative_to(ROOT / "src").as_posix()] = path
            if path.name != "__init__.py" and (ROOT / path.name).is_file():
                files[path.name] = ROOT / path.name
        for name, path in files.items():
            if name not in names:
                raise SystemExit(f"Missing wheel member: {name}")
            # A Windows checkout may have CRLF where the release builder used LF.
            if wheel.read(name).replace(b"\r\n", b"\n") != path.read_bytes().replace(b"\r\n", b"\n"):
                raise SystemExit(f"Out-of-sync wheel member: {name}")
    print(f"{wheels[0].name}: metadata, package modules and runtime assets match checkout")


if __name__ == "__main__":
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    if sys.argv[1:] == ["--installed"] or (len(sys.argv) == 3 and sys.argv[1] == "--build-lib"):
        lib = Path(sys.argv[2]).resolve() if len(sys.argv) == 3 else None
        with tempfile.TemporaryDirectory() as tmp:
            env = clean_env()
            os.environ.clear()
            os.environ.update(env, REWB_STATE_DIR=str(Path(tmp) / "state"))
            with contextlib.chdir(tmp):
                check_installed(project["version"], lib)
    elif len(sys.argv) == 2:
        check(Path(sys.argv[1]), project)
    else:
        raise SystemExit("Usage: check_wheel.py DIST_DIR | --installed | --build-lib DIR")
