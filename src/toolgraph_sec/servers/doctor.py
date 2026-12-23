"""Offline installation checks. Never load analyzers or invoke external tools."""
import json
import re
import sys
from importlib import metadata
from pathlib import Path

from .. import __version__

_ASSETS = (
    "latency_ledger.jsonl", "rewb_config.toml", "tool_manifest.json",
    "rules/declarative_formats.toml", "rules/yara/baseline.yar",
    "plugins/magika_classify.toml", "integrations/squid-icap.conf",
)
_USAGE = "usage: tool-graph doctor [--json]"


def _public_version(value: str | None) -> str:
    # Never echo arbitrary distribution metadata or local build labels.
    public = (value or "").partition("+")[0]
    return public if re.fullmatch(r"[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc|\.post|\.dev)[0-9]+)*", public) else "unknown"


def _compatible(version: str, minimum: int) -> bool:
    try:
        from packaging.specifiers import SpecifierSet
    except ImportError:
        # Base wheels do not require packaging. Only accept stable 2.x releases here.
        match = re.fullmatch(r"2\.(\d+)(?:\.\d+)*", version)
        return bool(match and int(match[1]) >= minimum)
    return version != "unknown" and SpecifierSet(f">=2.{minimum},<3.0").contains(version, prereleases=False)


def diagnose() -> dict:
    # Resolve beside the imported code, not cwd, environment overrides or another editable install.
    lib = Path(__file__).resolve().parents[2]
    source = lib.name == "src" and (lib.parent / "pyproject.toml").is_file()
    root = lib.parent if source else lib
    checks = {}

    def check(name: str, ok: bool, remedy: str, **details: str) -> None:
        checks[name] = {"ok": ok, **details}
        if not ok:
            checks[name]["remedy"] = remedy

    version = _public_version(__version__)
    restore = "Restore the source checkout." if source else "Reinstall the toolgraph-sec wheel."
    check("toolgraph-sec", version != "unknown", restore, version=version)
    check("python", sys.version_info >= (3, 11), "Use Python 3.11 or newer.",
          version=".".join(map(str, sys.version_info[:3])), required=">=3.11")
    for name, minimum in (("pydantic", 6), ("pydantic-settings", 0)):
        required = f">=2.{minimum},<3.0"
        try:
            installed = _public_version(metadata.version(name))
            ok = _compatible(installed, minimum)
        except metadata.PackageNotFoundError:
            installed, ok = "missing", False
        except (OSError, ValueError):
            installed, ok = "unknown", False
        check(name, ok, f'Run python -m pip install "{name}{required}" in this environment.',
              version=installed, required=required)
    for member in _ASSETS:
        path = root / member
        try:
            ok = path.is_file() and path.resolve().is_relative_to(root) and path.stat().st_size > 0
        except (OSError, RuntimeError):
            ok = False
        check(path.name, ok, restore)
    return {"ok": all(item["ok"] for item in checks.values()), "version": version,
            "layout": "source" if source else "wheel", "checks": checks}


def main(args: list[str]) -> int:
    if args in (["--help"], ["-h"]):
        print(_USAGE, "Check Python, required dependencies and bundled assets offline. Exit 0: OK, 1: failed.", sep="\n")
        return 0
    if args and args != ["--json"]:
        print(_USAGE, file=sys.stderr)
        return 64
    report = diagnose()
    if args:
        print(json.dumps(report))
    else:
        print(f"tool-graph {report['version']} ({report['layout']})")
        for name, item in report["checks"].items():
            detail = f" {item['version']}" if "version" in item else ""
            if "required" in item:
                detail += f" (requires {item['required']})"
            if not item["ok"]:
                detail += f"  {item['remedy']}"
            print(f"{'OK' if item['ok'] else 'FAIL'} {name}{detail}")
    return 0 if report["ok"] else 1
