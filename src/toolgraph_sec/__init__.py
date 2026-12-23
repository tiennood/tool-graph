"""toolgraph_sec -- PEP 562 lazy public API for Tool-Graph."""

from __future__ import annotations

import importlib
from typing import Any

__all__: tuple[str, ...] = (
    "__version__",
    "scan",
    "analyze",
    "plan",
    "REG",
    "Finding",
    "FindingsDoc",
    "Verdict",
    "VerdictDoc",
    "core",
    "primitives",
    "analyzers",
    "fusion",
    "exporters",
    "servers",
)

_SUBPACKAGES: frozenset[str] = frozenset(
    {
        "core",
        "primitives",
        "analyzers",
        "fusion",
        "exporters",
        "servers",
    }
)

_SYMBOL_MAP: dict[str, tuple[str, str]] = {
    "scan": ("universal_artifact_router", "auto_deep_scan"),
    "plan": ("planner_runtime", "plan"),
    "REG": ("typed_graph", "REG"),
    "Finding": ("models", "Finding"),
    "FindingsDoc": ("models", "FindingsDoc"),
    "Verdict": ("verdict", "VerdictDoc"),
    "VerdictDoc": ("verdict", "VerdictDoc"),
}


def __getattr__(name: str) -> Any:
    if name == "__version__":
        from pathlib import Path

        src = Path(__file__).resolve().parents[1]
        project = src.parent / "pyproject.toml"
        if src.name == "src" and project.is_file():
            import tomllib

            value = tomllib.loads(project.read_text(encoding="utf-8"))["project"]["version"]
        else:
            from importlib import metadata

            try:
                value = metadata.version("toolgraph-sec")
            except metadata.PackageNotFoundError:
                value = "unknown"  # build_py output alone has no distribution metadata
        globals()[name] = value
        return value

    if name == "analyze":
        try:
            mod = importlib.import_module("scan_driver")
            value = mod.analyze
        except ModuleNotFoundError:
            mod = importlib.import_module("entrypoint")
            value = mod.analyze
        globals()[name] = value
        return value

    if name in _SYMBOL_MAP:
        mod_name, attr_name = _SYMBOL_MAP[name]
        mod = importlib.import_module(mod_name)
        value = getattr(mod, attr_name)
        globals()[name] = value
        return value

    if name in _SUBPACKAGES:
        subpkg = importlib.import_module(f"{__name__}.{name}")
        globals()[name] = subpkg
        return subpkg

    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
