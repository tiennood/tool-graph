"""toolgraph_sec -- PEP 562 lazy public API for Tool-Graph."""

from __future__ import annotations

import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import os
import sys
from pathlib import Path
from typing import Any

_COMPAT_SUBPACKAGES: tuple[str, ...] = (
    "core",
    "primitives",
    "analyzers",
    "fusion",
    "exporters",
    "routing",
    "servers",
    "tools",
)


def _build_flat_compat_map() -> dict[str, str]:
    pkg_dir = Path(__file__).resolve().parent
    mapping: dict[str, str] = {}
    for sub in _COMPAT_SUBPACKAGES:
        sub_dir = pkg_dir / sub
        if not sub_dir.is_dir():
            continue
        with os.scandir(sub_dir) as entries:
            for entry in entries:
                name = entry.name
                if name.endswith(".py") and name != "__init__.py" and entry.is_file():
                    stem = name[:-3]
                    mapping.setdefault(stem, f"toolgraph_sec.{sub}.{stem}")
    return mapping


class _FlatCompatLoader(importlib.abc.Loader):
    def __init__(self, alias: str, target: str) -> None:
        self._alias = alias
        self._target = target

    def create_module(self, spec: importlib.machinery.ModuleSpec) -> Any:
        return None

    def exec_module(self, module: Any) -> None:
        canonical = importlib.import_module(self._target)
        sys.modules[self._alias] = canonical

    def get_code(self, fullname: str) -> Any:
        spec = importlib.util.find_spec(self._target)
        if spec is None or spec.loader is None or not hasattr(spec.loader, "get_code"):
            return None
        return spec.loader.get_code(self._target)


class _FlatCompatFinder(importlib.abc.MetaPathFinder):
    def __init__(self, mapping: dict[str, str]) -> None:
        self._mapping = mapping

    def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> importlib.machinery.ModuleSpec | None:
        if "." in fullname:
            return None
        canonical = self._mapping.get(fullname)
        if canonical is None:
            return None
        return importlib.machinery.ModuleSpec(fullname, _FlatCompatLoader(fullname, canonical))


def _install_flat_compat() -> None:
    if any(type(f).__name__ == "_FlatCompatFinder" for f in sys.meta_path):
        return
    sys.meta_path.append(_FlatCompatFinder(_build_flat_compat_map()))


_install_flat_compat()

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
