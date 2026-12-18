"""Lazy PEP 562 facade for toolgraph_sec.core."""

from __future__ import annotations

import importlib
from types import ModuleType

__all__: tuple[str, ...] = (
    "typed_graph",
    "models",
    "planner_runtime",
    "cost_model",
    "router",
    "verdict",
    "config",
    "universal_artifact_router",
    "scan_driver",
    "planner_types",
)

_MODULES: frozenset[str] = frozenset(__all__)


def __getattr__(name: str) -> ModuleType:
    if name in _MODULES:
        mod = importlib.import_module(name)
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
