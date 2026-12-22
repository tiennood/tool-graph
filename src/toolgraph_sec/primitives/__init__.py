"""Lazy PEP 562 facade for toolgraph_sec.primitives."""

from __future__ import annotations

import importlib
from types import ModuleType

__all__: tuple[str, ...] = (
    "primitive_recursive_unpacker",
    "primitive_declarative_text",
    "primitive_live_resolver",
    "primitive_forensic_binary",
    "fixpoint_decomposer",
)

_MODULES: frozenset[str] = frozenset(__all__)


def __getattr__(name: str) -> ModuleType:
    if name in _MODULES:
        mod = importlib.import_module(f".{name}", __name__)
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
