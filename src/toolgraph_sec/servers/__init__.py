"""Lazy PEP 562 facade for toolgraph_sec.servers."""

from __future__ import annotations

import importlib
from types import ModuleType

__all__: tuple[str, ...] = (
    "entrypoint",
    "warm_daemon",
    "granian_server",
    "mcp_server_stdio",
    "watch_daemon",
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
