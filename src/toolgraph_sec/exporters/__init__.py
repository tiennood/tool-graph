"""Lazy PEP 562 facade for toolgraph_sec.exporters."""

from __future__ import annotations

import importlib
from types import ModuleType

__all__: tuple[str, ...] = (
    "enforcement_adapters",
    "ed25519_signer",
    "sarif_stix_exporter",
    "cyclonedx_exporter",
    "spdx3_sbom_exporter",
    "stix2_exporter",
    "csaf_vex_exporter",
    "ocsf_event_exporter",
    "otel_trace_exporter",
    "metrics_exporter",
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
