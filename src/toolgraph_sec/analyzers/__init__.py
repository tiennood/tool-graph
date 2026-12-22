"""Lazy PEP 562 facade for toolgraph_sec.analyzers."""

from __future__ import annotations

import importlib
from types import ModuleType

__all__: tuple[str, ...] = (
    "document_payload_deep_extractor",
    "iac_cicd_supplychain_analyzer",
    "ml_model_supplychain_analyzer",
    "supply_chain_trivy_syft",
    "opengrep_ast_scanner",
    "smart_contract_evm_analyzer",
    "email_phishing_forensics",
    "workspace_sept_deep_scanner",
    "osv_grype_vuln_adapter",
    "floss_qpdf_adapter",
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
