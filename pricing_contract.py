"""Shared verification rules; importing this module never loads the planner."""

from collections.abc import Collection, Iterable
from types import ModuleType


def unexpected_unpriceable(unpriceable: Iterable[str], registered: Iterable[str]) -> list[str]:
    """Only binwalk_extract may be registered without a cold ledger sample."""
    return sorted(set(unpriceable).intersection(registered) - {"binwalk_extract"})


def unexpected_router_issues(issues: Iterable[str], registered: Collection[str], tools: ModuleType) -> list[str]:
    """Exclude only missing outputs whose optional CLI and producer are both absent."""
    allowed = set()
    if tools.DIE_EXE is None and "die_scan" not in registered:
        allowed.add("packing: py type PackingDoc is not produced by any node (py axis)")
    if tools.GHIDRA_HEADLESS is None and "ghidra_functions" not in registered:
        allowed.add("functions: py type FunctionsDoc is not produced by any node (py axis)")
    return [issue for issue in issues if issue not in allowed]
