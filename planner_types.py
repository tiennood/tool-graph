"""planner_types.py -- Leaf shared types for planner modules (breaks planner_runtime cycle)."""
from __future__ import annotations

from dataclasses import dataclass

from typed_graph import PortSpec


@dataclass(frozen=True)
class Sym:
    key: str
    port: PortSpec


Step = tuple[str, tuple[str, ...], str]  # tool, input keys, output key


class ToolFailure(RuntimeError):
    def __init__(self, tool: str, kind: str, detail: str) -> None:
        super().__init__(f"{tool} {kind}: {detail}")
        self.tool = tool
        self.kind = kind
        self.detail = detail
