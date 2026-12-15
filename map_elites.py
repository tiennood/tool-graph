"""map_elites.py -- deterministic search over PLAN SHAPES. No training, no RNG.

The planner answers "cheapest plan for this goal" exactly once. When that answer
is bad (a wrong producer won, the budget blew) the upgrade loop has to start
over. This keeps an elite per behaviour cell instead, so a later request picks
the cell that fits its budget: fastest, fewest steps, most diverse tool mix.

Design choice that matters: there is NO learned ranker and NO random mutation.
The genome space is small and the ordering is a closed-form rule:

  * candidates are enumerated in a fixed order (A* weight pole x depth), so two
    runs produce byte-identical archives;
  * an elite survives only if no other candidate in its cell DOMINATES it on
    (predicted p90, step count). Pareto dominance replaces a weighted score, so
    there is no penalty constant to tune and no data to train on.

Genome = search knobs, not model weights:
    weight     A* weight: 1.0 admissible, greedy_weight() = best-first pole
    max_depth  how many steps a plan may take
    max_nodes  push budget for the search itself (config, not a swept axis:
               a bailed-out search is not a plan shape worth archiving)
    banned     producers the search may not use

Evaluation is `run(..., dry_run=True)`: the plan is computed, no tool runs.

    python map_elites.py --sample X --domain elf --target disasm --time-budget 45
"""
import json
import math
from dataclasses import asdict, dataclass
from pathlib import Path

import config
import planner_runtime as P
from typed_graph import PortSpec

SETTINGS = config.settings()
DEFAULT_ROOT = Path(__file__).with_name("plans") / "elite"

# Enumerated, not sampled. The two poles of weighted A* are the only weights with
# a meaning: 1.0 is admissible (cost-optimal), and `greedy_weight()` is the
# smallest weight that makes the heuristic dominate cost. Intermediate values
# (1.5, 2.0, ...) are an arbitrary sample of a trade-off the Pareto front already
# measures on both axes, so they are gone.
DEPTHS = tuple(range(1, SETTINGS.planner.max_depth + 2))


def greedy_weight() -> float:
    """Smallest w that makes h dominate g in f = g + w*h.

    Any plan costs at most the sum of every price (S) and h is a sum of at least
    one price (min m), so w >= S/m guarantees w*h >= g for every state. Derived
    from the tables, so it follows the prices instead of being picked.
    """
    import tools_re  # noqa: PLC0415 -- prices are owned there

    prices = [
        float(price)
        for price in tools_re.TOOL_COST.values()
        if not isinstance(price, bool)
        and isinstance(price, (int, float))
        and math.isfinite(float(price))
        and float(price) > 0.0
    ]
    if not prices:
        return 1.0
    return float(math.ceil(sum(prices) / min(prices)))


WEIGHTS = (1.0, greedy_weight())


@dataclass(frozen=True)
class Genome:
    weight: float = 1.0
    max_depth: int = SETTINGS.planner.max_depth
    max_nodes: int = SETTINGS.planner.max_nodes
    banned: tuple[str, ...] = ()


@dataclass
class Candidate:
    genome: dict
    cell: tuple
    steps: list
    cost: float
    p90: float


def descriptor(steps: list, p90: float) -> tuple[str, str, str]:
    """(latency decade, vram, diversity).

    Measured reason for decades: with budget cuts at 2s/10s/60s every single
    -tool plan (0.01s .. 0.5s) fell into ONE cell, so the archive could not tell
    pefile_imports from rz_bin_imports and there was nothing to fill.
    """
    return (
        f"lat{int(math.floor(math.log10(max(p90, 0.001))))}",
        "vram0",  # every plan here is tool-only; a LoRA elite can join later
        f"div{min(len(set(steps)), 3)}",
    )


def predicted_p90(steps: list) -> float:
    import cost_model  # noqa: PLC0415 -- measurement ownership lives there

    # Refuse unmeasured tools instead of guessing: a plan containing a tool
    # with p90=None cannot be scored or placed in an archive latency cell.
    total = 0.0
    for tool in steps:
        p90 = cost_model.measured_p90(tool)
        if p90 is None:
            raise ValueError(f"unmeasured tool {tool!r} has no p90")
        total += p90
    return round(total, 3)


def evaluate(sample: str, domain: str, goals: tuple[PortSpec, ...],
             genome: Genome, label: str = "elite") -> Candidate | None:
    result = P.run(
        label, sample, domain, goals, dry_run=True,
        max_depth=genome.max_depth, max_nodes=genome.max_nodes,
        plan_weight=genome.weight, plan_banned=set(genome.banned),
    )
    steps = result.get("plan") or []
    if not steps:
        return None
    try:
        p90 = predicted_p90(steps)
    except ValueError:
        return None
    return Candidate(
        genome=asdict(genome),
        cell=descriptor(steps, p90),
        steps=list(steps),
        cost=result.get("cost") or 0.0,
        p90=p90,
    )


def dominates(left: Candidate, right: Candidate) -> bool:
    """Pareto: no worse on either axis, better on at least one."""
    return (
        left.p90 <= right.p90
        and len(left.steps) <= len(right.steps)
        and (left.p90 < right.p90 or len(left.steps) < len(right.steps))
    )


class Archive:
    """A Pareto front per behaviour cell. Deterministic: order of insertion
    does not change the contents."""

    def __init__(self) -> None:
        self.cells: dict[tuple, list[Candidate]] = {}
        self.evaluated = 0
        self.rejected = 0

    def insert(self, candidate: Candidate | None) -> bool:
        self.evaluated += 1
        if candidate is None:
            return False
        front = self.cells.setdefault(candidate.cell, [])
        if any(dominates(member, candidate) or member.steps == candidate.steps
               for member in front):
            self.rejected += 1
            return False
        self.cells[candidate.cell] = [
            member for member in front if not dominates(candidate, member)
        ] + [candidate]
        return True

    def best(self) -> Candidate | None:
        members = [member for front in self.cells.values() for member in front]
        return min(members, key=lambda c: (c.p90, len(c.steps))) if members else None

    def table(self) -> list[dict]:
        rows = []
        for cell in sorted(self.cells):
            for candidate in sorted(self.cells[cell], key=lambda c: (c.p90, len(c.steps))):
                rows.append({"cell": "|".join(cell), "p90": candidate.p90,
                             "steps": candidate.steps, "genome": candidate.genome})
        return rows

    def save(self, root: Path) -> list[Path]:
        root = Path(root)
        written = []
        for cell, front in self.cells.items():
            folder = root / "-".join(cell)
            folder.mkdir(parents=True, exist_ok=True)
            for rank, candidate in enumerate(sorted(front, key=lambda c: (c.p90, len(c.steps)))):
                path = folder / f"plan_{rank}.json"
                path.write_text(json.dumps({
                    "cell": list(cell), "plan": candidate.steps, "cost": candidate.cost,
                    "p90": candidate.p90, "genome": candidate.genome,
                }, indent=2, ensure_ascii=False), encoding="utf-8")
                written.append(path)
        return written

    @classmethod
    def load(cls, root: Path) -> "Archive":
        archive = cls()
        for path in sorted(Path(root).glob("*/*.json")):
            payload = json.loads(path.read_text(encoding="utf-8"))
            candidate = Candidate(
                genome=payload["genome"], cell=tuple(payload["cell"]),
                steps=payload["plan"], cost=payload["cost"], p90=payload["p90"],
            )
            front = archive.cells.setdefault(candidate.cell, [])
            if not any(member.steps == candidate.steps for member in front):
                front.append(candidate)
        return archive


def base_genomes() -> list[Genome]:
    """Fixed order, no sampling: same list every run."""
    return [
        Genome(weight=weight, max_depth=depth)
        for weight in WEIGHTS
        for depth in DEPTHS
    ]


def ban_genomes(steps: list) -> list[Genome]:
    """Second phase: forbid one producer at a time, to expose alternatives.

    One ban, not a cumulative set: bans compound, the search then explores a
    deep space with no direct producer, and a plan that cannot exist costs 100x
    a plan that can (measured 148.57s vs 0.12s).
    """
    return [Genome(weight=1.0, banned=(tool,)) for tool in sorted(set(steps))]


def sweep(sample: str, domain: str, goals: tuple[PortSpec, ...], *,
          time_budget_s: float = 60.0, root: Path | None = None) -> Archive:
    archive = Archive()
    deadline = _now() + time_budget_s
    for genome in base_genomes():
        if _now() > deadline:
            break
        archive.insert(evaluate(sample, domain, goals, genome))
    best = archive.best()
    if best is not None:
        for genome in ban_genomes(best.steps):
            if _now() > deadline:
                break
            archive.insert(evaluate(sample, domain, goals, genome))
    if root is not None:
        archive.save(root)
    return archive


def _now() -> float:
    import time  # noqa: PLC0415 -- keeps the module import graph tiny

    return time.monotonic()


def main(argv: list[str]) -> int:
    import argparse

    import router

    parser = argparse.ArgumentParser(description="deterministic plan-shape search")
    parser.add_argument("--sample", required=True)
    parser.add_argument("--domain", default="elf")
    parser.add_argument("--target", default="hash", help=f"one of {sorted(router.TARGETS)}")
    parser.add_argument("--time-budget", type=float, default=60.0)
    parser.add_argument("--root", default=None)
    args = parser.parse_args(argv)

    goals = (router.TARGETS[args.target],)
    archive = sweep(args.sample, args.domain, goals, time_budget_s=args.time_budget,
                    root=Path(args.root) if args.root else None)
    print(json.dumps({
        "cells": len(archive.cells),
        "elites": sum(len(front) for front in archive.cells.values()),
        "evaluated": archive.evaluated,
        "dominated": archive.rejected,
        "best": archive.best().steps if archive.best() else None,
        "table": archive.table(),
    }, indent=2, ensure_ascii=False))
    return 0 if archive.cells else 1


if __name__ == "__main__":
    import sys

    sys.exit(main(sys.argv[1:]))
