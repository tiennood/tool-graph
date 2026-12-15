"""bench_limits.py -- where do MAX_BINDINGS / RPG_CANDIDATES actually bite?

Sweeps the two truncation knobs over multi-goal workloads and compares each
result against an uncapped ground truth (MAX_BINDINGS=1024, RPG_CANDIDATES=32).

Three losses are possible and they are not the same thing:
  missing   -- a plan exists but truncation hid it (False Negative)
  suboptimal-- a plan exists at higher cost than the true optimum
  truncation-- the cap fired at all, even if the plan survived

    python bench_limits.py <clean.exe> <sample.apk> <sample.so>
"""
import json
import sys
import time
from pathlib import Path

import consumers  # noqa: F401
import planner_runtime as P
import tools_re
from models import FindingsDoc, FunctionsDoc, HashDoc, ImportsDoc, InfoDoc, ManifestDoc, SectionsDoc
from typed_graph import PortSpec

MAX_BINDING_STEPS = [8, 16, 32, 64, 128, 1024]
RPG_STEPS = [2, 4, 8, 16, 32]


def workloads(files: dict[str, Path]) -> dict[str, tuple[PortSpec, ...]]:
    apk = files.get("apk")
    elf = files.get("so")
    pe = files.get("pe")
    out: dict[str, tuple[PortSpec, ...]] = {}

    if apk:
        out["apk_3"] = (
            PortSpec(ManifestDoc, "apk:manifest"),
            PortSpec(FindingsDoc, "artifact"),
            PortSpec(HashDoc, "any"),
        )
        out["apk_4"] = (
            PortSpec(ManifestDoc, "apk:manifest"),
            PortSpec(FindingsDoc, "artifact"),
            PortSpec(HashDoc, "any"),
            PortSpec(tools_re.ArtifactPath, "zip"),  # apktool branch
        )
    if elf:
        out["elf_4"] = (
            PortSpec(SectionsDoc, "elf:sections"),
            PortSpec(FindingsDoc, "artifact"),
            PortSpec(HashDoc, "any"),
            PortSpec(FunctionsDoc, "family:executable"),
        )
    if pe:
        out["pe_5"] = (
            PortSpec(InfoDoc, "family:executable"),
            PortSpec(ImportsDoc, "pe:imports"),
            PortSpec(SectionsDoc, "pe:sections"),
            PortSpec(HashDoc, "any"),
            PortSpec(FindingsDoc, "artifact"),
        )
    return out


def measure(goals, seeds, policy, max_bindings: int, rpg: int, max_depth: int = 8) -> dict:
    P.TRUNCATIONS.update(bindings=0, rpg=0)
    P._RPG_WARNED.clear()
    original_bindings, original_rpg = P.MAX_BINDINGS, P.RPG_CANDIDATES
    P.MAX_BINDINGS, P.RPG_CANDIDATES = max_bindings, rpg
    stats: dict = {}
    started = time.perf_counter()
    try:
        found = P.plan(goals, dict(seeds), policy, heuristic="hadd",
                       max_depth=max_depth, stats=stats)
    finally:
        P.MAX_BINDINGS, P.RPG_CANDIDATES = original_bindings, original_rpg
    elapsed = (time.perf_counter() - started) * 1000
    return {
        "found": found is not None,
        "cost": round(found[1], 2) if found else None,
        "steps": [step[0] for step in found[0]] if found else None,
        "pushes": stats.get("pushes"),
        "exhausted": bool(stats.get("exhausted")),
        "truncated_bindings": P.TRUNCATIONS["bindings"],
        "truncated_rpg": P.TRUNCATIONS["rpg"],
        "ms": round(elapsed, 1),
    }


def main() -> None:
    files = {
        "pe": Path(sys.argv[1]) if len(sys.argv) > 1 else None,
        "apk": Path(sys.argv[2]) if len(sys.argv) > 2 else None,
        "so": Path(sys.argv[3]) if len(sys.argv) > 3 else None,
    }
    files = {k: v for k, v in files.items() if v and v.exists()}
    domains = {"pe": "pe", "apk": "apk", "so": "elf"}
    loads = workloads(files)
    policy = lambda _tool, _sym: True  # noqa: E731

    report = {}
    for name, goals in loads.items():
        key = "so" if name.startswith("elf") else name.split("_")[0]
        seeds = {key: P.Sym(key, PortSpec(tools_re.ArtifactPath, domains[key]))}
        baseline = measure(goals, seeds, policy, 1024, 32)
        rows = []
        for cap in MAX_BINDING_STEPS:
            row = measure(goals, seeds, policy, cap, 4)
            row["max_bindings"] = cap
            rows.append(row)
        rpg_rows = []
        for rpg in RPG_STEPS:
            row = measure(goals, seeds, policy, 1024, rpg)
            row["rpg_candidates"] = rpg
            rpg_rows.append(row)
        report[name] = {
            "ground_truth": baseline,
            "binding_sweep": rows,
            "rpg_sweep": rpg_rows,
            # "not found" is only a LOSS when the uncapped search found something.
            # An unsatisfiable workload is not truncation damage.
            "loss_detected": any(
                row["found"] != baseline["found"] or row["cost"] != baseline["cost"]
                for row in rows + rpg_rows
            ),
        }

    print(json.dumps(report, indent=2, ensure_ascii=False))
    ok = not any(entry["loss_detected"] for entry in report.values())
    print(f"\nNO_TRUNCATION_LOSS={ok}")
    print("PASS=True" if ok else "PASS=False")


if __name__ == "__main__":
    main()
