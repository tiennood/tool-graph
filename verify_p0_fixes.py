"""verify_p0_fixes.py -- the four P0 defects, each with the check that catches it.

These were found by measurement, not review, and every one of them was silently
wrong before (no test failed):

  1. plan cache fingerprint ignored prices -> a promoted tool kept its old price.
  2. output_port MUTATED the domain lattice on every resolve.
  3. the negative plan cache stored None and could never hit.
  4. REWB_PLANNER__* env overrides reached config.py but not the planner.

    python verify_p0_fixes.py
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TMP = Path(tempfile.gettempdir())
SAMPLE_DIR = Path(os.environ.get("REWB_SAMPLE_DIR") or HERE.parent)
FIXTURE = next(
    (p for p in (TMP / "rg_samples" / "orig.exe", HERE / "_twins" / "twin_a.exe", *sorted(SAMPLE_DIR.glob("*.exe"))) if p.is_file()),
    TMP / "rg_samples" / "orig.exe",
)

sys.path.insert(0, str(HERE))

import plan_cache
import planner_runtime as P
import tools_re
from typed_graph import REG, PortSpec


def case_fingerprint_follows_price() -> dict:
    """A price change must change the cache key, or promote serves stale plans."""
    nodes = REG.nodes
    costs = dict(tools_re.TOOL_COST)
    p90s = dict(tools_re.TOOL_P90)
    base = plan_cache.graph_fingerprint(nodes, costs, p90s)
    probe = next(iter(costs))
    bumped = dict(costs, **{probe: costs[probe] + 999.0})
    return {
        "base": base,
        "after_cost": plan_cache.graph_fingerprint(nodes, bumped, p90s),
        "changed": plan_cache.graph_fingerprint(nodes, bumped, p90s) != base,
        "stable": plan_cache.graph_fingerprint(nodes, costs, p90s) == base,
        "probe": probe,
    }


def case_runtime_fingerprint_follows_price() -> dict:
    """The planner's own memo key must move too, not just plan_cache."""
    fn = getattr(P, "graph_fingerprint", None)
    if fn is None:
        return {"skipped": "planner_runtime.graph_fingerprint missing"}
    before = fn()
    probe = next(iter(tools_re.TOOL_COST))
    original = tools_re.TOOL_COST[probe]
    try:
        tools_re.TOOL_COST[probe] = original + 999.0
        after = fn()
    finally:
        tools_re.TOOL_COST[probe] = original
    return {"before": before, "after": after, "changed": before != after, "probe": probe}


def case_lattice_not_mutated() -> dict:
    """Resolving an output domain must not add edges to the shared lattice."""
    node = REG.nodes["detect_pe_injection_apis"]
    before = len(P.LAT.parent)
    seed = (PortSpec(tools_re.ImportsDoc, "pe:imports"),)
    resolved = None
    for _ in range(20):
        resolved = P.output_port(node, seed)
    after = len(P.LAT.parent)
    return {
        "parents_before": before,
        "parents_after": after,
        "unchanged": before == after,
        "resolved": str(resolved),
        # Domain hierarchy is the lattice's job, not the py-type one.
        "binds_findings": P.LAT.is_subtype(resolved.dom, "findings"),
        "binds_artifact": P.LAT.is_subtype(resolved.dom, "artifact"),
    }


def case_negative_cache_hits() -> dict:
    """A goal that cannot be reached must be remembered, not recomputed."""
    sample = FIXTURE
    if not sample.is_file():
        return {"skipped": "no PE fixture"}
    # An APK manifest cannot come out of a PE: the search must prove that and
    # record the proof, so the second call answers without searching.
    goal = (PortSpec(tools_re.ManifestDoc, "artifact"),)
    memo = P._plan_cache()
    hits_before = memo.hits
    started = time.perf_counter()
    first = P.run("p0-neg-check", sample, "pe", goal)
    first_elapsed = time.perf_counter() - started
    hits_after_first = memo.hits
    started = time.perf_counter()
    second = P.run("p0-neg-check", sample, "pe", goal)
    second_elapsed = time.perf_counter() - started
    return {
        "first_status": first["plan_status"],
        "first_plan": first["plan"],
        "second_status": second["plan_status"],
        "hits_before": hits_before,
        "hits_after_first": hits_after_first,
        "hits_after_second": memo.hits,
        "first_elapsed_s": round(first_elapsed, 3),
        "second_elapsed_s": round(second_elapsed, 3),
        # 128s before the structural precheck: h_add cannot tell impossible
        # from expensive, so the search expanded until the push cap.
        "structural_precheck_fast": first_elapsed < 5.0,
        "negative_cache_worked": (
            memo.hits > hits_after_first
            and not first["plan"]
            and first["plan_status"] == "unsatisfiable"
        ),
    }


def case_env_reaches_planner() -> dict:
    """REWB_PLANNER__* has to change the running planner, not just config."""
    env = dict(os.environ, REWB_PLANNER__MAX_BINDINGS="8", REWB_PLANNER__MAX_NODES="5")
    run = subprocess.run(
        [sys.executable, "-c",
         "import planner_runtime as P; print(P.MAX_BINDINGS, P.MAX_NODES)"],
        capture_output=True, text=True, cwd=HERE, env=env, timeout=300,
    )
    out = (run.stdout or "").strip()
    return {"stdout": out, "rc": run.returncode, "applied": out == "8 5"}


def case_runlog_fields() -> dict:
    """runlog must carry enough for blind-spot detection, without losing {run, pair}."""
    original = P.LOG
    with tempfile.TemporaryDirectory() as tmp:
        P.LOG = Path(tmp) / "runlog.jsonl"
        try:
            seed = HERE / "orig.exe"
            if not seed.is_file():
                seed = Path(tools_re.__file__)
            P.run("p0-log-check", seed, "pe" if seed.suffix == ".exe" else "elf",
                  (PortSpec(tools_re.HashDoc, "artifact"),))
        finally:
            log_path = P.LOG
            P.LOG = original
        lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    keys = sorted(lines[0]) if lines else []
    return {
        "keys": keys,
        "legacy_kept": "run" in keys and "pair" in keys,
        "new_present": {"plan_status", "tools", "elapsed_s"} <= set(keys),
        "records": len(lines),
    }


def main() -> None:
    checks = {
        "fingerprint_follows_price": case_fingerprint_follows_price(),
        "runtime_fingerprint_follows_price": case_runtime_fingerprint_follows_price(),
        "lattice_not_mutated": case_lattice_not_mutated(),
        "negative_cache_hits": case_negative_cache_hits(),
        "env_reaches_planner": case_env_reaches_planner(),
        "runlog_fields": case_runlog_fields(),
    }
    print(json.dumps(checks, indent=2, ensure_ascii=False, default=str))
    negative = checks["negative_cache_hits"]
    skipped = "skipped" in negative
    ok = (
        checks["fingerprint_follows_price"]["changed"]
        and checks["fingerprint_follows_price"]["stable"]
        and checks["runtime_fingerprint_follows_price"].get("changed", True)
        and checks["lattice_not_mutated"]["unchanged"]
        and checks["lattice_not_mutated"]["binds_findings"]
        and (skipped or (negative["negative_cache_worked"] and negative["structural_precheck_fast"]))
        and checks["env_reaches_planner"]["applied"]
        and checks["runlog_fields"]["legacy_kept"]
        and checks["runlog_fields"]["new_present"]
    )
    print("\nSKIP=True" if ok and skipped else f"\nPASS={ok}")
    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
