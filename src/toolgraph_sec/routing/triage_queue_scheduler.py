"""triage_queue_scheduler.py -- zero-weight exact SEPT (Smith's Rule) & EDF triage queue scheduler.

Schedules heterogeneous artifact triage queues strictly from empirical latency_ledger p90
measurements and compiled hypergraph plans (zero hand-tuned weights or hardcoded floats):
  * policy="sept": Shortest Expected Processing Time first (provably minimizes mean flow time
    sum(C_i)/n across 1 or m identical workers by Smith's Rule).
  * policy="edf": Earliest Deadline First with SEPT tie-breaking (provably optimal for meeting
    feasible deadlines), reporting exact missed_deadlines.
  * Computes exact parallel makespan_s via greedy min-heap across `workers`, plus LPT makespan,
    mean_flow_time_s, budget-admitted `selected`, and `deferred` lists.
  * Emits basename only (strips all host parent directories -- zero PII).
"""
from __future__ import annotations

import argparse
import heapq
import json
import math
import os
import sys
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import compiled_hypergraph
import cost_model
import pareto_frontier
import plan_cache
import planner_runtime as P
import router
import tools_re
import wave_executor
from models import ExecutionContext
from typed_graph import REG, PortSpec

SCHEMA_VERSION = "rewb.triage_schedule.v1"
VALID_POLICIES = ("sept", "edf")
_EPS = 1e-12

_CACHE_LOCK = threading.Lock()
_DOMAIN_ESTIMATE_CACHE: dict[tuple[str, str, bool, str], dict[str, Any]] = {}


def clear_estimate_cache() -> None:
    """Clear the cached (domain, target, approve, graph_fp) empirical p90 estimates."""
    with _CACHE_LOCK:
        _DOMAIN_ESTIMATE_CACHE.clear()


def _safe_basename(raw: str | os.PathLike[str]) -> str:
    text = str(raw).replace("\\", "/").rstrip("/")
    name = text.rsplit("/", 1)[-1] if "/" in text else text
    return name or "artifact"


def _policy_fn(approve: bool):
    def _allow(tool: str, _sym: Any) -> bool:
        node = REG.nodes.get(tool)
        if node is None:
            return False
        if node.execution_tier != "fast_static" and not approve:
            return False
        return cost_model.is_priceable(tool)

    return _allow


def _parallel_wave_p90(steps: list[tuple[str, tuple[str, ...], str]]) -> float:
    waves = wave_executor.build_execution_waves(steps, serial_tools=tools_re.MUTATING)
    total = 0.0
    for wave in waves:
        wave_max = 0.0
        for _idx, (tool, _binds, _out) in wave:
            p90 = cost_model.measured_p90(tool) or 0.0
            if p90 > wave_max:
                wave_max = p90
        total += wave_max
    return total


def _estimate_for_domain(domain: str, *, target: str = "verdict", approve: bool = False) -> dict[str, Any]:
    fp = plan_cache.graph_fingerprint(REG.nodes)
    cache_key = (domain, target, approve, fp)
    with _CACHE_LOCK:
        cached = _DOMAIN_ESTIMATE_CACHE.get(cache_key)
        if cached is not None:
            return dict(cached)

    goal_port = router.TARGETS.get(target)
    seeds = {
        "s": P.Sym("s", PortSpec(tools_re.ArtifactPath, domain)),
        "ctx": P.Sym("ctx", PortSpec(ExecutionContext, "artifact")),
    }
    policy = _policy_fn(approve)

    result: dict[str, Any] = {
        "target": target,
        "steps": [],
        "predicted_p90_s": None,
        "parallel_p90_s": None,
        "empirical_cost": None,
        "priceable": False,
        "source": "unpriceable",
    }

    if goal_port is not None:
        solved = compiled_hypergraph.compiled_hypergraph_plan(
            goal_port,
            seeds,
            policy,
            REG,
            P.LAT,
            max_depth=12,
            graph_fp=fp,
        )
        if solved is not None:
            steps, _cost, _stats = solved
            plan_tools = [step[0] for step in steps]
            p90_vals = [cost_model.measured_p90(t) for t in plan_tools]
            if plan_tools and all(v is not None for v in p90_vals):
                non_null = [v for v in p90_vals if v is not None]
                result = {
                    "target": target,
                    "steps": plan_tools,
                    "predicted_p90_s": round(sum(non_null), 6),
                    "parallel_p90_s": round(_parallel_wave_p90(steps), 6),
                    "empirical_cost": round(sum(cost_model.derive_cost(v) for v in non_null), 6),
                    "priceable": True,
                    "source": "empirical_ledger",
                }

    if not result["priceable"]:
        frontier = pareto_frontier.compute_pareto_frontier(domain=domain, approve=approve)
        points = frontier.get("frontier") or []
        if points:
            cheapest = min(points, key=lambda pt: (float(pt["predicted_p90_s"]), str(pt["target"])))
            result = {
                "target": str(cheapest["target"]),
                "steps": list(cheapest.get("steps") or cheapest.get("plan") or []),
                "predicted_p90_s": round(float(cheapest["predicted_p90_s"]), 6),
                "parallel_p90_s": round(float(cheapest["parallel_p90_s"]), 6),
                "empirical_cost": round(float(cheapest["empirical_cost"]), 6),
                "priceable": True,
                "source": "pareto_min",
            }

    with _CACHE_LOCK:
        if len(_DOMAIN_ESTIMATE_CACHE) >= 512:
            _DOMAIN_ESTIMATE_CACHE.clear()
        _DOMAIN_ESTIMATE_CACHE[cache_key] = dict(result)
    return result


def estimate_artifact_p90(
    path_or_item: str | os.PathLike[str] | dict[str, Any],
    *,
    target: str = "verdict",
    approve: bool = False,
) -> dict[str, Any]:
    """Estimate an artifact's empirical p90 latency from live cost_model / compiled_hypergraph.

    Accepts either a file path (`str | Path`) or a mapping with optional `path`, `basename`,
    `domain`, `size_bytes`, `predicted_p90_s`, and `deadline_s`. Returns basename only (zero PII).
    """
    raw_path: Path | None = None
    basename: str
    domain: str | None = None
    size_bytes: int | None = None
    provided_p90: float | None = None
    deadline_s: float | None = None
    eff_target = target

    if isinstance(path_or_item, dict):
        item = path_or_item
        if item.get("path") is not None:
            raw_path = Path(str(item["path"]))
        if item.get("basename") is not None:
            basename = _safe_basename(str(item["basename"]))
        elif raw_path is not None:
            basename = _safe_basename(raw_path)
        else:
            basename = "artifact"

        if item.get("domain") is not None:
            domain = str(item["domain"]).strip() or None
        if item.get("size_bytes") is not None:
            size_bytes = int(item["size_bytes"])
        if item.get("target") is not None:
            eff_target = str(item["target"]).strip() or target
        if item.get("predicted_p90_s") is not None:
            val = float(item["predicted_p90_s"])
            if not math.isfinite(val) or val < 0.0:
                raise ValueError(f"predicted_p90_s must be finite and >= 0, got {val!r}")
            provided_p90 = val
        if item.get("deadline_s") is not None:
            dl = float(item["deadline_s"])
            if not math.isfinite(dl) or dl < 0.0:
                raise ValueError(f"deadline_s must be finite and >= 0, got {dl!r}")
            deadline_s = dl
    else:
        raw_path = Path(path_or_item)
        basename = _safe_basename(raw_path)

    if raw_path is not None and raw_path.is_file():
        if size_bytes is None:
            try:
                size_bytes = raw_path.stat().st_size
            except OSError:
                size_bytes = None
        if domain is None:
            try:
                domain = router.detect_domain(raw_path)
            except OSError:
                domain = "artifact"

    dom = domain or "artifact"

    if provided_p90 is not None:
        return {
            "basename": basename,
            "domain": dom,
            "size_bytes": size_bytes,
            "target": eff_target,
            "steps": [],
            "predicted_p90_s": round(provided_p90, 6),
            "parallel_p90_s": round(provided_p90, 6),
            "empirical_cost": round(cost_model.derive_cost(provided_p90), 6),
            "priceable": True,
            "deadline_s": round(deadline_s, 6) if deadline_s is not None else None,
            "source": "provided",
        }

    est = _estimate_for_domain(dom, target=eff_target, approve=approve)
    return {
        "basename": basename,
        "domain": dom,
        "size_bytes": size_bytes,
        "target": est["target"],
        "steps": list(est["steps"]),
        "predicted_p90_s": est["predicted_p90_s"],
        "parallel_p90_s": est["parallel_p90_s"],
        "empirical_cost": est["empirical_cost"],
        "priceable": est["priceable"],
        "deadline_s": round(deadline_s, 6) if deadline_s is not None else None,
        "source": est["source"],
    }


def _lpt_makespan(durations: list[float], workers: int) -> float:
    """Compute exact Longest-Processing-Time-first greedy min-heap makespan."""
    if not durations:
        return 0.0
    if workers == 1:
        return sum(durations)
    heap = [0.0] * workers
    heapq.heapify(heap)
    for dur in sorted(durations, reverse=True):
        load = heapq.heappop(heap)
        heapq.heappush(heap, load + dur)
    return max(heap)


def schedule_triage_queue(
    items: Sequence[str | os.PathLike[str] | dict[str, Any]],
    *,
    policy: str = "sept",
    budget_s: float | None = None,
    workers: int = 1,
    target: str = "verdict",
    approve: bool = False,
) -> dict[str, Any]:
    """Schedule a batch of artifacts using exact SEPT (Smith's Rule) or EDF.

    Returns a zero-PII JSON-serializable schedule (`SCHEMA_VERSION = "rewb.triage_schedule.v1"`).
    """
    started = time.perf_counter()
    pol = str(policy).strip().lower()
    if pol not in VALID_POLICIES:
        raise ValueError(f"unsupported policy {policy!r}; expected one of {VALID_POLICIES}")
    if isinstance(workers, bool) or not isinstance(workers, int) or workers < 1:
        raise ValueError(f"workers must be an integer >= 1, got {workers!r}")
    if budget_s is not None:
        budget_val = float(budget_s)
        if not math.isfinite(budget_val) or budget_val < 0.0:
            raise ValueError(f"budget_s must be finite and >= 0, got {budget_s!r}")
    else:
        budget_val = None

    estimated: list[tuple[int, dict[str, Any]]] = []
    unpriceable: list[dict[str, Any]] = []
    for idx, raw_item in enumerate(items):
        est = estimate_artifact_p90(raw_item, target=target, approve=approve)
        if not est["priceable"] or est["predicted_p90_s"] is None:
            unpriceable.append({**est, "defer_reason": "unpriceable"})
        else:
            estimated.append((idx, est))

    if pol == "sept":
        estimated.sort(key=lambda pair: (float(pair[1]["predicted_p90_s"]), pair[1]["basename"], pair[0]))
    else:
        estimated.sort(
            key=lambda pair: (
                0 if pair[1]["deadline_s"] is not None else 1,
                float(pair[1]["deadline_s"]) if pair[1]["deadline_s"] is not None else float("inf"),
                float(pair[1]["predicted_p90_s"]),
                pair[1]["basename"],
                pair[0],
            )
        )

    worker_heap: list[tuple[float, int]] = [(0.0, w) for w in range(workers)]
    heapq.heapify(worker_heap)

    selected: list[dict[str, Any]] = []
    deferred: list[dict[str, Any]] = []
    missed_deadlines = 0

    for _orig_idx, est in estimated:
        dur = float(est["predicted_p90_s"])
        avail_t, w_id = worker_heap[0]
        finish_t = avail_t + dur
        if budget_val is not None and finish_t > budget_val + _EPS:
            if est["deadline_s"] is not None:
                missed_deadlines += 1
            deferred.append({**est, "defer_reason": "exceeds_budget"})
            continue

        heapq.heapreplace(worker_heap, (finish_t, w_id))
        dl = est["deadline_s"]
        is_missed = dl is not None and finish_t > float(dl) + _EPS
        if is_missed:
            missed_deadlines += 1
        selected.append({
            **est,
            "position": len(selected) + 1,
            "worker": w_id,
            "start_s": round(avail_t, 6),
            "finish_s": round(finish_t, 6),
            "missed_deadline": is_missed,
        })

    for item in unpriceable:
        if item["deadline_s"] is not None:
            missed_deadlines += 1
        deferred.append(item)

    total_work_s = sum(float(x["predicted_p90_s"]) for x in selected)
    makespan_s = max((float(x["finish_s"]) for x in selected), default=0.0)
    mean_flow_time_s = (
        sum(float(x["finish_s"]) for x in selected) / len(selected) if selected else 0.0
    )
    lpt_makespan_s = _lpt_makespan([float(x["predicted_p90_s"]) for x in selected], workers)

    return {
        "schema_version": SCHEMA_VERSION,
        "policy": pol,
        "workers": workers,
        "budget_s": round(budget_val, 6) if budget_val is not None else None,
        "total_items": len(items),
        "selected_count": len(selected),
        "deferred_count": len(deferred),
        "total_work_s": round(total_work_s, 6),
        "makespan_s": round(makespan_s, 6),
        "lpt_makespan_s": round(lpt_makespan_s, 6),
        "mean_flow_time_s": round(mean_flow_time_s, 6),
        "missed_deadlines": missed_deadlines,
        "selected": selected,
        "deferred": deferred,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="triage_queue_scheduler",
        description="Zero-weight exact SEPT (Smith's Rule) / EDF artifact triage queue scheduler.",
    )
    parser.add_argument("paths", nargs="+", help="Artifact file paths to schedule.")
    parser.add_argument("--policy", choices=VALID_POLICIES, default="sept", help="Scheduling policy.")
    parser.add_argument("--budget", type=float, default=None, help="Wall-clock budget in seconds.")
    parser.add_argument("--workers", type=int, default=1, help="Parallel worker count (>= 1).")
    parser.add_argument("--target", default="verdict", help="Closed router target name (default: verdict).")
    parser.add_argument("--approve", action="store_true", help="Allow slow/approval-gated tools.")
    args = parser.parse_args(argv)

    result = schedule_triage_queue(
        args.paths,
        policy=args.policy,
        budget_s=args.budget,
        workers=args.workers,
        target=args.target,
        approve=args.approve,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
