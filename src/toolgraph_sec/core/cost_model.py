"""cost_model.py -- does the routing price agree with the measured latency?

`TOOL_COST` ranks plans; `TOOL_P90` predicts wall clock. They are two tables, so
they drift unless prices derive from measurements. This module synchronizes
empirical measurements from `latency_ledger`, derives exact prices from p90,
and audits Kendall inversions with zero tolerance.

Both tuning constants that used to live here are gone:
  FLOOR = 0.05 -- unnecessary: log2(1 + p90) is already > 0 for any measured
                  p90, and a tool with NO measurement (p90 is None) is not
                  priceable at all (raises ValueError, excluded from planning).
  RATIO = 3.0  -- a pair disagrees when the two orderings disagree. Kendall's
                  discordant-pair count, no tolerance.

    python cost_model.py            # audit
    REWB_COST__DERIVE_FROM_P90=0 python cost_model.py   # show the explicit table
"""
import importlib
import json
import math
import os
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import config
import latency_ledger

SETTINGS = config.settings()
from ._paths import TOOLGRAPH_ROOT  # noqa: E402

LESSONS = TOOLGRAPH_ROOT / "reflexion_lessons.jsonl"
_ENSURE_TOOLS_HOOK: Callable[[], None] | None = None


def register_ensure_tools_hook(fn: Callable[[], None]) -> None:
    """Register a callback invoked before reading final tool tables."""
    global _ENSURE_TOOLS_HOOK
    _ENSURE_TOOLS_HOOK = fn


def lesson(kind: str, detail: str, *, path: Path | None = None) -> None:
    """Append to the reflexion log. One JSON object per line, never rewritten."""
    target = LESSONS if path is None else path
    record = {"at": datetime.now(UTC).isoformat(timespec="seconds"),
              "lesson": kind, "detail": detail}
    try:
        with target.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass  # a log that cannot be written must not break loading


def _valid_positive(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        val = float(value)
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) and val > 0.0 else None


def derive_cost(p90_s: float | None) -> float:
    """Price from measured latency, log-scaled: log2(1 + p90_s).

    Strictly positive and strictly monotone for all finite p90_s > 0, so
    derived prices guarantee 0 Kendall inversions without rounding collisions.
    None, bool, non-finite, or <= 0 raises ValueError: unmeasured tools are
    never silently priced.
    """
    val = _valid_positive(p90_s)
    if val is None:
        raise ValueError(f"unmeasured latency {p90_s!r} cannot be priced")
    return math.log1p(val) / math.log(2.0)


def measured_p90(name: str) -> float | None:
    """Return the positive finite measured p90 (seconds) for `name`, or None."""
    import tools_re  # noqa: PLC0415

    return _valid_positive(tools_re.TOOL_P90.get(name))


def is_priceable(name: str) -> bool:
    """True iff `name` has both a valid measured p90 and a valid positive routing cost."""
    import tools_re  # noqa: PLC0415

    return (
        measured_p90(name) is not None
        and _valid_positive(tools_re.TOOL_COST.get(name)) is not None
    )


def sync_from_ledger(path: str | os.PathLike[str] | None = None) -> list[str]:
    """Update TOOL_P90 from empirical ledger measurements for registered tools.

    Only updates tools present in REG.nodes so stale/test-only entries or
    capability-disabled tools (e.g. optional binaries absent from PATH) stay
    None instead of disagreeing with TOOL_COST. Always runs regardless of
    [cost].derive_from_p90.
    """
    import tools_re  # noqa: PLC0415
    from typed_graph import REG  # noqa: PLC0415

    measured = latency_ledger.load_p90s(path)
    registered = set(REG.nodes)
    updated: list[str] = []
    for name, p90 in measured.items():
        if name not in registered:
            continue
        if tools_re.TOOL_P90.get(name) != p90:
            tools_re.TOOL_P90[name] = p90
            updated.append(name)
    return updated


def _is_synthetic_runtime(tool: str) -> bool:
    """True when `tool` is not a real module-defined node (monkeypatched or test-local)."""
    from typed_graph import REG  # noqa: PLC0415

    node = REG.nodes.get(tool)
    if node is None or node.fn is None:
        return True
    mod = getattr(node.fn, "__module__", None)
    fn_name = getattr(node.fn, "__name__", "")
    return mod == "__main__" or fn_name == "<lambda>"


def record_measurement(
    tool: str,
    duration_s: float,
    *,
    cached: bool = False,
    ok: bool = True,
    input_bytes: int | None = None,
    source: str = "runtime",
    path: str | os.PathLike[str] | None = None,
) -> float | None:
    """Append one measurement to the ledger and refresh TOOL_P90 / TOOL_COST.

    Cached or failed runs are recorded for auditability but excluded from cold
    p90. Synthetic/monkeypatched runtime functions are skipped when targeting
    the default repository ledger so fault-injection tests never pollute real
    latency data.
    """
    explicit_target = path is not None or bool(
        os.environ.get("REWB_LATENCY_LEDGER") or os.environ.get("REWB_COST__LEDGER_PATH")
    )
    if source == "runtime" and not explicit_target and _is_synthetic_runtime(tool):
        return measured_p90(tool)
    if _valid_positive(duration_s) is None:
        return measured_p90(tool)

    latency_ledger.record(
        tool,
        duration_s,
        cached=cached,
        ok=ok,
        input_bytes=input_bytes,
        source=source,
        path=path,
    )
    if not (ok and not cached):
        return measured_p90(tool)

    import tools_re  # noqa: PLC0415
    from typed_graph import REG  # noqa: PLC0415

    p90 = latency_ledger.tool_p90(tool, path=path)
    if p90 is not None:
        tools_re.TOOL_P90[tool] = p90
        if SETTINGS.cost.derive_from_p90 and tool in REG.nodes:
            tools_re.TOOL_COST[tool] = derive_cost(p90)
    return p90


def _tables() -> tuple[dict, dict]:
    if _ENSURE_TOOLS_HOOK is not None:
        _ENSURE_TOOLS_HOOK()
    elif "planner_runtime" not in sys.modules:
        importlib.import_module("planner_runtime")
    import tools_re

    return tools_re.TOOL_COST, tools_re.TOOL_P90


def audit() -> dict:
    """Discordant pairs: the cheaper tool is also the slower one.

    Exact by construction -- two rankings either agree on a pair or they do not.
    With prices derived from p90 the count is 0, which is the point: the audit
    cannot be argued down by moving a tolerance.
    """
    costs, p90s = _tables()
    from typed_graph import REG  # noqa: PLC0415

    all_tools = sorted(set(costs) | set(p90s) | set(REG.nodes))
    valid_costs = {name: _valid_positive(costs.get(name)) for name in all_tools}
    valid_p90s = {name: _valid_positive(p90s.get(name)) for name in all_tools}

    names = [
        name for name in all_tools
        if valid_costs[name] is not None and valid_p90s[name] is not None
    ]
    unpriceable = [
        name for name in all_tools
        if valid_p90s[name] is None or valid_costs[name] is None
    ]

    inversions = []
    for i, left in enumerate(names):
        for right in names[i + 1:]:
            c_left, c_right = valid_costs[left], valid_costs[right]
            p_left, p_right = valid_p90s[left], valid_p90s[right]
            if (c_left - c_right) * (p_left - p_right) < 0:
                cheaper = left if c_left < c_right else right
                inversions.append({
                    "cheaper": cheaper,
                    "pricier": right if cheaper == left else left,
                    "cost_ratio": round(max(c_left / c_right, c_right / c_left), 2),
                    "p90_ratio": round(max(p_left / p_right, p_right / p_left), 2),
                })
    # Worst first: an inversion that spans a large latency gap costs the most.
    inversions.sort(key=lambda row: row["p90_ratio"], reverse=True)
    rows = [
        {
            "tool": name,
            "cost": valid_costs[name],
            "p90_s": valid_p90s[name],
            "derived": derive_cost(valid_p90s[name]),
        }
        for name in names
    ]
    return {
        "tools": len(names),
        "inversions": len(inversions),
        "worst": inversions[:10],
        "unpriceable": unpriceable,
        "rows": rows,
    }


def apply_if_configured(path: str | os.PathLike[str] | None = None) -> list[str]:
    """Sync TOOL_P90 from ledger, then rewrite TOOL_COST when [cost].derive_from_p90 is set.

    Called once from planner_runtime, AFTER every node module has registered:
    doing it in tools_re would miss capstone/yara/WSL nodes that register later.
    A tool with p90=None is popped from TOOL_COST when deriving, never guessed.
    """
    sync_from_ledger(path)
    if not SETTINGS.cost.derive_from_p90:
        return []
    import tools_re  # noqa: PLC0415 -- late, tables must be complete
    from typed_graph import REG  # noqa: PLC0415

    changed: list[str] = []
    all_names = set(tools_re.TOOL_P90) | set(tools_re.TOOL_COST) | set(REG.nodes)
    for name in sorted(all_names):
        p90 = measured_p90(name)
        if p90 is None:
            if tools_re.TOOL_COST.pop(name, None) is not None:
                changed.append(name)
            continue
        if name not in REG.nodes and name not in tools_re.TOOL_COST:
            continue
        price = derive_cost(p90)
        if tools_re.TOOL_COST.get(name) != price:
            tools_re.TOOL_COST[name] = price
            changed.append(name)
    return changed


if __name__ == "__main__":
    import json

    report = audit()
    apply_derived = SETTINGS.cost.derive_from_p90
    print(json.dumps({
        "tools_compared": report["tools"],
        "price_vs_latency_inversions": report["inversions"],
        "worst": report["worst"],
        "unpriceable": report["unpriceable"],
        "mode": "derive_from_p90" if apply_derived else "explicit_table",
    }, indent=2, ensure_ascii=False))
