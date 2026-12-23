"""verify_cost_model.py -- the price table must not contradict the measurement.

Two hand-kept tables rank plans (TOOL_COST) and predict wall clock (TOOL_P90).
When they disagree, the planner picks the slow tool while claiming it is cheap;
that is how a signature scanner answered "is this file safe?".

The audit is allowed to FIND inversions -- that is its job. What this test locks
is the contract: deriving a price from p90 is monotone, the switch is off by
default, and switching it on prices every unpinned tool from its own p90.

    python verify_cost_model.py
"""

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_root = _tg_Path(__file__).resolve().parents[1]
for _tg_p in (_tg_root / "src", _tg_root):
    if _tg_p.is_dir() and str(_tg_p) not in _tg_sys.path:
        _tg_sys.path.insert(0, str(_tg_p))
__import__("toolgraph_sec")

import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))

import cost_model
import planner_runtime  # noqa: F401 -- registers every node, tables become final
import tools_re


def case_monotone() -> dict:
    """Order-preserving, and positive without a floor: no constant to tune.

    FLOOR used to be 0.05 because log2(1 + a 10ms tool) felt too cheap, and
    round(..., 4) used to collapse sub-millisecond tools to 0.0. Exact
    log2(1 + p90) is strictly increasing and > 0 for every finite p90 > 0, and
    unmeasured/invalid latencies (None, bool, <= 0, non-finite) are hard errors.
    """
    samples = [1e-5, 1e-4, 0.001, 0.01, 0.15, 0.5, 1.0, 5.0, 57.0, 330.0]
    prices = [cost_model.derive_cost(p90) for p90 in samples]
    bad_inputs = [None, 0.0, -1.0, True, False, float("nan"), float("inf")]
    rejected_all = True
    for bad in bad_inputs:
        try:
            cost_model.derive_cost(bad)  # type: ignore[arg-type]
            rejected_all = False
        except ValueError:
            pass
    return {
        "p90": samples,
        "derived": prices,
        "monotone": all(b > a for a, b in zip(prices, prices[1:], strict=False)),
        "all_positive": min(prices) > 0.0,
        "unmeasured_rejected": rejected_all,
    }


def case_audit_shape() -> dict:
    report = cost_model.audit()
    rows = report["rows"]
    derived = cost_model.SETTINGS.cost.derive_from_p90
    unmeasured = sorted(n for n, p in tools_re.TOOL_P90.items() if p is None)
    row_names = {row["tool"] for row in rows}
    return {
        "tools": report["tools"],
        "inversions": report["inversions"],
        "unpriceable": report["unpriceable"],
        "worst": report["worst"][:3],
        "all_rows_have_both": all(
            isinstance(row["cost"], float) and isinstance(row["p90_s"], float) for row in rows),
        "unmeasured_flagged": all(n in report["unpriceable"] and n not in row_names for n in unmeasured),
        # A zero-tool audit would make every other assertion vacuous.
        "non_empty": report["tools"] > 10,
        # Provable, not empirical: price = log2(1 + p90) is strictly increasing,
        # so two orderings cannot disagree. Any inversion here means some price
        # is still hand-set -- exactly the drift this test exists to catch.
        "no_discordant_pairs": (not derived) or report["inversions"] == 0,
    }


def case_matches_configured_mode() -> dict:
    """The table must match whatever mode this process was configured with.

    Asserting a particular default would freeze the setting; the contract is
    "flag on => measured prices are derived and unmeasured tools are unpriced,
    flag off => the explicit table survives for measured tools".
    """
    flag = cost_model.SETTINGS.cost.derive_from_p90
    derived = {
        name: cost_model.derive_cost(p90)
        for name, p90 in tools_re.TOOL_P90.items()
        if p90 is not None
    }
    mismatch = [
        name for name, price in derived.items()
        if tools_re.TOOL_COST.get(name) != price
    ]
    unmeasured_priced = [
        name for name, p90 in tools_re.TOOL_P90.items()
        if p90 is None and name in tools_re.TOOL_COST
    ]
    return {
        "config_flag": flag,
        "repriced_at_import": len(getattr(planner_runtime, "COST_REPRICED", []) or []),
        "mismatch": mismatch[:5],
        "count_mismatch": len(mismatch),
        "unmeasured_priced": unmeasured_priced,
        # flag on  -> every measured tool matches its p90 AND no p90=None tool stays priced
        # flag off -> at least one measured tool still carries the explicit price
        "consistent_with_mode": (
            (not mismatch and not unmeasured_priced) if flag else bool(mismatch)
        ),
    }


def case_switch_on_reprices() -> dict:
    """With the flag on, measured tools cost derive_cost(p90) and p90=None tools are unpriced."""
    env = dict(os.environ, REWB_COST__DERIVE_FROM_P90="1")
    script = (
        "import sys; sys.path.insert(0, 'src'); import toolgraph_sec;"
        "import json, planner_runtime, tools_re, cost_model;"
        "bad=[n for n,p in tools_re.TOOL_P90.items() if p is not None"
        " and tools_re.TOOL_COST.get(n) != cost_model.derive_cost(p)];"
        "leaked=[n for n,p in tools_re.TOOL_P90.items() if p is None and n in tools_re.TOOL_COST];"
        "print(json.dumps({'changed': len(planner_runtime.COST_REPRICED), 'bad': bad[:5], 'leaked': leaked[:5]}))"
    )
    run = subprocess.run([sys.executable, "-c", script], capture_output=True,
                         text=True, cwd=HERE, env=env, timeout=600)
    payload = {}
    for line in (run.stdout or "").splitlines():
        if line.startswith("{"):
            payload = json.loads(line)
    return {
        "rc": run.returncode,
        "payload": payload,
        "priced_from_p90": (
            run.returncode == 0
            and payload.get("bad") == []
            and payload.get("leaked") == []
        ),
    }


def case_switch_off_keeps_table() -> dict:
    """The env switch must still be able to put the explicit table back."""
    env = dict(os.environ, REWB_COST__DERIVE_FROM_P90="0")
    script = (
        "import sys; sys.path.insert(0, 'src'); import toolgraph_sec;"
        "import json, planner_runtime, tools_re, cost_model;"
        "derived={n: cost_model.derive_cost(p) for n,p in tools_re.TOOL_P90.items() if p is not None};"
        "diff=[n for n,p in derived.items() if tools_re.TOOL_COST.get(n)!=p];"
        "print(json.dumps({'flag': cost_model.SETTINGS.cost.derive_from_p90,"
        " 'changed': len(planner_runtime.COST_REPRICED), 'differs': len(diff)}))"
    )
    run = subprocess.run([sys.executable, "-c", script], capture_output=True,
                         text=True, cwd=HERE, env=env, timeout=600)
    payload = {}
    for line in (run.stdout or "").splitlines():
        if line.startswith("{"):
            payload = json.loads(line)
    return {
        "rc": run.returncode,
        "payload": payload,
        "explicit_table_restored": (
            run.returncode == 0
            and payload.get("flag") is False
            and payload.get("changed") == 0
            and payload.get("differs", 0) > 0
        ),
    }


def main() -> None:
    checks = {
        "monotone": case_monotone(),
        "audit_shape": case_audit_shape(),
        "matches_configured_mode": case_matches_configured_mode(),
        "switch_on_reprices": case_switch_on_reprices(),
        "switch_off_keeps_table": case_switch_off_keeps_table(),
    }
    print(json.dumps(checks, indent=2, ensure_ascii=False))
    ok = (
        checks["monotone"]["monotone"]
        and checks["monotone"]["all_positive"]
        and checks["monotone"]["unmeasured_rejected"]
        and checks["audit_shape"]["non_empty"]
        and checks["audit_shape"]["all_rows_have_both"]
        and checks["audit_shape"]["unmeasured_flagged"]
        and checks["audit_shape"]["no_discordant_pairs"]
        and checks["matches_configured_mode"]["consistent_with_mode"]
        and checks["switch_on_reprices"]["priced_from_p90"]
        and checks["switch_off_keeps_table"]["explicit_table_restored"]
    )
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
