"""plan_cache.py -- reuse a plan between the feasibility check and the real run.

route() plans to decide whether a question is answerable; run() then planned the
same thing again from scratch. On a 143MB APK that is ~4.5s of duplicated work.

The cache key includes a GRAPH FINGERPRINT, so registering a node (or a
capability probe disabling one) invalidates everything automatically -- a stale
plan is worse than a slow one.
"""
import copy
import hashlib
import os
import threading
import time
import tomllib
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path

try:
    import xxhash as _XXHASH
except ImportError:
    _XXHASH = None

_PLAN_TAG = object()
_NODE_SIG_LOCK = threading.Lock()
_NODE_SIG_CACHE: dict[int, tuple[object, str]] = {}
_MAX_NODE_SIG_CACHE = 2048
_FP_FAST_CACHE: tuple[tuple[str, ...], tuple[int, ...], tuple[object, ...], tuple[object, ...], str] | None = None


def _fast_hex16(payload: bytes) -> str:
    if _XXHASH is not None:
        return _XXHASH.xxh3_128_hexdigest(payload)[:16]
    return hashlib.blake2b(payload, digest_size=8).hexdigest()


def _is_plan_tuple(obj: object) -> bool:
    if not (isinstance(obj, tuple) and len(obj) == 2):
        return False
    steps, cost = obj
    if not isinstance(steps, (list, tuple)) or isinstance(cost, bool) or not isinstance(cost, (int, float)):
        return False
    for step in steps:
        if not (
            isinstance(step, tuple)
            and len(step) == 3
            and isinstance(step[0], str)
            and isinstance(step[1], tuple)
            and isinstance(step[2], str)
        ):
            return False
    return True


def _freeze_cached_value(plan: object) -> object:
    if isinstance(plan, type):
        return plan
    if _is_plan_tuple(plan):
        steps, cost = plan  # type: ignore[misc]
        return (_PLAN_TAG, tuple(steps), cost)
    return copy.deepcopy(plan)


def _thaw_cached_value(stored: object) -> object:
    if isinstance(stored, type):
        return stored
    if isinstance(stored, tuple) and len(stored) == 3 and stored[0] is _PLAN_TAG:
        return (list(stored[1]), stored[2])
    return copy.deepcopy(stored)


@dataclass(frozen=True)
class PlanCachePolicy:
    enabled: bool
    max_entries: int
    ttl_s: float

    @classmethod
    def load(cls, config_path: Path | None = None) -> "PlanCachePolicy":
        raw: dict = {}
        target = config_path or Path(os.environ.get("REWB_CONFIG", "rewb_config.toml"))
        if target.is_file():
            try:
                with target.open("rb") as handle:
                    raw = tomllib.load(handle).get("planner_cache", {})
            except (OSError, tomllib.TOMLDecodeError):
                raw = {}
        enabled = os.environ.get("REWB_PLAN_CACHE_ENABLED", str(raw.get("enabled", True)))
        return cls(
            enabled=str(enabled).lower() in ("1", "true", "yes"),
            max_entries=int(os.environ.get("REWB_PLAN_CACHE_MAX_ENTRIES", raw.get("max_entries", 256))),
            ttl_s=float(os.environ.get("REWB_PLAN_CACHE_TTL_S", raw.get("ttl_s", 300.0))),
        )


class PlanMemoizer:
    """Thread-safe LRU with TTL. Returns isolated copies without deepcopy on plans."""

    def __init__(self, policy: PlanCachePolicy | None = None) -> None:
        self.policy = policy or PlanCachePolicy.load()
        self._store: OrderedDict[tuple, tuple[float, object]] = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get(self, key: tuple):
        if not self.policy.enabled or self.policy.max_entries <= 0:
            return None
        with self._lock:
            item = self._store.get(key)
            if item is None:
                self.misses += 1
                return None
            created_at, stored = item
            if time.monotonic() - created_at > self.policy.ttl_s:
                self._store.pop(key, None)
                self.misses += 1
                return None
            self._store.move_to_end(key)
            self.hits += 1
        return _thaw_cached_value(stored)

    def put(self, key: tuple, plan) -> None:
        if not self.policy.enabled or self.policy.max_entries <= 0:
            return
        frozen = _freeze_cached_value(plan)
        with self._lock:
            self._store[key] = (time.monotonic(), frozen)
            self._store.move_to_end(key)
            while len(self._store) > self.policy.max_entries:
                self._store.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


def _norm_metric(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    return round(float(value), 6)


def _node_shape_sig(node: object) -> str:
    nid = id(node)
    cached = _NODE_SIG_CACHE.get(nid)
    if cached is not None and cached[0] is node:
        return cached[1]
    ins_sig = ",".join(str(t) for t in node.ins)  # type: ignore[attr-defined]
    sig = f"{node.kind}|{ins_sig}|{node.out}|{node.execution_tier}"  # type: ignore[attr-defined]
    with _NODE_SIG_LOCK:
        if len(_NODE_SIG_CACHE) >= _MAX_NODE_SIG_CACHE:
            _NODE_SIG_CACHE.clear()
        _NODE_SIG_CACHE[nid] = (node, sig)
    return sig


def graph_fingerprint(nodes, costs: dict[str, float | None] | None = None,
                      p90s: dict[str, float | None] | None = None) -> str:
    """Changes whenever the enabled graph changes shape, tier, cost or p90.

    Pricing was missing from the key: promoting a plugin with a new cost, or
    swapping one node 1:1, left the fingerprint identical and the cache served
    the old plan at the old price (measured: cost 3.2 while the table said 1002).
    """
    if costs is None or p90s is None:
        # tools_re imports models/typed_graph and registers the whole graph:
        # kept out of module scope so plan_cache stays importable on its own.
        import tools_re

        if costs is None:
            costs = tools_re.TOOL_COST
        if p90s is None:
            p90s = tools_re.TOOL_P90
    # Fast path: compare raw node identity + raw cost/p90 tuples (~12us) before
    # formatting 80+ strings; any add/remove/swap/price change recomputes exactly.
    global _FP_FAST_CACHE
    fast = _FP_FAST_CACHE
    if fast is not None:
        f_names, f_ids, f_costs, f_p90s, f_fp = fast
        if len(nodes) == len(f_names):
            cur_ids = tuple(id(nodes.get(n)) for n in f_names)
            if cur_ids == f_ids:
                cur_costs = tuple(costs.get(n) for n in f_names)
                if cur_costs == f_costs:
                    cur_p90s = tuple(p90s.get(n) for n in f_names)
                    if cur_p90s == f_p90s:
                        return f_fp

    sorted_names = tuple(sorted(nodes))
    node_ids = tuple(id(nodes[n]) for n in sorted_names)
    raw_costs = tuple(costs.get(n) for n in sorted_names)
    raw_p90s = tuple(p90s.get(n) for n in sorted_names)
    parts = [
        f"{name}|{_node_shape_sig(nodes[name])}|{_norm_metric(c)}|{_norm_metric(p)}"
        for name, c, p in zip(sorted_names, raw_costs, raw_p90s, strict=False)
    ]
    fp = _fast_hex16("\n".join(parts).encode("utf-8"))
    _FP_FAST_CACHE = (sorted_names, node_ids, raw_costs, raw_p90s, fp)
    return fp


if __name__ == "__main__":
    from tools_re import TOOL_COST, TOOL_P90
    from typed_graph import REG

    nodes = REG.nodes
    base = graph_fingerprint(nodes)

    # A real node the price table knows about, so "promoted at a new price" is
    # reproducible instead of hypothetical.
    priced = [name for name in sorted(nodes) if name in TOOL_COST]
    probe = "audit_apk_manifest" if "audit_apk_manifest" in priced else (
        priced[0] if priced else sorted(nodes)[0])

    bumped_cost = dict(TOOL_COST)
    bumped_cost[probe] = 999.0
    fp_cost = graph_fingerprint(nodes, costs=bumped_cost)

    bumped_p90 = dict(TOOL_P90)
    bumped_p90[probe] = 12345.0
    fp_p90 = graph_fingerprint(nodes, p90s=bumped_p90)

    again = graph_fingerprint(nodes)

    checks = {
        "cost_move_changes_fp": fp_cost != base,
        "p90_move_changes_fp": fp_p90 != base,
        "same_data_same_fp": again == base,
    }
    print(f"1 base            {len(nodes)} nodes fp={base}")
    print(f"2 cost[{probe}]=999 -> fp={fp_cost} changed={checks['cost_move_changes_fp']}")
    print(f"3 p90[{probe}]=12345 -> fp={fp_p90} changed={checks['p90_move_changes_fp']}")
    print(f"4 rerun same input -> fp={again} same={checks['same_data_same_fp']}")
    print(f"PASS={all(checks.values())}")
    if not all(checks.values()):
        raise SystemExit(1)
