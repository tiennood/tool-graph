"""online_adaptation.py -- R5 online contextual bandits and trajectory distillation.

Pure Python 3.12 standard library + existing repo modules (`typed_graph`,
`cost_model`, `domains`, `hashing`) only.

Invariants:
  * ZERO hand-tuned scalar reward weights (`w1 * speed + w2 * success`),
    ZERO EMA, ZERO magic learning rates.
  * ContextualThompsonBandit uses exact Beta(1 + ok, 1 + fail) integer counts
    and strict `p90=None` refusal under latency budgets.
  * LinUCB uses exact disjoint ridge regression (A_a = I_d, lambda = 1.0,
    b_a = 0_d) via pure-stdlib Gauss-Jordan elimination and enforces
    unit-bounded empirical rewards in [0.0, 1.0].
  * TrajectoryDistiller discovers contiguous composable multi-step tool chains
    with exact port-chain subtyping and compiles them idempotently into
    callable Macro-Tool nodes in `Registry`, propagating highest execution_tier
    and summing constituent measured_p90 latencies (None if any constituent is
    unmeasured).
"""

import builtins
import hashlib
import importlib
import json
import math
import os
import random
from collections import Counter, defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal

import cost_model
import domains
from typed_graph import (
    TOP_DOMAIN,
    Domain,
    DomainLattice,
    Node,
    PortSpec,
    Registry,
    normalize,
    post_assert,
    product_is_subtype,
)

# --------------------------------------------------------------------------- #
# Context feature extraction
# --------------------------------------------------------------------------- #

_DEFAULT_DOMAIN_VOCAB: tuple[str, ...] = ("pe", "elf", "apk", "pdf", "zip", "artifact")

_MAGIC_DOMAINS: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "pe"),
    (b"\x7fELF", "elf"),
    (b"%PDF", "pdf"),
)

_EXT_DOMAINS: dict[str, str] = {
    ".exe": "pe",
    ".dll": "pe",
    ".sys": "pe",
    ".ocx": "pe",
    ".pe": "pe",
    ".elf": "elf",
    ".so": "elf",
    ".o": "elf",
    ".apk": "apk",
    ".pdf": "pdf",
    ".zip": "zip",
}


def _infer_domain_from_path(path: Path) -> str:
    if path.is_file():
        try:
            with path.open("rb") as fh:
                head = fh.read(8)
            for magic, dom in _MAGIC_DOMAINS:
                if head.startswith(magic):
                    return dom
            if head.startswith(b"PK\x03\x04"):
                return "apk" if path.suffix.lower() == ".apk" else "zip"
        except OSError:
            pass
    return _EXT_DOMAINS.get(path.suffix.lower(), "artifact")


def _resolve_domain_and_stats(
    path_or_domain: str | os.PathLike[str],
    size_bytes: int | None,
    packing_ratio: float | None,
    domain_vocab: Sequence[str],
) -> tuple[str, int, float]:
    vocab_set = set(domain_vocab)
    if isinstance(path_or_domain, os.PathLike):
        p = Path(path_or_domain)
        dom = _infer_domain_from_path(p)
        resolved_size = size_bytes if size_bytes is not None else (p.stat().st_size if p.is_file() else 0)
        resolved_pack = packing_ratio
        if resolved_pack is None:
            resolved_pack = _safe_file_packing(p) if p.is_file() else 0.0
        return dom, max(0, int(resolved_size)), _clamp_unit(resolved_pack)

    raw = str(path_or_domain).strip()
    lowered = raw.lower()
    if lowered in vocab_set:
        dom = lowered
        resolved_size = 0 if size_bytes is None else max(0, int(size_bytes))
        resolved_pack = 0.0 if packing_ratio is None else _clamp_unit(packing_ratio)
        return dom, resolved_size, resolved_pack

    # Domain tags like "pe:imports" map to their prefix when the prefix is in vocab.
    if ":" in lowered and not (len(lowered) >= 2 and lowered[1] == ":"):
        prefix = lowered.split(":", 1)[0]
        dom = prefix if prefix in vocab_set else lowered
        resolved_size = 0 if size_bytes is None else max(0, int(size_bytes))
        resolved_pack = 0.0 if packing_ratio is None else _clamp_unit(packing_ratio)
        return dom, resolved_size, resolved_pack

    p = Path(raw)
    if p.is_file() or os.sep in raw or "/" in raw or "." in raw:
        dom = _infer_domain_from_path(p)
        resolved_size = size_bytes if size_bytes is not None else (p.stat().st_size if p.is_file() else 0)
        resolved_pack = packing_ratio
        if resolved_pack is None:
            resolved_pack = _safe_file_packing(p) if p.is_file() else 0.0
        return dom, max(0, int(resolved_size)), _clamp_unit(resolved_pack)

    # Unrecognized domain string: keep as-is so one-hot yields all zeros.
    resolved_size = 0 if size_bytes is None else max(0, int(size_bytes))
    resolved_pack = 0.0 if packing_ratio is None else _clamp_unit(packing_ratio)
    return lowered, resolved_size, resolved_pack


def _safe_file_packing(path: Path) -> float:
    try:
        import hashing  # noqa: PLC0415

        return float(hashing.packing_ratio(path))
    except Exception:
        return 0.0


def _clamp_unit(value: float) -> float:
    if isinstance(value, bool):
        raise ValueError(f"boolean is not a valid numeric feature: {value!r}")
    val = float(value)
    if not math.isfinite(val):
        raise ValueError(f"non-finite numeric feature: {value!r}")
    if val < 0.0:
        return 0.0
    if val > 1.0:
        return 1.0
    return val


def extract_context_features(
    path_or_domain: str | os.PathLike[str],
    *,
    size_bytes: int | None = None,
    packing_ratio: float | None = None,
    domain_vocab: Sequence[str] = _DEFAULT_DOMAIN_VOCAB,
) -> list[float]:
    """Deterministic bounded feature vector in [0.0, 1.0]^(2 + len(domain_vocab) + 1).

    Layout: `[1.0 (bias)] + one_hot(domain) + [min(1.0, log1p(size)/32), packing_ratio]`.
    """
    dom, size, pack = _resolve_domain_and_stats(
        path_or_domain, size_bytes, packing_ratio, domain_vocab
    )
    one_hot = [1.0 if dom == entry else 0.0 for entry in domain_vocab]
    size_feat = min(1.0, math.log1p(size) / 32.0)
    return [1.0, *one_hot, size_feat, pack]


# --------------------------------------------------------------------------- #
# Shared budget filtering & p90 validation
# --------------------------------------------------------------------------- #


def _valid_p90(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        val = float(value)
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) and val > 0.0 else None


def _valid_nonneg_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        val = float(value)
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) and val >= 0.0 else None


def _filter_candidates_by_budget(
    candidates: Sequence[str],
    budget_s: float | None,
    p90_fn: Callable[[str], float | None] | None,
) -> tuple[list[str], dict[str, float]]:
    deduped = list(dict.fromkeys(candidates))
    if not deduped:
        raise ValueError("candidates must be non-empty")

    effective_p90_fn = p90_fn
    if budget_s is not None:
        if isinstance(budget_s, bool) or not math.isfinite(budget_s) or budget_s < 0.0:
            raise ValueError(f"invalid budget_s: {budget_s!r}")
        if effective_p90_fn is None:
            effective_p90_fn = cost_model.measured_p90

    p90_map: dict[str, float] = {}
    if effective_p90_fn is not None:
        for tool in deduped:
            val = _valid_p90(effective_p90_fn(tool))
            if val is not None:
                p90_map[tool] = val

    if budget_s is None:
        return deduped, p90_map

    feasible = [tool for tool in deduped if tool in p90_map and p90_map[tool] <= budget_s]
    if not feasible:
        raise ValueError(f"no feasible candidates within budget_s={budget_s!r}")
    return feasible, p90_map


# --------------------------------------------------------------------------- #
# Contextual Thompson Sampling Bandit
# --------------------------------------------------------------------------- #


class ContextualThompsonBandit:
    """Exact conjugate Beta-Bernoulli contextual bandit.

    Posterior for `(ctx_key, tool)` is strictly `Beta(1 + ok, 1 + fail)`
    from exact integer outcome counts, with optional strict `p90=None` refusal
    when a latency budget is enforced.
    """

    def __init__(self, *, seed: int | None = None) -> None:
        self.ok: dict[tuple[str, str], int] = defaultdict(int)
        self.fail: dict[tuple[str, str], int] = defaultdict(int)
        self.findings_yield: dict[tuple[str, str], int] = defaultdict(int)
        self.latencies: dict[str, list[float]] = defaultdict(list)
        self._rng = random.Random(seed)
        self._version: int = 0

    def counts(self, ctx_key: str, tool: str) -> tuple[int, int]:
        key = (ctx_key, tool)
        return self.ok[key], self.fail[key]

    def posterior_mean(self, ctx_key: str, tool: str) -> float:
        ok_cnt, fail_cnt = self.counts(ctx_key, tool)
        return (1 + ok_cnt) / (2 + ok_cnt + fail_cnt)

    def information_gain(
        self,
        ctx_key: str,
        tool: str,
        *,
        p90_fn: Callable[[str], float | None] | None = None,
    ) -> float | None:
        """Zero-weight Cost-Normalized Information Gain: findings_yield / (runs * log2(1 + p90))."""
        key = (ctx_key, tool)
        runs = self.ok.get(key, 0) + self.fail.get(key, 0)
        if runs <= 0:
            return None
        fn = p90_fn if p90_fn is not None else cost_model.measured_p90
        p90 = _valid_p90(fn(tool))
        if p90 is None:
            return None
        unit_cost = cost_model.derive_cost(p90)
        if not math.isfinite(unit_cost) or unit_cost <= 0.0:
            return None
        return self.findings_yield.get(key, 0) / (runs * unit_cost)

    def select_enrichment(
        self,
        ctx_key: str,
        candidates: Sequence[str],
        *,
        budget_s: float | None = None,
        p90_fn: Callable[[str], float | None] | None = None,
    ) -> list[str]:
        """Rank enrichment tools: unexplored first by lowest p90, then by (-ig, p90, tool).

        Strictly refuses any candidate with `p90 is None` (or `p90 > budget_s`).
        """
        eff_p90 = p90_fn if p90_fn is not None else cost_model.measured_p90
        feasible, p90_map = _filter_candidates_by_budget(candidates, budget_s, eff_p90)
        priced = [tool for tool in feasible if tool in p90_map]
        if not priced:
            raise ValueError("no priceable enrichment candidates available")

        unseen: list[tuple[float, str]] = []
        observed: list[tuple[float, float, str]] = []
        for tool in priced:
            p90 = p90_map[tool]
            ig = self.information_gain(ctx_key, tool, p90_fn=lambda _t, _p=p90: _p)
            if ig is None:
                unseen.append((p90, tool))
            else:
                observed.append((-ig, p90, tool))
        unseen.sort()
        observed.sort()
        return [tool for _, tool in unseen] + [tool for _, _, tool in observed]

    def empirical_p90(self, tool: str) -> float | None:
        samples = sorted(self.latencies.get(tool, ()))
        n = len(samples)
        if n == 0:
            return None
        k = (9 * n + 9) // 10
        return samples[k - 1]

    def select(
        self,
        ctx_key: str,
        candidates: Sequence[str],
        *,
        rng: random.Random | None = None,
        budget_s: float | None = None,
        p90_fn: Callable[[str], float | None] | None = None,
    ) -> str:
        feasible, p90_map = _filter_candidates_by_budget(candidates, budget_s, p90_fn)
        sampler = rng if rng is not None else self._rng

        best_key: tuple[float, float, str] | None = None
        winner = feasible[0]
        use_p90_tie = p90_fn is not None or budget_s is not None
        for tool in feasible:
            ok_cnt, fail_cnt = self.counts(ctx_key, tool)
            theta = sampler.betavariate(1 + ok_cnt, 1 + fail_cnt)
            p90_tie = p90_map.get(tool, math.inf) if use_p90_tie else 0.0
            score_key = (-theta, p90_tie, tool)
            if best_key is None or score_key < best_key:
                best_key = score_key
                winner = tool
        return winner

    def update(
        self,
        ctx_key: str,
        tool: str,
        *,
        ok: bool,
        latency_s: float | None = None,
        complete: bool = True,
        findings_count: int = 0,
    ) -> None:
        key = (ctx_key, tool)
        if ok and complete:
            self.ok[key] += 1
            if not isinstance(findings_count, bool) and int(findings_count) > 0:
                self.findings_yield[key] += int(findings_count)
        else:
            self.fail[key] += 1

        if ok and complete and latency_s is not None:
            valid_lat = _valid_nonneg_float(latency_s)
            if valid_lat is not None:
                self.latencies[tool].append(valid_lat)
        self._version += 1

    def save(self, path: str | Path) -> None:
        dest = Path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        keys = sorted(set(self.ok) | set(self.fail) | set(self.findings_yield))
        lines: list[str] = []
        for ctx_key, tool in keys:
            rec = {
                "type": "arm",
                "ctx_key": ctx_key,
                "tool": tool,
                "ok": int(self.ok[(ctx_key, tool)]),
                "fail": int(self.fail[(ctx_key, tool)]),
            }
            fy = int(self.findings_yield.get((ctx_key, tool), 0))
            if fy > 0:
                rec["findings_yield"] = fy
            lines.append(json.dumps(rec, sort_keys=True))
        for tool in sorted(self.latencies):
            samples = self.latencies[tool]
            if samples:
                lines.append(
                    json.dumps(
                        {"type": "latency", "tool": tool, "samples": list(samples)},
                        sort_keys=True,
                    )
                )
        dest.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "ContextualThompsonBandit":
        src = Path(path)
        bandit = cls()
        if not src.exists():
            raise FileNotFoundError(src)
        for line in src.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            row = json.loads(stripped)
            rec_type = row.get("type", "arm")
            if rec_type == "arm":
                key = (str(row["ctx_key"]), str(row["tool"]))
                bandit.ok[key] = int(row.get("ok", 0))
                bandit.fail[key] = int(row.get("fail", 0))
                fy = int(row.get("findings_yield", 0))
                if fy > 0:
                    bandit.findings_yield[key] = fy
            elif rec_type == "latency":
                tool = str(row["tool"])
                for sample in row.get("samples", []):
                    val = _valid_nonneg_float(sample)
                    if val is not None:
                        bandit.latencies[tool].append(val)
        bandit._version += 1
        return bandit


# --------------------------------------------------------------------------- #
# Disjoint Ridge LinUCB Bandit (pure stdlib Gauss-Jordan matrix inversion)
# --------------------------------------------------------------------------- #


def _invert_matrix(matrix: Sequence[Sequence[float]]) -> list[list[float]]:
    """Invert a square non-singular matrix using Gauss-Jordan with partial pivoting."""
    n = len(matrix)
    if n == 0:
        raise ValueError("cannot invert empty matrix")
    aug: list[list[float]] = []
    inv: list[list[float]] = []
    for i, row in enumerate(matrix):
        if len(row) != n:
            raise ValueError("matrix must be square")
        aug.append([float(v) for v in row])
        inv.append([1.0 if i == j else 0.0 for j in range(n)])

    for col in range(n):
        pivot_row = max(range(col, n), key=lambda r: abs(aug[r][col]))
        pivot_val = aug[pivot_row][col]
        if abs(pivot_val) <= 1e-12:
            raise ValueError("matrix is singular or ill-conditioned")
        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]
            inv[col], inv[pivot_row] = inv[pivot_row], inv[col]

        diag = aug[col][col]
        for j in range(n):
            aug[col][j] /= diag
            inv[col][j] /= diag

        for r in range(n):
            if r == col:
                continue
            factor = aug[r][col]
            if factor == 0.0:
                continue
            for j in range(n):
                aug[r][j] -= factor * aug[col][j]
                inv[r][j] -= factor * inv[col][j]

    return inv


def _validate_feature_vector(x: Sequence[float], expected_dim: int | None) -> list[float]:
    vec: list[float] = []
    for v in x:
        if isinstance(v, bool):
            raise ValueError(f"boolean not allowed in feature vector: {v!r}")
        f = float(v)
        if not math.isfinite(f):
            raise ValueError(f"non-finite feature value: {v!r}")
        vec.append(f)
    if not vec:
        raise ValueError("feature vector must be non-empty")
    if expected_dim is not None and len(vec) != expected_dim:
        raise ValueError(f"feature dimension mismatch: expected {expected_dim}, got {len(vec)}")
    return vec


class LinUCB:
    """Disjoint ridge linear UCB bandit (`A_a = I_d` prior, `lambda = 1.0`, `b_a = 0_d`)."""

    def __init__(self, n_features: int | None = None, *, d: int | None = None) -> None:
        dim = n_features if n_features is not None else d
        if dim is not None:
            if isinstance(dim, bool) or int(dim) <= 0:
                raise ValueError(f"n_features must be a positive integer, got {dim!r}")
            dim = int(dim)
        self.n_features: int | None = dim
        self.A: dict[str, list[list[float]]] = {}
        self.b: dict[str, list[float]] = {}
        self.counts: dict[str, int] = defaultdict(int)

    @staticmethod
    def _identity(dim: int) -> list[list[float]]:
        return [[1.0 if i == j else 0.0 for j in range(dim)] for i in range(dim)]

    def _resolve_dim(self, x: Sequence[float]) -> list[float]:
        vec = _validate_feature_vector(x, self.n_features)
        if self.n_features is None:
            self.n_features = len(vec)
        return vec

    def _ensure_arm(self, tool: str, dim: int) -> None:
        if tool not in self.A:
            self.A[tool] = self._identity(dim)
            self.b[tool] = [0.0] * dim

    def score(
        self,
        tool: str,
        x: Sequence[float],
        *,
        alpha: float = 1.0,
    ) -> tuple[float, float, float]:
        if isinstance(alpha, bool) or not math.isfinite(alpha) or alpha < 0.0:
            raise ValueError(f"alpha must be finite and >= 0, got {alpha!r}")
        vec = self._resolve_dim(x)
        dim = len(vec)

        if tool in self.A:
            a_mat = self.A[tool]
            b_vec = self.b[tool]
            a_inv = _invert_matrix(a_mat)
            theta = [
                sum(a_inv[i][j] * b_vec[j] for j in range(dim))
                for i in range(dim)
            ]
            mean = sum(theta[i] * vec[i] for i in range(dim))
            a_inv_x = [
                sum(a_inv[i][j] * vec[j] for j in range(dim))
                for i in range(dim)
            ]
            var = max(0.0, sum(vec[i] * a_inv_x[i] for i in range(dim)))
        else:
            # Exact prior A = I_d, b = 0_d -> theta = 0, x^T I^{-1} x = ||x||^2.
            mean = 0.0
            var = sum(v * v for v in vec)

        uncertainty = math.sqrt(var)
        ucb = mean + float(alpha) * uncertainty
        return ucb, mean, uncertainty

    def select(
        self,
        x: Sequence[float],
        candidates: Sequence[str],
        *,
        alpha: float = 1.0,
        budget_s: float | None = None,
        p90_fn: Callable[[str], float | None] | None = None,
    ) -> str:
        feasible, p90_map = _filter_candidates_by_budget(candidates, budget_s, p90_fn)
        best_key: tuple[float, float, str] | None = None
        winner = feasible[0]
        use_p90_tie = p90_fn is not None or budget_s is not None
        for tool in feasible:
            ucb, _mean, _unc = self.score(tool, x, alpha=alpha)
            p90_tie = p90_map.get(tool, math.inf) if use_p90_tie else 0.0
            score_key = (-ucb, p90_tie, tool)
            if best_key is None or score_key < best_key:
                best_key = score_key
                winner = tool
        return winner

    def update(self, tool: str, x: Sequence[float], reward: float) -> None:
        if isinstance(reward, bool):
            raise ValueError(f"reward must be a float in [0.0, 1.0], got {reward!r}")
        r = float(reward)
        if not math.isfinite(r) or r < 0.0 or r > 1.0:
            raise ValueError(f"reward must be an empirical unit-bounded metric in [0.0, 1.0], got {reward!r}")

        vec = self._resolve_dim(x)
        dim = len(vec)
        self._ensure_arm(tool, dim)
        a_mat = self.A[tool]
        b_vec = self.b[tool]
        for i in range(dim):
            xi = vec[i]
            b_vec[i] += r * xi
            row = a_mat[i]
            for j in range(dim):
                row[j] += xi * vec[j]
        self.counts[tool] += 1

    def save(self, path: str | Path) -> None:
        dest = Path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "n_features": self.n_features,
            "A": {k: self.A[k] for k in sorted(self.A)},
            "b": {k: self.b[k] for k in sorted(self.b)},
            "counts": {k: int(self.counts[k]) for k in sorted(self.counts)},
        }
        dest.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "LinUCB":
        src = Path(path)
        payload = json.loads(src.read_text(encoding="utf-8"))
        bandit = cls(n_features=payload.get("n_features"))
        raw_a = payload.get("A") or {}
        raw_b = payload.get("b") or {}
        if set(raw_a) != set(raw_b):
            raise ValueError("LinUCB state mismatch between A and b arm keys")

        dim = bandit.n_features
        for tool, mat in raw_a.items():
            if not isinstance(mat, list) or not mat:
                raise ValueError(f"invalid matrix A for arm {tool!r}")
            if dim is None:
                dim = len(mat)
                bandit.n_features = dim
            if len(mat) != dim:
                raise ValueError(
                    f"matrix A row count mismatch for arm {tool!r}: expected {dim}, got {len(mat)}"
                )
            parsed_mat: list[list[float]] = []
            for row in mat:
                if not isinstance(row, list) or len(row) != dim:
                    raise ValueError(
                        f"matrix A column count mismatch for arm {tool!r}: expected {dim}"
                    )
                parsed_mat.append(_validate_feature_vector(row, dim))
            bandit.A[str(tool)] = parsed_mat

        for tool, vec in raw_b.items():
            if not isinstance(vec, list):
                raise ValueError(f"invalid vector b for arm {tool!r}")
            if dim is None:
                dim = len(vec)
                bandit.n_features = dim
            bandit.b[str(tool)] = _validate_feature_vector(vec, dim)

        for tool, cnt in (payload.get("counts") or {}).items():
            bandit.counts[str(tool)] = int(cnt)
        return bandit


# --------------------------------------------------------------------------- #
# Trajectory Distillation & Macro-Tool Compilation
# --------------------------------------------------------------------------- #


BindingRef = tuple[Literal["in", "step"], int]


@dataclass(frozen=True)
class TrajectoryStep:
    tool: str
    in_ports: tuple[PortSpec, ...]
    out_port: PortSpec
    ok: bool
    latency_s: float


@dataclass(frozen=True)
class TrajectoryRecord:
    pattern_key: str
    steps: tuple[TrajectoryStep, ...]
    bindings_template: tuple[tuple[str, tuple[BindingRef, ...]], ...]
    ok: bool


@dataclass(frozen=True)
class MacroToolSpec:
    name: str
    pattern_key: str
    tool_sequence: tuple[str, ...]
    bindings_template: tuple[tuple[str, tuple[BindingRef, ...]], ...]
    in_ports: tuple[PortSpec, ...]
    out_port: PortSpec
    support_count: int
    execution_tier: str


_TIER_RANK: dict[str, int] = {
    "fast_static": 0,
    "heavy_static": 1,
    "dynamic": 2,
}


def _tier_rank(tier: str) -> int:
    if tier in _TIER_RANK:
        return _TIER_RANK[tier]
    return 1 if tier != "fast_static" else 0


def _highest_tier(tiers: Sequence[str]) -> str:
    if not tiers:
        return "fast_static"
    return max(tiers, key=_tier_rank)


def _default_lattice() -> DomainLattice:
    parent = {
        **domains.PARENT,
        TOP_DOMAIN: domains.ROOT,
        "pe:sections": "pe",
        "pe:imports": "pe",
        "elf:imports": "elf",
        "elf:sections": "elf",
        "elf:disasm": "elf",
        "apk:manifest": "apk",
        "findings": domains.ROOT,
        "sig:findings": domains.ROOT,
    }
    return DomainLattice(parent, {}, {})


def _port_to_annotation(port: PortSpec) -> Any:
    """Reconstruct a type annotation from `PortSpec` so `parse_port` preserves `dom`."""
    py = port.py
    _, _, markers = normalize(py)
    dom_markers = [m for m in markers if isinstance(m, Domain)]
    if dom_markers and dom_markers[-1].name == port.dom:
        return py
    if port.dom == TOP_DOMAIN and not dom_markers:
        return py
    return Annotated[py, Domain(port.dom)]


def _serialize_type(t: Any) -> dict[str, Any]:
    leaf, is_container, markers = normalize(t)
    dom_marker = next((m.name for m in reversed(markers) if isinstance(m, Domain)), None)
    if leaf is Any:
        mod, qual = "typing", "Any"
    else:
        mod = getattr(leaf, "__module__", "builtins") or "builtins"
        qual = getattr(leaf, "__qualname__", getattr(leaf, "__name__", ""))
        if not qual or "<locals>" in qual:
            # NewType / local class fallback
            name = getattr(leaf, "__name__", "")
            super_t = getattr(leaf, "__supertype__", None)
            if super_t is not None:
                return {
                    "kind": "newtype",
                    "name": name,
                    "module": mod,
                    "super": _serialize_type(super_t),
                    "is_container": is_container,
                    "annotated_dom": dom_marker,
                }
            mod, qual = "builtins", "object"
    return {
        "kind": "type",
        "module": mod,
        "qualname": qual,
        "is_container": is_container,
        "annotated_dom": dom_marker,
    }


def _deserialize_type(data: dict[str, Any]) -> Any:
    kind = data.get("kind", "type")
    is_container = bool(data.get("is_container", False))
    dom_marker = data.get("annotated_dom")

    if kind == "newtype":
        mod_name = data.get("module", "")
        nt_name = data.get("name", "")
        obj = None
        if mod_name and nt_name:
            try:
                mod = importlib.import_module(mod_name)
                obj = getattr(mod, nt_name, None)
            except Exception:
                obj = None
        if obj is None:
            obj = _deserialize_type(data["super"])
    else:
        mod_name = data.get("module", "builtins")
        qual = data.get("qualname", "object")
        if mod_name == "typing" and qual == "Any":
            obj = Any
        elif mod_name == "builtins" and hasattr(builtins, qual):
            obj = getattr(builtins, qual)
        else:
            obj = Any
            try:
                cur: Any = importlib.import_module(mod_name)
                for attr in qual.split("."):
                    cur = getattr(cur, attr)
                obj = cur
            except Exception:
                obj = Any

    if is_container:
        obj = list[obj]  # type: ignore[valid-type]
    if dom_marker is not None:
        obj = Annotated[obj, Domain(dom_marker)]
    return obj


def _serialize_port(port: PortSpec) -> dict[str, Any]:
    return {"py": _serialize_type(port.py), "dom": port.dom}


def _deserialize_port(data: dict[str, Any]) -> PortSpec:
    return PortSpec(_deserialize_type(data["py"]), str(data.get("dom", TOP_DOMAIN)))


def _port_signature(port: PortSpec) -> tuple[Any, str]:
    return (port.py, port.dom)


def _most_specific_port(ports: Sequence[PortSpec], lattice: DomainLattice) -> PortSpec | None:
    """Find a port among `ports` that is a subtype of every port in `ports`."""
    for cand in ports:
        if all(product_is_subtype(cand, other, lattice) for other in ports):
            return cand
    return None


def _extract_composable_slice(
    record: TrajectoryRecord,
    start: int,
    length: int,
    lattice: DomainLattice,
) -> tuple[
    tuple[str, ...],
    tuple[tuple[str, tuple[BindingRef, ...]], ...],
    tuple[PortSpec, ...],
    PortSpec,
] | None:
    end = start + length
    steps = record.steps
    bindings = record.bindings_template

    # Map external sources (either ("in", idx) or ("step", idx < start)) -> new ("in", new_idx)
    ext_map: dict[tuple[str, int], int] = {}
    ext_consumers: dict[int, list[PortSpec]] = defaultdict(list)
    ext_fixed_port: dict[int, PortSpec] = {}
    new_bindings: list[tuple[str, tuple[BindingRef, ...]]] = []
    deps: list[set[int]] = [set() for _ in range(length)]

    for k in range(length):
        orig_idx = start + k
        step = steps[orig_idx]
        tool_name, refs = bindings[orig_idx]
        if tool_name != step.tool or len(refs) != len(step.in_ports):
            return None

        mapped_refs: list[BindingRef] = []
        for arg_pos, (ref_kind, ref_idx) in enumerate(refs):
            want_port = step.in_ports[arg_pos]
            if ref_kind == "step":
                if ref_idx < 0 or ref_idx >= orig_idx:
                    return None
                if ref_idx >= start:
                    local_src = ref_idx - start
                    prod_port = steps[ref_idx].out_port
                    if not product_is_subtype(prod_port, want_port, lattice):
                        return None
                    mapped_refs.append(("step", local_src))
                    deps[local_src].add(k)
                    continue
                # Prior step before the slice acts as an external input.
                ext_key = ("step", ref_idx)
                if ext_key not in ext_map:
                    in_idx = len(ext_map)
                    ext_map[ext_key] = in_idx
                    ext_fixed_port[in_idx] = steps[ref_idx].out_port
                else:
                    in_idx = ext_map[ext_key]
                if not product_is_subtype(ext_fixed_port[in_idx], want_port, lattice):
                    return None
                mapped_refs.append(("in", in_idx))
            elif ref_kind == "in":
                if ref_idx < 0:
                    return None
                ext_key = ("in", ref_idx)
                if ext_key not in ext_map:
                    in_idx = len(ext_map)
                    ext_map[ext_key] = in_idx
                else:
                    in_idx = ext_map[ext_key]
                ext_consumers[in_idx].append(want_port)
                mapped_refs.append(("in", in_idx))
            else:
                return None

        new_bindings.append((tool_name, tuple(mapped_refs)))

    # Every step in [0, length - 1] must reach the final step (length - 1) so
    # unrelated concatenated tool runs are never merged into a fake macro.
    can_reach_end = [False] * length
    can_reach_end[length - 1] = True
    for k in range(length - 2, -1, -1):
        if any(can_reach_end[nxt] for nxt in deps[k]):
            can_reach_end[k] = True
    if not all(can_reach_end):
        return None

    # Resolve each macro input's PortSpec.
    in_ports: list[PortSpec] = []
    for in_idx in range(len(ext_map)):
        if in_idx in ext_fixed_port:
            in_ports.append(ext_fixed_port[in_idx])
        else:
            port = _most_specific_port(ext_consumers[in_idx], lattice)
            if port is None:
                return None
            in_ports.append(port)

    tool_seq = tuple(steps[start + k].tool for k in range(length))
    out_port = steps[end - 1].out_port
    return tool_seq, tuple(new_bindings), tuple(in_ports), out_port


def _macro_name(
    pattern_key: str,
    tool_sequence: tuple[str, ...],
    bindings_template: tuple[tuple[str, tuple[BindingRef, ...]], ...],
    in_ports: tuple[PortSpec, ...],
    out_port: PortSpec,
) -> str:
    payload = json.dumps(
        {
            "pattern_key": pattern_key,
            "tools": list(tool_sequence),
            "bindings": [[t, [[k, i] for k, i in refs]] for t, refs in bindings_template],
            "in_ports": [str(p) for p in in_ports],
            "out_port": str(out_port),
        },
        sort_keys=True,
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:10]
    head = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in tool_sequence[0])[:16]
    tail = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in tool_sequence[-1])[:16]
    return f"macro_{head}_to_{tail}_{digest}"


def compile_macro(
    spec: MacroToolSpec,
    registry: Registry,
    *,
    cost_table: dict | None = None,
    p90_table: dict | None = None,
) -> Node:
    """Idempotently compile a `MacroToolSpec` into a callable `Node` in `registry`."""
    if spec.name in registry.nodes:
        return registry.nodes[spec.name]

    if not spec.tool_sequence:
        raise ValueError("tool_sequence must be non-empty")

    if len(spec.bindings_template) != len(spec.tool_sequence):
        raise ValueError("bindings_template length must match tool_sequence length")

    for tool_name in spec.tool_sequence:
        if tool_name not in registry.nodes:
            raise KeyError(f"constituent tool {tool_name!r} not in registry")

    n_inputs = len(spec.in_ports)
    for step_idx, ((step_tool, bind_refs), expected_tool) in enumerate(
        zip(spec.bindings_template, spec.tool_sequence, strict=False)
    ):
        if step_tool != expected_tool:
            raise ValueError(
                f"bindings_template[{step_idx}] tool {step_tool!r} != tool_sequence[{step_idx}] {expected_tool!r}"
            )
        expected_ins = registry.nodes[step_tool].ins
        if len(bind_refs) != len(expected_ins):
            raise ValueError(
                f"bindings_template[{step_idx}] ({step_tool}) expected {len(expected_ins)} args, got {len(bind_refs)}"
            )
        for kind, idx in bind_refs:
            if isinstance(idx, bool) or not isinstance(idx, int):
                raise ValueError(f"invalid BindingRef index {idx!r} in step {step_idx}")
            if kind == "in":
                if not (0 <= idx < n_inputs):
                    raise ValueError(
                        f"BindingRef ('in', {idx}) out of bounds [0, {n_inputs}) in step {step_idx}"
                    )
            elif kind == "step":
                if not (0 <= idx < step_idx):
                    raise ValueError(
                        f"BindingRef ('step', {idx}) out of bounds [0, {step_idx}) in step {step_idx}"
                    )
            else:
                raise ValueError(f"invalid BindingRef kind {kind!r} in step {step_idx}")

    constituent_tiers = [registry.nodes[t].execution_tier for t in spec.tool_sequence]
    tier = _highest_tier([*constituent_tiers, spec.execution_tier])

    # Compute macro p90 and derived cost BEFORE mutating any external tables.
    if p90_table is not None:
        constituent_p90s = [_valid_p90(p90_table.get(t)) for t in spec.tool_sequence]
    else:
        constituent_p90s = [cost_model.measured_p90(t) for t in spec.tool_sequence]

    if any(p is None for p in constituent_p90s):
        macro_p90: float | None = None
        derived_cost: float | None = None
    else:
        macro_p90 = sum(p for p in constituent_p90s if p is not None)
        derived_cost = cost_model.derive_cost(macro_p90)

    bindings_template = spec.bindings_template
    expected_arity = len(spec.in_ports)

    def macro_fn(*args: Any) -> Any:
        if len(args) != expected_arity:
            raise TypeError(
                f"{spec.name}() takes {expected_arity} positional arguments but {len(args)} were given"
            )
        step_outputs: list[Any] = []
        for tool_name, bind_refs in bindings_template:
            sub_node = registry.nodes[tool_name]
            if sub_node.fn is None:
                raise RuntimeError(f"constituent tool {tool_name!r} has no callable fn")
            call_args = []
            for kind, idx in bind_refs:
                if kind == "in":
                    call_args.append(args[idx])
                elif kind == "step":
                    call_args.append(step_outputs[idx])
                else:
                    raise ValueError(f"invalid BindingRef kind {kind!r}")
            raw_out = sub_node.fn(*call_args)
            checked_out = post_assert(sub_node, raw_out)
            step_outputs.append(checked_out)
        return step_outputs[-1]

    annotations: dict[str, Any] = {
        f"arg_{idx}": _port_to_annotation(port)
        for idx, port in enumerate(spec.in_ports)
    }
    annotations["return"] = _port_to_annotation(spec.out_port)

    macro_fn.__name__ = spec.name
    macro_fn.__qualname__ = spec.name
    macro_fn.__annotations__ = annotations
    macro_fn.__doc__ = (
        f"Distilled macro ({spec.pattern_key}): {' -> '.join(spec.tool_sequence)}"
    )

    registry.tool(tier=tier)(macro_fn)

    # Commit p90/cost updates only after registry.tool() succeeds.
    if p90_table is not None:
        p90_table[spec.name] = macro_p90
        if cost_table is not None:
            if derived_cost is None:
                cost_table.pop(spec.name, None)
            else:
                cost_table[spec.name] = derived_cost
    else:
        import tools_re  # noqa: PLC0415

        tools_re.TOOL_P90[spec.name] = macro_p90
        target_costs = cost_table if cost_table is not None else tools_re.TOOL_COST
        if derived_cost is None:
            target_costs.pop(spec.name, None)
        else:
            target_costs[spec.name] = derived_cost

    return registry.nodes[spec.name]


def _parse_binding_kind(kind: Any) -> Literal["in", "step"]:
    if kind == "in":
        return "in"
    if kind == "step":
        return "step"
    raise ValueError(f"invalid BindingRef kind: {kind!r}")


class TrajectoryDistiller:
    """Observes execution trajectories, discovers recurring composable subchains,
    and compiles them into callable Macro-Tool nodes."""

    def __init__(
        self,
        *,
        lattice: DomainLattice | None = None,
        registry: Registry | None = None,
    ) -> None:
        self.records: list[TrajectoryRecord] = []
        self._lattice = lattice
        self._registry = registry

    def observe(self, record: TrajectoryRecord) -> None:
        self.records.append(record)

    def discover_candidates(
        self,
        *,
        min_len: int = 4,
        max_len: int = 5,
        min_support: int = 3,
        lattice: DomainLattice | None = None,
        registry: Registry | None = None,
    ) -> list[MacroToolSpec]:
        if min_len < 1 or max_len < min_len or min_support < 1:
            raise ValueError(
                f"invalid parameters: min_len={min_len}, max_len={max_len}, min_support={min_support}"
            )
        lat = lattice or self._lattice or _default_lattice()
        reg = registry or self._registry

        counts: Counter[tuple[Any, ...]] = Counter()
        samples: dict[tuple[Any, ...], tuple[str, tuple[str, ...], tuple[tuple[str, tuple[BindingRef, ...]], ...], tuple[PortSpec, ...], PortSpec]] = {}

        for rec in self.records:
            if not rec.ok or not rec.steps:
                continue
            if not all(step.ok for step in rec.steps):
                continue
            if len(rec.bindings_template) != len(rec.steps):
                continue

            n_steps = len(rec.steps)
            for length in range(min_len, min_len + (max_len - min_len) + 1):
                if length > n_steps:
                    break
                for start in range(n_steps - length + 1):
                    extracted = _extract_composable_slice(rec, start, length, lat)
                    if extracted is None:
                        continue
                    tool_seq, bind_tpl, in_ports, out_port = extracted
                    key = (
                        rec.pattern_key,
                        tool_seq,
                        bind_tpl,
                        tuple(_port_signature(p) for p in in_ports),
                        _port_signature(out_port),
                    )
                    counts[key] += 1
                    if key not in samples:
                        samples[key] = (rec.pattern_key, tool_seq, bind_tpl, in_ports, out_port)

        specs: list[MacroToolSpec] = []
        for key, support in counts.items():
            if support < min_support:
                continue
            pattern_key, tool_seq, bind_tpl, in_ports, out_port = samples[key]
            name = _macro_name(pattern_key, tool_seq, bind_tpl, in_ports, out_port)
            if reg is not None:
                tiers = [
                    reg.nodes[t].execution_tier if t in reg.nodes else "fast_static"
                    for t in tool_seq
                ]
                tier = _highest_tier(tiers)
            else:
                tier = "fast_static"
            specs.append(
                MacroToolSpec(
                    name=name,
                    pattern_key=pattern_key,
                    tool_sequence=tool_seq,
                    bindings_template=bind_tpl,
                    in_ports=in_ports,
                    out_port=out_port,
                    support_count=support,
                    execution_tier=tier,
                )
            )

        specs.sort(key=lambda s: (-s.support_count, -len(s.tool_sequence), s.pattern_key, s.name))
        return specs

    @staticmethod
    def compile_macro(
        spec: MacroToolSpec,
        registry: Registry,
        *,
        cost_table: dict | None = None,
        p90_table: dict | None = None,
    ) -> Node:
        return compile_macro(spec, registry, cost_table=cost_table, p90_table=p90_table)

    def save(self, path: str | Path) -> None:
        dest = Path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        serialized_records = []
        for rec in self.records:
            serialized_records.append(
                {
                    "pattern_key": rec.pattern_key,
                    "ok": rec.ok,
                    "steps": [
                        {
                            "tool": step.tool,
                            "in_ports": [_serialize_port(p) for p in step.in_ports],
                            "out_port": _serialize_port(step.out_port),
                            "ok": step.ok,
                            "latency_s": step.latency_s,
                        }
                        for step in rec.steps
                    ],
                    "bindings_template": [
                        [tool, [[kind, idx] for kind, idx in refs]]
                        for tool, refs in rec.bindings_template
                    ],
                }
            )
        dest.write_text(json.dumps({"records": serialized_records}, indent=2), encoding="utf-8")

    @classmethod
    def load(
        cls,
        path: str | Path,
        *,
        lattice: DomainLattice | None = None,
        registry: Registry | None = None,
    ) -> "TrajectoryDistiller":
        src = Path(path)
        payload = json.loads(src.read_text(encoding="utf-8"))
        distiller = cls(lattice=lattice, registry=registry)
        for row in payload.get("records", []):
            steps = tuple(
                TrajectoryStep(
                    tool=str(s["tool"]),
                    in_ports=tuple(_deserialize_port(p) for p in s["in_ports"]),
                    out_port=_deserialize_port(s["out_port"]),
                    ok=bool(s["ok"]),
                    latency_s=float(s["latency_s"]),
                )
                for s in row["steps"]
            )
            bindings_template = tuple(
                (
                    str(tool),
                    tuple(
                        (_parse_binding_kind(kind), int(idx))
                        for kind, idx in refs
                    ),
                )
                for tool, refs in row["bindings_template"]
            )
            distiller.observe(
                TrajectoryRecord(
                    pattern_key=str(row["pattern_key"]),
                    steps=steps,
                    bindings_template=bindings_template,
                    ok=bool(row["ok"]),
                )
            )
        return distiller
