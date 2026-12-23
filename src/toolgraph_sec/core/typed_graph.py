"""typed_graph.py -- static derivation of a planning graph from Python annotations.

ONE registry of typed callables yields four things (no hand-authoring):

  1. type lattice    subtyping closure: NewType chains, MRO, Annotated refinements
  2. adapter edges   registered conversions, lifted elementwise over containers
  3. post_assert     output validated against the declared return type
  4. evidence bus    one ExecutionEvidence feeding effect counts + adapter stats + conformal cost

Design rules encoded here (each one fixes a real failure mode):

  * PostEmpty != ContractViolation. A scan that finds nothing returns []. That is a
    valid empty result, not a schema breach. Cardinality lives in `Annotated[...,
    NonEmpty()]` as a PLANNING claim; validation never consults it.
  * Effect invalidation is a soft, scoped, self-healing FREQUENCY -- never a hard
    delete. A tool that barfs once keeps its node and the count climbs back on the
    next successes. Counting, not an EMA: a learning rate is a guess about how
    fast the world changes, and 1/k is already the shape of the answer.
  * Adapter fidelity is field PRESERVATION (|in & out| / |in|), not field COUNT
    (len(out)/len(in)). A rename-everything adapter scores 1.0 under the count
    metric while losing every field.
  * A conformal bound needs the prediction it is scored against, hence
    pred_p90_latency on every event. Coverage comes from the rank
    ceil((n+1)(1-alpha)), so there is nothing to adapt and no step size to pick.
"""
import importlib
import importlib.util
import json
import math
import sys
import threading
from collections import defaultdict
from collections.abc import Callable, Sequence
from collections.abc import Sequence as ABCSequence
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal, NewType, get_args, get_origin, get_type_hints

from pydantic import BaseModel, TypeAdapter, ValidationError

# --------------------------------------------------------------------------- #
# planning metadata: lives inside Annotated, never enforced by validation
# --------------------------------------------------------------------------- #


class NonEmpty:
    """Planning claim: this port should carry cardinality >= 1.

    NOT a validation constraint. Consumers use it as a prior on P_effect_holds;
    an empty result still validates and still feeds the evidence bus.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        return "NonEmpty()"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, NonEmpty)

    def __hash__(self) -> int:
        return hash(NonEmpty)


class OutDomain:
    """Dependent output domain: the produced domain is a function of the inputs.

    A generalist tool cannot declare a fixed output label -- rz_bin_imports reads
    PE *and* ELF, so Domain("pe:imports") would tag an ELF report as a PE one.
    Template form "{in0}:imports" substitutes the resolved input domain; a
    callable gets the full input tuple.
    """

    __slots__ = ("template", "allowed", "_tpl_repr", "_hash")

    def __init__(self, template: Any, allowed: frozenset[str] | None = None) -> None:
        self.template = template
        self.allowed = allowed
        self._tpl_repr = repr(template)
        self._hash = hash((OutDomain, self._tpl_repr))

    def __repr__(self) -> str:
        return f"OutDomain({self.template!r}, allowed={sorted(self.allowed) if self.allowed else None})"

    def __eq__(self, other: object) -> bool:
        if self is other:
            return True
        return isinstance(other, OutDomain) and self._tpl_repr == other._tpl_repr

    def __hash__(self) -> int:
        return self._hash

    def resolve(self, in_ports: tuple["PortSpec", ...]) -> str:
        if callable(self.template):
            return str(self.template(in_ports))
        dom = str(self.template)
        for index, port in enumerate(in_ports):
            dom = dom.replace(f"{{in{index}}}", port.dom)
        return dom


_CONTAINER_ORIGINS = (list, tuple, set, frozenset, Sequence, ABCSequence)


# --------------------------------------------------------------------------- #
# type normalisation + lattice
# --------------------------------------------------------------------------- #


@lru_cache(maxsize=4096)
def normalize(t: Any) -> tuple[Any, bool, tuple[Any, ...]]:
    """Split a type into (leaf, is_container, annotated_markers)."""
    meta = getattr(t, "__metadata__", None)
    if meta is not None:  # Annotated[X, ...]
        leaf, is_container, inner = normalize(t.__origin__)
        return leaf, is_container, tuple(meta) + inner
    if get_origin(t) in _CONTAINER_ORIGINS:
        args = get_args(t)
        leaf, is_container, inner = normalize(args[0] if args else Any)
        return leaf, True, inner
    return t, False, ()


@lru_cache(maxsize=4096)
def _supertypes_cached(t: Any) -> tuple[Any, ...]:
    out: list[Any] = []
    cur = t
    while hasattr(cur, "__supertype__"):  # NewType is erased at runtime; __supertype__ is the only trace
        cur = cur.__supertype__
        out.append(cur)
    if isinstance(cur, type):
        out.extend(c for c in cur.__mro__[1:] if c is not object)
    return tuple(out)


def supertypes(t: Any) -> list[Any]:
    """Declared supertypes: NewType chain first, then class MRO."""
    return list(_supertypes_cached(t))


@lru_cache(maxsize=16384)
def is_subtype(src: Any, dst: Any) -> bool:
    """True when a value of `src` is usable wherever `dst` is expected, for free."""
    s_leaf, s_list, s_meta = normalize(src)
    d_leaf, d_list, d_meta = normalize(dst)
    if s_list != d_list:
        return False
    s_meta, d_meta = _py_markers(s_meta), _py_markers(d_meta)
    if s_leaf is d_leaf or _same_type(s_leaf, d_leaf):
        # Widen by dropping a refinement; never narrow into one we cannot prove.
        return not d_meta or tuple(map(repr, s_meta)) == tuple(map(repr, d_meta))
    if d_meta:
        return False
    return d_leaf in _supertypes_cached(s_leaf)


def _same_type(a: Any, b: Any) -> bool:
    """Generic aliases (dict[str, Any]) are equal but not identical objects."""
    try:
        return bool(a == b)
    except Exception:
        return False


# Markers owned by the OTHER axis. The Python axis must never judge them, or a
# port annotated with Domain("pe") would stop matching its own base type.
_OTHER_AXIS = frozenset({"Domain", "NonEmpty", "OutDomain"})


@lru_cache(maxsize=4096)
def _py_markers(markers: tuple[Any, ...]) -> tuple[Any, ...]:
    return tuple(m for m in markers if type(m).__name__ not in _OTHER_AXIS)


@lru_cache(maxsize=4096)
def type_name(t: Any) -> str:
    leaf, is_container, _ = normalize(t)
    base = getattr(leaf, "__qualname__", getattr(leaf, "__name__", None)) or str(leaf)
    return f"list[{base}]" if is_container else base


# --------------------------------------------------------------------------- #
# evidence bus -- one event, three consumers
# --------------------------------------------------------------------------- #

ErrorClass = Literal["none", "transient", "contract", "effect", "effect_soft", "fatal"]


@dataclass(frozen=True)
class ExecutionEvidence:
    """The single shape every consumer reads. Field counts, never payloads."""

    run_id: str
    node: str
    context_key: str  # (world_state_hash, forbidden_fingerprint) -- separate axis
    error_class: ErrorClass
    in_keys: frozenset[str] = frozenset()
    out_keys: frozenset[str] = frozenset()
    pred_p90_latency: float | None = None  # what the calibrator is scored against
    pred_ram_upper_mb: float = 0.0
    actual_latency: float | None = None
    actual_ram_mb: float | None = None
    items_in: int = 0
    rejected: tuple[tuple[str, float], ...] = ()  # (node, score) for InfoNCE negatives

    @property
    def ok(self) -> bool:
        return self.error_class == "none"


class EffectPrior:
    """Scoped P(effect holds) = the observed success frequency. No learning rate.

    This was an EMA with eta=0.3, recover=0.05 and a 0.5 value for
    "inconclusive" -- three guesses that produce a number which is neither the
    measured frequency nor a bound on it. Counting is exact, and self-healing
    falls out of the definition: a bad context recovers exactly as fast as it
    succeeds, instead of at a rate somebody picked.
    """

    def __init__(self) -> None:
        self.ok: dict[tuple[str, str], int] = defaultdict(int)
        self.not_ok: dict[tuple[str, str], int] = defaultdict(int)

    def observe(self, ev: ExecutionEvidence) -> None:
        # effect_soft is INCONCLUSIVE, which is not evidence the effect held;
        # counting it as a miss keeps the frequency conservative.
        (self.ok if ev.ok else self.not_ok)[(ev.node, ev.context_key)] += 1

    def trials(self, node: str, context_key: str) -> int:
        key = (node, context_key)
        return self.ok[key] + self.not_ok[key]

    def prior(self, node: str, context_key: str) -> float:
        total = self.trials(node, context_key)
        return 1.0 if total == 0 else self.ok[(node, context_key)] / total

    def node_prior(self, node: str) -> float:
        """Successes over trials for the node, pooled over its contexts."""
        keys = [key for key in set(self.ok) | set(self.not_ok) if key[0] == node]
        total = sum(self.ok[key] + self.not_ok[key] for key in keys)
        return 1.0 if total == 0 else sum(self.ok[key] for key in keys) / total


class AdapterStats:
    """Empirical fidelity + size model. Fidelity is preservation, not cardinality."""

    def __init__(self) -> None:
        self.fidelity: dict[str, float] = defaultdict(lambda: 1.0)
        self._kept: dict[str, int] = defaultdict(int)
        self._offered: dict[str, int] = defaultdict(int)
        self._ram_samples: dict[str, list[tuple[int, float]]] = defaultdict(list)

    def observe(self, ev: ExecutionEvidence) -> None:
        if ev.in_keys:
            # Pooled counts, not an alpha-smoothed EMA: fidelity is a ratio of
            # what the adapter did, so after ONE observation it must be exactly
            # that observation (the EMA said 0.85 for a 0.5 run).
            self._kept[ev.node] += len(ev.in_keys & ev.out_keys)
            self._offered[ev.node] += len(ev.in_keys)
            self.fidelity[ev.node] = self._kept[ev.node] / self._offered[ev.node]
        if ev.items_in > 0 and ev.actual_ram_mb is not None:
            self._ram_samples[ev.node].append((ev.items_in, ev.actual_ram_mb))

    def size_model(self, node: str, n_items: int) -> float:
        """Plan-time RAM upper bound for an n-item lifted conversion.

        ponytail: linear envelope over observed (items, MB); upgrade to a
        conformal upper quantile once len(samples) > 200.
        """
        pts = [(i, r) for i, r in self._ram_samples[node] if i > 0]
        if not pts:
            return 0.0
        return max(r / i for i, r in pts) * n_items

    def cost_multiplier(self, node: str) -> float:
        """Feed n/f to keep n items: the price of a lossy adapter is 1/f.

        Replaced 1.0 + 2.0*(1 - f), which invented a slope. 1/f has the same
        behaviour at the endpoints that matter (f=1 -> 1.0, f=0.5 -> 2.0) and
        the right limit at f=0: infinite, i.e. a capability gate rather than a
        price.
        """
        kept = self.fidelity[node]
        return math.inf if kept <= 0.0 else 1.0 / kept


class ACICostCalibrator:
    """Split-conformal latency bound. The level is policy; nothing adapts.

    `gamma` used to move alpha online: alpha += gamma * (target - miss). That is
    a learning rate standing in for statistics -- the finite-sample coverage of
    split conformal comes from the RANK ceil((n+1)(1 - alpha)), not from a step
    size. So alpha stays at the coverage target and the bound is that exact
    order statistic: coverage is what the target says, from n = 1 on.
    """

    def __init__(self, target: float = 0.1) -> None:
        self.target = target  # miscoverage SLO (0.1 = 90% coverage), a policy choice
        self.alpha = target  # constant: the name survives so runlogs stay readable
        self.residuals: dict[str, list[float]] = defaultdict(list)

    def observe(self, ev: ExecutionEvidence) -> None:
        if ev.actual_latency is None or ev.pred_p90_latency is None:
            return
        self.residuals[ev.node].append(ev.actual_latency - ev.pred_p90_latency)

    def level(self) -> float:
        return 1.0 - self.alpha

    def index(self, n: int) -> int:
        """1-based split-conformal rank: ceil((n + 1) * (1 - alpha)), capped at n."""
        return min(n, max(1, math.ceil((n + 1) * self.level())))

    def bound(self, node: str, base_pred: float = 0.0) -> float:
        xs = sorted(self.residuals[node])
        if not xs:
            return base_pred
        return base_pred + xs[self.index(len(xs)) - 1]


# --------------------------------------------------------------------------- #
# registry: one decorator set, four derived artefacts
# --------------------------------------------------------------------------- #


class ContractViolation(Exception):
    pass


# --------------------------------------------------------------------------- #
# product lattice: L = L_py x L_domain
#
# The axes are derived separately and only meet at unify time. Keeping them
# apart stops the Python axis from growing fake classes (Pe32Bytes, Elf64Path)
# whose only job is to encode "bytes of a PE".
# --------------------------------------------------------------------------- #

KEEP = "@keep"  # adapter preserves the artifact-format label
TOP_DOMAIN = "any"


class Domain:
    """Artifact / file-format claim on a port, independent of its Python shape."""

    __slots__ = ("name",)

    def __init__(self, name: str) -> None:
        self.name = name

    def __repr__(self) -> str:
        return f"Domain({self.name!r})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Domain) and other.name == self.name

    def __hash__(self) -> int:
        return hash((Domain, self.name))


@dataclass(frozen=True)
class PortSpec:
    py: Any
    dom: str = TOP_DOMAIN
    _hash: int = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_hash", hash((self.py, self.dom)))

    def __hash__(self) -> int:
        return self._hash

    def __eq__(self, other: object) -> bool:
        if self is other:
            return True
        if not isinstance(other, PortSpec):
            return False
        return self._hash == other._hash and self.dom == other.dom and self.py == other.py

    def __str__(self) -> str:
        return f"({type_name(self.py)}, {self.dom})"


@lru_cache(maxsize=4096)
def parse_port(annotation: Any) -> PortSpec:
    """Read the Domain claim out of Annotated[...]; the Python axis is untouched."""
    _, _, markers = normalize(annotation)
    dom = TOP_DOMAIN
    for marker in markers:
        if isinstance(marker, Domain):
            dom = marker.name
    return PortSpec(annotation, dom)


def _magic_patterns(entry: dict) -> tuple[bytes, ...]:
    """Best-effort magic prefixes from the signature db.

    ponytail: offset-0 rules only, and the db stores a few values as hex-of-ascii,
    so gold-pattern accuracy is advisory. Upgrade when offsets matter.
    """
    out: list[bytes] = []
    for rule in entry.get("rules") or []:
        try:
            blob = bytes.fromhex(rule.get("hex") or "")
        except ValueError:
            blob = b""
        if 0 < len(blob) <= 16:
            out.append(blob)
            continue
        value = (rule.get("value") or "").strip()
        if value:
            out.append(value.encode("utf-8", "ignore")[:16])
    return tuple(out)


@dataclass
class DomainLattice:
    """A POSET, not a lattice. 814 of 1217 signature types are roots, so a least
    upper bound usually does not exist. Subtyping only needs reachability, which
    is all this exposes -- do not add join() and pretend otherwise."""

    parent: dict[str, str]
    exts: dict[str, tuple[str, ...]]
    magic: dict[str, tuple[bytes, ...]]
    _subtype_cache: dict[tuple[str, str], bool] = field(default_factory=dict, init=False, repr=False, compare=False)
    _product_cache: dict[tuple[PortSpec, PortSpec], bool] = field(default_factory=dict, init=False, repr=False, compare=False)
    _parent_targets: frozenset[str] = field(default_factory=frozenset, init=False, repr=False, compare=False)
    _parent_len: int = field(default=-1, init=False, repr=False, compare=False)
    _version: int = field(default=0, init=False, repr=False, compare=False)
    _synced_version: int = field(default=-1, init=False, repr=False, compare=False)

    def _sync_cache(self) -> None:
        plen = len(self.parent)
        if plen != self._parent_len or self._version != self._synced_version:
            self._subtype_cache.clear()
            self._product_cache.clear()
            self._parent_targets = frozenset(self.parent.values())
            self._parent_len = plen
            self._synced_version = self._version

    def register_domain(
        self,
        name: str,
        *,
        parent: str | None = "artifact",
        exts: Sequence[str] = (),
        magic: Sequence[bytes] = (),
    ) -> None:
        """Register or extend a domain node dynamically without editing core tables."""
        dom = name.strip()
        if not dom:
            raise ValueError("domain name must be non-empty")
        if parent is not None:
            par = parent.strip()
            if par == dom:
                raise ValueError(f"domain cycle: {dom!r} cannot parent itself")
            cur: str | None = par
            seen: set[str] = set()
            while cur and cur not in seen:
                if cur == dom:
                    raise ValueError(f"domain cycle: {dom!r} -> {par!r}")
                seen.add(cur)
                cur = self._parent_of(cur)
            if par:
                self.parent[dom] = par
        norm_exts = tuple(dict.fromkeys((*self.exts.get(dom, ()), *(e.lower().lstrip(".") for e in exts if e))))
        if norm_exts:
            self.exts[dom] = norm_exts
        norm_magic = tuple(dict.fromkeys((*self.magic.get(dom, ()), *(bytes(m) for m in magic if m))))
        if norm_magic:
            self.magic[dom] = norm_magic
        self._version += 1
        self._sync_cache()

    def detect(self, head: bytes, suffix: str = "") -> str | None:
        """Content-first lookup over registered domain magic bytes and extensions."""
        best_dom: str | None = None
        best_len = 0
        if head:
            for dom in sorted(self.magic):
                for pat in self.magic[dom]:
                    if len(pat) > best_len and head.startswith(pat):
                        best_dom = dom
                        best_len = len(pat)
        if best_dom is not None:
            return best_dom
        ext = suffix.lower().lstrip(".")
        if ext:
            self._sync_cache()
            fallback_dom: str | None = None
            for dom in sorted(self.exts):
                if ext in self.exts[dom]:
                    if dom not in self._parent_targets:
                        return dom
                    if fallback_dom is None:
                        fallback_dom = dom
            return fallback_dom
        return None

    def is_subtype(self, a: str, b: str) -> bool:
        if a == b:
            return True
        if b == TOP_DOMAIN:
            return True
        # No special case for a == TOP_DOMAIN: top is simply the element with no
        # parent. Hard-coding "top matches nothing" made it impossible to place
        # a vocabulary root ABOVE top, so every unannotated port fell off the graph.
        self._sync_cache()
        key = (a, b)
        hit = self._subtype_cache.get(key)
        if hit is not None:
            return hit
        seen: set[str] = set()
        cur = self._parent_of(a)
        while cur and cur not in seen:
            if cur == b:
                self._subtype_cache[key] = True
                return True
            seen.add(cur)
            cur = self._parent_of(cur)
        self._subtype_cache[key] = False
        return False

    def guard(self, dom: str) -> "PreGuard":
        return PreGuard(dom, self.magic.get(dom, ()), self.exts.get(dom, ()))

    def _parent_of(self, name: str) -> str | None:
        """Explicit parent first, then the ':' hierarchy.

        `findings:yara:packer` is a subtype of `findings:yara` and `findings`
        without anyone registering those edges: a plugin can mint
        `findings:<anything>` and the lattice already knows where it belongs.
        """
        explicit = self.parent.get(name)
        if explicit is not None:
            return explicit
        if ":" in name:
            return name.rsplit(":", 1)[0]
        return None


def known_domain(
    dom: str,
    lattice: DomainLattice,
    known_targets: frozenset[str] | set[str] | None = None,
) -> bool:
    """Read-only check whether `dom` or any `:` ancestor exists in `lattice`."""
    if dom == TOP_DOMAIN:
        return True
    if known_targets is None:
        lattice._sync_cache()
        targets: frozenset[str] | set[str] = lattice._parent_targets
    else:
        targets = known_targets
    cur: str | None = dom
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        if (
            cur in lattice.parent
            or cur in targets
            or cur in lattice.exts
            or cur in lattice.magic
        ):
            return True
        if ":" not in cur:
            return False
        cur = cur.rsplit(":", 1)[0]
    return False


@dataclass(frozen=True)
class PreGuard:
    """Content-first artifact check.

    Extension is a HINT, never proof: a PE renamed to .txt is still a PE, and
    extension lists are attacker-controlled. Magic wins whenever it exists.
    """

    dom: str
    magic: tuple[bytes, ...]
    exts: tuple[str, ...]
    head_bytes: int = 64

    def check(self, path: str | Path) -> bool:
        p = Path(path)
        if self.magic:
            try:
                with p.open("rb") as fh:
                    head = fh.read(self.head_bytes)
            except OSError:
                return False
            if any(head.startswith(m) for m in self.magic):
                return True
        if self.exts:
            return p.suffix.lower().lstrip(".") in self.exts
        return not self.magic

    def magic_hit(self, path: str | Path) -> bool:
        """Content verdict only. Use this when an extension match must not pass."""
        try:
            with Path(path).open("rb") as fh:
                head = fh.read(self.head_bytes)
        except OSError:
            return False
        return any(head.startswith(m) for m in self.magic)


def load_domain_lattice(path: str | Path) -> DomainLattice:
    """signatures.json is the only source carrying `parent`; input_types.py has none."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    parent: dict[str, str] = {}
    exts: dict[str, tuple[str, ...]] = {}
    magic: dict[str, tuple[bytes, ...]] = {}
    for entry in data.get("types", []):
        mime = entry.get("mime") or ""
        if not mime:
            continue
        if entry.get("parent"):
            parent[mime] = entry["parent"]
        suffixes = tuple(x.lower().lstrip(".") for x in (entry.get("extensions") or []) if x)
        if suffixes:
            exts[mime] = suffixes
        patterns = _magic_patterns(entry)
        if patterns:
            magic[mime] = patterns
    return DomainLattice(parent, exts, magic)


@dataclass(frozen=True)
class AdapterSpec:
    """One edge in the product graph.

    dom_req gates on the INPUT format; dom_out says what the output label becomes:
    KEEP (pass through), a concrete type (relabel), or TOP_DOMAIN (destroyed --
    the honest answer for bytes-of-anything).
    """

    name: str
    py_in: Any
    py_out: Any
    dom_req: str | None = None
    dom_out: str = KEEP

    def apply(self, port: PortSpec, lattice: DomainLattice) -> PortSpec | None:
        if not is_subtype(port.py, self.py_in):
            return None
        if self.dom_req is not None and not lattice.is_subtype(port.dom, self.dom_req):
            return None
        return PortSpec(self.py_out, port.dom if self.dom_out == KEEP else self.dom_out)


def product_is_subtype(src: PortSpec, dst: PortSpec, lattice: DomainLattice) -> bool:
    if src is dst:
        return True
    lattice._sync_cache()
    key = (src, dst)
    hit = lattice._product_cache.get(key)
    if hit is not None:
        return hit
    res = is_subtype(src.py, dst.py) and lattice.is_subtype(src.dom, dst.dom)
    lattice._product_cache[key] = res
    return res


def _parse_dom(dom: Any) -> tuple[str | None, str]:
    if dom == "preserve":
        return None, KEEP
    if dom == "unknown":
        return None, TOP_DOMAIN
    if isinstance(dom, tuple) and len(dom) == 2:
        req, out = dom
        return (None if req in (None, TOP_DOMAIN) else req), out
    raise ValueError(f"bad adapter dom spec: {dom!r}")


@dataclass
class Node:
    name: str
    kind: Literal["tool", "adapter"]
    ins: tuple[Any, ...]
    out: Any
    cardinality_min: int
    fn: Callable[..., Any] | None = None
    schema: Any = None
    # Two same-type inputs: does swapping them change the result?
    # False -> enumerate permutations, True -> one per combination.
    commutative: bool = False
    # fast_static runs unattended. heavy_static/dynamic need human approval: a
    # 57s apktool decode or a minutes-long Ghidra run is a decision, not a step
    # the planner may take on its own.
    execution_tier: str = "fast_static"
    # True when this tool's output for the given input is already cached, so the
    # budget gate prices a hit at ~0 instead of the cold p90.
    cache_probe: Any = None
    # Optional per-input p90 estimate. A flat number cannot be right for a tool
    # whose cost spans 15s (3.3KB .so) to 330s (92MB binary) -- one value either
    # blocks small files or lets huge ones hang.
    p90_estimate: Any = None
    out_dom_rule: "OutDomain | None" = None


def resolve_out_port(node: Node, in_ports: tuple[PortSpec, ...]) -> PortSpec:
    """The output port AFTER binding: dependent domains resolve against inputs."""
    base = parse_port(node.out)
    if node.out_dom_rule is None:
        return base
    return PortSpec(base.py, node.out_dom_rule.resolve(in_ports))


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    kind: Literal["subtype", "adapter", "lift"]
    converter: str | None = None


def validation_type(t: Any) -> Any:
    leaf, is_container, _ = normalize(t)
    return list[leaf] if is_container else leaf


def _try_schema(t: Any) -> Any:
    try:
        return TypeAdapter(validation_type(t))
    except Exception:  # exotic leaf (NewType, plain class): fall back to structural check
        return None


def post_assert(node: Node, value: Any) -> Any:
    """Schema check only. Cardinality is a planning prior -- deliberately ignored."""
    if node.schema is not None:
        try:
            return node.schema.validate_python(value)
        except ValidationError as exc:
            raise ContractViolation(f"{node.name}: {exc}") from exc
    _, is_container, _ = normalize(node.out)
    if is_container and not isinstance(value, (list, tuple, set, frozenset)):
        raise ContractViolation(f"{node.name}: expected a container, got {type(value).__name__}")
    return value


_LAZY_IMPORT_LOCK = threading.RLock()


class _LazyToolCallable:
    """Deferred callable proxy: zero Python module import until the node actually runs."""

    def __init__(
        self,
        name: str,
        entrypoint: str,
        *,
        module_dir: Path | None = None,
        post_wrap: Callable[[Any], Any] | None = None,
    ) -> None:
        self.__name__ = name
        self.entrypoint = entrypoint
        self.module_dir = module_dir
        self.post_wrap = post_wrap
        self._resolved: Callable[..., Any] | None = None

    @property
    def is_loaded(self) -> bool:
        return self._resolved is not None

    def _load(self) -> Callable[..., Any]:
        if self._resolved is not None:
            return self._resolved
        with _LAZY_IMPORT_LOCK:
            if self._resolved is not None:
                return self._resolved
            mod_part, sep, attr_part = self.entrypoint.partition(":")
            if not mod_part or not sep or not attr_part:
                raise ValueError(f"invalid lazy entrypoint {self.entrypoint!r} (expected 'module:func')")
            if self.module_dir is not None:
                root_resolved = self.module_dir.resolve()
                candidate = (root_resolved / f"{mod_part.replace('.', '/')}.py").resolve()
                if candidate != root_resolved and root_resolved not in candidate.parents:
                    raise PermissionError(f"lazy entrypoint escapes pack directory: {mod_part!r}")
                if candidate.is_file():
                    mod_alias = f"rewb_pack_{root_resolved.name}_{mod_part.replace('.', '_')}"
                    mod = sys.modules.get(mod_alias)
                    if mod is None:
                        spec = importlib.util.spec_from_file_location(mod_alias, candidate)
                        if spec is None or spec.loader is None:
                            raise ImportError(f"cannot load pack module {candidate}")
                        mod = importlib.util.module_from_spec(spec)
                        sys.modules[mod_alias] = mod
                        try:
                            spec.loader.exec_module(mod)
                        except BaseException:
                            sys.modules.pop(mod_alias, None)
                            raise
                else:
                    mod = importlib.import_module(mod_part)
            else:
                mod = importlib.import_module(mod_part)
            fn = getattr(mod, attr_part, None)
            if not callable(fn):
                raise TypeError(f"entrypoint {self.entrypoint!r} is not callable")
            self._resolved = fn
            return fn

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        result = self._load()(*args, **kwargs)
        return self.post_wrap(result) if self.post_wrap is not None else result


class Registry:
    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        self._adapter_index: dict[tuple[Any, Any], str] = {}
        self.adapters: dict[str, AdapterSpec] = {}

    def _register(self, fn: Callable, kind: str) -> Node:
        hints = get_type_hints(fn, include_extras=True)
        out = hints.pop("return", Any)
        _, _, markers = normalize(out)
        card = 1 if any(isinstance(m, NonEmpty) for m in markers) else 0
        rule = next((m for m in markers if isinstance(m, OutDomain)), None)
        node = Node(
            fn.__name__, kind, tuple(hints.values()), out, card, fn, _try_schema(out),
            out_dom_rule=rule,
        )
        if fn.__name__ in self.nodes:
            raise ValueError(f"duplicate node name {fn.__name__!r}")
        self.nodes[fn.__name__] = node
        return node

    def tool(
        self,
        fn: Callable | None = None,
        *,
        commutative: bool = False,
        tier: str = "fast_static",
        cache_probe: Callable[..., bool] | None = None,
        p90_estimate: Callable[..., float] | None = None,
    ) -> Any:
        """@REG.tool, or @REG.tool(commutative=True, tier="heavy_static")."""

        def register(f: Callable) -> Callable:
            node = self._register(f, "tool")
            node.commutative = commutative
            node.execution_tier = tier
            node.cache_probe = cache_probe
            node.p90_estimate = p90_estimate
            return f

        return register if fn is None else register(fn)

    def register_lazy_tool(
        self,
        name: str,
        *,
        ins: Sequence[Any],
        out: Any,
        entrypoint: str,
        module_dir: Path | None = None,
        post_wrap: Callable[[Any], Any] | None = None,
        commutative: bool = False,
        tier: str = "fast_static",
        cache_probe: Callable[..., bool] | None = None,
        p90_estimate: Callable[..., float] | None = None,
    ) -> Node:
        """Register a tool node from port metadata without importing its execution module."""
        if name in self.nodes:
            raise ValueError(f"duplicate node name {name!r}")
        _, _, markers = normalize(out)
        card = 1 if any(isinstance(m, NonEmpty) for m in markers) else 0
        rule = next((m for m in markers if isinstance(m, OutDomain)), None)
        proxy = _LazyToolCallable(name, entrypoint, module_dir=module_dir, post_wrap=post_wrap)
        node = Node(
            name,
            "tool",
            tuple(ins),
            out,
            card,
            proxy,
            _try_schema(out),
            commutative=commutative,
            execution_tier=tier,
            cache_probe=cache_probe,
            p90_estimate=p90_estimate,
            out_dom_rule=rule,
        )
        self.nodes[name] = node
        return node

    def adapter(self, fn: Callable | None = None, *, dom: Any = "preserve") -> Any:
        """@REG.adapter, @REG.adapter(dom="unknown"), @REG.adapter(dom=("zip","pe32"))."""

        def register(f: Callable) -> Callable:
            node = self._register(f, "adapter")
            if len(node.ins) != 1:
                raise ValueError(f"adapter {node.name!r} must take exactly one typed argument")
            s_leaf, _, _ = normalize(node.ins[0])
            d_leaf, _, _ = normalize(node.out)
            dom_req, dom_out = _parse_dom(dom)
            for existing in self.adapters.values():
                if (
                    normalize(existing.py_in)[0] is s_leaf
                    and normalize(existing.py_out)[0] is d_leaf
                    and existing.dom_req == dom_req
                    and existing.dom_out == dom_out
                ):
                    raise ValueError(f"duplicate adapter {node.name!r} ~ {existing.name!r}")
            self.adapters[node.name] = AdapterSpec(node.name, node.ins[0], node.out, dom_req, dom_out)
            self._adapter_index.setdefault((s_leaf, d_leaf), node.name)
            return f

        return register if fn is None else register(fn)

    def find_path(
        self, src: PortSpec, dst: PortSpec, lattice: DomainLattice, max_edges: int = 2
    ) -> tuple[AdapterSpec, ...] | None:
        """Bounded chain search over the product graph.

        ponytail: O(n^2) scan per hop, fine for <= a few hundred adapters;
        index by py_in when it stops being fine.
        """
        if product_is_subtype(src, dst, lattice):
            return ()
        frontier: list[tuple[PortSpec, tuple[AdapterSpec, ...]]] = [(src, ())]
        for _ in range(max_edges):
            nxt: list[tuple[PortSpec, tuple[AdapterSpec, ...]]] = []
            for port, chain in frontier:
                for spec in self.adapters.values():
                    stepped = spec.apply(port, lattice)
                    if stepped is None:
                        continue
                    next_chain = chain + (spec,)
                    if product_is_subtype(stepped, dst, lattice):
                        return next_chain
                    nxt.append((stepped, next_chain))
            frontier = nxt
        return None


    def find_edge(self, src: Any, dst: Any) -> Edge | None:
        if is_subtype(src, dst):
            return Edge(type_name(src), type_name(dst), "subtype")
        s_leaf, s_list, _ = normalize(src)
        d_leaf, d_list, _ = normalize(dst)
        if s_list != d_list:
            return None
        conv = self._adapter_index.get((s_leaf, d_leaf))
        if conv is None:
            return None
        return Edge(type_name(src), type_name(dst), "lift" if s_list else "adapter", conv)

    def edges(self) -> list[Edge]:
        """Every tool input port resolved against every other node's output port."""
        out: list[Edge] = []
        produced = [(n.name, n.out) for n in self.nodes.values() if n.kind == "tool"]
        consumed = [(n.name, t) for n in self.nodes.values() for t in n.ins]
        for src_node, src_t in produced:
            for dst_node, dst_t in consumed:
                e = self.find_edge(src_t, dst_t)
                if e is not None:
                    out.append(Edge(f"{src_node}.out", f"{dst_node}.in", e.kind, e.converter))
        return out


REG = Registry()


# --------------------------------------------------------------------------- #
# self-check: python typed_graph.py
# --------------------------------------------------------------------------- #


def _selfcheck() -> None:
    class JsonIoc(BaseModel):
        value: str
        kind: str

    class CsvIoc(BaseModel):
        value: str

    FilePath = NewType("FilePath", str)
    PeBinaryPath = NewType("PeBinaryPath", FilePath)
    RawBytes = NewType("RawBytes", bytes)

    IocList = Annotated[list[JsonIoc], NonEmpty()]

    @REG.tool
    def unpack_sample(sample: FilePath) -> PeBinaryPath: ...

    @REG.tool
    def static_quick_scan(path: PeBinaryPath) -> IocList: ...

    @REG.tool
    def extract_strings(raw: RawBytes) -> list[str]: ...

    @REG.tool
    def export_csv(rows: list[CsvIoc]) -> str: ...

    @REG.adapter
    def file_to_bytes(p: FilePath) -> RawBytes: ...

    @REG.adapter
    def ioc_to_csv(row: JsonIoc) -> CsvIoc: ...

    # 1. lattice: PE path is a file path for free, never the reverse
    assert is_subtype(PeBinaryPath, FilePath)
    assert not is_subtype(FilePath, PeBinaryPath)
    assert REG.find_edge(PeBinaryPath, FilePath).kind == "subtype"

    # 2. lifted container covariance through an element adapter
    lifted = REG.find_edge(list[JsonIoc], list[CsvIoc])
    assert lifted is not None and lifted.kind == "lift" and lifted.converter == "ioc_to_csv"

    # element adapter is reusable inside a container, and the reverse pair is absent
    assert REG.find_edge(RawBytes, FilePath) is None

    n = REG.nodes["static_quick_scan"]
    assert n.cardinality_min == 1, "NonEmpty() must land as a planning claim"

    # 3. empty result is VALID -- the bug this module exists to prevent
    assert post_assert(n, []) == []
    try:
        post_assert(n, [{"kind": "domain"}])  # missing required field
    except ContractViolation:
        pass
    else:
        raise AssertionError("schema breach must raise ContractViolation")

    # 4. one bus event, three consumers
    prior, adapters, aci = EffectPrior(), AdapterStats(), ACICostCalibrator()

    empty_ev = ExecutionEvidence(
        run_id="r1",
        node="static_quick_scan",
        context_key="state:a|forbid:0",
        error_class="none",
        pred_p90_latency=120.0,
        actual_latency=90.0,
        items_in=1,
        actual_ram_mb=42.0,
    )
    for c in (prior, adapters, aci):
        c.observe(empty_ev)
    assert prior.prior("static_quick_scan", "state:a|forbid:0") == 1.0
    assert prior.trials("static_quick_scan", "state:a|forbid:0") == 1

    # lossy adapter: one field renamed away -> fidelity EXACTLY 0.5 after one
    # observation. An alpha=0.3 EMA reported 0.85 for the same event.
    adapters.observe(
        ExecutionEvidence(
            run_id="r2",
            node="ioc_to_csv",
            context_key="state:a|forbid:0",
            error_class="none",
            in_keys=frozenset({"value", "kind"}),
            out_keys=frozenset({"value", "label"}),
            items_in=10,
            actual_ram_mb=8.0,
        )
    )
    assert adapters.fidelity["ioc_to_csv"] == 0.5, adapters.fidelity["ioc_to_csv"]
    # 1/f, not 1 + 2*(1 - f): half the fields survive, so feed twice the input.
    assert adapters.cost_multiplier("ioc_to_csv") == 2.0, adapters.cost_multiplier("ioc_to_csv")
    assert adapters.size_model("ioc_to_csv", 100) > 0.0

    # an effect violation is a MISS in ONE context and never deletes the node
    prior.observe(
        ExecutionEvidence(
            run_id="r3",
            node="static_quick_scan",
            context_key="state:b|forbid:1",
            error_class="effect",
        )
    )
    hurt = prior.prior("static_quick_scan", "state:b|forbid:1")
    assert hurt == 0.0, hurt  # one observation, one failure, frequency 0
    assert prior.prior("static_quick_scan", "state:a|forbid:0") == 1.0, "scope must not leak"
    for _ in range(50):  # self-heals instead of staying poisoned
        prior.observe(
            ExecutionEvidence(
                run_id="r4",
                node="static_quick_scan",
                context_key="state:b|forbid:1",
                error_class="none",
            )
        )
    assert prior.prior("static_quick_scan", "state:b|forbid:1") == 50 / 51

    # ACI: exact split-conformal rank. alpha does NOT move -- coverage is the
    # rank's job, so there is no learning rate to converge or to tune.
    for i in range(20):
        aci.observe(
            ExecutionEvidence(
                run_id=f"r{i}",
                node="static_quick_scan",
                context_key="c",
                error_class="none",
                pred_p90_latency=100.0,
                actual_latency=400.0,
            )
        )
    n = len(aci.residuals["static_quick_scan"])
    assert n == 21, n  # 1 from the first event + 20 late ones
    assert aci.index(n) == 20, aci.index(n)  # ceil((21+1) * 0.9)
    xs = sorted(aci.residuals["static_quick_scan"])
    assert aci.bound("static_quick_scan", 100.0) == 100.0 + xs[19]
    assert aci.bound("static_quick_scan", 100.0) > 100.0
    assert aci.alpha == aci.target, aci.alpha

    # 5. graph is derived, not authored
    edge_kinds = {e.kind for e in REG.edges()}
    assert "subtype" in edge_kinds and "lift" in edge_kinds, edge_kinds
    print(f"ok  nodes={len(REG.nodes)} edges={len(REG.edges())} kinds={sorted(edge_kinds)}")
    print(f"ok  alpha={aci.alpha:.3f} level={aci.level():.3f} fidelity(ioc_to_csv)={adapters.fidelity['ioc_to_csv']:.2f}")

    # 6. product lattice, loaded from the real signature db
    from ._paths import TOOLGRAPH_ROOT
    sig = TOOLGRAPH_ROOT.parent / "tool-dataset" / "signatures.json"
    if not sig.exists():
        print("skip product lattice: signatures.json not found")
        return
    lat = load_domain_lattice(sig)
    PE = "application/x-msdownload"
    DOSEXE = "application/x-dosexec"
    ZIP = "application/zip"
    assert lat.is_subtype(DOSEXE, PE), "x-dosexec must sit under x-msdownload"
    assert not lat.is_subtype(PE, DOSEXE), "subtyping must stay directional"
    assert not lat.is_subtype(TOP_DOMAIN, PE), "top is widest, not narrowest"
    assert parse_port(Annotated[FilePath, Domain(ZIP)]).dom == ZIP
    assert parse_port(FilePath).dom == TOP_DOMAIN

    @REG.adapter(dom=(ZIP, PE))
    def extract_pe(archive: FilePath) -> FilePath: ...

    @REG.adapter(dom="unknown")
    def pe_to_text(binary: FilePath) -> CsvIoc: ...  # label destroyed: bytes of anything

    # orthogonal hop: py changes, format label rides along untouched
    assert product_is_subtype(
        PortSpec(RawBytes, PE), PortSpec(RawBytes, PE), lat
    ), "identity must hold"
    step = REG.adapters["file_to_bytes"].apply(PortSpec(FilePath, PE), lat)
    assert step is not None and step.dom == PE and step.py is RawBytes

    # one dom hop, one py hop -- chain of exactly two
    chain = REG.find_path(PortSpec(FilePath, ZIP), PortSpec(RawBytes, PE), lat)
    assert chain is not None and [s.name for s in chain] == ["extract_pe", "file_to_bytes"], chain

    # a destroying adapter cannot smuggle a format label downstream
    destroyed = REG.adapters["pe_to_text"].apply(PortSpec(FilePath, PE), lat)
    assert destroyed is not None and destroyed.dom == TOP_DOMAIN, destroyed
    assert REG.find_path(PortSpec(FilePath, PE), PortSpec(CsvIoc, PE), lat) is None

    # no path when the format gate is not satisfied
    assert REG.find_path(PortSpec(FilePath, TOP_DOMAIN), PortSpec(FilePath, PE), lat) is None

    # guard: magic beats extension, so a renamed PE still passes
    guard = lat.guard(PE)
    assert guard.magic or guard.exts, guard
    tmp = Path("_guard_probe.bin")
    tmp.write_bytes(guard.magic[0] + b"\x00" * 8 if guard.magic else b"MZ" + b"\x00" * 8)
    try:
        assert guard.check(tmp), "magic header must validate regardless of extension"
    finally:
        tmp.unlink()

    print(
        f"ok  domains={len(lat.parent) + 1} parents={len(lat.parent)} "
        f"exts={len(lat.exts)} magic={len(lat.magic)} adapters={len(REG.adapters)}"
    )
    print(f"ok  chain(FilePath@zip -> RawBytes@pe)={' -> '.join(s.name for s in chain)}")


if __name__ == "__main__":
    _selfcheck()
