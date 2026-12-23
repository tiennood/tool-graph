"""planner_runtime.py -- best-first planner over the product graph + executor.

Scope on purpose: 9 tools, depth <= 4. At this size best-first is instant and
every decision is inspectable; PPR/GNN/incremental-suffix stay off until the
graph is large enough for them to buy anything.

    python planner_runtime.py <packed.exe> <clean.exe>

Reports: chain, per-step latency, guard verdicts, ACI alpha, unseen (state, action).
"""
import hashlib
import heapq
import json
import logging
import math
import os
import sys
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from itertools import product
from pathlib import Path
from typing import Any

try:
    import orjson as _orjson
except ImportError:
    _orjson = None


def _fast_dumps(obj: Any) -> str:
    if _orjson is not None:
        try:
            return _orjson.dumps(obj).decode("utf-8")
        except TypeError:
            pass
    return json.dumps(obj)


def _fast_loads(text: str | bytes) -> Any:
    if _orjson is not None:
        return _orjson.loads(text)
    return json.loads(text)

import archive_deep_carver  # noqa: F401  -- Streaming .deb/.tar.xz/.tar.zst/.tar.bz2 audit
import binary_toolchain_fp  # noqa: F401  -- Compiler/bundler/runtime fingerprinter
import consumers  # noqa: F401  -- registers the vertical analyser nodes
import content_cas  # noqa: E402
import convergent_doc_fusion  # noqa: F401  -- Multi-branch PDF/Office/RTF/EML fusion + extractors
import convergent_dynamic_fusion  # noqa: F401  -- Disasm/Emulation/SMT/Shellcode fusion + verdict
import convergent_meta_fusion  # noqa: F401  -- Stage-3 9-branch Supreme PE convergence
import convergent_pe_fusion  # noqa: F401  -- Stage-1/2 multi-branch PE kill-chain fusion
import convergent_unix_fusion  # noqa: F401  -- Multi-branch ELF/Mach-O kill-chain fusion
import crypto_attribution  # noqa: F401  -- Rich Header, ImpHash, X.509 & APK signing cert audit
import domains
import dotnet_clr_analyzer  # noqa: F401  -- .NET CLR metadata/PInvoke analyzer
import dotnet_il_decompiler  # noqa: F401  -- .NET CLR ImplMap, reflective loader & CIL opcodes
import elf_dynamic_audit  # noqa: F401  -- ELF NX/PIE/RELRO/Canary/RPATH/dynamic imports audit
import email_phishing_forensics  # noqa: F401  -- RFC 5322 email/MHTML phishing & SPF/brand spoof audit
import entropy_heatmap_simd  # noqa: F401  -- Vectorized sliding-window entropy & ISA-L profiler
import evtx_syslog_audit  # noqa: F401  -- Zero-copy binary Windows .evtx audit
import fast_elf_macho_mmap  # noqa: F401  -- zero-copy mmap ELF/Mach-O sections
import fast_pe_mmap  # noqa: F401  -- zero-copy mmap PE imports/sections
import fast_strings_mmap  # noqa: F401  -- zero-copy SIMD/mmap ASCII+UTF-16LE strings
import firmware_rom_audit  # noqa: F401  -- UEFI/SquashFS/U-Boot/Android/CramFS/JFFS2 audit
import fixpoint_decomposer  # noqa: F401  -- Universal bounded fixpoint decomposer & opaque boundary audit
import floss_qpdf_adapter  # noqa: F401  -- FLOSS obfuscated strings & QPDF PDF structure enrichment
import forensic_analyzers  # noqa: F401  -- Minidump/SQLite/PCAP zero-copy analyzers
import go_rust_attribution  # noqa: F401  -- Zero-copy Go buildinfo & Rust Cargo attribution
import iac_cicd_supplychain_analyzer  # noqa: F401  -- Dockerfile/K8s/Terraform/GitHub Actions audit
import image_polyglot  # noqa: F401  -- Zero-copy PNG/JPEG/GIF/BMP/WebP polyglot & LSB audit
import ioc_extractor_simd  # noqa: F401  -- Rust SIMD C2/onion/webhook/wallet/registry IOCs
import ip_domain_recon_analyzer  # noqa: F401  -- Offline-safe IP/Domain DNS/TLS recon surface
import jvm_bytecode_analyzer  # noqa: F401  -- Zero-copy JAR/.class constant-pool & manifest audit
import macho_entitlements_audit  # noqa: F401  -- Mach-O LC_CODE_SIGNATURE, entitlements & dylibs
import malduck_config_extractor  # noqa: F401  -- Malduck XOR/aPLib/LZNT1/RC4 config extractor
import micro_emulator  # noqa: F401  -- Unicorn bounded in-memory CPU micro-emulator
import ml_model_supplychain_analyzer  # noqa: F401  -- Zero-execution Pickle/SafeTensors/GGUF/ONNX/HF audit
import native_accelerators  # noqa: F401  -- C++/Rust native LIEF/yara_x/PyMuPDF tools
import office_rtf_ole_audit  # noqa: F401  -- RTF objdata/CVE-2017-11882 & EML attachment audit
import ole2_msi_auditor  # noqa: F401  -- Deep OLE2/MSI CFBF & CustomAction/Ole10Native audit
import oletools_macro_deobf  # noqa: F401  -- oletools VBA/XLM macro deobfuscator & MacroRaptor
import osv_grype_vuln_adapter  # noqa: F401  -- OSV-Scanner & Grype SCA/SBOM vulnerability enrichment
import pdf_active_streams  # noqa: F401  -- PyMuPDF decompressed /JS, /Launch, /EmbeddedFile audit
import pdf_ocr_bridge  # noqa: F401  -- PyMuPDF + Tesseract OCR bridge for scanned PDFs
import pe_authenticode_audit  # noqa: F401  -- PE Authenticode, Rich Header, PDB & delay-imports
import pe_overlay_carver  # noqa: F401  -- Zero-copy PE overlay classifier
import plugin_loader  # noqa: E402
import primitive_declarative_text  # noqa: F401  -- Primitive 2 declarative TOML text/markup/log engine
import primitive_forensic_binary  # noqa: F401  -- Primitive 4 SQLite/regf/MDMP forensic binary parser
import primitive_live_resolver  # noqa: F401  -- Primitive 3 Git/OCI/PURL/HF live reference resolver
import primitive_recursive_unpacker  # noqa: F401  -- Primitive 1 bounded recursive container unpacker
import recursive_bridges  # noqa: F401  -- Bounded unix_archive->ELF and polyglot->PE bridges
import script_auditor  # noqa: F401  -- Python AST + Rust SIMD JS/PS1/BAT/SH script audit
import shellcode_sifter  # noqa: F401  -- SIMD + Capstone raw shellcode sifter
import signify_authenticode_verifier  # noqa: F401  -- Cryptographic PE X.509 Authenticode verifier
import similarity_engine  # noqa: F401  -- C++ AVX2 rapidfuzz CTPH + import-graph Jaccard
import smart_contract_evm_analyzer  # noqa: F401  -- Solidity/Vyper/EVM SWC vulnerability analyzer
import smt_deobfuscator  # noqa: F401  -- Z3 SMT string deobfuscation & opaque predicates
import stacked_payload_bridges  # noqa: F401  -- PE overlay & OLE2 Ole10Native extraction bridges
import stream_carver  # noqa: F401  -- Rust SIMD embedded stream carver
import structured_data_audit  # noqa: F401  -- SIMD orjson/CSV/JSONL secret & formula-injection audit
import tier5_analyzers  # noqa: F401  -- OOXML/DEX/Wasm zero-copy analyzers
import tools_re
import web_url_surface_analyzer  # noqa: F401  -- Offline-safe URL/homograph/SSRF/phishing analyzer
import windows_lnk_pe_resource  # noqa: F401  -- Binary MS-SHLLINK (.lnk) shortcut audit
import yara_builtin_rules  # noqa: F401  -- Pre-compiled singleton Rust yara_x built-in rules
import yarax_forge_scanner  # noqa: F401  -- YARA-Forge Core cached SIMD scanner

PLUGIN_REPORT = plugin_loader.load_all()  # drop-in packs: plugins/*.toml and *.py
import capstone_tools  # noqa: F401  -- multi-arch disassembly, any ELF machine

# Price table is final only now: capstone/yara/WSL register after tools_re.
# No-op unless [cost].derive_from_p90 is set in rewb_config.toml.
import cost_model  # noqa: E402
import wsl_tools  # noqa: F401  -- registers the Linux-binary nodes (probe-gated)
import yara_tools  # noqa: F401  -- signature scan, any file (rule-gated)

COST_REPRICED = cost_model.apply_if_configured()


def _ensure_all_tools_loaded() -> None:
    """Marker hook for cost_model._tables(); all tool modules are already imported above."""


cost_model.register_ensure_tools_hook(_ensure_all_tools_loaded)

from models import ExecutionContext
from planner_types import Step, Sym, ToolFailure
from tools_re import (
    MAGIC,
    MUTATING,
    TOOL_COST,
    is_packed,
)
from typed_graph import (
    REG,
    TOP_DOMAIN,
    ACICostCalibrator,
    AdapterStats,
    ContractViolation,
    DomainLattice,
    EffectPrior,
    ExecutionEvidence,
    PortSpec,
    known_domain,
    normalize,
    parse_port,
    post_assert,
    product_is_subtype,
    resolve_out_port,
    supertypes,
)

# An unannotated port is TOP ("any"); the family vocabulary's root is "artifact".
# One edge unifies them, so "no domain declared" means "any artifact", not
# "matches nothing" -- otherwise every bare port silently breaks the graph.
LAT = DomainLattice({**domains.PARENT, tools_re.TOP_DOMAIN: domains.ROOT}, {}, {})
LAT.parent.update(tools_re.SEMANTIC_DOMAINS)  # pe:imports -> pe -> family:executable
LAT.parent.setdefault("structured", "family:data")
LAT.parent.setdefault("pe:carved", "pe")
LAT.parent.setdefault("converged", "artifact")
LAT.parent.setdefault("converged_stage", "artifact")
LAT.parent["converged:pe"] = "converged_stage"
LAT.parent["converged:pe_full"] = "converged_stage"
if hasattr(plugin_loader, "flush_domains"):
    plugin_loader.flush_domains(LAT.register_domain)
from ..core._paths import TOOLGRAPH_ROOT

LOG = TOOLGRAPH_ROOT / "runlog.jsonl"
log = logging.getLogger("planner")


_OUTDOM_WARNED: set[tuple[str, str]] = set()
_OUTPORT_CACHE: dict[tuple[str, tuple[PortSpec, ...], int, int, int], tuple[Any, PortSpec, str]] = {}


def _output_port_with_key(node: Any, in_ports: tuple[PortSpec, ...]) -> tuple[PortSpec, str]:
    key = (node.name, in_ports, len(LAT.parent), LAT._version, len(REG.adapters))
    hit = _OUTPORT_CACHE.get(key)
    if hit is not None and hit[0] is node:
        return hit[1], hit[2]
    port = output_port(node, in_ports)
    out_key = str(port)
    if len(_OUTPORT_CACHE) > 8192:
        _OUTPORT_CACHE.clear()
    _OUTPORT_CACHE[key] = (node, port, out_key)
    return port, out_key


def output_port(node: Any, in_ports: tuple[PortSpec, ...]) -> PortSpec:
    """Resolve a possibly-dependent output domain, then sanity-check it.

    A template like "{in0}:imports" fed by an abstract "family:executable" would
    produce a label the lattice has never heard of. Unknown labels degrade to TOP
    instead of inventing a type the subtype check cannot reason about.
    """
    if node.kind == "adapter" and node.name in REG.adapters and in_ports:
        applied = REG.adapters[node.name].apply(in_ports[0], LAT)
        if applied is not None:
            return applied
    port = resolve_out_port(node, in_ports)
    if port.dom == TOP_DOMAIN:
        return port
    rule = node.out_dom_rule
    if rule is not None and rule.allowed is not None and port.dom not in rule.allowed:
        # The template built a label the tool was never meant to produce
        # ("{in0}:manifest" on a pe). Refuse the label rather than cache a lie.
        marker = (node.name, port.dom)
        if marker not in _OUTDOM_WARNED:
            _OUTDOM_WARNED.add(marker)
            log.debug("OutDomain rejected %r for %s (allowed=%s)",
                      port.dom, node.name, sorted(rule.allowed))
        return PortSpec(port.py, TOP_DOMAIN)
    if not known_domain(port.dom, LAT):
        # Invisible to the subtype check means it would flow as if it were a real
        # type; TOP at least says "any artifact", which is true.
        return PortSpec(port.py, TOP_DOMAIN)
    return port


_READERS_CACHE: dict[int, frozenset[str]] = {}
# Plan reuse: the feasibility check and the real run ask the same question.
_PLAN_CACHE: Any = None


class _PlanMiss:
    """Negative-cache sentinel: the memoizer PROVED there is no plan for this key.

    `None` cannot carry that meaning. PlanMemoizer.get() also returns None for
    "not cached", so the old `cached is not None` test made every stored negative
    a permanent miss. The CLASS is the sentinel, not an instance: the memoizer
    deep-copies whatever it stores, and a bare `object()` comes back as a
    different instance (so `is` would never match) while a class deep-copies to
    itself.
    """


_MISS = _PlanMiss


def _plan_cache() -> Any:
    global _PLAN_CACHE
    if _PLAN_CACHE is None:
        from plan_cache import PlanMemoizer

        _PLAN_CACHE = PlanMemoizer()
    return _PLAN_CACHE


def graph_fingerprint() -> str:
    """Changes whenever the graph changes shape, tier, cost or p90 (plan_cache).

    Was memoised on len(REG.nodes), which is not a fingerprint: swapping one node
    for another, re-pricing a tool or promoting a plugin left the key identical
    and the plan cache served a plan at yesterday's price. No memo now -- one
    sha256 over ~30 nodes, called once per plan(), is not worth a stale answer.
    """
    import plan_cache  # local: it pulls tools_re in, which registers the graph

    return plan_cache.graph_fingerprint(REG.nodes)  # costs/p90s read from tools_re


def static_readers() -> frozenset[str]:
    """Tools that read an executable and answer in memory.

    Derived, not listed: adding rz_bin_imports to a hand-written STATIC_READERS
    was already forgotten once, and the planner happily analysed a packed stub.

    Memoised by node count: this is called from the policy for every candidate
    binding, so recomputing it costs O(nodes) thousands of times per plan and was
    measured at ~4.5s per scan.
    """
    key = len(REG.nodes)
    cached = _READERS_CACHE.get(key)
    if cached is not None:
        return cached
    names: set[str] = set()
    for name, node in REG.nodes.items():
        if node.kind != "tool" or not node.ins:
            continue
        leaf, _, _ = normalize(node.out)
        if leaf is tools_re.ArtifactPath:
            continue
        if parse_port(node.ins[0]).dom in ("family:executable", "pe", "elf"):
            names.add(name)
    # No manual additions: rz_asm_disasm declares Domain("family:executable")
    # so the signature alone classifies it.
    result = frozenset(names)
    _READERS_CACHE[key] = result
    return result


# --------------------------------------------------------------------------- #
# artifact gate: detector -> family, then magic. Tri-state, never a silent reject.
# --------------------------------------------------------------------------- #

GROUP_FAMILY = {
    "executable": "family:executable",
    "archive": "family:archive",
    "code": "family:text",
    "text": "family:text",
    "document": "family:document",
    "image": "family:media",
    "video": "family:media",
    "audio": "family:media",
    "font": "family:media",
}

_STATE_LOCK = threading.RLock()
_MAGIKA_LOCK = threading.Lock()
_MAGIKA: Any = None
_MAGIKA_TRIED = False


def _magika() -> Any:
    global _MAGIKA, _MAGIKA_TRIED
    with _MAGIKA_LOCK:
        if not _MAGIKA_TRIED:
            _MAGIKA_TRIED = True
            try:
                from magika import Magika

                _MAGIKA = Magika()
            except Exception:
                _MAGIKA = None
        return _MAGIKA


def _read_magic_head(path: Any, n: int = 8) -> bytes:
    with Path(path).open("rb") as handle:
        return handle.read(n)


def guard_check(path: Any, required: str) -> tuple[str, str]:
    """accept | reject | inconclusive. Inconclusive never blocks execution.

    Magic bytes are tried FIRST: they are free, and loading the Magika model
    costs ~5.5s per process. The detector is the fallback for domains that have no
    magic signature (family:executable), not the default path.
    """
    if required == "artifact":
        return "accept", "root domain accepts anything"
    if required == "zip:extracted":
        target = Path(path)
        if target.is_dir():
            try:
                return (
                    ("accept", "non-empty extracted directory")
                    if any(target.iterdir())
                    else ("reject", "empty extracted directory")
                )
            except OSError:
                return "reject", "unreadable directory"
        return "reject", "expected extracted directory for zip:extracted"
    magic = MAGIC.get(required)
    if magic:
        try:
            head = _read_magic_head(path, max(8, max(len(m) for m in magic)))
        except OSError:
            return "reject", "unreadable"
        if any(head.startswith(m) for m in magic):
            return "accept", f"magic {required}"
        return "reject", f"no magic match for {required}"
    detector = _magika()
    if detector is not None:
        try:
            with _MAGIKA_LOCK:
                result = detector.identify_path(str(path))
            out = result.output
            # 0.5 is not a tuned threshold: the detector emits a posterior over
            # labels, and 0.5 is the Bayes boundary when accepting a wrong label
            # and rejecting a right one cost the same. Shifting it would need a
            # loss model, not a preference.
            if out.label != "unknown" and result.score >= 0.5:
                family = GROUP_FAMILY.get(out.group or "")
                if family:
                    if LAT.is_subtype(required, family):
                        return "accept", f"detector {out.label}->{family} (score {result.score:.2f})"
                    if LAT.is_subtype(family, required):
                        return "accept", f"detector {out.label}->{family} (score {result.score:.2f})"
                    # UNRELATED, not contradictory: Magika files an APK under
                    # family:archive, which says nothing about "apk". Treating
                    # that as reject blocked every real APK. Fall through to magic.
        except Exception as exc:  # noqa: BLE001
            logging.getLogger(__name__).debug("magika identify_path failed for %s: %s", path, exc)
    magic = MAGIC.get(required)
    if magic:
        try:
            head = _read_magic_head(path, max(8, max(len(m) for m in magic)))
        except OSError:
            return "reject", "unreadable"
        if any(head.startswith(m) for m in magic):
            return "accept", f"magic {required}"
        return "reject", f"no magic match for {required}"
    return "inconclusive", f"no detector or magic for {required}"


# --------------------------------------------------------------------------- #
# planning (symbolic -- values appear only at execution)
# --------------------------------------------------------------------------- #


def _ports(node: Any) -> tuple[tuple[PortSpec, ...], PortSpec]:
    return tuple(parse_port(t) for t in node.ins), parse_port(node.out)


from config import SETTINGS as CFG

MAX_BINDINGS = CFG.max_bindings  # ponytail: cap on branches per node; a tool
# with k same-type inputs over n artifacts is A(n,k), which explodes fast.
RPG_CANDIDATES = CFG.rpg_candidates  # candidates the relaxed graph keeps per port
RPG_SWEEPS = CFG.rpg_sweeps  # h_add convergence cap; every sweep re-runs the
# whole tool set, so it is the dominant planning cost on a large graph.
MAX_NODES = CFG.max_nodes  # push budget for one plan. As a literal 20000 in
# run()/plan() it made REWB_PLANNER__MAX_NODES a no-op -- config said 5, search
# still spent 20000.
MAX_DEPTH = CFG.max_depth  # step cap; same dead-config story as MAX_NODES
# No CACHE_HIT_COST any more: a cache hit used to be charged a flat 0.01s guess
# and is now charged the measured probe latency (see the budget loop in run()).
# Silent truncation is a correctness risk, not a perf detail: a dropped binding
# is a plan the search never sees. Counted so tests can prove it never fired.
TRUNCATIONS = {"bindings": 0, "rpg": 0}


def bindings(node: Any, avail: dict[str, Sym], allowed) -> Iterator[tuple[str, ...]]:
    """Every valid assignment of artifacts to input ports, no key reused.

    This is CSP backtracking / PDDL grounding: constraint is the product-lattice
    subtype check, plus all-different over the chosen keys. itertools.product
    enumerates, the distinctness filter enforces all-different. For a node marked
    commutative only one binding per key-set is produced, so the search does not
    pay for permutations that compute the same thing.
    """
    ins, _ = _ports(node)
    candidates: list[list[str]] = []
    for want in ins:
        keys = [
            key for key in sorted(avail)
            # allowed(tool, sym), same signature as everywhere else -- mixing
            # one-arg and two-arg predicates here already cost one debugging pass
            if allowed(node.name, avail[key]) and product_is_subtype(avail[key].port, want, LAT)
        ]
        if not keys:
            return
        candidates.append(keys)

    emitted = 0
    seen_sets: set[frozenset[str]] = set()
    for combo in product(*candidates):
        if len(set(combo)) != len(combo):
            continue  # all-different
        if node.commutative:
            signature = frozenset(combo)
            if signature in seen_sets:
                continue
            seen_sets.add(signature)
        yield combo
        emitted += 1
        if emitted >= MAX_BINDINGS:
            # Never truncate silently: a dropped permutation is a plan the
            # search will simply never see.
            log.warning("bindings truncated at %d for %s", MAX_BINDINGS, node.name)
            TRUNCATIONS["bindings"] += 1
            return


def _bind(node: Any, avail: dict[str, Sym], allowed) -> tuple[str, ...] | None:
    """First valid binding, kept for callers that only need one."""
    return next(bindings(node, avail, allowed), None)


# --------------------------------------------------------------------------- #
# heuristics
# --------------------------------------------------------------------------- #


def h_count(avail: dict[str, Sym], goals: tuple[PortSpec, ...]) -> float:
    """|G \\ s|. Cannot rank a single-goal problem (0 or 1), and NOT admissible
    when a tool costs < 1 (rz_asm_disasm is 0.6)."""
    return float(sum(1 for goal in goals if not any(
        product_is_subtype(s.port, goal, LAT) for s in avail.values()
    )))


def _port_multiset(avail: dict[str, Sym], allowed=None) -> frozenset[tuple]:
    """MULTISET of (port, policy-gate-mask), not a set of port types.

    Two collapses have to be prevented:
      * multiplicity -- after upx_unpack the state holds two (ArtifactPath, pe)
        artifacts; a frozenset merges them and h never drops;
      * gate state -- the packed seed and the unpacked output share a port type
        but the policy treats them differently, so caching on the port alone
        hands a state with a blocked artifact the table of a state without one.
    """
    if allowed is None:
        allowed = lambda _tool, _sym: True  # noqa: E731
    gate_tools = tuple(sorted(tools_re.TOOL_COST))
    return frozenset(
        Counter(
            (str(sym.port), tuple(allowed(tool, sym) for tool in gate_tools))
            for sym in avail.values()
        ).items()
    )


_RPG_CACHE: dict[frozenset[tuple[str, int]], tuple[dict[str, tuple[PortSpec, float]], list[Sym]]] = {}
_RPG_WARNED: set[tuple[str, str]] = set()


def bandit_cost_fn(bandit: Any, ctx_key: str, *, base_cost_fn: Any = None):
    """Exact expected-trials cost: base_cost / posterior_mean when observed.

    Zero tuning weights (same 1/p derivation as AdapterStats.cost_multiplier).
    Unmeasured tools (p90=None) stay None (never guessed).
    """

    def _cost(tool: str) -> float | None:
        if base_cost_fn is not None:
            base = base_cost_fn(tool)
        else:
            if not cost_model.is_priceable(tool):
                return None
            base = TOOL_COST.get(tool)
        if base is None or isinstance(base, bool):
            return None
        try:
            base_f = float(base)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(base_f) or base_f <= 0.0:
            return None
        if bandit is not None and hasattr(bandit, "ok") and hasattr(bandit, "fail") and hasattr(bandit, "posterior_mean"):
            key = (ctx_key, tool)
            ok_cnt = bandit.ok.get(key, 0)
            fail_cnt = bandit.fail.get(key, 0)
            if ok_cnt + fail_cnt > 0:
                mean = float(bandit.posterior_mean(ctx_key, tool))
                if math.isfinite(mean) and mean > 0.0:
                    return base_f / mean
        elif bandit is not None and hasattr(bandit, "counts") and hasattr(bandit, "posterior_mean"):
            ok_cnt, fail_cnt = bandit.counts(ctx_key, tool)
            if ok_cnt + fail_cnt > 0:
                mean = float(bandit.posterior_mean(ctx_key, tool))
                if math.isfinite(mean) and mean > 0.0:
                    return base_f / mean
        return base_f

    return _cost


def _tool_price(name: str, cost_fn: Any = None) -> float | None:
    if cost_fn is None:
        if not cost_model.is_priceable(name):
            return None
        val = TOOL_COST.get(name)
    else:
        val = cost_fn(name)
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) and num >= 0.0 else None


_RPG_WANT_SETS: dict[tuple[frozenset[str], frozenset[str]], frozenset[PortSpec]] = {}
_RPG_WANTS_CACHE: dict[tuple[PortSpec, frozenset[PortSpec], int, int], tuple[PortSpec, ...]] = {}


def _matching_wants(port: PortSpec, all_wants: frozenset[PortSpec]) -> tuple[PortSpec, ...]:
    key = (port, all_wants, len(LAT.parent), LAT._version)
    hit = _RPG_WANTS_CACHE.get(key)
    if hit is not None:
        return hit
    matched = tuple(want for want in all_wants if product_is_subtype(port, want, LAT))
    if len(_RPG_WANTS_CACHE) > 4096:
        _RPG_WANTS_CACHE.clear()
    _RPG_WANTS_CACHE[key] = matched
    return matched


def _rpg(
    avail: dict[str, Sym], cache: dict, allowed=None,
    blocked: frozenset[str] = frozenset(),
    cost_fn: Any = None,
) -> tuple[dict[str, tuple[PortSpec, float]], list[Sym]]:
    """Cost of the cheapest relaxed path to the goal.

    Relaxed planning graph over (port_type, domain): delete effects and the
    all-different constraint are dropped, so a tool may reuse one artifact for
    several inputs. Costs are additive along each path and minimised per output
    type. Cached on the multiset of available port types, not on slots, so states
    differing only in which slot holds what share one computation.

    Not admissible (shared sub-plans get counted once per branch); h_max would be.
    `allowed` must be the same policy the search uses, or the heuristic will
    price a blocked tool as available and rate every state identically.
    """
    allowed = allowed or (lambda _tool, _sym: True)
    # `blocked` and the currently priceable tool set are part of the key: a ban
    # change or a tool becoming measured changes the relaxed graph.
    prices: dict[str, float] = {}
    for name, node in REG.nodes.items():
        if node.kind not in ("tool", "adapter"):
            continue
        p = _tool_price(name, cost_fn)
        if p is not None:
            prices[name] = p
    priceable = frozenset(prices)
    use_cache = cost_fn is None
    cache_key = (_port_multiset(avail, allowed), blocked, priceable)
    if use_cache:
        cached = cache.get(cache_key)
        if cached is not None:
            return cached

    seeds = list(avail.values())
    derived: dict[str, tuple[PortSpec, float]] = {}
    active_nodes = [
        (name, node, _ports(node)[0], prices[name])
        for name, node in REG.nodes.items()
        if name in priceable and name not in blocked
    ]
    want_set_key = (priceable, blocked)
    all_wants = _RPG_WANT_SETS.get(want_set_key)
    if all_wants is None:
        all_wants = frozenset(want for _, _, ins, _ in active_nodes for want in ins)
        if len(_RPG_WANT_SETS) > 256:
            _RPG_WANT_SETS.clear()
        _RPG_WANT_SETS[want_set_key] = all_wants

    seed_matches: dict[PortSpec, list[Sym]] = {want: [] for want in all_wants}
    for sym in seeds:
        for want in _matching_wants(sym.port, all_wants):
            seed_matches[want].append(sym)
    by_want: dict[PortSpec, dict[str, tuple[float, PortSpec]]] = {want: {} for want in all_wants}
    sorted_derived: dict[PortSpec, list[tuple[float, PortSpec]]] = {want: [] for want in all_wants}

    def candidates(tool: str, want: PortSpec, limit: int | None = None) -> list[tuple[float, PortSpec]]:
        limit = RPG_CANDIDATES if limit is None else limit
        """Input ports that can feed `want`, cheapest first.

        Ports are needed, not just costs: a dependent output domain resolves
        against the actual input port, so "cheapest cost" alone cannot say
        whether the report is about a pe or an elf.
        """
        s_syms = seed_matches.get(want)
        d_opts = sorted_derived.get(want, [])
        if s_syms:
            seed_opts = [(0.0, sym.port) for sym in s_syms if allowed(tool, sym)]
            options = seed_opts + d_opts if seed_opts else d_opts
        else:
            options = d_opts
        if len(options) > limit:
            # Silent truncation would hide a newly added tool from the heuristic
            # and quietly make h_add overestimate. Warn once per (tool, port):
            # this fires on every sweep otherwise, which is just noise.
            marker = (tool, str(want))
            if marker not in _RPG_WARNED:
                _RPG_WARNED.add(marker)
                log.warning("rpg candidates truncated at %d for %s/%s", limit, tool, want)
                TRUNCATIONS["rpg"] += 1
            return options[:limit]
        return options

    for _ in range(RPG_SWEEPS):  # bounded: the relaxed graph converges in a few sweeps
        updates: dict[str, tuple[PortSpec, float]] = {}
        for name, node, ins, price in active_nodes:
            per_input = [candidates(name, want) for want in ins]
            if not per_input or any(not options for options in per_input):
                continue
            for combo in product(*per_input):
                total = price + sum(cost for cost, _ in combo)
                out, out_key = _output_port_with_key(node, tuple(port for _, port in combo))
                seen = updates.get(out_key) or derived.get(out_key)
                if seen is None or total < seen[1] - 1e-9:
                    updates[out_key] = (out, total)
        if not updates:
            break
        dirty_wants: set[PortSpec] = set()
        for out_key, (out, total) in updates.items():
            prev = derived.get(out_key)
            if prev is not None and prev[0] != out:
                for want in _matching_wants(prev[0], all_wants):
                    by_want[want].pop(out_key, None)
                    dirty_wants.add(want)
            for want in _matching_wants(out, all_wants):
                by_want[want][out_key] = (total, out)
                dirty_wants.add(want)
        derived.update(updates)
        for want in dirty_wants:
            sorted_derived[want] = sorted(by_want[want].values(), key=lambda item: item[0])

    result = (derived, seeds)
    if use_cache:
        cache[cache_key] = result
    return result


def rpg_heuristic(
    avail: dict[str, Sym],
    goals: tuple[PortSpec, ...],
    cache: dict | None = None,
    allowed=None,
    blocked: frozenset[str] = frozenset(),
    cost_fn: Any = None,
) -> tuple[float, float]:
    """(h_add, h_max) from ONE relaxed-graph pass.

    h_add = sum of per-goal relaxed cost (not admissible: shared sub-plans are
    paid once per goal). h_max = max (admissible: every goal must be reached, so
    the true cost is at least the cost of the hardest one). Both come free from
    the same derived table.
    """
    target_cache = cache if cache is not None else ({} if cost_fn is not None else _RPG_CACHE)
    derived, seeds = _rpg(avail, target_cache, allowed, blocked, cost_fn=cost_fn)
    costs: list[float] = []
    for goal in goals:
        if any(product_is_subtype(sym.port, goal, LAT) for sym in seeds):
            costs.append(0.0)
            continue
        costs.append(
            min(
                (cost for port, cost in derived.values() if product_is_subtype(port, goal, LAT)),
                default=float("inf"),
            )
        )
    if any(cost == float("inf") for cost in costs):
        return float("inf"), float("inf")
    return sum(costs), max(costs)


def h_add(avail: dict[str, Sym], goal: PortSpec, cache: dict | None = None, allowed=None,
          blocked: frozenset[str] = frozenset()) -> float:
    """Back-compat single-goal wrapper."""
    return rpg_heuristic(avail, (goal,), cache, allowed, blocked)[0]


def plan(
    goal: "PortSpec | Sequence[PortSpec]",
    seeds: dict[str, Sym],
    policy,
    banned: set[str] | None = None,
    max_depth: int = MAX_DEPTH,
    # Push budget, not depth: multi-candidate bindings multiply branching, and
    # with the apk+Pattern seeds the json goal needs ~5.2k pushes at depth 2.
    # ponytail: a real h_add heuristic (count of unsatisfied goal ports) is what
    # cuts this down; raising the cap only postpones it.
    max_nodes: int = MAX_NODES,
    heuristic: str = "hadd",
    weight: float = 1.0,
    stats: dict[str, Any] | None = None,
    cache_context: str = "",
    *,
    solver: str = "best_first",
    registry: Any = None,
    lattice: Any = None,
    cost_fn: Any = None,
    bandit_version: int | None = None,
    mcts_config: Any = None,
    mcts_outcome_fn: Any = None,
):
    """Cheapest plan first. Returns (steps, cost) or None.

    solver: "best_first" (default), "astar", "idastar", "mcts", "pddl", "hypergraph".
    heuristic: "none" (Dijkstra), "count" (binary here), "hadd" (relaxed graph).
    weight: priority is g + weight*h. 1.0 = A*, >1 = weighted A*, huge = greedy.
    """
    if solver not in ("best_first", "astar", "idastar", "mcts", "pddl", "hypergraph"):
        raise ValueError(f"unsupported solver: {solver!r}")
    goals: tuple[PortSpec, ...] = (goal,) if isinstance(goal, PortSpec) else tuple(goal)
    banned = banned or set()
    use_cache = (
        registry is None
        and lattice is None
        and cost_fn is None
        and mcts_outcome_fn is None
    )
    mcts_key = (
        (
            getattr(mcts_config, "simulations", None),
            getattr(mcts_config, "max_depth", None),
            getattr(mcts_config, "seed", None),
            getattr(mcts_config, "exploration_c", None),
            getattr(mcts_config, "use_thompson", None),
        )
        if solver == "mcts" and mcts_config is not None
        else None
    )
    cache_key = (
        graph_fingerprint(),
        frozenset(str(g) for g in goals),
        frozenset(str(s.port) for s in seeds.values()),
        frozenset(banned),
        cache_context,
        solver,
        heuristic,
        weight,
        max_depth,
        max_nodes,
        mcts_key,
    )
    memoizer = _plan_cache()
    if use_cache:
        with _STATE_LOCK:
            cached = memoizer.get(cache_key)
        if cached is _MISS:
            # Negative hit: this key was PROVEN unreachable when it was stored, so
            # there is nothing to search again -- and nothing was exhausted either.
            if stats is not None:
                stats.update(pushes=0, pops=0, exhausted=0)
            return None
        if cached is not None:
            return cached

    if solver != "best_first":
        import advanced_planner as AP  # noqa: PLC0415

        reg = registry if registry is not None else REG
        lat = lattice if lattice is not None else LAT
        blocked_set = frozenset(banned)

        def _adv_gated(tool: str, sym: Any) -> bool:
            return tool not in blocked_set and (policy(tool, sym) if policy is not None else True)

        ch_status: dict[str, Any] = {}
        if solver == "hypergraph":
            try:
                import compiled_hypergraph as CH  # noqa: PLC0415

                try:
                    adv_res = CH.compiled_hypergraph_plan(
                        goals,
                        seeds,
                        policy,
                        reg,
                        lat,
                        banned=banned,
                        max_depth=max_depth,
                        cost_fn=cost_fn,
                        graph_fp=cache_key[0] if registry is None and lattice is None else None,
                        bandit_version=bandit_version,
                        status_out=ch_status,
                    )
                except TypeError:
                    adv_res = CH.compiled_hypergraph_plan(
                        goals,
                        seeds,
                        policy,
                        reg,
                        lat,
                        banned=banned,
                        max_depth=max_depth,
                        cost_fn=cost_fn,
                        graph_fp=cache_key[0] if registry is None and lattice is None else None,
                    )
            except ImportError:
                adv_res = AP.hypergraph_plan(
                    goals,
                    seeds,
                    policy,
                    reg,
                    lat,
                    banned=banned,
                    max_depth=max_depth,
                    cost_fn=cost_fn,
                )
            if adv_res is None and not ch_status.get("unreachable"):
                h_start = AP.relaxed_h_max(
                    seeds, goals, reg, lat, cost_fn, _adv_gated, blocked_set
                )
                if h_start != float("inf") and registry is None and lattice is None:
                    # Non-monotonic/depth edge case: fall back cleanly to best_first.
                    return plan(
                        goals,
                        seeds,
                        policy,
                        banned=banned,
                        max_depth=max_depth,
                        max_nodes=max_nodes,
                        heuristic=heuristic,
                        weight=weight,
                        stats=stats,
                        cache_context=cache_context,
                        solver="best_first",
                        cost_fn=cost_fn,
                    )
        elif solver == "pddl":
            def _port_facts(port: PortSpec) -> set[str]:
                out_facts: set[str] = {f"port:{port}"}
                if port.dom != TOP_DOMAIN:
                    out_facts.add(f"domain:{port.dom}")
                leaf, is_container, _ = normalize(port.py)
                for sup in supertypes(leaf):
                    sup_py = list[sup] if is_container else sup  # type: ignore[valid-type]
                    out_facts.add(f"port:{PortSpec(sup_py, port.dom)}")
                return out_facts

            ops = AP.operators_from_registry(
                reg, lat, require_priceable=True, cost_fn=cost_fn
            )
            allowed_ops = {k: v for k, v in ops.items() if k not in blocked_set}
            disallowed = blocked_set | (set(reg.nodes) - set(allowed_ops))
            adv_res = AP.astar_plan(
                goals,
                seeds,
                policy,
                reg,
                lat,
                banned=disallowed,
                max_depth=max_depth,
                max_nodes=max_nodes,
                cost_fn=cost_fn,
            )
            if adv_res is not None:
                adv_steps, adv_cost, adv_stats = adv_res
                init_facts: set[str] = set()
                sim_ports: dict[str, PortSpec] = {}
                for skey, sym in seeds.items():
                    sim_ports[skey] = sym.port
                    init_facts.update(_port_facts(sym.port))
                goal_facts: set[str] = set()
                for g in goals:
                    goal_facts.add(f"port:{g}")
                    if g.dom != TOP_DOMAIN:
                        goal_facts.add(f"domain:{g.dom}")

                step_ops: dict[str, Any] = {}
                subtasks: list[str] = []
                for idx, (tname, binds, out_key) in enumerate(adv_steps):
                    base_op = allowed_ops[tname]
                    node = reg.nodes[tname]
                    bound_in = tuple(sim_ports[bk] for bk in binds)
                    resolved_out = AP.resolve_node_output(node, bound_in, lat)
                    sim_ports[out_key] = resolved_out
                    task_id = f"step_{idx}_{tname}"
                    subtasks.append(task_id)
                    step_ops[task_id] = AP.PDDLOperator(
                        name=task_id,
                        tool=tname,
                        params=base_op.params,
                        preconditions=base_op.preconditions,
                        add_effects=frozenset(_port_facts(resolved_out)),
                        del_effects=base_op.del_effects,
                        in_ports=base_op.in_ports,
                        out_port=resolved_out,
                    )
                method = AP.HTNMethod(
                    name="pddl_decomposition",
                    task="achieve_goals",
                    preconditions=frozenset(),
                    subtasks=tuple(subtasks),
                )
                htn_res = AP.htn_pddl_plan(
                    ["achieve_goals"],
                    frozenset(init_facts),
                    frozenset(goal_facts),
                    [method],
                    step_ops,
                    lattice=lat,
                    require_priceable=True,
                    cost_fn=cost_fn,
                )
                if not htn_res.valid:
                    adv_res = None
                else:
                    if stats is not None:
                        stats["pddl_valid"] = True
                        stats["pddl_steps"] = len(htn_res.steps)
        elif solver == "astar":
            adv_res = AP.astar_plan(
                goals,
                seeds,
                policy,
                reg,
                lat,
                banned=banned,
                max_depth=max_depth,
                max_nodes=max_nodes,
                cost_fn=cost_fn,
            )
        elif solver == "idastar":
            adv_res = AP.idastar_plan(
                goals,
                seeds,
                policy,
                reg,
                lat,
                banned=banned,
                max_depth=max_depth,
                max_expansions=max_nodes,
                cost_fn=cost_fn,
            )
        else:
            cfg = mcts_config if mcts_config is not None else AP.MCTSConfig(max_depth=max_depth)
            adv_res = AP.mcts_plan(
                goals,
                seeds,
                policy,
                reg,
                lat,
                outcome_fn=mcts_outcome_fn,
                config=cfg,
                banned=banned,
                cost_fn=cost_fn,
            )

        if adv_res is None:
            if ch_status.get("unreachable"):
                unreachable = True
            else:
                h_start = AP.relaxed_h_max(
                    seeds, goals, reg, lat, cost_fn, _adv_gated, blocked_set
                )
                unreachable = h_start == float("inf")
            if use_cache and unreachable:
                with _STATE_LOCK:
                    memoizer.put(cache_key, _MISS)
            if stats is not None:
                stats.update(pushes=0, pops=0, exhausted=0 if unreachable else 1, solver=solver)
            return None

        adv_steps, adv_cost, adv_stats = adv_res
        if stats is not None:
            if hasattr(adv_stats, "pushes"):
                stats.update(
                    pushes=adv_stats.pushes,
                    pops=adv_stats.pops,
                    max_frontier=adv_stats.max_frontier,
                    iterations=adv_stats.iterations,
                    h_max_start=adv_stats.admissible_h_start,
                    solver=solver,
                )
            else:
                stats.update(
                    simulations=adv_stats.simulations,
                    root_visits=adv_stats.root_visits,
                    branch_visits=adv_stats.branch_visits,
                    branch_success_rate=adv_stats.branch_success_rate,
                    best_empirical_prob=adv_stats.best_empirical_prob,
                    solver=solver,
                )
        result = (list(adv_steps), adv_cost)
        if use_cache:
            with _STATE_LOCK:
                memoizer.put(cache_key, result)
        return result

    # Bans have to be invisible to the HEURISTIC as well, not just to the search
    # loop that expands nodes. Measured: banning both imports producers left
    # rpg_heuristic pricing a path through the banned tools, so the search
    # wandered to the push cap -- 148.57s for one genome that has no plan at
    # all. With the gate below the same call is a structural reject.
    def gated(tool: str, sym: Any) -> bool:
        return tool not in banned and policy(tool, sym)

    # Structural precheck: ONE relaxed pass proves whether the goals are
    # reachable at all, before the search spends anything. h_add cannot tell
    # "impossible" from "expensive", so an unreachable goal (an APK manifest
    # from a PE) used to expand until the push cap: measured 128.19s for a
    # question the closure answers in one pass. It also makes the negative
    # cache useful, because this is a PROOF, not a budget stop.
    blocked = frozenset(banned)
    if rpg_heuristic(dict(seeds), goals, _RPG_CACHE if cost_fn is None else {}, gated, blocked, cost_fn=cost_fn)[0] == float("inf"):
        if use_cache:
            with _STATE_LOCK:
                memoizer.put(cache_key, _MISS)
        if stats is not None:
            stats.update(pushes=0, pops=0, exhausted=0)
        return None

    counter = 1
    hcache: dict = {}
    pushes = pops = 0

    def rank(g: float, state: dict[str, Sym]) -> float:
        if heuristic == "hadd":
            return g + weight * rpg_heuristic(state, goals, hcache, gated, blocked, cost_fn=cost_fn)[0]
        if heuristic == "count":
            return g + weight * h_count(state, goals)
        return g

    # (priority, tiebreak, g, steps, items) -- g is carried separately because
    # with a heuristic the first field is no longer the path cost.
    queue = [(0.0, 0, 0.0, (), tuple(sorted(seeds.items())))]
    # Deduplicate by order-invariant (producer, PortSpec) multiset with a Pareto
    # frontier over (cost, depth) so independent step permutations never explode.
    seen_best: dict[frozenset[tuple[str, PortSpec]], list[tuple[float, int]]] = {
        frozenset((k.split("#", 1)[0], sym.port) for k, sym in seeds.items()): [(0.0, 0)]
    }
    if stats is not None:
        stats["h_max_start"] = rpg_heuristic(dict(seeds), goals, hcache, gated, blocked, cost_fn=cost_fn)[1]
    while queue and counter < max_nodes:
        _, _, cost, steps, items = heapq.heappop(queue)
        pops += 1
        avail = dict(items)
        if all(
            any(product_is_subtype(sym.port, target, LAT) for sym in avail.values())
            for target in goals
        ):
            if stats is not None:
                stats.update(pushes=pushes, pops=pops)
            result = (list(steps), cost)
            if use_cache:
                with _STATE_LOCK:
                    memoizer.put(cache_key, result)
            return result
        if len(steps) >= max_depth:
            continue
        # No repeated ground action along a path: without this, the same tool
        # re-applied to the same artifact mints a fresh key every time, states
        # never repeat, and best-first drowns before reaching depth 2.
        done = {(step[0], step[1]) for step in steps}
        next_depth = len(steps) + 1
        for name, node in REG.nodes.items():
            if node.kind not in ("tool", "adapter") or name in banned:
                continue
            step_cost = _tool_price(name, cost_fn)
            if step_cost is None:
                continue
            # One child state per valid grounding: A, B and B, A are different
            # steps when the tool cares about order.
            for slot, binds in enumerate(bindings(node, avail, gated)):
                if (name, binds) in done:
                    continue
                out = output_port(node, tuple(avail[key].port for key in binds))
                key = f"{name}#{len(steps)}:{slot}"
                nxt = dict(avail)
                nxt[key] = Sym(key, out)
                new_cost = cost + step_cost
                sig = frozenset((k.split("#", 1)[0], sym.port) for k, sym in nxt.items())
                prev = seen_best.get(sig)
                if prev is not None and any(pg <= new_cost + 1e-9 and pd <= next_depth for pg, pd in prev):
                    continue
                if prev is None:
                    seen_best[sig] = [(new_cost, next_depth)]
                else:
                    seen_best[sig] = [
                        (pg, pd) for pg, pd in prev if not (new_cost <= pg + 1e-9 and next_depth <= pd)
                    ] + [(new_cost, next_depth)]
                heapq.heappush(
                    queue,
                    (
                        rank(new_cost, nxt),
                        counter,
                        new_cost,
                        steps + ((name, binds, key),),
                        tuple(sorted(nxt.items())),
                    ),
                )
                counter += 1
                pushes += 1
    # A DRAINED frontier is a proof of no-plan; stopping at max_nodes is not. The
    # old code set exhausted=1 unconditionally and then tested it, so a negative
    # was cached only when no stats dict was passed -- and never read back anyway.
    drained = not queue
    if stats is not None:
        stats.update(pushes=pushes, pops=pops, exhausted=0 if drained else 1)
    # Only a PROVEN "no plan" is cacheable. Budget exhaustion says nothing about
    # reachability and must be retried with the caller's real budget.
    if drained and use_cache:
        with _STATE_LOCK:
            memoizer.put(cache_key, _MISS)
    return None


# --------------------------------------------------------------------------- #
# execution + repair
# --------------------------------------------------------------------------- #


@dataclass
class Runtime:
    values: dict[str, Any] = field(default_factory=dict)
    ports: dict[str, PortSpec] = field(default_factory=dict)

    def state_key(self) -> frozenset[str]:
        return frozenset(
            f"{k}={_value_key(self.values.get(k), self.ports[k].dom)}" for k in self.ports
        )


# State representation decides whether a lookup table can ever be enough.
#   content: one state per distinct file -> unseen stays high on new inputs,
#            and no model can generalise from a hash.
#   feature: one state per (domain, entropy class, size class).
STATE_MODE = "content"

# Size alone is not enough: two PEs of the same size, one packed and one not,
# need different actions -- a size-only state merges them and the table then
# learns to skip unpacking. The second axis is the MEASURED deflate ratio, so
# there are no entropy edges to keep guessing (they used to be 5.0/6.8/7.4/99.0).
_ENTROPY_CACHE: dict[tuple[str, int, int], float] = {}
_PACKING_CACHE: dict[tuple[str, int, int], float] = {}
_SEED_META_CACHE: dict[tuple[str, int, int], tuple[float, bool]] = {}
_PRIOR_PAIRS_KEY: tuple[str, int, int] | None = None
_PRIOR_PAIRS_CACHE: frozenset[str] = frozenset()


def _load_prior_pairs() -> frozenset[str]:
    """Stat-cached reader for LOG prior_pairs so hot scans avoid re-parsing 600KB+ JSONL."""
    global _PRIOR_PAIRS_KEY, _PRIOR_PAIRS_CACHE
    with _STATE_LOCK:
        try:
            st = LOG.stat()
        except OSError:
            _PRIOR_PAIRS_KEY = None
            _PRIOR_PAIRS_CACHE = frozenset()
            return _PRIOR_PAIRS_CACHE
        key = (str(LOG), st.st_size, st.st_mtime_ns)
        if key == _PRIOR_PAIRS_KEY:
            return _PRIOR_PAIRS_CACHE
        loaded: set[str] = set()
        try:
            for line in LOG.read_bytes().splitlines():
                try:
                    loaded.add(_fast_loads(line)["pair"])
                except Exception:
                    continue
        except OSError:
            pass
        _PRIOR_PAIRS_KEY = key
        _PRIOR_PAIRS_CACHE = frozenset(loaded)
        return _PRIOR_PAIRS_CACHE


def _seed_entropy_and_packed(seed_path: str | Path) -> tuple[float, bool]:
    """Stat-cached (seed_entropy, packed) across route precheck + execute + batch scans."""
    p = Path(seed_path)
    entropy_fn = REG.nodes["python_entropy"].fn
    try:
        st = p.stat()
        key = (str(p), st.st_size, st.st_mtime_ns)
    except OSError:
        return entropy_fn(str(p)), is_packed(p)
    with _STATE_LOCK:
        hit = _SEED_META_CACHE.get(key)
    if hit is not None:
        return hit
    val = (entropy_fn(str(p)), is_packed(p))
    with _STATE_LOCK:
        _SEED_META_CACHE[key] = val
    return val


def _shannon(path: Path) -> float:
    """Cached on (path, size, mtime_ns): recomputed only when the file changes."""
    stat = path.stat()
    key = (str(path), stat.st_size, stat.st_mtime_ns)
    cached = _ENTROPY_CACHE.get(key)
    if cached is not None:
        return cached
    data = path.read_bytes()
    if not data:
        value = 0.0
    else:
        counts = [0] * 256
        for byte in data:
            counts[byte] += 1
        total = len(data)
        value = -sum((c / total) * math.log2(c / total) for c in counts if c)
    _ENTROPY_CACHE[key] = value
    return value


def _packing_ratio(path: Path) -> float:
    """Cached on (path, size, mtime_ns): deflate over a 256KB sample is ~2ms."""
    stat = path.stat()
    key = (str(path), stat.st_size, stat.st_mtime_ns)
    cached = _PACKING_CACHE.get(key)
    if cached is None:
        from hashing import packing_ratio  # noqa: PLC0415 -- keeps the import graph flat

        cached = packing_ratio(path)
        _PACKING_CACHE[key] = cached
    return cached


def _packing_bucket(path: Path) -> str:
    """One decimal of the measured ratio; the decimal IS the precision.

    A bucket is a representation choice, so quantising the measurement costs
    nothing. Measured separation survives: orig.exe 0.46 -> r0.5, UPX PE 0.98 ->
    r1.0, same size, same domain.
    """
    return f"r{_packing_ratio(path):.1f}"


def _value_key(value: Any, dom: str = "?") -> str:
    if isinstance(value, str) and Path(value).is_file():
        path = Path(value)
        size = path.stat().st_size
        if STATE_MODE == "feature":
            return f"{dom}|{_packing_bucket(path)}|sz{int(math.log2(max(size, 1)))}"
        return _fingerprint(path)
    if hasattr(value, "model_dump_json"):
        return f"val:{_stable(value.model_dump_json())}"
    return f"val:{_stable(str(value))}"


def _fingerprint(path: Path) -> str:
    """Content identity in O(64KB); see hashing.fingerprint.

    Delegated, not duplicated: the tool cache keys on the SAME identity, and two
    copies of this rule would disagree the first time one of them changed.
    """
    from hashing import fingerprint

    return fingerprint(path)


def _stable(text: str) -> str:
    """hash() is salted per process; a log keyed on it never matches run 2."""
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def guard_requirement(node: Any) -> str | None:
    """The gate is the declared input domain -- derived, never hand-listed.
    A hand-maintained PRE_GUARD silently misses tools (rz_bin_strings slipped
    past it on the first run and failed at the parser instead of the gate)."""
    if not node.ins:
        return None
    leaf, _, _ = normalize(node.ins[0])
    if leaf is not tools_re.ArtifactPath:
        return None
    dom = parse_port(node.ins[0]).dom
    return None if dom == TOP_DOMAIN else dom


def post_check_artifact(
    name: str, node: Any, port: PortSpec | None, out: Any
) -> tuple[str, str]:
    """ok | soft | fail for a produced artifact.

    A mutating tool must produce something the gate can positively identify: an
    INCONCLUSIVE output from upx is a half-written file far more often than it is
    an exotic-but-valid PE, and letting it flow downstream poisons every step
    after it. Read-only tools get the benefit of the doubt instead.
    """
    leaf, _, _ = normalize(node.out)
    if leaf is not tools_re.ArtifactPath:
        return "ok", "in-memory port: TypeAdapter is the contract"  # a dict has no path
    required = None if port is None or port.dom == TOP_DOMAIN else port.dom
    if required is None:
        return "ok", "no domain claim on output"
    path = Path(str(out))
    if not path.exists():
        return "fail", f"output missing: {path}"
    if path.is_dir():
        return ("ok", "directory non-empty") if any(path.iterdir()) else ("fail", "directory empty")
    if path.stat().st_size <= 0:
        return "fail", f"output file is empty: {path}"
    verdict, how = guard_check(path, required)
    if verdict == "accept":
        return "ok", how
    if verdict == "reject":
        return "fail", f"output guard rejected: {how}"
    return ("fail" if name in MUTATING else "soft"), f"output guard inconclusive: {how}"


# --------------------------------------------------------------------------- #
# reachability audit (compile-time) + auto-seeding
# --------------------------------------------------------------------------- #


def audit_reachability(seeds: list[PortSpec]) -> dict[str, Any]:
    """Which tools are statically reachable, and which ports block the rest.

    Fixpoint over artifact types, not over tool nodes: it answers "what seed
    would unlock this tool", which a plain nx.descendants cannot -- NetworkX
    gives the reachable SET, the missing PORT still needs separate logic. At 9
    nodes the fixpoint is both smaller and more informative. Swap in nx.Graph
    when the graph needs SCC / articulation points (>200 nodes).
    """
    available: list[PortSpec] = list(seeds)
    unlocked: list[str] = []
    changed = True
    while changed:
        changed = False
        for name, node in REG.nodes.items():
            if name in unlocked or node.kind not in ("tool", "adapter") or not cost_model.is_priceable(name):
                continue
            ins, out = _ports(node)
            if all(any(product_is_subtype(s, want, LAT) for s in available) for want in ins):
                unlocked.append(name)
                available.append(out)
                changed = True

    dead = [
        name for name, node in REG.nodes.items()
        if node.kind in ("tool", "adapter") and cost_model.is_priceable(name) and name not in unlocked
    ]
    missing: dict[str, list[str]] = {}
    for name in dead:
        ins, _ = _ports(REG.nodes[name])
        unsatisfied = [
            str(want) for want in ins
            if not any(product_is_subtype(s, want, LAT) for s in available)
        ]
        if unsatisfied:
            missing[name] = unsatisfied
    return {"unlocked": unlocked, "dead": dead, "missing": missing}


def materialize(port: PortSpec) -> Any:
    """A seed that can actually pass the domain gate.

    Content comes from MAGIC, not from a fuzzer: `st.from_type(ArtifactPath)`
    yields a random STRING, which is not a file, so every seeded call would die
    at open(). The domain axis is not in the Python annotation -- nothing can
    infer it from the type alone.
    """
    leaf, _, _ = normalize(port.py)
    if leaf is tools_re.Pattern:
        return "MZ"
    if leaf is tools_re.ArtifactPath:
        path = Path(tempfile.gettempdir()) / f"seed_{_stable(str(port))}.bin"
        head = next((m for dom, pats in MAGIC.items() if port.dom == dom for m in pats), b"")
        path.write_bytes(head + bytes(range(256)) * 2)
        return str(path)
    return None


def fuzz_guards(rounds: int = 100) -> str:
    """Hypothesis is right HERE: prove the gate never crashes and never invents
    a fourth verdict. It is not right for seeding."""
    from hypothesis import HealthCheck, given, settings
    from hypothesis import strategies as st

    seen = {"accept": 0, "reject": 0, "inconclusive": 0}
    root = Path(tempfile.gettempdir()) / "rg_fuzz"
    root.mkdir(exist_ok=True)

    @settings(max_examples=rounds, deadline=None, suppress_health_check=list(HealthCheck))
    @given(name=st.text(), data=st.binary())
    def probe(name: str, data: bytes) -> None:
        target = root / f"fz_{_stable(name)}.bin"
        try:
            target.write_bytes(data[:65536])
        except OSError:
            return
        for required in ("pe", "elf", "zip", "apk", "artifact", "family:executable"):
            verdict, _how = guard_check(target, required)
            assert verdict in seen, verdict
            seen[verdict] += 1

    probe()
    return f"hypothesis {rounds} examples -> {seen}"


@dataclass
class Metrics:
    evidence: list[ExecutionEvidence] = field(default_factory=list)
    guards: list[dict] = field(default_factory=list)
    steps: list[dict] = field(default_factory=list)
    seen_pairs: set[str] = field(default_factory=set)
    pairs: list[str] = field(default_factory=list)
    bans: list[str] = field(default_factory=list)


def _cas_eligible(name: str, node: Any) -> bool:
    if node.kind != "tool" or name in content_cas.DEFAULT_SKIP_TOOLS or name.startswith("macro::"):
        return False
    if not content_cas.enabled():
        return False
    fn = node.fn
    mod = getattr(fn, "__module__", "") or ""
    if mod.startswith("verify_"):
        return False
    return content_cas.is_cacheable_fn(name, fn)


def execute(
    steps: list[Step],
    runtime: Runtime,
    metrics: Metrics,
    run_id: str,
    *,
    parallel_waves: bool = True,
    cache_hits_out: list[str] | None = None,
) -> None:
    if not steps:
        return
    if parallel_waves and len(steps) > 1:
        import wave_executor  # noqa: PLC0415

        waves = wave_executor.build_execution_waves(steps, serial_tools=MUTATING)
    else:
        waves = [[(idx, step)] for idx, step in enumerate(steps)]

    collected: list[tuple[int, dict[str, Any], ExecutionEvidence]] = []
    try:
        for wave in waves:
            prepared: list[dict[str, Any]] = []
            pending_indices: list[int] = []
            wave_calls: list[Any] = []

            for orig_idx, (name, binds, out_key) in wave:
                node = REG.nodes[name]
                args = [runtime.values[k] for k in binds]
                state = runtime.state_key()
                pair = f"{_stable('|'.join(sorted(state)))}|{name}"
                # Logged BEFORE the gate: a blocked branch is still a (state, action)
                # the planner considered, and leaving it out made the unseen metric lie.
                metrics.pairs.append(pair)
                if pair not in metrics.seen_pairs:
                    metrics.seen_pairs.add(pair)

                required = guard_requirement(node)
                if required:
                    verdict, how = guard_check(args[0], required)
                    metrics.guards.append({"tool": name, "required": required, "verdict": verdict, "how": how})
                    if verdict == "reject":
                        raise ToolFailure(name, "precondition", f"guard rejected: {how}")

                cas_allowed = _cas_eligible(name, node)
                cas_hit = False
                cas_val: Any = None
                cas_lat = 0.0
                if cas_allowed:
                    cas_t0 = time.perf_counter()
                    cas_hit, cas_val = content_cas.cas_get(name, args, fn=node.fn)
                    cas_lat = time.perf_counter() - cas_t0

                was_cached = cas_hit
                if not cas_hit and node.cache_probe is not None and args:
                    try:
                        was_cached = bool(node.cache_probe(args[0]))
                    except Exception:  # noqa: BLE001 -- a broken probe must not block
                        was_cached = False
                input_bytes: int | None = None
                if args and isinstance(args[0], (str, os.PathLike)):
                    try:
                        first_path = Path(args[0])
                        if first_path.is_file():
                            input_bytes = first_path.stat().st_size
                    except (OSError, ValueError):
                        input_bytes = None

                prediction = cost_model.measured_p90(name)
                entry_pos = len(prepared)
                prepared.append({
                    "index": orig_idx,
                    "name": name,
                    "node": node,
                    "binds": binds,
                    "out_key": out_key,
                    "args": args,
                    "pair": pair,
                    "was_cached": was_cached,
                    "cas_allowed": cas_allowed,
                    "cas_hit": cas_hit,
                    "cas_val": cas_val,
                    "cas_lat": cas_lat,
                    "input_bytes": input_bytes,
                    "prediction": prediction,
                })
                if cas_hit:
                    if cache_hits_out is not None and name not in cache_hits_out:
                        cache_hits_out.append(name)
                else:
                    pending_indices.append(entry_pos)

            exec_results: dict[int, Any] = {}
            if len(pending_indices) > 1:
                import wave_executor  # noqa: PLC0415

                for pos in pending_indices:
                    item = prepared[pos]
                    wave_calls.append(
                        wave_executor.WaveCall(
                            index=item["index"],
                            tool=item["name"],
                            fn=item["node"].fn,
                            args=tuple(item["args"]),
                        )
                    )
                for pos, res in zip(pending_indices, wave_executor.run_wave_functions(wave_calls), strict=False):
                    exec_results[pos] = res
            elif len(pending_indices) == 1:
                pos = pending_indices[0]
                item = prepared[pos]
                started = time.perf_counter()
                raw_val = None
                raw_err: BaseException | None = None
                try:
                    raw_val = item["node"].fn(*item["args"])
                except Exception as exc:  # noqa: BLE001 -- every tool error is data here
                    raw_err = exc
                lat_s = time.perf_counter() - started
                exec_results[pos] = type("_InlineRes", (), {
                    "index": item["index"],
                    "tool": item["name"],
                    "latency_s": lat_s,
                    "value": raw_val,
                    "error": raw_err,
                })()

            first_failure: ToolFailure | None = None
            for pos, item in enumerate(prepared):
                orig_idx = item["index"]
                name = item["name"]
                node = item["node"]
                binds = item["binds"]
                out_key = item["out_key"]
                pair = item["pair"]
                was_cached = item["was_cached"]
                cas_hit = item["cas_hit"]
                input_bytes = item["input_bytes"]
                prediction = item["prediction"]

                if cas_hit:
                    latency = float(item["cas_lat"])
                    out = item["cas_val"]
                    kind = "none"
                    error: BaseException | None = None
                else:
                    res = exec_results[pos]
                    latency = float(res.latency_s)
                    if res.error is not None:
                        kind = "contract" if isinstance(res.error, ContractViolation) else "transient"
                        error = res.error
                        out = None
                    else:
                        try:
                            out = post_assert(node, res.value)
                            kind = "none"
                            error = None
                        except ContractViolation as exc:
                            kind, error, out = "contract", exc, None
                        except Exception as exc:  # noqa: BLE001 -- every tool error is data here
                            kind, error, out = "transient", exc, None

                in_ports = tuple(runtime.ports[key] for key in binds)
                if node.kind == "adapter":
                    if name in REG.adapters and in_ports:
                        applied = REG.adapters[name].apply(in_ports[0], LAT)
                        produced = applied if applied is not None else output_port(node, in_ports)
                    elif name.startswith("lift::") and in_ports:
                        base_out = parse_port(node.out)
                        out_dom = in_ports[0].dom if base_out.dom == TOP_DOMAIN else base_out.dom
                        produced = PortSpec(base_out.py, out_dom)
                    else:
                        produced = output_port(node, in_ports)
                else:
                    produced = output_port(node, in_ports)
                is_artifact = normalize(node.out)[0] is tools_re.ArtifactPath
                soft = False
                if kind == "none":
                    status, why = post_check_artifact(name, node, produced, out)
                    if status == "fail":
                        kind, error = "effect", RuntimeError(f"post-condition failed: {why}")
                    elif status == "soft":
                        soft = True
                        metrics.guards.append(
                            {"tool": name, "required": produced.dom, "verdict": "inconclusive",
                             "how": why, "side": "post"}
                        )
                    else:
                        if is_artifact and produced.dom != TOP_DOMAIN:
                            metrics.guards.append(
                                {"tool": name, "required": produced.dom, "verdict": "accept",
                                 "how": why, "side": "post"}
                            )
                error_class = "effect_soft" if soft and kind == "none" else kind

                if kind == "none" and not cas_hit and item["cas_allowed"]:
                    content_cas.cas_put(name, item["args"], out, fn=node.fn)

                if not cas_hit and latency > 0.0:
                    try:
                        cost_model.record_measurement(
                            name,
                            latency,
                            cached=was_cached,
                            ok=(error_class == "none"),
                            input_bytes=input_bytes,
                            source="runtime",
                        )
                    except (ValueError, OSError) as exc:
                        log.debug("latency record skipped for %s: %s", name, exc)

                ev = ExecutionEvidence(
                    run_id=run_id,
                    node=name,
                    context_key=f"{run_id}:{pair}",
                    error_class=error_class,  # type: ignore[arg-type]
                    pred_p90_latency=prediction,
                    actual_latency=latency,
                )
                step_rec = {"tool": name, "latency_s": round(latency, 3), "error": error_class}
                collected.append((orig_idx, step_rec, ev))
                if kind != "none":
                    if first_failure is None:
                        first_failure = ToolFailure(name, kind, str(error)[:200])
                else:
                    runtime.values[out_key] = out
                    runtime.ports[out_key] = produced

            if first_failure is not None:
                raise first_failure
    finally:
        if collected:
            collected.sort(key=lambda entry: entry[0])
            for _idx, step_rec, ev in collected:
                metrics.evidence.append(ev)
                metrics.steps.append(step_rec)


def run(
    label: str,
    seed_path: str | Path,
    seed_domain: str,
    goal: "PortSpec | Sequence[PortSpec]",
    extra_seeds: dict[str, PortSpec] | None = None,
    seed_values: dict[str, str] | None = None,
    policy_seed_key: str = "seed:0",
    dry_run: bool = False,
    max_p90_budget: float | None = None,
    max_depth: int = MAX_DEPTH,
    approve: bool = False,
    max_nodes: int = MAX_NODES,
    # Search knobs exposed for the MAP-Elites loop: both change WHICH plan wins
    # (A* weight trades optimality for speed, a ban removes a producer) without
    # changing the graph. Defaults keep single-run behaviour identical.
    plan_weight: float = 1.0,
    plan_banned: set[str] | None = None,
    *,
    solver: str = "best_first",
    session_memory: Any = None,
    auto_adapt: bool = False,
    speculative_groups: dict[str, Sequence[Any]] | None = None,
    auto_speculative: bool = False,
    bandit: Any = None,
    bandit_ctx_key: str | None = None,
    bandit_features: Sequence[float] | None = None,
    use_bandit_cost: bool = False,
    cost_fn: Any = None,
    distiller: Any = None,
    pattern_key: str | None = None,
    max_repairs: int = 3,
    parallel_waves: bool = True,
) -> dict:
    started = time.perf_counter()  # runlog elapsed_s; run() is the only clock owner
    seed_path = Path(seed_path)
    metrics = Metrics()
    prior, adapters, aci = EffectPrior(), AdapterStats(), ACICostCalibrator()
    seed_key = "seed:0"
    seed_port = PortSpec(tools_re.ArtifactPath, seed_domain)
    runtime = Runtime({seed_key: str(seed_path)}, {seed_key: seed_port})
    for key, port in (extra_seeds or {}).items():
        value = (seed_values or {}).get(key) or materialize(port)
        if value is not None:
            runtime.values[key] = value
            runtime.ports[key] = port

    seed_entropy, packed = _seed_entropy_and_packed(seed_path)

    def policy(tool: str, sym: Sym) -> bool:
        return not (packed and sym.key == policy_seed_key and tool in static_readers())

    banned: set[str] = set()
    run_id = f"{label}@{int(time.time())}"
    # Execution facts as a typed artifact. Seeded before planning so the port can
    # bind, then overwritten with the real numbers just before execution -- that
    # is what makes evaluate_verdict and CLI decide() one code path.
    ctx_key, ctx_port = "ctx:0", PortSpec(ExecutionContext, "artifact")
    runtime.values[ctx_key] = ExecutionContext(
        plan_status="planned", predicted_p90_s=0.0, budget_s=max_p90_budget
    )
    runtime.ports[ctx_key] = ctx_port
    sym_seeds = {seed_key: Sym(seed_key, seed_port), ctx_key: Sym(ctx_key, ctx_port)}
    for key, port in (extra_seeds or {}).items():
        if key in runtime.values:
            sym_seeds[key] = Sym(key, port)
    initial_ports_snapshot = dict(runtime.ports)
    plan_steps = None
    cost = 0.0
    plan_status = "no_attempt"
    succeeded = False
    predicted_p90 = 0.0
    cache_hits: list[str] = []
    failures = 0
    effective_cost_fn = (
        bandit_cost_fn(
            bandit,
            bandit_ctx_key if bandit_ctx_key is not None else seed_domain,
            base_cost_fn=cost_fn,
        )
        if use_bandit_cost and bandit is not None
        else cost_fn
    )
    eff_bandit_ver = (
        getattr(bandit, "_version", None)
        if use_bandit_cost and bandit is not None
        else None
    )
    if dry_run:
        # Plan without executing: lets a test fault-inject whichever tool the
        # planner ACTUALLY picks first, instead of hardcoding a name and quietly
        # testing a tool that the cost table says will never run.
        preview = plan(goal, sym_seeds, policy, plan_banned or banned,
                       heuristic="hadd", max_depth=max_depth, weight=plan_weight,
                       max_nodes=max_nodes, cache_context=f"packed={packed}",
                       solver=solver, cost_fn=effective_cost_fn,
                       bandit_version=eff_bandit_ver)
        return {
            "label": label,
            "goals": [str(g) for g in ((goal,) if isinstance(goal, PortSpec) else goal)],
            "plan": [s[0] for s in preview[0]] if preview else None,
            "plan_status": "dry_run" if preview else "unsatisfiable",
            "cost": round(preview[1], 2) if preview else None,
            "steps": [],
            "guards": [],
            "bans": [],
            "goal_hit": False,
        }

    prior_pairs = _load_prior_pairs()
    metrics.seen_pairs = set(prior_pairs)

    def _validate_plan_gates(
        steps_to_check: Sequence[Step],
        rt: Runtime,
    ) -> tuple[str | None, float, list[str]]:
        pred = 0.0
        hits: list[str] = []
        for step in steps_to_check:
            node = REG.nodes[step[0]]
            probe = node.cache_probe
            hit = False
            probe_started = time.perf_counter()
            if probe is not None:
                try:
                    hit = bool(probe(rt.values[step[1][0]])) if step[1] else False
                except Exception:  # noqa: BLE001 -- a broken probe must not block
                    hit = False
            if hit:
                hits.append(step[0])
                # Charged what the probe just cost, not a constant.
                pred += max(0.0, time.perf_counter() - probe_started)
            else:
                estimate = cost_model.measured_p90(step[0])
                if node.p90_estimate is not None and step[1]:
                    try:
                        est = node.p90_estimate(rt.values[step[1][0]])
                        if (
                            est is not None
                            and not isinstance(est, bool)
                            and isinstance(est, (int, float))
                            and math.isfinite(float(est))
                            and float(est) > 0.0
                        ):
                            estimate = float(est)
                    except Exception as exc:  # noqa: BLE001 -- fall back to measured p90
                        logging.getLogger(__name__).debug("p90_estimate failed for %s: %s", step[0], exc)
                if estimate is None:
                    if node.kind == "adapter":
                        estimate = 0.0
                    else:
                        return f"unmeasured_p90:{step[0]}", 0.0, hits
                pred += estimate
        heavy = next(
            (step[0] for step in steps_to_check if REG.nodes[step[0]].execution_tier != "fast_static"),
            None,
        )
        if heavy is not None and not approve:
            return f"approval_required:{heavy}", pred, hits
        if max_p90_budget is not None and pred > max_p90_budget:
            return "budget_refused", pred, hits
        return None, pred, hits

    def _auto_speculative_candidates(step: Step, rt: Runtime) -> list[Any] | None:
        name, binds, _out_key = step
        node = REG.nodes[name]
        if (
            node.kind != "tool"
            or node.execution_tier != "fast_static"
            or node.fn is None
            or name in MUTATING
            or len(binds) != 1
            or binds[0] not in rt.values
        ):
            return None
        in_key = binds[0]
        in_port = rt.ports[in_key]
        in_sym = Sym(in_key, in_port)
        arg_val = rt.values[in_key]
        req = guard_requirement(node)
        if req and guard_check(arg_val, req)[0] == "reject":
            return None
        produced = output_port(node, (in_port,))
        active_bans = set(plan_banned or ()) | banned
        arg_fp: str | None = None
        if session_memory is not None:
            import runtime_healing as RH  # noqa: PLC0415

            arg_fp = RH.step_input_fingerprint(step, rt)
        siblings: list[tuple[float, str, Any]] = []
        for sib_name in sorted(REG.nodes):
            if sib_name == name or sib_name in active_bans or sib_name in MUTATING:
                continue
            if session_memory is not None and arg_fp is not None and session_memory.is_blocked(sib_name, arg_fp):
                continue
            sib = REG.nodes[sib_name]
            if (
                sib.kind != "tool"
                or sib.execution_tier != "fast_static"
                or sib.fn is None
                or len(sib.ins) != 1
                or not cost_model.is_priceable(sib_name)
            ):
                continue
            want = parse_port(sib.ins[0])
            if not (policy(sib_name, in_sym) and product_is_subtype(in_port, want, LAT)):
                continue
            sib_out = output_port(sib, (in_port,))
            if not product_is_subtype(sib_out, produced, LAT):
                continue
            sib_req = guard_requirement(sib)
            if sib_req and guard_check(arg_val, sib_req)[0] == "reject":
                continue
            sib_p90 = cost_model.measured_p90(sib_name)
            if sib_p90 is None:
                continue
            siblings.append((sib_p90, sib_name, sib))
        if not siblings:
            return None
        import runtime_healing as RH  # noqa: PLC0415

        siblings.sort(key=lambda item: (item[0], item[1]))
        return [
            RH.SpeculativeCandidate(
                name=name, fn=node.fn, args=(arg_val,), node=node, expected_port=produced
            ),
            RH.SpeculativeCandidate(
                name=siblings[0][1],
                fn=siblings[0][2].fn,
                args=(arg_val,),
                node=siblings[0][2],
                expected_port=produced,
            ),
        ]

    def _commit_speculative_step(
        step: Step,
        rt: Runtime,
        spec_res: Any,
        pair: str,
        input_bytes: int | None,
    ) -> ToolFailure | None:
        name, binds, out_key = step
        node = REG.nodes[name]
        winner = spec_res.winner
        prediction = cost_model.measured_p90(winner)
        if prediction is None:
            prediction = cost_model.measured_p90(name)

        try:
            out = post_assert(node, spec_res.value)
            kind = "none"
            err_obj: Exception | None = None
        except ContractViolation as exc:
            kind, err_obj, out = "contract", exc, None

        in_ports = tuple(rt.ports[k] for k in binds)
        produced = output_port(node, in_ports)
        is_artifact = normalize(node.out)[0] is tools_re.ArtifactPath
        soft = False
        if kind == "none":
            status, why = post_check_artifact(name, node, produced, out)
            if status == "fail":
                kind, err_obj = "effect", RuntimeError(f"post-condition failed: {why}")
            elif status == "soft":
                soft = True
                metrics.guards.append(
                    {"tool": winner, "required": produced.dom, "verdict": "inconclusive",
                     "how": why, "side": "post"}
                )
            elif is_artifact and produced.dom != TOP_DOMAIN:
                metrics.guards.append(
                    {"tool": winner, "required": produced.dom, "verdict": "accept",
                     "how": why, "side": "post"}
                )
        err_cls = "effect_soft" if soft and kind == "none" else kind

        if (
            spec_res.latency_s > 0.0
            and winner in REG.nodes
            and not cost_model._is_synthetic_runtime(winner)
        ):
            try:
                cost_model.record_measurement(
                    winner,
                    spec_res.latency_s,
                    cached=False,
                    ok=(err_cls == "none"),
                    input_bytes=input_bytes,
                    source="runtime",
                )
            except (ValueError, OSError) as exc:
                log.debug("latency record skipped for %s: %s", winner, exc)

        metrics.evidence.append(
            ExecutionEvidence(
                run_id=run_id,
                node=winner,
                context_key=f"{run_id}:{pair}",
                error_class=err_cls,  # type: ignore[arg-type]
                pred_p90_latency=prediction,
                actual_latency=spec_res.latency_s,
            )
        )
        metrics.steps.append(
            {
                "tool": winner,
                "latency_s": round(spec_res.latency_s, 3),
                "error": err_cls,
                "speculative": True,
                "cancelled": list(spec_res.cancelled),
            }
        )
        if kind != "none":
            return ToolFailure(winner, kind, str(err_obj)[:200])
        rt.values[out_key] = out
        rt.ports[out_key] = produced
        return None

    def _execute_steps(steps_to_run: list[Step], rt: Runtime) -> None:
        if not speculative_groups and not auto_speculative:
            execute(
                steps_to_run,
                rt,
                metrics,
                run_id,
                parallel_waves=parallel_waves,
                cache_hits_out=cache_hits,
            )
            return
        import runtime_healing as RH  # noqa: PLC0415

        if parallel_waves and len(steps_to_run) > 1:
            import wave_executor  # noqa: PLC0415

            waves = wave_executor.build_execution_waves(steps_to_run, serial_tools=MUTATING)
        else:
            waves = [[(idx, st)] for idx, st in enumerate(steps_to_run)]

        start_steps = len(metrics.steps)
        start_ev = len(metrics.evidence)
        order_idx: list[int] = []
        try:
            for wave in waves:
                if len(wave) == 1:
                    orig_idx, step = wave[0]
                    name, binds, out_key = step
                    node = REG.nodes[name]
                    args = [rt.values[k] for k in binds]
                    # Check CAS first before spinning up speculative candidates.
                    if _cas_eligible(name, node):
                        cas_hit, _ = content_cas.cas_get(name, args, fn=node.fn)
                        if cas_hit:
                            before = len(metrics.steps)
                            try:
                                execute([step], rt, metrics, run_id, parallel_waves=False, cache_hits_out=cache_hits)
                            finally:
                                order_idx.extend([orig_idx] * (len(metrics.steps) - before))
                            continue
                    cands = speculative_groups.get(name) if speculative_groups else None
                    if not cands and auto_speculative:
                        cands = _auto_speculative_candidates(step, rt)
                    if not cands:
                        before = len(metrics.steps)
                        try:
                            execute([step], rt, metrics, run_id, parallel_waves=False, cache_hits_out=cache_hits)
                        finally:
                            order_idx.extend([orig_idx] * (len(metrics.steps) - before))
                        continue
                    state = rt.state_key()
                    pair = f"{_stable('|'.join(sorted(state)))}|{name}"
                    metrics.pairs.append(pair)
                    if pair not in metrics.seen_pairs:
                        metrics.seen_pairs.add(pair)
                    input_bytes: int | None = None
                    if args and isinstance(args[0], (str, os.PathLike)):
                        try:
                            first_path = Path(args[0])
                            if first_path.is_file():
                                input_bytes = first_path.stat().st_size
                        except (OSError, ValueError):
                            input_bytes = None
                    spec_res = RH.speculative_execute(list(cands))
                    before = len(metrics.steps)
                    fail = _commit_speculative_step(step, rt, spec_res, pair, input_bytes)
                    order_idx.extend([orig_idx] * (len(metrics.steps) - before))
                    if fail is not None:
                        raise fail
                    if _cas_eligible(name, node) and out_key in rt.values:
                        content_cas.cas_put(name, args, rt.values[out_key], fn=node.fn)
                    continue

                # Multi-step wave: serve CAS hits inline, run uncached speculative & regular steps concurrently,
                # then commit all results serially on the main thread.
                import wave_executor  # noqa: PLC0415

                wave_meta: list[dict[str, Any]] = []
                pending_meta_pos: list[int] = []
                wave_calls: list[Any] = []
                for orig_idx, step in wave:
                    name, binds, out_key = step
                    node = REG.nodes[name]
                    args = [rt.values[k] for k in binds]
                    state = rt.state_key()
                    pair = f"{_stable('|'.join(sorted(state)))}|{name}"
                    metrics.pairs.append(pair)
                    if pair not in metrics.seen_pairs:
                        metrics.seen_pairs.add(pair)
                    input_bytes = None
                    if args and isinstance(args[0], (str, os.PathLike)):
                        try:
                            first_path = Path(args[0])
                            if first_path.is_file():
                                input_bytes = first_path.stat().st_size
                        except (OSError, ValueError):
                            input_bytes = None

                    cas_allowed = _cas_eligible(name, node)
                    cas_hit = False
                    cas_val: Any = None
                    cas_lat = 0.0
                    if cas_allowed:
                        required = guard_requirement(node)
                        if required:
                            verdict, how = guard_check(args[0], required)
                            metrics.guards.append({"tool": name, "required": required, "verdict": verdict, "how": how})
                            if verdict == "reject":
                                raise ToolFailure(name, "precondition", f"guard rejected: {how}")
                        cas_t0 = time.perf_counter()
                        cas_hit, cas_val = content_cas.cas_get(name, args, fn=node.fn)
                        cas_lat = time.perf_counter() - cas_t0
                        if cas_hit:
                            if name not in cache_hits:
                                cache_hits.append(name)
                            wave_meta.append({
                                "index": orig_idx,
                                "kind": "cas",
                                "step": step,
                                "node": node,
                                "args": args,
                                "pair": pair,
                                "cas_val": cas_val,
                                "cas_lat": cas_lat,
                                "input_bytes": input_bytes,
                                "prediction": cost_model.measured_p90(name),
                            })
                            continue

                    cands = speculative_groups.get(name) if speculative_groups else None
                    if not cands and auto_speculative:
                        cands = _auto_speculative_candidates(step, rt)
                    pos = len(wave_meta)
                    if cands:
                        cands_list = list(cands)
                        wave_meta.append({
                            "index": orig_idx,
                            "kind": "speculative",
                            "step": step,
                            "node": node,
                            "args": args,
                            "cas_allowed": cas_allowed,
                            "pair": pair,
                            "input_bytes": input_bytes,
                        })
                        pending_meta_pos.append(pos)
                        wave_calls.append(
                            wave_executor.WaveCall(
                                index=orig_idx,
                                tool=name,
                                fn=RH.speculative_execute,
                                args=(cands_list,),
                            )
                        )
                    else:
                        if not cas_allowed:
                            required = guard_requirement(node)
                            if required:
                                verdict, how = guard_check(args[0], required)
                                metrics.guards.append({"tool": name, "required": required, "verdict": verdict, "how": how})
                                if verdict == "reject":
                                    raise ToolFailure(name, "precondition", f"guard rejected: {how}")
                        was_cached = False
                        if node.cache_probe is not None and args:
                            try:
                                was_cached = bool(node.cache_probe(args[0]))
                            except Exception:  # noqa: BLE001
                                was_cached = False
                        wave_meta.append({
                            "index": orig_idx,
                            "kind": "regular",
                            "step": step,
                            "node": node,
                            "args": args,
                            "cas_allowed": cas_allowed,
                            "pair": pair,
                            "was_cached": was_cached,
                            "input_bytes": input_bytes,
                            "prediction": cost_model.measured_p90(name),
                        })
                        pending_meta_pos.append(pos)
                        wave_calls.append(
                            wave_executor.WaveCall(
                                index=orig_idx,
                                tool=name,
                                fn=node.fn,
                                args=tuple(args),
                            )
                        )

                exec_results: dict[int, Any] = {}
                if len(wave_calls) > 1:
                    for pos, res in zip(pending_meta_pos, wave_executor.run_wave_functions(wave_calls), strict=False):
                        exec_results[pos] = res
                elif len(wave_calls) == 1:
                    pos = pending_meta_pos[0]
                    call = wave_calls[0]
                    started_one = time.perf_counter()
                    raw_val = None
                    raw_err: BaseException | None = None
                    try:
                        raw_val = call.fn(*call.args)
                    except Exception as exc:  # noqa: BLE001
                        raw_err = exc
                    exec_results[pos] = type("_InlineRes", (), {
                        "index": call.index,
                        "tool": call.tool,
                        "latency_s": time.perf_counter() - started_one,
                        "value": raw_val,
                        "error": raw_err,
                    })()

                first_failure: ToolFailure | None = None
                for pos, meta in enumerate(wave_meta):
                    orig_idx = meta["index"]
                    step = meta["step"]
                    name, binds, out_key = step
                    if meta["kind"] == "cas":
                        node = meta["node"]
                        latency = float(meta["cas_lat"])
                        out = meta["cas_val"]
                        in_ports = tuple(rt.ports[k] for k in binds)
                        produced = output_port(node, in_ports)
                        metrics.evidence.append(
                            ExecutionEvidence(
                                run_id=run_id,
                                node=name,
                                context_key=f"{run_id}:{meta['pair']}",
                                error_class="none",
                                pred_p90_latency=meta["prediction"],
                                actual_latency=latency,
                            )
                        )
                        metrics.steps.append({"tool": name, "latency_s": round(latency, 3), "error": "none"})
                        order_idx.append(orig_idx)
                        rt.values[out_key] = out
                        rt.ports[out_key] = produced
                    elif meta["kind"] == "speculative":
                        res = exec_results[pos]
                        if res.error is not None:
                            fail = (
                                res.error
                                if isinstance(res.error, ToolFailure)
                                else ToolFailure(name, "transient", str(res.error)[:200])
                            )
                            if first_failure is None:
                                first_failure = fail
                        else:
                            before = len(metrics.steps)
                            fail = _commit_speculative_step(
                                step, rt, res.value, meta["pair"], meta["input_bytes"]
                            )
                            order_idx.extend([orig_idx] * (len(metrics.steps) - before))
                            if fail is not None and first_failure is None:
                                first_failure = fail
                            elif fail is None and meta["cas_allowed"] and out_key in rt.values:
                                content_cas.cas_put(
                                    name, meta["args"], rt.values[out_key], fn=meta["node"].fn
                                )
                    else:
                        res = exec_results[pos]
                        node = meta["node"]
                        latency = float(res.latency_s)
                        if res.error is not None:
                            kind = "contract" if isinstance(res.error, ContractViolation) else "transient"
                            err_obj: BaseException | None = res.error
                            out = None
                        else:
                            try:
                                out = post_assert(node, res.value)
                                kind = "none"
                                err_obj = None
                            except ContractViolation as exc:
                                kind, err_obj, out = "contract", exc, None
                            except Exception as exc:  # noqa: BLE001
                                kind, err_obj, out = "transient", exc, None
                        in_ports = tuple(rt.ports[k] for k in binds)
                        produced = output_port(node, in_ports)
                        is_artifact = normalize(node.out)[0] is tools_re.ArtifactPath
                        soft = False
                        if kind == "none":
                            status, why = post_check_artifact(name, node, produced, out)
                            if status == "fail":
                                kind, err_obj = "effect", RuntimeError(f"post-condition failed: {why}")
                            elif status == "soft":
                                soft = True
                                metrics.guards.append(
                                    {"tool": name, "required": produced.dom, "verdict": "inconclusive",
                                     "how": why, "side": "post"}
                                )
                            elif is_artifact and produced.dom != TOP_DOMAIN:
                                metrics.guards.append(
                                    {"tool": name, "required": produced.dom, "verdict": "accept",
                                     "how": why, "side": "post"}
                                )
                        err_cls = "effect_soft" if soft and kind == "none" else kind
                        if kind == "none" and meta["cas_allowed"]:
                            content_cas.cas_put(name, meta["args"], out, fn=node.fn)
                        if latency > 0.0:
                            try:
                                cost_model.record_measurement(
                                    name,
                                    latency,
                                    cached=meta["was_cached"],
                                    ok=(err_cls == "none"),
                                    input_bytes=meta["input_bytes"],
                                    source="runtime",
                                )
                            except (ValueError, OSError) as exc:
                                log.debug("latency record skipped for %s: %s", name, exc)
                        metrics.evidence.append(
                            ExecutionEvidence(
                                run_id=run_id,
                                node=name,
                                context_key=f"{run_id}:{meta['pair']}",
                                error_class=err_cls,  # type: ignore[arg-type]
                                pred_p90_latency=meta["prediction"],
                                actual_latency=latency,
                            )
                        )
                        metrics.steps.append({"tool": name, "latency_s": round(latency, 3), "error": err_cls})
                        order_idx.append(orig_idx)
                        if kind != "none":
                            if first_failure is None:
                                first_failure = ToolFailure(name, kind, str(err_obj)[:200])
                        else:
                            rt.values[out_key] = out
                            rt.ports[out_key] = produced
                if first_failure is not None:
                    raise first_failure
        finally:
            if order_idx and len(order_idx) == len(metrics.steps) - start_steps:
                perm = sorted(range(len(order_idx)), key=lambda i: order_idx[i])
                if perm != list(range(len(order_idx))):
                    slice_steps = metrics.steps[start_steps:]
                    metrics.steps[start_steps:] = [slice_steps[i] for i in perm]
                    if len(order_idx) == len(metrics.evidence) - start_ev:
                        slice_ev = metrics.evidence[start_ev:]
                        metrics.evidence[start_ev:] = [slice_ev[i] for i in perm]

    if session_memory is not None:
        import runtime_healing as RH  # noqa: PLC0415

        last_budget: dict[str, int] = {}
        last_cost = 0.0
        gate_block: tuple[str, float, list[str], list[Step], float] | None = None

        def _repair_planner(
            goals_seq: Sequence[PortSpec],
            rt: Runtime,
            banned_set: set[str],
        ) -> Sequence[Step] | None:
            nonlocal last_budget, last_cost, predicted_p90, cache_hits, gate_block
            gate_block = None
            last_budget = {}
            rt_seeds = {k: Sym(k, p) for k, p in rt.ports.items()}
            combined_banned = set(plan_banned or ()) | set(banned_set)
            found = plan(
                goals_seq,
                rt_seeds,
                policy,
                combined_banned,
                max_depth=max_depth,
                weight=plan_weight,
                max_nodes=max_nodes,
                stats=last_budget,
                cache_context=f"packed={packed}",
                solver=solver,
                cost_fn=effective_cost_fn,
                bandit_version=eff_bandit_ver,
            )
            if found is None:
                return None
            cand_steps, cand_cost = found
            if auto_adapt:
                cand_steps = RH.auto_coerce_plan(
                    cand_steps, rt.ports, REG, LAT, adapter_stats=adapters
                )
            gate_err, pred, hits = _validate_plan_gates(cand_steps, rt)
            if gate_err is not None:
                gate_block = (gate_err, pred, hits, list(cand_steps), cand_cost)
                return None
            last_cost = cand_cost
            predicted_p90 = pred
            cache_hits = hits
            rt.values[ctx_key] = ExecutionContext(
                plan_status="ok", predicted_p90_s=pred, budget_s=max_p90_budget
            )
            return cand_steps

        def _repair_executor(step: Step, rt: Runtime) -> Any:
            _execute_steps([step], rt)
            return rt.values.get(step[2])

        # Fast wave-parallel path when the initial plan has >=2 concurrent steps in a wave
        # and session_memory has no pre-blocked pairs; on any ToolFailure, roll back runtime
        # and metrics cleanly and fall through to step-by-step repair.
        wave_fast_done = False
        if parallel_waves and not getattr(session_memory, "failed_pairs", None):
            import wave_executor  # noqa: PLC0415

            initial_goals = (goal,) if isinstance(goal, PortSpec) else tuple(goal)
            rt_snapshot_vals = dict(runtime.values)
            rt_snapshot_ports = dict(runtime.ports)
            initial_cand = _repair_planner(initial_goals, runtime, set())
            if gate_block is not None:
                plan_status, predicted_p90, cache_hits, plan_steps, cost = gate_block
                succeeded = False
                wave_fast_done = True
            elif initial_cand is not None:
                cand_list = list(initial_cand)
                cand_waves = wave_executor.build_execution_waves(cand_list, serial_tools=MUTATING)
                if any(len(w) > 1 for w in cand_waves):
                    steps_len = len(metrics.steps)
                    ev_len = len(metrics.evidence)
                    guards_len = len(metrics.guards)
                    pairs_len = len(metrics.pairs)
                    try:
                        _execute_steps(cand_list, runtime)
                        for st in cand_list:
                            session_memory.record_success(st[0])
                        plan_steps = cand_list
                        cost = last_cost
                        plan_status = "ok"
                        succeeded = True
                        wave_fast_done = True
                    except ToolFailure:
                        runtime.values = rt_snapshot_vals
                        runtime.ports = rt_snapshot_ports
                        del metrics.steps[steps_len:]
                        del metrics.evidence[ev_len:]
                        del metrics.guards[guards_len:]
                        del metrics.pairs[pairs_len:]

        if not wave_fast_done:
            repair_res = RH.repair_execute_loop(
                goal,
                runtime,
                _repair_planner,
                _repair_executor,
                session_memory,
                max_repairs=max_repairs,
            )
            if gate_block is not None:
                plan_status, predicted_p90, cache_hits, plan_steps, cost = gate_block
                succeeded = False
            else:
                plan_steps = repair_res.steps
                runtime = repair_res.runtime
                cost = last_cost
                if repair_res.status in ("ok", "ok_after_repair"):
                    plan_status = repair_res.status
                    succeeded = True
                elif repair_res.status == "unsatisfiable":
                    plan_status = "budget_exhausted" if last_budget.get("exhausted") else "unsatisfiable"
                else:
                    plan_status = repair_res.status
                for rec in repair_res.memory.history:
                    entry = f"{rec.tool}: {rec.error_class}: {rec.detail}"
                    if entry not in metrics.bans:
                        metrics.bans.append(entry)
    else:
        for _attempt in range(3):
            budget: dict[str, int] = {}
            found = plan(goal, sym_seeds, policy, plan_banned or banned, max_depth=max_depth,
                         weight=plan_weight, max_nodes=max_nodes, stats=budget,
                         cache_context=f"packed={packed}", solver=solver,
                         cost_fn=effective_cost_fn, bandit_version=eff_bandit_ver)
            if found is None:
                # Budget exhaustion is NOT the same as "unreachable" -- it means the
                # search gave up, and silently returning None hid that once already.
                plan_status = "budget_exhausted" if budget.get("exhausted") else "unsatisfiable"
                break
            plan_steps, cost = found
            if auto_adapt:
                import runtime_healing as RH  # noqa: PLC0415

                plan_steps = RH.auto_coerce_plan(
                    plan_steps, runtime.ports, REG, LAT, adapter_stats=adapters
                )
            gate_err, predicted_p90, cache_hits = _validate_plan_gates(plan_steps, runtime)
            if gate_err is not None:
                plan_status = gate_err
                break
            # Real facts land in the context artifact the verdict node will read.
            runtime.values[ctx_key] = ExecutionContext(
                plan_status="ok", predicted_p90_s=predicted_p90, budget_s=max_p90_budget
            )
            try:
                _execute_steps(plan_steps, runtime)
                succeeded = True
                # "ok" must not erase the repair history: a run that needed two
                # attempts is a different fact from a clean first pass.
                plan_status = "ok_after_repair" if metrics.bans else "ok"
                break
            except ToolFailure as failure:
                failures += 1
                banned.add(failure.tool)
                metrics.bans.append(f"{failure.tool}: {failure.kind}: {failure.detail}")
        # Only a real execution failure earns this label. Gates that stop the run
        # before executing (budget, approval, unmeasured) must keep their own status.
        if not succeeded and failures and not plan_status.startswith(("budget", "approval", "unsatisf", "unmeasured")):
            plan_status = "failed_after_repair"

    for ev in metrics.evidence:
        prior.observe(ev)
        adapters.observe(ev)
        aci.observe(ev)
    goals = (goal,) if isinstance(goal, PortSpec) else tuple(goal)

    if bandit is not None and metrics.steps:
        import online_adaptation as OA  # noqa: PLC0415

        ctx_k = bandit_ctx_key if bandit_ctx_key is not None else seed_domain
        tool_findings: dict[str, int] = {}
        if succeeded and plan_steps:
            for tname, _binds, out_key in plan_steps:
                out_val = runtime.values.get(out_key)
                if out_val is not None and hasattr(out_val, "findings"):
                    try:
                        tool_findings[tname] = tool_findings.get(tname, 0) + len(out_val.findings)
                    except TypeError:
                        pass
        with _STATE_LOCK:
            if hasattr(bandit, "fail") and hasattr(bandit, "counts"):
                has_ig = hasattr(bandit, "findings_yield")
                for st in metrics.steps:
                    ok_flag = st.get("error", "none") == "none"
                    if has_ig:
                        bandit.update(
                            ctx_k,
                            st["tool"],
                            ok=ok_flag,
                            latency_s=st.get("latency_s"),
                            complete=ok_flag,
                            findings_count=tool_findings.pop(st["tool"], 0) if ok_flag else 0,
                        )
                    else:
                        bandit.update(
                            ctx_k,
                            st["tool"],
                            ok=ok_flag,
                            latency_s=st.get("latency_s"),
                            complete=ok_flag,
                        )
            elif hasattr(bandit, "A") and hasattr(bandit, "b"):
                feats = (
                    list(bandit_features)
                    if bandit_features is not None
                    else OA.extract_context_features(seed_path)
                )
                for st in metrics.steps:
                    reward = 1.0 if st.get("error", "none") == "none" else 0.0
                    bandit.update(st["tool"], feats, reward)

    if distiller is not None and succeeded and plan_steps:
        import online_adaptation as OA  # noqa: PLC0415

        winning_steps = (
            metrics.steps[-len(plan_steps):]
            if len(metrics.steps) >= len(plan_steps)
            else metrics.steps
        )
        ext_indices: dict[str, int] = {}
        step_out_idx: dict[str, int] = {}
        running_ports: dict[str, PortSpec] = dict(initial_ports_snapshot)
        t_steps: list[OA.TrajectoryStep] = []
        b_tpl: list[tuple[str, tuple[OA.BindingRef, ...]]] = []
        for idx, (tname, binds, out_key) in enumerate(plan_steps):
            refs: list[OA.BindingRef] = []
            for bkey in binds:
                if bkey in step_out_idx:
                    refs.append(("step", step_out_idx[bkey]))
                else:
                    if bkey not in ext_indices:
                        ext_indices[bkey] = len(ext_indices)
                    refs.append(("in", ext_indices[bkey]))
            in_ports = tuple(
                running_ports.get(bkey, PortSpec(Any, TOP_DOMAIN)) for bkey in binds
            )
            out_p = runtime.ports.get(out_key, parse_port(REG.nodes[tname].out))
            running_ports[out_key] = out_p
            step_out_idx[out_key] = idx
            lat_s = float(winning_steps[idx]["latency_s"]) if idx < len(winning_steps) else 0.0
            t_steps.append(
                OA.TrajectoryStep(
                    tool=tname,
                    in_ports=in_ports,
                    out_port=out_p,
                    ok=True,
                    latency_s=lat_s,
                )
            )
            b_tpl.append((tname, tuple(refs)))
        pkey = pattern_key or f"{seed_domain}->{'|'.join(str(g) for g in goals)}"
        with _STATE_LOCK:
            distiller.observe(
                OA.TrajectoryRecord(
                    pattern_key=pkey,
                    steps=tuple(t_steps),
                    bindings_template=tuple(b_tpl),
                    ok=True,
                )
            )
    elapsed = round(time.perf_counter() - started, 3)
    with _STATE_LOCK:
        with LOG.open("a", encoding="utf-8") as fh:
            for pair in metrics.pairs:
                # `pair` keeps its name and meaning: the unseen metric replays it into
                # seen_pairs on the next run. The extra keys make a line self-
                # describing -- which plan, which tools, how long -- without a second
                # file, so an existing 2-key reader still works untouched.
                fh.write(_fast_dumps({
                    "run": run_id,
                    "pair": pair,
                    "plan_status": plan_status,
                    "tools": [step["tool"] for step in metrics.steps],
                    "elapsed_s": elapsed,
                    "goal": "|".join(str(g) for g in goals),
                }) + "\n")
        global _PRIOR_PAIRS_KEY, _PRIOR_PAIRS_CACHE
        try:
            st = LOG.stat()
            _PRIOR_PAIRS_KEY = (str(LOG), st.st_size, st.st_mtime_ns)
            _PRIOR_PAIRS_CACHE = frozenset(_PRIOR_PAIRS_CACHE | set(metrics.pairs))
        except OSError:
            pass

    unseen = sum(1 for pair in metrics.pairs if pair not in prior_pairs)
    total_logged = len(metrics.pairs)

    def _artifact_summary(value: Any) -> str:
        if value is None:
            return ""
        if hasattr(value, "findings"):
            auth = getattr(value, "authority", "format")
            return f"{len(value.findings)} findings (authority={auth})"
        if hasattr(value, "decision") and hasattr(value, "reasons"):
            return f"decision={value.decision} ({len(value.reasons)} reasons)"
        if hasattr(value, "imports"):
            return f"{len(value.imports)} imports"
        if hasattr(value, "sections"):
            return f"{len(value.sections)} sections"
        if hasattr(value, "strings"):
            return f"{len(value.strings)} strings"
        if hasattr(value, "instructions"):
            return f"{len(value.instructions)} instructions"
        if hasattr(value, "functions"):
            return f"{len(value.functions)} functions"
        if hasattr(value, "permissions") and hasattr(value, "exported_components"):
            return f"pkg={value.package}, perms={len(value.permissions)}, exported={len(value.exported_components)}"
        if isinstance(value, str):
            try:
                p = Path(value)
                if p.exists():
                    return f"{'dir' if p.is_dir() else 'file'}:{p.name}"
            except (OSError, ValueError):
                pass
            return f"{len(value)} chars"
        return type(value).__name__

    winning_for_dag = (
        metrics.steps[-len(plan_steps):]
        if plan_steps and len(metrics.steps) >= len(plan_steps)
        else (metrics.steps if plan_steps else [])
    )
    key_layer: dict[str, int] = {k: 0 for k in initial_ports_snapshot}
    running_ports_dag: dict[str, PortSpec] = dict(initial_ports_snapshot)
    dag_layers: list[dict[str, Any]] = []
    for idx, (tname, binds, out_key) in enumerate(plan_steps or ()):
        layer = 1 + max((key_layer.get(bk, 0) for bk in binds), default=0)
        key_layer[out_key] = layer
        node = REG.nodes[tname]
        in_port_strs = [
            str(running_ports_dag.get(bk, runtime.ports.get(bk, PortSpec(Any, TOP_DOMAIN))))
            for bk in binds
        ]
        out_port = runtime.ports.get(out_key, parse_port(node.out))
        running_ports_dag[out_key] = out_port
        step_rec = winning_for_dag[idx] if idx < len(winning_for_dag) else {}
        dag_layers.append({
            "layer": layer,
            "tool": step_rec.get("tool", tname),
            "kind": node.kind,
            "inputs": in_port_strs,
            "output": str(out_port),
            "output_key": out_key,
            "latency_s": step_rec.get("latency_s", 0.0),
            "error": step_rec.get("error", "none" if succeeded else plan_status),
            "summary": _artifact_summary(runtime.values.get(out_key)),
        })
    dag_depth = max((row["layer"] for row in dag_layers), default=0)

    return {
        "label": label,
        "goals": [str(g) for g in goals],
        "seed": {"path": str(seed_path), "domain": seed_domain, "entropy": round(seed_entropy, 3), "packed": packed},
        "plan": [s[0] for s in plan_steps] if plan_steps else None,
        "plan_status": plan_status,
        "predicted_p90_s": round(predicted_p90 if plan_steps else 0.0, 3),
        "cache_hits": cache_hits,
        "max_p90_budget": max_p90_budget,
        "cost": round(cost, 2),
        "dag_depth": dag_depth,
        "dag_layers": dag_layers,
        "steps": metrics.steps,
        "guards": metrics.guards,
        "bans": metrics.bans,
        "alpha": round(aci.alpha, 4),
        "level": round(aci.level(), 3),
        # Observed success frequency per context, plus the trial count that makes
        # it meaningful -- a bare ratio hides whether it came from 1 run or 500.
        "effect_prior": {
            f"{node}|{context[-8:]}": {
                "p": round(prior.prior(node, context), 3),
                "n": prior.trials(node, context),
            }
            for node, context in sorted(set(prior.ok) | set(prior.not_ok))
        },
        "unseen_pairs": unseen,
        "pairs_logged": total_logged,
        "unseen_rate": round(unseen / total_logged, 3) if total_logged else None,
        # The goal was reached if the last execution completed -- whether or not
        # a repair was needed. The old definition ("plan exists and nothing was
        # banned") reported goal_hit=False on every successful recovery.
        "goal_hit": succeeded,
        # Produced values, keyed by port. The router and the verdict layer need
        # the actual document, and until now run() reported only which tools ran.
        "outputs": {
            str(runtime.ports[key]): runtime.values[key]
            for key in runtime.ports
            if not isinstance(runtime.values.get(key), str) or len(str(runtime.values[key])) < 512
        },
    }


def main() -> None:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    target = Path(args[0]) if args else Path("_packed.exe")

    base = [PortSpec(tools_re.ArtifactPath, "pe")]
    before = audit_reachability(base)
    print(json.dumps({"audit_initial": before}, indent=2, ensure_ascii=False))

    # Seed only what the audit reports as blocking, content from MAGIC.
    extra: dict[str, PortSpec] = {}
    index = 0
    for tool, ports in before["missing"].items():
        for text in ports:
            for candidate in REG.nodes[tool].ins:
                if str(parse_port(candidate)) == text:
                    # index, not port text: two seeds of the same type would
                    # otherwise share a slot and the second would overwrite the first
                    extra[f"seed:{index}:{text}"] = parse_port(candidate)
                    index += 1
    after = audit_reachability(base + list(extra.values()))
    print(json.dumps({"audit_after_seed": after, "extra_seeds": sorted(extra)}, indent=2, ensure_ascii=False))

    json_goal = PortSpec(tools_re.JsonDoc, "family:executable")
    text_goal = PortSpec(tools_re.TextDoc, "artifact")
    goals = {
        "G_json_exec": json_goal,
        "G_text": text_goal,
        # Both at once: forces the plan to keep an artifact-producing branch AND
        # a text-producing branch, which a single-goal problem never does.
        "G_both": (json_goal, text_goal),
    }
    # extra seeds stay OUT of execution: materialize() fabricates a file that
    # passes the magic gate but no real parser, so rz-bin/pyelftools fail the
    # contract and every run pays two repair bans that are pure noise. The audit
    # answers "what would unblock the graph", it does not supply fixtures.
    out = [
        run(name, target, "pe", goal, extra_seeds={})
        for name, goal in goals.items()
    ]
    print(json.dumps(out, indent=2, ensure_ascii=False))
    if "--fuzz" in sys.argv:
        print(fuzz_guards())


if __name__ == "__main__":
    main()
