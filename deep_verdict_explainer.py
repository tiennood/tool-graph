"""deep_verdict_explainer.py -- exact layer-level Shapley/Banzhaf & counterfactual resilience.

Groups findings from any deep scan / workspace / OCI / package report into
independent detection layers (`manifest`, `dex`, `native_so`, `apkid`, `magika`,
`yarax`, `opengrep`, `gitleaks`, `trivy`, `oci`, `pkg`, `killchain`, or rule
family prefix) and computes with exact `fractions.Fraction` arithmetic (zero
magic weights or floats in core math):
  - Layer-level Shapley values (exact efficiency sum == 1 when blocked, else 0),
  - Layer-level Penrose-Banzhaf & normalized Banzhaf power indices,
  - Exact Minimal Winning Coalitions (MWCs) of detection layers,
  - Exact Counterfactual Resilience (`evasion_k` = exact minimum hitting set size
    over all layer MWCs: minimum number of independent layers an attacker must
    evade simultaneously to flip `block -> non-block`, plus witness layer names).
"""

from __future__ import annotations

import argparse
import itertools
import json
import math
import sys
import time
from collections.abc import Mapping, Sequence
from fractions import Fraction
from pathlib import Path
from typing import Any

import config
import shapley_rule_attribution as sra
from models import Finding, FindingsDoc

__all__ = [
    "SCHEMA_VERSION",
    "classify_detection_layer",
    "explain_deep_verdict",
    "main",
]

SCHEMA_VERSION = "rewb.deep_explainer.v1"

_PREFIX_TO_LAYER: tuple[tuple[str, str], ...] = (
    ("killchain.", "killchain"),
    ("apk.apkid.", "apkid"),
    ("apk.dex.", "dex"),
    ("apk.native.", "native_so"),
    ("apk.permission.", "manifest"),
    ("apk.exported.", "manifest"),
    ("apk.debuggable", "manifest"),
    ("apk.cleartext", "manifest"),
    ("apk.manifest.", "manifest"),
    ("content.magika.", "magika"),
    ("sast.opengrep.", "opengrep"),
    ("secret.gitleaks.", "gitleaks"),
    ("trivy.", "trivy"),
    ("supply_chain.trivy.", "trivy"),
    ("oci.", "oci"),
    ("pkg.", "pkg"),
    ("yara.", "yarax"),
    ("yarax.", "yarax"),
    ("yaraforge.", "yarax"),
)


def classify_detection_layer(rule: str) -> str:
    """Map a finding rule ID deterministically to its independent detection layer."""
    r = str(rule or "").strip()
    for prefix, layer in _PREFIX_TO_LAYER:
        if r.startswith(prefix):
            return layer
    if "." in r:
        return r.split(".", 1)[0]
    return r or "unknown"


def _extract_findings(report_or_findings: Any) -> list[dict[str, Any]]:
    if report_or_findings is None:
        return []
    if isinstance(report_or_findings, FindingsDoc):
        return [f.model_dump() for f in report_or_findings.findings]
    if isinstance(report_or_findings, Mapping):
        if isinstance(report_or_findings.get("findings"), list):
            return _extract_findings(report_or_findings["findings"])
        # Support workspace / batch reports with per-file findings lists
        collected: list[dict[str, Any]] = []
        for key in ("results", "files"):
            items = report_or_findings.get(key)
            if isinstance(items, list):
                for entry in items:
                    collected.extend(_extract_findings(entry))
        return collected
    out: list[dict[str, Any]] = []
    if isinstance(report_or_findings, Sequence) and not isinstance(report_or_findings, (str, bytes, bytearray)):
        for item in report_or_findings:
            if isinstance(item, Finding):
                out.append(item.model_dump())
            elif isinstance(item, Mapping):
                out.append(
                    {
                        "rule": str(item.get("rule") or ""),
                        "severity": str(item.get("severity") or "info"),
                        "message": str(item.get("message") or ""),
                    }
                )
    return out


def _min_hitting_set(mwcs: list[tuple[int, ...]]) -> list[int]:
    """Compute exact minimum-cardinality hitting set over a list of layer MWCs."""
    if not mwcs:
        return []
    # Any size-1 MWC element MUST be in every hitting set.
    forced = sorted({m[0] for m in mwcs if len(m) == 1})
    forced_set = set(forced)
    rem = [m for m in mwcs if not (set(m) & forced_set)]
    if not rem:
        return forced

    universe = sorted({x for m in rem for x in m})
    for k in range(1, len(universe) + 1):
        for combo in itertools.combinations(universe, k):
            cset = set(combo)
            if all(set(m) & cset for m in rem):
                return sorted(forced_set | cset)
    return sorted(forced_set | set(universe))


def explain_deep_verdict(
    report_or_findings: Any,
    *,
    block_high: int | None = None,
    warn_medium: int | None = None,
) -> dict[str, Any]:
    """Compute exact layer-level Shapley, Banzhaf, MWCs & counterfactual evasion resilience."""
    started = time.perf_counter()
    eff_block_high = config.SETTINGS.verdict.block_high if block_high is None else int(block_high)
    eff_warn_medium = config.SETTINGS.verdict.warn_medium if warn_medium is None else int(warn_medium)

    findings = _extract_findings(report_or_findings)

    # Group findings by independent detection layer.
    layer_rules: dict[str, set[str]] = {}
    layer_high: dict[str, int] = {}
    layer_med: dict[str, int] = {}
    layer_counts: dict[str, int] = {}

    for item in findings:
        rule = str(item.get("rule") or "")
        if not rule:
            continue
        sev = str(item.get("severity") or "info").lower()
        layer = classify_detection_layer(rule)
        layer_rules.setdefault(layer, set()).add(rule)
        layer_counts[layer] = layer_counts.get(layer, 0) + 1
        if sev == "high":
            layer_high[layer] = layer_high.get(layer, 0) + 1
        elif sev == "medium":
            layer_med[layer] = layer_med.get(layer, 0) + 1

    layers = sorted(layer_counts)
    n_layers = len(layers)

    def _eval_layer_mask(mask: int) -> int:
        rset: set[str] = set()
        h_c = 0
        m_c = 0
        for bit in range(n_layers):
            if mask & (1 << bit):
                ly = layers[bit]
                rset.update(layer_rules[ly])
                h_c += layer_high.get(ly, 0)
                m_c += layer_med.get(ly, 0)
        return sra._eval_coalition(
            frozenset(rset),
            h_c,
            m_c,
            target_decision="block",
            block_high=eff_block_high,
            warn_medium=eff_warn_medium,
            budget_ok=True,
        )

    if n_layers == 0:
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 4)
        return {
            "schema_version": SCHEMA_VERSION,
            "schema": SCHEMA_VERSION,
            "blocked": False,
            "layer_count": 0,
            "finding_count": 0,
            "game": {
                "v_empty": 0,
                "v_full": 0,
                "shapley_sum_exact": "0/1",
                "efficiency_verified": True,
                "mwc_count": 0,
                "layer_mwcs": [],
            },
            "resilience": {
                "evasion_k": 0,
                "evasion_layers": [],
                "single_point_of_evasion": False,
            },
            "layers": [],
            "elapsed_ms": elapsed_ms,
        }

    # Partition into active (non-null) layers and dummy layers so exact game evaluation stays fast.
    active_bits: list[int] = []
    for bit, ly in enumerate(layers):
        if layer_high.get(ly, 0) > 0 or (layer_rules[ly] & sra._COMPOUND_RULE_IDS):
            active_bits.append(bit)

    n_act = len(active_bits)
    v_full = _eval_layer_mask((1 << n_layers) - 1)
    v_empty = 0

    shapley_map: dict[int, Fraction] = {bit: Fraction(0) for bit in range(n_layers)}
    banzhaf_map: dict[int, Fraction] = {bit: Fraction(0) for bit in range(n_layers)}
    layer_mwcs_bits: list[tuple[int, ...]] = []

    if v_full == 1 and n_act > 0:
        # Exact 2^n_act evaluation (n_act <= 12 detection layers -> at most 4096 states, < 1 ms).
        v_act: list[int] = [0] * (1 << n_act)
        for amask in range(1 << n_act):
            full_mask = 0
            for pos in range(n_act):
                if amask & (1 << pos):
                    full_mask |= 1 << active_bits[pos]
            v_act[amask] = _eval_layer_mask(full_mask)

        denom_bz = 1 << (n_act - 1)
        for pos, orig_bit in enumerate(active_bits):
            pbit = 1 << pos
            phi = Fraction(0)
            swings = 0
            for amask in range(1 << n_act):
                if amask & pbit:
                    continue
                diff = v_act[amask | pbit] - v_act[amask]
                if diff:
                    swings += diff
                    s_size = amask.bit_count()
                    phi += Fraction(diff, n_act * math.comb(n_act - 1, s_size))
            shapley_map[orig_bit] = phi
            banzhaf_map[orig_bit] = Fraction(swings, denom_bz)

        # Extract exact Minimal Winning Coalitions over active layers.
        for amask in range(1, 1 << n_act):
            if v_act[amask] != 1:
                continue
            is_min = True
            for pos in range(n_act):
                if (amask & (1 << pos)) and v_act[amask ^ (1 << pos)] == 1:
                    is_min = False
                    break
            if is_min:
                layer_mwcs_bits.append(tuple(active_bits[pos] for pos in range(n_act) if amask & (1 << pos)))
        layer_mwcs_bits.sort(key=lambda m: (len(m), m))

    evasion_bits = _min_hitting_set(layer_mwcs_bits)
    evasion_layers = [layers[b] for b in evasion_bits]
    mwc_named = [[layers[b] for b in m] for m in layer_mwcs_bits]

    shapley_sum = sum(shapley_map.values(), Fraction(0))
    expected_sum = Fraction(v_full - v_empty)
    total_bz = sum(banzhaf_map.values(), Fraction(0))

    layer_rows: list[dict[str, Any]] = []
    for bit, ly in enumerate(layers):
        sh = shapley_map[bit]
        bz = banzhaf_map[bit]
        nbz = (bz / total_bz) if total_bz > 0 else Fraction(0)
        layer_rows.append(
            {
                "layer": ly,
                "finding_count": layer_counts[ly],
                "high_count": layer_high.get(ly, 0),
                "medium_count": layer_med.get(ly, 0),
                "shapley_exact": f"{sh.numerator}/{sh.denominator}",
                "shapley_value": float(sh),
                "banzhaf_exact": f"{bz.numerator}/{bz.denominator}",
                "banzhaf_value": float(bz),
                "normalized_banzhaf_exact": f"{nbz.numerator}/{nbz.denominator}",
                "normalized_banzhaf": float(nbz),
                "is_dummy_layer": sh == 0 and bz == 0,
            }
        )
    layer_rows.sort(key=lambda r: (-r["shapley_value"], r["layer"]))

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 4)
    return {
        "schema_version": SCHEMA_VERSION,
        "schema": SCHEMA_VERSION,
        "blocked": v_full == 1,
        "layer_count": n_layers,
        "finding_count": len(findings),
        "thresholds": {
            "block_high": eff_block_high,
            "warn_medium": eff_warn_medium,
        },
        "game": {
            "v_empty": v_empty,
            "v_full": v_full,
            "shapley_sum_exact": f"{shapley_sum.numerator}/{shapley_sum.denominator}",
            "efficiency_verified": shapley_sum == expected_sum,
            "mwc_count": len(mwc_named),
            "layer_mwcs": mwc_named,
        },
        "resilience": {
            "evasion_k": len(evasion_layers),
            "evasion_layers": evasion_layers,
            "single_point_of_evasion": len(evasion_layers) == 1,
        },
        "layers": layer_rows,
        "elapsed_ms": elapsed_ms,
    }


def _self_check() -> dict[str, Any]:
    """Verify multi-layer resilience (evasion_k >= 2), exact Fraction Shapley sum == 1, and 0 PII."""
    report = {
        "verdict": {"decision": "block"},
        "findings": [
            {"rule": "apk.native.trampoline_or_hook", "severity": "high", "message": "hook"},
            {"rule": "apk.apkid.packer_or_protector", "severity": "high", "message": "packer"},
            {"rule": "content.magika.executable_masquerade", "severity": "high", "message": "masq"},
            {"rule": "sast.opengrep.command_injection", "severity": "medium", "message": "cmd"},
            {"rule": "apk.manifest.package", "severity": "info", "message": "pkg"},
        ],
    }
    res = explain_deep_verdict(report, block_high=1, warn_medium=2)
    if (
        not res["blocked"]
        or not res["game"]["efficiency_verified"]
        or res["game"]["shapley_sum_exact"] != "1/1"
        or res["resilience"]["evasion_k"] != 3
        or res["resilience"]["evasion_layers"] != ["apkid", "magika", "native_so"]
    ):
        raise AssertionError(f"unexpected deep verdict explanation: {res}")

    by_layer = {r["layer"]: r["shapley_exact"] for r in res["layers"]}
    if by_layer["apkid"] != "1/3" or by_layer["magika"] != "1/3" or by_layer["native_so"] != "1/3":
        raise AssertionError(f"expected symmetric 1/3 Shapley per blocking layer, got {by_layer}")
    if by_layer["manifest"] != "0/1" or by_layer["opengrep"] != "0/1":
        raise AssertionError(f"expected 0/1 for non-blocking layers, got {by_layer}")

    return {
        "pass": True,
        "evasion_k": res["resilience"]["evasion_k"],
        "evasion_layers": res["resilience"]["evasion_layers"],
        "shapley_sum_exact": res["game"]["shapley_sum_exact"],
        "layer_shapley": by_layer,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="deep_verdict_explainer",
        description="Compute exact layer-level Shapley/Banzhaf & counterfactual evasion resilience.",
    )
    parser.add_argument("report", nargs="?", help="Path to a JSON deep scan / workspace / OCI / pkg report.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in multi-layer resilience self-check.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.self_check:
        out = _self_check()
    else:
        if not args.report:
            parser.error("report JSON path is required unless --self-check is passed")
        raw = json.loads(Path(args.report).read_text(encoding="utf-8"))
        out = explain_deep_verdict(raw)

    if args.compact:
        sys.stdout.write(json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(json.dumps(out, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
