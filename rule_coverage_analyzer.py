"""rule_coverage_analyzer.py -- zero-weight rule & MITRE ATT&CK Navigator v4.5 coverage analyzer.

Introspects the live tool-graph registry (126+ tools), Stage 1-3 convergent
kill-chain fusion modules, and optional Z3 formal verification witnesses to
compute exact rule/tactic/technique coverage and export a valid MITRE ATT&CK
Navigator v4.5 JSON layer.

Zero hand-tuned weights: every Navigator technique `score` is the exact integer
count of distinct rules/modules covering that ATT&CK technique.
"""

from __future__ import annotations

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_src = _tg_Path(__file__).resolve().parent / "src"
if _tg_src.is_dir() and str(_tg_src) not in _tg_sys.path:
    _tg_sys.path.insert(0, str(_tg_src))
__import__("toolgraph_sec")

import argparse
import ast
import inspect
import json
import re
import sys
import time
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any

__all__ = [
    "NAVIGATOR_VERSIONS",
    "SCHEMA_VERSION",
    "analyze_rule_coverage",
    "build_attack_navigator_layer",
    "export_navigator_json",
    "main",
]

SCHEMA_VERSION = "rewb.rule_coverage.v1"
NAVIGATOR_VERSIONS: dict[str, str] = {
    "attack": "15",
    "navigator": "4.5",
    "layer": "4.5",
}

_HERE = Path(__file__).resolve().parent
_MITRE_RE = re.compile(r"\bT1[0-9]{3}(?:\.[0-9]{3})?\b")

# Official MITRE ATT&CK Enterprise v15 primary tactic taxonomy (deterministic lookup, zero weights).
_TECHNIQUE_TACTIC: dict[str, str] = {
    "T1027": "defense-evasion",
    "T1027.002": "defense-evasion",
    "T1027.009": "defense-evasion",
    "T1055": "defense-evasion",
    "T1059": "execution",
    "T1071": "command-and-control",
    "T1105": "command-and-control",
    "T1106": "execution",
    "T1195.002": "initial-access",
    "T1203": "execution",
    "T1204": "execution",
    "T1547.001": "persistence",
    "T1553.002": "defense-evasion",
    "T1566": "initial-access",
    "T1574.004": "persistence",
    "T1574.006": "persistence",
    "T1620": "defense-evasion",
    "T1622": "defense-evasion",
}

_STAGE_BY_MODULE: dict[str, int] = {
    "convergent_pe_fusion": 1,
    "convergent_unix_fusion": 1,
    "convergent_doc_fusion": 1,
    "convergent_dynamic_fusion": 1,
    "convergent_meta_fusion": 3,
}

_STAGE2_RULES: frozenset[str] = frozenset(
    {
        "killchain.pe.c2_implant",
        "killchain.pe.persistent_beacon",
        "killchain.pe.yara_corroborated_threat",
        "killchain.pe.obfuscated_toolchain_implant",
    }
)


def _tactic_for_technique(tech_id: str) -> str:
    if tech_id in _TECHNIQUE_TACTIC:
        return _TECHNIQUE_TACTIC[tech_id]
    parent = tech_id.split(".", 1)[0]
    return _TECHNIQUE_TACTIC.get(parent, "defense-evasion")


def _extract_string_literals(node: ast.AST) -> list[str]:
    out: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            out.append(sub.value)
    return out


def _extract_mitre_from_evidence(node: ast.AST) -> list[str]:
    found: set[str] = set()
    if isinstance(node, ast.Dict):
        for key, val in zip(node.keys, node.values, strict=False):
            if isinstance(key, ast.Constant) and key.value == "mitre":
                for text in _extract_string_literals(val):
                    found.update(_MITRE_RE.findall(text))
    for text in _extract_string_literals(node):
        found.update(_MITRE_RE.findall(text))
    return sorted(found)


_AST_CACHE: dict[tuple[str, int, int], list[dict[str, Any]]] = {}


def _extract_findings_from_file(path: Path) -> list[dict[str, Any]]:
    """Parse Finding(rule=..., severity=..., evidence=...) calls from a Python module AST."""
    cache_key: tuple[str, int, int] | None = None
    try:
        st = path.stat()
        cache_key = (str(path), st.st_size, st.st_mtime_ns)
        cached = _AST_CACHE.get(cache_key)
        if cached is not None:
            return cached
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=path.name)
    except (OSError, SyntaxError):
        return []

    mod_name = path.stem
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str, tuple[str, ...]]] = set()

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        is_finding = (isinstance(func, ast.Name) and func.id == "Finding") or (
            isinstance(func, ast.Attribute) and func.attr == "Finding"
        )
        if not is_finding:
            continue

        rule_val: str | None = None
        sev_val = "info"
        mitre_ids: list[str] = []

        if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            rule_val = node.args[0].value
        if len(node.args) > 1 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
            sev_val = node.args[1].value

        for kw in node.keywords:
            if kw.arg == "rule" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                rule_val = kw.value.value
            elif kw.arg == "severity" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                sev_val = kw.value.value
            elif kw.arg == "evidence":
                mitre_ids = _extract_mitre_from_evidence(kw.value)

        if not rule_val:
            continue

        stage = _STAGE_BY_MODULE.get(mod_name, 0)
        if rule_val in _STAGE2_RULES:
            stage = 2

        key = (rule_val, sev_val, tuple(mitre_ids))
        if key in seen:
            continue
        seen.add(key)
        records.append(
            {
                "rule": rule_val,
                "severity": sev_val,
                "module": mod_name,
                "convergent_stage": stage,
                "is_killchain": rule_val.startswith("killchain."),
                "mitre": mitre_ids,
            }
        )
    if cache_key is not None:
        if len(_AST_CACHE) >= 256:
            _AST_CACHE.clear()
        _AST_CACHE[cache_key] = records
    return records


def _collect_registry_snapshot(repo_root: Path) -> tuple[dict[str, Any], list[Path]]:
    """Inspect live REG.nodes without mutating state; return stats + unique source paths."""
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    import planner_runtime  # noqa: F401, PLC0415
    from typed_graph import REG  # noqa: PLC0415

    nodes = REG.nodes
    convergent_tools: list[str] = []
    source_files: set[Path] = set()
    domains: set[str] = set()

    for name, node in sorted(nodes.items()):
        out_dom = getattr(node, "out_domain", None) or ""
        if not out_dom:
            out_port = getattr(node, "out", None)
            out_dom = getattr(out_port, "dom", "") if out_port is not None else ""
        if out_dom:
            domains.add(str(out_dom))
        if str(out_dom).startswith("converged") or name.startswith(("converge_", "evaluate_converged_")):
            convergent_tools.append(name)

        fn = getattr(node, "fn", None)
        if fn is not None:
            try:
                src = inspect.getsourcefile(fn)
            except TypeError:
                src = None
            if src:
                src_path = Path(src).resolve()
                pkg_root = (repo_root / "src" / "toolgraph_sec").resolve()
                in_repo = src_path.parent == repo_root or pkg_root in src_path.parents
                if src_path.is_file() and in_repo:
                    source_files.add(src_path)

    for extra_name in (
        "convergent_pe_fusion.py",
        "convergent_unix_fusion.py",
        "convergent_doc_fusion.py",
        "convergent_dynamic_fusion.py",
        "convergent_meta_fusion.py",
        "supply_chain_diff.py",
    ):
        cand = (repo_root / extra_name).resolve()
        if cand.is_file():
            source_files.add(cand)
            continue
        for sub in ("fusion", "analyzers", "routing", "core", "tools", "exporters", "primitives", "servers"):
            alt = (repo_root / "src" / "toolgraph_sec" / sub / extra_name).resolve()
            if alt.is_file():
                source_files.add(alt)
                break

    summary = {
        "total_tools": len(nodes),
        "convergent_tools": len(convergent_tools),
        "convergent_tool_names": sorted(convergent_tools),
        "distinct_output_domains": len(domains),
        "modules_inspected": len(source_files),
    }
    return summary, sorted(source_files)


def _load_z3_witness_map() -> dict[str, dict[str, Any]]:
    import convergence_formal_verifier as cfv  # noqa: PLC0415

    proof = cfv.verify_all_theorems(include_live_lattice=False)
    non_vacuity = (proof.get("theorems") or {}).get("non_vacuity") or {}
    witnesses = non_vacuity.get("minimal_witnesses") or {}
    out: dict[str, dict[str, Any]] = {}
    for rule_name, details in witnesses.items():
        if isinstance(details, (list, tuple)):
            out[rule_name] = {
                "z3_proved": True,
                "witness_branch_count": len(details),
                "z3_witness": list(details),
            }
        elif isinstance(details, dict):
            active = details.get("active_branches") or details.get("witness") or []
            out[rule_name] = {
                "z3_proved": bool(details.get("satisfiable", True)),
                "witness_branch_count": len(active)
                if isinstance(active, (list, tuple))
                else int(details.get("branch_count", 0)),
            }
    return out


def analyze_rule_coverage(
    *,
    include_z3: bool = False,
    repo_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Compute exact zero-weight rule, convergent stage, and MITRE ATT&CK coverage."""
    started = time.perf_counter()
    repo_root = Path(repo_dir).resolve() if repo_dir is not None else _HERE
    reg_summary, source_files = _collect_registry_snapshot(repo_root)

    all_rules: list[dict[str, Any]] = []
    for path in source_files:
        all_rules.extend(_extract_findings_from_file(path))

    z3_map = _load_z3_witness_map() if include_z3 else {}

    # Deduplicate by rule id while merging modules and MITRE technique IDs.
    by_rule: dict[str, dict[str, Any]] = {}
    for rec in all_rules:
        rid = rec["rule"]
        existing = by_rule.get(rid)
        if existing is None:
            entry = {
                "rule": rid,
                "severity": rec["severity"],
                "modules": {rec["module"]},
                "convergent_stage": rec["convergent_stage"],
                "is_killchain": rec["is_killchain"],
                "mitre": set(rec["mitre"]),
            }
            by_rule[rid] = entry
        else:
            existing["modules"].add(rec["module"])
            existing["mitre"].update(rec["mitre"])
            existing["convergent_stage"] = max(existing["convergent_stage"], rec["convergent_stage"])

    stage_counts: dict[str, int] = {"stage_1": 0, "stage_2": 0, "stage_3": 0}
    technique_rules: dict[str, set[str]] = defaultdict(set)
    technique_modules: dict[str, set[str]] = defaultdict(set)
    tactic_techniques: dict[str, set[str]] = defaultdict(set)
    killchain_rules: list[dict[str, Any]] = []

    for rid in sorted(by_rule):
        info = by_rule[rid]
        stage = int(info["convergent_stage"])
        if stage in (1, 2, 3) and info["is_killchain"]:
            stage_counts[f"stage_{stage}"] += 1

        for tech in info["mitre"]:
            technique_rules[tech].add(rid)
            technique_modules[tech].update(info["modules"])
            tactic_techniques[_tactic_for_technique(tech)].add(tech)

        if info["is_killchain"]:
            kc_item: dict[str, Any] = {
                "rule": rid,
                "severity": info["severity"],
                "stage": stage,
                "modules": sorted(info["modules"]),
                "mitre": sorted(info["mitre"]),
            }
            if include_z3 and rid in z3_map:
                kc_item.update(z3_map[rid])
            killchain_rules.append(kc_item)

    techniques_table: list[dict[str, Any]] = []
    for tech in sorted(technique_rules):
        rules_list = sorted(technique_rules[tech])
        mods_list = sorted(technique_modules[tech])
        techniques_table.append(
            {
                "technique_id": tech,
                "tactic": _tactic_for_technique(tech),
                "rule_count": len(rules_list),
                "rules": rules_list,
                "modules": mods_list,
            }
        )

    tactic_counts = {
        tactic: len(techs)
        for tactic, techs in sorted(tactic_techniques.items())
    }

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    return {
        "schema_version": SCHEMA_VERSION,
        "registry": reg_summary,
        "rules": {
            "total_unique_rules": len(by_rule),
            "killchain_rule_count": len(killchain_rules),
            "convergent_stage_counts": stage_counts,
            "killchain_rules": killchain_rules,
        },
        "mitre_attack": {
            "unique_techniques": len(techniques_table),
            "tactic_counts": tactic_counts,
            "techniques": techniques_table,
        },
        "z3_included": include_z3,
        "z3_verified_rules": len(z3_map) if include_z3 else 0,
        "elapsed_ms": elapsed_ms,
    }


def build_attack_navigator_layer(
    *,
    include_z3: bool = False,
    name: str = "tool-graph MITRE ATT&CK Coverage",
    description: str | None = None,
    repo_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Export a valid MITRE ATT&CK Navigator v4.5 JSON layer with exact integer coverage scores."""
    report = analyze_rule_coverage(include_z3=include_z3, repo_dir=repo_dir)
    tech_entries = report["mitre_attack"]["techniques"]
    max_score = max((int(item["rule_count"]) for item in tech_entries), default=1)

    techniques_payload: list[dict[str, Any]] = []
    for item in tech_entries:
        score = int(item["rule_count"])
        rules_joined = ", ".join(item["rules"])
        mods_joined = ", ".join(item["modules"])
        techniques_payload.append(
            {
                "techniqueID": item["technique_id"],
                "tactic": item["tactic"],
                "score": score,
                "color": "",
                "comment": f"Covered by {score} deterministic rule(s): {rules_joined}",
                "enabled": True,
                "metadata": [
                    {"name": "rules", "value": rules_joined},
                    {"name": "modules", "value": mods_joined},
                ],
                "links": [],
                "showSubtechniques": "." in item["technique_id"],
            }
        )

    desc = description or (
        f"Exact deterministic rule coverage across {report['registry']['total_tools']} registered tools "
        f"and {report['rules']['killchain_rule_count']} Stage 1-3 convergent kill-chain rules "
        "(score = exact integer count of distinct rules covering each technique; zero heuristic weights)."
    )
    return {
        "name": name,
        "versions": dict(NAVIGATOR_VERSIONS),
        "domain": "enterprise-attack",
        "description": desc,
        "filters": {"platforms": ["Windows", "Linux", "macOS", "PRE"]},
        "sorting": 3,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
            "showAggregateScores": False,
            "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": techniques_payload,
        "gradient": {
            "colors": ["#ffffff", "#66b1ff", "#ff6666"],
            "minValue": 0,
            "maxValue": max_score,
        },
        "legendItems": [
            {"label": "Exact deterministic rule count per ATT&CK technique", "color": "#66b1ff"}
        ],
        "metadata": [
            {"name": "schema_version", "value": SCHEMA_VERSION},
            {"name": "total_tools", "value": str(report["registry"]["total_tools"])},
            {"name": "unique_techniques", "value": str(report["mitre_attack"]["unique_techniques"])},
        ],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }


def export_navigator_json(
    *,
    include_z3: bool = False,
    indent: int | None = 2,
    repo_dir: str | Path | None = None,
) -> str:
    """Serialize the MITRE ATT&CK Navigator v4.5 layer to deterministic JSON."""
    layer = build_attack_navigator_layer(include_z3=include_z3, repo_dir=repo_dir)
    if indent is None:
        return json.dumps(layer, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return json.dumps(layer, sort_keys=True, indent=indent, ensure_ascii=False)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rule_coverage_analyzer",
        description="Compute zero-weight rule & MITRE ATT&CK Navigator v4.5 coverage.",
    )
    parser.add_argument(
        "--format",
        choices=("summary", "navigator"),
        default="summary",
        help="Output format: summary JSON or ATT&CK Navigator v4.5 layer JSON.",
    )
    parser.add_argument(
        "--include-z3",
        action="store_true",
        help="Include Z3 formal non-vacuity witness counts per convergent kill-chain rule.",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact single-line JSON.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    indent = None if args.compact else 2
    if args.format == "navigator":
        sys.stdout.write(export_navigator_json(include_z3=args.include_z3, indent=indent) + "\n")
    else:
        report = analyze_rule_coverage(include_z3=args.include_z3)
        if indent is None:
            sys.stdout.write(json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
        else:
            sys.stdout.write(json.dumps(report, sort_keys=True, indent=indent, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
