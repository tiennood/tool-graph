"""github_sarif_pr_comment.py -- Deterministic GitHub PR Security Gate Markdown generator.

Pure Python standard library + lazy repo hooks (`shapley_rule_attribution`,
`counterfactual_explainer`). Converts single-scan envelopes or `analyze_batch`
outputs (plus optional `corpus_diff_report` diffs) into deterministic, PII-free,
XSS/Markdown-safe GitHub PR comments with:
  - Basename-only verdict summary table (zero host path PII),
  - Exact Shapley rule attribution top contributors,
  - Exact Counterfactual Minimum Hitting Set remediation steps,
  - Optional corpus regression alert banner & verdict transition matrix.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "render_pr_comment",
]

SCHEMA_VERSION = "rewb.pr_report.v1"

_DECISION_SEVERITY: dict[str, int] = {
    "allow": 0,
    "inconclusive": 1,
    "warn": 2,
    "block": 3,
}

_DECISION_BADGE: dict[str, str] = {
    "allow": "PASS (`allow`)",
    "warn": "WARN (`warn`)",
    "block": "BLOCK (`block`)",
    "inconclusive": "INCONCLUSIVE (`inconclusive`)",
}


def _safe_basename(raw_path: Any, fallback: str) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        return fallback
    cleaned = raw_path.strip().replace("\\", "/")
    base = cleaned.rsplit("/", 1)[-1]
    return base or fallback


def _md_escape(text: Any, *, max_len: int = 160) -> str:
    raw = str(text if text is not None else "")
    raw = raw.replace("\r", " ").replace("\n", " ")
    if len(raw) > max_len:
        raw = raw[: max_len - 3] + "..."
    return (
        raw.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "\\`")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _normalize_items(envelope_or_batch: Mapping[str, Any] | Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    if isinstance(envelope_or_batch, Mapping):
        if isinstance(envelope_or_batch.get("results"), list):
            return [dict(item) for item in envelope_or_batch["results"] if isinstance(item, Mapping)]
        return [dict(envelope_or_batch)]
    if isinstance(envelope_or_batch, (list, tuple)):
        return [dict(item) for item in envelope_or_batch if isinstance(item, Mapping)]
    raise TypeError("envelope_or_batch must be a mapping or sequence of scan envelopes")


def _extract_decision(item: Mapping[str, Any]) -> str:
    verdict = item.get("verdict")
    if isinstance(verdict, Mapping):
        dec = str(verdict.get("decision") or "inconclusive").strip().lower()
    elif isinstance(verdict, str):
        dec = verdict.strip().lower()
    else:
        dec = "inconclusive"
    return dec if dec in _DECISION_SEVERITY else "inconclusive"


def _compute_shapley(item: Mapping[str, Any]) -> list[dict[str, Any]]:
    try:
        import shapley_rule_attribution as sra  # noqa: PLC0415

        out = sra.attribute_verdict_shapley(item)
        attrs = out.get("attributions") or []
        return [
            {
                "rule": str(a.get("rule") or ""),
                "severity": str(a.get("severity") or "info"),
                "shapley_value": float(a.get("shapley_value") or 0.0),
                "shapley_exact": str(a.get("shapley_exact") or "0/1"),
            }
            for a in attrs
            if isinstance(a, Mapping) and float(a.get("shapley_value") or 0.0) > 0.0
        ]
    except Exception:  # noqa: BLE001
        return []


def _compute_counterfactual(item: Mapping[str, Any]) -> dict[str, Any] | None:
    try:
        import counterfactual_explainer as cfe  # noqa: PLC0415

        out = cfe.explain_verdict_counterfactual(item)
        cf = out.get("counterfactual") or {}
        flip_allow = cf.get("flip_to_allow") or {}
        flip_wa = cf.get("flip_to_warn_or_allow") or {}
        return {
            "proof_id": str(out.get("proof_id") or ""),
            "remove_for_allow": [str(r) for r in (flip_allow.get("remove_rules") or [])],
            "remove_for_warn_or_allow": [str(r) for r in (flip_wa.get("remove_rules") or [])],
            "budget_action": flip_allow.get("budget_action"),
            "verified": bool(flip_allow.get("verified", False)),
        }
    except Exception:  # noqa: BLE001
        return None


def render_pr_comment(
    envelope_or_batch: Mapping[str, Any] | Sequence[Mapping[str, Any]],
    *,
    corpus_diff: Mapping[str, Any] | None = None,
    title: str = "tool-graph Security Gate",
) -> dict[str, Any]:
    """Render a deterministic, PII-free GitHub PR Security Gate Markdown report."""
    started = time.perf_counter()
    items = _normalize_items(envelope_or_batch)

    verdict_counts: Counter[str] = Counter()
    overall_decision = "allow"
    total_findings = 0
    high_findings = 0
    medium_findings = 0

    rows: list[dict[str, Any]] = []
    top_shapley: list[dict[str, Any]] = []
    cf_remediations: list[dict[str, Any]] = []

    for idx, item in enumerate(items):
        artifact = _safe_basename(item.get("path"), f"artifact_{idx + 1}")
        decision = _extract_decision(item)
        verdict_counts[decision] += 1
        if _DECISION_SEVERITY[decision] > _DECISION_SEVERITY[overall_decision]:
            overall_decision = decision

        route = item.get("route") if isinstance(item.get("route"), Mapping) else {}
        domain = str(route.get("domain") or "unknown")
        findings = item.get("findings") if isinstance(item.get("findings"), list) else []
        n_findings = len(findings)
        total_findings += n_findings

        verdict_obj = item.get("verdict") if isinstance(item.get("verdict"), Mapping) else {}
        sev_counts = verdict_obj.get("severity_counts") if isinstance(verdict_obj.get("severity_counts"), Mapping) else {}
        n_high = int(sev_counts.get("high", sum(1 for f in findings if isinstance(f, Mapping) and f.get("severity") == "high")))
        n_med = int(sev_counts.get("medium", sum(1 for f in findings if isinstance(f, Mapping) and f.get("severity") == "medium")))
        high_findings += n_high
        medium_findings += n_med

        exec_obj = item.get("execution") if isinstance(item.get("execution"), Mapping) else {}
        p90_s = exec_obj.get("predicted_p90_s", verdict_obj.get("total_p90_s", 0.0))
        p90_ms = round(float(p90_s or 0.0) * 1000.0, 2)

        rows.append({
            "artifact": artifact,
            "domain": domain,
            "decision": decision,
            "findings": n_findings,
            "high": n_high,
            "medium": n_med,
            "p90_ms": p90_ms,
        })

        if decision in ("block", "warn"):
            for attr in _compute_shapley(item):
                top_shapley.append({"artifact": artifact, **attr})
            cf = _compute_counterfactual(item)
            if cf is not None and (cf["remove_for_allow"] or cf["budget_action"]):
                cf_remediations.append({"artifact": artifact, "decision": decision, **cf})

    rows.sort(key=lambda r: (-_DECISION_SEVERITY[r["decision"]], r["artifact"]))
    top_shapley.sort(key=lambda a: (-a["shapley_value"], a["artifact"], a["rule"]))
    cf_remediations.sort(key=lambda c: (-_DECISION_SEVERITY[c["decision"]], c["artifact"]))

    corpus_regression = bool(corpus_diff and corpus_diff.get("regression_detected"))
    should_block_pr = (overall_decision == "block") or corpus_regression

    # Build deterministic GitHub Flavored Markdown
    md: list[str] = []
    status_tag = "FAIL — PR BLOCKED" if should_block_pr else f"OK — {overall_decision.upper()}"
    md.append(f"## {_md_escape(title)} — {status_tag}")
    md.append("")
    md.append(
        f"- **Overall Decision**: {_DECISION_BADGE.get(overall_decision, overall_decision)}  \n"
        f"- **Artifacts Scanned**: `{len(items)}` "
        f"(`block={verdict_counts['block']}`, `warn={verdict_counts['warn']}`, "
        f"`allow={verdict_counts['allow']}`, `inconclusive={verdict_counts['inconclusive']}`)  \n"
        f"- **Findings**: `{total_findings}` total (`high={high_findings}`, `medium={medium_findings}`)"
    )

    # Verdict Summary Table
    if rows:
        md.append("")
        md.append("### Verdict Summary")
        md.append("")
        md.append("| Artifact | Domain | Verdict | High | Medium | Total | Predicted p90 |")
        md.append("|---|---|---|---:|---:|---:|---:|")
        for r in rows:
            md.append(
                f"| `{_md_escape(r['artifact'])}` | `{_md_escape(r['domain'])}` | "
                f"{_DECISION_BADGE.get(r['decision'], r['decision'])} | "
                f"{r['high']} | {r['medium']} | {r['findings']} | `{r['p90_ms']} ms` |"
            )

    # Shapley Attribution Table
    if top_shapley:
        md.append("")
        md.append("### Exact Shapley Rule Attribution (Top Contributors)")
        md.append("")
        md.append("| Artifact | Rule | Severity | Shapley Value | Exact Fraction |")
        md.append("|---|---|---|---:|---:|")
        for s in top_shapley[:15]:
            md.append(
                f"| `{_md_escape(s['artifact'])}` | `{_md_escape(s['rule'])}` | "
                f"`{_md_escape(s['severity'])}` | `{s['shapley_value']:.4f}` | `{_md_escape(s['shapley_exact'])}` |"
            )

    # Counterfactual Minimum Hitting Set Remediation
    if cf_remediations:
        md.append("")
        md.append("### Counterfactual Minimum Hitting Set Remediation")
        md.append("")
        for c in cf_remediations[:10]:
            rules_str = ", ".join(f"`{_md_escape(r)}`" for r in c["remove_for_allow"]) or "none"
            extra = f" + budget action `{_md_escape(c['budget_action'])}`" if c.get("budget_action") else ""
            proof_tag = f" (proof `{_md_escape(c['proof_id'])}`)" if c.get("proof_id") else ""
            md.append(
                f"- **`{_md_escape(c['artifact'])}`** (`{c['decision']} -> allow`): "
                f"resolve minimal rule set [{rules_str}]{extra}{proof_tag}"
            )

    # Optional Corpus Regression Diff Section
    if isinstance(corpus_diff, Mapping):
        md.append("")
        if corpus_regression:
            md.append("> [!CAUTION]")
            md.append("> **Corpus Regression Detected**: Verdict downgrade or latency ratio SLA breach detected.")
            md.append("")
        md.append("### Corpus Regression Diff")
        md.append("")
        tm = corpus_diff.get("transition_matrix") or {}
        if isinstance(tm, Mapping) and tm:
            md.append("| Transition | Count |")
            md.append("|---|---:|")
            for trans_key in sorted(tm):
                md.append(f"| `{_md_escape(trans_key)}` | {tm[trans_key]} |")
        downgrades = corpus_diff.get("downgrades") or []
        if isinstance(downgrades, list) and downgrades:
            md.append("")
            md.append("**Downgrades (Fail-Closed)**:")
            for dg in downgrades[:10]:
                if isinstance(dg, Mapping):
                    art = _safe_basename(dg.get("artifact"), str(dg.get("artifact") or "unknown"))
                    md.append(
                        f"- `{_md_escape(art)}`: `{_md_escape(dg.get('from'))}` -> `{_md_escape(dg.get('to'))}`"
                    )
        lat = corpus_diff.get("latency")
        if isinstance(lat, Mapping) and lat.get("ratio") is not None:
            md.append("")
            md.append(
                f"- **Median Latency Ratio**: `{lat['ratio']}x` "
                f"(`{lat.get('baseline_median_ms')} ms` -> `{lat.get('candidate_median_ms')} ms`)"
            )

    markdown_text = "\n".join(md) + "\n"
    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "markdown": markdown_text,
        "decision": overall_decision,
        "should_block_pr": should_block_pr,
        "summary": {
            "artifact_count": len(items),
            "verdict_counts": dict(sorted(verdict_counts.items())),
            "total_findings": total_findings,
            "high_findings": high_findings,
            "medium_findings": medium_findings,
            "shapley_top_contributors": top_shapley[:15],
            "counterfactual_remediations": cf_remediations[:10],
            "corpus_regression": corpus_regression,
        },
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic GitHub PR Security Gate Markdown report generator.",
    )
    parser.add_argument("envelope", type=Path, help="Single scan envelope or analyze_batch JSON file.")
    parser.add_argument("--diff", type=Path, default=None, help="Optional corpus_diff_report JSON file.")
    parser.add_argument("--title", default="tool-graph Security Gate", help="PR comment header title.")
    parser.add_argument("--out", type=Path, default=None, help="Output file path (Markdown by default, JSON with --json).")
    parser.add_argument("--json", action="store_true", help="Emit full structured JSON report instead of raw Markdown.")
    opts = parser.parse_args(argv)

    payload = json.loads(opts.envelope.read_text(encoding="utf-8"))
    diff_obj = json.loads(opts.diff.read_text(encoding="utf-8")) if opts.diff is not None else None
    report = render_pr_comment(payload, corpus_diff=diff_obj, title=opts.title)

    output_text = (
        json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if opts.json
        else report["markdown"]
    )
    if opts.out is not None:
        opts.out.parent.mkdir(parents=True, exist_ok=True)
        opts.out.write_text(output_text, encoding="utf-8")
    else:
        sys.stdout.write(output_text)
        sys.stdout.flush()
    return 1 if report["should_block_pr"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
