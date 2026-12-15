"""verdict.py -- the decision layer: findings + execution facts -> one verdict.

Deliberately rule-based, not a weighted score. Every decision must name the rule
ids that caused it, because a number like "7.4/10" cannot be audited and cannot
tell an operator which check to fix.

Two facts enter besides the findings:
  plan_status    -- if the analysis never really ran, the answer is inconclusive,
                    never allow. An empty FindingsDoc from a failed run is not
                    evidence of safety.
  predicted_p90  -- the plan's own latency budget. A tool that takes 57s is a
                    decision input, not a footnote.
"""
from collections import Counter
from typing import Literal

from pydantic import BaseModel, ConfigDict

from config import SETTINGS as CFG
from models import FindingsDoc

# Combinations that matter more than their parts. Security-relevant conjunction
# is exactly what a weighted sum cannot express without magic numbers.
COMPOUND_RULES: tuple[tuple[str, frozenset[str], str], ...] = (
    (
        "block",
        frozenset({"apk.cleartext_traffic", "apk.exported.unprotected"}),
        "compound.apk.cleartext_plus_exported",
    ),
    (
        "block",
        frozenset({"apk.debuggable", "apk.exported.unprotected"}),
        "compound.apk.debuggable_plus_exported",
    ),
)

OK_STATUSES = ("ok", "ok_after_repair")


class VerdictDoc(BaseModel):
    model_config = ConfigDict(extra="allow")

    decision: Literal["allow", "warn", "block", "inconclusive"]
    reasons: list[str]
    severity_counts: dict[str, int]
    budget_ok: bool
    total_p90_s: float


def decide(
    findings: FindingsDoc | None,
    plan_status: str,
    predicted_p90: float = 0.0,
    budget_s: float | None = None,
) -> VerdictDoc:
    counts = Counter(finding.severity for finding in findings.findings) if findings else Counter()
    severity_counts = {level: counts.get(level, 0) for level in ("high", "medium", "low", "info")}

    # No analysis happened -> no verdict. This is the branch that a "score"
    # design silently turns into allow (0 findings = 0 risk), which is a lie.
    if plan_status.startswith("approval_required"):
        tool = plan_status.split(":", 1)[1] if ":" in plan_status else "unknown"
        return VerdictDoc(
            decision="inconclusive",
            reasons=[f"approval.required:{tool}"],
            severity_counts=severity_counts,
            budget_ok=budget_s is None or predicted_p90 <= budget_s,
            total_p90_s=round(predicted_p90, 3),
        )
    if plan_status not in OK_STATUSES:
        return VerdictDoc(
            decision="inconclusive",
            reasons=[f"plan.{plan_status}"],
            severity_counts=severity_counts,
            budget_ok=budget_s is None or predicted_p90 <= budget_s,
            total_p90_s=round(predicted_p90, 3),
        )

    budget_ok = budget_s is None or predicted_p90 <= budget_s
    reasons: list[str] = [] if budget_ok else ["budget.exceeded"]
    if findings:
        reasons += [finding.rule for finding in findings.findings]

    rule_ids = {finding.rule for finding in findings.findings} if findings else set()
    for decision, required, label in COMPOUND_RULES:
        if required <= rule_ids:
            return VerdictDoc(
                decision=decision,
                reasons=[label, *sorted(required)],
                severity_counts=severity_counts,
                budget_ok=budget_ok,
                total_p90_s=round(predicted_p90, 3),
            )

    if severity_counts["high"] >= CFG.verdict.block_high:
        decision = "block"
    elif severity_counts["medium"] >= CFG.verdict.warn_medium or not budget_ok:
        decision = "warn"
    else:
        decision = "allow"
    return VerdictDoc(
        decision=decision,
        reasons=reasons,
        severity_counts=severity_counts,
        budget_ok=budget_ok,
        total_p90_s=round(predicted_p90, 3),
    )
