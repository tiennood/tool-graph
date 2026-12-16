"""k8s_admission_webhook.py -- Fail-closed Kubernetes AdmissionReview v1 Validating Webhook adapter.

Evaluates Kubernetes `admission.k8s.io/v1` `AdmissionReview` requests for Pods,
Deployments, DaemonSets, StatefulSets, Jobs, and CronJobs against:
  1. Cryptographic Sigstore/OCI Cosign bundles (`tool-graph.dev/oci-bundle-json`)
     verified offline via `oci_cosign_bundle.verify_oci_bundle()`.
  2. Embedded `tool-graph` scan envelopes (`tool-graph.dev/verdict-json`) or
     explicit verdict annotations (`tool-graph.dev/verdict-decision` / `verdict_decision`).
  3. Zero-weight Policy-as-Code rules via `policy_engine.evaluate_policy()`.

Strictly fail-closed: malformed requests, missing UIDs, invalid JSON, failed
Ed25519/DSSE/OCI verification, `block`/`inconclusive` verdicts, or missing
verdict annotations return `allowed=False` (`HTTP 403`).
"""
import json
import sys
from pathlib import Path
from typing import Any

import oci_cosign_bundle
import policy_engine

__all__ = [
    "ADMISSION_API_VERSION",
    "ADMISSION_KIND",
    "ANNOTATION_OCI_BUNDLE",
    "ANNOTATION_VERDICT_DECISION",
    "ANNOTATION_VERDICT_JSON",
    "evaluate_admission_review",
    "main",
]

ADMISSION_API_VERSION = "admission.k8s.io/v1"
ADMISSION_KIND = "AdmissionReview"

ANNOTATION_VERDICT_JSON = "tool-graph.dev/verdict-json"
ANNOTATION_OCI_BUNDLE = "tool-graph.dev/oci-bundle-json"
ANNOTATION_VERDICT_DECISION = "tool-graph.dev/verdict-decision"
_LEGACY_DECISION_KEY = "verdict_decision"

_ALLOWED_DECISIONS = frozenset({"allow", "warn"})


def _deny(uid: str, message: str, audit: dict[str, str] | None = None) -> dict[str, Any]:
    resp: dict[str, Any] = {
        "uid": uid,
        "allowed": False,
        "status": {"code": 403, "message": message},
    }
    if audit:
        resp["auditAnnotations"] = dict(audit)
    return {
        "apiVersion": ADMISSION_API_VERSION,
        "kind": ADMISSION_KIND,
        "response": resp,
    }


def _allow(uid: str, message: str, audit: dict[str, str] | None = None) -> dict[str, Any]:
    resp: dict[str, Any] = {
        "uid": uid,
        "allowed": True,
        "status": {"code": 200, "message": message},
    }
    if audit:
        resp["auditAnnotations"] = dict(audit)
    return {
        "apiVersion": ADMISSION_API_VERSION,
        "kind": ADMISSION_KIND,
        "response": resp,
    }


def _extract_workload_info(obj: dict[str, Any]) -> tuple[str, list[str], dict[str, str]]:
    """Extract `(kind, images, merged_annotations)` from Pod/Deployment/DaemonSet/CronJob."""
    kind = str(obj.get("kind") or "Unknown")
    annotations: dict[str, str] = {}

    top_meta = obj.get("metadata")
    if isinstance(top_meta, dict) and isinstance(top_meta.get("annotations"), dict):
        for k, v in top_meta["annotations"].items():
            if isinstance(k, str) and isinstance(v, str):
                annotations[k] = v

    spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
    pod_spec = spec

    # CronJob -> spec.jobTemplate.spec.template
    job_tmpl = spec.get("jobTemplate")
    if isinstance(job_tmpl, dict):
        jt_spec = job_tmpl.get("spec")
        if isinstance(jt_spec, dict):
            spec = jt_spec

    # Deployment / DaemonSet / StatefulSet / ReplicaSet / Job -> spec.template
    tmpl = spec.get("template")
    if isinstance(tmpl, dict):
        t_meta = tmpl.get("metadata")
        if isinstance(t_meta, dict) and isinstance(t_meta.get("annotations"), dict):
            for k, v in t_meta["annotations"].items():
                if isinstance(k, str) and isinstance(v, str):
                    annotations[k] = v
        if isinstance(tmpl.get("spec"), dict):
            pod_spec = tmpl["spec"]

    images: list[str] = []
    seen_img: set[str] = set()
    for field in ("initContainers", "containers", "ephemeralContainers"):
        rows = pod_spec.get(field)
        if not isinstance(rows, list):
            continue
        for c in rows:
            if isinstance(c, dict):
                img = str(c.get("image") or "").strip()
                if img and img not in seen_img:
                    seen_img.add(img)
                    images.append(img)

    return kind, images, annotations


def _envelope_from_intoto_statement(statement: dict[str, Any]) -> dict[str, Any]:
    pred = statement.get("predicate") if isinstance(statement.get("predicate"), dict) else {}
    verdict_obj = pred.get("verdict") if isinstance(pred.get("verdict"), dict) else {}
    route_obj = pred.get("route") if isinstance(pred.get("route"), dict) else {}
    exec_obj = pred.get("execution") if isinstance(pred.get("execution"), dict) else {}
    fs = pred.get("findings_summary") if isinstance(pred.get("findings_summary"), dict) else {}

    high_set = set(fs.get("high_rules") or [])
    mitre_list = list(fs.get("mitre_techniques") or [])
    findings: list[dict[str, Any]] = []
    for rule in fs.get("rules") or []:
        if not isinstance(rule, str) or not rule:
            continue
        findings.append({
            "rule": rule,
            "severity": "high" if rule in high_set else "medium",
            "evidence": {"mitre": mitre_list} if mitre_list else {},
        })

    return {
        "verdict": verdict_obj,
        "route": route_obj,
        "execution": exec_obj,
        "findings": findings,
    }


def evaluate_admission_review(
    review: dict[str, Any],
    *,
    policy: str | Path | dict[str, Any] | None = None,
    public_key_pem: str | bytes | Path | None = None,
) -> dict[str, Any]:
    """Evaluate a Kubernetes AdmissionReview v1 request fail-closed."""
    if not isinstance(review, dict):
        return _deny("", "malformed AdmissionReview: payload must be a JSON object")

    req = review.get("request")
    if not isinstance(req, dict):
        return _deny("", "malformed AdmissionReview: missing request object")

    uid = req.get("uid")
    if not isinstance(uid, str) or not uid.strip():
        return _deny("", "malformed AdmissionReview: missing or empty request.uid")
    uid = uid.strip()

    obj = req.get("object")
    if not isinstance(obj, dict):
        return _deny(uid, "malformed AdmissionReview: missing request.object")

    kind, images, annotations = _extract_workload_info(obj)
    audit: dict[str, str] = {
        "tool-graph.dev/workload-kind": kind,
        "tool-graph.dev/image-count": str(len(images)),
    }
    if images:
        audit["tool-graph.dev/images"] = ",".join(images[:8])

    envelope: dict[str, Any] | None = None

    # 1. OCI Cosign / Sigstore bundle annotation (cryptographic verification)
    if ANNOTATION_OCI_BUNDLE in annotations:
        try:
            bundle = json.loads(annotations[ANNOTATION_OCI_BUNDLE])
        except (ValueError, json.JSONDecodeError) as exc:
            audit["tool-graph.dev/oci-verified"] = "false"
            return _deny(uid, f"invalid JSON in {ANNOTATION_OCI_BUNDLE}: {exc}", audit)

        if public_key_pem is not None:
            ver_res = oci_cosign_bundle.verify_oci_bundle(bundle, public_key_pem)
            if not ver_res.get("valid"):
                errs = "; ".join(ver_res.get("errors") or ["OCI bundle verification failed"])
                audit["tool-graph.dev/oci-verified"] = "false"
                return _deny(uid, f"OCI bundle verification failed: {errs}", audit)
            audit["tool-graph.dev/oci-verified"] = "true"
            if ver_res.get("keyid"):
                audit["tool-graph.dev/keyid"] = str(ver_res["keyid"])
            stmt = ver_res.get("statement")
            if isinstance(stmt, dict):
                envelope = _envelope_from_intoto_statement(stmt)
        else:
            audit["tool-graph.dev/oci-verified"] = "unverified_no_key"
            return _deny(
                uid,
                f"fail-closed: {ANNOTATION_OCI_BUNDLE} present but no public_key_pem provided for verification",
                audit,
            )

    # 2. Direct verdict-json or verdict-decision annotation
    if envelope is None and ANNOTATION_VERDICT_JSON in annotations:
        try:
            parsed = json.loads(annotations[ANNOTATION_VERDICT_JSON])
        except (ValueError, json.JSONDecodeError) as exc:
            return _deny(uid, f"invalid JSON in {ANNOTATION_VERDICT_JSON}: {exc}", audit)
        if not isinstance(parsed, dict):
            return _deny(uid, f"{ANNOTATION_VERDICT_JSON} must decode to a JSON object", audit)
        envelope = parsed

    if envelope is None:
        raw_dec = annotations.get(ANNOTATION_VERDICT_DECISION) or annotations.get(_LEGACY_DECISION_KEY)
        if isinstance(raw_dec, str) and raw_dec.strip():
            envelope = {
                "verdict": {"decision": raw_dec.strip().lower()},
                "route": {"domain": "unknown"},
                "findings": [],
            }

    if envelope is None:
        audit["tool-graph.dev/decision"] = "denied_missing_verdict"
        return _deny(uid, "fail-closed: workload lacks tool-graph verdict or OCI bundle annotation", audit)

    # 3. Policy evaluation or default fail-closed verdict check
    if policy is not None:
        try:
            pol_res = policy_engine.evaluate_policy(envelope, policy)
        except Exception as exc:  # noqa: BLE001 -- fail-closed on policy error
            return _deny(uid, f"policy evaluation failed: {exc}", audit)
        final_decision = str(pol_res.get("policy_decision") or "block").strip().lower()
        audit["tool-graph.dev/policy-name"] = str(pol_res.get("policy_name") or "default")
        matched = pol_res.get("matched_rules") or []
        if matched:
            audit["tool-graph.dev/policy-matched"] = ",".join(str(m) for m in matched[:8])
    else:
        verdict_obj = envelope.get("verdict") if isinstance(envelope.get("verdict"), dict) else {}
        final_decision = str(verdict_obj.get("decision") or "block").strip().lower()

    audit["tool-graph.dev/decision"] = final_decision
    if final_decision in _ALLOWED_DECISIONS:
        return _allow(uid, f"admitted: tool-graph decision={final_decision}", audit)
    return _deny(uid, f"denied: tool-graph decision={final_decision}", audit)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if not args or args[0] in ("-h", "--help"):
        sys.stderr.write(
            "usage: python k8s_admission_webhook.py <review.json> "
            "[--policy policy.toml] [--verify-pub pub.pem] [--out resp.json]\n"
        )
        return 2

    review_path = Path(args[0])
    policy_path: str | None = None
    pub_path: str | None = None
    out_path: str | None = None
    i = 1
    while i < len(args):
        flag = args[i]
        if flag == "--policy" and i + 1 < len(args):
            policy_path = args[i + 1]
            i += 2
        elif flag == "--verify-pub" and i + 1 < len(args):
            pub_path = args[i + 1]
            i += 2
        elif flag == "--out" and i + 1 < len(args):
            out_path = args[i + 1]
            i += 2
        else:
            sys.stderr.write(f"unknown argument: {flag}\n")
            return 2

    review = json.loads(review_path.read_text(encoding="utf-8"))
    resp = evaluate_admission_review(review, policy=policy_path, public_key_pem=pub_path)
    rendered = json.dumps(resp, indent=2, ensure_ascii=False) + "\n"
    if out_path:
        Path(out_path).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0 if resp["response"]["allowed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
