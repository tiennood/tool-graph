"""k8s_helm_chart_generator.py -- Hardened Kubernetes Production Manifest Generator.

Generates a deterministic, zero-hostPath, CIS/PSS-Restricted multi-document YAML
bundle for deploying `tool-graph` `warm_daemon` + Validating Admission Webhook:
  1. Deployment (non-root UID 10001, readOnlyRootFilesystem, drop ALL caps,
     RuntimeDefault seccomp, /health probes, RPS & in-flight env limits)
  2. Service (ClusterIP port 8765)
  3. NetworkPolicy (default-deny egress, ingress restricted to TCP 8765)
  4. PodDisruptionBudget (minAvailable: 1)
  5. ValidatingWebhookConfiguration (admissionReviewVersions v1, failurePolicy
     Fail, sideEffects None, path /k8s/admission)

Pure Python stdlib ONLY. Zero hand-tuned weights, zero PII, zero hostPath.
"""
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "generate_k8s_manifests",
    "main",
    "render_yaml_document",
]

SCHEMA_VERSION = "rewb.k8s_manifests.v1"

_DNS1123_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$")
_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{1,254}$")
_SAFE_YAML_SCALAR_RE = re.compile(r"^[A-Za-z0-9_./:@-]+$")
_YAML_KEYWORDS = frozenset({
    "true", "false", "yes", "no", "on", "off", "null", "~", "y", "n",
})


def _validate_positive_int(val: Any, name: str, *, max_val: int | None = None) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
        raise ValueError(f"{name} must be a positive integer, got {val!r}")
    if max_val is not None and val > max_val:
        raise ValueError(f"{name} must be <= {max_val}, got {val!r}")
    return val


def _yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    text = str(value)
    if (
        text
        and _SAFE_YAML_SCALAR_RE.match(text)
        and text.lower() not in _YAML_KEYWORDS
        and not text[0].isdigit()
        and not text.startswith(("-", ":"))
    ):
        return text
    return json.dumps(text, ensure_ascii=False)


def _dump_yaml_lines(obj: Any, indent: int = 0) -> list[str]:
    prefix = " " * indent
    if isinstance(obj, dict):
        if not obj:
            return [f"{prefix}{{}}"]
        lines: list[str] = []
        for key, val in obj.items():
            k_str = str(key)
            if isinstance(val, dict):
                if not val:
                    lines.append(f"{prefix}{k_str}: {{}}")
                else:
                    lines.append(f"{prefix}{k_str}:")
                    lines.extend(_dump_yaml_lines(val, indent + 2))
            elif isinstance(val, list):
                if not val:
                    lines.append(f"{prefix}{k_str}: []")
                else:
                    lines.append(f"{prefix}{k_str}:")
                    lines.extend(_dump_yaml_lines(val, indent + 2))
            else:
                lines.append(f"{prefix}{k_str}: {_yaml_scalar(val)}")
        return lines

    if isinstance(obj, list):
        if not obj:
            return [f"{prefix}[]"]
        lines = []
        for item in obj:
            if isinstance(item, dict) and item:
                sub = _dump_yaml_lines(item, indent + 2)
                first = sub[0][indent + 2 :]
                lines.append(f"{prefix}- {first}")
                lines.extend(sub[1:])
            elif isinstance(item, list) and item:
                lines.append(f"{prefix}-")
                lines.extend(_dump_yaml_lines(item, indent + 2))
            else:
                lines.append(f"{prefix}- {_yaml_scalar(item)}")
        return lines

    return [f"{prefix}{_yaml_scalar(obj)}"]


def render_yaml_document(doc: dict[str, Any]) -> str:
    """Render a dict as deterministic YAML without third-party dependencies."""
    return "\n".join(_dump_yaml_lines(doc, 0)) + "\n"


def generate_k8s_manifests(
    *,
    namespace: str = "tool-graph",
    image: str = "ghcr.io/tiennood/tool-graph:2.3.0",
    replicas: int = 2,
    rps_limit: int = 100,
    max_inflight: int = 32,
    port: int = 8765,
) -> dict[str, Any]:
    """Generate 5 hardened Kubernetes production manifests as multi-document YAML."""
    if not isinstance(namespace, str) or not _DNS1123_RE.match(namespace):
        raise ValueError(f"invalid DNS-1123 namespace: {namespace!r}")
    if not isinstance(image, str) or not _IMAGE_RE.match(image):
        raise ValueError(f"invalid container image reference: {image!r}")

    rep = _validate_positive_int(replicas, "replicas", max_val=256)
    rps = _validate_positive_int(rps_limit, "rps_limit", max_val=100000)
    inflight = _validate_positive_int(max_inflight, "max_inflight", max_val=4096)
    svc_port = _validate_positive_int(port, "port", max_val=65535)

    app_name = "tool-graph-daemon"
    labels = {
        "app.kubernetes.io/name": "tool-graph",
        "app.kubernetes.io/component": "daemon",
        "app.kubernetes.io/managed-by": "tool-graph",
    }

    deployment: dict[str, Any] = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": app_name,
            "namespace": namespace,
            "labels": labels,
        },
        "spec": {
            "replicas": rep,
            "selector": {"matchLabels": {"app.kubernetes.io/name": "tool-graph"}},
            "template": {
                "metadata": {"labels": labels},
                "spec": {
                    "automountServiceAccountToken": False,
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 10001,
                        "runAsGroup": 10001,
                        "fsGroup": 10001,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [
                        {
                            "name": "tool-graph",
                            "image": image,
                            "imagePullPolicy": "IfNotPresent",
                            "ports": [{"name": "http", "containerPort": svc_port, "protocol": "TCP"}],
                            "env": [
                                {"name": "REWB_DAEMON_RPS", "value": str(rps)},
                                {"name": "REWB_DAEMON_MAX_INFLIGHT", "value": str(inflight)},
                                {"name": "REWB_STATE_DIR", "value": "/var/lib/tool-graph"},
                            ],
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]},
                            },
                            "livenessProbe": {
                                "httpGet": {"path": "/health", "port": "http"},
                                "initialDelaySeconds": 5,
                                "periodSeconds": 15,
                                "timeoutSeconds": 3,
                            },
                            "readinessProbe": {
                                "httpGet": {"path": "/health", "port": "http"},
                                "initialDelaySeconds": 3,
                                "periodSeconds": 10,
                                "timeoutSeconds": 3,
                            },
                            "resources": {
                                "requests": {"cpu": "250m", "memory": "256Mi"},
                                "limits": {"cpu": "2000m", "memory": "1Gi"},
                            },
                            "volumeMounts": [
                                {"name": "state", "mountPath": "/var/lib/tool-graph"},
                                {"name": "tmp", "mountPath": "/tmp"},
                            ],
                        }
                    ],
                    "volumes": [
                        {"name": "state", "emptyDir": {"sizeLimit": "512Mi"}},
                        {"name": "tmp", "emptyDir": {"sizeLimit": "256Mi"}},
                    ],
                },
            },
        },
    }

    service: dict[str, Any] = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": app_name,
            "namespace": namespace,
            "labels": labels,
        },
        "spec": {
            "type": "ClusterIP",
            "selector": {"app.kubernetes.io/name": "tool-graph"},
            "ports": [
                {
                    "name": "http",
                    "protocol": "TCP",
                    "port": svc_port,
                    "targetPort": "http",
                }
            ],
        },
    }

    network_policy: dict[str, Any] = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": f"{app_name}-netpol",
            "namespace": namespace,
            "labels": labels,
        },
        "spec": {
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "tool-graph"}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [
                {
                    "ports": [{"protocol": "TCP", "port": svc_port}],
                }
            ],
            "egress": [],
        },
    }

    pdb: dict[str, Any] = {
        "apiVersion": "policy/v1",
        "kind": "PodDisruptionBudget",
        "metadata": {
            "name": f"{app_name}-pdb",
            "namespace": namespace,
            "labels": labels,
        },
        "spec": {
            "minAvailable": 1,
            "selector": {"matchLabels": {"app.kubernetes.io/name": "tool-graph"}},
        },
    }

    webhook: dict[str, Any] = {
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingWebhookConfiguration",
        "metadata": {
            "name": f"{namespace}-tool-graph-admission",
            "labels": labels,
        },
        "webhooks": [
            {
                "name": f"admission.{namespace}.tool-graph.dev",
                "admissionReviewVersions": ["v1"],
                "failurePolicy": "Fail",
                "sideEffects": "None",
                "timeoutSeconds": 10,
                "clientConfig": {
                    "service": {
                        "namespace": namespace,
                        "name": app_name,
                        "path": "/k8s/admission",
                        "port": svc_port,
                    }
                },
                "rules": [
                    {
                        "apiGroups": ["", "apps", "batch"],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE", "UPDATE"],
                        "resources": ["pods", "deployments", "daemonsets", "statefulsets", "jobs", "cronjobs"],
                        "scope": "Namespaced",
                    }
                ],
            }
        ],
    }

    docs = [deployment, service, network_policy, pdb, webhook]
    yaml_text = "---\n" + "---\n".join(render_yaml_document(d) for d in docs)
    sha256_hex = hashlib.sha256(yaml_text.encode("utf-8")).hexdigest()

    return {
        "schema": SCHEMA_VERSION,
        "namespace": namespace,
        "image": image,
        "replicas": rep,
        "resource_count": len(docs),
        "resource_kinds": [d["kind"] for d in docs],
        "manifests_sha256": sha256_hex,
        "yaml": yaml_text,
        "documents": docs,
    }


def _self_check() -> int:
    res = generate_k8s_manifests()
    assert res["resource_count"] == 5
    assert res["resource_kinds"] == [
        "Deployment",
        "Service",
        "NetworkPolicy",
        "PodDisruptionBudget",
        "ValidatingWebhookConfiguration",
    ]
    # Validate DNS-1123 rejection
    for bad_ns in ("", "Bad_NS", "-leading", "trailing-", "a" * 64):
        try:
            generate_k8s_manifests(namespace=bad_ns)
            raise AssertionError(f"should reject invalid namespace {bad_ns!r}")
        except ValueError:
            pass
    # Parse YAML via PyYAML if installed
    try:
        import yaml  # noqa: PLC0415

        parsed = [d for d in yaml.safe_load_all(res["yaml"]) if d is not None]
        assert len(parsed) == 5, f"expected 5 YAML docs, got {len(parsed)}"
        assert [d["kind"] for d in parsed] == res["resource_kinds"]
    except ImportError:
        pass
    sys.stdout.write(
        json.dumps(
            {
                "self_check": "PASS",
                "resource_count": res["resource_count"],
                "resource_kinds": res["resource_kinds"],
                "manifests_sha256": res["manifests_sha256"],
            },
            indent=2,
        )
        + "\n"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    namespace = "tool-graph"
    image = "ghcr.io/tiennood/tool-graph:2.3.0"
    replicas = 2
    rps_limit = 100
    max_inflight = 32
    out_path: str | None = None

    i = 0
    while i < len(args):
        flag = args[i]
        if flag == "--self-check":
            return _self_check()
        if flag in ("-h", "--help"):
            sys.stderr.write(
                "usage: python k8s_helm_chart_generator.py [--namespace NS] [--image IMG] "
                "[--replicas N] [--rps N] [--max-inflight N] [--out manifests.yaml] [--self-check]\n"
            )
            return 2
        if flag == "--namespace" and i + 1 < len(args):
            namespace = args[i + 1]
            i += 2
        elif flag == "--image" and i + 1 < len(args):
            image = args[i + 1]
            i += 2
        elif flag == "--replicas" and i + 1 < len(args):
            replicas = int(args[i + 1])
            i += 2
        elif flag == "--rps" and i + 1 < len(args):
            rps_limit = int(args[i + 1])
            i += 2
        elif flag == "--max-inflight" and i + 1 < len(args):
            max_inflight = int(args[i + 1])
            i += 2
        elif flag == "--out" and i + 1 < len(args):
            out_path = args[i + 1]
            i += 2
        else:
            sys.stderr.write(f"unknown argument: {flag}\n")
            return 2

    res = generate_k8s_manifests(
        namespace=namespace,
        image=image,
        replicas=replicas,
        rps_limit=rps_limit,
        max_inflight=max_inflight,
    )
    if out_path:
        Path(out_path).write_text(res["yaml"], encoding="utf-8")
    else:
        sys.stdout.write(res["yaml"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
