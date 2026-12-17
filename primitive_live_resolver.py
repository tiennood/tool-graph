"""primitive_live_resolver.py -- Primitive 3: Universal Live Reference Resolver (Git / OCI / PURL).

Pure-stdlib, offline-safe resolver (`SCHEMA_VERSION = "rewb.primitive_live_ref.v1"`)
for external software supply-chain references (`git+https://...`, `github.com/owner/repo`,
`docker://image:tag`, `oci://...`, `pkg:pypi/...`, `pkg:npm/...`). Never hijacks
existing local files and performs ZERO network I/O unless `live_network=True`.

Emits deterministic zero-weight findings:
  - `ref.purl.typosquat_or_malicious_pattern` (`high`, `T1195.002`)
  - `ref.git.untrusted_hook_or_repo_ref` (`high`, `T1195.001`)
  - `ref.oci.unpinned_latest_or_untrusted_registry` (`high`, `T1525`)

    python primitive_live_resolver.py [<target>] [--live] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shutil
import subprocess
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import unquote, urlparse

import tools_re
from models import Finding, FindingsDoc, strip_host_path
from typed_graph import REG, Domain

__all__ = [
    "SCHEMA_VERSION",
    "audit_live_ref_primitive",
    "classify_live_ref",
    "main",
    "parse_hf_repo_ref",
    "resolve_live_ref",
]

SCHEMA_VERSION = "rewb.primitive_live_ref.v1"

_TRUSTED_GIT_HOSTS = frozenset({
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
    "sr.ht",
    "git.sr.ht",
})

_TRUSTED_OCI_REGISTRIES = frozenset({
    "docker.io",
    "index.docker.io",
    "registry-1.docker.io",
    "ghcr.io",
    "gcr.io",
    "quay.io",
    "mcr.microsoft.com",
    "public.ecr.aws",
    "registry.k8s.io",
})

_POPULAR_PACKAGES: dict[str, tuple[str, ...]] = {
    "pypi": (
        "requests", "urllib3", "cryptography", "numpy", "pandas", "torch",
        "tensorflow", "flask", "django", "boto3", "colorama", "pillow",
        "pyyaml", "setuptools", "pydantic", "fastapi", "scipy", "httpx",
    ),
    "npm": (
        "lodash", "express", "react", "axios", "chalk", "webpack",
        "typescript", "commander", "moment", "dotenv", "eslint", "next",
    ),
    "cargo": (
        "serde", "tokio", "clap", "reqwest", "rand", "regex", "anyhow",
    ),
}

_SUSPICIOUS_PKG_TOKENS: tuple[str, ...] = (
    "backdoor",
    "stealer",
    "grabber",
    "keylogger",
    "trojan",
    "dropper",
    "malware",
    "exploit",
    "payload",
    "rce-",
    "-rat",
)

_SUSPICIOUS_GIT_TOKENS: tuple[str, ...] = (
    "backdoor",
    "stealer",
    "dropper",
    "exploit",
    "payload",
    "preinstall-hook",
    "git-hook",
)

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA256_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
_FORGE_SHORTHAND_RE = re.compile(r"^(?:github\.com|gitlab\.com|bitbucket\.org)/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?(?:[@#].*)?$")

_POPULAR_HF_ORGS: tuple[str, ...] = (
    "meta-llama",
    "nvidia",
    "qwen",
    "mistralai",
    "deepseek-ai",
    "google",
    "microsoft",
    "openai",
    "stabilityai",
    "black-forest-labs",
    "huggingfaceh4",
    "bigscience",
    "allenai",
    "cohereforai",
    "apple",
    "ibm-granite",
    "baai",
    "01-ai",
)

_HF_NON_MODEL_NAMESPACES = frozenset({
    "datasets",
    "spaces",
    "docs",
    "blog",
    "api",
    "models",
    "organizations",
    "pricing",
    "enterprise",
    "login",
    "join",
    "settings",
    "posts",
    "papers",
    "collections",
    "chat",
    "tasks",
    "inference-endpoints",
})


def parse_hf_repo_ref(raw: str) -> tuple[str, str, str] | None:
    """Parse `hf://org/repo[@rev]` or `https://huggingface.co/org/repo[/tree/rev]` -> `(org, repo, rev)`."""
    s = (raw or "").strip()
    if not s or any(ch.isspace() for ch in s):
        return None
    low = s.lower()
    rev = ""
    path_body = ""
    if low.startswith("hf://"):
        path_body = s[5:].split("?", 1)[0].split("#", 1)[0].strip("/")
    elif low.startswith("huggingface.co/"):
        path_body = s[len("huggingface.co/") :].split("?", 1)[0].split("#", 1)[0].strip("/")
    elif low.startswith(("https://huggingface.co/", "http://huggingface.co/", "https://www.huggingface.co/")):
        parsed = urlparse(s)
        if (parsed.path or "").lower().endswith(".git"):
            return None
        path_body = (parsed.path or "").strip("/")
    else:
        return None

    if not path_body:
        return None
    parts = [p for p in path_body.split("/") if p]
    if len(parts) < 2:
        return None
    org = unquote(parts[0]).strip()
    if not org or org.lower() in _HF_NON_MODEL_NAMESPACES:
        return None
    repo_seg = unquote(parts[1]).strip()
    if "@" in repo_seg and len(parts) == 2:
        repo_seg, rev = repo_seg.rsplit("@", 1)
    if repo_seg.lower().endswith(".git"):
        return None
    if not repo_seg:
        return None
    if len(parts) >= 4 and parts[2].lower() in ("tree", "blob", "resolve", "commits"):
        rev = unquote(parts[3]).strip()
    elif len(parts) > 2 and parts[2].lower() not in ("tree", "blob", "resolve", "commits", "discussions"):
        return None
    return org, repo_seg, rev


def _is_ip_host(host: str) -> bool:
    cleaned = host.strip().strip("[]")
    if not cleaned:
        return False
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _damerau_distance_le_1(a: str, b: str) -> bool:
    """Return True iff Damerau-Levenshtein distance between `a` and `b` is exactly 1."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diffs = [i for i in range(la) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        if len(diffs) == 2:
            i, j = diffs
            return j == i + 1 and a[i] == b[j] and a[j] == b[i]
        return False
    # Insertion / deletion of 1 char
    short, long = (a, b) if la < lb else (b, a)
    i = j = 0
    skipped = False
    while i < len(short) and j < len(long):
        if short[i] == long[j]:
            i += 1
            j += 1
        elif not skipped:
            skipped = True
            j += 1
        else:
            return False
    return True


def classify_live_ref(target: str) -> str:
    """Classify `target` into 'git_repo', 'oci_ref', 'purl_ref', or 'not_live_ref'."""
    if not isinstance(target, str):
        return "not_live_ref"
    raw = target.strip()
    if not raw or any(ch.isspace() for ch in raw):
        return "not_live_ref"

    # Never hijack existing local files or directories
    if "\\" in raw or raw.startswith(("/", "./", "../")):
        return "not_live_ref"
    try:
        if Path(raw).exists():
            return "not_live_ref"
    except OSError:
        pass

    low = raw.lower()
    if low.startswith("pkg:") and "/" in raw[4:]:
        return "purl_ref"
    if low.startswith(("docker://", "oci://")):
        return "oci_ref"
    if low.startswith(("git+https://", "git+http://", "git+ssh://", "git://")):
        return "git_repo"
    if _FORGE_SHORTHAND_RE.match(raw):
        return "git_repo"
    if parse_hf_repo_ref(raw) is not None:
        return "hf_model_repo"
    if low.startswith(("https://", "http://")):
        parsed = urlparse(raw)
        if (parsed.path or "").lower().endswith(".git"):
            return "git_repo"
    return "not_live_ref"


def _analyze_purl(raw: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    body = raw[4:]
    # Strip qualifiers/subpath
    base = body.split("?", 1)[0].split("#", 1)[0]
    eco, _, rest = base.partition("/")
    eco_low = eco.strip().lower()
    name_part, has_ver, version = rest.partition("@")
    pkg_name = unquote(name_part).strip().lower()
    # For scoped names (e.g. @scope/pkg), keep final segment for typosquat check
    short_name = pkg_name.rsplit("/", 1)[-1]
    ver_clean = unquote(version).strip() if has_ver else ""

    reasons: list[str] = []
    typosquat_of: str | None = None
    candidates = _POPULAR_PACKAGES.get(eco_low, ())
    if short_name and short_name not in candidates:
        for pop in candidates:
            if len(pop) >= 4 and _damerau_distance_le_1(short_name, pop):
                typosquat_of = pop
                reasons.append(f"typosquat_of:{pop}")
                break

    for tok in _SUSPICIOUS_PKG_TOKENS:
        if tok in pkg_name:
            reasons.append(f"suspicious_name_token:{tok}")
            break

    if ver_clean:
        major_str = ver_clean.split(".", 1)[0].lstrip("v")
        if major_str.isdigit() and int(major_str) >= 99:
            reasons.append(f"dependency_confusion_high_major:{ver_clean}")

    findings: list[dict[str, Any]] = []
    if reasons:
        findings.append({
            "rule": "ref.purl.typosquat_or_malicious_pattern",
            "severity": "high",
            "message": f"PURL {raw} exhibits supply-chain risk: {', '.join(reasons)}",
            "evidence": {
                "mitre": ["T1195.002"],
                "ecosystem": eco_low,
                "package": pkg_name,
                "version": ver_clean,
                "typosquat_of": typosquat_of,
                "reasons": reasons,
            },
        })

    return {
        "ecosystem": eco_low,
        "package": pkg_name,
        "version": ver_clean,
    }, findings


def _analyze_git(raw: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    url_norm = raw
    if url_norm.lower().startswith("git+"):
        url_norm = url_norm[4:]
    elif _FORGE_SHORTHAND_RE.match(url_norm):
        url_norm = "https://" + url_norm

    ref = ""
    if "#" in url_norm:
        url_norm, ref = url_norm.split("#", 1)
    elif "@" in url_norm and "://" in url_norm:
        scheme_rest = url_norm.split("://", 1)[1]
        if "/" in scheme_rest:
            host_part, path_part = scheme_rest.split("/", 1)
            if "@" in path_part:
                path_clean, ref = path_part.rsplit("@", 1)
                url_norm = f"{url_norm.split('://', 1)[0]}://{host_part}/{path_clean}"

    parsed = urlparse(url_norm)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    repo_path = (parsed.path or "").strip("/")

    reasons: list[str] = []
    if scheme in ("git", "http"):
        reasons.append(f"insecure_transport:{scheme}")
    if _is_ip_host(host):
        reasons.append("raw_ip_git_host")
    if parsed.username is not None or "@" in (parsed.netloc or ""):
        reasons.append("embedded_credentials_in_url")
    if host and host not in _TRUSTED_GIT_HOSTS and not _is_ip_host(host):
        reasons.append(f"untrusted_git_host:{host}")
    if (not ref or not _HEX40_RE.match(ref)) and (ref or scheme in ("git", "http") or _is_ip_host(host)):
        reasons.append(f"unpinned_git_ref:{ref or 'HEAD'}")
    low_path = repo_path.lower()
    for tok in _SUSPICIOUS_GIT_TOKENS:
        if tok in low_path:
            reasons.append(f"suspicious_repo_token:{tok}")
            break

    findings: list[dict[str, Any]] = []
    if reasons:
        findings.append({
            "rule": "ref.git.untrusted_hook_or_repo_ref",
            "severity": "high",
            "message": f"Git repository reference exhibits supply-chain risk: {', '.join(reasons)}",
            "evidence": {
                "mitre": ["T1195.001"],
                "scheme": scheme,
                "host": host,
                "repo": repo_path,
                "ref": ref or "HEAD",
                "reasons": reasons,
            },
        })

    return {
        "scheme": scheme,
        "host": host,
        "repo": repo_path,
        "ref": ref,
    }, findings


def _analyze_oci(raw: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    scheme, _, rest = raw.partition("://")
    ref_body = rest.strip().lstrip("/")
    has_digest = bool(_SHA256_DIGEST_RE.search(ref_body))
    without_digest = ref_body.split("@", 1)[0]

    parts = without_digest.split("/")
    if len(parts) >= 2 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry = parts[0].lower()
        repo_and_tag = "/".join(parts[1:])
    else:
        registry = "docker.io"
        repo_and_tag = without_digest

    repo, has_tag, tag = repo_and_tag.rpartition(":") if ":" in repo_and_tag else (repo_and_tag, False, "")
    tag_clean = tag if has_tag else ""
    reg_host = registry.split(":", 1)[0]

    reasons: list[str] = []
    if not has_digest:
        if not tag_clean or tag_clean.lower() in ("latest", "edge", "nightly", "main", "master"):
            reasons.append(f"unpinned_mutable_tag:{tag_clean or 'latest'}")
        else:
            reasons.append("missing_immutable_sha256_digest")
    if _is_ip_host(reg_host):
        reasons.append("raw_ip_registry")
    elif reg_host not in _TRUSTED_OCI_REGISTRIES and not reg_host.endswith(".pkg.dev"):
        reasons.append(f"untrusted_registry:{reg_host}")

    findings: list[dict[str, Any]] = []
    if reasons:
        findings.append({
            "rule": "ref.oci.unpinned_latest_or_untrusted_registry",
            "severity": "high",
            "message": f"OCI image reference exhibits supply-chain risk: {', '.join(reasons)}",
            "evidence": {
                "mitre": ["T1525"],
                "scheme": scheme.lower(),
                "registry": registry,
                "repository": repo,
                "tag": tag_clean or ("digest-pinned" if has_digest else "latest"),
                "has_sha256_digest": has_digest,
                "reasons": reasons,
            },
        })

    return {
        "scheme": scheme.lower(),
        "registry": registry,
        "repository": repo,
        "tag": tag_clean,
        "has_sha256_digest": has_digest,
    }, findings


def _analyze_hf_repo(raw: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    parsed_hf = parse_hf_repo_ref(raw)
    if parsed_hf is None:
        return {}, []
    org, repo, rev = parsed_hf
    org_low = org.lower()
    repo_low = repo.lower()
    reasons: list[str] = []
    typosquat_of: str | None = None
    if org_low not in _POPULAR_HF_ORGS:
        for pop in _POPULAR_HF_ORGS:
            if len(pop) >= 5 and _damerau_distance_le_1(org_low, pop):
                typosquat_of = pop
                reasons.append(f"org_typosquat_of:{pop}")
                break
    combined = f"{org_low}/{repo_low}"
    for tok in _SUSPICIOUS_PKG_TOKENS:
        if tok in combined:
            reasons.append(f"suspicious_model_token:{tok}")
            break

    findings: list[dict[str, Any]] = []
    if reasons:
        findings.append({
            "rule": "ref.hf.typosquat_or_malicious_repo",
            "severity": "high",
            "message": f"Hugging Face model repository {org}/{repo} exhibits supply-chain risk: {', '.join(reasons)}",
            "evidence": {
                "mitre": ["T1195.002"],
                "org": org,
                "repo": repo,
                "revision": rev or "main",
                "typosquat_of": typosquat_of,
                "reasons": reasons,
            },
        })
    return {
        "host": "huggingface.co",
        "org": org,
        "repo": repo,
        "repo_id": f"{org}/{repo}",
        "revision": rev or "main",
        "pinned_commit": bool(rev and _HEX40_RE.match(rev)),
    }, findings


def resolve_live_ref(
    target: str,
    *,
    live_network: bool = False,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Classify and statically audit a Git/OCI/PURL reference (offline-safe by default)."""
    t0 = time.perf_counter()
    raw = str(target or "").strip()
    kind = classify_live_ref(raw)

    parsed: dict[str, Any] = {}
    findings: list[dict[str, Any]] = []
    live_status = "skipped_offline"

    if kind == "purl_ref":
        parsed, findings = _analyze_purl(raw)
    elif kind == "git_repo":
        parsed, findings = _analyze_git(raw)
        if live_network:
            git_bin = shutil.which("git")
            if git_bin:
                git_url = raw[4:] if raw.lower().startswith("git+") else raw
                git_url = git_url.split("#", 1)[0]
                try:
                    proc = subprocess.run(
                        [git_bin, "ls-remote", "--heads", git_url],
                        capture_output=True,
                        text=True,
                        timeout=max(2.0, float(timeout_s)),
                    )
                    live_status = "ok" if proc.returncode == 0 else f"git_rc_{proc.returncode}"
                except (OSError, subprocess.SubprocessError) as exc:
                    live_status = f"git_error:{type(exc).__name__}"
            else:
                live_status = "git_not_found"
    elif kind == "oci_ref":
        parsed, findings = _analyze_oci(raw)
        if live_network:
            live_status = "live_oci_not_configured"
    elif kind == "hf_model_repo":
        parsed, findings = _analyze_hf_repo(raw)
        if live_network:
            try:
                import ml_model_supplychain_analyzer as _mlsa  # noqa: PLC0415

                hf_rep = _mlsa.analyze_hf_model_repo(raw, live_network=True, timeout_s=timeout_s)
                live_status = str(hf_rep.get("live_status") or "ok")
                parsed["hf_scan_summary"] = hf_rep.get("repo_summary") or {}
                findings.extend(hf_rep.get("findings") or [])
            except Exception as exc:  # noqa: BLE001
                live_status = f"hf_error:{type(exc).__name__}"

    highs = sum(1 for f in findings if f.get("severity") == "high")
    decision = "block" if highs >= 1 else ("warn" if findings else "allow")

    return {
        "schema_version": SCHEMA_VERSION,
        "target": raw,
        "ref_kind": kind,
        "parsed": parsed,
        "live_network": bool(live_network),
        "live_status": live_status,
        "findings": findings,
        "decision": decision,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


_SEV_NORM: dict[str, Literal["info", "low", "medium", "high"]] = {
    "critical": "high",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}
_HOST_LEAK_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])[A-Za-z]:[/\\][^\s'\"<>|]*|(?<![A-Za-z0-9_.:])/(?:home|Users)/[^\s'\"<>|]*)",
    re.IGNORECASE,
)


def _clean_ev(val: Any) -> Any:
    if isinstance(val, str):
        return _HOST_LEAK_RE.sub(lambda m: strip_host_path(m.group(0)), val)
    if isinstance(val, dict):
        return {str(k): _clean_ev(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_clean_ev(v) for v in val]
    return val


def _to_findings(raw_findings: Sequence[dict[str, Any]]) -> list[Finding]:
    out: list[Finding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        rule = str(item.get("rule") or "unknown").strip() or "unknown"
        sev = _SEV_NORM.get(str(item.get("severity") or "info").strip().lower(), "info")
        raw_msg = str(item.get("message") or item.get("title") or rule).strip() or rule
        msg = _HOST_LEAK_RE.sub(lambda m: strip_host_path(m.group(0)), raw_msg) or rule
        raw_ev = item.get("evidence")
        ev: dict[str, Any] = _clean_ev(raw_ev) if isinstance(raw_ev, dict) else {}
        if "mitre" in item and "mitre" not in ev:
            ev["mitre"] = _clean_ev(item["mitre"])
        if "artifact" in item and "artifact" not in ev:
            ev["artifact"] = strip_host_path(str(item["artifact"]))
        elif "artifact" in ev and isinstance(ev["artifact"], str):
            ev["artifact"] = strip_host_path(ev["artifact"])
        out.append(Finding(rule=rule, severity=sev, message=msg, evidence=ev))
    return out


@REG.tool
def audit_live_ref_primitive(
    f: Annotated[tools_re.ArtifactPath, Domain("family:network")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:liveref_primitive")]:
    """Statically audit a Git, OCI, PURL, or Hugging Face reference string or reference file offline."""
    raw_f = str(f)
    is_reg_file = False
    try:
        p = Path(raw_f)
        is_reg_file = p.is_file()
    except (OSError, ValueError):
        is_reg_file = False
    if is_reg_file:
        try:
            with p.open("rb") as fh:
                chunk = fh.read(4096)
            text = chunk.decode("utf-8", errors="replace").lstrip("\ufeff")
            ref_str = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
        except OSError:
            ref_str = ""
    else:
        ref_str = raw_f.strip()
    rep = resolve_live_ref(ref_str, live_network=False)
    return FindingsDoc(findings=_to_findings(rep.get("findings") or []), authority="enrichment")


tools_re.TOOL_P90["audit_live_ref_primitive"] = None


def _self_check() -> dict[str, Any]:
    t0 = time.perf_counter()
    r_purl = resolve_live_ref("pkg:pypi/reqeusts@1.0.0", live_network=False)
    r_git = resolve_live_ref("git+http://198.51.100.10/evil/dropper.git#main", live_network=False)
    r_oci = resolve_live_ref("docker://untrusted.invalid/app:latest", live_network=False)

    clean_purl = resolve_live_ref("pkg:pypi/requests@2.31.0", live_network=False)
    clean_git = resolve_live_ref(
        "git+https://github.com/tiennood/tool-graph@0123456789abcdef0123456789abcdef01234567",
        live_network=False,
    )
    clean_oci = resolve_live_ref(
        "oci://ghcr.io/org/app@sha256:" + "a" * 64,
        live_network=False,
    )
    r_hf_bad = resolve_live_ref("https://huggingface.co/nvldia/Llama-3.1-stealer", live_network=False)
    clean_hf = resolve_live_ref("https://huggingface.co/nvidia/Llama-3.1-Nemotron-Nano-4B-v1.1", live_network=False)

    local_check = classify_live_ref("pyproject.toml") == "not_live_ref"
    purl_ok = any(f["rule"] == "ref.purl.typosquat_or_malicious_pattern" for f in r_purl["findings"])
    git_ok = any(f["rule"] == "ref.git.untrusted_hook_or_repo_ref" for f in r_git["findings"])
    oci_ok = any(f["rule"] == "ref.oci.unpinned_latest_or_untrusted_registry" for f in r_oci["findings"])
    hf_ok = (
        classify_live_ref("https://huggingface.co/nvidia/Llama-3.1-Nemotron-Nano-4B-v1.1") == "hf_model_repo"
        and classify_live_ref("https://huggingface.co/datasets/allenai/c4") == "not_live_ref"
        and any(f["rule"] == "ref.hf.typosquat_or_malicious_repo" for f in r_hf_bad["findings"])
        and not clean_hf["findings"]
    )
    clean_ok = not clean_purl["findings"] and not clean_git["findings"] and not clean_oci["findings"] and hf_ok
    offline_ok = (
        r_purl["live_status"] == "skipped_offline"
        and r_git["live_status"] == "skipped_offline"
        and r_oci["live_status"] == "skipped_offline"
    )

    passed = all((local_check, purl_ok, git_ok, oci_ok, clean_ok, offline_ok))
    return {
        "pass": passed,
        "schema_version": SCHEMA_VERSION,
        "checks": {
            "local_check": local_check,
            "purl_ok": purl_ok,
            "git_ok": git_ok,
            "oci_ok": oci_ok,
            "clean_ok": clean_ok,
            "offline_ok": offline_ok,
        },
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Primitive 3: Universal Live Reference Resolver (Git/OCI/PURL).")
    parser.add_argument("target", nargs="?", default=None, help="Git, OCI, or PURL reference to resolve.")
    parser.add_argument("--live", action="store_true", help="Enable opt-in live network resolution.")
    parser.add_argument("--timeout", type=float, default=15.0, help="Bounded network timeout in seconds.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run offline zero-network self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        rep = _self_check()
        print(json.dumps(rep, indent=None if args.compact else 2, sort_keys=True))
        return 0 if rep["pass"] else 1
    if not args.target:
        parser.error("target is required unless --self-check is specified")

    rep = resolve_live_ref(args.target, live_network=args.live, timeout_s=args.timeout)
    print(json.dumps(rep, indent=None if args.compact else 2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
