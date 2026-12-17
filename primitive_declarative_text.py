"""primitive_declarative_text.py -- Primitive 2: Declarative Text, Markup & Security-Log Analyzer.

Pure-stdlib (`tomllib` + `re`) declarative rule engine backed by
`rules/declarative_formats.toml`. Adding future text, markup, crypto-artifact,
or security-log formats requires editing ONLY TOML (zero Python bloat, zero
hand-tuned weights, zero hardcoded TOOL_P90 floats, zero PII, zero network I/O).

Built-in rule IDs (declared in `rules/declarative_formats.toml`):
  - `markup.svg.script_or_event_xss` (`high`)
  - `log.har.credential_or_bearer_leak` (`high`)
  - `crypto.key.private_key_material` (`high`)
  - `crypto.jwt.alg_none_or_weak_secret` (`high`)
  - `log.cloudtrail.root_or_iam_escalation` (`high`)
  - `log.sysmon.encoded_powershell_or_lsass` (`high`)

Standalone CLI:
    python primitive_declarative_text.py [<path>] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import base64
import functools
import json
import re
import sys
import time
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Any, Literal

import tools_re
from models import Finding, FindingsDoc, strip_host_path
from typed_graph import REG, Domain

__all__ = [
    "BUILTIN_RULE_IDS",
    "RULES_PATH",
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "analyze_declarative_artifact",
    "analyze_declarative_text",
    "audit_declarative_text_primitive",
    "classify_declarative_artifact",
    "load_declarative_rules",
    "main",
]

SCHEMA_VERSION = "rewb.primitive_declarative.v1"
TOOL_NAME = "primitive_declarative_text"
RULES_PATH = Path(__file__).resolve().parent / "rules" / "declarative_formats.toml"

BUILTIN_RULE_IDS: tuple[str, ...] = (
    "markup.svg.script_or_event_xss",
    "log.har.credential_or_bearer_leak",
    "crypto.key.private_key_material",
    "crypto.jwt.alg_none_or_weak_secret",
    "log.cloudtrail.root_or_iam_escalation",
    "log.sysmon.encoded_powershell_or_lsass",
)

_MAX_READ_BYTES = 4 * 1024 * 1024
_JWT_TOKEN_RE = re.compile(r"\b(eyJ[A-Za-z0-9_-]{4,})\.([A-Za-z0-9_-]{4,})\.([A-Za-z0-9_-]*)\b")


def _safe_basename(path_or_name: str | Path) -> str:
    raw = str(path_or_name or "artifact.txt")
    return raw.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or "artifact.txt"


@functools.lru_cache(maxsize=4)
def _load_compiled_ruleset(resolved_path: str) -> dict[str, Any]:
    raw = tomllib.loads(Path(resolved_path).read_text(encoding="utf-8"))
    compiled_formats: list[dict[str, Any]] = []
    for fmt in raw.get("formats") or []:
        compiled_formats.append({
            "id": str(fmt["id"]),
            "unique_extensions": tuple(str(e).lower() for e in (fmt.get("unique_extensions") or [])),
            "content_patterns": tuple(re.compile(str(p)) for p in (fmt.get("content_patterns") or [])),
        })

    compiled_rules: list[dict[str, Any]] = []
    for rule in raw.get("rules") or []:
        compiled_rules.append({
            "id": str(rule["id"]),
            "formats": frozenset(str(f) for f in (rule.get("formats") or [])),
            "severity": str(rule.get("severity") or "medium").lower(),
            "mitre": list(rule.get("mitre") or []),
            "message": str(rule.get("message") or rule["id"]),
            "any_patterns": tuple(re.compile(str(p)) for p in (rule.get("any_patterns") or [])),
        })

    return {
        "schema_version": str(raw.get("schema_version") or "rewb.declarative_formats.v1"),
        "formats": compiled_formats,
        "rules": compiled_rules,
    }


def load_declarative_rules(rules_path: str | Path | None = None) -> dict[str, Any]:
    """Load and compile declarative format & detection rules from TOML."""
    target = Path(rules_path).resolve() if rules_path is not None else RULES_PATH.resolve()
    return _load_compiled_ruleset(str(target))


def classify_declarative_artifact(
    path: str | Path,
    *,
    content: str | None = None,
    rules_path: str | Path | None = None,
) -> str:
    """Classify an artifact into a declarative format ID or `'not_declarative'`."""
    ruleset = load_declarative_rules(rules_path)
    p = Path(str(path or ""))
    suffix = p.suffix.lower()

    for fmt in ruleset["formats"]:
        if suffix and suffix in fmt["unique_extensions"]:
            return str(fmt["id"])

    text = content
    if text is None and p.is_file():
        try:
            text = p.read_bytes()[:65536].decode("utf-8", errors="ignore")
        except OSError:
            text = ""

    if text:
        for fmt in ruleset["formats"]:
            if any(rx.search(text) for rx in fmt["content_patterns"]):
                return str(fmt["id"])
    return "not_declarative"


def _has_jwt_alg_none(text: str) -> bool:
    """Decode base64url JWT headers to detect `alg: none` regardless of key ordering."""
    for m in _JWT_TOKEN_RE.finditer(text):
        hdr_b64 = m.group(1)
        pad = "=" * (-len(hdr_b64) % 4)
        try:
            hdr = json.loads(base64.urlsafe_b64decode(hdr_b64 + pad).decode("utf-8", errors="strict"))
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(hdr, dict) and str(hdr.get("alg") or "").strip().lower() == "none":
            return True
    return False


def _decide(findings: Sequence[dict[str, Any]]) -> str:
    if any(f.get("severity") == "high" for f in findings):
        return "block"
    if any(f.get("severity") == "medium" for f in findings):
        return "warn"
    return "allow"


def analyze_declarative_text(
    text: str,
    *,
    fmt: str,
    artifact_name: str = "artifact.txt",
    rules_path: str | Path | None = None,
) -> dict[str, Any]:
    """Evaluate all declarative TOML rules matching `fmt` against in-memory text."""
    started = time.perf_counter()
    ruleset = load_declarative_rules(rules_path)
    safe_name = _safe_basename(artifact_name)
    findings: list[dict[str, Any]] = []

    if fmt and fmt != "not_declarative":
        for rule in ruleset["rules"]:
            if fmt not in rule["formats"]:
                continue
            matched = any(rx.search(text) for rx in rule["any_patterns"])
            if not matched and rule["id"] == "crypto.jwt.alg_none_or_weak_secret":
                matched = _has_jwt_alg_none(text)
            if matched:
                findings.append({
                    "rule": rule["id"],
                    "severity": rule["severity"],
                    "mitre": list(rule["mitre"]),
                    "tool": TOOL_NAME,
                    "artifact": safe_name,
                    "message": rule["message"],
                    "evidence": {"format": fmt, "rule_source": "declarative_formats.toml"},
                })

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "artifact": safe_name,
        "declarative_format": fmt,
        "rules_loaded": len(ruleset["rules"]),
        "findings": findings,
        "decision": _decide(findings),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def analyze_declarative_artifact(
    path: str | Path,
    *,
    rules_path: str | Path | None = None,
) -> dict[str, Any]:
    """Classify and analyze a declarative text/markup/log artifact on disk (offline)."""
    started = time.perf_counter()
    p = Path(path)
    safe_name = _safe_basename(p)
    if not p.is_file():
        return {
            "schema": SCHEMA_VERSION,
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "declarative_format": "not_declarative",
            "rules_loaded": len(load_declarative_rules(rules_path)["rules"]),
            "findings": [],
            "decision": "inconclusive",
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }
    text = p.read_bytes()[:_MAX_READ_BYTES].decode("utf-8", errors="ignore")
    fmt = classify_declarative_artifact(p, content=text, rules_path=rules_path)
    res = analyze_declarative_text(text, fmt=fmt, artifact_name=safe_name, rules_path=rules_path)
    res["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
    return res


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
def audit_declarative_text_primitive(
    f: Annotated[tools_re.ArtifactPath, Domain("family:text")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:declarative_primitive")]:
    """Evaluate declarative TOML format and detection rules against a text/markup/log artifact."""
    rep = analyze_declarative_artifact(str(f))
    return FindingsDoc(findings=_to_findings(rep.get("findings") or []), authority="enrichment")


tools_re.TOOL_P90["audit_declarative_text_primitive"] = None


def _run_self_check() -> dict[str, Any]:
    # Warm TOML ruleset load once, then time the full 6-rule + clean-fixture suite
    ruleset = load_declarative_rules()
    started = time.perf_counter()

    # 1. SVG XSS vs clean SVG
    bad_svg = '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>fetch("https://evil.invalid")</script></svg>'
    clean_svg = '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><circle cx="8" cy="8" r="6"/></svg>'
    assert classify_declarative_artifact("icon.svg") == "svg"
    r_svg = analyze_declarative_text(bad_svg, fmt="svg", artifact_name="bad.svg")
    assert [f["rule"] for f in r_svg["findings"]] == ["markup.svg.script_or_event_xss"]
    assert analyze_declarative_text(clean_svg, fmt="svg", artifact_name="clean.svg")["findings"] == []

    # 2. HAR credential leak vs clean HAR
    bad_har = '{"log":{"version":"1.2","entries":[{"request":{"headers":[{"name":"Authorization","value":"Bearer demo_synthetic_tok_12345"}]}}]}}'
    clean_har = '{"log":{"version":"1.2","entries":[{"request":{"headers":[{"name":"Accept","value":"application/json"}]}}]}}'
    assert classify_declarative_artifact("capture.har") == "har"
    r_har = analyze_declarative_text(bad_har, fmt="har", artifact_name="bad.har")
    assert [f["rule"] for f in r_har["findings"]] == ["log.har.credential_or_bearer_leak"]
    assert analyze_declarative_text(clean_har, fmt="har", artifact_name="clean.har")["findings"] == []

    # 3. PEM private key vs clean PEM cert
    bad_pem = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0000\n-----END " + "RSA PRIVATE KEY-----\n"
    clean_pem = "-----BEGIN CERTIFICATE-----\nMIICertData0000\n-----END CERTIFICATE-----\n"
    assert classify_declarative_artifact("id.key") == "pem_key"
    r_pem = analyze_declarative_text(bad_pem, fmt="pem_key", artifact_name="id.key")
    assert [f["rule"] for f in r_pem["findings"]] == ["crypto.key.private_key_material"]
    assert analyze_declarative_text(clean_pem, fmt="pem_key", artifact_name="cert.pem")["findings"] == []

    # 4. JWT alg:none vs signed HS256 JWT
    bad_jwt = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9."
    clean_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIn0.c2lnbmF0dXJlX3ZhbHVlXzEyMzQ1"
    assert classify_declarative_artifact("tok.jwt") == "jwt"
    r_jwt = analyze_declarative_text(bad_jwt, fmt="jwt", artifact_name="tok.jwt")
    assert [f["rule"] for f in r_jwt["findings"]] == ["crypto.jwt.alg_none_or_weak_secret"]
    assert analyze_declarative_text(clean_jwt, fmt="jwt", artifact_name="ok.jwt")["findings"] == []

    # 5. CloudTrail root / IAM escalation vs benign DescribeInstances
    bad_ct = '{"eventSource":"iam.amazonaws.com","eventName":"AttachUserPolicy","userIdentity":{"type":"Root"}}'
    clean_ct = '{"eventSource":"ec2.amazonaws.com","eventName":"DescribeInstances","userIdentity":{"type":"IAMUser"}}'
    assert classify_declarative_artifact("events.jsonl", content=bad_ct) == "cloudtrail_log"
    r_ct = analyze_declarative_text(bad_ct, fmt="cloudtrail_log", artifact_name="events.jsonl")
    assert [f["rule"] for f in r_ct["findings"]] == ["log.cloudtrail.root_or_iam_escalation"]
    assert analyze_declarative_text(clean_ct, fmt="cloudtrail_log", artifact_name="ok.jsonl")["findings"] == []

    # 6. Sysmon encoded PowerShell / LSASS access vs benign notepad
    bad_sys = '{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":10,"TargetImage":"C:\\\\Windows\\\\System32\\\\lsass.exe","GrantedAccess":"0x1010"}'
    clean_sys = '{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":1,"Image":"notepad.exe","CommandLine":"notepad.exe readme.txt"}'
    assert classify_declarative_artifact("sysmon.jsonl", content=bad_sys) == "sysmon_log"
    r_sys = analyze_declarative_text(bad_sys, fmt="sysmon_log", artifact_name="sysmon.jsonl")
    assert [f["rule"] for f in r_sys["findings"]] == ["log.sysmon.encoded_powershell_or_lsass"]
    assert analyze_declarative_text(clean_sys, fmt="sysmon_log", artifact_name="ok_sys.jsonl")["findings"] == []

    verified_rules = sorted(
        f["rule"] for rep in (r_svg, r_har, r_pem, r_jwt, r_ct, r_sys) for f in rep["findings"]
    )
    assert verified_rules == sorted(BUILTIN_RULE_IDS), verified_rules

    payload = {
        "self_check": "PASS",
        "pass": True,
        "schema": SCHEMA_VERSION,
        "rules_schema": ruleset["schema_version"],
        "formats_loaded": len(ruleset["formats"]),
        "rules_loaded": len(ruleset["rules"]),
        "rules_verified": verified_rules,
        "clean_findings": 0,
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
        description="Primitive 2: Declarative TOML Text, Markup & Security-Log Analyzer.",
    )
    parser.add_argument("path", nargs="?", help="Path to text/markup/crypto/log artifact.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run offline deterministic self-check.")
    opts = parser.parse_args(argv)

    if opts.self_check:
        report = _run_self_check()
    else:
        if not opts.path:
            parser.error("artifact path is required unless --self-check is specified")
        report = analyze_declarative_artifact(opts.path)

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
