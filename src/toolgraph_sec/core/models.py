"""models.py -- the STRUCTURE axis of a port, separated from its DOMAIN axis.

A port is (py type, domain). These models are the py type; OutDomain("{in0}:imports")
is the domain. That split is why rz_bin_imports can return one ImportsDoc for both
PE and ELF while the planner still tells pe:imports from elf:imports.

JsonDoc is a real base class, not dict[str, Any]: a generic alias cannot serve as
a schema root, and `class ImportsDoc(dict[str, Any])` validates nothing. With a
BaseModel root, `is_subtype(ImportsDoc, JsonDoc)` is just the MRO, so a generic
consumer of JsonDoc still accepts every document subtype.
"""
import hashlib
import re
import struct
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError


class JsonDoc(BaseModel):
    """Root of the document tree. Extra keys survive so a general consumer can
    pass a document it does not understand."""

    model_config = ConfigDict(extra="allow")


class ImportEntry(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str = ""
    libname: str = ""
    ordinal: int = 0
    bind: str = ""
    type: str = ""
    plt: int | None = None


class SectionEntry(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str = ""
    size: int = 0
    vsize: int = 0
    paddr: int = 0
    vaddr: int = 0
    perm: str = ""
    flags: list[str] = []  # noqa: RUF012 -- pydantic copies mutable defaults


class StringEntry(BaseModel):
    model_config = ConfigDict(extra="allow")

    string: str = ""
    vaddr: int = 0
    paddr: int = 0
    size: int = 0
    length: int = 0
    section: str = ""
    type: str = ""


class ImportsDoc(JsonDoc):
    imports: list[ImportEntry]

    @classmethod
    def from_dll_map(cls, dumped: dict[str, list[str]]) -> "ImportsDoc":
        """pefile reports {dll: [names]}; normalise it to the shared shape so a
        downstream consumer sees ONE ImportsDoc regardless of producer."""
        return cls(
            imports=[
                ImportEntry(name=name, libname=dll, type="FUNC")
                for dll, names in dumped.items()
                for name in names
            ]
        )


class SectionsDoc(JsonDoc):
    sections: list[SectionEntry]

    @classmethod
    def from_name_size(cls, table: dict[str, int]) -> "SectionsDoc":
        return cls(sections=[SectionEntry(name=n, size=s) for n, s in table.items()])


class StringsDoc(JsonDoc):
    strings: list[StringEntry]
    truncated: bool = False


class DisasmEntry(BaseModel):
    model_config = ConfigDict(extra="allow")

    address: str  # canonical hex, "0x401000"
    bytes_hex: str = ""
    mnemonic: str = ""


class DisasmDoc(JsonDoc):
    """objdump output, addressed so it can be joined to strings by offset."""

    instructions: list[DisasmEntry]
    truncated: bool = False


class InfoFields(BaseModel):
    """Core fields rz-bin -j -I always emits; extra="allow" keeps the 20+ side
    keys (canary, nx, pic, relro, subsys...) without pinning them."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    # Required, not defaulted: a missing core field means the producer lied
    # about the format and the contract must reject it, not silently fill "".
    arch: str
    bintype: str
    bits: int
    machine: str
    os: str
    endian: str
    binsz: int
    baddr: int
    # "class" is a Python keyword; the JSON key still has to round-trip
    bin_class: str = Field(alias="class")


class InfoDoc(JsonDoc):
    info: InfoFields


class HashEntry(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    name: str
    value: str = Field(pattern=r"^[0-9a-fA-F]{64}$")  # a hash that is not 64 hex is not a sha256
    seed: bool = False
    hmac: bool = False
    offset_from: int = Field(default=0, alias="from")
    offset_to: int = 0


class HashDoc(JsonDoc):
    """rz-hash -j keys its output by file path; normalised under `hashes`."""

    hashes: dict[str, list[HashEntry]]


class ExportedComponent(BaseModel):
    model_config = ConfigDict(extra="allow")

    kind: str  # activity | service | receiver | provider
    name: str
    permission: str | None = None
    has_intent_filter: bool = False
    exported_explicit: bool | None = None  # what the XML actually said


class ManifestDoc(JsonDoc):
    """Security-relevant fields are REQUIRED and default to None, not False.

    None means "the manifest did not declare it" -- which is NOT the same as
    false (allowBackup defaults to true, usesCleartextTraffic defaults by
    targetSdk). Inference belongs in the consumer, never in the producer.
    """

    package: str | None
    permissions: list[str]
    activities: list[str]
    debuggable: bool | None
    allow_backup: bool | None
    cleartext_traffic: bool | None
    target_sdk: int | None
    exported_components: list[ExportedComponent]


class Finding(BaseModel):
    model_config = ConfigDict(extra="allow")

    rule: str
    severity: Literal["info", "low", "medium", "high"] = "info"
    message: str = ""
    evidence: dict[str, Any] = {}


class FindingsDoc(JsonDoc):
    """Shared terminal document for every vertical analyser.

    findings may legitimately be empty (a clean sample), so this is the one doc
    type that must NOT claim NonEmpty.
    """

    findings: list[Finding]


class SignaturesDoc(JsonDoc):
    """Output of a rule/signature scan, deliberately NOT a FindingsDoc.

    A domain tag cannot express "not sufficient evidence": every tag inherits
    from `artifact`, so a FindingsDoc from a scanner bound to evaluate_verdict
    and a 143MB APK got "allow" from bytes the scan never saw. A separate TYPE
    makes that binding impossible in the planner rather than a runtime check
    that fires after the plan was already chosen.
    """

    findings: list[Finding]
    scanned_bytes: int = 0
    partial: bool = False
    authority: str = "signature"


class FunctionEntry(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    entry: str  # canonical hex, e.g. "0x1045c"
    size: int = 0
    is_external: bool = False
    callees: list[str] = []


class FunctionsDoc(JsonDoc):
    """Ghidra's view of a binary: sorted by entry, callees sorted+deduped.

    The post-script sorts at the producer -- the Androguard bug taught that
    ordering must be canonical before the data reaches any consumer.

    `truncated` is not decoration: with -analysisTimeoutPerFile Ghidra stops
    analysing but still runs the post-script, so a 92MB binary yields a partial
    function list that looks complete. Consumers must know.
    """

    functions: list[FunctionEntry]
    truncated: bool = False


class PackingDoc(JsonDoc):
    """What a packer scan knows: format plus protection signatures.

    Deliberately NOT a FindingsDoc. An umbrella type lets the cheapest producer
    satisfy a goal, so a 0.1s DIE call would win every "is it safe?" plan and the
    expensive, informative analyses would never run. Coverage is a property of
    the document type, not of the price.
    """

    filetype: str
    packed: bool
    signatures: list[str]


class ExecutionContext(JsonDoc):
    """Execution facts as a typed artifact, so the verdict has ONE definition.

    Before this existed, evaluate_verdict assumed plan_status "ok" while the CLI
    called decide() with the real facts -- two answers to the same question,
    guaranteed to drift the first time a rule changed.
    """

    plan_status: str
    predicted_p90_s: float
    budget_s: float | None


# ---------------------------------------------------------------------------
# Schema Mapping Manifesto: internal contract vs external dirty-input boundary
# ---------------------------------------------------------------------------

CANONICAL_SEVERITIES: frozenset[str] = frozenset({"info", "low", "medium", "high"})

POLICY_PROFILES: frozenset[str] = frozenset({"balanced", "strict", "malware-only"})

HARDENING_ADVISORY_RULES: frozenset[str] = frozenset({
    "iac.container.root_user_or_latest_tag",
    "cicd.gha.unpinned_third_party_action",
    "apk.allow_backup",
    "apk.exported.unprotected",
    "apk.apkid.anti_analysis",
})


def finding_category(rule: str) -> Literal["hardening_advisory", "malware_or_exploit"]:
    """Classify a rule ID as a configuration/hardening advisory vs malware/exploit signal."""
    if isinstance(rule, str) and rule.strip() in HARDENING_ADVISORY_RULES:
        return "hardening_advisory"
    return "malware_or_exploit"

_SEVERITY_MAP: dict[str, str] = {
    "critical": "high",
    "error": "high",
    "high": "high",
    "warning": "medium",
    "warn": "medium",
    "medium": "medium",
    "low": "low",
    "note": "info",
    "informational": "info",
    "info": "info",
}

_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]+://")
_DRIVE_ONLY_RE = re.compile(r"^[A-Za-z]:$")
_ABS_HOST_PATH_RE = re.compile(r"^(?:[A-Za-z]:[/\\]|\\\\|file://|/(?:home|Users)/)", re.IGNORECASE)
_HOST_PATH_LEAK_RE = re.compile(
    r"(?:[A-Za-z]:[/\\]Users(?:[/\\][^\s'\"<>|]*)?|"
    r"(?<![A-Za-z0-9_.:])/(?:home|Users)/(?:[^\s'\"<>|]*)?)",
    re.IGNORECASE,
)
_MITRE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_MITRE_SEARCH_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)


class SchemaContractError(ValueError):
    """Raised when an internal analyzer violates the canonical Finding/Envelope contract."""


def strip_host_path(value: str) -> str:
    """Return a POSIX/Windows-safe basename with zero host-path PII leakage."""
    if not isinstance(value, str):
        value = str(value)
    s = value.strip()
    if not s:
        return ""
    if s.lower().startswith("file://"):
        s = s[7:]
        if len(s) >= 3 and s[0] == "/" and s[2] == ":":
            s = s[1:]
    elif _URL_SCHEME_RE.match(s):
        return s
    norm = s.replace("\\", "/").rstrip("/")
    if not norm or _DRIVE_ONLY_RE.match(norm):
        return ""
    base = norm.rsplit("/", 1)[-1].strip()
    return "" if _DRIVE_ONLY_RE.match(base) else base


def _find_host_path_leak(obj: Any, path: str = "") -> str | None:
    """Return the first field path containing a leaked host path, or None."""
    if isinstance(obj, str):
        return path or "<root>" if _HOST_PATH_LEAK_RE.search(obj) else None
    if isinstance(obj, dict):
        for k, v in obj.items():
            hit = _find_host_path_leak(v, f"{path}.{k}" if path else str(k))
            if hit is not None:
                return hit
    elif isinstance(obj, (list, tuple, set)):
        for i, item in enumerate(obj):
            hit = _find_host_path_leak(item, f"{path}[{i}]")
            if hit is not None:
                return hit
    return None


def _sanitize_host_paths(obj: Any, stripped_flag: list[bool]) -> Any:
    """Recursively strip host-path PII from strings inside external payloads."""
    if isinstance(obj, str):
        if _ABS_HOST_PATH_RE.match(obj):
            cleaned = strip_host_path(obj)
            if cleaned != obj:
                stripped_flag[0] = True
            return cleaned
        if _HOST_PATH_LEAK_RE.search(obj):
            cleaned = _HOST_PATH_LEAK_RE.sub(lambda m: strip_host_path(m.group(0)), obj)
            if cleaned != obj:
                stripped_flag[0] = True
            return cleaned
        return obj
    if isinstance(obj, dict):
        return {str(k): _sanitize_host_paths(v, stripped_flag) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_host_paths(v, stripped_flag) for v in obj]
    if isinstance(obj, tuple):
        return [_sanitize_host_paths(v, stripped_flag) for v in obj]
    return obj


def _normalize_mitre(value: Any, warnings: list[str]) -> str | list[str] | None:
    """Normalize MITRE ATT&CK technique IDs to canonical ^T\\d{4}(\\.\\d{3})?$."""
    if value is None:
        return None
    if isinstance(value, str):
        s = value.strip()
        if _MITRE_ID_RE.fullmatch(s):
            return s
        match = _MITRE_SEARCH_RE.search(s)
        if match:
            norm = match.group(1).upper()
            warnings.append(f"mitre_normalized:{s}->{norm}")
            return norm
        warnings.append(f"mitre_dropped:{s}")
        return None
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        seen: set[str] = set()
        for item in value:
            if isinstance(item, str):
                s = item.strip()
                if _MITRE_ID_RE.fullmatch(s):
                    norm = s
                else:
                    match = _MITRE_SEARCH_RE.search(s)
                    if match:
                        norm = match.group(1).upper()
                        warnings.append(f"mitre_normalized:{s}->{norm}")
                    else:
                        warnings.append(f"mitre_dropped:{s}")
                        continue
            else:
                warnings.append(f"mitre_dropped:{type(item).__name__}")
                continue
            if norm not in seen:
                seen.add(norm)
                out.append(norm)
        return out
    warnings.append(f"mitre_dropped:{type(value).__name__}")
    return None


def normalize_finding(
    raw: dict[str, Any] | Finding,
    source_tool: str,
    *,
    strict_internal: bool = False,
) -> Finding:
    """Normalize a Finding across the internal-contract vs external-input boundary.

    - strict_internal=True: fail fast with SchemaContractError on internal bugs
      (missing/blank rule, non-canonical severity, non-dict evidence, host-path leak).
    - strict_internal=False: coerce dirty external input without crashing and
      record all coercions in evidence["_input_warnings"].
    """
    warnings: list[str] = []

    if isinstance(raw, Finding):
        data: dict[str, Any] = raw.model_dump()
    elif isinstance(raw, dict):
        data = dict(raw)
    else:
        if strict_internal:
            raise SchemaContractError(
                f"{source_tool}: finding must be dict or Finding, got {type(raw).__name__}"
            )
        data = {"evidence": {"raw": raw}}
        warnings.append(f"finding_coerced_from_{type(raw).__name__}")

    if strict_internal:
        rule = data.get("rule")
        if not isinstance(rule, str) or not rule.strip():
            raise SchemaContractError(f"{source_tool}: missing or blank 'rule'")
        severity = data.get("severity")
        if not isinstance(severity, str) or severity not in CANONICAL_SEVERITIES:
            raise SchemaContractError(
                f"{source_tool}: invalid severity {severity!r}; expected one of {sorted(CANONICAL_SEVERITIES)}"
            )
        evidence = data.get("evidence")
        if not isinstance(evidence, dict):
            raise SchemaContractError(
                f"{source_tool}: 'evidence' must be a dict, got {type(evidence).__name__}"
            )
        if "message" in data and not isinstance(data["message"], str):
            raise SchemaContractError(
                f"{source_tool}: 'message' must be a str, got {type(data['message']).__name__}"
            )
        leak = _find_host_path_leak(data)
        if leak is not None:
            raise SchemaContractError(f"{source_tool}: host path leaked in {leak}")
        try:
            return Finding(**data)
        except ValidationError as exc:
            raise SchemaContractError(f"{source_tool}: invalid Finding: {exc}") from exc

    # External dirty-input mode: normalize without crashing, record coercions.
    raw_rule = data.get("rule")
    if isinstance(raw_rule, str) and raw_rule.strip():
        rule = raw_rule.strip()
    else:
        rule = ""
        for fallback_key in ("rule_id", "id", "check_id"):
            cand = data.get(fallback_key)
            if cand is not None and str(cand).strip():
                rule = str(cand).strip()
                warnings.append(f"rule_from_{fallback_key}")
                break
        if not rule:
            rule = "unnamed_rule"
            warnings.append("rule_defaulted_unnamed_rule")

    raw_sev = data.get("severity")
    if isinstance(raw_sev, str) and raw_sev in CANONICAL_SEVERITIES:
        severity = raw_sev
    else:
        sev_key = str(raw_sev).strip().lower() if raw_sev is not None else ""
        mapped = _SEVERITY_MAP.get(sev_key)
        if mapped is not None:
            severity = mapped
            warnings.append(f"severity_mapped:{raw_sev}->{severity}")
        else:
            severity = "info"
            warnings.append(f"severity_defaulted:{raw_sev}->info")

    raw_msg = data.get("message")
    if isinstance(raw_msg, str):
        message = raw_msg
    elif raw_msg is None:
        fallback_msg = data.get("detail") or data.get("description") or ""
        message = fallback_msg if isinstance(fallback_msg, str) else str(fallback_msg)
    else:
        message = str(raw_msg)
        warnings.append(f"message_coerced_from_{type(raw_msg).__name__}")

    raw_ev = data.get("evidence")
    if isinstance(raw_ev, dict):
        evidence = dict(raw_ev)
    elif raw_ev is None:
        evidence = {}
        if "evidence" in data:
            warnings.append("evidence_coerced_from_NoneType")
    else:
        evidence = {"raw": raw_ev}
        warnings.append(f"evidence_coerced_from_{type(raw_ev).__name__}")

    extras = {k: v for k, v in data.items() if k not in {"rule", "severity", "message", "evidence"}}

    if "mitre" in extras:
        norm_mitre = _normalize_mitre(extras["mitre"], warnings)
        if norm_mitre is None:
            extras.pop("mitre", None)
        else:
            extras["mitre"] = norm_mitre

    if "mitre" in evidence:
        norm_ev_mitre = _normalize_mitre(evidence["mitre"], warnings)
        if norm_ev_mitre is None:
            evidence.pop("mitre", None)
        else:
            evidence["mitre"] = norm_ev_mitre

    stripped_flag = [False]
    rule = _sanitize_host_paths(rule, stripped_flag)
    message = _sanitize_host_paths(message, stripped_flag)
    evidence = _sanitize_host_paths(evidence, stripped_flag)
    extras = _sanitize_host_paths(extras, stripped_flag)
    if stripped_flag[0]:
        warnings.append("host_path_stripped")

    if warnings:
        existing = evidence.get("_input_warnings")
        merged: list[str] = list(existing) if isinstance(existing, list) else []
        for w in warnings:
            if w not in merged:
                merged.append(w)
        evidence["_input_warnings"] = merged

    return Finding(rule=rule, severity=severity, message=message, evidence=evidence, **extras)


def _normalize_iso_utc(value: Any) -> str:
    if isinstance(value, str) and value.strip():
        raw = value.strip()
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            dt = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
    elif isinstance(value, (int, float)) and value > 0:
        try:
            return datetime.fromtimestamp(float(value), tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OSError, OverflowError, ValueError):
            pass
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_verdict_envelope(env: dict[str, Any]) -> dict[str, Any]:
    """Enforce the exact 4-key verdict envelope (`route`, `findings`, `verdict`, `execution`)
    with ISO-8601 UTC `execution.timestamp_utc` and basename `route.target`."""
    if not isinstance(env, dict):
        raise SchemaContractError(f"verdict envelope must be a dict, got {type(env).__name__}")

    raw_route = env.get("route")
    route: dict[str, Any] = dict(raw_route) if isinstance(raw_route, dict) else {}
    for key in ("route_family", "target_kind", "classification"):
        if key in env and key not in route:
            route[key] = env[key]
    raw_target = route.get("target") or env.get("artifact_name") or env.get("target") or ""
    route["target"] = strip_host_path(str(raw_target))
    route = _sanitize_host_paths(route, [False])

    source_tool = str(route.get("domain") or route.get("route_family") or "envelope")
    raw_findings = env.get("findings")
    if isinstance(raw_findings, dict) and isinstance(raw_findings.get("items"), list):
        items = raw_findings["items"]
    elif isinstance(raw_findings, (list, tuple)):
        items = list(raw_findings)
    else:
        items = []
    findings = [
        normalize_finding(item, source_tool, strict_internal=False).model_dump()
        for item in items
    ]

    raw_verdict = env.get("verdict")
    verdict: dict[str, Any] = _sanitize_host_paths(dict(raw_verdict), [False]) if isinstance(raw_verdict, dict) else {}

    raw_exec = env.get("execution")
    execution: dict[str, Any] = _sanitize_host_paths(dict(raw_exec), [False]) if isinstance(raw_exec, dict) else {}
    execution["timestamp_utc"] = _normalize_iso_utc(
        execution.get("timestamp_utc") or env.get("timestamp_utc")
    )

    return {
        "route": route,
        "findings": findings,
        "verdict": verdict,
        "execution": execution,
    }


_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def hash_file_sha256(path: str | Path) -> str | None:
    """Compute lowercase SHA-256 hex digest of a file using stdlib `hashlib.file_digest`."""
    p = Path(path)
    if not p.is_file():
        return None
    try:
        with p.open("rb") as fh:
            return hashlib.file_digest(fh, "sha256").hexdigest()
    except OSError:
        return None


def extract_sha256(envelope: Mapping[str, Any], artifact_path: str | Path | None = None) -> str | None:
    """Extract a canonical 64-hex SHA-256 digest from an envelope/report or fall back to hashing `artifact_path`."""
    for key in ("sha256", "artifact_sha256", "hash"):
        val = envelope.get(key)
        if isinstance(val, str):
            s = val.strip()
            if len(s) == 64 and _SHA256_HEX_RE.fullmatch(s):
                return s.lower()
    for subkey in ("artifact", "execution", "route"):
        sub = envelope.get(subkey)
        if isinstance(sub, Mapping):
            val = sub.get("sha256")
            if isinstance(val, str):
                s = val.strip()
                if len(s) == 64 and _SHA256_HEX_RE.fullmatch(s):
                    return s.lower()
    raw_findings = envelope.get("findings")
    items = raw_findings.get("items") if isinstance(raw_findings, Mapping) else raw_findings
    for raw in items or ():
        if not isinstance(raw, Mapping):
            continue
        ev = raw.get("evidence")
        if isinstance(ev, Mapping):
            for k in ("sha256", "file_sha256"):
                val = ev.get(k)
                if isinstance(val, str):
                    s = val.strip()
                    if len(s) == 64 and _SHA256_HEX_RE.fullmatch(s):
                        return s.lower()
    if artifact_path is not None:
        return hash_file_sha256(artifact_path)
    return None


def has_embedded_pe(data: bytes, *, max_scan: int | None = None) -> bool:
    """Return True if `data` contains a valid MZ + e_lfanew + PE\\x00\\x00 header."""
    pos = 0
    end = len(data)
    scan_end = end if max_scan is None else min(end, max_scan)
    while pos < scan_end:
        idx = data.find(b"MZ", pos, scan_end)
        if idx < 0 or idx + 64 > end:
            return False
        pe_off = struct.unpack_from("<I", data, idx + 60)[0]
        if (
            64 <= pe_off <= 4096
            and idx + pe_off + 4 <= end
            and data[idx + pe_off : idx + pe_off + 4] == b"PE\x00\x00"
        ):
            return True
        pos = idx + 2
    return False


def dedup_findings(items: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate finding dicts preserving order by `(rule, severity, message)`."""
    seen: set[tuple[str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        key = (
            str(item.get("rule") or ""),
            str(item.get("severity") or ""),
            str(item.get("message") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(dict(item))
    return out


def dicts_to_findings(raw_findings: Sequence[Mapping[str, Any]], source_tool: str = "analyzer") -> list[Finding]:
    """Convert raw analyzer finding dicts into validated canonical `Finding` models."""
    out: list[Finding] = []
    for item in raw_findings:
        if isinstance(item, Finding):
            out.append(item)
        elif isinstance(item, Mapping):
            out.append(normalize_finding(item, source_tool, strict_internal=False))
    return out
