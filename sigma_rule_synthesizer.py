"""sigma_rule_synthesizer.py -- Zero-dependency deterministic SigmaHQ v2.0 YAML rule synthesizer.

Converts any `tool-graph` scan envelope (`execution`/`findings`/`route`/`verdict`)
into a valid, deterministic SigmaHQ v2.0 YAML detection rule with:
  * Deterministic UUIDv5 `id`
  * Exact policy `level` mapping (`block`->`high`, `warn`->`medium`, `allow`->`informational`)
  * Exact domain-to-`logsource` mapping (`pe`->`windows`, `elf`->`linux`, `macho`->`macos`, else `file_event`)
  * MITRE ATT&CK `attack.t1xxx` tags extracted from findings
  * Safe non-PII `selection_hash` (`Hashes|contains`) and optional `selection_indicators`
  * Pure Python stdlib YAML 1.2 emitter (100% verifiable with `yaml.safe_load`)

CLI:
    python sigma_rule_synthesizer.py envelope.json [--out rule.yml]
"""
import argparse
import hashlib
import json
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "rewb.sigma_synth.v1"

_SIGMA_UUID_NS = uuid.UUID("6f7a9d3e-1b4c-5e8a-9c2d-7e6f5a4b3c2d")
_MITRE_RE = re.compile(r"\b(T1[0-9]{3}(?:\.[0-9]{3})?)\b", re.IGNORECASE)
_SHA256_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")
_LOCAL_PATH_RE = re.compile(r"(?:^[A-Za-z]:[\\/]|\\Users\\|/home/|/Users/)")

_LEVEL_MAP: dict[str, str] = {
    "block": "high",
    "warn": "medium",
    "allow": "informational",
    "inconclusive": "low",
}

_WINDOWS_DOMAINS = frozenset({"pe", "pe:carved", "pe:payload", "msi", "lnk", "evtx"})
_LINUX_DOMAINS = frozenset({"elf", "unix_archive"})
_MACOS_DOMAINS = frozenset({"macho", "targz"})


def _yaml_scalar(value: str) -> str:
    """Safely encode a string as a YAML 1.2 double-quoted scalar via stdlib json."""
    return json.dumps(str(value), ensure_ascii=False)


def _extract_domain(envelope: dict[str, Any]) -> str:
    route = envelope.get("route") if isinstance(envelope.get("route"), dict) else {}
    artifact = envelope.get("artifact") if isinstance(envelope.get("artifact"), dict) else {}
    raw = str(route.get("domain") or artifact.get("domain") or "artifact").strip().lower()
    return raw or "artifact"


def _logsource_for_domain(domain: str) -> dict[str, str]:
    base = domain.split(":", 1)[0]
    if domain in _WINDOWS_DOMAINS or base in _WINDOWS_DOMAINS:
        return {"category": "process_creation", "product": "windows"}
    if domain in _LINUX_DOMAINS or base in _LINUX_DOMAINS:
        return {"category": "process_creation", "product": "linux"}
    if domain in _MACOS_DOMAINS or base in _MACOS_DOMAINS:
        return {"category": "process_creation", "product": "macos"}
    return {"category": "file_event"}


def _extract_sha256(envelope: dict[str, Any]) -> str:
    artifact = envelope.get("artifact") if isinstance(envelope.get("artifact"), dict) else {}
    cand = str(artifact.get("sha256") or "").strip()
    if len(cand) == 64 and _SHA256_RE.fullmatch(cand):
        return cand.lower()

    for section_key in ("execution", "findings", "verdict"):
        section = envelope.get(section_key)
        if section is None:
            continue
        blob = json.dumps(section, sort_keys=True, ensure_ascii=False)
        m = _SHA256_RE.search(blob)
        if m:
            return m.group(1).lower()

    canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _extract_mitre_tags(findings: list[dict[str, Any]]) -> list[str]:
    tags: set[str] = set()
    for item in findings:
        if not isinstance(item, dict):
            continue
        text = " ".join(
            [
                str(item.get("rule") or ""),
                str(item.get("message") or ""),
                json.dumps(item.get("evidence") or {}, sort_keys=True, ensure_ascii=False),
            ]
        )
        for m in _MITRE_RE.finditer(text):
            tags.add(f"attack.{m.group(1).lower()}")
    return sorted(tags)


def _is_safe_indicator(tok: str) -> bool:
    clean = tok.strip()
    if len(clean) < 3 or len(clean) > 120:
        return False
    if "\n" in clean or "\r" in clean or "\x00" in clean:
        return False
    return _LOCAL_PATH_RE.search(clean) is None


def _extract_indicators(findings: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Extract non-PII behavioral tokens (imphash, command-line/API tokens) for Sigma detection."""
    cmdline_tokens: set[str] = set()
    imphashes: set[str] = set()

    for item in findings:
        if not isinstance(item, dict):
            continue
        ev = item.get("evidence")
        if not isinstance(ev, dict):
            continue
        ih = ev.get("imphash")
        if isinstance(ih, str) and re.fullmatch(r"[0-9a-fA-F]{32}", ih.strip()):
            imphashes.add(f"IMPHASH={ih.strip().lower()}")
        for key in ("lolbins", "suspicious_args", "apis", "sample"):
            vals = ev.get(key)
            if isinstance(vals, list):
                for v in vals[:8]:
                    if isinstance(v, str) and _is_safe_indicator(v):
                        cmdline_tokens.add(v.strip())

    out: dict[str, list[str]] = {}
    if imphashes:
        out["Hashes|contains"] = sorted(imphashes)[:8]
    if cmdline_tokens:
        out["CommandLine|contains"] = sorted(cmdline_tokens)[:12]
    return out


def _render_yaml(rule_obj: dict[str, Any]) -> str:
    lines: list[str] = [
        f"title: {_yaml_scalar(rule_obj['title'])}",
        f"id: {_yaml_scalar(rule_obj['id'])}",
        f"status: {rule_obj['status']}",
        f"description: {_yaml_scalar(rule_obj['description'])}",
        f"author: {_yaml_scalar(rule_obj['author'])}",
        f"date: {_yaml_scalar(rule_obj['date'])}",
    ]
    tags: list[str] = rule_obj["tags"]
    if tags:
        lines.append("tags:")
        for tag in tags:
            lines.append(f"  - {tag}")
    lines.append("logsource:")
    for k, v in rule_obj["logsource"].items():
        lines.append(f"  {k}: {v}")
    lines.append("detection:")
    for sel_name, sel_val in rule_obj["detection"].items():
        if sel_name == "condition":
            lines.append(f"  condition: {sel_val}")
            continue
        lines.append(f"  {sel_name}:")
        for field_name, field_vals in sel_val.items():
            lines.append(f"    {field_name}:")
            for fv in field_vals:
                lines.append(f"      - {_yaml_scalar(fv)}")
    lines.append(f"level: {rule_obj['level']}")
    return "\n".join(lines) + "\n"


def synthesize_sigma_rule(
    envelope: dict[str, Any],
    *,
    title: str | None = None,
    author: str = "tool-graph",
    date: str | None = None,
) -> dict[str, Any]:
    """Synthesize a deterministic SigmaHQ v2.0 YAML rule from a tool-graph scan envelope."""
    if not isinstance(envelope, dict):
        raise ValueError("envelope must be a dictionary")

    verdict = envelope.get("verdict") if isinstance(envelope.get("verdict"), dict) else {}
    decision = str(verdict.get("decision") or "inconclusive").strip().lower()
    level = _LEVEL_MAP.get(decision, "low")

    raw_findings = envelope.get("findings")
    findings = [f for f in raw_findings if isinstance(f, dict)] if isinstance(raw_findings, list) else []
    rule_names = sorted({str(f.get("rule") or "") for f in findings if f.get("rule")})
    domain = _extract_domain(envelope)
    logsource = _logsource_for_domain(domain)
    sha256 = _extract_sha256(envelope)
    tags = _extract_mitre_tags(findings)
    indicators = _extract_indicators(findings)

    id_seed = "|".join([domain, sha256, ",".join(rule_names), ",".join(tags)])
    rule_id = str(uuid.uuid5(_SIGMA_UUID_NS, id_seed))
    eff_title = title.strip() if isinstance(title, str) and title.strip() else (
        f"Tool-Graph {domain.upper()} Triage Detection ({sha256[:12]})"
    )
    eff_date = (
        date.strip()
        if isinstance(date, str) and date.strip()
        else datetime.now(UTC).strftime("%Y/%m/%d")
    )
    if rule_names:
        desc = f"Deterministic Sigma v2.0 rule synthesized from tool-graph ({decision}): {', '.join(rule_names[:6])}"
    else:
        desc = f"Deterministic Sigma v2.0 hash tracking rule synthesized from tool-graph ({decision})"

    detection: dict[str, Any] = {
        "selection_hash": {"Hashes|contains": [f"SHA256={sha256}"]},
    }
    if indicators:
        detection["selection_indicators"] = indicators
        detection["condition"] = "selection_hash or selection_indicators"
    else:
        detection["condition"] = "selection_hash"

    rule_obj = {
        "title": eff_title,
        "id": rule_id,
        "status": "experimental",
        "description": desc,
        "author": str(author or "tool-graph"),
        "date": eff_date,
        "tags": tags,
        "logsource": logsource,
        "detection": detection,
        "level": level,
    }
    yaml_text = _render_yaml(rule_obj)

    return {
        "schema": SCHEMA_VERSION,
        "id": rule_id,
        "yaml": yaml_text,
        "level": level,
        "tags": tags,
        "sha256": sha256,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Synthesize SigmaHQ v2.0 YAML rule from a tool-graph envelope JSON.")
    parser.add_argument("envelope", type=Path, help="Path to tool-graph scan envelope JSON file")
    parser.add_argument("--title", default=None, help="Optional Sigma rule title override")
    parser.add_argument("--author", default="tool-graph", help="Sigma rule author")
    parser.add_argument("--date", default=None, help="Sigma rule date (YYYY/MM/DD)")
    parser.add_argument("--out", type=Path, default=None, help="Write synthesized YAML to file")
    args = parser.parse_args(argv)

    data = json.loads(args.envelope.read_text(encoding="utf-8"))
    result = synthesize_sigma_rule(data, title=args.title, author=args.author, date=args.date)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(result["yaml"], encoding="utf-8")
    else:
        print(result["yaml"], end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
