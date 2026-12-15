"""yara_rule_synthesizer.py -- deterministic YARA rule synthesizer from tool-graph envelopes.

Synthesizes reproducible, YARA-X-validated YARA rules directly from a
`tool-graph` scan envelope (`synthesize_yara_rule`) using zero hand-tuned
weights: exact magic-byte guards per detected domain, deduplicated printable
non-PII indicator literals from high/medium findings, and optional live
`yara_x.compile()` syntax verification.

CLI:
    python yara_rule_synthesizer.py <envelope.json> [--rule-name NAME] [--out rule.yar]
"""
import argparse
import hashlib
import importlib
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "rewb.yara_synth.v1"
MAX_STRINGS = 32
_MIN_TOKEN_LEN = 4
_MAX_TOKEN_LEN = 128

_MITRE_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
_PII_OR_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\Users\\|/Users/|/home/|\\AppData\\|@[^\s@]+\.[^\s@]+|\*\*\*\(len=)",
    re.IGNORECASE,
)
_INDICATOR_KEYS = (
    "sample",
    "apis",
    "high_apis",
    "medium_apis",
    "symbols",
    "markers",
    "calls",
    "sections",
    "iocs",
    "signatures",
    "strings",
    "urls",
    "hits",
    "triggers",
)
_YARA_KEYWORDS = frozenset({
    "all", "and", "any", "ascii", "at", "base64", "base64wide", "condition",
    "contains", "endswith", "entrypoint", "false", "filesize", "for",
    "fullword", "global", "icontains", "iendswith", "iequals", "import",
    "in", "include", "int8", "int16", "int32", "int8be", "int16be",
    "int32be", "istartswith", "matches", "meta", "nocase", "none", "not",
    "of", "or", "private", "rule", "startswith", "strings", "them", "true",
    "uint8", "uint16", "uint32", "uint8be", "uint16be", "uint32be", "wide",
    "xor",
})
_MAGIC_GUARDS: dict[str, str] = {
    "pe": "uint16(0) == 0x5A4D",
    "elf": "uint32(0) == 0x464C457F",
    "pdf": "uint32(0) == 0x46445025",
    "macho": (
        "(uint32(0) == 0xFEEDFACE or uint32(0) == 0xFEEDFACF "
        "or uint32(0) == 0xCEFAEDFE or uint32(0) == 0xCFFAEDFE)"
    ),
    "zip": "uint32(0) == 0x04034B50",
    "apk": "uint32(0) == 0x04034B50",
    "xapk": "uint32(0) == 0x04034B50",
    "ooxml": "uint32(0) == 0x04034B50",
    "jar": "uint32(0) == 0x04034B50",
    "wasm": "uint32(0) == 0x6D736100",
    "sqlite": "uint32(0) == 0x694C5153",
    "memdump": "uint32(0) == 0x504D444D",
    "lnk": "uint32(0) == 0x0000004C",
}


def _escape_yara_str(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _sanitize_rule_name(raw: str | None, *, domain: str, fallback_seed: str) -> str:
    candidate = (raw or "").strip()
    if not candidate:
        dom_part = re.sub(r"[^A-Za-z0-9]+", "_", domain.lower()).strip("_") or "artifact"
        candidate = f"tool_graph_{dom_part}_{fallback_seed[:12]}"
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", candidate).strip("_")
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"tg_{cleaned}"
    cleaned = cleaned[:128]
    if cleaned.lower() in _YARA_KEYWORDS:
        cleaned = f"tg_{cleaned}"
    return cleaned


def _extract_sha256(envelope: dict[str, Any]) -> str:
    for container in (
        envelope,
        envelope.get("artifact") if isinstance(envelope.get("artifact"), dict) else {},
        envelope.get("execution") if isinstance(envelope.get("execution"), dict) else {},
        envelope.get("route") if isinstance(envelope.get("route"), dict) else {},
    ):
        val = container.get("sha256")
        if isinstance(val, str) and re.fullmatch(r"[0-9a-fA-F]{64}", val.strip()):
            return val.strip().lower()
    return ""


def _extract_domain(envelope: dict[str, Any]) -> str:
    route = envelope.get("route")
    if isinstance(route, dict) and isinstance(route.get("domain"), str):
        return route["domain"].strip().lower()
    dom = envelope.get("domain")
    if isinstance(dom, str) and dom.strip():
        return dom.strip().lower()
    return "artifact"


def _magic_guard_for_domain(domain: str) -> str | None:
    if domain in _MAGIC_GUARDS:
        return _MAGIC_GUARDS[domain]
    if ":" in domain:
        base = domain.split(":", 1)[0]
        if base in _MAGIC_GUARDS:
            return _MAGIC_GUARDS[base]
    return None


def _is_safe_literal(text: str) -> bool:
    if not (_MIN_TOKEN_LEN <= len(text) <= _MAX_TOKEN_LEN):
        return False
    if not all(0x20 <= ord(ch) <= 0x7E for ch in text):
        return False
    return not _PII_OR_PATH_RE.search(text)


def _collect_strings_from_obj(obj: Any, out: set[str]) -> None:
    if isinstance(obj, str):
        cleaned = obj.strip()
        if _is_safe_literal(cleaned):
            out.add(cleaned)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, str):
                cleaned = item.strip()
                if _is_safe_literal(cleaned):
                    out.add(cleaned)
            elif isinstance(item, dict):
                for key in ("sample", "api", "arg", "string", "value", "indicator"):
                    val = item.get(key)
                    if isinstance(val, str) and _is_safe_literal(val.strip()):
                        out.add(val.strip())


def _extract_mitre_and_strings(findings: list[Any]) -> tuple[list[str], list[str]]:
    mitre: set[str] = set()
    tokens: set[str] = set()

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        blob = json.dumps(finding, ensure_ascii=True, sort_keys=True)
        for m in _MITRE_RE.findall(blob):
            mitre.add(m)

        sev = str(finding.get("severity") or "").strip().lower()
        if sev not in ("high", "medium"):
            continue

        title = finding.get("title")
        if isinstance(title, str) and _is_safe_literal(title.strip()):
            tokens.add(title.strip())

        evidence = finding.get("evidence")
        if isinstance(evidence, dict):
            for key in _INDICATOR_KEYS:
                if key in evidence:
                    _collect_strings_from_obj(evidence[key], tokens)

    return sorted(mitre), sorted(tokens)[:MAX_STRINGS]


def _validate_with_yarax(source: str) -> tuple[bool, str | None]:
    try:
        yarax = importlib.import_module("yara_x")
    except ImportError:
        return False, "yara_x not installed"
    try:
        yarax.compile(source)
        return True, None
    except Exception as exc:  # noqa: BLE001 -- return exact compiler error to caller
        return False, str(exc)


def synthesize_yara_rule(
    envelope: dict[str, Any],
    *,
    rule_name: str | None = None,
    validate_yarax: bool = True,
) -> dict[str, Any]:
    """Synthesize a deterministic, YARA-X-validated YARA rule from a scan envelope."""
    if not isinstance(envelope, dict):
        raise TypeError("envelope must be a dict")

    verdict_obj = envelope.get("verdict")
    decision = (
        str(verdict_obj.get("decision") or "unknown").strip().lower()
        if isinstance(verdict_obj, dict)
        else str(envelope.get("decision") or "unknown").strip().lower()
    )
    domain = _extract_domain(envelope)
    sha256 = _extract_sha256(envelope)
    findings = envelope.get("findings")
    findings_list = findings if isinstance(findings, list) else []

    mitre_list, string_literals = _extract_mitre_and_strings(findings_list)
    seed_src = sha256 or hashlib.sha256(
        json.dumps({"domain": domain, "verdict": decision, "strings": string_literals}, sort_keys=True).encode("utf-8")
    ).hexdigest()
    rule_id = _sanitize_rule_name(rule_name, domain=domain, fallback_seed=seed_src)

    magic_guard = _magic_guard_for_domain(domain)
    if magic_guard and string_literals:
        condition = f"{magic_guard} and all of ($s*)"
    elif magic_guard:
        condition = f"{magic_guard} and filesize > 0"
    elif string_literals:
        condition = "all of ($s*)"
    else:
        condition = "filesize > 0"

    lines: list[str] = [
        f"rule {rule_id} {{",
        "    meta:",
        f'        sha256 = "{_escape_yara_str(sha256)}"',
        f'        verdict = "{_escape_yara_str(decision)}"',
        f'        mitre_attack = "{_escape_yara_str(", ".join(mitre_list))}"',
        f"        rule_count = {len(findings_list)}",
        '        generator = "tool-graph"',
    ]
    if string_literals:
        lines.append("    strings:")
        for idx, lit in enumerate(string_literals):
            lines.append(f'        $s{idx} = "{_escape_yara_str(lit)}" ascii')
    lines.extend([
        "    condition:",
        f"        {condition}",
        "}",
        "",
    ])
    source = "\n".join(lines)

    compiled_ok = False
    compile_error: str | None = None
    if validate_yarax:
        compiled_ok, compile_error = _validate_with_yarax(source)

    return {
        "schema_version": SCHEMA_VERSION,
        "rule_name": rule_id,
        "domain": domain,
        "verdict": decision,
        "sha256": sha256,
        "mitre_attack": mitre_list,
        "rule_count": len(findings_list),
        "string_count": len(string_literals),
        "strings": string_literals,
        "condition": condition,
        "yara_source": source,
        "compiled_ok": compiled_ok,
        "compile_error": compile_error,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Synthesize a deterministic YARA rule from a tool-graph scan envelope."
    )
    parser.add_argument("envelope", type=Path, help="Path to JSON scan envelope")
    parser.add_argument("--rule-name", default=None, help="Optional custom YARA rule identifier")
    parser.add_argument("--out", type=Path, default=None, help="Optional output .yar file path")
    parser.add_argument(
        "--no-validate",
        action="store_true",
        help="Skip yara_x.compile() validation",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    payload = json.loads(args.envelope.read_text(encoding="utf-8"))
    result = synthesize_yara_rule(
        payload,
        rule_name=args.rule_name,
        validate_yarax=not args.no_validate,
    )
    if args.out is not None:
        args.out.write_text(result["yara_source"], encoding="utf-8")
    else:
        sys.stdout.write(result["yara_source"])
    return 0 if (args.no_validate or result["compiled_ok"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
