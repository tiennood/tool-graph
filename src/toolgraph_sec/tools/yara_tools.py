"""yara_tools.py -- rule-driven signatures, compiled once, matched anywhere.

The string tables in consumers.py (injection APIs, anti-debug names, packer
markers) are signature data living in Python. YARA is the format that data
belongs in: the rule is readable, the meta block carries severity, and adding a
detection means adding a file to rules/yara/ instead of editing code.

Two constraints drive the implementation:
  * compilation is the expensive part (hundreds of ms for a rules directory),
    so the compiled blob is cached under a fingerprint of
    (relative path, size, mtime_ns) and reloaded in ~2ms;
  * a 143MB APK must not be slurped into RAM, so past [yara].max_scan_mb only
    the head and tail are scanned and the document says partial=true.
"""
import hashlib
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any

import config
from models import Finding, SignaturesDoc
from typed_graph import REG, Domain

from ..core._paths import TOOLGRAPH_ROOT

try:
    import yara
except ImportError:  # pragma: no cover - capability gate, not an error path
    yara = None

SETTINGS = config.settings().yara
RULES_DIR = TOOLGRAPH_ROOT / SETTINGS.rules_dir
CACHE_DIR = Path(tempfile.gettempdir()) / "rg_cache"
SUFFIXES = (".yar", ".yara")
SEVERITIES = {"info", "low", "medium", "high"}


def _rule_files() -> list[Path]:
    if not RULES_DIR.is_dir():
        return []
    return sorted(p for p in RULES_DIR.rglob("*") if p.suffix in SUFFIXES and p.is_file())


def _fingerprint(files: list[Path]) -> str:
    """Content identity of the rules directory, named so the cache is keyed by
    it. mtime_ns is included so an edit that keeps the size still invalidates."""
    digest = hashlib.sha256()
    for path in files:
        stat = path.stat()
        digest.update(f"{path.relative_to(RULES_DIR)}|{stat.st_size}|{stat.st_mtime_ns}\n".encode())
    return digest.hexdigest()[:16]


@lru_cache(maxsize=4)
def _load(fingerprint: str, files: tuple[str, ...]):
    cached = CACHE_DIR / f"yara_{fingerprint}.bin"
    if cached.is_file():
        try:
            return yara.load(str(cached))
        except yara.Error:
            pass  # version or layout change: recompile rather than fail
    compiled = yara.compile(filepaths={
        str(Path(path).relative_to(RULES_DIR)): path for path in files
    })
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        compiled.save(str(cached))
    except (yara.Error, OSError):
        pass  # a cache that cannot be written is a slow run, not a failed one
    return compiled


def _compiled():
    files = _rule_files()
    if not files:
        raise RuntimeError(f"yara: no rules in {RULES_DIR}")
    return _load(_fingerprint(files), tuple(str(p) for p in files))


def _samples(match: Any) -> list[dict]:
    """Up to [yara].max_samples offsets, so a finding points at evidence."""
    out: list[dict] = []
    for string_match in match.strings:
        identifier = getattr(string_match, "identifier", "?")
        for instance in getattr(string_match, "instances", []) or []:
            data = getattr(instance, "matched_data", b"") or b""
            out.append({
                "offset": hex(getattr(instance, "offset", 0)),
                "identifier": identifier,
                "data": data[:32].decode("latin-1"),
            })
            if len(out) >= SETTINGS.max_samples:
                return out
    return out


def _scan(path: Path) -> tuple[list[Finding], int, bool]:
    rules = _compiled()
    cap = int(SETTINGS.max_scan_mb * 1024 * 1024)
    size = path.stat().st_size
    partial = size > cap
    if partial:
        half = cap // 2
        with path.open("rb") as handle:
            head = handle.read(half)
            handle.seek(-half, 2)
            tail = handle.read(half)
        payload = head + tail
        matches = rules.match(data=payload, timeout=SETTINGS.timeout_s)
        scanned = len(payload)
    else:
        matches = rules.match(filepath=str(path), timeout=SETTINGS.timeout_s)
        scanned = size

    findings: list[Finding] = []
    for match in matches:
        meta = match.meta or {}
        severity = meta.get("severity", SETTINGS.default_severity)
        findings.append(Finding(
            rule=f"yara.{match.rule}",
            severity=severity if severity in SEVERITIES else SETTINGS.default_severity,
            message=meta.get("description") or f"YARA rule {match.rule} matched",
            evidence={
                "namespace": match.namespace,
                "tags": list(match.tags),
                "category": meta.get("category", ""),
                "samples": _samples(match),
            },
        ))
    return findings, scanned, partial


if yara is not None and _rule_files():
    import tools_re  # noqa: E402 -- ArtifactPath lives here (prevents TextDoc from matching file-path ports)

    @REG.tool
    def yara_scan(
        f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
    ) -> Annotated[SignaturesDoc, Domain("sig:findings")]:
        """Signature scan of any file. Rules live in rules/yara/*.yar."""
        findings, size, partial = _scan(Path(f))
        # SignaturesDoc, not FindingsDoc: a scan may describe bytes but cannot
        # ground a verdict, and the type keeps it out of that plan entirely.
        return SignaturesDoc(
            findings=findings, scanned_bytes=size, partial=partial,
            authority="signature",
        )

    tools_re.TOOL_COST["yara_scan"] = SETTINGS.cost
    tools_re.TOOL_P90["yara_scan"] = None


if __name__ == "__main__":
    import json
    import sys

    files = _rule_files()
    print(json.dumps({
        "yara": yara.__version__ if yara else None,
        "rules": [p.name for p in files],
        "fingerprint": _fingerprint(files) if files else None,
        "registered": "yara_scan" in REG.nodes,
    }, indent=2))
    if len(sys.argv) > 1:
        for finding in REG.nodes["yara_scan"].fn(sys.argv[1]).findings:
            print(finding.rule, finding.severity, finding.message)
