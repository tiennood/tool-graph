"""magika_content_verifier.py -- in-process singleton Magika neural content verifier.

Cross-checks Google Magika's deep-learning content classification (`label`,
`group`, `extensions`) against declared file extension and raw header magic
bytes to detect executable masquerading (`content.magika.executable_masquerade`)
and non-generic extension mismatches (`content.magika.extension_mismatch`) in
~6-21 ms warm with zero hand-tuned weights and basename-only evidence (0 PII).

CLI:
    python magika_content_verifier.py <path>
    python magika_content_verifier.py --self-check
"""
import argparse
import importlib
import json
import sys
import threading
from pathlib import Path
from typing import Any

from models import Finding, FindingsDoc

SCHEMA_VERSION = "rewb.magika_verify.v1"

_EXEC_LABELS = frozenset({"pebin", "elf", "macho", "apk", "dex", "msi", "coff"})
_DOC_IMAGE_TEXT_EXTS = frozenset({
    "pdf", "txt", "md", "csv", "tsv", "json", "xml", "yaml", "yml",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf",
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "svg", "ico",
    "mp3", "mp4", "wav",
})
_GENERIC_LABELS = frozenset({
    "", "unknown", "empty", "txt", "text", "octet-stream", "randombytes", "undefined",
})
# Legitimate container/format subtype extensions where Magika may emit the parent label.
_COMPATIBLE_EXTS: dict[str, frozenset[str]] = {
    "zip": frozenset({"zip", "apk", "xapk", "jar", "war", "ear", "docx", "xlsx", "pptx", "odt", "ods", "whl", "ipa"}),
    "json": frozenset({"json", "jsonl", "ndjson", "sarif", "stix", "ipynb", "geojson"}),
    "jsonl": frozenset({"jsonl", "ndjson", "json"}),
    "xml": frozenset({"xml", "svg", "plist", "csproj", "xaml", "xhtml", "rss", "atom"}),
    "pebin": frozenset({"exe", "dll", "sys", "ocx", "scr", "drv", "cpl", "efi", "pyd"}),
    "elf": frozenset({"elf", "so", "o", "out", "bin", "ko"}),
    "macho": frozenset({"macho", "dylib", "bundle", "o", "bin"}),
    "oledoc": frozenset({"doc", "xls", "ppt", "msi", "msp", "mst", "msg", "pub"}),
}
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)

_MAGIKA_LOCK = threading.Lock()
_MAGIKA_INSTANCE: Any = None
_MAGIKA_TRIED = False


def _ensure_magika() -> Any:
    global _MAGIKA_INSTANCE, _MAGIKA_TRIED
    if _MAGIKA_TRIED:
        return _MAGIKA_INSTANCE
    with _MAGIKA_LOCK:
        if _MAGIKA_TRIED:
            return _MAGIKA_INSTANCE
        try:
            mod = importlib.import_module("magika")
            _MAGIKA_INSTANCE = mod.Magika()
        except Exception:  # noqa: BLE001 -- graceful CI fallback if magika not installed
            _MAGIKA_INSTANCE = None
        _MAGIKA_TRIED = True
    return _MAGIKA_INSTANCE


def prewarm() -> bool:
    """Initialize process-wide Magika singleton once."""
    return _ensure_magika() is not None


def _detect_magic_kind(path: Path) -> str:
    try:
        with path.open("rb") as handle:
            head = handle.read(16)
    except OSError:
        return "unreadable"
    if len(head) == 0:
        return "empty"
    if head.startswith(b"MZ"):
        return "pe"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if len(head) >= 4 and head[:4] in _MACHO_MAGICS:
        return "macho"
    if head.startswith(b"dex\n"):
        return "dex"
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole2"
    if head.startswith(b"\x00asm"):
        return "wasm"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if head.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    return "other"


def classify_content_mismatch(
    *,
    basename: str,
    ext: str,
    magic_kind: str,
    label: str,
    group: str,
    allowed_exts: set[str],
) -> list[Finding]:
    """Pure zero-weight classification of Magika neural label vs extension & magic."""
    norm_ext = ext.lower().lstrip(".")
    norm_label = label.lower().strip()
    norm_group = group.lower().strip()
    compat = set(allowed_exts) | set(_COMPATIBLE_EXTS.get(norm_label, ()))

    findings: list[Finding] = []
    if not norm_ext:
        return findings

    is_exec = norm_group == "executable" or norm_label in _EXEC_LABELS
    if is_exec and norm_ext in _DOC_IMAGE_TEXT_EXTS and norm_ext not in compat:
        findings.append(
            Finding(
                rule="content.magika.executable_masquerade",
                severity="high",
                message=(
                    f"executable content ({norm_label}, magic={magic_kind}) "
                    f"disguised with .{norm_ext} extension"
                ),
                evidence={
                    "artifact": basename,
                    "extension": norm_ext,
                    "magic_kind": magic_kind,
                    "magika_label": norm_label,
                    "magika_group": norm_group,
                    "expected_extensions": sorted(compat)[:10],
                },
            )
        )
        return findings

    if (
        norm_label not in _GENERIC_LABELS
        and compat
        and norm_ext not in compat
    ):
        findings.append(
            Finding(
                rule="content.magika.extension_mismatch",
                severity="medium",
                message=(
                    f"declared .{norm_ext} extension contradicts Magika content "
                    f"label '{norm_label}' (magic={magic_kind})"
                ),
                evidence={
                    "artifact": basename,
                    "extension": norm_ext,
                    "magic_kind": magic_kind,
                    "magika_label": norm_label,
                    "magika_group": norm_group,
                    "expected_extensions": sorted(compat)[:10],
                },
            )
        )
    return findings


def verify_content_magika(path: str | Path) -> dict[str, Any]:
    """Classify a file with in-process Magika singleton and cross-check extension + magic."""
    target = Path(str(path))
    if not target.is_file():
        raise FileNotFoundError(f"magika_content_verifier: file not found: {target.name}")

    basename = target.name
    ext = target.suffix.lower().lstrip(".")
    magic_kind = _detect_magic_kind(target)

    detector = _ensure_magika()
    if detector is None:
        fallback_findings: list[Finding] = []
        if magic_kind in ("pe", "elf", "macho", "wasm"):
            fallback_findings = classify_content_mismatch(
                basename=basename,
                ext=ext,
                magic_kind=magic_kind,
                label=magic_kind,
                group="executable",
                allowed_exts=set(_COMPATIBLE_EXTS.get(magic_kind, ())),
            )
        return {
            "schema_version": SCHEMA_VERSION,
            "available": False,
            "artifact": basename,
            "extension": ext,
            "magic_kind": magic_kind,
            "magika": None,
            "findings": [f.model_dump() for f in fallback_findings],
            "authority": "enrichment",
        }

    with _MAGIKA_LOCK:
        res = detector.identify_path(target)

    out = res.output
    label = str(getattr(out, "label", "") or "")
    group = str(getattr(out, "group", "") or "")
    mime_type = str(getattr(out, "mime_type", "") or "")
    description = str(getattr(out, "description", "") or "")
    raw_exts = getattr(out, "extensions", None) or ()
    allowed_exts = {str(e).lower().lstrip(".") for e in raw_exts if e}

    findings = classify_content_mismatch(
        basename=basename,
        ext=ext,
        magic_kind=magic_kind,
        label=label,
        group=group,
        allowed_exts=allowed_exts,
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "available": True,
        "artifact": basename,
        "extension": ext,
        "magic_kind": magic_kind,
        "magika": {
            "label": label,
            "group": group,
            "mime_type": mime_type,
            "extensions": sorted(allowed_exts),
            "description": description,
        },
        "findings": [f.model_dump() for f in findings],
        "authority": "enrichment",
    }


def verify_content_magika_doc(path: str | Path) -> FindingsDoc:
    """Return FindingsDoc (authority='enrichment') wrapper over verify_content_magika."""
    report = verify_content_magika(path)
    findings = [Finding.model_validate(item) for item in report["findings"]]
    return FindingsDoc(findings=findings, authority="enrichment")


def _synthetic_pe_bytes() -> bytes:
    """Build a minimal structurally valid PE32+ image for self-check (0 external deps)."""
    # DOS header (64B) + DOS stub (64B) + PE\0\0 + COFF (20B) + OptionalHeader64 (240B) + 1 section (40B)
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    dos[0x3C:0x40] = (0x80).to_bytes(4, "little")
    dos[0x40:0x66] = b"This program cannot be run in DOS mode"
    pe_sig = b"PE\x00\x00"
    coff = (
        (0x8664).to_bytes(2, "little")  # AMD64
        + (1).to_bytes(2, "little")     # NumberOfSections
        + (0).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
        + (0xF0).to_bytes(2, "little")  # SizeOfOptionalHeader
        + (0x0022).to_bytes(2, "little")
    )
    opt = bytearray(0xF0)
    opt[0:2] = (0x020B).to_bytes(2, "little")  # PE32+
    opt[16:20] = (0x1000).to_bytes(4, "little")
    opt[24:32] = (0x140000000).to_bytes(8, "little")
    opt[32:36] = (0x1000).to_bytes(4, "little")
    opt[36:40] = (0x200).to_bytes(4, "little")
    opt[56:60] = (0x2000).to_bytes(4, "little")
    opt[60:64] = (0x200).to_bytes(4, "little")
    opt[68:70] = (3).to_bytes(2, "little")  # CUI
    sec = bytearray(40)
    sec[0:5] = b".text"
    sec[8:12] = (0x200).to_bytes(4, "little")
    sec[12:16] = (0x1000).to_bytes(4, "little")
    sec[16:20] = (0x200).to_bytes(4, "little")
    sec[20:24] = (0x200).to_bytes(4, "little")
    sec[36:40] = (0x60000020).to_bytes(4, "little")
    header = bytes(dos) + pe_sig + coff + bytes(opt) + bytes(sec)
    header = header.ljust(0x200, b"\x00")
    code = (b"\x48\x83\xec\x28\x31\xc0\x48\x83\xc4\x28\xc3" * 20).ljust(0x200, b"\x90")
    return header + code


def _self_check() -> dict[str, Any]:
    import statistics
    import tempfile
    import time

    prewarm()
    with tempfile.TemporaryDirectory() as td:
        tp = Path(td)
        disguised = tp / "invoice_2026.pdf"
        disguised.write_bytes(_synthetic_pe_bytes())
        clean_txt = tp / "notes.txt"
        clean_txt.write_text(
            "Quarterly architecture review notes.\nAll services nominal.\n" * 8,
            encoding="utf-8",
        )

        rep_bad = verify_content_magika(disguised)
        rep_ok = verify_content_magika(clean_txt)

        # Verify basename-only hygiene (temp dir path must never appear in serialized output)
        dumped_bad = json.dumps(rep_bad)
        assert td not in dumped_bad
        assert rep_bad["artifact"] == "invoice_2026.pdf"
        assert rep_bad["magic_kind"] == "pe"
        assert rep_ok["findings"] == [], rep_ok["findings"]

        if rep_bad["available"]:
            rules_bad = [f["rule"] for f in rep_bad["findings"]]
            assert "content.magika.executable_masquerade" in rules_bad, rep_bad

        # Pure classifier check for extension_mismatch (e.g. PNG bytes named .pdf)
        mm_hits = classify_content_mismatch(
            basename="scan.pdf",
            ext="pdf",
            magic_kind="png",
            label="png",
            group="image",
            allowed_exts={"png"},
        )
        assert any(f.rule == "content.magika.extension_mismatch" and f.severity == "medium" for f in mm_hits)

        times: list[float] = []
        for _ in range(15):
            t0 = time.perf_counter()
            verify_content_magika(disguised)
            times.append((time.perf_counter() - t0) * 1000.0)

        disguised.unlink()
        clean_txt.unlink()

    return {
        "schema_version": SCHEMA_VERSION,
        "available": rep_bad["available"],
        "disguised_rules": [f["rule"] for f in rep_bad["findings"]],
        "clean_rules": [f["rule"] for f in rep_ok["findings"]],
        "warm_median_ms": round(statistics.median(times), 3),
        "warm_min_ms": round(min(times), 3),
        "pass": True,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify file content against extension & magic using in-process Magika."
    )
    parser.add_argument("path", nargs="?", type=Path, help="Path to artifact to verify")
    parser.add_argument("--self-check", action="store_true", help="Run built-in self-check & benchmark")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.self_check:
        report = _self_check()
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
        return 0 if report.get("pass") else 1
    if args.path is None:
        sys.stderr.write("error: provide <path> or --self-check\n")
        return 2
    report = verify_content_magika(args.path)
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
