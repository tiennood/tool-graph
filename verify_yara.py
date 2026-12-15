"""verify_yara.py -- rule matching, compiled-rule reuse, and cache invalidation.

Three failures this locks down:
  * a rule that matches a real fixture stops matching (pipeline break);
  * the compiled blob is rebuilt on every call (a hundred rules would make every
    scan pay full compile time);
  * a rule edit does NOT invalidate the cache -- the worst one, because the tool
    then reports yesterday's detections while looking healthy.

    python verify_yara.py <packed.exe> <clean.exe>
"""
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

import planner_runtime  # noqa: F401 -- registers the nodes
import yara_tools
from typed_graph import REG


def _cache_files() -> set[str]:
    if not yara_tools.CACHE_DIR.is_dir():
        return set()
    return {p.name for p in yara_tools.CACHE_DIR.glob("yara_*.bin")}


def main() -> None:
    packed = Path(sys.argv[1] if len(sys.argv) > 1 else "_packed.exe")
    clean = Path(sys.argv[2] if len(sys.argv) > 2 else "_orig.exe")
    checks: dict[str, object] = {}

    checks["node_registered"] = "yara_scan" in REG.nodes
    if not checks["node_registered"]:
        print(json.dumps(checks, indent=2))
        print("\nPASS=False")
        return

    node = REG.nodes["yara_scan"]

    # 1. A real UPX-packed PE must trip the UPX signature.
    packed_doc = node.fn(str(packed))
    packed_rules = sorted(f.rule for f in packed_doc.findings)
    checks["upx_matched"] = any("Packer_UPX" in rule for rule in packed_rules)
    checks["severity_from_meta"] = all(
        f.severity in ("info", "low", "medium", "high") for f in packed_doc.findings)
    checks["evidence_offsets"] = all(
        f.evidence["samples"] and f.evidence["samples"][0]["offset"].startswith("0x")
        for f in packed_doc.findings if f.evidence["samples"])

    # 2. A clean PE must be scan-able and must not be reported as packed.
    clean_doc = node.fn(str(clean))
    checks["clean_not_packed"] = not any(
        "Packer" in rule for rule in (f.rule for f in clean_doc.findings))
    checks["clean_scan_complete"] = clean_doc.partial is False

    # 3. Repeat scans must reuse the compiled blob: the cache file set does not
    #    grow and the second call is not slower by an order of magnitude.
    before = _cache_files()
    started = time.perf_counter()
    node.fn(str(packed))
    warm = time.perf_counter() - started
    checks["compiled_reused"] = _cache_files() <= before
    checks["warm_fast"] = warm < 0.5

    # 4. Editing a rule must produce a different fingerprint, hence a different
    #    compiled blob -- proven on a throwaway copy so the real ruleset is
    #    never touched.
    original_rules = yara_tools.RULES_DIR
    try:
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "rules"
            shutil.copytree(original_rules, copy)
            yara_tools.RULES_DIR = copy
            yara_tools._load.cache_clear()
            first = yara_tools._fingerprint(yara_tools._rule_files())
            yara_tools._compiled()
            cached_after_first = len(_cache_files())

            target = next(copy.rglob("*.yar"))
            text = target.read_text(encoding="utf-8")
            # Same length, different content: catches a size-only fingerprint.
            target.write_text(text.replace("UPX", "UPY", 1), encoding="utf-8")
            second = yara_tools._fingerprint(yara_tools._rule_files())
            yara_tools._compiled()
            checks["edit_changes_fingerprint"] = first != second
            checks["edited_rules_recompiled"] = len(_cache_files()) > cached_after_first
    finally:
        yara_tools.RULES_DIR = original_rules
        yara_tools._load.cache_clear()

    # 5. Empty rules directory must not register a tool that always fails, and
    #    must not crash the probe.
    with tempfile.TemporaryDirectory() as tmp:
        yara_tools.RULES_DIR = Path(tmp)
        try:
            checks["empty_dir_is_no_rules"] = yara_tools._rule_files() == []
        finally:
            yara_tools.RULES_DIR = original_rules

    print(json.dumps(checks, indent=2, ensure_ascii=False))
    print(f"\nPASS={all(checks.values())}")


if __name__ == "__main__":
    main()
