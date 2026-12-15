"""verify_wsl.py -- lock the three WSL nodes and their known limits.

The interesting assertions are the negative ones: an ARM sample must be refused
with a precise reason, and truncation must reflect the INSTRUCTION cap rather
than the raw line cap.

    python verify_wsl.py <sample.elf>     # any ELF; ARM or x86-64
"""
import json
import sys
from pathlib import Path

import consumers  # noqa: F401
import wsl_tools
from typed_graph import REG


def _synthetic_disasm(count: int) -> str:
    """objdump line shape: address, tab, hex bytes padded, tab, mnemonic."""
    return "\n".join(f"  {0x1000 + i:x}:\t90          \tnop" for i in range(count))


def main() -> None:
    sample = Path(sys.argv[1] if len(sys.argv) > 1 else "_sample.elf")
    checks = {"probe_found": sorted(wsl_tools.AVAILABLE)}

    checks["readelf_ok"] = False
    checks["strings_ok"] = False
    if "readelf" in wsl_tools.AVAILABLE:
        doc = REG.nodes["readelf_sections"].fn(str(sample))
        checks["readelf_sections"] = len(doc.sections)
        checks["readelf_ok"] = len(doc.sections) > 0
    if "strings" in wsl_tools.AVAILABLE:
        doc = REG.nodes["gnu_strings"].fn(str(sample))
        checks["strings_count"] = len(doc.strings)
        checks["strings_ok"] = len(doc.strings) > 0

    # Arch guard: a non-x86-64 ELF must fail with a precise message, not a crash.
    machine = wsl_tools._elf_machine(sample)
    if machine != 0x3E and "objdump" in wsl_tools.AVAILABLE:
        try:
            REG.nodes["objdump_disasm"].fn(str(sample))
            checks["arch_guard"] = "NO ERROR (unexpected)"
        except RuntimeError as exc:
            checks["arch_guard"] = f"machine 0x{machine:x} unsupported" in str(exc)
    else:
        checks["arch_guard"] = "n/a"

    # Truncation is on instructions, not on raw lines.
    entries, truncated = wsl_tools._parse_disasm(_synthetic_disasm(25_000), limit=20_000)
    small, small_truncated = wsl_tools._parse_disasm(_synthetic_disasm(500), limit=20_000)
    checks["cap_hits_exactly"] = len(entries) == 20_000 and truncated is True
    checks["no_false_truncation"] = len(small) == 500 and small_truncated is False

    # Analyzer consumes the document shape and returns findings.
    from models import DisasmDoc, DisasmEntry

    fake = DisasmDoc(instructions=[
        DisasmEntry(address="0x1000", bytes_hex="0f 05", mnemonic="syscall"),
        DisasmEntry(address="0x1001", bytes_hex="ff e0", mnemonic="jmp rax"),
        DisasmEntry(address="0x1002", bytes_hex="0f 31", mnemonic="rdtsc"),
    ])
    findings = REG.nodes["analyze_disasm"].fn(fake)
    rules = sorted(f.rule for f in findings.findings)
    checks["consumer_rules"] = rules
    checks["consumer_ok"] = rules == [
        "disasm.anti_analysis", "disasm.direct_syscall", "disasm.indirect_branch"]

    print(json.dumps(checks, indent=2, ensure_ascii=False))
    ok = (checks["readelf_ok"] and checks["strings_ok"]
          and checks["arch_guard"] in (True, "n/a")
          and checks["cap_hits_exactly"] and checks["no_false_truncation"]
          and checks["consumer_ok"])
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
