"""wsl_tools.py -- execution backend for Linux binaries through WSL Ubuntu.

The harvest found 25 useful ELF tools that re-workbench cannot reach: the
executor shells out on Windows. This module adds one seam (copy in, run, parse
out) and three tools that prove the chain end to end.

Path problem: this WSL has automount = false, so /mnt/c does not exist and a
Windows path handed to readelf is "No such file". Samples are copied to
/tmp/rewb_work/<fingerprint> through the \\wsl$ share and referenced by their
Linux path.

Capability probe runs once at import: if WSL or the binary is missing, the node
is not registered at all. A node that always fails poisons every plan through it.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Annotated

import config
import tools_re
from hashing import fingerprint
from models import DisasmDoc, DisasmEntry, SectionEntry, SectionsDoc, StringEntry, StringsDoc
from typed_graph import REG, Domain, NonEmpty

DISTRO = config.settings().wsl.distro
# /dev/shm, not /tmp: /tmp lives on the distro's .vhdx and pays disk I/O for every
# staging copy, while /dev/shm is RAM inside the VM. Same file is reused by every
# tool on the same sample (readelf + objdump + strings), so it is a real cache.
SHARE = Path(f"\\\\wsl$\\{DISTRO}\\dev\\shm\\rewb_work")
LINUX_WORK = "/dev/shm/rewb_work"
PROBE_TIMEOUT = 20


def _wsl(argv: list[str], timeout: float = 120, stdin: bytes | None = None) -> str:
    # stdin=DEVNULL is mandatory, not hygiene: under MCP the parent's stdin is the
    # JSON-RPC pipe, and a child that inherits it swallows the protocol messages.
    # That silently produced zero responses until it was traced.
    proc = subprocess.run(
        ["wsl", "-d", DISTRO, "-e", *argv],
        capture_output=True, timeout=timeout,
        input=stdin, stdin=subprocess.DEVNULL if stdin is None else None,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip()
        raise RuntimeError(f"wsl {' '.join(argv[:2])} rc={proc.returncode}: {err[:200]}")
    return proc.stdout.decode("utf-8", "replace")


def probe() -> dict[str, str]:
    """Which of the tools exist in the distro. One call, cached lazily on first use."""
    try:
        out = _wsl(["sh", "-c", "for t in readelf objdump strings; do command -v $t; done"],
                   timeout=PROBE_TIMEOUT)
    except (subprocess.TimeoutExpired, OSError, RuntimeError):
        return {}
    found = {}
    for line in out.splitlines():
        path = line.strip()
        if path:
            found[Path(path).name] = path
    return found


_AVAILABLE: dict[str, str] | None = None


def get_available() -> dict[str, str]:
    """Lazily probe WSL once on first tool invocation (or AVAILABLE access) and cache it."""
    global _AVAILABLE
    if _AVAILABLE is None:
        _AVAILABLE = probe()
    return _AVAILABLE


def _require_tool(tool: str) -> None:
    if tool not in get_available():
        raise RuntimeError(f"wsl tool {tool!r} not available in distro {DISTRO!r}")


def __getattr__(name: str) -> object:
    if name == "AVAILABLE":
        return get_available()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def stage(sample: str | Path) -> str:
    """Copy a Windows file into the distro and return its Linux path."""
    source = Path(sample)
    key = fingerprint(source).replace(":", "_")
    SHARE.mkdir(parents=True, exist_ok=True)
    target = SHARE / key
    if not target.exists():
        shutil.copyfile(source, target)
    return f"{LINUX_WORK}/{key}"


def _parse_sections(text: str) -> list[SectionEntry]:
    entries = []
    row = re.compile(
        r"^\s*\[\s*(\d+)\]\s+(\S*)\s+(\S+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+"
        r"([0-9a-fA-F]+)\s+(\S*)\s+(\d+)\s+(\d+)\s+(\d+)"
    )
    for line in text.splitlines():
        match = row.match(line)
        if not match:
            continue
        _index, name, _type, address, offset, size, _es, flags, _lk, _inf, _al = match.groups()
        perm = "r" + ("w" if "W" in flags else "") + ("x" if "X" in flags else "")
        entries.append(SectionEntry(
            name=name,
            size=int(size, 16),
            vsize=int(size, 16),
            paddr=int(offset, 16),
            vaddr=int(address, 16),
            perm=perm,
            flags=[flags] if flags else [],
        ))
    return entries


def _parse_strings(text: str, limit: int = 50_000) -> tuple[list[StringEntry], bool]:
    entries = []
    truncated = False
    for line in text.splitlines():
        if len(entries) >= limit:
            truncated = True
            break
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(" ", 1)
        if len(parts) != 2:
            continue
        offset, value = parts
        try:
            offset_int = int(offset, 16)
        except ValueError:
            continue
        entries.append(StringEntry(
            string=value, paddr=offset_int, size=len(value),
            length=len(value), section="", type="ascii",
        ))
    return entries, truncated


def _parse_disasm(text: str, limit: int = 20_000) -> tuple[list[DisasmEntry], bool]:
    """Cap on INSTRUCTIONS, not on raw lines.

    The first version capped stdout with `head -n 20000`, but objdump interleaves
    section headers and function labels, so len(instructions) never reached the
    limit and truncated stayed False forever. The shell cap is now only a buffer
    guard; the real limit lives here where it can be counted.
    """
    entries = []
    truncated = False
    insn = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(.*)$")
    for line in text.splitlines():
        match = insn.match(line)
        if not match:
            continue
        if len(entries) >= limit:
            truncated = True
            break
        address, raw, mnemonic = match.groups()
        entries.append(DisasmEntry(
            address=f"0x{int(address, 16):x}",
            bytes_hex=raw.strip(),
            mnemonic=mnemonic.strip(),
        ))
    return entries, truncated


@REG.tool
def readelf_sections(
    f: Annotated[tools_re.ArtifactPath, Domain("elf")],
) -> Annotated[SectionsDoc, NonEmpty(), Domain("elf:sections")]:
    """readelf -SW: wide output so long section names are not wrapped."""
    _require_tool("readelf")
    text = _wsl(["readelf", "-SW", stage(f)], timeout=60)
    return SectionsDoc(sections=_parse_sections(text))


@REG.tool
def gnu_strings(
    f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
) -> Annotated[StringsDoc, NonEmpty(), Domain("family:executable")]:
    """strings -n 6 -t x: offsets in hex so a disassembler can jump to them."""
    _require_tool("strings")
    text = _wsl(["strings", "-n", "6", "-t", "x", stage(f)], timeout=120)
    entries, truncated = _parse_strings(text)
    return StringsDoc(strings=entries, truncated=truncated)


def _elf_machine(path: Path) -> int:
    """e_machine from the ELF header. Cheap, and it turns a cryptic objdump
    error into a precise one: this distro's binutils has NO ARM backend
    (`objdump -i | grep -c arm` == 0), so ARM samples cannot be disassembled."""
    with path.open("rb") as handle:
        header = handle.read(20)
    if len(header) < 20 or header[:4] != b"\x7fELF":
        raise RuntimeError(f"{path.name}: not an ELF file")
    endian = "little" if header[5] == 1 else "big"
    return int.from_bytes(header[18:20], endian)


@REG.tool
def objdump_disasm(
    f: Annotated[tools_re.ArtifactPath, Domain("elf")]
) -> Annotated[DisasmDoc, NonEmpty(), Domain("elf:disasm")]:
    """objdump -d -M intel, output capped: a 92MB binary would OOM otherwise."""
    _require_tool("objdump")
    machine = _elf_machine(Path(f))
    if machine != 0x3E:  # EM_X86_64
        raise RuntimeError(
            f"objdump: machine 0x{machine:x} unsupported by this binutils "
            f"(x86-64 only). Use llvm-objdump for multi-arch."
        )
    text = _wsl(["sh", "-c",
                 f"objdump -d -M intel {stage(f)} | head -n 60000"], timeout=180)
    entries, truncated = _parse_disasm(text)
    return DisasmDoc(instructions=entries, truncated=truncated)


TOOL_META = {
    # Priced ABOVE the in-process equivalents on purpose: a WSL round-trip costs
    # more than pyelftools, so readelf is the fallback producer that the repair
    # loop reaches for when pyelftools chokes, not the default choice.
    # p90 starts as None and is populated strictly from latency_ledger.jsonl.
    "readelf_sections": (0.8, None),
    "gnu_strings": (0.9, None),
    "objdump_disasm": (1.2, None),
}
for _name, (_cost, _p90) in TOOL_META.items():
    if _name in REG.nodes:
        tools_re.TOOL_COST[_name] = _cost
        tools_re.TOOL_P90[_name] = _p90


if __name__ == "__main__":
    print(json.dumps({"distro": DISTRO, "available": get_available(),
                      "registered": [n for n in TOOL_META if n in REG.nodes]}, indent=2))
