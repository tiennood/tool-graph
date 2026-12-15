"""capstone_tools.py -- multi-arch disassembly, in-process, no WSL.

The gap this closes: this distro's binutils has ZERO arm targets
(`objdump -i` -> 0 matches), so objdump_disasm rejected every ARM sample with
"machine 0x28 unsupported". The APK corpus is mostly ARM64/ARM32 .so files, so
the whole disassembly tier was x86-only -- a blind spot, not a preference.

capstone decodes x86, ARM, ARM64, MIPS, PPC, RISCV and SYSZ behind one API, so
there is no arch guard left to write. The arch table lives in rewb_config.toml
([capstone.arch_map]) and is resolved to capstone attributes at runtime, so a
new architecture is a config edit.

Cost is lower than the WSL node for two reasons that are not micro-optimising:
no 92MB staging copy into /dev/shm, and no process spawn per call.
"""
import struct
from pathlib import Path
from typing import Annotated

import config
from models import DisasmDoc, DisasmEntry
from typed_graph import REG, Domain, NonEmpty

try:
    import capstone
except ImportError:  # pragma: no cover - capability gate, not an error path
    capstone = None

SETTINGS = config.settings()
CHUNK = 1 << 16  # bytes handed to capstone per decode call; see _decode


def _elf_facts(path: Path) -> tuple[int, int, int]:
    """(e_machine, EI_DATA, e_entry) straight from the header.

    Read from bytes rather than pyelftools because pyelftools reports
    e_machine as the string "EM_ARM"; the config keys are the numeric values
    the ABI defines, and a name->number table would be one more thing to keep
    in sync.
    """
    with path.open("rb") as handle:
        head = handle.read(64)
    if len(head) < 24 or head[:4] != b"\x7fELF":
        raise RuntimeError(f"{path.name}: not an ELF file")
    ei_class, ei_data = head[4], head[5]
    order = "<" if ei_data == 1 else ">"
    machine = struct.unpack(f"{order}H", head[18:20])[0]
    entry = struct.unpack(f"{order}{'I' if ei_class == 1 else 'Q'}", head[24:28] if ei_class == 1 else head[24:32])[0]
    return machine, ei_data, entry


def _resolve(machine: int) -> config.ArchSpec:
    spec = SETTINGS.capstone.arch_map.get(machine)
    if spec is None:
        raise RuntimeError(
            f"capstone: e_machine {machine} is not in [capstone.arch_map]; "
            f"add it to rewb_config.toml"
        )
    return spec


def _mode(spec: config.ArchSpec, ei_data: int, entry: int) -> int:
    endian_name = "ELFDATA2MSB" if ei_data == 2 else "ELFDATA2LSB"
    mode = getattr(capstone, spec.mode) | getattr(capstone, SETTINGS.capstone.endian_map[endian_name])
    # ponytail: ARM32 Thumb is inferred from the entry-point LSB only. Stripped
    # .so files carry the real signal in symbol LSBs, so a Thumb-only library
    # entered through an even address decodes as ARM garbage. Upgrade path is to
    # retry Thumb when the first screen of instructions is mostly `.byte`.
    if spec.arch == "CS_ARCH_ARM" and entry & 1:
        mode |= capstone.CS_MODE_THUMB
    return mode


def _decode(path: Path) -> tuple[list[DisasmEntry], bool]:
    from elftools.elf.constants import SH_FLAGS  # noqa: PLC0415
    from elftools.elf.elffile import ELFFile  # noqa: PLC0415

    machine, ei_data, entry = _elf_facts(path)
    spec = _resolve(machine)
    decoder = capstone.Cs(getattr(capstone, spec.arch), _mode(spec, ei_data, entry))
    decoder.detail = False  # ~2x faster; the rules only read mnemonic + operand
    # Keep decoding past undecodable bytes instead of dropping the rest of the
    # section: a stray data word inside .text would otherwise truncate real code.
    decoder.skipdata = True
    limit = SETTINGS.capstone.max_instructions

    entries: list[DisasmEntry] = []
    truncated = False
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        for section in elf.iter_sections():
            if not section["sh_flags"] & SH_FLAGS.SHF_EXECINSTR:
                continue
            if section["sh_type"] == "SHT_NOBITS":  # .tbss: no bytes on disk
                continue
            blob, base = section.data(), section["sh_addr"]
            # Chunking is mandatory, not a tuning knob: capstone's generator
            # calls cs_disasm(count=0) and materialises the WHOLE buffer before
            # yielding, so one pass over a 4.9MB .text decodes ~1.2M
            # instructions even when the cap is 20k. Measured 538ms unchunked
            # vs 60ms chunked on the same 20k-instruction cap.
            offset = 0
            while offset < len(blob) and len(entries) < limit:
                end = offset
                for insn in decoder.disasm(blob[offset:offset + CHUNK], base + offset):
                    entries.append(DisasmEntry(
                        address=hex(insn.address),
                        bytes_hex=insn.bytes.hex(" "),
                        mnemonic=f"{insn.mnemonic} {insn.op_str}".strip(),
                    ))
                    end = insn.address - base + insn.size
                    if len(entries) >= limit:
                        truncated = True
                        break
                if end <= offset:
                    break  # nothing decodable at the head of this chunk
                offset = end
            if truncated:
                break
    return entries, truncated


if capstone is not None:
    import tools_re  # noqa: E402 -- ArtifactPath lives here (prevents TextDoc from matching file-path ports)

    @REG.tool
    def capstone_disasm(
        f: Annotated[tools_re.ArtifactPath, Domain("elf")],
    ) -> Annotated[DisasmDoc, NonEmpty(), Domain("elf:disasm")]:
        """Disassemble every executable section, any architecture."""
        entries, truncated = _decode(Path(f))
        if not entries:
            # Empty output must fail loudly: a NonEmpty contract violation turns
            # into an effect failure, which is what makes the repair loop try a
            # different producer instead of reporting "nothing found".
            raise RuntimeError(f"capstone: no instructions decoded from {Path(f).name}")
        return DisasmDoc(instructions=entries, truncated=truncated)

    tools_re.TOOL_COST["capstone_disasm"] = SETTINGS.capstone.cost
    tools_re.TOOL_P90["capstone_disasm"] = None


if __name__ == "__main__":
    import json
    import sys

    print(json.dumps({
        "capstone": capstone.__version__ if capstone else None,
        "registered": "capstone_disasm" in REG.nodes,
        "arch_map": len(SETTINGS.capstone.arch_map),
        "rules": len(SETTINGS.disasm.rules),
    }, indent=2))
    if len(sys.argv) > 1:
        doc = REG.nodes["capstone_disasm"].fn(sys.argv[1])
        print(len(doc.instructions), "instructions, truncated:", doc.truncated)
        print([e.mnemonic for e in doc.instructions[:5]])
