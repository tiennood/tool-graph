"""tools_re.py -- 8 real RE tools as typed registry nodes.

Every port is a (py, domain) pair: ArtifactPath carries "str" on the Python axis
and a families-vocabulary name on the domain axis. Nothing here is a stub --
each tool shells out to a binary verified present on this machine.

    rz-bin 0.9.1   rz-bin -j -I / -j -zz
    rz-hash 0.9.1  rz-hash -j -a sha256
    rz-find 0.9.1  rz-find -s
    rz-asm 0.9.1   rz-asm -d -a x86 -b 64 -
    upx 5.3.1      upx -d <in> -o <out>      (never in-place: keeps the original)
    binwalk 3.1.0  binwalk -e
    apktool 3.0.3  apktool d -f
    python 3.12.9  Shannon entropy glue
"""
import json
import os
import shutil
import struct
import subprocess
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Annotated, NewType

import cache
import config
from models import (  # JsonDoc re-exported: goals still target the document root
    ExportedComponent,
    Finding,
    FindingsDoc,
    FunctionsDoc,
    HashDoc,
    ImportsDoc,
    InfoDoc,
    ManifestDoc,
    PackingDoc,
    SectionEntry,
    SectionsDoc,
    StringsDoc,
)
from models import JsonDoc as JsonDoc
from typed_graph import REG, Domain, NonEmpty, OutDomain
from typed_graph import TOP_DOMAIN as TOP_DOMAIN

ArtifactPath = NewType("ArtifactPath", str)
Pattern = NewType("Pattern", str)
TextDoc = NewType("TextDoc", str)
Metric = float

# Relative cost in "seconds of a human's patience", not wall-clock.
TOOL_COST: dict[str, float] = {
    "python_entropy": 0.2,
    "rz_hash_sha256": 0.4,
    "rz_bin_info": 0.5,
    "rz_asm_disasm": 0.6,
    "rz_bin_strings": 0.9,
    "rz_find_pattern": 0.9,
    "rz_diff": 1.1,
    "pyelftools_sections": 0.5,
    "rz_bin_sections": 0.6,
    "rz_bin_imports": 0.6,
    "pefile_imports": 0.7,
    "apktool_decode": 1.2,
    "ghidra_functions": 12.0,  # heaviest thing in the graph; approval required
    "die_scan": 0.1,  # sub-second, decides whether Ghidra is worth 330s
    "capa_scan": 0.6,
    "binwalk_extract": 1.3,
    "upx_unpack": 1.5,
    "pypdf_text": 2.0,
    "androguard_manifest": 3.0,
    "sevenzip_unpack": 1.0,
    "extract_elf_from_archive": 0.2,
    "extract_pe_from_archive": 0.2,
    "sevenzip_pe_unpack": 1.0,
    "msi_extract_pe": 1.0,
    "xapk_extract_base_apk": 1.0,
    "xapk_extract_native_elf": 1.0,
    "targz_extract_macho": 1.0,
}

# Measured p90 (seconds) -- initialized to None and populated exclusively from
# latency_ledger.jsonl by cost_model.sync_from_ledger(). None means unmeasured
# (refused, never guessed). TOOL_COST ranks plans; TOOL_P90 predicts wall clock.
TOOL_P90: dict[str, float | None] = {
    "python_entropy": None,
    "rz_hash_sha256": None,
    "rz_bin_info": None,
    "rz_asm_disasm": None,
    "rz_bin_strings": None,
    "rz_find_pattern": None,
    "rz_diff": None,
    "pyelftools_sections": None,
    "rz_bin_sections": None,
    "rz_bin_imports": None,
    "pefile_imports": None,
    "apktool_decode": None,
    "ghidra_functions": None,
    "die_scan": None,
    "capa_scan": None,
    "binwalk_extract": None,
    "upx_unpack": None,
    "pypdf_text": None,
    "androguard_manifest": None,
    "detect_pe_injection_apis": None,
    "audit_elf_sections": None,
    "audit_apk_manifest": None,
    "sevenzip_unpack": None,
    "extract_elf_from_archive": None,
    "extract_pe_from_archive": None,
    "sevenzip_pe_unpack": None,
    "msi_extract_pe": None,
    "xapk_extract_base_apk": None,
    "xapk_extract_native_elf": None,
    "targz_extract_macho": None,
}

# Content-first magic for the family vocabulary. 4 lines, Apache-clean, no GPL DB.
MAGIC: dict[str, tuple[bytes, ...]] = {
    "pe": (b"MZ",),
    "pe:payload": (b"MZ",),
    "elf": (b"\x7fELF",),
    "zip": (b"PK\x03\x04",),
    "apk": (b"PK\x03\x04",),
    "xapk": (b"PK\x03\x04",),
    "msi": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),
    "oledoc": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),
    "targz": (b"\x1f\x8b",),
    "macho": (
        b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
    ),
    "memdump": (b"MDMP",),
    "sqlite": (b"SQLite format 3\x00",),
    "lnk": (b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46",),
    "pcap": (
        b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
        b"\x0a\x0d\x0d\x0a",
    ),
}

# No PRE_GUARD table: planner_runtime derives the gate from the declared input
# domain. A hand-listed table drifts from the signatures and silently misses
# tools (rz_bin_strings slipped through on the first integration run).

def is_packed(path: str | os.PathLike[str]) -> bool:
    """Is there no redundancy left for deflate to remove?

    For valid PEs, samples only mapped COFF sections ([0 .. mapped_end]) so a
    clean installer stub with a multi-hundred-MB compressed overlay does not
    falsely trip the UPX-only packing gate, while genuinely packed PEs (UPX1
    mapped section) still trip it. Non-PE files sample the full file as before.
    """
    from hashing import pe_section_packing_ratio  # noqa: PLC0415 -- keeps tools_re's import graph flat

    return pe_section_packing_ratio(path) >= config.settings().packing.threshold

# Tools that CREATE an artifact on disk. The one property that cannot be derived
# from a signature: an unreadable output from these is a failure, not a shrug,
# because a half-written file would otherwise flow into the next step.
MUTATING = frozenset({
    "upx_unpack", "apktool_decode", "binwalk_extract", "sevenzip_unpack",
    "sevenzip_pe_unpack", "msi_extract_pe", "xapk_extract_base_apk",
    "xapk_extract_native_elf", "targz_extract_macho",
})

# Semantic output tags. A report ABOUT pe imports is still about a pe, so these
# hang under their subject in the lattice: pe:imports -> pe -> family:executable.
# Without them every JSON tool collapses into one interchangeable JsonDoc goal
# and the planner just picks the cheapest, not the right one.
SEMANTIC_DOMAINS: dict[str, str] = {
    "pe:sections": "pe",
    "pe:imports": "pe",
    "pe:payload": "pe",
    "pe:carved": "pe",
    "elf:imports": "elf",
    "elf:sections": "elf",
    "elf:disasm": "elf",  # without this the objdump output domain degrades to TOP
    "macho:sections": "macho",
    "macho:imports": "macho",
    "apk:manifest": "apk",
    "xapk": "family:mobile",
    "targz": "gzip",
    "structured": "family:data",
    "unix_archive": "family:archive",
    # The lane root. findings:imports / findings:sections / ... inherit from it
    # through the ':' hierarchy, and without an explicit node for `findings`
    # that walk dead-ends: is_subtype("findings:imports", "artifact") was False,
    # so evaluate_verdict (input domain `findings`) bound nothing and every
    # verdict question planned as infeasible.
    "findings": "artifact",
    # A generic signature scan must NOT produce plain FindingsDoc@artifact:
    # that let yara_scan stand in for the format-aware analyser on a 143MB APK
    # (apktool exceeds the 10s budget, yara does not) and answer "allow" from a
    # scan that cannot see inside the archive. Its own tag keeps it reachable
    # as a goal while making it unusable as a verdict source.
    "sig:findings": "artifact",
    # Metadata/inspection plugin lane root (meta:magika, meta:exiftool, ...).
    # Sits under artifact, disjoint from findings and pe:*/elf:*/apk:* lanes.
    "meta": "artifact",
    # Extracted container directory: subtype of zip so apktool_decode still
    # satisfies ArtifactPath@zip while feeding child binary carvers.
    "zip:extracted": "zip",
    # Non-verdict enrichment findings (strings IOCs, APK tampering, magic spoof):
    # sits under artifact, disjoint from `findings` so enrichment can never
    # hijack or forge format-authoritative safety verdicts.
    "enrich:findings": "artifact",
    # Multi-branch convergent fusion lanes (Wave 15+16):
    # Stage-1/Stage-2 PE fusion outputs sit under `converged_stage` so only
    # terminal lanes (e.g. `converged:pe_supreme`, `converged:dynamic`,
    # `converged:blob`) fan into `evaluate_converged_verdict` (<= RPG cap 4).
    "converged": "artifact",
    "converged_stage": "artifact",
    "converged:pe": "converged_stage",
    "converged:pe_full": "converged_stage",
    # Keep converged:verdict disjoint from `artifact` so generic `VerdictDoc@artifact`
    # safety queries strictly use format-authoritative `evaluate_verdict`.
    "converged:verdict": "converged_verdict",
    # Keep PE overlay extraction disjoint from `blob`/`artifact` so `pe -> blob -> pe:carved -> pe`
    # cannot form a 2-hop cycle or push `(ArtifactPath, artifact)` past RPG_CANDIDATES=4.
    "blob:pe_overlay": "overlay_payload",
}


def _can_symlink() -> bool:
    """binwalk 3.x always symlinks the sample into its extract dir and has no
    flag to disabled it. Without the privilege the node would exist, be planned,
    and fail on every run -- a permanently poisoned branch. Probe once and never
    register it if the box cannot do it."""
    try:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "a"
            target.write_text("x", encoding="utf-8")
            work = Path(tmp) / "work"
            work.mkdir()
            os.symlink(target, work / "a")
        return True
    except OSError:
        return False


BINWALK_CAPABLE = _can_symlink()


def _evict_cache(root: Path, keep: int = 10, max_bytes: int = 2 * 1024**3) -> int:
    """Bound the artifact cache: decoded APKs are tens to hundreds of MB each.

    LRU by directory mtime (touched on every hit), dropped oldest-first until we
    are under both the entry cap and the byte cap.
    """
    if not root.is_dir():
        return 0
    entries = []
    for child in root.iterdir():
        if not child.is_dir():
            continue
        size = sum(f.stat().st_size for f in child.rglob("*") if f.is_file())
        entries.append((child.stat().st_mtime, size, child))
    entries.sort()  # oldest first

    removed = 0
    total = sum(size for _mtime, size, _child in entries)
    for _mtime, size, child in entries:
        if len(entries) - removed <= keep and total <= max_bytes:
            break
        shutil.rmtree(child, ignore_errors=True)
        total -= size
        removed += 1
    return removed


def _tool_exe(name: str) -> list[str]:
    """Resolve a CLI, handling Windows .bat/.cmd shims.

    CreateProcess cannot execute a .bat directly, so `subprocess.run(["apktool"])`
    dies with FileNotFoundError even though apktool is on PATH as apktool.BAT.
    """
    resolved = shutil.which(name)
    if resolved is None:
        raise RuntimeError(f"{name} not found on PATH")
    if resolved.lower().endswith((".bat", ".cmd")):
        return ["cmd", "/c", resolved]
    if name == "binwalk" and not _can_symlink():
        raise RuntimeError("binwalk requires Create Symbolic Link privilege")
    return [resolved]


def _run(args: list[str], timeout: float = 120.0, stdin: bytes | None = None) -> str:
    # DEVNULL when we have no payload: under the MCP server the parent's stdin is
    # the JSON-RPC pipe, and a tool that reads it would swallow requests.
    proc = subprocess.run(
        args, capture_output=True, timeout=timeout,
        input=stdin, stdin=subprocess.DEVNULL if stdin is None else None,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip()
        raise RuntimeError(f"{args[0]} rc={proc.returncode}: {err[:200]}")
    return proc.stdout.decode("utf-8", "replace")


def _binwalk_input(src: Path) -> Path:
    """Give binwalk's symlink a distinct name when extraction lands beside input."""
    return src.with_name(f"{src.stem}.binwalk-input{src.suffix}")


def prepare_binwalk_extract(f: str) -> tuple[str, Path]:
    """Keep extraction and the input on the same volume, without the same directory."""
    src = Path(f)
    if not src.is_file():
        raise ValueError("binwalk input must be a regular file")
    parent, work = src.resolve().parent, None
    for _ in range(4):
        work = Path(tempfile.mkdtemp(prefix="binwalk_", dir=parent))
        staged = _binwalk_input(work / src.name)
        try:
            os.link(src, staged)
            return str(work), staged
        except OSError:
            shutil.rmtree(work, ignore_errors=True)
            if work.parent.resolve().parent == parent:
                break
            parent = parent.parent
    raise OSError("cannot stage binwalk input on the source filesystem")
    return str(work), staged


# --------------------------------------------------------------------------- #
# tools, registered by signature only
# --------------------------------------------------------------------------- #


@REG.tool
def python_entropy(f: Annotated[ArtifactPath, Domain("artifact")]) -> Annotated[Metric, NonEmpty()]:
    """Sampled, not whole-file: see hashing.shannon.

    This used to iterate every byte of a 143MB APK (~5.4s) and the router calls it
    on every scan -- twice. One implementation, shared, or the fix lands in the
    wrong copy.
    """
    from hashing import shannon  # noqa: PLC0415

    return shannon(f)


@REG.tool
def rz_hash_sha256(f: Annotated[ArtifactPath, Domain("artifact")]) -> Annotated[HashDoc, NonEmpty()]:
    # rz-hash -j returns {path: [entries]}; wrap it so HashDoc owns the shape
    # and a malformed digest is caught at the contract, not 3 steps later.
    return HashDoc(hashes=json.loads(_run(["rz-hash", "-j", "-a", "sha256", str(f)])))


@REG.tool
def upx_unpack(f: Annotated[ArtifactPath, Domain("pe")]) -> Annotated[ArtifactPath, Domain("pe")]:
    """pe -> pe with a NEW file. -o keeps the original, so post_assert has a
    real artifact to check instead of a silently overwritten input."""
    src = Path(f)
    out = src.with_name(f"{src.stem}_unpacked{src.suffix}")
    if out.exists():
        out.unlink()
    _run(["upx", "-d", str(src), "-o", str(out)])
    if not out.exists():
        raise RuntimeError(f"upx reported success but {out} is missing")
    return str(out)


@REG.tool
def rz_bin_info(
    f: Annotated[ArtifactPath, Domain("family:executable")],
) -> Annotated[InfoDoc, NonEmpty(), Domain("family:executable")]:
    return json.loads(_run(["rz-bin", "-j", "-I", str(f)]))


@REG.tool
def rz_bin_strings(
    f: Annotated[ArtifactPath, Domain("family:executable")],
) -> Annotated[StringsDoc, NonEmpty(), Domain("family:executable")]:
    # -zz emits UNESCAPED control characters inside the JSON strings, so the
    # "valid JSON" flag is a lie and json.loads dies on it. -z is well formed.
    return json.loads(_run(["rz-bin", "-j", "-z", str(f)]))


@REG.tool
def rz_find_pattern(
    pattern: Pattern, f: Annotated[ArtifactPath, Domain("artifact")]
) -> Annotated[TextDoc, NonEmpty()]:
    return _run(["rz-find", "-s", str(pattern), str(f)])


@REG.tool  # NOT commutative: rz-diff base candidate differs from candidate base
def rz_diff(
    left: Annotated[ArtifactPath, Domain("family:executable")],
    right: Annotated[ArtifactPath, Domain("family:executable")],
) -> Annotated[TextDoc, NonEmpty()]:
    # -d <mode> is mandatory, and bare -d eats the next argument as the mode,
    # which is why "rz-diff a b" fails with "expected 2 files but got 1".
    return _run(["rz-diff", "-d", "myers", str(left), str(right)])


@REG.tool
def rz_asm_disasm(
    f: Annotated[ArtifactPath, Domain("family:executable")],
) -> Annotated[TextDoc, NonEmpty()]:
    """Domain narrowed from "artifact": a carved ZIP directory is not code, and
    Domain("artifact") let binwalk_extract feed it. The type now says so."""
    head = Path(f).read_bytes()[:256]
    return _run(["rz-asm", "-d", "-a", "x86", "-b", "64", "-"], stdin=head)


def _apktool_cache_dir(src: Path) -> Path:
    from hashing import fingerprint  # noqa: PLC0415

    return Path(tempfile.gettempdir()) / "rg_cache" / fingerprint(src).replace(":", "_")


def _apktool_cached(sample: str) -> bool:
    """Budget gate asks this before pricing the plan: a cache hit is ~free."""
    import cache  # noqa: PLC0415

    try:
        return cache.is_fresh(_apktool_cache_dir(Path(str(sample))))
    except OSError:
        return False


@REG.tool(tier="heavy_static", cache_probe=_apktool_cached)
def apktool_decode(f: Annotated[ArtifactPath, Domain("apk")]) -> Annotated[ArtifactPath, Domain("zip:extracted")]:
    src = Path(f)
    # 57s per decode is the single most expensive operation in the graph, and
    # the same APK is usually asked about more than once. Keyed on the same
    # content identity the planner uses, so a hit is 0.001s instead of 57s.
    cache_dir = _apktool_cache_dir(src)
    if cache.is_fresh(cache_dir) and any(cache_dir.iterdir()):
        cache.touch(cache_dir)
        return str(cache_dir)
    if cache_dir.exists():  # expired: a stale decode must not be served
        cache.evict([cache_dir])
    stage = src.with_name(f"{src.stem}_decoded_tmp")
    _run(_tool_exe("apktool") + ["d", "-f", "-o", str(stage), str(src)], timeout=300)
    if not stage.exists():
        raise RuntimeError(f"apktool produced no directory at {stage}")
    cache_dir.parent.mkdir(parents=True, exist_ok=True)
    cache.maybe_cleanup()  # adaptive: a slow sweep self-throttles instead of repeating
    if cache_dir.exists():
        shutil.rmtree(cache_dir)
    stage.rename(cache_dir)
    return str(cache_dir)


def binwalk_extract(f: Annotated[ArtifactPath, Domain("artifact")]) -> Annotated[ArtifactPath, Domain("zip")]:
    work, staged = prepare_binwalk_extract(str(f))
    try:
        _run(_tool_exe("binwalk") + ["-C", str(work), "-e", str(staged)], timeout=300)
        carve_root = work / f"_{staged.name}.extracted"
        carved = [p for p in carve_root.rglob("*.extracted") if p.is_dir()] if carve_root.is_dir() else []
    except Exception:
        shutil.rmtree(work, ignore_errors=True)
        raise
    if not carved:
        shutil.rmtree(work, ignore_errors=True)
        raise RuntimeError("binwalk carved no embedded files")
    return str(max(carved, key=lambda p: sum(f.stat().st_size for f in p.rglob("*") if f.is_file())))


# Register only where extraction can actually run. A node that fails on every
# invocation is worse than a missing node: the planner keeps planning through it
# and every plan pays a repair round-trip.
if BINWALK_CAPABLE:
    REG.tool(binwalk_extract)
else:
    TOOL_COST.pop("binwalk_extract", None)
    TOOL_P90["binwalk_extract"] = None


# --------------------------------------------------------------------------- #
# cross-layer container -> child binary bridges
# --------------------------------------------------------------------------- #

SEVENZIP_EXE: str | None = shutil.which("7z") or (
    r"C:\Program Files\7-Zip\7z.exe" if Path(r"C:\Program Files\7-Zip\7z.exe").is_file() else None
)


def _sevenzip_cache_dir(src: Path) -> Path:
    from hashing import fingerprint  # noqa: PLC0415

    return Path(tempfile.gettempdir()) / "rg_cache" / f"sevenzip_{fingerprint(src).replace(':', '_')}"


def _sevenzip_cached(sample: str) -> bool:
    try:
        return cache.is_fresh(_sevenzip_cache_dir(Path(str(sample))))
    except OSError:
        return False


def sevenzip_unpack(f: Annotated[ArtifactPath, Domain("zip")]) -> Annotated[ArtifactPath, Domain("zip:extracted")]:
    """Unpack a ZIP archive into an extracted directory via 7z (cached by content hash)."""
    src = Path(str(f))
    if src.is_dir():
        return str(src)
    cache_dir = _sevenzip_cache_dir(src)
    if cache.is_fresh(cache_dir) and any(cache_dir.iterdir()):
        cache.touch(cache_dir)
        return str(cache_dir)
    if cache_dir.exists():
        cache.evict([cache_dir])
    stage = Path(tempfile.mkdtemp(prefix="sevenzip_stage_"))
    try:
        _run([SEVENZIP_EXE, "x", "-y", "-p", f"-o{stage}", str(src)], timeout=180)
        if not any(stage.iterdir()):
            raise RuntimeError(f"7z extracted nothing from {src.name}")
        cache_dir.parent.mkdir(parents=True, exist_ok=True)
        cache.maybe_cleanup()
        if cache_dir.exists():
            shutil.rmtree(cache_dir, ignore_errors=True)
        shutil.move(str(stage), str(cache_dir))
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    return str(cache_dir)


if SEVENZIP_EXE is not None:
    REG.tool(tier="fast_static", cache_probe=_sevenzip_cached)(sevenzip_unpack)
else:
    TOOL_COST.pop("sevenzip_unpack", None)
    TOOL_P90["sevenzip_unpack"] = None


def _has_elf_magic(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) == b"\x7fELF"
    except OSError:
        return False


def _has_pe_magic(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            head = handle.read(64)
            if len(head) < 64 or head[:2] != b"MZ":
                return False
            e_lfanew = struct.unpack("<I", head[60:64])[0]
            handle.seek(e_lfanew)
            return handle.read(4) == b"PE\x00\x00"
    except (OSError, struct.error):
        return False


def _find_embedded_binary(root_path: str, predicate, label: str) -> str:
    root = Path(str(root_path))
    if not root.is_dir():
        raise RuntimeError(f"{label}: expected extracted directory, got {root}")
    matches: list[tuple[int, str]] = []
    for candidate in root.rglob("*"):
        if candidate.is_symlink() or not candidate.is_file():
            continue
        try:
            size = candidate.stat().st_size
        except OSError:
            continue
        if size <= 0:
            continue
        if predicate(candidate):
            matches.append((size, str(candidate)))
    if not matches:
        raise RuntimeError(f"{label}: no matching binary found under {root}")
    matches.sort()
    return matches[0][1]


@REG.tool
def extract_elf_from_archive(
    f: Annotated[ArtifactPath, Domain("zip:extracted")],
) -> Annotated[ArtifactPath, Domain("elf")]:
    """Select the smallest real ELF binary (\\x7fELF) from an extracted archive/APK dir."""
    return _find_embedded_binary(str(f), _has_elf_magic, "extract_elf_from_archive")


@REG.tool
def extract_pe_from_archive(
    f: Annotated[ArtifactPath, Domain("zip:extracted")],
) -> Annotated[ArtifactPath, Domain("pe")]:
    """Select the smallest real PE binary (MZ + PE\\0\\0) from an extracted archive dir."""
    return _find_embedded_binary(str(f), _has_pe_magic, "extract_pe_from_archive")


# --------------------------------------------------------------------------- #
# index-first selective Tier 4.5 extraction bridges
# --------------------------------------------------------------------------- #

_MACHO_MAGICS = frozenset({
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
})


def _safe_archive_member(member: str) -> bool:
    """Reject empty, absolute, drive-prefixed, or '..'-traversing archive paths."""
    if not member or "\x00" in member:
        return False
    norm = member.replace("\\", "/")
    if norm.startswith("/") or ":" in norm.split("/", 1)[0]:
        return False
    parts = [p for p in norm.split("/") if p]
    return bool(parts) and all(p != ".." for p in parts)


def _contained_path(root: Path, candidate: Path) -> bool:
    try:
        resolved_root = root.resolve()
        resolved_cand = candidate.resolve()
        return resolved_root in resolved_cand.parents and not candidate.is_symlink()
    except OSError:
        return False


def _parse_7z_slt(text: str) -> list[dict[str, str]]:
    """Parse `7z l -slt` technical listing into member dicts (skipping archive header)."""
    entries: list[dict[str, str]] = []
    in_body = False
    cur: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("----------"):
            in_body = True
            continue
        if not in_body:
            continue
        if not line.strip():
            if cur.get("Path"):
                entries.append(cur)
            cur = {}
            continue
        if " = " in line:
            k, v = line.split(" = ", 1)
            cur[k.strip()] = v.strip()
    if cur.get("Path"):
        entries.append(cur)
    return entries


def _selective_cache_dir(prefix: str, src: Path) -> Path:
    from hashing import fingerprint  # noqa: PLC0415

    return Path(tempfile.gettempdir()) / "rg_cache" / f"{prefix}_{fingerprint(src).replace(':', '_')}"


def _selective_cached_file(prefix: str, src: Path) -> Path | None:
    d = _selective_cache_dir(prefix, src)
    if not cache.is_fresh(d):
        return None
    files = sorted(p for p in d.iterdir() if p.is_file() and not p.is_symlink())
    if not files:
        return None
    cache.touch(d)
    return files[0]


def _selective_cache_probe(prefix: str):
    def probe(sample: str) -> bool:
        try:
            return _selective_cached_file(prefix, Path(str(sample))) is not None
        except OSError:
            return False

    return probe


def _commit_cached_file(prefix: str, src: Path, extracted: Path, filename: str) -> str:
    safe_name = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in Path(filename).name) or "payload.bin"
    cache_dir = _selective_cache_dir(prefix, src)
    if cache_dir.exists():
        cache.evict([cache_dir])
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache.maybe_cleanup()
    dest = cache_dir / safe_name
    shutil.move(str(extracted), str(dest))
    return str(dest)


def _extract_single_7z_member(archive: Path, member: str, stage: Path) -> Path | None:
    if not _safe_archive_member(member):
        return None
    _run([SEVENZIP_EXE, "x", "-y", "-p", f"-o{stage}", str(archive), member], timeout=120)
    direct = stage / Path(member.replace("\\", "/"))
    if direct.is_file() and _contained_path(stage, direct):
        return direct
    for p in sorted(stage.rglob("*")):
        if p.is_file() and _contained_path(stage, p):
            return p
    return None


def sevenzip_pe_unpack(
    f: Annotated[ArtifactPath, Domain("pe")],
) -> Annotated[ArtifactPath, Domain("pe:payload")]:
    """Index-first selective extraction of the primary inner PE from SFX/NSIS installers."""
    src = Path(str(f))
    hit = _selective_cached_file("sevenzip_pe", src)
    if hit is not None:
        return str(hit)

    listing = _run([SEVENZIP_EXE, "l", "-slt", "-p", str(src)], timeout=60)
    entries = _parse_7z_slt(listing)
    candidates: list[tuple[int, int, str]] = []
    for entry in entries:
        if entry.get("Folder") == "+":
            continue
        member = entry.get("Path", "")
        if not _safe_archive_member(member):
            continue
        low = member.lower().replace("\\", "/")
        if not low.endswith((".exe", ".dll")):
            continue
        try:
            size = int(entry.get("Size") or 0)
        except ValueError:
            size = 0
        if size < 64:
            continue
        in_plugin_dir = "$pluginsdir/" in low or low.startswith("$")
        is_uninst = "uninst" in Path(low).name
        is_exe = low.endswith(".exe")
        # Priority: primary non-plugin non-uninstaller .exe -> other .exe -> non-plugin .dll -> other .dll.
        rank = (0 if (is_exe and not in_plugin_dir and not is_uninst) else
                1 if is_exe else
                2 if not in_plugin_dir else 3)
        candidates.append((rank, -size, member))

    if not candidates:
        raise RuntimeError(f"sevenzip_pe_unpack: no inner PE member in {src.name}")
    candidates.sort()

    for _rank, _neg_size, member in candidates[:4]:
        stage = Path(tempfile.mkdtemp(prefix="sz_pe_"))
        try:
            extracted = _extract_single_7z_member(src, member, stage)
            if extracted is not None and _has_pe_magic(extracted):
                return _commit_cached_file("sevenzip_pe", src, extracted, extracted.name)
        finally:
            shutil.rmtree(stage, ignore_errors=True)
    raise RuntimeError(f"sevenzip_pe_unpack: no valid inner PE extracted from {src.name}")


def msi_extract_pe(
    f: Annotated[ArtifactPath, Domain("msi")],
) -> Annotated[ArtifactPath, Domain("pe")]:
    """Index-first selective extraction of the primary PE inside an MSI (or its inner CAB)."""
    src = Path(str(f))
    hit = _selective_cached_file("msi_pe", src)
    if hit is not None:
        return str(hit)

    listing = _run([SEVENZIP_EXE, "l", "-slt", "-p", str(src)], timeout=60)
    entries = _parse_7z_slt(listing)

    def _rank_pe_members(rows: list[dict[str, str]]) -> list[tuple[int, int, str]]:
        ranked: list[tuple[int, int, str]] = []
        for row in rows:
            if row.get("Folder") == "+":
                continue
            member = row.get("Path", "")
            if not _safe_archive_member(member):
                continue
            low = member.lower()
            try:
                size = int(row.get("Size") or 0)
            except ValueError:
                size = 0
            if size < 1024:
                continue
            if low.endswith(".exe"):
                prio = 0
            elif low.endswith(".dll"):
                prio = 1
            elif "exe" in low:
                prio = 2
            elif "dll" in low:
                prio = 3
            else:
                prio = 4
            ranked.append((prio, -size, member))
        ranked.sort()
        return ranked

    # 1. Direct PE members (7z auto-expands single embedded CABs in MSIs, and
    #    WiX CAB IDs like `ObsLiteExe` omit the `.exe` suffix).
    for _prio, _neg_size, member in _rank_pe_members(entries)[:6]:
        if member.lower().endswith(".cab"):
            continue
        stage = Path(tempfile.mkdtemp(prefix="msi_pe_"))
        try:
            extracted = _extract_single_7z_member(src, member, stage)
            if extracted is not None and _has_pe_magic(extracted):
                out_name = extracted.name if extracted.suffix.lower() in (".exe", ".dll") else f"{extracted.name}.exe"
                return _commit_cached_file("msi_pe", src, extracted, out_name)
        finally:
            shutil.rmtree(stage, ignore_errors=True)

    # 2. Inner CAB streams inside MSI (WiX / InstallShield MSIs often omit .exe suffix)
    cabs = [
        row.get("Path", "")
        for row in entries
        if row.get("Folder") != "+"
        and row.get("Path", "").lower().endswith(".cab")
        and _safe_archive_member(row.get("Path", ""))
    ]
    for cab_member in cabs[:4]:
        cab_stage = Path(tempfile.mkdtemp(prefix="msi_cab_"))
        try:
            cab_file = _extract_single_7z_member(src, cab_member, cab_stage)
            if cab_file is None:
                continue
            cab_list = _run([SEVENZIP_EXE, "l", "-slt", "-p", str(cab_file)], timeout=60)
            cab_entries = _parse_7z_slt(cab_list)
            for _prio, _neg_size, inner in _rank_pe_members(cab_entries)[:6]:
                inner_stage = Path(tempfile.mkdtemp(prefix="msi_inner_"))
                try:
                    extracted = _extract_single_7z_member(cab_file, inner, inner_stage)
                    if extracted is not None and _has_pe_magic(extracted):
                        out_name = extracted.name if extracted.suffix.lower() in (".exe", ".dll") else f"{extracted.name}.exe"
                        return _commit_cached_file("msi_pe", src, extracted, out_name)
                finally:
                    shutil.rmtree(inner_stage, ignore_errors=True)
        finally:
            shutil.rmtree(cab_stage, ignore_errors=True)

    raise RuntimeError(f"msi_extract_pe: no valid PE binary found inside {src.name}")


if SEVENZIP_EXE is not None:
    REG.tool(tier="fast_static", cache_probe=_selective_cache_probe("sevenzip_pe"))(sevenzip_pe_unpack)
    REG.tool(tier="fast_static", cache_probe=_selective_cache_probe("msi_pe"))(msi_extract_pe)
else:
    TOOL_COST.pop("sevenzip_pe_unpack", None)
    TOOL_P90["sevenzip_pe_unpack"] = None
    TOOL_COST.pop("msi_extract_pe", None)
    TOOL_P90["msi_extract_pe"] = None


@REG.tool(tier="fast_static", cache_probe=_selective_cache_probe("xapk_base"))
def xapk_extract_base_apk(
    f: Annotated[ArtifactPath, Domain("xapk")],
) -> Annotated[ArtifactPath, Domain("apk")]:
    """Index-first selective extraction of ONLY the base .apk from an XAPK bundle."""
    src = Path(str(f))
    hit = _selective_cached_file("xapk_base", src)
    if hit is not None:
        return str(hit)

    with zipfile.ZipFile(src, "r") as zf:
        names = [info.filename for info in zf.infolist() if _safe_archive_member(info.filename)]
        apk_infos = [info for info in zf.infolist() if _safe_archive_member(info.filename) and info.filename.lower().endswith(".apk")]
        if not apk_infos:
            raise RuntimeError(f"xapk_extract_base_apk: no .apk entry in {src.name}")

        chosen: str | None = None
        if "manifest.json" in names:
            try:
                manifest = json.loads(zf.read("manifest.json").decode("utf-8", "replace"))
                for entry in manifest.get("split_apks") or []:
                    if isinstance(entry, dict) and entry.get("id") == "base":
                        cand = str(entry.get("file") or "")
                        if _safe_archive_member(cand) and cand in names:
                            chosen = cand
                            break
            except (json.JSONDecodeError, OSError, KeyError):
                chosen = None

        if chosen is None:
            non_cfg = [i for i in apk_infos if not Path(i.filename).name.lower().startswith("config.")]
            pool = non_cfg or apk_infos
            pool.sort(key=lambda i: (i.file_size, i.filename))
            chosen = pool[0].filename

        stage = Path(tempfile.mkdtemp(prefix="xapk_base_"))
        try:
            out_path = stage / Path(chosen).name
            with zf.open(chosen, "r") as src_stream, out_path.open("wb") as dst_stream:
                shutil.copyfileobj(src_stream, dst_stream, length=1024 * 1024)
            return _commit_cached_file("xapk_base", src, out_path, out_path.name)
        finally:
            shutil.rmtree(stage, ignore_errors=True)


@REG.tool(tier="fast_static", cache_probe=_selective_cache_probe("xapk_elf"))
def xapk_extract_native_elf(
    f: Annotated[ArtifactPath, Domain("xapk")],
) -> Annotated[ArtifactPath, Domain("elf")]:
    """Double-CD index-first extraction of the smallest real .so ELF from an XAPK split APK."""
    src = Path(str(f))
    hit = _selective_cached_file("xapk_elf", src)
    if hit is not None:
        return str(hit)

    def _scan_apk_for_elf(inner_zf: zipfile.ZipFile) -> tuple[zipfile.ZipInfo | None, bytes | None]:
        so_infos = [
            info for info in inner_zf.infolist()
            if not info.is_dir()
            and _safe_archive_member(info.filename)
            and info.filename.lower().endswith(".so")
            and info.file_size >= 4
        ]
        so_infos.sort(key=lambda i: (i.file_size, i.filename))
        for info in so_infos:
            with inner_zf.open(info, "r") as handle:
                head = handle.read(4)
                if head == b"\x7fELF":
                    return info, head + handle.read()
        return None, None

    with zipfile.ZipFile(src, "r") as outer:
        apk_infos = [
            info for info in outer.infolist()
            if not info.is_dir()
            and _safe_archive_member(info.filename)
            and info.filename.lower().endswith(".apk")
        ]
        if not apk_infos:
            raise RuntimeError(f"xapk_extract_native_elf: no .apk entry in {src.name}")

        # Prioritize ABI split APKs (arm/x86/abi) first for fastest hit.
        def _abi_rank(info: zipfile.ZipInfo) -> tuple[int, int, str]:
            low = Path(info.filename).name.lower()
            is_abi = any(tok in low for tok in ("arm", "x86", "abi"))
            return (0 if is_abi else 1, info.file_size, info.filename)

        apk_infos.sort(key=_abi_rank)
        for apk_info in apk_infos:
            if apk_info.compress_type == zipfile.ZIP_STORED:
                # Zero-copy seek directly into the stored split APK Central Directory.
                with outer.open(apk_info, "r") as raw_apk:
                    try:
                        with zipfile.ZipFile(raw_apk, "r") as inner_zf:
                            found_info, payload = _scan_apk_for_elf(inner_zf)
                    except zipfile.BadZipFile:
                        found_info, payload = None, None
                if found_info is not None and payload is not None:
                    stage = Path(tempfile.mkdtemp(prefix="xapk_elf_"))
                    try:
                        out_path = stage / Path(found_info.filename).name
                        out_path.write_bytes(payload)
                        return _commit_cached_file("xapk_elf", src, out_path, out_path.name)
                    finally:
                        shutil.rmtree(stage, ignore_errors=True)
            else:
                stage = Path(tempfile.mkdtemp(prefix="xapk_split_"))
                try:
                    tmp_apk = stage / Path(apk_info.filename).name
                    with outer.open(apk_info, "r") as src_stream, tmp_apk.open("wb") as dst_stream:
                        shutil.copyfileobj(src_stream, dst_stream, length=1024 * 1024)
                    try:
                        with zipfile.ZipFile(tmp_apk, "r") as inner_zf:
                            found_info, payload = _scan_apk_for_elf(inner_zf)
                    except zipfile.BadZipFile:
                        found_info, payload = None, None
                    if found_info is not None and payload is not None:
                        out_path = stage / Path(found_info.filename).name
                        out_path.write_bytes(payload)
                        return _commit_cached_file("xapk_elf", src, out_path, out_path.name)
                finally:
                    shutil.rmtree(stage, ignore_errors=True)

    raise RuntimeError(f"xapk_extract_native_elf: no valid ELF .so found in {src.name}")


@REG.tool(tier="fast_static", cache_probe=_selective_cache_probe("targz_macho"))
def targz_extract_macho(
    f: Annotated[ArtifactPath, Domain("targz")],
) -> Annotated[ArtifactPath, Domain("macho")]:
    """Streaming tar.gz selective extraction of the first Mach-O binary (skips remaining archive)."""
    src = Path(str(f))
    hit = _selective_cached_file("targz_macho", src)
    if hit is not None:
        return str(hit)

    gz_handle = None
    try:
        try:
            import isal_stream  # noqa: PLC0415

            gz_handle = isal_stream.fast_gzip_open(src, "rb")
            tf_ctx = tarfile.open(fileobj=gz_handle, mode="r|")  # noqa: SIM115 -- entered on next line
        except ImportError:
            tf_ctx = tarfile.open(src, "r:gz")  # noqa: SIM115 -- entered on next line
        with tf_ctx as tf:
            for member in tf:
                if not member.isfile() or member.size < 4:
                    continue
                if not _safe_archive_member(member.name):
                    continue
                stream = tf.extractfile(member)
                if stream is None:
                    continue
                head = stream.read(4)
                if head not in _MACHO_MAGICS:
                    continue
                stage = Path(tempfile.mkdtemp(prefix="targz_macho_"))
                try:
                    out_path = stage / Path(member.name).name
                    with out_path.open("wb") as dst:
                        dst.write(head)
                        shutil.copyfileobj(stream, dst, length=1024 * 1024)
                    return _commit_cached_file("targz_macho", src, out_path, out_path.name)
                finally:
                    shutil.rmtree(stage, ignore_errors=True)
    finally:
        if gz_handle is not None:
            try:
                gz_handle.close()
            except OSError:
                pass

    raise RuntimeError(f"targz_extract_macho: no Mach-O binary found in {src.name}")


# --------------------------------------------------------------------------- #
# expansion: specialist vs generalist, and the semantic-output tags
# --------------------------------------------------------------------------- #


@REG.tool
def rz_bin_sections(
    f: Annotated[ArtifactPath, Domain("family:executable")],
) -> Annotated[SectionsDoc, NonEmpty(), OutDomain("{in0}:sections", allowed=frozenset({"pe:sections", "elf:sections", "macho:sections"}))]:
    """Reads PE, ELF, and Mach-O, so the output label follows the input."""
    return json.loads(_run(["rz-bin", "-j", "-S", str(f)]))


@REG.tool
def rz_bin_imports(
    f: Annotated[ArtifactPath, Domain("family:executable")],
) -> Annotated[ImportsDoc, NonEmpty(), OutDomain("{in0}:imports", allowed=frozenset({"pe:imports", "elf:imports", "macho:imports"}))]:
    return json.loads(_run(["rz-bin", "-j", "-i", str(f)]))


@REG.tool
def pefile_imports(f: Annotated[ArtifactPath, Domain("pe")]) -> Annotated[ImportsDoc, NonEmpty(), Domain("pe:imports")]:
    """PE only. Declared Domain("pe") so the planner cannot even bind an ELF."""
    import pefile as _pe  # noqa: PLC0415 -- lazy: ~30ms import, not on every run

    image = _pe.PE(str(f), fast_load=True)
    image.parse_data_directories(
        directories=[_pe.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
    )
    dumped: dict[str, list[str]] = {}
    for entry in getattr(image, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("utf-8", "replace") if entry.dll else "?"
        dumped[dll] = [
            item.name.decode("utf-8", "replace") if item.name else f"#{item.ordinal}"
            for item in entry.imports
        ]
    return ImportsDoc.from_dll_map(dumped)  # pefile's shape -> the shared ImportsDoc


@REG.tool
def pyelftools_sections(f: Annotated[ArtifactPath, Domain("elf")]) -> Annotated[SectionsDoc, NonEmpty(), Domain("elf:sections")]:
    """ELF only -- the mirror of pefile_imports."""
    from elftools.elf.constants import SH_FLAGS  # noqa: PLC0415
    from elftools.elf.elffile import ELFFile  # noqa: PLC0415

    with open(str(f), "rb") as handle:
        elf = ELFFile(handle)
        # perm must be filled here or the downstream W+X check is dead code:
        # rz_bin_sections supplies perm, so a consumer may not assume it is
        # empty for one producer and meaningful for the other.
        return SectionsDoc(
            sections=[
                SectionEntry(
                    name=section.name,
                    size=section.data_size,
                    vsize=section["sh_size"],
                    perm="r"
                    + ("w" if section["sh_flags"] & SH_FLAGS.SHF_WRITE else "")
                    + ("x" if section["sh_flags"] & SH_FLAGS.SHF_EXECINSTR else ""),
                )
                for section in elf.iter_sections()
            ]
        )


@REG.tool
def androguard_manifest(
    f: Annotated[ArtifactPath, Domain("apk")],
) -> Annotated[ManifestDoc, NonEmpty(), Domain("apk:manifest")]:
    from androguard.core.apk import APK  # noqa: PLC0415
    from loguru import logger  # noqa: PLC0415

    # androguard logs every AXML node at DEBUG. On a 143MB APK that is tens of
    # thousands of lines to stderr, which buries the planner's own log. Global
    # side effect, documented: this tool owns the process's loguru sinks.
    logger.remove()

    apk = APK(str(f))

    export_ns = "{http://schemas.android.com/apk/res/android}"
    manifest = apk.get_android_manifest_xml()
    application = manifest.find(".//application") if manifest is not None else None

    def flag(name: str) -> bool | None:
        """Tri-state on purpose: None = not declared, which is NOT false.

        Read from the <application> element directly; the by-tag helper picks an
        arbitrary node and its answer is not stable across calls.
        """
        raw = application.get(f"{export_ns}{name}") if application is not None else None
        if raw in (True, "true"):
            return True
        if raw in (False, "false"):
            return False
        return None

    try:
        target_sdk = int(apk.get_target_sdk_version() or 0) or None
    except (TypeError, ValueError):
        target_sdk = None

    exported: list[ExportedComponent] = []
    for element in manifest.iter():
        kind = str(element.tag).rsplit("}", 1)[-1]
        if kind not in ("activity", "service", "receiver", "provider"):
            continue
        # Read from THIS element. apk.get_attribute_value(tag, attr) takes no
        # element: it scans all nodes of that tag and returns whichever it finds
        # first, whose internal order is not stable -- that made the exported
        # count vary 6..23 between runs on the same file.
        raw_exported = element.get(f"{export_ns}exported")
        explicit = None if raw_exported is None else str(raw_exported).lower() == "true"
        has_filter = any(str(child.tag).endswith("intent-filter") for child in element)
        # Android 12+: exported defaults to true only when an intent-filter is
        # present and the attribute is absent. Keep both the raw fact and the
        # derived answer so a consumer can tell them apart.
        effective = explicit if explicit is not None else has_filter
        if effective:
            exported.append(
                ExportedComponent(
                    kind=kind,
                    name=str(element.get(f"{export_ns}name") or ""),
                    permission=element.get(f"{export_ns}permission"),
                    has_intent_filter=has_filter,
                    exported_explicit=explicit,
                )
            )

    return ManifestDoc(
        package=apk.get_package(),
        # Sorted at the producer: androguard builds these from sets, so the same
        # APK yields the same items in a different order per run. Unstable order
        # makes model_dump() differ, which silently breaks any doc comparison,
        # cache key or diff downstream.
        permissions=sorted(apk.get_permissions()),
        activities=sorted(apk.get_activities()),
        debuggable=flag("debuggable"),
        allow_backup=flag("allowBackup"),
        cleartext_traffic=flag("usesCleartextTraffic"),
        target_sdk=target_sdk,
        exported_components=sorted(exported, key=lambda c: (c.kind, c.name)),
    )


@REG.tool
def pypdf_text(f: Annotated[ArtifactPath, Domain("pdf")]) -> Annotated[TextDoc, NonEmpty(), Domain("pdf")]:
    from pypdf import PdfReader  # noqa: PLC0415

    reader = PdfReader(str(f))
    return "\n".join((page.extract_text() or "") for page in reader.pages)


def _find_ghidra_headless() -> str | None:
    """GHIDRA_HOME first, then the usual install roots. None = no node."""
    candidates: list[Path] = []
    home = os.environ.get("GHIDRA_HOME")
    if home:
        candidates.append(Path(home) / "support" / "analyzeHeadless.bat")
    for root in (
        Path(os.environ.get("LOCALAPPDATA", ".")) / "tools",
        Path(os.environ.get("USERPROFILE", ".")) / "tools",
        Path("C:/Program Files"),
        Path("C:/tools"),
    ):
        candidates.extend(sorted(root.glob("ghidra_*/support/analyzeHeadless.bat")))
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    found = shutil.which("analyzeHeadless")
    return found


GHIDRA_HEADLESS = _find_ghidra_headless()
GHIDRA_SCRIPT = Path(__file__).with_name("ghidra_scripts") / "DumpFunctions.java"
# Guards learned from measurement: 3.3KB -> 6.4s, 92MB -> still running at 15min.
# The timeout is the real protection; the size cap fails fast on absurd inputs.
GHIDRA_TIMEOUT_S = config.settings().ghidra.timeout_s
# Bump when the extracted schema changes. It must cover EVERY derived artifact:
# the JSON export AND the Ghidra project. Versioning only the JSON left a stale
# project that answered a fresh request in 13s with old, untruncated results.
GHIDRA_CACHE_VERSION = "v2"
GHIDRA_MAX_MB = config.settings().ghidra.max_mb


def _ghidra_cache_file(src: Path) -> Path:
    from hashing import fingerprint  # noqa: PLC0415

    # v2: the v1 entries predate the `truncated` flag, so a cache hit would
    # report False for an analysis that was actually cut short. A schema change
    # must invalidate the cache, not be papered over by it.
    return (
        Path(tempfile.gettempdir()) / "rg_cache"
        / f"ghidra_{GHIDRA_CACHE_VERSION}_{fingerprint(src).replace(':', '_')}.json"
    )


def _ghidra_cached(sample: str) -> bool:
    try:
        return cache.is_fresh(_ghidra_cache_file(Path(str(sample))))
    except OSError:
        return False


def ghidra_functions(f: Annotated[ArtifactPath, Domain("family:executable")]) -> Annotated[FunctionsDoc, NonEmpty(), Domain("family:executable")]:
    """Ghidra headless analysis. Registered only when Ghidra is actually present.

    The post-script is Java: Ghidra compiles it on the fly, so no Jython/PyGhidra
    environment is needed. Measured on a 3.3KB .so: ~8s cold, ~0s cached.
    """
    from hashing import fingerprint  # noqa: PLC0415
    from models import FunctionsDoc  # noqa: PLC0415

    src = Path(str(f))
    started = time.perf_counter()
    size_mb = src.stat().st_size / (1024 * 1024)
    if size_mb > GHIDRA_MAX_MB:
        # Fail fast and say why: a 92MB binary would otherwise hang the executor
        # for minutes past any budget the caller set.
        raise RuntimeError(
            f"ghidra: {src.name} is {size_mb:.0f}MB, above the {GHIDRA_MAX_MB:.0f}MB cap"
        )
    cached = _ghidra_cache_file(src)
    if cache.is_fresh(cached):
        cache.touch(cached)
        return FunctionsDoc.model_validate_json(cached.read_text(encoding="utf-8"))

    work = (
        Path(tempfile.gettempdir()) / "rg_cache" / f"ghidra_{GHIDRA_CACHE_VERSION}_projects"
        / fingerprint(src).replace(":", "_")
    )
    if cached.exists():
        # Expired JSON must take its project with it: reusing a stale project is
        # exactly how a "fresh" run returned 13s results from old analysis.
        cache.evict([cached, work])
    cache.maybe_cleanup()  # adaptive: a slow sweep self-throttles instead of repeating
    work.mkdir(parents=True, exist_ok=True)
    out = work / "functions.json"
    env = dict(os.environ, RG_GHIDRA_OUT=str(out))
    try:
        proc = subprocess.run(
            ["cmd", "/c", GHIDRA_HEADLESS, str(work), "proj", "-import", str(src),
             "-scriptPath", str(GHIDRA_SCRIPT.parent),
             "-preScript", "DisableSlowAnalyzers.java",
             "-postScript", GHIDRA_SCRIPT.name,
             "-analysisTimeoutPerFile", str(int(GHIDRA_TIMEOUT_S)),
             "-deleteProject"],
            capture_output=True, text=True, timeout=GHIDRA_TIMEOUT_S + 120, env=env,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"ghidra: analysis of {src.name} exceeded {GHIDRA_TIMEOUT_S:.0f}s"
        ) from exc
    if not out.is_file():
        tail = (proc.stdout or proc.stderr or "").strip().splitlines()[-3:]
        raise RuntimeError(f"ghidra produced no output (rc={proc.returncode}): {' | '.join(tail)[:200]}")
    doc = FunctionsDoc.model_validate_json(out.read_text(encoding="utf-8"))
    # The analysis cap stops work but the script still runs, so the function list
    # may be partial. Two independent signals, because Ghidra's wording changes
    # between versions: the log, and simply having burned the whole cap.
    combined = f"{proc.stdout}\n{proc.stderr}".lower()
    elapsed = time.perf_counter() - started
    if (
        "timed out" in combined
        or "timeout" in combined
        or "analysis stopped" in combined
        or elapsed >= GHIDRA_TIMEOUT_S
    ):
        doc.truncated = True
    cached.parent.mkdir(parents=True, exist_ok=True)
    cached.write_text(doc.model_dump_json(), encoding="utf-8")
    return doc


if GHIDRA_HEADLESS is None:
    TOOL_COST.pop("ghidra_functions", None)
    TOOL_P90["ghidra_functions"] = None
else:
    REG.tool(
        tier="heavy_static", cache_probe=_ghidra_cached
    )(ghidra_functions)


def _find_capa_rules() -> str | None:
    """capa ships no rules, and capa 10 also needs a FLIRT signature pack that it
    does not fetch. Without both, `capa -j` exits non-zero and prints nothing, so
    the node must not exist at all."""
    candidates = []
    env = os.environ.get("CAPA_RULES")
    if env:
        candidates.append(Path(env))
    home = Path(os.environ.get("USERPROFILE", "."))
    vendor_rules = Path(__file__).resolve().parent / "vendor" / "capa-rules"
    candidates += [vendor_rules, home / ".capa" / "rules", home / "tools" / "capa-rules", home / "tools" / "capa-rules" / "rules"]
    for path in candidates:
        if path.is_dir() and any(path.rglob("*.yml")):
            return str(path)
    return None


def _find_capa_sigs() -> str | None:
    candidates = []
    env = os.environ.get("CAPA_SIGNATURES")
    if env:
        candidates.append(Path(env))
    home = Path(os.environ.get("USERPROFILE", "."))
    local = Path(os.environ.get("LOCALAPPDATA", "."))
    candidates += [
        home / "tools" / "capa-sigs",
        home / "tools" / "capa-signatures",
        home / ".capa" / "sigs",
        local / "flare" / "capa" / "sigs",
        local / "flare" / "capa" / "signatures",
    ]
    for path in candidates:
        if path.is_dir() and (any(path.rglob("*.sig")) or any(path.rglob("*.pat"))):
            return str(path)
    return None


def _find_managed_binary(name: str) -> str | None:
    try:
        import setup_tools  # noqa: PLC0415

        return setup_tools.find_installed_binary(name)
    except Exception:  # noqa: BLE001
        return None


_VENDOR_DIE = Path(__file__).resolve().parent / "vendor" / "die" / "diec.exe"
DIE_EXE = (
    shutil.which("diec")
    or (str(_VENDOR_DIE) if _VENDOR_DIE.is_file() else None)
    or _find_managed_binary("diec")
)
CAPA_EXE = shutil.which("capa") or _find_managed_binary("capa")
CAPA_RULES = _find_capa_rules()
CAPA_SIGS = _find_capa_sigs()


def _tool_cache_file(src: Path, tool: str) -> Path:
    from hashing import fingerprint  # noqa: PLC0415

    return (
        Path(tempfile.gettempdir()) / "rg_cache"
        / f"{tool}_{fingerprint(src).replace(':', '_')}.json"
    )


def _cached_probe(tool: str):
    def probe(sample: str) -> bool:
        try:
            return cache.is_fresh(_tool_cache_file(Path(str(sample)), tool))
        except OSError:
            return False

    return probe


def _store_json(src: Path, tool: str, payload: dict) -> None:
    target = _tool_cache_file(src, tool)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")


def _load_json(src: Path, tool: str) -> dict | None:
    target = _tool_cache_file(src, tool)
    if not cache.is_fresh(target):
        return None
    cache.touch(target)
    try:
        return json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


DIE_SEVERE = frozenset({"packer", "protector", "crypt", "installer", "sfx", "obfuscator"})


def die_scan(f: Annotated[ArtifactPath, Domain("artifact")]) -> Annotated[PackingDoc, NonEmpty(), Domain("artifact")]:
    """Detect It Easy: packer/protector/compiler. Sub-second, runs on any format.

    A packed binary makes deep static analysis close to worthless, so this is the
    cheapest possible gate before spending 330s on Ghidra. It answers "is this
    packed", not "is this safe" -- hence its own document type.
    """
    src = Path(str(f))
    payload = _load_json(src, "die")
    if payload is None:
        payload = json.loads(_run([DIE_EXE, "-j", str(src)], timeout=120))
        _store_json(src, "die", payload)

    values: list[dict] = []
    for detect in payload.get("detects", []):
        values.extend(detect.get("values") or [])
    filetype = (payload.get("detects") or [{}])[0].get("filetype", "")

    flagged = [v for v in values if str(v.get("type", "")).lower() in DIE_SEVERE]
    signatures = sorted({f"{v.get('type')}:{v.get('name', '')}" for v in flagged})
    return PackingDoc(filetype=filetype, packed=bool(flagged), signatures=signatures)


CAPA_SCOPE = {"anti-analysis": "high", "data-manipulation": "medium", "communication": "medium",
              "load-code": "high", "persistence": "medium", "execution": "low"}


def capa_scan(f: Annotated[ArtifactPath, Domain("family:executable")]) -> Annotated[FindingsDoc, Domain("artifact")]:
    """capa capability rules. Needs an external rule set (see _find_capa_rules)."""
    from models import FindingsDoc  # noqa: PLC0415

    src = Path(str(f))
    payload = _load_json(src, "capa")
    if payload is None:
        raw = _run(
            [CAPA_EXE, "-q", "-j", "-r", CAPA_RULES, "-s", CAPA_SIGS, str(src)],
            timeout=600,
        )
        payload = json.loads(raw)
        _store_json(src, "capa", payload)

    findings: list[Finding] = []
    for rule in (payload.get("rules") or {}).values():
        meta = rule.get("meta") or {}
        name = meta.get("name") or "unnamed"
        namespace = str(meta.get("namespace") or "")
        top = namespace.split("/")[0] if namespace else ""
        findings.append(Finding(
            rule=f"capa.{top or 'capability'}",
            severity=CAPA_SCOPE.get(top, "low"),
            message=name,
            evidence={"namespace": namespace, "scope": meta.get("scope")},
        ))
    findings.sort(key=lambda finding: finding.rule)
    return FindingsDoc(findings=findings)


if DIE_EXE is not None:
    REG.tool(tier="fast_static", cache_probe=_cached_probe("die"))(die_scan)
else:
    TOOL_COST.pop("die_scan", None)
    TOOL_P90["die_scan"] = None

if CAPA_EXE is not None and CAPA_RULES is not None and CAPA_SIGS is not None:
    REG.tool(tier="fast_static", cache_probe=_cached_probe("capa"))(capa_scan)
else:
    TOOL_COST.pop("capa_scan", None)
    TOOL_P90["capa_scan"] = None


if __name__ == "__main__":
    print(f"registered {len(REG.nodes)} nodes, {len(REG.adapters)} adapters")
    for node in REG.nodes.values():
        from typed_graph import type_name

        print(f"  {node.name:16s} {[type_name(t) for t in node.ins]} -> {type_name(node.out)} "
              f"card>={node.cardinality_min}")
