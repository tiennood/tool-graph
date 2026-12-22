"""jvm_bytecode_analyzer.py -- Zero-copy JAR/WAR/Java .class constant-pool & manifest analyzer.

Parses standalone JVM `.class` files (`0xCAFEBABE`, `major_version >= 45`) and
JAR/WAR/EAR ZIP archives (`PK\\x03\\x04`) directly in memory using `mmap`,
pre-compiled `struct.Struct.unpack_from`, and Intel ISA-L DEFLATE (`isal_stream`
with `zlib` fallback) — zero `javap`/JVM subprocess spawns.
"""
import mmap
import os
import re
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Annotated

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

try:
    import isal_stream as _isal_stream
except ImportError:  # pragma: no cover - clean stdlib fallback
    _isal_stream = None

# Register fast content-first magic prefixes (both JAR/WAR ZIP and standalone .class).
tools_re.MAGIC.setdefault("jar", (b"PK\x03\x04", b"\xca\xfe\xba\xbe"))

_CLASS_MAGIC = b"\xca\xfe\xba\xbe"
_ZIP_MAGIC = b"PK\x03\x04"
_ZIP_EOCD_SIG = b"PK\x05\x06"
_ZIP_CD_SIG = b"PK\x01\x02"
_ZIP_LFH_SIG = b"PK\x03\x04"

_CLASS_HDR = struct.Struct(">4sHHH")
_U16_BE = struct.Struct(">H")
_U16_U16_BE = struct.Struct(">HH")
_ZIP_EOCD_STRUCT = struct.Struct("<4sHHHHIIH")
_ZIP_CD_STRUCT = struct.Struct("<4sHHHHHHIIIHHHHHII")
_ZIP_LFH_STRUCT = struct.Struct("<4sHHHHHIIIHH")

# JVMS Table 4.4-A fixed payload lengths for tags we skip past without storing.
_CP_SKIP_BYTES: dict[int, int] = {
    3: 4,   # CONSTANT_Integer
    4: 4,   # CONSTANT_Float
    5: 8,   # CONSTANT_Long (2 slots)
    6: 8,   # CONSTANT_Double (2 slots)
    9: 4,   # CONSTANT_Fieldref
    15: 3,  # CONSTANT_MethodHandle
    16: 2,  # CONSTANT_MethodType
    17: 4,  # CONSTANT_Dynamic
    18: 4,  # CONSTANT_InvokeDynamic
    19: 2,  # CONSTANT_Module
    20: 2,  # CONSTANT_Package
}

_MAX_JAR_CLASSES = 128
_MAX_CLASS_BYTES = 512 * 1024
_MAX_TOTAL_DECOMPRESSED = 4 * 1024 * 1024

_EXEC_OWNERS: dict[str, frozenset[str]] = {
    "java/lang/Runtime": frozenset({"exec"}),
    "java/lang/ProcessBuilder": frozenset({"<init>", "start", "command"}),
    "java/lang/ProcessImpl": frozenset({"start"}),
    "java/lang/UNIXProcess": frozenset({"<init>", "forkAndExec"}),
}
_JNDI_OWNERS: dict[str, frozenset[str]] = {
    "javax/naming/InitialContext": frozenset({"lookup", "lookupLink", "doLookup"}),
    "javax/naming/Context": frozenset({"lookup", "lookupLink"}),
    "javax/naming/directory/InitialDirContext": frozenset({"lookup", "lookupLink", "search"}),
}
_CLASSLOADER_OWNERS: dict[str, frozenset[str]] = {
    "java/net/URLClassLoader": frozenset({"<init>", "newInstance", "loadClass"}),
    "java/lang/ClassLoader": frozenset({"defineClass"}),
    "sun/misc/Unsafe": frozenset({"defineClass", "defineAnonymousClass"}),
    "jdk/internal/misc/Unsafe": frozenset({"defineClass", "defineAnonymousClass"}),
}
_SCRIPT_OWNERS: dict[str, frozenset[str]] = {
    "javax/script/ScriptEngineManager": frozenset({"<init>", "getEngineByName", "getEngineByExtension", "getEngineByMimeType"}),
    "javax/script/ScriptEngine": frozenset({"eval"}),
}
_DESER_OWNERS: dict[str, frozenset[str]] = {
    "java/io/ObjectInputStream": frozenset({"readObject", "readUnshared"}),
    "java/beans/XMLDecoder": frozenset({"readObject"}),
}
_NATIVE_OWNERS: dict[str, frozenset[str]] = {
    "java/lang/System": frozenset({"load", "loadLibrary"}),
    "java/lang/Runtime": frozenset({"load", "loadLibrary"}),
}
_JNDI_URI_RE = re.compile(r"(?:\$\{jndi:|(?:ldaps?|rmi|iiop)://[^\s'\"<>]{3,120})", re.IGNORECASE)
_EXTERNAL_CP_RE = re.compile(r"(?:https?://|ftp://|\\\\[^\s]+)", re.IGNORECASE)


def _inflate_raw(data: bytes | memoryview) -> bytes:
    if _isal_stream is not None:
        return _isal_stream.fast_decompress(data, wbits=-15)
    return zlib.decompress(data, -15)


class _JvmAccumulator:
    __slots__ = (
        "classes_scanned",
        "exec_hits",
        "jndi_hits",
        "classloader_hits",
        "script_hits",
        "deser_hits",
        "native_hits",
        "embedded_native_libs",
        "manifest_agents",
        "manifest_redefine",
        "manifest_ext_cp",
    )

    def __init__(self) -> None:
        self.classes_scanned = 0
        self.exec_hits: set[str] = set()
        self.jndi_hits: set[str] = set()
        self.classloader_hits: set[str] = set()
        self.script_hits: set[str] = set()
        self.deser_hits: set[str] = set()
        self.native_hits: set[str] = set()
        self.embedded_native_libs: list[str] = []
        self.manifest_agents: list[str] = []
        self.manifest_redefine = False
        self.manifest_ext_cp: list[str] = []

    def inspect_class_bytes(self, buf: bytes | memoryview | mmap.mmap) -> bool:
        n = len(buf)
        if n < 10:
            return False
        magic, _minor, major, cp_count = _CLASS_HDR.unpack_from(buf, 0)
        # Reject Mach-O Universal FAT (0xCAFEBABE with nfat_arch <= 32 -> major <= 32).
        if magic != _CLASS_MAGIC or major < 45 or major > 120 or cp_count < 1:
            return False

        utf8: dict[int, bytes] = {}
        class_name_idx: dict[int, int] = {}
        nat: dict[int, tuple[int, int]] = {}
        method_refs: list[tuple[int, int]] = []
        string_refs: list[int] = []

        pos = 10
        idx = 1
        unpack_u16 = _U16_BE.unpack_from
        unpack_u16_u16 = _U16_U16_BE.unpack_from

        while idx < cp_count:
            if pos >= n:
                break
            tag = buf[pos]
            pos += 1
            if tag == 1:  # CONSTANT_Utf8
                if pos + 2 > n:
                    break
                ln = unpack_u16(buf, pos)[0]
                pos += 2
                if pos + ln > n:
                    break
                # Keep bytes (decode lazily only for matched symbols/strings).
                utf8[idx] = bytes(buf[pos : pos + ln])
                pos += ln
                idx += 1
            elif tag == 7:  # CONSTANT_Class
                if pos + 2 > n:
                    break
                class_name_idx[idx] = unpack_u16(buf, pos)[0]
                pos += 2
                idx += 1
            elif tag == 8:  # CONSTANT_String
                if pos + 2 > n:
                    break
                string_refs.append(unpack_u16(buf, pos)[0])
                pos += 2
                idx += 1
            elif tag == 10 or tag == 11:  # CONSTANT_Methodref / CONSTANT_InterfaceMethodref
                if pos + 4 > n:
                    break
                method_refs.append(unpack_u16_u16(buf, pos))
                pos += 4
                idx += 1
            elif tag == 12:  # CONSTANT_NameAndType
                if pos + 4 > n:
                    break
                nat[idx] = unpack_u16_u16(buf, pos)
                pos += 4
                idx += 1
            else:
                skip = _CP_SKIP_BYTES.get(tag)
                if skip is None or pos + skip > n:
                    break
                pos += skip
                idx += 2 if (tag == 5 or tag == 6) else 1

        self.classes_scanned += 1

        # Resolve symbolic method references.
        for cls_idx, nat_idx in method_refs:
            cname_i = class_name_idx.get(cls_idx)
            nt = nat.get(nat_idx)
            if cname_i is None or nt is None:
                continue
            raw_owner = utf8.get(cname_i)
            raw_meth = utf8.get(nt[0])
            if not raw_owner or not raw_meth:
                continue
            owner = raw_owner.decode("utf-8", "replace")
            meth = raw_meth.decode("utf-8", "replace")
            if meth in _EXEC_OWNERS.get(owner, ()):
                self.exec_hits.add(f"{owner}.{meth}")
            elif meth in _JNDI_OWNERS.get(owner, ()):
                self.jndi_hits.add(f"{owner}.{meth}")
            elif meth in _CLASSLOADER_OWNERS.get(owner, ()):
                self.classloader_hits.add(f"{owner}.{meth}")
            elif meth in _SCRIPT_OWNERS.get(owner, ()):
                self.script_hits.add(f"{owner}.{meth}")
            elif meth in _DESER_OWNERS.get(owner, ()):
                self.deser_hits.add(f"{owner}.{meth}")
            elif meth in _NATIVE_OWNERS.get(owner, ()):
                self.native_hits.add(f"{owner}.{meth}")

        # Inspect CONSTANT_String literals for JNDI/LDAP/RMI lookup strings.
        for s_idx in string_refs:
            raw_s = utf8.get(s_idx)
            if not raw_s or len(raw_s) < 6:
                continue
            if b"jndi:" in raw_s.lower() or b"://" in raw_s:
                s_val = raw_s.decode("utf-8", "replace")
                m = _JNDI_URI_RE.search(s_val)
                if m:
                    self.jndi_hits.add(m.group(0)[:100])

        return True

    def inspect_manifest(self, raw: bytes) -> None:
        text = raw.decode("utf-8", "replace")
        # Unfold JAR manifest continuation lines (CRLF/LF + single space).
        unfolded = re.sub(r"\r?\n ", "", text)
        for line in unfolded.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            kl = k.strip().lower()
            val = v.strip()
            if not val:
                continue
            if kl in ("premain-class", "agent-class", "launcher-agent-class"):
                self.manifest_agents.append(f"{k.strip()}: {val}")
            elif kl in ("can-redefine-classes", "can-retransform-classes") and val.lower() == "true":
                self.manifest_redefine = True
            elif kl == "class-path":
                for m in _EXTERNAL_CP_RE.finditer(val):
                    self.manifest_ext_cp.append(m.group(0)[:120])

    def to_findings(self) -> FindingsDoc:
        findings: list[Finding] = []
        if self.exec_hits:
            findings.append(Finding(
                rule="jvm.exec.runtime_process",
                severity="high",
                message="JVM bytecode invokes OS process execution (Runtime.exec / ProcessBuilder)",
                evidence={"apis": sorted(self.exec_hits)[:10], "classes_scanned": self.classes_scanned},
            ))
        if self.jndi_hits:
            findings.append(Finding(
                rule="jvm.jndi.lookup",
                severity="high",
                message="JVM bytecode references JNDI lookup or remote LDAP/RMI URI (Log4Shell/JNDI vector)",
                evidence={"refs": sorted(self.jndi_hits)[:10], "classes_scanned": self.classes_scanned},
            ))
        if self.script_hits:
            findings.append(Finding(
                rule="jvm.script.engine",
                severity="high",
                message="JVM bytecode invokes dynamic script evaluation (ScriptEngineManager/ScriptEngine)",
                evidence={"apis": sorted(self.script_hits)[:10]},
            ))
        if self.classloader_hits:
            findings.append(Finding(
                rule="jvm.classloader.dynamic",
                severity="high" if any("define" in h for h in self.classloader_hits) else "medium",
                message="JVM bytecode performs dynamic class loading (URLClassLoader / defineClass)",
                evidence={"apis": sorted(self.classloader_hits)[:10]},
            ))
        if self.manifest_ext_cp:
            findings.append(Finding(
                rule="jvm.manifest.external_classpath",
                severity="high",
                message="META-INF/MANIFEST.MF Class-Path references remote HTTP/FTP/UNC location",
                evidence={"entries": sorted(set(self.manifest_ext_cp))[:5]},
            ))
        if self.manifest_agents:
            findings.append(Finding(
                rule="jvm.manifest.agent",
                severity="high" if self.manifest_redefine else "medium",
                message="META-INF/MANIFEST.MF declares Java instrumentation agent entrypoint",
                evidence={"agents": self.manifest_agents[:5], "can_redefine": self.manifest_redefine},
            ))
        if self.deser_hits:
            findings.append(Finding(
                rule="jvm.deserialization.gadget",
                severity="medium",
                message="JVM bytecode invokes Java object deserialization (ObjectInputStream / XMLDecoder)",
                evidence={"apis": sorted(self.deser_hits)[:10]},
            ))
        if self.native_hits or self.embedded_native_libs:
            findings.append(Finding(
                rule="jvm.native.load",
                severity="medium",
                message="JVM archive loads or bundles native JNI libraries",
                evidence={
                    "apis": sorted(self.native_hits)[:5],
                    "native_libs": sorted(self.embedded_native_libs)[:10],
                },
            ))
        return FindingsDoc(findings=findings, authority="format")


def _scan_jar_mmap(mm: mmap.mmap, file_size: int, acc: _JvmAccumulator) -> bool:
    """Fast zero-copy mmap ZIP Central Directory scan; returns False if ZIP64 fallback needed."""
    search_start = max(0, file_size - 65557)
    eocd_off = mm.rfind(_ZIP_EOCD_SIG, search_start, file_size)
    if eocd_off < 0 or eocd_off + 22 > file_size:
        return False
    _sig, _d1, _d2, _ent_disk, total_entries, cd_size, cd_off, _clen = _ZIP_EOCD_STRUCT.unpack_from(mm, eocd_off)
    if total_entries == 0xFFFF or cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF:
        return False
    if cd_off + cd_size > file_size:
        return False

    manifest_entry: tuple[int, int, int, int] | None = None
    class_entries: list[tuple[int, int, int, int, str]] = []

    pos = cd_off
    cd_end = cd_off + cd_size
    unpack_cd = _ZIP_CD_STRUCT.unpack_from
    for _ in range(total_entries):
        if pos + 46 > cd_end:
            break
        (
            csig, _vm, _vn, _flags, method, _mt, _md, _crc,
            comp_sz, uncomp_sz, name_len, extra_len, comment_len,
            _ds, _ia, _ea, lfh_off,
        ) = unpack_cd(mm, pos)
        if csig != _ZIP_CD_SIG:
            break
        name_start = pos + 46
        name_end = name_start + name_len
        if name_end > cd_end:
            break
        raw_name = mm[name_start:name_end]
        pos = name_end + extra_len + comment_len
        if raw_name.endswith(b"/"):
            continue
        low = raw_name.lower()
        if low == b"meta-inf/manifest.mf":
            manifest_entry = (method, comp_sz, uncomp_sz, lfh_off)
        elif low.endswith(b".class"):
            if uncomp_sz <= _MAX_CLASS_BYTES and len(class_entries) < _MAX_JAR_CLASSES:
                class_entries.append((method, comp_sz, uncomp_sz, lfh_off, raw_name.decode("utf-8", "replace")))
        elif low.endswith((b".dll", b".so", b".dylib")) and len(acc.embedded_native_libs) < 20:
            acc.embedded_native_libs.append(raw_name.decode("utf-8", "replace"))

    def _read_entry(method: int, comp_sz: int, lfh_off: int) -> bytes | None:
        if lfh_off + 30 > file_size:
            return None
        lsig, *_rest, l_nlen, l_elen = _ZIP_LFH_STRUCT.unpack_from(mm, lfh_off)
        if lsig != _ZIP_LFH_SIG:
            return None
        data_off = lfh_off + 30 + l_nlen + l_elen
        if data_off + comp_sz > file_size:
            return None
        if method == 0:
            return mm[data_off : data_off + comp_sz]
        if method == 8:
            mv = memoryview(mm)
            try:
                return _inflate_raw(mv[data_off : data_off + comp_sz])
            except Exception:
                return None
            finally:
                mv.release()
        return None

    if manifest_entry is not None:
        m_method, m_comp, m_uncomp, m_lfh = manifest_entry
        if m_uncomp <= 256 * 1024:
            m_bytes = _read_entry(m_method, m_comp, m_lfh)
            if m_bytes:
                acc.inspect_manifest(m_bytes)

    total_decomp = 0
    for method, comp_sz, uncomp_sz, lfh_off, _cname in class_entries:
        if total_decomp + uncomp_sz > _MAX_TOTAL_DECOMPRESSED:
            break
        blob = _read_entry(method, comp_sz, lfh_off)
        if blob is not None:
            total_decomp += len(blob)
            acc.inspect_class_bytes(blob)

    return True


def _scan_jar_zipfile(path: Path, acc: _JvmAccumulator) -> None:
    """Fallback for ZIP64 or non-standard JARs."""
    with zipfile.ZipFile(path, "r") as zf:
        total_decomp = 0
        scanned = 0
        for info in zf.infolist():
            if info.is_dir():
                continue
            low = info.filename.lower()
            if low == "meta-inf/manifest.mf" and info.file_size <= 256 * 1024:
                acc.inspect_manifest(zf.read(info))
            elif low.endswith(".class") and scanned < _MAX_JAR_CLASSES and info.file_size <= _MAX_CLASS_BYTES:
                if total_decomp + info.file_size > _MAX_TOTAL_DECOMPRESSED:
                    continue
                blob = zf.read(info)
                total_decomp += len(blob)
                scanned += 1
                acc.inspect_class_bytes(blob)
            elif low.endswith((".dll", ".so", ".dylib")) and len(acc.embedded_native_libs) < 20:
                acc.embedded_native_libs.append(info.filename)


@REG.tool
def audit_jvm_archive(
    f: Annotated[tools_re.ArtifactPath, Domain("jar")],
) -> Annotated[FindingsDoc, Domain("findings:jar")]:
    """Format-authoritative zero-copy JAR/WAR/Java .class constant-pool & manifest audit."""
    path = Path(str(f))
    fd = os.open(os.fspath(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        file_size = os.fstat(fd).st_size
        if file_size < 10:
            raise RuntimeError(f"audit_jvm_archive: {path.name} too small ({file_size}B < 10B)")
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
    except Exception:
        os.close(fd)
        raise

    acc = _JvmAccumulator()
    needs_zipfile_fallback = False
    try:
        head4 = mm[:4]
        if head4 == _CLASS_MAGIC:
            if not acc.inspect_class_bytes(mm):
                raise RuntimeError(
                    f"audit_jvm_archive: {path.name} has 0xCAFEBABE magic but invalid JVM class header"
                )
        elif head4 == _ZIP_MAGIC:
            if not _scan_jar_mmap(mm, file_size, acc):
                needs_zipfile_fallback = True
        else:
            raise RuntimeError(f"audit_jvm_archive: {path.name} is neither a JAR/ZIP nor a JVM .class file")
    finally:
        mm.close()
        os.close(fd)

    if needs_zipfile_fallback:
        try:
            _scan_jar_zipfile(path, acc)
        except zipfile.BadZipFile as exc:
            raise RuntimeError(f"audit_jvm_archive: corrupt JAR/ZIP {path.name}: {exc}") from exc

    return acc.to_findings()


# Measured empirically in latency_ledger.jsonl (zero hardcoded p90s).
tools_re.TOOL_P90["audit_jvm_archive"] = None
