"""archive_deep_carver.py -- Zero-subprocess streaming .deb / .tar.gz / .tar.xz / .tar.zst / .tar.bz2 auditor.

Streams Unix packages and compressed tarballs directly in memory using stdlib C
`lzma`/`bz2`/`tarfile`, installed C `zstandard` (lazy-loaded), and `isal_stream`
(Intel ISA-L DEFLATE) with a strict 64 MiB anti-decompression-bomb cap.
"""
import bz2
import gzip
import importlib
import io
import lzma
import re
import struct
import tarfile
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

try:
    import isal_stream as _isal_stream
except ImportError:  # pragma: no cover - clean stdlib fallback
    _isal_stream = None

tools_re.SEMANTIC_DOMAINS.setdefault("unix_archive", "family:archive")
tools_re.MAGIC.setdefault(
    "unix_archive",
    (
        b"!<arch>\n",
        b"\xfd7zXZ\x00",
        b"\x28\xb5\x2f\xfd",
        b"BZh",
        b"\x1f\x8b",
    ),
)

_AR_MAGIC = b"!<arch>\n"
_XZ_MAGIC = b"\xfd7zXZ\x00"
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_BZ2_MAGIC = b"BZh"
_GZIP_MAGIC = b"\x1f\x8b"

_MAX_STREAM_BYTES = 64 * 1024 * 1024
_MAX_TAR_MEMBERS = 4096
_MAX_SCRIPT_BYTES = 256 * 1024
_MAX_ELF_HEADER_BYTES = 4096
_MAX_ELF_CHECKS = 32

_ZSTD_LOCK = threading.Lock()
_ZSTD_MOD: Any = None
_ZSTD_PROBED = False

_MAINTAINER_SCRIPTS = frozenset({"preinst", "postinst", "prerm", "postrm", "config"})
_SENSITIVE_PATHS = (
    "etc/ld.so.preload",
    "etc/sudoers",
    "etc/cron.d/",
    "etc/crontab",
    "etc/cron.hourly/",
    "etc/cron.daily/",
    "etc/cron.weekly/",
    "etc/cron.monthly/",
    "var/spool/cron/",
    "etc/shadow",
    "root/.ssh/",
    ".ssh/authorized_keys",
    "etc/systemd/system/",
    "lib/systemd/system/",
    "usr/lib/systemd/system/",
    "etc/init.d/",
    "etc/rc.local",
)
_SCRIPT_EXTS = (
    ".sh", ".bash", ".zsh", ".ksh", ".ps1", ".bat", ".cmd", ".vbs",
    ".js", ".mjs", ".cjs", ".py", ".pl", ".rb", ".php", ".service", ".timer",
)
_PAYLOAD_SCRIPT_RE = re.compile(
    r"(?:(?:curl|wget|fetch)\b[^\n|]{0,160}\|\s*(?:sh|bash|ash|dash|zsh)\b"
    r"|base64\s+-d[^\n|]{0,100}\|\s*(?:sh|bash)\b"
    r"|/dev/tcp/|\b(?:nc|ncat)\b[^\n]{0,40}\s-e\s|bash\s+-i\s+>&"
    r"|powershell[^\n]{0,80}-(?:enc|encodedcommand)\b|\bchild_process\b|\bexecSync\s*\()",
    re.IGNORECASE,
)
_PERSIST_CONTENT_RE = re.compile(
    r"(?:@reboot|\bExecStart(?:Pre|Post)?\s*=[^\n]*(?:/tmp/|/dev/shm/|curl|wget|/bin/sh\s+-c|bash\s+-c|base64|nc\s))",
    re.IGNORECASE,
)
_SUSPICIOUS_SCRIPT_RE = re.compile(
    r"(?:(?:curl|wget)\s+[^\n|]{3,160}\|\s*(?:ba)?sh\b"
    r"|chmod\s+(?:\+s|[2467][0-7]{3})\b"
    r"|/etc/ld\.so\.preload"
    r"|/etc/cron(?:\.d/|tab)"
    r"|authorized_keys"
    r"|base64\s+-d\b[^\n|]{0,80}\|\s*(?:ba)?sh\b"
    r"|\bnc\s+-e\s+"
    r"|bash\s+-i\s+>&"
    r"|/dev/tcp/"
    r"|python[23]?\s+-c\s+)",
    re.IGNORECASE,
)


def _get_zstd() -> Any:
    global _ZSTD_MOD, _ZSTD_PROBED
    if _ZSTD_PROBED:
        return _ZSTD_MOD
    with _ZSTD_LOCK:
        if not _ZSTD_PROBED:
            try:
                _ZSTD_MOD = importlib.import_module("zstandard")
            except ImportError:
                _ZSTD_MOD = None
            _ZSTD_PROBED = True
    return _ZSTD_MOD


class _DecompressionCapExceeded(Exception):
    pass


class _BoundedStream:
    """Wraps a readable binary stream with a hard cumulative byte cap."""

    __slots__ = ("_raw", "_cap", "_read_total")

    def __init__(self, raw: Any, cap: int = _MAX_STREAM_BYTES) -> None:
        self._raw = raw
        self._cap = cap
        self._read_total = 0

    def read(self, size: int = -1) -> bytes:
        rem = self._cap - self._read_total
        if rem <= 0:
            # Probe 1 byte to distinguish exact-cap EOF from overflow.
            extra = self._raw.read(1)
            if extra:
                raise _DecompressionCapExceeded()
            return b""
        want = rem + 1 if (size is None or size < 0) else min(size, rem + 1)
        chunk = self._raw.read(want)
        if not chunk:
            return b""
        self._read_total += len(chunk)
        if self._read_total > self._cap:
            raise _DecompressionCapExceeded()
        return chunk


def _elf_has_rwx_segment(head: bytes) -> bool:
    """Check ELF32/ELF64 program headers in the first 4 KB for RWX PT_LOAD or exec PT_GNU_STACK."""
    n = len(head)
    if n < 52 or head[:4] != b"\x7fELF":
        return False
    ei_class, ei_data = head[4], head[5]
    if ei_data == 1:
        endian = "<"
    elif ei_data == 2:
        endian = ">"
    else:
        return False

    if ei_class == 1:
        e_phoff = struct.unpack_from(f"{endian}I", head, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", head, 42)
        min_ph = 32
    elif ei_class == 2:
        if n < 64:
            return False
        e_phoff = struct.unpack_from(f"{endian}Q", head, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", head, 54)
        min_ph = 56
    else:
        return False

    if e_phoff == 0 or e_phentsize < min_ph or e_phnum == 0 or e_phnum > 128:
        return False
    if e_phoff + e_phnum * e_phentsize > n:
        return False

    for idx in range(e_phnum):
        poff = e_phoff + idx * e_phentsize
        p_type = struct.unpack_from(f"{endian}I", head, poff)[0]
        if ei_class == 1:
            p_flags = struct.unpack_from(f"{endian}I", head, poff + 24)[0]
        else:
            p_flags = struct.unpack_from(f"{endian}I", head, poff + 4)[0]
        # PF_X=0x1, PF_W=0x2; PT_LOAD=1, PT_GNU_STACK=0x6474e551
        if p_type in (1, 0x6474E551) and (p_flags & 0x3) == 0x3:
            return True
    return False


class _ArchiveAccumulator:
    __slots__ = (
        "members_scanned",
        "elf_count",
        "elf_rwx",
        "traversal",
        "symlink_escape",
        "suid_sgid",
        "sensitive_paths",
        "suspicious_scripts",
        "malicious_members",
        "data_tar_malicious",
        "cap_exceeded",
    )

    def __init__(self) -> None:
        self.members_scanned = 0
        self.elf_count = 0
        self.elf_rwx: list[str] = []
        self.traversal: list[str] = []
        self.symlink_escape: list[str] = []
        self.suid_sgid: list[str] = []
        self.sensitive_paths: list[str] = []
        self.suspicious_scripts: list[str] = []
        self.malicious_members: list[str] = []
        self.data_tar_malicious: list[str] = []
        self.cap_exceeded = False

    def inspect_tar_stream(self, raw_stream: Any, *, is_control: bool = False, is_data: bool = False) -> None:
        bounded = _BoundedStream(raw_stream, _MAX_STREAM_BYTES)
        try:
            with tarfile.open(fileobj=bounded, mode="r|") as tf:
                for member in tf:
                    if self.members_scanned >= _MAX_TAR_MEMBERS:
                        break
                    self.members_scanned += 1
                    name = member.name or ""
                    norm = name.replace("\\", "/")
                    parts = [p for p in norm.split("/") if p and p != "."]
                    stripped = "/".join(parts)

                    # 1. Path traversal / absolute path check (Debian tars use './usr/...', never '/etc/...' or '..')
                    if (
                        ("\x00" in norm or norm.startswith("/") or ".." in parts or (parts and ":" in parts[0]))
                        and len(self.traversal) < 10
                    ):
                        self.traversal.append(name[:120])

                    # 2. Symlink / hardlink escape check
                    if member.issym() or member.islnk():
                        target = (member.linkname or "").replace("\\", "/")
                        t_parts = [p for p in target.split("/") if p]
                        t_clean = target.lstrip("/")
                        if (
                            (".." in t_parts or any(t_clean.startswith(sp) for sp in _SENSITIVE_PATHS))
                            and len(self.symlink_escape) < 10
                        ):
                            self.symlink_escape.append(f"{name} -> {target}"[:140])
                        continue

                    if not member.isfile():
                        continue

                    # 3. SUID / SGID check
                    if member.mode & 0o6000 and len(self.suid_sgid) < 10:
                        self.suid_sgid.append(f"{stripped or name} (0o{member.mode & 0o7777:04o})")

                    # 4. Sensitive system path check
                    sensitive_hit = any(
                        stripped.startswith(sp) or stripped == sp.rstrip("/") for sp in _SENSITIVE_PATHS
                    )
                    if sensitive_hit and len(self.sensitive_paths) < 10:
                        self.sensitive_paths.append(stripped[:120])

                    base = stripped.rsplit("/", 1)[-1].lower()
                    # 5. Debian control maintainer script audit
                    if is_control and base in _MAINTAINER_SCRIPTS and member.size > 0:
                        extracted = tf.extractfile(member)
                        if extracted is not None:
                            text = extracted.read(_MAX_SCRIPT_BYTES).decode("utf-8", "replace")
                            m = _SUSPICIOUS_SCRIPT_RE.search(text)
                            if m:
                                self.suspicious_scripts.append(f"{base}: {m.group(0).strip()[:80]}")
                        continue

                    # 5b. Data-tar persistence / payload audit (cron, systemd, init, ssh, scripts, JS)
                    if not is_control and member.size > 0:
                        cron_path = stripped in ("etc/crontab",) or stripped.startswith((
                            "etc/cron.d/", "etc/cron.hourly/", "etc/cron.daily/",
                            "etc/cron.weekly/", "etc/cron.monthly/", "var/spool/cron/",
                        ))
                        systemd_path = stripped.startswith((
                            "etc/systemd/", "lib/systemd/", "usr/lib/systemd/", "run/systemd/system/",
                        ))
                        init_path = stripped in ("etc/inittab", "etc/rc.local") or stripped.startswith((
                            "etc/init.d/", "etc/rc0.d/", "etc/rc1.d/", "etc/rc2.d/", "etc/rc3.d/",
                            "etc/rc4.d/", "etc/rc5.d/", "etc/rc6.d/", "etc/rcs.d/", "etc/profile.d/",
                            "etc/update-motd.d/",
                        ))
                        ssh_path = base in (
                            "authorized_keys", "authorized_keys2", "id_rsa", "id_ed25519",
                            "id_ecdsa", "id_dsa", "id_rsa.pub", "id_ed25519.pub",
                        )
                        if ssh_path:
                            tag = f"{stripped[:110]}:ssh_key"
                            if tag not in self.malicious_members:
                                self.malicious_members.append(tag)
                            if is_data and tag not in self.data_tar_malicious:
                                self.data_tar_malicious.append(tag)
                        candidate_payload = (
                            cron_path or systemd_path or init_path or ssh_path
                            or stripped.lower().endswith(_SCRIPT_EXTS)
                        )
                        read_cap = _MAX_SCRIPT_BYTES if candidate_payload else _MAX_ELF_HEADER_BYTES
                        extracted = tf.extractfile(member)
                        if extracted is not None:
                            head = extracted.read(read_cap)
                            if head[:4] == b"\x7fELF" and self.elf_count < _MAX_ELF_CHECKS:
                                self.elf_count += 1
                                if _elf_has_rwx_segment(head):
                                    self.elf_rwx.append(stripped or name)
                            if not is_control and candidate_payload and (
                                b"\x00" not in head[:4096] or head[:4] == b"\x7fELF"
                            ):
                                text = head.decode("utf-8", "replace")
                                hit = _PAYLOAD_SCRIPT_RE.search(text)
                                persist_hit = _PERSIST_CONTENT_RE.search(text)
                                if hit or (persist_hit and (cron_path or systemd_path or init_path)):
                                    tag = f"{stripped[:110]}:{((hit or persist_hit).group(0) if (hit or persist_hit) else 'payload')[:40]}"
                                    if tag not in self.malicious_members:
                                        self.malicious_members.append(tag)
                                    if is_data and tag not in self.data_tar_malicious:
                                        self.data_tar_malicious.append(tag)
                        continue

                    # 6. Embedded ELF RWX / exec-stack header inspection (first 4 KB only)
                    if not is_control and self.elf_count < _MAX_ELF_CHECKS and member.size >= 52:
                        extracted = tf.extractfile(member)
                        if extracted is not None:
                            head = extracted.read(_MAX_ELF_HEADER_BYTES)
                            if head[:4] == b"\x7fELF":
                                self.elf_count += 1
                                if _elf_has_rwx_segment(head):
                                    self.elf_rwx.append(stripped or name)
        except _DecompressionCapExceeded:
            self.cap_exceeded = True
        except (tarfile.TarError, lzma.LZMAError, EOFError, OSError):
            # Truncated/non-tar member stream handled cleanly by caller if 0 members parsed.
            if self.members_scanned == 0:
                raise

    def to_findings(self) -> FindingsDoc:
        findings: list[Finding] = []
        if self.traversal:
            findings.append(Finding(
                rule="archive.path_traversal",
                severity="high",
                message="archive contains path-traversal or absolute member path(s)",
                evidence={"members": self.traversal},
            ))
        if self.symlink_escape:
            findings.append(Finding(
                rule="archive.symlink_escape",
                severity="high",
                message="archive contains symlink/hardlink escaping root or targeting sensitive system files",
                evidence={"links": self.symlink_escape},
            ))
        if self.suspicious_scripts:
            findings.append(Finding(
                rule="archive.deb.suspicious_maintainer_script",
                severity="high",
                message="Debian root maintainer script contains suspicious download/persistence/privilege command",
                evidence={"scripts": self.suspicious_scripts[:10]},
            ))
        if self.suid_sgid:
            findings.append(Finding(
                rule="archive.suid_sgid",
                severity="high",
                message="archive bundles SUID/SGID privileged binary",
                evidence={"files": self.suid_sgid},
            ))
        if self.elf_rwx:
            findings.append(Finding(
                rule="archive.elf.rwx",
                severity="high",
                message="embedded ELF binary declares RWX segment or executable stack (PT_GNU_STACK)",
                evidence={"binaries": self.elf_rwx[:10]},
            ))
        if self.sensitive_paths:
            findings.append(Finding(
                rule="archive.sensitive_system_path",
                severity="medium",
                message="archive writes to sensitive system persistence/privilege path(s)",
                evidence={"paths": self.sensitive_paths},
            ))
        if self.malicious_members:
            findings.append(Finding(
                rule="archive.malicious_member",
                severity="high",
                message="archive contains malicious persistence or remote-execution payload member(s)",
                evidence={"members": self.malicious_members[:12]},
            ))
        if self.data_tar_malicious:
            findings.append(Finding(
                rule="archive.deb.data_tar_malicious_member",
                severity="high",
                message="Debian data.tar.* payload contains malicious persistence/execution member(s)",
                evidence={"members": self.data_tar_malicious[:12]},
            ))
        if self.cap_exceeded:
            findings.append(Finding(
                rule="archive.decompression_cap",
                severity="medium",
                message="archive stream exceeded 64 MiB decompression safety cap (possible decompression bomb)",
                evidence={"cap_bytes": _MAX_STREAM_BYTES, "members_scanned": self.members_scanned},
            ))
        return FindingsDoc(findings=findings, authority="format")


def _open_decompressed_tar(
    raw_fh: Any,
    magic: bytes,
    acc: _ArchiveAccumulator,
    *,
    is_control: bool = False,
    is_data: bool = False,
) -> None:
    if magic.startswith(_XZ_MAGIC):
        with lzma.LZMAFile(raw_fh, mode="rb") as xf:
            acc.inspect_tar_stream(xf, is_control=is_control, is_data=is_data)
        return
    if magic.startswith(_ZSTD_MAGIC):
        zstd = _get_zstd()
        if zstd is None:
            raise RuntimeError("audit_unix_archive: zstandard package unavailable for .zst stream")
        dctx = zstd.ZstdDecompressor()
        with dctx.stream_reader(raw_fh, closefd=False) as zf:
            acc.inspect_tar_stream(zf, is_control=is_control, is_data=is_data)
        return
    if magic.startswith(_BZ2_MAGIC):
        with bz2.BZ2File(raw_fh, mode="rb") as bf:
            acc.inspect_tar_stream(bf, is_control=is_control, is_data=is_data)
        return
    if magic.startswith(_GZIP_MAGIC):
        if _isal_stream is not None:
            with _isal_stream.fast_gzip_open(raw_fh, mode="rb") as gf:
                acc.inspect_tar_stream(gf, is_control=is_control, is_data=is_data)
        else:
            with gzip.GzipFile(fileobj=raw_fh, mode="rb") as gf:
                acc.inspect_tar_stream(gf, is_control=is_control, is_data=is_data)
        return
    # Plain uncompressed tar stream
    acc.inspect_tar_stream(raw_fh, is_control=is_control, is_data=is_data)


def _audit_deb(path: Path, acc: _ArchiveAccumulator) -> None:
    file_size = path.stat().st_size
    parsed_any_tar = False
    with path.open("rb") as fh:
        if fh.read(8) != _AR_MAGIC:
            raise RuntimeError(f"audit_unix_archive: {path.name} missing AR magic")
        off = 8
        while off + 60 <= file_size:
            fh.seek(off)
            hdr = fh.read(60)
            if len(hdr) < 60 or hdr[58:60] != b"`\n":
                raise RuntimeError(f"audit_unix_archive: malformed AR member header at {off} in {path.name}")
            mname = hdr[0:16].decode("ascii", "replace").strip().rstrip("/")
            try:
                msize = int(hdr[48:58].decode("ascii").strip())
            except ValueError as exc:
                raise RuntimeError(f"audit_unix_archive: invalid AR member size in {path.name}") from exc
            data_off = off + 60
            if msize < 0 or data_off + msize > file_size:
                raise RuntimeError(f"audit_unix_archive: AR member {mname!r} out of bounds in {path.name}")

            if mname.startswith("control.tar") or mname.startswith("data.tar"):
                is_ctrl = mname.startswith("control.tar")
                is_data = mname.startswith("data.tar")
                fh.seek(data_off)
                payload = fh.read(msize)
                _open_decompressed_tar(
                    io.BytesIO(payload), payload[:8], acc, is_control=is_ctrl, is_data=is_data
                )
                parsed_any_tar = True

            # AR members are 2-byte aligned.
            off = data_off + msize + (msize & 1)

    if not parsed_any_tar:
        raise RuntimeError(f"audit_unix_archive: {path.name} contains no control.tar/data.tar members")


@REG.tool
def audit_unix_archive(
    f: Annotated[tools_re.ArtifactPath, Domain("unix_archive")],
) -> Annotated[FindingsDoc, Domain("findings:unix_archive")]:
    """Format-authoritative zero-subprocess .deb / .tar.xz / .tar.zst / .tar.bz2 audit."""
    path = Path(str(f))
    if not path.is_file():
        raise RuntimeError(f"audit_unix_archive: file not found: {path}")
    size = path.stat().st_size
    if size < 8:
        raise RuntimeError(f"audit_unix_archive: {path.name} too small ({size}B)")

    with path.open("rb") as fh:
        head = fh.read(8)

    acc = _ArchiveAccumulator()
    if head == _AR_MAGIC:
        _audit_deb(path, acc)
        return acc.to_findings()

    if head.startswith((_XZ_MAGIC, _ZSTD_MAGIC, _BZ2_MAGIC, _GZIP_MAGIC)):
        with path.open("rb") as fh:
            try:
                _open_decompressed_tar(fh, head, acc, is_control=False)
            except Exception as exc:
                raise RuntimeError(f"audit_unix_archive: failed to stream {path.name}: {exc}") from exc
        return acc.to_findings()

    raise RuntimeError(f"audit_unix_archive: unsupported archive magic {head[:4].hex()} in {path.name}")


# Measured empirically in latency_ledger.jsonl (zero hardcoded p90s).
tools_re.TOOL_P90["audit_unix_archive"] = None
