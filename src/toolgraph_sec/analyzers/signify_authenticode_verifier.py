"""signify_authenticode_verifier.py -- cryptographic PE Authenticode X.509 chain verifier.

Uses a zero-copy mmap precheck on IMAGE_DIRECTORY_ENTRY_SECURITY (index 4) so
unsigned PEs (including 460MB+ installers) exit in ~40us without importing
signify or hashing multi-hundred-MB overlays. For signed PEs, lazily loads
signify 0.9.3 (mscerts + certvalidator) to cryptographically verify the PE
Authenticode digest, countersignature, and Microsoft trusted root chain.
"""
import importlib
import logging
import mmap
import os
import struct
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_DOS_MAGIC = b"MZ"
_PE_MAGIC = b"PE\x00\x00"
_OPT_MAGIC_PE32 = 0x010B
_OPT_MAGIC_PE32_PLUS = 0x020B
_DIR_SECURITY = 4

_MIN_DOS_SIZE = 64
_MAX_COFF_SECTIONS = 1024

_COFF_HDR_STRUCT = struct.Struct("<HHIIIHH")
_DATA_DIR_STRUCT = struct.Struct("<II")
_U16_LE = struct.Struct("<H")
_U32_LE = struct.Struct("<I")

_SIGNIFY_LOCK = threading.Lock()
_SIGNIFY_AUTH: Any = None


def _load_signify() -> Any:
    global _SIGNIFY_AUTH  # noqa: PLW0603
    if _SIGNIFY_AUTH is not None:
        return _SIGNIFY_AUTH
    with _SIGNIFY_LOCK:
        if _SIGNIFY_AUTH is None:
            try:
                _SIGNIFY_AUTH = importlib.import_module("signify.authenticode")
            except ImportError as exc:
                raise RuntimeError("signify_authenticode_verifier: signify is not installed") from exc
    return _SIGNIFY_AUTH


def _check_security_dir(path: Path) -> tuple[str, int, int, int]:
    """Zero-copy mmap check of IMAGE_DIRECTORY_ENTRY_SECURITY (index 4).

    Returns `(status, cert_off, cert_size, file_size)` where `status` is
    `"unsigned"`, `"corrupt"`, or `"signed"`. Raises RuntimeError on non-PEs.
    """
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(os.fspath(path), flags)
    mm: mmap.mmap | None = None
    try:
        file_size = os.fstat(fd).st_size
        if file_size < _MIN_DOS_SIZE:
            raise RuntimeError(f"{path.name}: file too small for PE DOS header ({file_size}B)")
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        if mm[:2] != _DOS_MAGIC:
            raise RuntimeError(f"{path.name}: missing MZ signature")
        e_lfanew = _U32_LE.unpack_from(mm, 60)[0]
        if e_lfanew < 4 or e_lfanew + 24 > file_size:
            raise RuntimeError(f"{path.name}: invalid e_lfanew 0x{e_lfanew:x}")
        if mm[e_lfanew : e_lfanew + 4] != _PE_MAGIC:
            raise RuntimeError(f"{path.name}: missing PE\\0\\0 signature")

        _m, num_sections, _ts, _sym, _nsym, size_of_opt, _c = _COFF_HDR_STRUCT.unpack_from(
            mm, e_lfanew + 4
        )
        if num_sections > _MAX_COFF_SECTIONS:
            raise RuntimeError(f"{path.name}: excessive COFF section count ({num_sections})")

        opt_off = e_lfanew + 24
        sec_table_off = opt_off + size_of_opt
        if size_of_opt < 2 or sec_table_off > file_size or sec_table_off + num_sections * 40 > file_size:
            raise RuntimeError(f"{path.name}: truncated OptionalHeader or section table")

        magic = _U16_LE.unpack_from(mm, opt_off)[0]
        if magic == _OPT_MAGIC_PE32:
            if size_of_opt < 96:
                raise RuntimeError(f"{path.name}: PE32 OptionalHeader too small")
            rva_cnt_off = opt_off + 92
            dd_off = opt_off + 96
        elif magic == _OPT_MAGIC_PE32_PLUS:
            if size_of_opt < 112:
                raise RuntimeError(f"{path.name}: PE32+ OptionalHeader too small")
            rva_cnt_off = opt_off + 108
            dd_off = opt_off + 112
        else:
            raise RuntimeError(f"{path.name}: unsupported OptionalHeader magic 0x{magic:x}")

        declared_dirs = _U32_LE.unpack_from(mm, rva_cnt_off)[0]
        avail_dirs = (size_of_opt - (dd_off - opt_off)) // 8
        num_dirs = declared_dirs if declared_dirs < avail_dirs else avail_dirs
        if num_dirs <= _DIR_SECURITY:
            return "unsigned", 0, 0, file_size

        cert_off, cert_size = _DATA_DIR_STRUCT.unpack_from(mm, dd_off + _DIR_SECURITY * 8)
        if cert_off == 0 or cert_size == 0:
            return "unsigned", 0, 0, file_size
        if cert_size < 8 or cert_off + cert_size > file_size:
            return "corrupt", cert_off, cert_size, file_size
        return "signed", cert_off, cert_size, file_size
    finally:
        if mm is not None:
            mm.close()
        os.close(fd)


def _extract_sig_metadata(auth_file: Any) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "signature_count": 0,
        "program_name": "",
        "signer": "",
        "issuer": "",
        "cert_count": 0,
        "has_countersigner": False,
        "digest_algorithm": "",
    }
    try:
        sigs = list(auth_file.signatures)
    except Exception:  # noqa: BLE001
        return meta
    meta["signature_count"] = len(sigs)
    if not sigs:
        return meta
    s0 = sigs[0]
    try:
        si = getattr(s0, "signer_info", None)
        if si is not None:
            meta["program_name"] = str(getattr(si, "program_name", "") or "")
            meta["has_countersigner"] = bool(getattr(si, "countersigner", None))
        alg = getattr(s0, "digest_algorithm", None)
        if alg is not None:
            meta["digest_algorithm"] = str(getattr(alg, "__name__", alg))
        certs = list(getattr(s0, "certificates", ()) or ())
        meta["cert_count"] = len(certs)
        if certs:
            meta["signer"] = str(getattr(certs[0].subject, "dn", "") or "")
            meta["issuer"] = str(getattr(certs[0].issuer, "dn", "") or "")
    except Exception as exc:  # noqa: BLE001
        logging.getLogger(__name__).debug("authenticode metadata extraction failed: %s", exc)
    return meta


@REG.tool
def verify_pe_x509_chain(
    f: Annotated[tools_re.ArtifactPath, Domain("pe")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:pe_x509_chain")]:
    """Enrichment analyzer: cryptographic PE Authenticode digest & X.509 trust-chain verifier."""
    path = Path(str(f))
    status, cert_off, cert_size, file_size = _check_security_dir(path)

    if status == "unsigned":
        return FindingsDoc(
            findings=[
                Finding(
                    rule="pe.x509.unsigned",
                    severity="info",
                    message="PE has no Authenticode WIN_CERTIFICATE directory",
                    evidence={"signed": False},
                )
            ],
            authority="enrichment",
        )

    if status == "corrupt":
        return FindingsDoc(
            findings=[
                Finding(
                    rule="pe.x509.tampered_digest",
                    severity="high",
                    message="PE security directory bounds are truncated or outside file size",
                    evidence={
                        "cert_offset": cert_off,
                        "cert_size": cert_size,
                        "file_size": file_size,
                    },
                )
            ],
            authority="enrichment",
        )

    sa = _load_signify()
    enum_cls = sa.AuthenticodeVerificationResult

    with _SIGNIFY_LOCK, path.open("rb") as fh:
        try:
            auth_file = sa.AuthenticodeFile.from_stream(fh)
            res, exc = auth_file.explain_verify()
            meta = _extract_sig_metadata(auth_file)
        except Exception as err:  # noqa: BLE001 -- malformed signature container
            return FindingsDoc(
                findings=[
                    Finding(
                        rule="pe.x509.tampered_digest",
                        severity="high",
                        message=f"PE Authenticode structure verification failed: {str(err)[:160]}",
                        evidence={"error": str(err)[:200]},
                    )
                ],
                authority="enrichment",
            )

    res_name = getattr(res, "name", str(res))
    meta["verification_result"] = res_name
    if exc is not None:
        meta["detail"] = str(exc)[:200]

    findings: list[Finding] = []
    if res == enum_cls.OK:
        findings.append(
            Finding(
                rule="pe.x509.verified",
                severity="info",
                message=(
                    f"PE Authenticode cryptographic digest & X.509 chain verified "
                    f"({meta['program_name'] or meta['signer'][:64] or 'signed'})"
                ),
                evidence=meta,
            )
        )
    elif res == enum_cls.NOT_SIGNED:
        findings.append(
            Finding(
                rule="pe.x509.unsigned",
                severity="info",
                message="PE contains no valid Authenticode signatures",
                evidence=meta,
            )
        )
    elif res in (
        enum_cls.INVALID_DIGEST,
        enum_cls.INVALID_ADDITIONAL_HASH,
        enum_cls.INCONSISTENT_DIGEST_ALGORITHM,
        enum_cls.PARSE_ERROR,
    ):
        findings.append(
            Finding(
                rule="pe.x509.tampered_digest",
                severity="high",
                message=f"PE Authenticode cryptographic digest mismatch or tampered bytes ({res_name})",
                evidence=meta,
            )
        )
    else:
        findings.append(
            Finding(
                rule="pe.x509.untrusted_chain",
                severity="medium",
                message=f"PE Authenticode X.509 certificate chain untrusted or invalid ({res_name})",
                evidence=meta,
            )
        )

    return FindingsDoc(findings=findings, authority="enrichment")


tools_re.TOOL_P90["verify_pe_x509_chain"] = None
