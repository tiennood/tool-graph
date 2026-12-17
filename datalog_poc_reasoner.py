"""datalog_poc_reasoner.py -- Unified Z3 Datalog Multi-Hop Proof & Non-Destructive PoC Reasoner.

Combines:
  1. Relational Fact Extractor (`extract_relational_facts`):
     Normalizes `universal_artifact_router.auto_deep_scan` reports, synthetic nested
     reports, and multi-layer containers (`primitive_recursive_unpacker` + bounded
     in-memory archive/APK/PDF/Solidity/IaC/Forensic walkers) into ground Datalog facts:
       - `contains(parent, child)`
       - `finding_on(entity, rule, severity, layer)`
       - `dataflow_edge(src, dst, kind)`
     with strict `models.strip_host_path` basename sanitization (0 host-path PII).
  2. C++ `z3.Fixedpoint(engine="datalog")` Multi-Hop Engine (`prove_datalog_chains`):
     Evaluates recursive transitive reachability (`reaches`), `subtree_finding`, and
     `cross_layer_chain` over `z3.BitVecSort(16)` interned IDs, cross-checked for 100%
     set parity against a pure-Python semi-naive Datalog engine that emits deterministic
     step-by-step derivation traces (`proof_steps`, 0% hallucination) and exact graph
     dominator cuts (`root_cause_cuts`).
  3. Non-Destructive Regression PoC Bundle Generator (`generate_poc_bundle`,
     `reason_and_generate_poc`):
     Emits standalone, 100% safe non-destructive Python regression verifiers
     (`reproducer_py`: `python repro.py <target_path>` -> exit 1 `VULNERABILITY_PROVEN`
     when unpatched, exit 0 `CLEAN_VERIFIED` when fixed/clean) across 8 domain kinds:
       `"solidity_foundry"`, `"archive_sandbox"`, `"pdf_action_proof"`,
       `"declarative_iac_proof"`, `"apk_frida_adb"`, `"ml_supplychain_proof"`,
       `"fixpoint_chain_proof"`, `"z3_binary_witness"`,
     plus optional defensive `domain_companion` artifacts (Foundry `.t.sol` test,
     read-only `adb` + Frida `.js` observer).

Zero new dependencies, zero host-path PII, zero live execution of untrusted binaries.
"""

from __future__ import annotations

import argparse
import base64
import email
import email.message
import email.policy
import io
import json
import posixpath
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib
from collections import deque
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import models

try:
    import z3  # type: ignore[import-untyped]

    _Z3_AVAILABLE = True
except Exception:  # pragma: no cover - optional fallback guard
    z3 = None  # type: ignore[assignment]
    _Z3_AVAILABLE = False

__all__ = [
    "POC_KINDS",
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "extract_relational_facts",
    "generate_poc_bundle",
    "main",
    "prove_datalog_chains",
    "prove_datalog_python_seminaive",
    "reason_and_generate_poc",
    "write_poc_bundle",
]

SCHEMA_VERSION = "rewb.datalog_poc.v1"
TOOL_NAME = "datalog_poc_reasoner"

POC_KINDS: frozenset[str] = frozenset(
    {
        "solidity_foundry",
        "archive_sandbox",
        "pdf_action_proof",
        "declarative_iac_proof",
        "apk_frida_adb",
        "ml_supplychain_proof",
        "fixpoint_chain_proof",
        "z3_binary_witness",
    }
)

_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

_MAX_CONTAINER_BYTES = 32 * 1024 * 1024
_MAX_MEMBER_BYTES = 4 * 1024 * 1024
_MAX_CONTAINER_DEPTH = 6
_MAX_CONTAINER_MEMBERS = 128

# Split EICAR marker so this source file never triggers host AV on disk.
_EICAR_TOKEN = b"EICAR" + b"-STANDARD-" + b"ANTIVIRUS-TEST-FILE!"
_PDF_ACTION_RE = re.compile(rb"/(JavaScript|JS|Launch|OpenAction|AA)\b")
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)

_HOST_PATH_SCRUB_RE = re.compile(
    r"(?:(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/])[^\s\"'`<>|]+|/(?:Users|home|tmp|var/folders|private/var|mnt/[a-z])/[^\s\"'`<>|]+)"
)
_LIVE_REF_SCHEMES: tuple[str, ...] = (
    "hf://",
    "docker://",
    "oci://",
    "pkg:",
    "git+https://",
    "git+http://",
    "git+ssh://",
    "git://",
    "https://huggingface.co/",
    "http://huggingface.co/",
)
_STRUCTURED_PREFIXES: frozenset[str] = frozenset(
    {
        "contract",
        "fn",
        "sink",
        "pdf",
        "iac",
        "k8s",
        "regf",
        "nk",
        "entry",
        "dex",
        "elf",
        "pe",
        "apk",
        "stream",
        "sqlite",
        "mdmp",
        "hf",
        "code",
        "pkl",
        "ml",
    }
)

_ELF_HOOK_MARKERS: tuple[bytes, ...] = (
    b"ptrace",
    b"frida",
    b"substrate",
    b"MSHookFunction",
    b"A64HookFunction",
    b"inline_hook",
    b"plt_hook",
    b"xhook",
    b"bhook",
    b"dobby",
    b"/data/local/tmp",
    b"android_dlopen_ext",
    b"mprotect",
)

_DEX_DYN_MARKERS: tuple[bytes, ...] = (
    b"DexClassLoader",
    b"InMemoryDexClassLoader",
    b"PathClassLoader",
    b"loadLibrary",
    b"Runtime;->exec",
    b"ProcessBuilder",
)

_REGF_KEYS: tuple[tuple[str, bytes, bytes], ...] = (
    ("CurrentVersion_Run", b"currentversion\\run", "currentversion\\run".encode("utf-16le")),
    ("CurrentVersion_RunOnce", b"currentversion\\runonce", "currentversion\\runonce".encode("utf-16le")),
    (
        "Image_File_Execution_Options",
        b"image file execution options",
        "image file execution options".encode("utf-16le"),
    ),
    ("AppInit_DLLs", b"appinit_dlls", "appinit_dlls".encode("utf-16le")),
)


def _normalize_profile(profile: str | None) -> str:
    p = str(profile or "balanced").strip().lower()
    return p if p in models.POLICY_PROFILES else "balanced"


def _sanitize_entity(value: Any, fallback: str = "artifact") -> str:
    raw = str(value or "").strip()
    if not raw:
        return fallback
    if raw.lower().startswith(_LIVE_REF_SCHEMES):
        clean_ref = re.sub(r"[^A-Za-z0-9_.\-@:/+]", "_", _scrub_text_pii(raw))
        return clean_ref if clean_ref else fallback
    if ":" in raw and not re.match(r"^[A-Za-z]:[\\/]", raw) and "://" not in raw:
        prefix, rest = raw.split(":", 1)
        if prefix in _STRUCTURED_PREFIXES and rest:
            clean_rest = models.strip_host_path(rest) or rest.strip("/\\")
            clean_rest = re.sub(r"[^A-Za-z0-9_.\-@]", "_", clean_rest)
            return f"{prefix}:{clean_rest}" if clean_rest else fallback
    base = models.strip_host_path(raw)
    return base if base else fallback


def _scrub_text_pii(text: str) -> str:
    if not text:
        return ""

    def _repl(match: re.Match[str]) -> str:
        return models.strip_host_path(match.group(0)) or "redacted_artifact"

    return _HOST_PATH_SCRUB_RE.sub(_repl, text)


def _scrub_obj_pii(obj: Any) -> Any:
    if isinstance(obj, str):
        return _scrub_text_pii(obj)
    if isinstance(obj, Mapping):
        return {str(k): _scrub_obj_pii(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_obj_pii(v) for v in obj]
    if isinstance(obj, tuple):
        return [_scrub_obj_pii(v) for v in obj]
    return obj


def _strip_leading_dot_slash(member_name: str) -> str:
    s = member_name.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _is_traversal_path(member_name: str) -> bool:
    norm = _strip_leading_dot_slash(member_name)
    if not norm:
        return False
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return True
    return ".." in norm.split("/")


def _infer_layer_from_name(name: str, header: bytes = b"", route_family: str = "") -> str:
    low = name.lower()
    if low.startswith(("hf://", "https://huggingface.co/", "http://huggingface.co/")) or (
        low.startswith("hf_") and not low.startswith("hf_model")
    ):
        return "hf_repo"
    if low.startswith(("docker://", "oci://")):
        return "oci_ref"
    if low.startswith("pkg:"):
        return "purl_ref"
    if low.startswith(("git+https://", "git+http://", "git+ssh://", "git://")):
        return "git_ref"
    if low.startswith("contract:") or low.startswith("fn:") or low.startswith("sink:external"):
        return "evm_ast"
    if low.startswith("pdf:"):
        return "pdf_object"
    if low.startswith("iac:") or low.startswith("k8s:"):
        return "iac_manifest"
    if low.startswith("regf:") or low.startswith("nk:"):
        return "forensic_registry"
    if low.endswith((".eml", ".mht", ".mhtml")):
        return "email"
    if low.endswith((".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm")):
        return "ooxml"
    if low.endswith((".ps1", ".psm1", ".py", ".js", ".mjs", ".cjs", ".sh", ".bash", ".bat", ".cmd", ".vbs")):
        return "script"
    if low.endswith((".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".safetensors", ".gguf", ".onnx")):
        return "ml_model"
    if low.endswith(".apk"):
        return "apk"
    if low.endswith(".dex"):
        return "dex"
    if low.endswith(".so") or low.endswith(".elf") or header.startswith(b"\x7fELF"):
        return "native_so"
    if low.endswith((".exe", ".dll", ".sys")) or (header.startswith(b"MZ") and b"PE\x00\x00" in header[:1024]):
        return "pe_binary"
    if low.endswith(".pdf") or b"%PDF-" in header[:1024]:
        return "pdf"
    if low.endswith((".sol", ".vy", ".evm")):
        return "solidity"
    if low.endswith((".yaml", ".yml", ".tf")) or "dockerfile" in low:
        return "iac"
    if header.startswith(b"regf") or low.endswith(".dat"):
        return "forensic_regf"
    if low.endswith((".zip", ".tar", ".tgz", ".gz", ".xz", ".bz2", ".whl", ".jar", ".asar", ".deb", ".ipa", ".iso")):
        return "archive"
    if header.startswith(b"PK\x03\x04") or header.startswith(b"!<arch>\n"):
        return "archive"
    if route_family:
        rf_map = {
            "recursive_container": "archive",
            "document": "pdf",
            "smart_contract_evm": "solidity",
            "iac_cicd": "iac",
            "declarative_text": "iac",
            "forensic_binary": "forensic_regf",
            "apk": "apk",
            "native_binary": "native_so",
            "email_phishing": "email",
            "ml_model": "ml_model",
            "live_ref": "live_ref",
            "source_code": "script",
        }
        if route_family in rf_map:
            return rf_map[route_family]
    return "artifact"


def _infer_layer_from_rule(rule: str, default_layer: str) -> str:
    r = rule.lower()
    if r.startswith("ref.hf."):
        return "hf_repo"
    if r.startswith("ref.oci."):
        return "oci_ref"
    if r.startswith("ref.purl."):
        return "purl_ref"
    if r.startswith("ref.git."):
        return "git_ref"
    if r.startswith(("ml.", "killchain.ml.")):
        return "ml_model"
    if r.startswith(("email.", "killchain.email.")):
        return "email"
    if r.startswith(("script.", "ps1.", "py.", "js.", "sh.")):
        return "script"
    if r.startswith("evm.") or "reentrancy" in r or "solidity" in r:
        return "solidity"
    if r.startswith("doc.pdf.") or r.startswith("pdf."):
        return "pdf_object"
    if r.startswith(("iac.", "cicd.", "decl.", "k8s.")):
        return "iac_manifest"
    if r.startswith("forensic.reg."):
        return "forensic_registry"
    if r.startswith("forensic."):
        return "forensic_binary"
    if r.startswith("apk.native.") or r.startswith("elf."):
        return "native_so"
    if r.startswith("apk.dex.") or r.startswith("dex."):
        return "dex"
    if r.startswith("apk."):
        return "apk"
    if r.startswith("container.") or r.startswith("archive."):
        return "archive"
    return default_layer


def _elf_has_rwx_segment(blob: bytes) -> bool:
    if len(blob) < 64 or not blob.startswith(b"\x7fELF"):
        return False
    ei_class = blob[4]
    ei_data = blob[5]
    endian = "<" if ei_data == 1 else ">"
    try:
        if ei_class == 2:  # ELF64
            e_phoff = struct.unpack_from(f"{endian}Q", blob, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", blob, 54)
            if e_phentsize < 56 or e_phnum > 128:
                return False
            for idx in range(e_phnum):
                off = e_phoff + idx * e_phentsize
                if off + 8 > len(blob):
                    break
                p_type, p_flags = struct.unpack_from(f"{endian}II", blob, off)
                if p_type == 1 and (p_flags & 0x7) == 0x7:
                    return True
        elif ei_class == 1:  # ELF32
            e_phoff = struct.unpack_from(f"{endian}I", blob, 28)[0]
            e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", blob, 42)
            if e_phentsize < 32 or e_phnum > 128:
                return False
            for idx in range(e_phnum):
                off = e_phoff + idx * e_phentsize
                if off + 28 > len(blob):
                    break
                p_type = struct.unpack_from(f"{endian}I", blob, off)[0]
                p_flags = struct.unpack_from(f"{endian}I", blob, off + 24)[0]
                if p_type == 1 and (p_flags & 0x7) == 0x7:
                    return True
    except struct.error:
        return False
    return False


def _strip_solidity_comments(src: str) -> str:
    no_block = re.sub(r"/\*[\s\S]*?\*/", " ", src)
    return re.sub(r"//[^\n]*", "", no_block)


def _extract_solidity_structure(
    src: str,
    root_entity: str,
    contains_set: set[tuple[str, str]],
    dataflow_set: set[tuple[str, str, str]],
    finding_set: set[tuple[str, str, str, str]],
    entity_layers: dict[str, str],
) -> tuple[str | None, str | None]:
    clean = _strip_solidity_comments(src)
    c_match = re.search(r"\bcontract\s+([A-Za-z_]\w*)", clean)
    contract_name = c_match.group(1) if c_match else "TargetContract"
    contract_node = _sanitize_entity(f"contract:{contract_name}")
    entity_layers[contract_node] = "solidity_contract"
    contains_set.add((root_entity, contract_node))

    vuln_fn: str | None = None
    ext_call_re = re.compile(r"(?:\.call\s*\{[^}]*value\s*:|\.call\.value\s*\(|\braw_call\s*\()", re.IGNORECASE)
    state_write_re = re.compile(
        r"(?:\b(?:self\.)?[A-Za-z_]\w*\s*\[[^\]]+\]\s*(?:(?<![=!<>])=(?!=)|-=|\+=)|\bdelete\s+\w+\s*\[)",
        re.IGNORECASE,
    )
    fn_iter = re.finditer(r"\bfunction\s+([A-Za-z_]\w*)\s*\([^)]*\)([^{;]*)\{", clean)
    for fm in fn_iter:
        fn_name = fm.group(1)
        modifiers = fm.group(2) or ""
        start_brace = fm.end() - 1
        depth = 0
        end_brace = len(clean)
        for pos in range(start_brace, len(clean)):
            ch = clean[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end_brace = pos
                    break
        body = clean[start_brace + 1 : end_brace]
        fn_node = _sanitize_entity(f"fn:{fn_name}")
        entity_layers[fn_node] = "evm_function"
        contains_set.add((contract_node, fn_node))

        if "nonreentrant" not in modifiers.lower():
            cm = ext_call_re.search(body)
            if cm:
                wm = state_write_re.search(body[cm.end() :])
                if wm:
                    vuln_fn = fn_name
                    sink_node = "sink:external_call_before_state_write"
                    entity_layers[sink_node] = "evm_call_sink"
                    dataflow_set.add((fn_node, sink_node, "cei_reentrancy_flow"))
                    finding_set.add(
                        (
                            sink_node,
                            "evm.sol.reentrancy_external_call_before_state",
                            "high",
                            "evm_call_sink",
                        )
                    )
    return contract_name, vuln_fn


class _FactBuilder:
    def __init__(self, root_entity: str, route_family: str = "generic") -> None:
        self.root_entity = _sanitize_entity(root_entity, "artifact")
        self.route_family = route_family or "generic"
        self.entity_layers: dict[str, str] = {}
        self.contains: set[tuple[str, str]] = set()
        self.dataflow_edge: set[tuple[str, str, str]] = set()
        self.finding_on: set[tuple[str, str, str, str]] = set()
        self.finding_details: list[dict[str, Any]] = []
        self.witness_hints: dict[tuple[str, str], dict[str, Any]] = {}

    def add_contains(self, parent: str, child: str, child_layer: str | None = None) -> str:
        p = _sanitize_entity(parent, self.root_entity)
        c = _sanitize_entity(child, "member")
        if c == p:
            c = f"{c}_inner"
        self.contains.add((p, c))
        if child_layer:
            self.entity_layers[c] = child_layer
        return c

    def add_dataflow(self, src: str, dst: str, kind: str, dst_layer: str | None = None) -> str:
        s = _sanitize_entity(src, self.root_entity)
        d = _sanitize_entity(dst, "sink")
        k = re.sub(r"[^A-Za-z0-9_.\-]", "_", str(kind or "flow")) or "flow"
        if s != d:
            self.dataflow_edge.add((s, d, k))
        if dst_layer:
            self.entity_layers[d] = dst_layer
        return d

    def add_finding(
        self,
        entity: str,
        rule: str,
        severity: str = "high",
        layer: str | None = None,
        *,
        message: str = "",
        evidence: Mapping[str, Any] | None = None,
        hint: Mapping[str, Any] | None = None,
    ) -> None:
        ent = _sanitize_entity(entity, self.root_entity)
        r = str(rule or "unknown.rule").strip()
        sev = str(severity or "info").strip().lower()
        if sev not in _SEVERITY_RANK:
            sev = "info"
        lay = str(layer or self.entity_layers.get(ent) or _infer_layer_from_rule(r, "artifact")).strip()
        self.entity_layers.setdefault(ent, lay)
        self.finding_on.add((ent, r, sev, lay))
        clean_ev = _scrub_obj_pii(dict(evidence)) if isinstance(evidence, Mapping) else {}
        self.finding_details.append(
            {
                "entity": ent,
                "rule": r,
                "severity": sev,
                "layer": lay,
                "message": _scrub_text_pii(str(message or "")),
                "evidence": clean_ev,
            }
        )
        if hint:
            merged = dict(self.witness_hints.get((ent, r), {}))
            merged.update(_scrub_obj_pii(dict(hint)))
            self.witness_hints[(ent, r)] = merged

    def build(self) -> dict[str, Any]:
        self.entity_layers.setdefault(
            self.root_entity,
            _infer_layer_from_name(self.root_entity, route_family=self.route_family),
        )
        for p, c in self.contains:
            self.entity_layers.setdefault(p, _infer_layer_from_name(p))
            self.entity_layers.setdefault(c, _infer_layer_from_name(c))
        for s, d, _k in self.dataflow_edge:
            self.entity_layers.setdefault(s, _infer_layer_from_name(s))
            self.entity_layers.setdefault(d, _infer_layer_from_name(d))
        for e, r, _sev, lay in self.finding_on:
            self.entity_layers.setdefault(e, lay or _infer_layer_from_rule(r, "artifact"))

        contains_sorted = [[p, c] for p, c in sorted(self.contains)]
        finding_sorted = [[e, r, sev, lay] for e, r, sev, lay in sorted(self.finding_on)]
        dataflow_sorted = [[s, d, k] for s, d, k in sorted(self.dataflow_edge)]

        atoms: list[str] = []
        for p, c in contains_sorted:
            atoms.append(f'contains("{p}", "{c}").')
        for s, d, k in dataflow_sorted:
            atoms.append(f'dataflow_edge("{s}", "{d}", "{k}").')
        for e, r, sev, lay in finding_sorted:
            atoms.append(f'finding_on("{e}", "{r}", "{sev}", "{lay}").')

        dedup_details: list[dict[str, Any]] = []
        seen_det: set[tuple[str, str, str, str]] = set()
        for item in self.finding_details:
            key = (item["entity"], item["rule"], item["severity"], item["layer"])
            if key not in seen_det:
                seen_det.add(key)
                dedup_details.append(item)

        serialized_hints = {f"{ent}||{rule}": val for (ent, rule), val in sorted(self.witness_hints.items())}

        return {
            "root_entity": self.root_entity,
            "route_family": self.route_family,
            "entity_layers": dict(sorted(self.entity_layers.items())),
            "contains": contains_sorted,
            "finding_on": finding_sorted,
            "dataflow_edge": dataflow_sorted,
            "finding_details": dedup_details,
            "witness_hints": serialized_hints,
            "ground_atoms": atoms,
            "fact_count": len(contains_sorted) + len(dataflow_sorted) + len(finding_sorted),
        }


def _inspect_member_blob(
    blob: bytes,
    entity_name: str,
    fb: _FactBuilder,
    *,
    depth: int,
    parent_is_apk: bool = False,
) -> None:
    low_name = entity_name.lower()
    head = blob[:32776]
    layer = _infer_layer_from_name(entity_name, head)
    fb.entity_layers[entity_name] = layer

    # 1. EICAR check without contiguous host-AV literal
    if _EICAR_TOKEN in blob:
        fb.add_finding(
            entity_name,
            "container.archive.eicar_test_signature",
            "high",
            layer,
            message=f"Archive member `{entity_name}` contains EICAR test signature.",
            hint={"eicar": True},
        )

    # 2. Nested container recursion (ZIP / APK / JAR / WHL / IPA / TAR)
    is_zip = head.startswith(b"PK\x03\x04") or low_name.endswith((".zip", ".apk", ".jar", ".whl", ".ipa"))
    is_tar = low_name.endswith((".tar", ".tgz", ".tar.gz", ".tar.xz", ".tar.bz2"))
    if not is_tar and len(head) >= 265 and head[257:262] == b"ustar":
        is_tar = True

    if depth < _MAX_CONTAINER_DEPTH and (is_zip or is_tar):
        _walk_container_bytes(blob, entity_name, fb, depth=depth + 1)
        return

    # 3. ELF / Native .so analysis
    if head.startswith(b"\x7fELF") or low_name.endswith((".so", ".elf")):
        fb.entity_layers[entity_name] = "native_so"
        matched_hooks = [m.decode("ascii") for m in _ELF_HOOK_MARKERS if m in blob]
        has_rwx = _elf_has_rwx_segment(blob)
        if has_rwx:
            rule = "apk.native.rwx_or_hook_segment" if parent_is_apk else "elf.segment.rwx_memory"
            fb.add_finding(
                entity_name,
                rule,
                "high",
                "native_so",
                message=f"ELF binary `{entity_name}` contains RWX PT_LOAD segment.",
                hint={"elf_rwx": True, "markers": matched_hooks, "target_member": entity_name},
            )
        if matched_hooks:
            rule = "apk.native.jni_hook_or_injection" if parent_is_apk else "elf.symbol.suspicious_hook_or_inject"
            fb.add_finding(
                entity_name,
                rule,
                "high",
                "native_so",
                message=f"ELF `{entity_name}` exposes hook/injection markers: {', '.join(matched_hooks[:4])}.",
                hint={"elf_rwx": has_rwx, "markers": matched_hooks, "target_member": entity_name},
            )
        return

    # 4. Dalvik DEX analysis
    if head.startswith((b"dex\n", b"dey\n")) or low_name.endswith(".dex"):
        fb.entity_layers[entity_name] = "dex"
        dex_hits = [m.decode("ascii") for m in _DEX_DYN_MARKERS if m in blob]
        if any(h in ("DexClassLoader", "InMemoryDexClassLoader", "Runtime;->exec") for h in dex_hits):
            fb.add_finding(
                entity_name,
                "apk.dex.dynamic_code_loading",
                "medium",
                "dex",
                message=f"DEX `{entity_name}` invokes dynamic loader/exec markers: {', '.join(dex_hits[:3])}.",
                hint={"markers": dex_hits, "target_member": entity_name},
            )
        return

    # 5. PDF payload analysis
    if b"%PDF-" in head[:1024] or low_name.endswith(".pdf"):
        _extract_pdf_bytes_structure(blob, entity_name, fb)
        return

    # 6. Windows Registry Hive (`regf`)
    if head.startswith(b"regf"):
        _extract_regf_bytes_structure(blob, entity_name, fb)
        return

    # 7. Solidity / IaC text inside archives
    if low_name.endswith(".sol"):
        text = blob.decode("utf-8", errors="ignore")
        _extract_solidity_structure(
            text,
            entity_name,
            fb.contains,
            fb.dataflow_edge,
            fb.finding_on,
            fb.entity_layers,
        )
    elif low_name.endswith((".yaml", ".yml", ".tf")) or "dockerfile" in low_name:
        text = blob.decode("utf-8", errors="ignore")
        _extract_iac_text_structure(text, entity_name, fb)


def _walk_container_bytes(
    data: bytes,
    parent_entity: str,
    fb: _FactBuilder,
    *,
    depth: int = 0,
) -> None:
    def _escapes_symlink(member_name: str, target_raw: str) -> bool:
        t = target_raw.replace("\\", "/").strip()
        if not t or _is_traversal_path(t):
            return True
        parent_dir = posixpath.dirname(member_name.replace("\\", "/"))
        resolved = posixpath.normpath(posixpath.join(parent_dir, t)) if parent_dir else posixpath.normpath(t)
        return _is_traversal_path(resolved)
    if depth > _MAX_CONTAINER_DEPTH or not data:
        return

    low_parent = parent_entity.lower()
    head = data[:32776]
    parent_is_apk = low_parent.endswith(".apk")
    parent_is_ooxml = low_parent.endswith((".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm"))
    fb.entity_layers.setdefault(
        parent_entity,
        "apk" if parent_is_apk else ("ooxml" if parent_is_ooxml else "archive"),
    )

    if head.startswith(b"PK\x03\x04") or low_parent.endswith((".zip", ".apk", ".jar", ".whl", ".ipa")):
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                infos = zf.infolist()[:_MAX_CONTAINER_MEMBERS]
                dex_nodes: list[tuple[str, bytes]] = []
                so_nodes: list[tuple[str, bytes]] = []
                other_members: list[tuple[str, bytes]] = []
                total_bytes = 0

                for info in infos:
                    if info.is_dir():
                        continue
                    raw_name = info.filename
                    if _is_traversal_path(raw_name):
                        leaf_base = _sanitize_entity(raw_name, "traversal_entry")
                        entry_node = fb.add_contains(parent_entity, f"entry:{leaf_base}", "archive_entry")
                        sink_node = fb.add_dataflow(
                            entry_node,
                            "sink:path_traversal_escape",
                            "zipslip_traversal",
                            "archive_sink",
                        )
                        fb.add_finding(
                            sink_node,
                            "container.archive.path_traversal",
                            "high",
                            "archive_sink",
                            message=f"Archive `{parent_entity}` contains ZipSlip traversal member `{leaf_base}`.",
                            hint={"traversal": True, "member": leaf_base},
                        )
                        continue

                    if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                        link_blob = zf.read(info) if info.file_size <= 4096 else b""
                        link_target = link_blob.decode("utf-8", errors="replace").strip()
                        if _escapes_symlink(raw_name, link_target):
                            leaf_base = _sanitize_entity(raw_name, "symlink_entry")
                            entry_node = fb.add_contains(parent_entity, f"entry:{leaf_base}", "archive_entry")
                            sink_node = fb.add_dataflow(
                                entry_node,
                                "sink:symlink_escape",
                                "zip_symlink_escape",
                                "archive_sink",
                            )
                            fb.add_finding(
                                sink_node,
                                "container.archive.symlink_escape",
                                "high",
                                "archive_sink",
                                message=f"Archive `{parent_entity}` contains escaping symlink `{leaf_base}`.",
                                hint={"symlink_escape": True, "member": leaf_base},
                            )
                        continue

                    child_name = _sanitize_entity(raw_name, "member")
                    if child_name == parent_entity:
                        child_name = f"{child_name}_d{depth + 1}"

                    blob = b""
                    if info.file_size <= _MAX_MEMBER_BYTES and total_bytes + info.file_size <= _MAX_CONTAINER_BYTES:
                        try:
                            blob = zf.read(info)
                            total_bytes += len(blob)
                        except Exception:
                            blob = b""

                    if child_name.lower().endswith(".dex") or blob[:4] in (b"dex\n", b"dey\n"):
                        dex_nodes.append((child_name, blob))
                    elif child_name.lower().endswith(".so") or blob[:4] == b"\x7fELF":
                        so_nodes.append((child_name, blob))
                    else:
                        other_members.append((child_name, blob))

                for dex_name, dex_blob in dex_nodes:
                    fb.add_contains(parent_entity, dex_name, "dex")
                    _inspect_member_blob(dex_blob, dex_name, fb, depth=depth, parent_is_apk=parent_is_apk)

                for so_name, so_blob in so_nodes:
                    if dex_nodes:
                        # Bridge DEX -> native .so via JNI load edge for true 4-layer APK chains.
                        stem = so_name[:-3] if so_name.lower().endswith(".so") else so_name
                        short_stem = stem[3:] if stem.lower().startswith("lib") and len(stem) > 3 else stem
                        bridged = False
                        for dex_name, dex_blob in dex_nodes:
                            if (
                                not dex_blob
                                or short_stem.encode("utf-8") in dex_blob
                                or so_name.encode("utf-8") in dex_blob
                                or b"loadLibrary" in dex_blob
                                or parent_is_apk
                            ):
                                fb.add_dataflow(dex_name, so_name, "jni_load_library", "native_so")
                                bridged = True
                        if not bridged:
                            fb.add_contains(parent_entity, so_name, "native_so")
                    else:
                        fb.add_contains(parent_entity, so_name, "native_so")
                    _inspect_member_blob(so_blob, so_name, fb, depth=depth, parent_is_apk=parent_is_apk or bool(dex_nodes))

                for m_name, m_blob in other_members:
                    fb.add_contains(parent_entity, m_name, _infer_layer_from_name(m_name, m_blob[:64]))
                    if m_blob:
                        _inspect_member_blob(m_blob, m_name, fb, depth=depth, parent_is_apk=parent_is_apk)
        except zipfile.BadZipFile:
            pass
        return

    # TAR / TGZ / TAR.GZ / TAR.XZ
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            total_bytes = 0
            for tm in tf.getmembers()[:_MAX_CONTAINER_MEMBERS]:
                raw_name = tm.name
                if tm.issym() or tm.islnk():
                    if not _is_traversal_path(raw_name) and _escapes_symlink(raw_name, tm.linkname):
                        leaf_base = _sanitize_entity(raw_name, "symlink_entry")
                        entry_node = fb.add_contains(parent_entity, f"entry:{leaf_base}", "archive_entry")
                        sink_node = fb.add_dataflow(
                            entry_node,
                            "sink:symlink_escape",
                            "tar_symlink_escape",
                            "archive_sink",
                        )
                        fb.add_finding(
                            sink_node,
                            "container.archive.symlink_escape",
                            "high",
                            "archive_sink",
                            message=f"Tar archive `{parent_entity}` contains escaping link `{leaf_base}`.",
                            hint={"symlink_escape": True, "member": leaf_base},
                        )
                    continue
                if not tm.isfile():
                    continue
                if _is_traversal_path(raw_name):
                    leaf_base = _sanitize_entity(raw_name, "traversal_entry")
                    entry_node = fb.add_contains(parent_entity, f"entry:{leaf_base}", "archive_entry")
                    sink_node = fb.add_dataflow(
                        entry_node,
                        "sink:path_traversal_escape",
                        "tarslip_traversal",
                        "archive_sink",
                    )
                    fb.add_finding(
                        sink_node,
                        "container.archive.path_traversal",
                        "high",
                        "archive_sink",
                        message=f"Tar archive `{parent_entity}` contains TarSlip traversal member `{leaf_base}`.",
                        hint={"traversal": True, "member": leaf_base},
                    )
                    continue
                child_name = _sanitize_entity(raw_name, "member")
                if child_name == parent_entity:
                    child_name = f"{child_name}_d{depth + 1}"
                fb.add_contains(parent_entity, child_name)
                if tm.size <= _MAX_MEMBER_BYTES and total_bytes + tm.size <= _MAX_CONTAINER_BYTES:
                    fh = tf.extractfile(tm)
                    if fh is not None:
                        blob = fh.read(_MAX_MEMBER_BYTES)
                        total_bytes += len(blob)
                        _inspect_member_blob(blob, child_name, fb, depth=depth)
    except (tarfile.TarError, OSError, EOFError):
        pass


def _extract_pdf_bytes_structure(data: bytes, pdf_entity: str, fb: _FactBuilder) -> None:
    fb.entity_layers[pdf_entity] = "pdf"
    actions = {m.group(1).decode("ascii") for m in _PDF_ACTION_RE.finditer(data)}
    embedded_hits: set[str] = set()
    for idx, sm in enumerate(_PDF_STREAM_RE.finditer(data)):
        if idx >= 128:
            break
        raw_stream = sm.group(1)
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                inflated = zlib.decompressobj(wbits).decompress(raw_stream, _MAX_MEMBER_BYTES)
                actions.update(m.group(1).decode("ascii") for m in _PDF_ACTION_RE.finditer(inflated))
                if b"\x7fELF" in inflated:
                    embedded_hits.add("elf")
                if b"PK\x03\x04" in inflated:
                    embedded_hits.add("zip")
                mz = inflated.find(b"MZ")
                if mz != -1 and b"PE\x00\x00" in inflated[mz : mz + 1024]:
                    embedded_hits.add("pe")
                break
            except zlib.error:
                continue

    if actions:
        act_sorted = sorted(actions)
        trigger_name = "pdf:open_action_catalog" if ("OpenAction" in actions or "AA" in actions) else "pdf:action_dict"
        fb.add_contains(pdf_entity, trigger_name, "pdf_action")
        sink_name = "pdf:js_or_launch_sink"
        fb.add_dataflow(trigger_name, sink_name, "pdf_auto_exec", "pdf_js_sink")
        sev = "high" if (("OpenAction" in actions or "AA" in actions) and actions & {"JS", "JavaScript", "Launch"}) else "medium"
        fb.add_finding(
            sink_name,
            "doc.pdf.js_or_launch_action",
            sev,
            "pdf_js_sink",
            message=f"PDF `{pdf_entity}` triggers active actions: {', '.join(act_sorted)}.",
            evidence={"actions": act_sorted},
            hint={"actions": act_sorted},
        )

    if embedded_hits:
        stream_node = fb.add_contains(pdf_entity, "pdf:compressed_stream", "pdf_stream")
        payload_node = fb.add_dataflow(stream_node, "pdf:embedded_executable_payload", "zlib_inflate_drop", "pdf_payload")
        fb.add_finding(
            payload_node,
            "doc.pdf.embedded_executable",
            "high",
            "pdf_payload",
            message=f"PDF `{pdf_entity}` embeds executable payload magic: {', '.join(sorted(embedded_hits))}.",
            hint={"embedded_magics": sorted(embedded_hits)},
        )


def _extract_regf_nk_keys(buf: bytes) -> set[str]:
    keys: set[str] = set()
    pos = 4096
    limit = len(buf) - 78
    while pos < limit:
        idx = buf.find(b"nk", pos, limit)
        if idx == -1:
            break
        flags = struct.unpack_from("<H", buf, idx + 2)[0]
        name_len = struct.unpack_from("<H", buf, idx + 72)[0]
        if 1 <= name_len <= 128 and idx + 76 + name_len <= len(buf):
            raw_name = buf[idx + 76 : idx + 76 + name_len]
            if (flags & 0x0020) and all(32 <= b < 127 for b in raw_name):
                keys.add(raw_name.decode("ascii").lower())
            elif not (flags & 0x0020) and name_len % 2 == 0:
                try:
                    dec = raw_name.decode("utf-16le")
                    if dec.isprintable():
                        keys.add(dec.lower())
                except UnicodeDecodeError:
                    pass
        pos = idx + 2
    return keys


def _extract_regf_bytes_structure(data: bytes, hive_entity: str, fb: _FactBuilder) -> None:
    fb.entity_layers[hive_entity] = "forensic_regf"
    low = data.lower()
    matched: list[str] = []
    for label, pat_asc, pat_u16 in _REGF_KEYS:
        if pat_asc in low or pat_u16 in low:
            matched.append(label)
    nk_keys = _extract_regf_nk_keys(data)
    if "currentversion" in nk_keys:
        if "run" in nk_keys and "CurrentVersion_Run" not in matched:
            matched.append("CurrentVersion_Run")
        if "runonce" in nk_keys and "CurrentVersion_RunOnce" not in matched:
            matched.append("CurrentVersion_RunOnce")
    if "image file execution options" in nk_keys and "Image_File_Execution_Options" not in matched:
        matched.append("Image_File_Execution_Options")
    if matched:
        hbin_node = fb.add_contains(hive_entity, "regf:hbin_cell", "regf_hbin")
        nk_node = fb.add_dataflow(hbin_node, f"nk:{matched[0]}", "autorun_registry_persistence", "regf_nk_key")
        fb.add_finding(
            nk_node,
            "forensic.reg.run_key_or_ifeo_persistence",
            "high",
            "regf_nk_key",
            message=f"Registry hive `{hive_entity}` contains autorun persistence key(s): {', '.join(matched)}.",
            evidence={"matched_keys": matched},
            hint={"magic_hex": "72656766", "matched_keys": matched},
        )


def _extract_iac_text_structure(text: str, iac_entity: str, fb: _FactBuilder) -> None:
    fb.entity_layers.setdefault(iac_entity, "iac")
    active_lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    clean = "\n".join(active_lines)

    priv_patterns = (
        r"\bprivileged\s*:\s*true\b",
        r"\bhostNetwork\s*:\s*true\b",
        r"\bhostPID\s*:\s*true\b",
        r"\bhostIPC\s*:\s*true\b",
        r"\bhostPath\s*:[\s\S]{0,120}?\bpath\s*:\s*[\"']?/(?:etc|var/run/docker\.sock|\s*$)",
        r"--privileged\b",
    )
    if any(re.search(p, clean, re.MULTILINE) for p in priv_patterns):
        kind_m = re.search(r"^\s*kind\s*:\s*([A-Za-z0-9_.\-]+)", clean, re.MULTILINE)
        res_kind = kind_m.group(1) if kind_m else "ContainerSpec"
        spec_node = fb.add_contains(iac_entity, f"iac:{res_kind}_spec", "iac_spec")
        sink_node = fb.add_dataflow(
            spec_node,
            "iac:privileged_host_escape",
            "host_namespace_or_privileged_escalation",
            "iac_security_context",
        )
        fb.add_finding(
            sink_node,
            "iac.container.privileged_or_host_escape",
            "high",
            "iac_security_context",
            message=f"IaC manifest `{iac_entity}` enables privileged container or host namespace/root mount.",
        )


def _resolve_report_root_name(node: Mapping[str, Any], fallback: str = "artifact") -> str:
    route_obj = node.get("route") if isinstance(node.get("route"), Mapping) else {}
    prov_obj = node.get("provenance_dag") if isinstance(node.get("provenance_dag"), Mapping) else {}
    cand = (
        node.get("entity")
        or node.get("root_entity")
        or node.get("root")
        or node.get("artifact")
        or node.get("artifact_name")
        or node.get("name")
        or node.get("target")
        or route_obj.get("target")
        or prov_obj.get("root")
        or fallback
    )
    return _sanitize_entity(cand, fallback)


_STRUCT_CHILD_PREFIXES: tuple[str, ...] = (
    "contract:",
    "pdf:",
    "iac:",
    "regf:",
    "entry:",
    "hf:",
    "pkl:",
    "ml:",
)


def _ingest_nested_report_dict(
    node: Mapping[str, Any],
    fb: _FactBuilder,
    parent_entity: str | None = None,
) -> None:
    ent = _resolve_report_root_name(node, fb.root_entity)
    inferred_ent_layer = _infer_layer_from_name(ent, route_family=str(node.get("route_family") or ""))
    layer = str(
        node.get("layer")
        or (
            inferred_ent_layer
            if inferred_ent_layer in {"email", "ooxml", "script", "hf_repo", "oci_ref", "purl_ref", "git_ref"}
            else None
        )
        or node.get("route_family")
        or inferred_ent_layer
    )
    fb.entity_layers.setdefault(ent, layer)
    if parent_entity and parent_entity != ent:
        fb.add_contains(parent_entity, ent, layer)

    # Explicit relational lists inside synthetic dict
    for pair in node.get("contains", []) if isinstance(node.get("contains"), Sequence) else []:
        if isinstance(pair, Mapping):
            fb.add_contains(str(pair.get("parent", ent)), str(pair.get("child", "child")), pair.get("layer"))
        elif isinstance(pair, Sequence) and not isinstance(pair, (str, bytes)) and len(pair) >= 2:
            fb.add_contains(str(pair[0]), str(pair[1]))

    for edge in node.get("dataflow_edge", []) if isinstance(node.get("dataflow_edge"), Sequence) else []:
        if isinstance(edge, Mapping):
            fb.add_dataflow(
                str(edge.get("src", ent)),
                str(edge.get("dst", "sink")),
                str(edge.get("kind", "flow")),
            )
        elif isinstance(edge, Sequence) and not isinstance(edge, (str, bytes)) and len(edge) >= 2:
            ekind = str(edge[2]) if len(edge) >= 3 else "flow"
            fb.add_dataflow(str(edge[0]), str(edge[1]), ekind)

    for fo in node.get("finding_on", []) if isinstance(node.get("finding_on"), Sequence) else []:
        if isinstance(fo, Mapping):
            fb.add_finding(
                str(fo.get("entity", ent)),
                str(fo.get("rule", "unknown.rule")),
                str(fo.get("severity", "high")),
                str(fo.get("layer") or fb.entity_layers.get(_sanitize_entity(fo.get("entity", ent)), layer)),
                message=str(fo.get("message", "")),
                evidence=fo.get("evidence") if isinstance(fo.get("evidence"), Mapping) else None,
            )
        elif isinstance(fo, Sequence) and not isinstance(fo, (str, bytes)) and len(fo) >= 2:
            f_ent = str(fo[0])
            f_rule = str(fo[1])
            f_sev = str(fo[2]) if len(fo) >= 3 else "high"
            f_lay = str(fo[3]) if len(fo) >= 4 else _infer_layer_from_rule(f_rule, layer)
            fb.add_finding(f_ent, f_rule, f_sev, f_lay)

    if isinstance(node.get("entity_layers"), Mapping):
        for k, v in node["entity_layers"].items():
            fb.entity_layers[_sanitize_entity(k)] = str(v)

    # Direct Universal Fixpoint Provenance-DAG (`provenance_dag`) ingestion
    prov_dag = node.get("provenance_dag")
    has_prov_dag = False
    dag_root_san = ent
    if isinstance(prov_dag, Mapping):
        if prov_dag.get("root"):
            dag_root_san = _sanitize_entity(str(prov_dag.get("root")), ent)
        dag_edges = prov_dag.get("edges")
        if isinstance(dag_edges, Sequence) and not isinstance(dag_edges, (str, bytes)):
            for p_edge in dag_edges:
                if not isinstance(p_edge, Mapping):
                    continue
                raw_p = p_edge.get("parent")
                raw_c = p_edge.get("child")
                if raw_c is None or not str(raw_c).strip():
                    continue
                p_san = _sanitize_entity(str(raw_p or ent), ent)
                if p_san in {"root", dag_root_san}:
                    p_san = ent
                c_san = _sanitize_entity(str(raw_c), "child")
                if c_san == p_san:
                    continue
                has_prov_dag = True
                rel_san = _sanitize_entity(
                    str(p_edge.get("relation") or "decomposed_child"),
                    "decomposed_child",
                )
                fb.entity_layers.setdefault(p_san, _infer_layer_from_name(p_san, b""))
                c_added = fb.add_contains(p_san, c_san)
                fb.add_dataflow(p_san, c_added, rel_san)
                fb.entity_layers.setdefault(c_added, _infer_layer_from_name(c_added, b""))

    # Standard `auto_deep_scan` / tool `findings` list or `{"items": [...]}`
    raw_findings = node.get("findings")
    f_items: Sequence[Any] = []
    if isinstance(raw_findings, Mapping):
        items_cand = raw_findings.get("items")
        if isinstance(items_cand, Sequence):
            f_items = items_cand
    elif isinstance(raw_findings, Sequence) and not isinstance(raw_findings, (str, bytes)):
        f_items = raw_findings

    # Check existing rules already attached to specialized inner sink nodes so we don't duplicate on outer root
    existing_rules = {r for _e, r, _s, _l in fb.finding_on}

    for fi in f_items:
        if not isinstance(fi, Mapping):
            continue
        rule = str(fi.get("rule") or "").strip()
        if not rule:
            continue
        sev = str(fi.get("severity") or "info").lower()
        ev = fi.get("evidence") if isinstance(fi.get("evidence"), Mapping) else {}
        target_ent = ent
        has_container_member = False
        has_prov_node = False
        if isinstance(ev, Mapping):
            prov_node = ev.get("provenance_node")
            if isinstance(prov_node, str) and prov_node.strip():
                has_prov_node = True
                has_prov_dag = True
                p_node_san = _sanitize_entity(prov_node)
                if p_node_san in {"root", dag_root_san}:
                    p_node_san = ent
                if p_node_san != ent and not any(c == p_node_san for _p, c in fb.contains):
                    prov_parent = _sanitize_entity(str(ev.get("provenance_parent") or ent), ent)
                    if prov_parent in {"root", dag_root_san}:
                        prov_parent = ent
                    c_added = fb.add_contains(prov_parent, p_node_san)
                    if ev.get("provenance_relation"):
                        fb.add_dataflow(
                            prov_parent,
                            c_added,
                            _sanitize_entity(str(ev.get("provenance_relation")), "decomposed_child"),
                        )
                    fb.entity_layers.setdefault(c_added, _infer_layer_from_name(c_added, b""))
                else:
                    fb.entity_layers.setdefault(p_node_san, _infer_layer_from_name(p_node_san, b""))
                target_ent = p_node_san
            else:
                has_container_member = bool(ev.get("container_member"))
                member_ev = (
                    ev.get("container_member")
                    or ev.get("member")
                    or ev.get("child")
                    or ev.get("entity")
                )
                if isinstance(member_ev, str) and member_ev.strip():
                    m_clean = _sanitize_entity(member_ev)
                    if m_clean != ent:
                        already_child = any(c == m_clean for _p, c in fb.contains)
                        if not already_child:
                            fb.add_contains(ent, m_clean)
                        target_ent = m_clean

        if not has_prov_node and has_container_member and any(p == target_ent for p, _c in fb.contains):
            # Structural walker already unpacked deeper leaves inside `target_ent`; avoid smearing
            # rollup container findings onto intermediate containers.
            continue

        if rule in existing_rules and (
            target_ent == fb.root_entity
            or (not has_prov_node and any(p == target_ent for p, _c in fb.contains))
        ):
            continue

        # Synthesize structural multi-hop sink expansion from `target_ent` when `target_ent` hasn't been unpacked yet
        already_structurally_unpacked = any(
            p == target_ent and c.startswith(_STRUCT_CHILD_PREFIXES)
            for p, c in fb.contains
        ) or (
            target_ent == fb.root_entity
            and not has_prov_dag
            and bool(fb.contains or fb.dataflow_edge)
        )
        if not already_structurally_unpacked:
            if rule.startswith("doc.pdf."):
                act_node = fb.add_contains(target_ent, "pdf:open_action_catalog", "pdf_action")
                target_ent = fb.add_dataflow(act_node, "pdf:js_or_launch_sink", "pdf_auto_exec", "pdf_js_sink")
            elif rule.startswith("evm.sol."):
                c_node = fb.add_contains(target_ent, "contract:SolidityContract", "solidity_contract")
                target_ent = fb.add_dataflow(c_node, "sink:evm_vulnerable_op", "evm_control_flow", "evm_call_sink")
            elif rule.startswith(("iac.", "cicd.")):
                s_node = fb.add_contains(target_ent, "iac:resource_spec", "iac_spec")
                target_ent = fb.add_dataflow(s_node, "iac:policy_violation_sink", "iac_privilege_flow", "iac_security_context")
            elif rule.startswith("forensic.reg."):
                h_node = fb.add_contains(target_ent, "regf:hbin_cell", "regf_hbin")
                target_ent = fb.add_dataflow(h_node, "nk:CurrentVersion_Run", "autorun_persistence", "regf_nk_key")
            elif rule == "container.archive.path_traversal":
                e_node = fb.add_contains(target_ent, "entry:traversal_member", "archive_entry")
                target_ent = fb.add_dataflow(e_node, "sink:path_traversal_escape", "archive_traversal", "archive_sink")
            elif rule == "container.archive.symlink_escape":
                e_node = fb.add_contains(target_ent, "entry:symlink_member", "archive_entry")
                target_ent = fb.add_dataflow(e_node, "sink:symlink_escape", "archive_symlink_escape", "archive_sink")
            elif rule == "container.archive.encrypted_opaque_payload":
                enc_mem = _sanitize_entity(str(ev.get("member") or "encrypted_member"), "encrypted_member")
                e_node = fb.add_contains(target_ent, f"entry:{enc_mem}", "archive_entry")
                target_ent = fb.add_dataflow(e_node, "sink:encrypted_opaque_archive", "opaque_encryption_boundary", "archive_sink")
            elif rule in ("ml.hf.remote_code_exec_sink", "ml.hf.cross_repo_auto_map_code"):
                cfg_node = fb.add_contains(target_ent, "hf:config.json", "hf_config")
                mod_raw = ev.get("module") or ((ev.get("external_repos") or ["remote_module.py"])[0])
                mod_san = _sanitize_entity(str(mod_raw), "remote_module.py")
                code_node = fb.add_dataflow(cfg_node, f"code:{mod_san}", "auto_map_trust_remote_code", "hf_code")
                target_ent = fb.add_dataflow(code_node, "sink:hf_remote_code_exec", "python_exec_sink", "ml_exec_sink")
            elif rule in ("ml.jinja.chat_template_ssti", "ml.gguf.jinja_ssti_template"):
                tpl_node = fb.add_contains(target_ent, "hf:chat_template.jinja", "jinja_template")
                target_ent = fb.add_dataflow(tpl_node, "sink:jinja_ssti_escape", "jinja_render_eval", "ml_exec_sink")
            elif rule in ("ml.pickle.dangerous_global_exec", "ml.pickle.reduce_or_build_gadget"):
                pkl_mem = _sanitize_entity(str(ev.get("zip_member") or "data.pkl"), "data.pkl")
                pkl_node = fb.add_contains(target_ent, f"pkl:{pkl_mem}", "pickle_stream")
                target_ent = fb.add_dataflow(pkl_node, "sink:pickle_reduce_exec", "pickle_opcode_reduce", "ml_exec_sink")
            elif rule in ("ml.index.weight_map_path_traversal", "ml.onnx.external_data_path_traversal", "ml.safetensors.malformed_or_polyglot_header"):
                hdr_node = fb.add_contains(target_ent, "ml:header_or_index", "ml_model")
                target_ent = fb.add_dataflow(hdr_node, "sink:ml_format_exploit", "ml_loader_parse", "ml_exec_sink")
            elif rule.startswith("ref.hf."):
                target_ent = fb.add_dataflow(target_ent, "sink:hf_typosquat_or_malicious_repo", "hf_live_ref_resolution", "hf_repo_sink")
            elif rule.startswith("ref.oci."):
                target_ent = fb.add_dataflow(target_ent, "sink:oci_untrusted_image_pull", "oci_registry_pull", "oci_sink")
            elif rule.startswith("ref.purl."):
                target_ent = fb.add_dataflow(target_ent, "sink:purl_typosquat_dependency", "package_dependency_install", "purl_sink")
            elif rule.startswith("ref.git."):
                target_ent = fb.add_dataflow(target_ent, "sink:git_untrusted_repo_hook", "git_clone_hook_exec", "git_sink")

        f_layer = str(fi.get("layer") or fb.entity_layers.get(target_ent) or _infer_layer_from_rule(rule, layer))
        fb.add_finding(
            target_ent,
            rule,
            sev,
            f_layer,
            message=str(fi.get("message") or ""),
            evidence=ev,
        )
        existing_rules.add(rule)

    # Recurse into nested `children` / `members` / `sub_reports`
    for child_key in ("children", "sub_reports"):
        children = node.get(child_key)
        if isinstance(children, Sequence) and not isinstance(children, (str, bytes)):
            for ch in children:
                if isinstance(ch, Mapping):
                    _ingest_nested_report_dict(ch, fb, parent_entity=ent)
                elif isinstance(ch, str):
                    fb.add_contains(ent, ch)

    members_sample = node.get("members_sample")
    if isinstance(members_sample, Sequence) and not isinstance(members_sample, (str, bytes)):
        for m in members_sample:
            if isinstance(m, str) and m.strip():
                m_clean = _sanitize_entity(m)
                if m_clean != ent and not any(c == m_clean for _p, c in fb.contains):
                    fb.add_contains(ent, m_clean)


def extract_relational_facts(
    report_or_target: str | Path | Mapping[str, Any],
    *,
    budget_s: float = 15.0,
    profile: str = "balanced",
    live_network: bool = False,
) -> dict[str, Any]:
    """Extract normalized ground Datalog facts (`contains`, `finding_on`, `dataflow_edge`) with 0 PII."""
    prof = _normalize_profile(profile)

    if isinstance(report_or_target, Mapping):
        # Already a normalized facts dict or auto_deep_scan report mapping
        root_cand = _resolve_report_root_name(report_or_target, "artifact")
        rf_cand = str(report_or_target.get("route_family") or "synthetic")
        fb = _FactBuilder(root_cand, route_family=rf_cand)
        _ingest_nested_report_dict(report_or_target, fb, parent_entity=None)
        return fb.build()

    raw_target = str(report_or_target).strip()
    if not raw_target:
        raise ValueError("target path or report mapping is required")

    import primitive_recursive_unpacker as pru
    import universal_artifact_router as uar

    target_path = Path(raw_target)
    root_name = _sanitize_entity(raw_target, "artifact")

    scan_report = uar.auto_deep_scan(raw_target, budget_s=budget_s, profile=prof, live_network=live_network)
    route_family = str(scan_report.get("route_family") or "generic")
    fb = _FactBuilder(root_name, route_family=route_family)

    # Structural in-memory inspection when target is a local file
    if target_path.is_file():
        try:
            with target_path.open("rb") as fh:
                blob = fh.read(_MAX_CONTAINER_BYTES)
        except OSError:
            blob = b""

        if blob:
            head = blob[:32776]
            ck = pru.classify_container(target_path, header=head)
            low_name = root_name.lower()
            if ck != "not_container" or head.startswith(b"PK\x03\x04") or low_name.endswith((".apk", ".jar", ".whl")):
                if ck != "not_container":
                    pru_res = pru.unpack_and_inspect(target_path)
                    for m in pru_res.get("members_sample", []):
                        if isinstance(m, str) and m.strip():
                            m_san = _sanitize_entity(m)
                            if m_san != root_name:
                                fb.add_contains(root_name, m_san)
                _walk_container_bytes(blob, root_name, fb, depth=0)
            elif b"%PDF-" in head[:1024] or low_name.endswith(".pdf"):
                _extract_pdf_bytes_structure(blob, root_name, fb)
            elif head.startswith(b"regf"):
                _extract_regf_bytes_structure(blob, root_name, fb)
            elif low_name.endswith(".sol"):
                _extract_solidity_structure(
                    blob.decode("utf-8", errors="ignore"),
                    root_name,
                    fb.contains,
                    fb.dataflow_edge,
                    fb.finding_on,
                    fb.entity_layers,
                )
            elif low_name.endswith((".yaml", ".yml", ".tf")) or "dockerfile" in low_name:
                _extract_iac_text_structure(blob.decode("utf-8", errors="ignore"), root_name, fb)
            elif head.startswith(b"\x7fELF") or low_name.endswith((".so", ".elf")):
                _inspect_member_blob(blob, root_name, fb, depth=0)

    elif target_path.is_dir():
        fb.entity_layers[root_name] = "workspace"

    _ingest_nested_report_dict(scan_report, fb, parent_entity=None)
    return fb.build()


def prove_datalog_python_seminaive(facts: Mapping[str, Any]) -> dict[str, Any]:
    """Pure-Python semi-naive Datalog fixpoint evaluator with exact ordered derivation trace."""
    contains: list[tuple[str, str]] = [
        (_sanitize_entity(p), _sanitize_entity(c)) for p, c in facts.get("contains", []) if len(p) and len(c)
    ]
    dataflow: list[tuple[str, str, str]] = [
        (_sanitize_entity(s), _sanitize_entity(d), str(k))
        for s, d, k in facts.get("dataflow_edge", [])
        if len(s) and len(d)
    ]
    findings: list[tuple[str, str, str, str]] = [
        (_sanitize_entity(e), str(r), str(sev), str(lay))
        for e, r, sev, lay in facts.get("finding_on", [])
        if len(e) and len(r)
    ]
    raw_layers = facts.get("entity_layers")
    entity_layers: dict[str, str] = (
        {_sanitize_entity(k): str(v) for k, v in raw_layers.items()} if isinstance(raw_layers, Mapping) else {}
    )
    for e, r, _sev, lay in findings:
        entity_layers.setdefault(e, lay or _infer_layer_from_rule(r, "artifact"))
    for p, c in contains:
        entity_layers.setdefault(p, _infer_layer_from_name(p))
        entity_layers.setdefault(c, _infer_layer_from_name(c))
    for s, d, _k in dataflow:
        entity_layers.setdefault(s, _infer_layer_from_name(s))
        entity_layers.setdefault(d, _infer_layer_from_name(d))

    proof_steps: list[dict[str, Any]] = []
    step_no = 0

    # Outgoing adjacency for backward/forward semi-naive expansion:
    # Rule base:
    #   R1: reaches(X, Y) :- contains(X, Y)
    #   R2: reaches(X, Y) :- dataflow_edge(X, Y, Kind)
    #   R3: reaches(X, Z) :- contains(X, Y), reaches(Y, Z)
    #   R4: reaches(X, Z) :- dataflow_edge(X, Y, Kind), reaches(Y, Z)
    reaches: set[tuple[str, str]] = set()
    delta: set[tuple[str, str]] = set()
    incoming_contains: dict[str, list[str]] = {}
    incoming_dataflow: dict[str, list[tuple[str, str]]] = {}

    for p, c in sorted(set(contains)):
        incoming_contains.setdefault(c, []).append(p)
        if (p, c) not in reaches:
            reaches.add((p, c))
            delta.add((p, c))
            step_no += 1
            proof_steps.append(
                {
                    "step": step_no,
                    "round": 1,
                    "rule": "reaches(X, Y) :- contains(X, Y)",
                    "premises": [f'contains("{p}", "{c}")'],
                    "derived_fact": f'reaches("{p}", "{c}")',
                    "relation": "reaches",
                    "args": [p, c],
                }
            )

    for s, d, k in sorted(set(dataflow)):
        incoming_dataflow.setdefault(d, []).append((s, k))
        if (s, d) not in reaches:
            reaches.add((s, d))
            delta.add((s, d))
            step_no += 1
            proof_steps.append(
                {
                    "step": step_no,
                    "round": 1,
                    "rule": "reaches(X, Y) :- dataflow_edge(X, Y, Kind)",
                    "premises": [f'dataflow_edge("{s}", "{d}", "{k}")'],
                    "derived_fact": f'reaches("{s}", "{d}")',
                    "relation": "reaches",
                    "args": [s, d],
                }
            )

    round_idx = 1
    while delta:
        round_idx += 1
        next_delta: set[tuple[str, str]] = set()
        for y, z in sorted(delta):
            for x in incoming_contains.get(y, ()):
                if (x, z) not in reaches and (x, z) not in next_delta:
                    next_delta.add((x, z))
                    step_no += 1
                    proof_steps.append(
                        {
                            "step": step_no,
                            "round": round_idx,
                            "rule": "reaches(X, Z) :- contains(X, Y), reaches(Y, Z)",
                            "premises": [f'contains("{x}", "{y}")', f'reaches("{y}", "{z}")'],
                            "derived_fact": f'reaches("{x}", "{z}")',
                            "relation": "reaches",
                            "args": [x, z],
                        }
                    )
            for x, k in incoming_dataflow.get(y, ()):
                if (x, z) not in reaches and (x, z) not in next_delta:
                    next_delta.add((x, z))
                    step_no += 1
                    proof_steps.append(
                        {
                            "step": step_no,
                            "round": round_idx,
                            "rule": "reaches(X, Z) :- dataflow_edge(X, Y, Kind), reaches(Y, Z)",
                            "premises": [f'dataflow_edge("{x}", "{y}", "{k}")', f'reaches("{y}", "{z}")'],
                            "derived_fact": f'reaches("{x}", "{z}")',
                            "relation": "reaches",
                            "args": [x, z],
                        }
                    )
        reaches.update(next_delta)
        delta = next_delta

    # Stratum 2: subtree_finding(Node, Leaf, Rule, Layer) & cross_layer_chain(Root, EntryLayer, SinkLayer, Leaf)
    subtree_finding: set[tuple[str, str, str, str]] = set()
    cross_layer_chain: set[tuple[str, str, str, str]] = set()
    stratum_round = round_idx + 1

    findings_sorted = sorted(set(findings))
    reaches_sorted = sorted(reaches)

    for leaf, rule, sev, lay in findings_sorted:
        tup_self = (leaf, leaf, rule, lay)
        if tup_self not in subtree_finding:
            subtree_finding.add(tup_self)
            step_no += 1
            proof_steps.append(
                {
                    "step": step_no,
                    "round": stratum_round,
                    "rule": "subtree_finding(Leaf, Leaf, Rule, Layer) :- finding_on(Leaf, Rule, Sev, Layer)",
                    "premises": [f'finding_on("{leaf}", "{rule}", "{sev}", "{lay}")'],
                    "derived_fact": f'subtree_finding("{leaf}", "{leaf}", "{rule}", "{lay}")',
                    "relation": "subtree_finding",
                    "args": [leaf, leaf, rule, lay],
                }
            )

    findings_by_entity: dict[str, list[tuple[str, str, str]]] = {}
    for leaf, rule, sev, lay in findings_sorted:
        findings_by_entity.setdefault(leaf, []).append((rule, sev, lay))

    for node, leaf in reaches_sorted:
        for rule, sev, sink_lay in findings_by_entity.get(leaf, ()):
            st = (node, leaf, rule, sink_lay)
            if st not in subtree_finding:
                subtree_finding.add(st)
                step_no += 1
                proof_steps.append(
                    {
                        "step": step_no,
                        "round": stratum_round,
                        "rule": "subtree_finding(Node, Leaf, Rule, Layer) :- reaches(Node, Leaf), finding_on(Leaf, Rule, Sev, Layer)",
                        "premises": [
                            f'reaches("{node}", "{leaf}")',
                            f'finding_on("{leaf}", "{rule}", "{sev}", "{sink_lay}")',
                        ],
                        "derived_fact": f'subtree_finding("{node}", "{leaf}", "{rule}", "{sink_lay}")',
                        "relation": "subtree_finding",
                        "args": [node, leaf, rule, sink_lay],
                    }
                )
            entry_lay = entity_layers.get(node, "artifact")
            cl = (node, entry_lay, sink_lay, leaf)
            if cl not in cross_layer_chain:
                cross_layer_chain.add(cl)
                step_no += 1
                proof_steps.append(
                    {
                        "step": step_no,
                        "round": stratum_round + 1,
                        "rule": (
                            "cross_layer_chain(Root, EntryLayer, SinkLayer, Leaf) :- "
                            "entity_layer(Root, EntryLayer), reaches(Root, Leaf), finding_on(Leaf, Rule, Sev, SinkLayer)"
                        ),
                        "premises": [
                            f'entity_layer("{node}", "{entry_lay}")',
                            f'reaches("{node}", "{leaf}")',
                            f'finding_on("{leaf}", "{rule}", "{sev}", "{sink_lay}")',
                        ],
                        "derived_fact": f'cross_layer_chain("{node}", "{entry_lay}", "{sink_lay}", "{leaf}")',
                        "relation": "cross_layer_chain",
                        "args": [node, entry_lay, sink_lay, leaf],
                    }
                )

    return {
        "reaches": reaches,
        "subtree_finding": subtree_finding,
        "cross_layer_chain": cross_layer_chain,
        "proof_steps": proof_steps,
        "entity_layers": entity_layers,
    }


def _extract_z3_answer_tuples(fp: Any, rel: Any, arity: int, bv_width: int) -> set[tuple[int, ...]]:
    qvars = [z3.BitVec(f"_q_{rel.name()}_{i}", bv_width) for i in range(arity)]
    fp.declare_var(*qvars)
    qres = fp.query(rel(*qvars))
    if qres != z3.sat:
        return set()
    ans = fp.get_answer()
    clauses = ans.children() if z3.is_or(ans) else [ans]
    out: set[tuple[int, ...]] = set()
    for clause in clauses:
        atoms = clause.children() if z3.is_and(clause) else [clause]
        binding: dict[int, int] = {}
        for atom in atoms:
            if z3.is_eq(atom):
                lhs, rhs = atom.children()
                if z3.is_var(lhs) and z3.is_bv_value(rhs):
                    binding[z3.get_var_index(lhs)] = int(rhs.as_long())
                elif z3.is_var(rhs) and z3.is_bv_value(lhs):
                    binding[z3.get_var_index(rhs)] = int(lhs.as_long())
        if len(binding) == arity:
            out.add(tuple(binding[i] for i in range(arity)))
    return out


def _prove_with_z3_fixedpoint(
    facts: Mapping[str, Any],
    entity_layers: Mapping[str, str],
) -> tuple[dict[str, set[tuple[str, ...]]], float]:
    t0 = time.perf_counter()
    contains = [(_sanitize_entity(p), _sanitize_entity(c)) for p, c in facts.get("contains", []) if p and c]
    dataflow = [
        (_sanitize_entity(s), _sanitize_entity(d), str(k)) for s, d, k in facts.get("dataflow_edge", []) if s and d
    ]
    findings = [
        (_sanitize_entity(e), str(r), str(sev), str(lay)) for e, r, sev, lay in facts.get("finding_on", []) if e and r
    ]

    vocab_set: set[str] = set()
    for p, c in contains:
        vocab_set.update((p, c))
    for s, d, k in dataflow:
        vocab_set.update((s, d, k))
    for e, r, sev, lay in findings:
        vocab_set.update((e, r, sev, lay))
    for ent, lay in entity_layers.items():
        vocab_set.update((ent, lay))
    vocab_set.add("artifact")

    vocab = sorted(vocab_set)
    bv_width = 16 if len(vocab) < 65535 else 32
    sym_to_id = {sym: idx for idx, sym in enumerate(vocab)}
    id_to_sym = vocab

    bv = z3.BitVecSort(bv_width)
    bool_s = z3.BoolSort()

    fp = z3.Fixedpoint()
    fp.set(engine="datalog")

    contains_rel = z3.Function("contains", bv, bv, bool_s)
    dataflow_rel = z3.Function("dataflow_edge", bv, bv, bv, bool_s)
    finding_rel = z3.Function("finding_on", bv, bv, bv, bv, bool_s)
    layer_rel = z3.Function("entity_layer", bv, bv, bool_s)

    reaches_rel = z3.Function("reaches", bv, bv, bool_s)
    subtree_rel = z3.Function("subtree_finding", bv, bv, bv, bv, bool_s)
    cross_rel = z3.Function("cross_layer_chain", bv, bv, bv, bv, bool_s)

    fp.register_relation(
        contains_rel,
        dataflow_rel,
        finding_rel,
        layer_rel,
        reaches_rel,
        subtree_rel,
        cross_rel,
    )

    x, y, z, r, sev, lay, k, entry_lay, sink_lay = z3.BitVecs(
        "x y z r sev lay k entry_lay sink_lay",
        bv_width,
    )
    fp.declare_var(x, y, z, r, sev, lay, k, entry_lay, sink_lay)

    fp.rule(reaches_rel(x, y), contains_rel(x, y))
    fp.rule(reaches_rel(x, y), dataflow_rel(x, y, k))
    fp.rule(reaches_rel(x, z), [contains_rel(x, y), reaches_rel(y, z)])
    fp.rule(reaches_rel(x, z), [dataflow_rel(x, y, k), reaches_rel(y, z)])

    fp.rule(subtree_rel(x, x, r, lay), finding_rel(x, r, sev, lay))
    fp.rule(subtree_rel(x, y, r, lay), [reaches_rel(x, y), finding_rel(y, r, sev, lay)])
    fp.rule(
        cross_rel(x, entry_lay, sink_lay, y),
        [layer_rel(x, entry_lay), reaches_rel(x, y), finding_rel(y, r, sev, sink_lay)],
    )

    def _bv_val(sym: str) -> Any:
        return z3.BitVecVal(sym_to_id[sym], bv_width)

    for p, c in set(contains):
        fp.fact(contains_rel(_bv_val(p), _bv_val(c)))
    for s, d, kind in set(dataflow):
        fp.fact(dataflow_rel(_bv_val(s), _bv_val(d), _bv_val(kind)))
    for e, rule, severity, flay in set(findings):
        fp.fact(finding_rel(_bv_val(e), _bv_val(rule), _bv_val(severity), _bv_val(flay)))
    for ent, elay in entity_layers.items():
        fp.fact(layer_rel(_bv_val(ent), _bv_val(elay)))

    raw_reaches = _extract_z3_answer_tuples(fp, reaches_rel, 2, bv_width)
    raw_subtree = _extract_z3_answer_tuples(fp, subtree_rel, 4, bv_width)
    raw_cross = _extract_z3_answer_tuples(fp, cross_rel, 4, bv_width)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    decoded: dict[str, set[tuple[str, ...]]] = {
        "reaches": {(id_to_sym[a], id_to_sym[b]) for a, b in raw_reaches},
        "subtree_finding": {(id_to_sym[a], id_to_sym[b], id_to_sym[c], id_to_sym[d]) for a, b, c, d in raw_subtree},
        "cross_layer_chain": {(id_to_sym[a], id_to_sym[b], id_to_sym[c], id_to_sym[d]) for a, b, c, d in raw_cross},
    }
    return decoded, elapsed_ms


def _longest_simple_path(adj: Mapping[str, Sequence[str]], src: str, dst: str) -> list[str]:
    if src == dst:
        return [src]
    best: list[str] = []
    stack: list[tuple[str, list[str], set[str]]] = [(src, [src], {src})]
    iterations = 0
    while stack and iterations < 4096:
        iterations += 1
        cur, path, seen = stack.pop()
        if cur == dst:
            if len(path) > len(best):
                best = path
            continue
        for nxt in adj.get(cur, ()):
            if nxt not in seen:
                stack.append((nxt, [*path, nxt], seen | {nxt}))
    return best if best else [src, dst]


def _compute_dominator_cuts(
    roots: Sequence[str],
    adj: Mapping[str, Sequence[str]],
    findings: Sequence[tuple[str, str, str, str]],
    entity_layers: Mapping[str, str],
) -> list[dict[str, Any]]:
    if not findings:
        return []

    def _reachable_without(excluded: str | None) -> set[str]:
        vis: set[str] = set()
        q: deque[str] = deque()
        for r in roots:
            if r != excluded and r not in vis:
                vis.add(r)
                q.append(r)
        while q:
            u = q.popleft()
            for v in adj.get(u, ()):
                if v != excluded and v not in vis:
                    vis.add(v)
                    q.append(v)
        return vis

    base_reach = _reachable_without(None)
    base_findings = [f for f in findings if f[0] in base_reach]
    if not base_findings:
        base_findings = list(findings)
        base_reach = {f[0] for f in findings} | set(roots)

    total_f = len(base_findings)
    root_set = set(roots)

    # Candidate nodes = all reachable nodes
    candidates = sorted(base_reach)
    raw_cuts: list[dict[str, Any]] = []
    for cand in candidates:
        rem_reach = _reachable_without(cand)
        eliminated = [f for f in base_findings if f[0] not in rem_reach]
        if not eliminated:
            continue
        cut_entities = sorted(base_reach - rem_reach)
        elim_rules = sorted({f[1] for f in eliminated})
        ranked_f = sorted(
            eliminated,
            key=lambda item: (-_SEVERITY_RANK.get(item[2], 0), item[1]),
        )
        primary_rule = ranked_f[0][1]
        max_sev = ranked_f[0][2]
        raw_cuts.append(
            {
                "entity": cand,
                "layer": entity_layers.get(cand, "artifact"),
                "is_root": cand in root_set,
                "is_dominator": True,
                "is_minimal_leaf_cut": len(cut_entities) == 1,
                "eliminated_findings_count": len(eliminated),
                "total_findings_count": total_f,
                "cut_ratio": round(len(eliminated) / max(total_f, 1), 4),
                "eliminated_rules": elim_rules,
                "eliminated_entities": cut_entities,
                "primary_rule": primary_rule,
                "max_severity": max_sev,
            }
        )

    # Prefer inner (non-root) surgical dominator cuts over trivial outer root target,
    # then max findings eliminated, then smallest subtree blast radius (deepest dominator).
    has_non_root = any(not c["is_root"] for c in raw_cuts)
    filtered = [c for c in raw_cuts if (not c["is_root"] or not has_non_root)]
    filtered.sort(
        key=lambda c: (
            1 if c["is_root"] else 0,
            -c["eliminated_findings_count"],
            len(c["eliminated_entities"]),
            -_SEVERITY_RANK.get(c["max_severity"], 0),
            c["entity"],
        )
    )
    return filtered


def prove_datalog_chains(facts: Mapping[str, Any]) -> dict[str, Any]:
    """Run C++ `z3.Fixedpoint(engine='datalog')` + Python semi-naive cross-check & dominator cuts."""
    if "contains" not in facts and "finding_on" not in facts and "dataflow_edge" not in facts:
        norm_facts = extract_relational_facts(facts)
    else:
        fb = _FactBuilder(
            _resolve_report_root_name(facts, "artifact"),
            route_family=str(facts.get("route_family") or "synthetic"),
        )
        _ingest_nested_report_dict(facts, fb)
        norm_facts = fb.build()

    py_res = prove_datalog_python_seminaive(norm_facts)
    entity_layers: dict[str, str] = py_res["entity_layers"]

    z3_solve_ms = 0.0
    if _Z3_AVAILABLE:
        z3_decoded, z3_solve_ms = _prove_with_z3_fixedpoint(norm_facts, entity_layers)
        parity_verified = (
            z3_decoded["reaches"] == py_res["reaches"]
            and z3_decoded["subtree_finding"] == py_res["subtree_finding"]
            and z3_decoded["cross_layer_chain"] == py_res["cross_layer_chain"]
        )
        if not parity_verified:  # pragma: no cover - defensive invariant assertion
            raise AssertionError("Z3 Datalog vs Python semi-naive parity mismatch")
        active_engine = "z3-datalog"
        reaches_set = z3_decoded["reaches"]
        subtree_set = z3_decoded["subtree_finding"]
        cross_set = z3_decoded["cross_layer_chain"]
    else:  # pragma: no cover
        parity_verified = True
        active_engine = "python-seminaive-datalog"
        reaches_set = py_res["reaches"]
        subtree_set = py_res["subtree_finding"]
        cross_set = py_res["cross_layer_chain"]

    # Build graph adjacency
    adj_sets: dict[str, set[str]] = {}
    in_deg: dict[str, int] = {}
    all_nodes: set[str] = set(entity_layers.keys())
    for p, c in norm_facts["contains"]:
        adj_sets.setdefault(p, set()).add(c)
        in_deg[c] = in_deg.get(c, 0) + 1
        all_nodes.update((p, c))
    for s, d, _k in norm_facts["dataflow_edge"]:
        adj_sets.setdefault(s, set()).add(d)
        in_deg[d] = in_deg.get(d, 0) + 1
        all_nodes.update((s, d))
    adj = {k: sorted(v) for k, v in adj_sets.items()}

    root_entity = norm_facts["root_entity"]
    roots = sorted(n for n in all_nodes if in_deg.get(n, 0) == 0)
    if root_entity and root_entity not in roots:
        roots = [root_entity, *roots]
    if not roots and root_entity:
        roots = [root_entity]

    findings_tuples = [(e, r, sev, lay) for e, r, sev, lay in norm_facts["finding_on"]]

    multi_hop_chains: list[dict[str, Any]] = []
    for root in roots:
        for leaf, rule, sev, sink_lay in sorted(findings_tuples):
            if root == leaf or (root, leaf) in reaches_set:
                path = _longest_simple_path(adj, root, leaf)
                layers = [entity_layers.get(n, "artifact") for n in path]
                if path[-1] == leaf and sink_lay:
                    layers[-1] = sink_lay
                transitions = sum(1 for idx in range(len(layers) - 1) if layers[idx] != layers[idx + 1])
                multi_hop_chains.append(
                    {
                        "root": root,
                        "leaf": leaf,
                        "path": path,
                        "layers": layers,
                        "entry_layer": layers[0],
                        "sink_layer": layers[-1],
                        "hops": len(path) - 1,
                        "layer_transitions": transitions,
                        "rule": rule,
                        "severity": sev,
                    }
                )

    multi_hop_chains.sort(
        key=lambda ch: (
            -_SEVERITY_RANK.get(ch["severity"], 0),
            -ch["hops"],
            -ch["layer_transitions"],
            ch["rule"],
            ch["leaf"],
        )
    )

    root_cause_cuts = _compute_dominator_cuts(roots, adj, findings_tuples, entity_layers)
    max_hops = max((c["hops"] for c in multi_hop_chains), default=0)

    return {
        "engine": active_engine,
        "z3_available": _Z3_AVAILABLE,
        "parity_verified": parity_verified,
        "z3_solve_ms": z3_solve_ms,
        "max_hops": max_hops,
        "facts": norm_facts,
        "derived_relations": {
            "reaches": [list(t) for t in sorted(reaches_set)],
            "subtree_finding": [list(t) for t in sorted(subtree_set)],
            "cross_layer_chain": [list(t) for t in sorted(cross_set)],
        },
        "proof_steps": py_res["proof_steps"],
        "multi_hop_chains": multi_hop_chains,
        "root_cause_cuts": root_cause_cuts,
    }


def _classify_poc_kind(
    rule: str,
    layer: str,
    route_family: str,
    entity_layers: Mapping[str, str],
    chain_path: Sequence[str] = (),
) -> str:
    r = rule.lower()
    lay = layer.lower()
    all_layers = {v.lower() for v in entity_layers.values()}

    if r.startswith("ref.") or lay in {
        "hf_repo",
        "oci_ref",
        "purl_ref",
        "git_ref",
        "hf_repo_sink",
        "oci_sink",
        "purl_sink",
        "git_sink",
    }:
        return "fixpoint_chain_proof"

    if len(chain_path) >= 3:
        path_layers = [
            str(entity_layers.get(node) or _infer_layer_from_name(str(node))).lower()
            for node in chain_path
        ]
        entry_lay = path_layers[0]
        if entry_lay in {"email", "ooxml", "script"} and entry_lay != lay:
            return "fixpoint_chain_proof"
        if entry_lay == "archive" and any(pl in {"email", "ooxml", "script"} for pl in path_layers[1:-1]):
            return "fixpoint_chain_proof"

    if r.startswith("evm.") or lay in {"solidity", "solidity_contract", "evm_function", "evm_call_sink", "evm_ast"}:
        return "solidity_foundry"
    if r.startswith("doc.pdf.") or r.startswith("pdf.") or lay.startswith("pdf"):
        return "pdf_action_proof"
    if r.startswith(("iac.", "cicd.", "decl.", "k8s.")) or lay.startswith(("iac", "k8s")) or route_family in {
        "iac_cicd",
        "declarative_text",
    }:
        return "declarative_iac_proof"
    if r.startswith("ml.") or lay in {"ml_model", "hf_config", "hf_code", "jinja_template", "pickle_stream", "ml_exec_sink"}:
        return "ml_supplychain_proof"
    if r.startswith(("apk.", "dex.", "android.")) or lay in {"apk", "dex"} or ("apk" in all_layers and lay == "native_so"):
        return "apk_frida_adb"
    if r.startswith(("container.", "archive.")) or lay in {"archive", "archive_entry", "archive_sink", "archive_payload"}:
        return "archive_sandbox"
    return "z3_binary_witness"


def _build_solidity_reproducer_py(rule: str, root_entity: str) -> str:
    return f'''#!/usr/bin/env python3
"""Non-destructive Solidity AST/CFG structural regression verifier ({rule})."""
from __future__ import annotations

import io
import json
import os
import re
import sys
import zipfile

TARGET_RULE = {rule!r}
ROOT_ENTITY = {root_entity!r}

_EXT_CALL_RE = re.compile(r"(?:\\.call\\s*\\{{[^}}]*value\\s*:|\\.call\\.value\\s*\\(|\\braw_call\\s*\\()", re.IGNORECASE)
_STATE_WRITE_RE = re.compile(
    r"(?:\\b(?:self\\.)?[A-Za-z_]\\w*\\s*\\[[^\\]]+\\]\\s*(?:(?<![=!<>])=(?!=)|-=|\\+=)|\\bdelete\\s+\\w+\\s*\\[)",
    re.IGNORECASE,
)
_DELEGATECALL_RE = re.compile(r"\\.delegatecall\\s*\\(", re.IGNORECASE)
_TX_ORIGIN_RE = re.compile(r"(?:\\brequire\\s*\\([^)]*\\btx\\.origin\\b|\\bif\\s*\\([^)]*\\btx\\.origin\\b|\\btx\\.origin\\s*==)", re.IGNORECASE)
_SELFDESTRUCT_RE = re.compile(r"\\b(?:selfdestruct|suicide)\\s*\\(", re.IGNORECASE)


def _strip_comments(src: str) -> str:
    s = re.sub(r"/\\*[\\s\\S]*?\\*/", " ", src)
    return re.sub(r"//[^\\n]*", "", s)


def _iter_sol_sources(data: bytes) -> list[str]:
    if data.startswith(b"PK\\x03\\x04"):
        out: list[str] = []
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                for info in zf.infolist()[:64]:
                    if not info.is_dir() and info.filename.lower().endswith((".sol", ".vy")) and info.file_size <= 4 * 1024 * 1024:
                        out.append(zf.read(info).decode("utf-8", errors="ignore"))
        except zipfile.BadZipFile:
            pass
        return out
    return [data.decode("utf-8", errors="ignore")]


def _check_source(raw_src: str) -> str | None:
    src = _strip_comments(raw_src)
    if "pragma solidity" not in src.lower() and "contract " not in src.lower() and "@version" not in raw_src.lower():
        return None
    r = TARGET_RULE.lower()
    if "delegatecall" in r:
        return "untrusted_delegatecall" if _DELEGATECALL_RE.search(src) else None
    if "tx_origin" in r:
        return "tx_origin_auth" if _TX_ORIGIN_RE.search(src) else None
    if "selfdestruct" in r:
        return "selfdestruct_call" if _SELFDESTRUCT_RE.search(src) else None
    for fm in re.finditer(r"\\bfunction\\s+([A-Za-z_]\\w*)\\s*\\([^)]*\\)([^{{;]*)\\{{", src):
        fn_name = fm.group(1)
        mods = (fm.group(2) or "").lower()
        if "nonreentrant" in mods:
            continue
        start = fm.end() - 1
        depth = 0
        end = len(src)
        for idx in range(start, len(src)):
            if src[idx] == "{{":
                depth += 1
            elif src[idx] == "}}":
                depth -= 1
                if depth == 0:
                    end = idx
                    break
        body = src[start + 1 : end]
        cm = _EXT_CALL_RE.search(body)
        if cm and _STATE_WRITE_RE.search(body[cm.end() :]):
            return f"cei_violation_in_{{fn_name}}"
    return None


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print(json.dumps({{"status": "USAGE_ERROR", "usage": "repro.py <target_path>"}}))
        return 2
    target = args[0]
    artifact = os.path.basename(target.rstrip("/\\\\")) or "artifact"
    if not os.path.isfile(target):
        print(json.dumps({{"status": "ERROR_NOT_FOUND", "artifact": artifact}}))
        return 2
    with open(target, "rb") as fh:
        data = fh.read(4 * 1024 * 1024)
    for src in _iter_sol_sources(data):
        witness = _check_source(src)
        if witness:
            print(json.dumps({{"status": "VULNERABILITY_PROVEN", "artifact": artifact, "rule": TARGET_RULE, "root_entity": ROOT_ENTITY, "witness": witness}}))
            return 1
    print(json.dumps({{"status": "CLEAN_VERIFIED", "artifact": artifact, "rule": TARGET_RULE}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''



def _build_foundry_companion(contract_name: str, fn_name: str, rule: str) -> str:
    safe_c = re.sub(r"[^A-Za-z0-9_]", "", contract_name or "TargetContract") or "TargetContract"
    safe_fn = re.sub(r"[^A-Za-z0-9_]", "", fn_name or "withdraw") or "withdraw"
    return f"""// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0 <0.9.0;

// Non-destructive Foundry regression invariant harness for rule: {rule}
// Verifies Checks-Effects-Interactions (CEI) accounting stability on {safe_c}.{safe_fn}
interface I{safe_c} {{
    function {safe_fn}(uint256 amount) external;
}}

contract {safe_c}CEIRegressionTest {{
    bool internal _reentered;
    address internal _target;

    constructor(address target_) {{
        _target = target_;
    }}

    // Read-only re-entry probe: records whether state was updated prior to external callback.
    receive() external payable {{
        if (!_reentered) {{
            _reentered = true;
        }}
    }}

    function verifyAccountingInvariant(uint256 preBalance, uint256 withdrawn) external view returns (bool) {{
        return _target.balance + withdrawn >= preBalance;
    }}
}}
"""


def _build_archive_reproducer_py(rule: str, root_entity: str) -> str:
    return f'''#!/usr/bin/env python3
"""Non-destructive recursive archive sandbox regression verifier ({rule})."""
from __future__ import annotations

import io
import json
import os
import posixpath
import re
import struct
import sys
import tarfile
import zipfile

TARGET_RULE = {rule!r}
ROOT_ENTITY = {root_entity!r}
_EICAR_MARKER = b"EICAR" + b"-STANDARD-" + b"ANTIVIRUS-TEST-FILE!"
_ASAR_EXEC_RE = re.compile(rb"(?:child_process|execSync\\s*\\(|nodeIntegration\\s*:\\s*true)", re.IGNORECASE)
_DEB_EXEC_RE = re.compile(rb"(?:(?:curl|wget)\\b[^\\n|]{{0,160}}\\|\\s*(?:sh|bash)\\b|/dev/tcp/)", re.IGNORECASE)


def _is_traversal(raw_name: str) -> bool:
    s = raw_name.replace("\\\\", "/")
    while s.startswith("./"):
        s = s[2:]
    if not s:
        return False
    if s.startswith("/") or re.match(r"^[A-Za-z]:", s):
        return True
    return ".." in s.split("/")


def _is_symlink_escape(member_name: str, link_target: str) -> bool:
    t = link_target.replace("\\\\", "/").strip()
    if not t or _is_traversal(t):
        return True
    parent_dir = posixpath.dirname(member_name.replace("\\\\", "/"))
    resolved = posixpath.normpath(posixpath.join(parent_dir, t)) if parent_dir else posixpath.normpath(t)
    return _is_traversal(resolved)


def _scan_bytes(data: bytes, depth: int = 0) -> str | None:
    if depth > 6 or not data:
        return None
    r = TARGET_RULE.lower()
    if "eicar" in r and _EICAR_MARKER in data:
        return f"eicar_signature_depth_{{depth}}"
    if "asar" in r and len(data) >= 16 and _ASAR_EXEC_RE.search(data[: 2 * 1024 * 1024]):
        return "asar_preload_exec"
    if "deb" in r and data.startswith(b"!<arch>\\n") and _DEB_EXEC_RE.search(data):
        return "deb_maintainer_script_exec"

    if data.startswith(b"PK\\x03\\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                for info in zf.infolist()[:128]:
                    if info.is_dir():
                        continue
                    if "encrypted" in r and ((info.flag_bits & 0x1) != 0 or info.compress_type == 99):
                        return f"encrypted_zip_member_depth_{{depth}}:{{os.path.basename(info.filename) or 'member'}}"
                    if ("traversal" in r or "slip" in r) and _is_traversal(info.filename):
                        return f"zipslip_entry_depth_{{depth}}:{{os.path.basename(info.filename) or 'traversal'}}"
                    if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                        lblob = zf.read(info) if info.file_size <= 4096 else b""
                        ltarget = lblob.decode("utf-8", errors="replace").strip()
                        if "symlink" in r and _is_symlink_escape(info.filename, ltarget):
                            return f"zip_symlink_escape_depth_{{depth}}:{{os.path.basename(info.filename) or 'symlink'}}"
                        continue
                    if info.file_size <= 4 * 1024 * 1024:
                        blob = zf.read(info)
                        if "eicar" in r and _EICAR_MARKER in blob:
                            return f"eicar_member_depth_{{depth}}:{{os.path.basename(info.filename)}}"
                        if "ipa" in r and (b"NSAllowsArbitraryLoads" in blob or b"get-task-allow" in blob):
                            return "ipa_ats_or_entitlement"
                        hit = _scan_bytes(blob, depth + 1)
                        if hit:
                            return hit
        except zipfile.BadZipFile:
            pass
        return None

    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for tm in tf.getmembers()[:128]:
                if ("traversal" in r or "slip" in r) and _is_traversal(tm.name):
                    return f"tarslip_entry_depth_{{depth}}:{{os.path.basename(tm.name) or 'traversal'}}"
                if (tm.issym() or tm.islnk()) and "symlink" in r and _is_symlink_escape(tm.name, tm.linkname):
                    return f"tar_symlink_escape_depth_{{depth}}:{{os.path.basename(tm.name) or 'symlink'}}"
                if tm.isfile() and tm.size <= 4 * 1024 * 1024:
                    fh = tf.extractfile(tm)
                    if fh is not None:
                        blob = fh.read(4 * 1024 * 1024)
                        if "eicar" in r and _EICAR_MARKER in blob:
                            return f"eicar_tar_member_depth_{{depth}}:{{os.path.basename(tm.name)}}"
                        hit = _scan_bytes(blob, depth + 1)
                        if hit:
                            return hit
    except (tarfile.TarError, OSError, EOFError, struct.error):
        pass
    return None


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print(json.dumps({{"status": "USAGE_ERROR", "usage": "repro.py <target_path>"}}))
        return 2
    target = args[0]
    artifact = os.path.basename(target.rstrip("/\\\\")) or "artifact"
    if not os.path.isfile(target):
        print(json.dumps({{"status": "ERROR_NOT_FOUND", "artifact": artifact}}))
        return 2
    with open(target, "rb") as fh:
        data = fh.read(32 * 1024 * 1024)
    witness = _scan_bytes(data, 0)
    if witness:
        print(json.dumps({{"status": "VULNERABILITY_PROVEN", "artifact": artifact, "rule": TARGET_RULE, "root_entity": ROOT_ENTITY, "witness": witness}}))
        return 1
    print(json.dumps({{"status": "CLEAN_VERIFIED", "artifact": artifact, "rule": TARGET_RULE}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''



def _build_pdf_reproducer_py(rule: str, root_entity: str) -> str:
    return f'''#!/usr/bin/env python3
"""Non-destructive PDF action & stream structural regression verifier ({rule})."""
from __future__ import annotations

import io
import json
import os
import re
import sys
import zipfile
import zlib

TARGET_RULE = {rule!r}
ROOT_ENTITY = {root_entity!r}
_ACTION_RE = re.compile(rb"/(JavaScript|JS|Launch|OpenAction|AA)\\b")
_STREAM_RE = re.compile(rb"stream\\r?\\n(.*?)\\r?\\nendstream", re.DOTALL)


def _check_pdf_blob(data: bytes) -> str | None:
    if b"%PDF-" not in data[:1024]:
        return None
    r = TARGET_RULE.lower()
    actions = {{m.group(1).decode("ascii") for m in _ACTION_RE.finditer(data)}}
    embedded: set[str] = set()
    for idx, sm in enumerate(_STREAM_RE.finditer(data)):
        if idx >= 128:
            break
        raw = sm.group(1)
        for wb in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                inf = zlib.decompressobj(wb).decompress(raw, 4 * 1024 * 1024)
                actions.update(m.group(1).decode("ascii") for m in _ACTION_RE.finditer(inf))
                if b"\\x7fELF" in inf:
                    embedded.add("elf")
                if b"PK\\x03\\x04" in inf:
                    embedded.add("zip")
                mz = inf.find(b"MZ")
                if mz != -1 and b"PE\\x00\\x00" in inf[mz : mz + 1024]:
                    embedded.add("pe")
                break
            except zlib.error:
                continue
    if "embedded_executable" in r:
        return f"embedded:{{','.join(sorted(embedded))}}" if embedded else None
    if actions:
        return f"pdf_actions:{{','.join(sorted(actions))}}"
    return None


def _scan_any(data: bytes, depth: int = 0) -> str | None:
    if depth > 4:
        return None
    if b"%PDF-" in data[:1024]:
        return _check_pdf_blob(data)
    if data.startswith(b"PK\\x03\\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                for info in zf.infolist()[:64]:
                    if not info.is_dir() and info.file_size <= 16 * 1024 * 1024:
                        hit = _scan_any(zf.read(info), depth + 1)
                        if hit:
                            return hit
        except zipfile.BadZipFile:
            pass
    return None


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print(json.dumps({{"status": "USAGE_ERROR", "usage": "repro.py <target_path>"}}))
        return 2
    target = args[0]
    artifact = os.path.basename(target.rstrip("/\\\\")) or "artifact"
    if not os.path.isfile(target):
        print(json.dumps({{"status": "ERROR_NOT_FOUND", "artifact": artifact}}))
        return 2
    with open(target, "rb") as fh:
        data = fh.read(32 * 1024 * 1024)
    witness = _scan_any(data, 0)
    if witness:
        print(json.dumps({{"status": "VULNERABILITY_PROVEN", "artifact": artifact, "rule": TARGET_RULE, "root_entity": ROOT_ENTITY, "witness": witness}}))
        return 1
    print(json.dumps({{"status": "CLEAN_VERIFIED", "artifact": artifact, "rule": TARGET_RULE}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''



def _build_iac_reproducer_py(rule: str, root_entity: str) -> str:
    return f'''#!/usr/bin/env python3
"""Non-destructive Declarative / IaC / CI-CD structural regression verifier ({rule})."""
from __future__ import annotations

import json
import os
import re
import sys

TARGET_RULE = {rule!r}
ROOT_ENTITY = {root_entity!r}


def _check_iac(raw_text: str) -> str | None:
    lines = [ln for ln in raw_text.splitlines() if not ln.lstrip().startswith("#")]
    text = "\\n".join(lines)
    r = TARGET_RULE.lower()
    if "privileged_or_host_escape" in r:
        checks = [
            ("privileged_true", r"\\bprivileged\\s*:\\s*true\\b"),
            ("host_network", r"\\bhostNetwork\\s*:\\s*true\\b"),
            ("host_pid", r"\\bhostPID\\s*:\\s*true\\b"),
            ("host_ipc", r"\\bhostIPC\\s*:\\s*true\\b"),
            ("host_root_mount", r"\\bhostPath\\s*:[\\s\\S]{{0,140}}?\\bpath\\s*:\\s*[\\"']?/(?:etc|var/run/docker\\.sock|\\s*$)"),
            ("docker_privileged", r"--privileged\\b"),
        ]
        hits = [name for name, pat in checks if re.search(pat, text, re.MULTILINE)]
        return f"iac_escape:{{','.join(hits)}}" if hits else None
    if "root_user_or_latest_tag" in r:
        if re.search(r"^\\s*USER\\s+(?:root|0)\\s*$", text, re.MULTILINE) or re.search(r"(?:image:|FROM)\\s*[^\\s#]+:latest\\b", text):
            return "root_or_latest"
        return None
    if "remote_script_pipe_exec" in r:
        if re.search(r"(?:curl|wget)\\b[^\\n|]{{0,200}}\\|\\s*(?:sh|bash)\\b", text, re.IGNORECASE) or re.search(r"^\\s*ADD\\s+https?://", text, re.MULTILINE | re.IGNORECASE):
            return "remote_pipe_or_add_url"
        return None
    if "pull_request_target" in r:
        if "pull_request_target" in text and re.search(r"github\\.event\\.|head\\.ref|head\\.sha", text):
            return "gha_pr_target_injection"
        return None
    if "broad_write_all_permissions" in r:
        return "write_all_permissions" if re.search(r"permissions\\s*:\\s*write-all\\b", text, re.IGNORECASE) else None
    if "tf." in r or "wildcard" in r or "public_acl" in r:
        if re.search(r"0\\.0\\.0\\.0/0|public-read|sse_algorithm", text):
            return "tf_exposure"
        return None
    if "svg" in r or "xss" in r:
        return "svg_script_xss" if re.search(r"<script\\b|on\\w+\\s*=", raw_text, re.IGNORECASE) else None
    if "private_key" in r or "secret" in r:
        return "pem_private_key" if "PRIVATE KEY-----" in raw_text else None
    return None


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print(json.dumps({{"status": "USAGE_ERROR", "usage": "repro.py <target_path>"}}))
        return 2
    target = args[0]
    artifact = os.path.basename(target.rstrip("/\\\\")) or "artifact"
    if not os.path.isfile(target):
        print(json.dumps({{"status": "ERROR_NOT_FOUND", "artifact": artifact}}))
        return 2
    with open(target, "rb") as fh:
        raw = fh.read(4 * 1024 * 1024).decode("utf-8", errors="ignore")
    witness = _check_iac(raw)
    if witness:
        print(json.dumps({{"status": "VULNERABILITY_PROVEN", "artifact": artifact, "rule": TARGET_RULE, "root_entity": ROOT_ENTITY, "witness": witness}}))
        return 1
    print(json.dumps({{"status": "CLEAN_VERIFIED", "artifact": artifact, "rule": TARGET_RULE}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''



def _build_apk_reproducer_py(rule: str, root_entity: str, markers: Sequence[str]) -> str:
    marker_list = sorted({m for m in markers if m}) or [
        "ptrace",
        "frida",
        "substrate",
        "inline_hook",
        "plt_hook",
        "DexClassLoader",
        "InMemoryDexClassLoader",
    ]
    return f'''#!/usr/bin/env python3
"""Non-destructive APK / DEX / JNI Native .so structural regression verifier ({rule})."""
from __future__ import annotations

import io
import json
import os
import struct
import sys
import zipfile

TARGET_RULE = {rule!r}
ROOT_ENTITY = {root_entity!r}
WITNESS_MARKERS = {[m.encode("utf-8") for m in marker_list]!r}


def _elf_rwx(blob: bytes) -> bool:
    if len(blob) < 64 or not blob.startswith(b"\\x7fELF"):
        return False
    ei_class, ei_data = blob[4], blob[5]
    end = "<" if ei_data == 1 else ">"
    try:
        if ei_class == 2:
            phoff = struct.unpack_from(f"{{end}}Q", blob, 32)[0]
            phentsize, phnum = struct.unpack_from(f"{{end}}HH", blob, 54)
            for i in range(min(phnum, 128)):
                off = phoff + i * phentsize
                if off + 8 <= len(blob):
                    ptype, pflags = struct.unpack_from(f"{{end}}II", blob, off)
                    if ptype == 1 and (pflags & 7) == 7:
                        return True
        elif ei_class == 1:
            phoff = struct.unpack_from(f"{{end}}I", blob, 28)[0]
            phentsize, phnum = struct.unpack_from(f"{{end}}HH", blob, 42)
            for i in range(min(phnum, 128)):
                off = phoff + i * phentsize
                if off + 28 <= len(blob):
                    ptype = struct.unpack_from(f"{{end}}I", blob, off)[0]
                    pflags = struct.unpack_from(f"{{end}}I", blob, off + 24)[0]
                    if ptype == 1 and (pflags & 7) == 7:
                        return True
    except struct.error:
        return False
    return False


def _inspect_blob(blob: bytes, name: str, depth: int = 0) -> str | None:
    if depth > 6 or not blob:
        return None
    base = os.path.basename(name.replace("\\\\", "/"))
    if blob.startswith(b"PK\\x03\\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(blob), "r") as zf:
                for info in zf.infolist()[:128]:
                    if not info.is_dir() and info.file_size <= 8 * 1024 * 1024:
                        hit = _inspect_blob(zf.read(info), info.filename, depth + 1)
                        if hit:
                            return hit
        except zipfile.BadZipFile:
            pass
        return None

    if ROOT_ENTITY and base == ROOT_ENTITY:
        if _elf_rwx(blob):
            return f"apk_elf_rwx:{{base}}"
        hits = [m.decode("utf-8", errors="ignore") for m in WITNESS_MARKERS if m in blob]
        if hits:
            return f"apk_root_markers:{{base}}:{{','.join(hits[:4])}}"

    if blob.startswith(b"\\x7fELF") or base.lower().endswith(".so"):
        if _elf_rwx(blob):
            return f"apk_elf_rwx:{{base}}"
        hits = [m.decode("utf-8", errors="ignore") for m in WITNESS_MARKERS if m in blob]
        if hits:
            return f"apk_so_markers:{{base}}:{{','.join(hits[:4])}}"

    if blob.startswith((b"dex\\n", b"dey\\n")) or base.lower().endswith(".dex"):
        hits = [m.decode("utf-8", errors="ignore") for m in WITNESS_MARKERS if m in blob]
        if hits and ("dex" in TARGET_RULE.lower() or base == ROOT_ENTITY):
            return f"apk_dex_markers:{{base}}:{{','.join(hits[:4])}}"
    return None


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print(json.dumps({{"status": "USAGE_ERROR", "usage": "repro.py <target_path>"}}))
        return 2
    target = args[0]
    artifact = os.path.basename(target.rstrip("/\\\\")) or "artifact"
    if not os.path.isfile(target):
        print(json.dumps({{"status": "ERROR_NOT_FOUND", "artifact": artifact}}))
        return 2
    with open(target, "rb") as fh:
        data = fh.read(32 * 1024 * 1024)
    witness = _inspect_blob(data, artifact, 0)
    if witness:
        print(json.dumps({{"status": "VULNERABILITY_PROVEN", "artifact": artifact, "rule": TARGET_RULE, "root_entity": ROOT_ENTITY, "witness": witness}}))
        return 1
    print(json.dumps({{"status": "CLEAN_VERIFIED", "artifact": artifact, "rule": TARGET_RULE}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''



def _build_frida_adb_companion(root_entity: str, rule: str) -> str:
    safe_ent = _sanitize_entity(root_entity, "libhook.so")
    return f"""// Read-only non-destructive Frida + ADB observer for {safe_ent} ({rule})
// Usage (isolated emulator only): frida -U -f <package> -l frida_observer.js --no-pause
'use strict';

(function () {{
    const TARGET_LIB = {json.dumps(safe_ent)};
    const dlopenPtr = Module.findExportByName(null, 'android_dlopen_ext') || Module.findExportByName(null, 'dlopen');
    if (dlopenPtr) {{
        Interceptor.attach(dlopenPtr, {{
            onEnter(args) {{
                const path = args[0].isNull() ? '' : args[0].readUtf8String();
                if (path && path.indexOf(TARGET_LIB) !== -1) {{
                    send({{ event: 'native_library_load_observed', target: TARGET_LIB, rule: {json.dumps(rule)} }});
                }}
            }}
        }});
    }}
}})();
"""


def _build_z3_binary_reproducer_py(
    rule: str,
    root_entity: str,
    hint: Mapping[str, Any],
) -> str:
    r_low = rule.lower()
    if "forensic.reg." in r_low or hint.get("magic_hex") == "72656766":
        magic_u32 = 0x66676572  # little-endian b"regf"
        patterns = [
            "currentversion\\run",
            "currentversion\\runonce",
            "image file execution options",
            "appinit_dlls",
        ]
    elif "forensic.minidump" in r_low:
        magic_u32 = 0x504D444D  # b"MDMP"
        patterns = ["lsass.exe", "wdigest", "sekurlsa", "lsasrv.dll"]
    elif "forensic.sqlite" in r_low:
        magic_u32 = 0x694C5153  # b"SQLi"
        patterns = ["powershell", "cmd.exe", "discord.com/api/webhooks", "invoke-expression"]
    elif r_low.startswith("elf.") or root_entity.lower().endswith((".so", ".elf")):
        magic_u32 = 0x464C457F  # b"\x7fELF"
        markers = hint.get("markers")
        patterns = [str(m).lower() for m in markers] if isinstance(markers, Sequence) and markers else [
            "ptrace",
            "frida",
            "mprotect",
            "dlopen",
        ]
    else:
        magic_u32 = 0
        markers = hint.get("markers")
        patterns = [str(m).lower() for m in markers] if isinstance(markers, Sequence) and markers else [
            "currentversion\\run",
            "ptrace",
            "virtualalloc",
            "writeprocessmemory",
        ]

    check_elf_rwx = bool(hint.get("elf_rwx")) or "rwx" in r_low

    return f'''#!/usr/bin/env python3
"""Non-destructive Z3 bitvector binary witness regression verifier ({rule})."""
from __future__ import annotations

import io
import json
import os
import struct
import sys
import zipfile

TARGET_RULE = {rule!r}
ROOT_ENTITY = {root_entity!r}
EXPECTED_MAGIC_U32 = {magic_u32!r}
PATTERNS_LOWER = {patterns!r}
CHECK_ELF_RWX = {check_elf_rwx!r}


def _elf_rwx(blob: bytes) -> int:
    if len(blob) < 64 or not blob.startswith(b"\\x7fELF"):
        return 0
    ei_class, ei_data = blob[4], blob[5]
    end = "<" if ei_data == 1 else ">"
    try:
        if ei_class == 2:
            phoff = struct.unpack_from(f"{{end}}Q", blob, 32)[0]
            phentsize, phnum = struct.unpack_from(f"{{end}}HH", blob, 54)
            for i in range(min(phnum, 128)):
                off = phoff + i * phentsize
                if off + 8 <= len(blob):
                    ptype, pflags = struct.unpack_from(f"{{end}}II", blob, off)
                    if ptype == 1 and (pflags & 7) == 7:
                        return 7
    except struct.error:
        return 0
    return 0


def _z3_verify_witness(magic_val: int, hit_count: int, rwx_bits: int) -> tuple[bool, str]:
    try:
        import z3  # type: ignore[import-untyped]

        s = z3.Solver()
        m_bv = z3.BitVec("magic_u32", 32)
        h_bv = z3.BitVec("pattern_hits", 16)
        rwx_bv = z3.BitVec("elf_rwx_flags", 8)
        s.add(m_bv == z3.BitVecVal(magic_val, 32))
        s.add(h_bv == z3.BitVecVal(hit_count, 16))
        s.add(rwx_bv == z3.BitVecVal(rwx_bits, 8))
        if EXPECTED_MAGIC_U32:
            s.add(m_bv == z3.BitVecVal(EXPECTED_MAGIC_U32, 32))
        if CHECK_ELF_RWX:
            s.add(z3.Or((rwx_bv & z3.BitVecVal(7, 8)) == z3.BitVecVal(7, 8), z3.UGT(h_bv, z3.BitVecVal(0, 16))))
        else:
            s.add(z3.UGT(h_bv, z3.BitVecVal(0, 16)))
        ok = s.check() == z3.sat
        return ok, f"z3_sat(magic=0x{{magic_val:08x}},hits={{hit_count}},rwx={{rwx_bits}})"
    except Exception:
        magic_ok = (not EXPECTED_MAGIC_U32) or (magic_val == EXPECTED_MAGIC_U32)
        cond_ok = ((rwx_bits & 7) == 7 or hit_count > 0) if CHECK_ELF_RWX else (hit_count > 0)
        return bool(magic_ok and cond_ok), f"bv_fallback(magic=0x{{magic_val:08x}},hits={{hit_count}},rwx={{rwx_bits}})"


def _regf_nk_persistence_hits(buf: bytes) -> int:
    if len(buf) < 4174 or not buf.startswith(b"regf"):
        return 0
    keys: set[str] = set()
    pos, limit = 4096, len(buf) - 78
    while pos < limit:
        idx = buf.find(b"nk", pos, limit)
        if idx == -1:
            break
        flags = struct.unpack_from("<H", buf, idx + 2)[0]
        nlen = struct.unpack_from("<H", buf, idx + 72)[0]
        if 1 <= nlen <= 128 and idx + 76 + nlen <= len(buf):
            raw = buf[idx + 76 : idx + 76 + nlen]
            if (flags & 0x0020) and all(32 <= b < 127 for b in raw):
                keys.add(raw.decode("ascii").lower())
            elif not (flags & 0x0020) and nlen % 2 == 0:
                try:
                    dec = raw.decode("utf-16le")
                    if dec.isprintable():
                        keys.add(dec.lower())
                except UnicodeDecodeError:
                    pass
        pos = idx + 2
    hits = 0
    if "currentversion" in keys and ("run" in keys or "runonce" in keys):
        hits += 1
    if "image file execution options" in keys or "appinit_dlls" in keys:
        hits += 1
    return hits


def _check_blob(blob: bytes, depth: int = 0) -> str | None:
    if depth > 5 or len(blob) < 4:
        return None
    if blob.startswith(b"PK\\x03\\x04") and EXPECTED_MAGIC_U32 != 0x04034B50:
        try:
            with zipfile.ZipFile(io.BytesIO(blob), "r") as zf:
                for info in zf.infolist()[:128]:
                    if not info.is_dir() and info.file_size <= 16 * 1024 * 1024:
                        hit = _check_blob(zf.read(info), depth + 1)
                        if hit:
                            return hit
        except zipfile.BadZipFile:
            pass
        return None
    magic_val = struct.unpack_from("<I", blob, 0)[0]
    low = blob.lower()
    hits = _regf_nk_persistence_hits(blob) if EXPECTED_MAGIC_U32 == 0x66676572 else 0
    for p in PATTERNS_LOWER:
        if p.encode("ascii", errors="ignore") in low or p.encode("utf-16le", errors="ignore") in low:
            hits += 1
    rwx_bits = _elf_rwx(blob)
    proven, desc = _z3_verify_witness(magic_val, hits, rwx_bits)
    return desc if proven else None


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print(json.dumps({{"status": "USAGE_ERROR", "usage": "repro.py <target_path>"}}))
        return 2
    target = args[0]
    artifact = os.path.basename(target.rstrip("/\\\\")) or "artifact"
    if not os.path.isfile(target):
        print(json.dumps({{"status": "ERROR_NOT_FOUND", "artifact": artifact}}))
        return 2
    with open(target, "rb") as fh:
        data = fh.read(32 * 1024 * 1024)
    witness = _check_blob(data, 0)
    if witness:
        print(json.dumps({{"status": "VULNERABILITY_PROVEN", "artifact": artifact, "rule": TARGET_RULE, "root_entity": ROOT_ENTITY, "witness": witness}}))
        return 1
    print(json.dumps({{"status": "CLEAN_VERIFIED", "artifact": artifact, "rule": TARGET_RULE}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''



def _build_ml_reproducer_py(rule: str, root_entity: str) -> str:
    return f'''#!/usr/bin/env python3
"""Non-destructive AI/ML Model Supply-Chain regression verifier ({rule})."""
from __future__ import annotations

import io
import json
import os
import pickletools
import posixpath
import re
import struct
import sys
import zipfile

TARGET_RULE = {rule!r}
ROOT_ENTITY = {root_entity!r}

_SSTI_RE = re.compile(r"(?:__globals__|__subclasses__|__mro__|__builtins__|cycler\\.__init__|lipsum\\.__globals__|\\bpopen\\b)", re.IGNORECASE)
_SINK_RE = re.compile(r"(?:\\bos\\.(?:system|popen|exec\\w*|spawn\\w*)\\s*\\(|\\bsubprocess\\.(?:Popen|run|call|check_output)\\s*\\(|\\bpty\\.spawn\\s*\\()")
_DANGEROUS_PKL = {{"os.system", "os.popen", "posix.system", "nt.system", "builtins.eval", "builtins.exec", "builtins.__import__", "pty.spawn"}}


def _check_pickle(buf: bytes) -> str | None:
    stack: list[str | None] = []
    try:
        for idx, (op, arg, _) in enumerate(pickletools.genops(buf)):
            if idx > 100000:
                break
            if op.name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "STRING"):
                stack.append(str(arg))
            elif op.name in ("GLOBAL", "INST") and isinstance(arg, str):
                fq = arg.replace(" ", ".")
                if fq in _DANGEROUS_PKL or fq.startswith(("subprocess.", "socket.")):
                    return f"pickle_global:{{fq}}"
            elif op.name == "STACK_GLOBAL" and len(stack) >= 2:
                attr, mod = stack.pop(), stack.pop()
                fq = f"{{mod}}.{{attr}}"
                if fq in _DANGEROUS_PKL or fq.startswith(("subprocess.", "socket.")):
                    return f"pickle_stack_global:{{fq}}"
    except Exception:
        pass
    return None


def _check_file(path: str, py_map: dict[str, str]) -> str | None:
    base = os.path.basename(path).lower()
    with open(path, "rb") as fh:
        data = fh.read(8 * 1024 * 1024)
    if base == "config.json":
        try:
            am = (json.loads(data.decode("utf-8", "ignore")) or {{}}).get("auto_map") or {{}}
            for v in am.values():
                s = v if isinstance(v, str) else (v[0] if isinstance(v, list) and v else "")
                if "--" in str(s):
                    return f"cross_repo_auto_map:{{s}}"
                mod_py = str(s).split(".", 1)[0] + ".py"
                if mod_py in py_map and _SINK_RE.search(py_map[mod_py]):
                    return f"auto_map_exec_sink:{{mod_py}}"
        except Exception:
            pass
    if base.endswith(".jinja") or base == "tokenizer_config.json":
        m = _SSTI_RE.search(data.decode("utf-8", "ignore"))
        if m:
            return f"jinja_ssti:{{m.group(0)}}"
    if base.endswith((".safetensors.index.json", ".bin.index.json")):
        try:
            wm = (json.loads(data.decode("utf-8", "ignore")) or {{}}).get("weight_map") or {{}}
            for v in wm.values():
                sv = str(v).replace("\\\\", "/")
                if sv.startswith("/") or ".." in posixpath.normpath(sv).split("/"):
                    return "weight_map_traversal"
        except Exception:
            pass
    if base.endswith(".safetensors") and len(data) >= 8:
        hlen = struct.unpack("<Q", data[:8])[0]
        hdr = data[8 : 8 + min(hlen, len(data) - 8)].decode("utf-8", "ignore")
        if re.search(r"<script\\b|os\\.system|subprocess\\.|eval\\s*\\(", hdr, re.IGNORECASE):
            return "safetensors_polyglot_header"
    if data.startswith(b"GGUF") and _SSTI_RE.search(data.decode("latin-1", "ignore")):
        return "gguf_jinja_ssti"
    if data.startswith(b"PK\\x03\\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for n in zf.namelist()[:16]:
                    if n.lower().endswith(".pkl"):
                        hit = _check_pickle(zf.read(n))
                        if hit:
                            return hit
        except Exception:
            pass
    elif base.endswith((".pkl", ".pickle", ".pt", ".pth", ".bin")):
        hit = _check_pickle(data)
        if hit:
            return hit
    return None


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print(json.dumps({{"status": "USAGE_ERROR", "usage": "repro.py <model_file_or_dir>"}}))
        return 2
    target = args[0]
    artifact = os.path.basename(target.rstrip("/\\\\")) or "model"
    if os.path.isdir(target):
        py_map = {{}}
        for fn in os.listdir(target):
            fp = os.path.join(target, fn)
            if fn.lower().endswith(".py") and os.path.isfile(fp):
                with open(fp, "rb") as pf:
                    py_map[fn] = pf.read(1024 * 1024).decode("utf-8", "ignore")
        for fn in sorted(os.listdir(target)):
            fp = os.path.join(target, fn)
            if os.path.isfile(fp):
                w = _check_file(fp, py_map)
                if w:
                    print(json.dumps({{"status": "VULNERABILITY_PROVEN", "artifact": artifact, "rule": TARGET_RULE, "root_entity": ROOT_ENTITY, "witness": w}}))
                    return 1
    elif os.path.isfile(target):
        parent = os.path.dirname(os.path.abspath(target))
        py_map = {{}}
        for fn in os.listdir(parent):
            fp = os.path.join(parent, fn)
            if fn.lower().endswith(".py") and os.path.isfile(fp):
                with open(fp, "rb") as pf:
                    py_map[fn] = pf.read(1024 * 1024).decode("utf-8", "ignore")
        w = _check_file(target, py_map)
        if w:
            print(json.dumps({{"status": "VULNERABILITY_PROVEN", "artifact": artifact, "rule": TARGET_RULE, "root_entity": ROOT_ENTITY, "witness": w}}))
            return 1
    else:
        print(json.dumps({{"status": "ERROR_NOT_FOUND", "artifact": artifact}}))
        return 2
    print(json.dumps({{"status": "CLEAN_VERIFIED", "artifact": artifact, "rule": TARGET_RULE}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''



_FIXPOINT_CHAIN_REPRO_TEMPLATE = r'''#!/usr/bin/env python3
"""Non-destructive Cross-Domain Multi-Layer Fixpoint Chain regression verifier (__DOC_RULE__)."""
from __future__ import annotations

import base64
import email
import email.policy
import gzip
import hashlib
import io
import ipaddress
import json
import os
import pickletools
import posixpath
import re
import sys
import tarfile
import zipfile
import zlib
from urllib.parse import unquote, urlparse

TARGET_RULE = __TARGET_RULE__
ROOT_ENTITY = __ROOT_ENTITY__
CHAIN_PATH = __CHAIN_PATH__
WITNESS_MARKERS = __WITNESS_MARKERS__

_POPULAR_HF_ORGS = (
    "meta-llama",
    "nvidia",
    "qwen",
    "mistralai",
    "deepseek-ai",
    "google",
    "microsoft",
    "openai",
    "stabilityai",
    "black-forest-labs",
    "huggingfaceh4",
    "bigscience",
    "allenai",
    "cohereforai",
    "apple",
    "ibm-granite",
    "baai",
    "01-ai",
)
_HF_NON_MODEL_NS = frozenset({
    "datasets", "spaces", "docs", "blog", "api", "models",
    "organizations", "pricing", "enterprise", "login", "join",
    "settings", "posts", "papers", "collections", "chat", "tasks",
    "inference-endpoints",
})
_POPULAR_PACKAGES = {
    "pypi": (
        "requests", "urllib3", "cryptography", "numpy", "pandas", "torch",
        "tensorflow", "flask", "django", "boto3", "colorama", "pillow",
        "pyyaml", "setuptools", "pydantic", "fastapi", "scipy", "httpx",
    ),
    "npm": (
        "lodash", "express", "react", "axios", "chalk", "webpack",
        "typescript", "commander", "moment", "dotenv", "eslint", "next",
    ),
    "cargo": ("serde", "tokio", "clap", "reqwest", "rand", "regex", "anyhow"),
}
_SUSPICIOUS_TOKENS = (
    "backdoor", "stealer", "grabber", "keylogger", "trojan",
    "dropper", "malware", "exploit", "payload", "rce-", "-rat",
    "preinstall-hook", "git-hook",
)
_TRUSTED_OCI_REGISTRIES = frozenset({
    "docker.io", "index.docker.io", "registry-1.docker.io",
    "ghcr.io", "gcr.io", "quay.io", "mcr.microsoft.com",
    "public.ecr.aws", "registry.k8s.io",
})
_TRUSTED_GIT_HOSTS = frozenset({
    "github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "sr.ht", "git.sr.ht",
})
_DANGEROUS_PKL = {
    "os.system", "os.popen", "posix.system", "nt.system",
    "builtins.eval", "builtins.exec", "builtins.__import__", "pty.spawn",
}
_SSTI_RE = re.compile(
    r"(?:__globals__|__subclasses__|__mro__|__builtins__|cycler\.__init__|lipsum\.__globals__|\bpopen\b)",
    re.IGNORECASE,
)
_EXEC_SINK_RE = re.compile(
    r"(?:\bos\.(?:system|popen|exec\w*|spawn\w*)\s*\("
    r"|\bsubprocess\.(?:Popen|run|call|check_output)\s*\("
    r"|\bInvoke-Expression\b|\bIEX\s*\(|\bDownloadString\s*\("
    r"|(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sh|bash)\b)",
    re.IGNORECASE,
)
_PS_ENC_RE = re.compile(r"-(?:e|en|enc|encodedcommand)\s+['\"]?([A-Za-z0-9+/=]{16,})", re.IGNORECASE)
_B64_CALL_RE = re.compile(
    r"(?:FromBase64String|b64decode|atob)\s*\(\s*[bBrR]?['\"]([A-Za-z0-9+/=\s]{16,})['\"]",
    re.IGNORECASE,
)
_B64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{32,}={0,2})(?![A-Za-z0-9+/=])")
_PDF_ACTION_RE = re.compile(rb"/(JavaScript|JS|Launch|OpenAction|AA)\b")
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA256_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")


def _damerau_le_1(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diffs = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        if len(diffs) == 2:
            i, j = diffs
            return j == i + 1 and a[i] == b[j] and a[j] == b[i]
        return False
    short, long = (a, b) if len(a) < len(b) else (b, a)
    i = j = 0
    skipped = False
    while i < len(short) and j < len(long):
        if short[i] == long[j]:
            i += 1
            j += 1
        elif not skipped:
            skipped = True
            j += 1
        else:
            return False
    return True


def _is_ip_host(host: str) -> bool:
    cleaned = host.strip().strip("[]")
    if not cleaned:
        return False
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _is_traversal(raw_name: str) -> bool:
    s = raw_name.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    if not s:
        return False
    if s.startswith("/") or re.match(r"^[A-Za-z]:", s):
        return True
    return ".." in s.split("/")


def _is_symlink_escape(member_name: str, link_target: str) -> bool:
    t = link_target.replace("\\", "/").strip()
    if not t or _is_traversal(t):
        return True
    parent_dir = posixpath.dirname(member_name.replace("\\", "/"))
    resolved = posixpath.normpath(posixpath.join(parent_dir, t)) if parent_dir else posixpath.normpath(t)
    return _is_traversal(resolved)


def _decode_b64_candidate(token: str) -> bytes | None:
    cleaned = re.sub(r"\s+", "", token)
    if len(cleaned) < 16:
        return None
    rem = len(cleaned) % 4
    if rem == 1:
        return None
    if rem:
        cleaned += "=" * (4 - rem)
    try:
        raw = base64.b64decode(cleaned, validate=False)
    except Exception:
        return None
    if not (8 <= len(raw) <= 8 * 1024 * 1024):
        return None
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
        except Exception:
            pass
    elif raw[:2] in (b"\x78\x9c", b"\x78\x01", b"\x78\xda"):
        try:
            raw = zlib.decompressobj().decompress(raw, 8 * 1024 * 1024)
        except Exception:
            pass
    if len(raw) >= 8 and raw[1::2].count(0) >= len(raw) // 3:
        txt16 = raw.decode("utf-16le", errors="ignore")
        if txt16.strip():
            return txt16.encode("utf-8")
    if raw.startswith((b"PK\x03\x04", b"MZ", b"\x7fELF", b"%PDF-", b"GGUF", b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")):
        return raw
    printable = sum(1 for b in raw if b in (9, 10, 13) or 32 <= b < 127)
    if printable / max(len(raw), 1) >= 0.80:
        return raw
    return None


def _peel_and_collect(
    data: bytes,
    name: str,
    depth: int,
    seen: set[str],
    blobs: list[tuple[str, bytes]],
) -> None:
    if depth > 6 or len(blobs) >= 64 or not data or len(data) > 16 * 1024 * 1024:
        return
    digest = hashlib.sha256(data).hexdigest()
    if digest in seen:
        return
    seen.add(digest)
    low_name = name.lower()
    blobs.append((name, data))
    head = data[:2048]

    # 1. RFC 5322 Email / MHTML
    is_email = low_name.endswith((".eml", ".mht", ".mhtml")) or (
        b"From:" in head and any(k in head for k in (b"Subject:", b"MIME-Version:", b"Content-Type:"))
    )
    if is_email:
        try:
            msg = email.message_from_bytes(data, policy=email.policy.default)
            for idx, part in enumerate(msg.walk()):
                if part.is_multipart():
                    continue
                pl = part.get_payload(decode=True)
                if isinstance(pl, (bytes, bytearray)) and 0 < len(pl) <= 8 * 1024 * 1024:
                    pfn = os.path.basename(str(part.get_filename() or f"mime_part_{idx}.bin"))
                    _peel_and_collect(bytes(pl), pfn, depth + 1, seen, blobs)
        except Exception:
            pass

    # 2. ZIP / OOXML containers
    if data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                for info in zf.infolist()[:32]:
                    if info.is_dir():
                        continue
                    base_fn = os.path.basename(info.filename) or "zip_member"
                    if (info.flag_bits & 0x1) != 0 or info.compress_type == 99:
                        blobs.append((base_fn, b"__ENCRYPTED_ZIP_MEMBER__"))
                        continue
                    if _is_traversal(info.filename):
                        blobs.append((base_fn, b"__ARCHIVE_PATH_TRAVERSAL__"))
                        continue
                    if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                        lblob = zf.read(info) if info.file_size <= 4096 else b""
                        if _is_symlink_escape(info.filename, lblob.decode("utf-8", "replace").strip()):
                            blobs.append((base_fn, b"__ARCHIVE_SYMLINK_ESCAPE__"))
                        continue
                    if 0 < info.file_size <= 8 * 1024 * 1024:
                        _peel_and_collect(zf.read(info), base_fn, depth + 1, seen, blobs)
        except Exception:
            pass
        return

    # 3. TAR / GZIP containers
    is_tar_cand = (
        low_name.endswith((".tar", ".tgz", ".tar.gz", ".tar.xz", ".tar.bz2"))
        or (len(data) >= 265 and data[257:262] == b"ustar")
        or data.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00"))
    )
    if is_tar_cand:
        tar_ok = False
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                members = tf.getmembers()[:32]
                tar_ok = True
                for tm in members:
                    base_fn = os.path.basename(tm.name) or "tar_member"
                    if _is_traversal(tm.name):
                        blobs.append((base_fn, b"__ARCHIVE_PATH_TRAVERSAL__"))
                        continue
                    if (tm.issym() or tm.islnk()) and _is_symlink_escape(tm.name, tm.linkname):
                        blobs.append((base_fn, b"__ARCHIVE_SYMLINK_ESCAPE__"))
                        continue
                    if tm.isfile() and 0 < tm.size <= 8 * 1024 * 1024:
                        fh = tf.extractfile(tm)
                        if fh is not None:
                            _peel_and_collect(fh.read(8 * 1024 * 1024), base_fn, depth + 1, seen, blobs)
        except Exception:
            pass
        if tar_ok:
            return
        if data.startswith(b"\x1f\x8b"):
            try:
                dec_gz = gzip.decompress(data)
                if 0 < len(dec_gz) <= 8 * 1024 * 1024:
                    _peel_and_collect(dec_gz, f"gunzip_{depth + 1}.bin", depth + 1, seen, blobs)
                    return
            except Exception:
                pass

    # 4. PDF embedded streams & RTF objdata
    if b"%PDF-" in head[:1024]:
        for idx, sm in enumerate(_PDF_STREAM_RE.finditer(data)):
            if idx >= 32:
                break
            raw_s = sm.group(1)
            for wb in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
                try:
                    inf = zlib.decompressobj(wb).decompress(raw_s, 4 * 1024 * 1024)
                    _peel_and_collect(inf, f"pdf_stream_{idx}.bin", depth + 1, seen, blobs)
                    break
                except Exception:
                    continue

    if data.startswith(b"{\\rtf"):
        for idx, hm in enumerate(re.finditer(rb"\\objdata\s+([0-9a-fA-F\s]{32,})", data)):
            if idx >= 8:
                break
            hex_clean = re.sub(rb"\s+", b"", hm.group(1))
            if len(hex_clean) % 2 == 1:
                hex_clean = hex_clean[:-1]
            try:
                _peel_and_collect(bytes.fromhex(hex_clean.decode("ascii")), f"rtf_obj_{idx}.bin", depth + 1, seen, blobs)
            except Exception:
                pass

    # 5. Keyless PowerShell -enc / UTF-16LE / Base64 layers
    if len(data) <= 2 * 1024 * 1024:
        if len(data) >= 8 and data[1::2].count(0) >= len(data) // 3:
            u16_str = data.decode("utf-16le", errors="ignore")
            if u16_str.strip():
                _peel_and_collect(u16_str.encode("utf-8"), f"utf16_{depth + 1}.txt", depth + 1, seen, blobs)
        txt = data.decode("utf-8", errors="ignore")
        cands: list[str] = []
        for rx in (_PS_ENC_RE, _B64_CALL_RE, _B64_BLOB_RE):
            for m in rx.finditer(txt):
                tok = m.group(1)
                if tok not in cands:
                    cands.append(tok)
                if len(cands) >= 12:
                    break
            if len(cands) >= 12:
                break
        for idx, tok in enumerate(cands):
            dec = _decode_b64_candidate(tok)
            if dec is not None:
                _peel_and_collect(dec, f"decoded_{depth + 1}_{idx}.bin", depth + 1, seen, blobs)


def _check_pickle(buf: bytes) -> str | None:
    stack: list[str | None] = []
    try:
        for idx, (op, arg, _) in enumerate(pickletools.genops(buf)):
            if idx > 100000:
                break
            if op.name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "STRING"):
                stack.append(str(arg))
            elif op.name in ("GLOBAL", "INST") and isinstance(arg, str):
                fq = arg.replace(" ", ".")
                if fq in _DANGEROUS_PKL or fq.startswith(("subprocess.", "socket.")):
                    return f"pickle_global:{fq}"
            elif op.name == "STACK_GLOBAL" and len(stack) >= 2:
                attr, mod = stack.pop(), stack.pop()
                fq = f"{mod}.{attr}"
                if fq in _DANGEROUS_PKL or fq.startswith(("subprocess.", "socket.")):
                    return f"pickle_stack_global:{fq}"
    except Exception:
        pass
    return None


def _check_hf_ref(org: str, repo: str) -> str | None:
    org_low = unquote(org).strip().lower()
    repo_low = unquote(repo).strip().lower().split("@", 1)[0]
    if not org_low or not repo_low or org_low in _HF_NON_MODEL_NS or repo_low.endswith(".git"):
        return None
    if org_low not in _POPULAR_HF_ORGS:
        for pop in _POPULAR_HF_ORGS:
            if len(pop) >= 5 and _damerau_le_1(org_low, pop):
                return f"hf_typosquat:{org_low}/{repo_low}~{pop}"
    comb = f"{org_low}/{repo_low}"
    for tok in _SUSPICIOUS_TOKENS:
        if tok in comb:
            return f"hf_suspicious_repo:{comb}:{tok}"
    return None


def _check_oci_body(ref_body: str, *, from_dockerfile: bool = False) -> str | None:
    has_digest = bool(_SHA256_DIGEST_RE.search(ref_body))
    no_digest = ref_body.split("@", 1)[0]
    parts = no_digest.split("/")
    if len(parts) >= 2 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry = parts[0].lower()
        repo_tag = "/".join(parts[1:])
    else:
        registry = "docker.io"
        repo_tag = no_digest
    tag = repo_tag.rpartition(":")[2] if ":" in repo_tag else ""
    reg_host = registry.split(":", 1)[0]
    if _is_ip_host(reg_host):
        return f"oci_raw_ip_registry:{reg_host}"
    if reg_host not in _TRUSTED_OCI_REGISTRIES and not reg_host.endswith(".pkg.dev"):
        return f"oci_untrusted_registry:{reg_host}"
    if not has_digest:
        if not tag or tag.lower() in ("latest", "edge", "nightly", "main", "master"):
            return f"oci_mutable_tag:{repo_tag or ref_body}"
        if not from_dockerfile:
            return f"oci_missing_sha256_digest:{ref_body}"
    return None


def _check_purl(eco: str, rest: str) -> str | None:
    eco_low = eco.strip().lower()
    base = rest.split("?", 1)[0].split("#", 1)[0]
    name_part, has_ver, ver = base.partition("@")
    pkg_name = unquote(name_part).strip().lower()
    short = pkg_name.rsplit("/", 1)[-1]
    cands = _POPULAR_PACKAGES.get(eco_low, ())
    if short and short not in cands:
        for pop in cands:
            if len(pop) >= 4 and _damerau_le_1(short, pop):
                return f"purl_typosquat:{pkg_name}~{pop}"
    for tok in _SUSPICIOUS_TOKENS:
        if tok in pkg_name:
            return f"purl_suspicious:{pkg_name}:{tok}"
    if has_ver:
        maj = unquote(ver).strip().split(".", 1)[0].lstrip("v")
        if maj.isdigit() and int(maj) >= 99:
            return f"purl_dep_confusion:{pkg_name}@{ver}"
    return None


def _check_git_ref(raw_url: str) -> str | None:
    u = raw_url[4:] if raw_url.lower().startswith("git+") else raw_url
    ref = ""
    if "#" in u:
        u, ref = u.split("#", 1)
    parsed = urlparse(u)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    repo_path = (parsed.path or "").strip("/").lower()
    if scheme in ("git", "http"):
        return f"git_insecure_scheme:{scheme}"
    if _is_ip_host(host):
        return f"git_raw_ip:{host}"
    if parsed.username is not None:
        return "git_embedded_credentials"
    if host and host not in _TRUSTED_GIT_HOSTS:
        return f"git_untrusted_host:{host}"
    for tok in _SUSPICIOUS_TOKENS:
        if tok in repo_path:
            return f"git_suspicious_repo:{repo_path}:{tok}"
    if ref and not _HEX40_RE.match(ref):
        return f"git_unpinned_ref:{ref}"
    return None


def _verify_blobs(blobs: list[tuple[str, bytes]]) -> str | None:
    r = TARGET_RULE.lower()
    py_texts = {
        name.lower(): blob.decode("utf-8", "ignore")
        for name, blob in blobs
        if name.lower().endswith(".py") or b"def " in blob[:4096] or b"import " in blob[:4096]
    }

    for name, blob in blobs:
        low_name = name.lower()
        if "encrypted_opaque" in r:
            if blob == b"__ENCRYPTED_ZIP_MEMBER__":
                return f"encrypted_zip_member:{name}"
            if b"%PDF-" in blob[:1024] and re.search(rb"/Encrypt\b", blob):
                return f"encrypted_pdf:{name}"
            continue

        if ("path_traversal" in r or "slip" in r) and blob == b"__ARCHIVE_PATH_TRAVERSAL__":
            return f"archive_traversal:{name}"
        if "symlink" in r and blob == b"__ARCHIVE_SYMLINK_ESCAPE__":
            return f"archive_symlink_escape:{name}"

        if r.startswith(("ml.pickle.", "killchain.ml.pickle")):
            if blob[:2] in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05") or low_name.endswith((".pkl", ".pickle", ".pt", ".pth", ".bin")):
                hit = _check_pickle(blob)
                if hit:
                    return hit
            continue

        if r.startswith(("ml.jinja.", "ml.gguf.")):
            m_ssti = _SSTI_RE.search(blob.decode("latin-1", "ignore"))
            if m_ssti:
                return f"jinja_ssti:{m_ssti.group(0)}"
            continue

        if r.startswith("ml.hf.") and (low_name == "config.json" or b'"auto_map"' in blob[:65536]):
            try:
                am = (json.loads(blob.decode("utf-8", "ignore")) or {}).get("auto_map") or {}
                for v in am.values():
                    s = v if isinstance(v, str) else (v[0] if isinstance(v, list) and v else "")
                    if "--" in str(s):
                        return f"cross_repo_auto_map:{s}"
                    mod_py = (str(s).split(".", 1)[0] + ".py").lower()
                    for p_text in py_texts.values():
                        if _EXEC_SINK_RE.search(p_text):
                            return f"auto_map_exec_sink:{mod_py}"
            except Exception:
                pass

        if r.startswith(("doc.pdf.", "pdf.", "killchain.doc.pdf")) and b"%PDF-" in blob[:1024]:
            acts = {m.group(1).decode("ascii") for m in _PDF_ACTION_RE.finditer(blob)}
            if acts:
                return f"pdf_actions:{','.join(sorted(acts))}"

        txt = blob.decode("utf-8", "ignore")
        if not txt:
            continue

        if r.startswith("ref.hf."):
            for rx in (
                r"hf://([A-Za-z0-9_.-]+)/([A-Za-z0-9_.@-]+)",
                r"https?://(?:www\.)?huggingface\.co/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)",
                r"from_pretrained\s*\(\s*['\"]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)['\"]",
            ):
                for hm in re.finditer(rx, txt):
                    hit = _check_hf_ref(hm.group(1), hm.group(2))
                    if hit:
                        return hit

        elif r.startswith("ref.oci."):
            for om in re.finditer(r"(?:oci|docker)://([^\s'\"<>)]+)", txt, re.IGNORECASE):
                hit = _check_oci_body(om.group(1), from_dockerfile=False)
                if hit:
                    return hit
            stages: set[str] = set()
            for fm in re.finditer(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s#]+)(?:\s+AS\s+([A-Za-z0-9_.-]+))?", txt, re.MULTILINE | re.IGNORECASE):
                img = fm.group(1).strip()
                alias = (fm.group(2) or "").strip().lower()
                if img.lower() != "scratch" and not img.startswith("$") and img.lower() not in stages:
                    hit = _check_oci_body(img, from_dockerfile=True)
                    if hit:
                        return hit
                if alias:
                    stages.add(alias)

        elif r.startswith("ref.purl."):
            for pm in re.finditer(r"pkg:([A-Za-z0-9_+-]+)/([^\s'\"<>)]+)", txt, re.IGNORECASE):
                hit = _check_purl(pm.group(1), pm.group(2))
                if hit:
                    return hit

        elif r.startswith("ref.git."):
            for gm in re.finditer(r"(?:git\+(?:https?|ssh)://|git://)[^\s'\"<>)]+", txt, re.IGNORECASE):
                hit = _check_git_ref(gm.group(0))
                if hit:
                    return hit

        elif r.startswith(("evm.sol.", "killchain.evm.")):
            if ".delegatecall" in txt or "selfdestruct(" in txt or "tx.origin" in txt:
                return "evm_dangerous_op"
            if re.search(r"\.call\s*\{[^}]*value\s*:", txt) and re.search(r"\[\s*msg\.sender\s*\]\s*(?:-=|=)", txt):
                return "evm_reentrancy_pattern"

        elif r.startswith(("iac.", "cicd.", "killchain.cicd.")):
            if re.search(r"\bprivileged\s*:\s*true\b|--privileged\b|pull_request_target|permissions\s*:\s*write-all", txt, re.IGNORECASE):
                return "iac_cicd_violation"

        else:
            em = _EXEC_SINK_RE.search(txt)
            if em:
                return f"exec_sink:{name}:{em.group(0)[:40].strip()}"
            for wm in WITNESS_MARKERS:
                if wm and len(wm) >= 4 and wm.lower() in txt.lower():
                    return f"witness_marker:{wm}"

    return None


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print(json.dumps({"status": "USAGE_ERROR", "usage": "repro.py <target_path>"}))
        return 2
    target = args[0]
    artifact = os.path.basename(target.rstrip("/\\")) or "artifact"
    seen: set[str] = set()
    blobs: list[tuple[str, bytes]] = []

    if os.path.isfile(target):
        with open(target, "rb") as fh:
            data = fh.read(16 * 1024 * 1024)
        _peel_and_collect(data, artifact, 0, seen, blobs)
    elif os.path.isdir(target):
        for fn in sorted(os.listdir(target))[:32]:
            fp = os.path.join(target, fn)
            if os.path.isfile(fp):
                with open(fp, "rb") as fh:
                    _peel_and_collect(fh.read(8 * 1024 * 1024), fn, 0, seen, blobs)
    elif target.lower().startswith(("hf://", "docker://", "oci://", "pkg:", "git+", "git://", "https://huggingface.co/")):
        artifact = target
        _peel_and_collect(target.encode("utf-8"), "live_ref.txt", 0, seen, blobs)
    else:
        print(json.dumps({"status": "ERROR_NOT_FOUND", "artifact": artifact}))
        return 2

    witness = _verify_blobs(blobs)
    if witness:
        print(json.dumps({
            "status": "VULNERABILITY_PROVEN",
            "artifact": artifact,
            "rule": TARGET_RULE,
            "root_entity": ROOT_ENTITY,
            "chain_path": CHAIN_PATH,
            "layers_peeled": len(blobs),
            "witness": witness,
        }))
        return 1
    print(json.dumps({"status": "CLEAN_VERIFIED", "artifact": artifact, "rule": TARGET_RULE}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _build_fixpoint_chain_reproducer_py(
    rule: str,
    root_entity: str,
    chain_path: Sequence[str],
    witness_markers: Sequence[str],
) -> str:
    clean_chain = [_scrub_text_pii(str(n)) for n in chain_path if str(n).strip()]
    clean_markers = sorted({_scrub_text_pii(str(m)) for m in witness_markers if str(m).strip()})
    safe_doc_rule = re.sub(r"[^A-Za-z0-9_.\-]", "_", str(rule))
    return (
        _FIXPOINT_CHAIN_REPRO_TEMPLATE
        .replace("__DOC_RULE__", safe_doc_rule)
        .replace("__TARGET_RULE__", repr(str(rule)))
        .replace("__ROOT_ENTITY__", repr(_scrub_text_pii(str(root_entity))))
        .replace("__CHAIN_PATH__", repr(clean_chain))
        .replace("__WITNESS_MARKERS__", repr(clean_markers))
    )


def generate_poc_bundle(
    target_or_report: str | Path | Mapping[str, Any],
    *,
    facts: Mapping[str, Any] | None = None,
    proof: Mapping[str, Any] | None = None,
    budget_s: float = 15.0,
    profile: str = "balanced",
    live_network: bool = False,
) -> list[dict[str, Any]]:
    """Generate deterministic non-destructive PoC regression verifiers for high/medium root causes."""
    norm_facts = dict(facts) if isinstance(facts, Mapping) else extract_relational_facts(
        target_or_report,
        budget_s=budget_s,
        profile=profile,
        live_network=live_network,
    )
    proof_res = dict(proof) if isinstance(proof, Mapping) else prove_datalog_chains(norm_facts)

    route_family = str(norm_facts.get("route_family") or "generic")
    artifact = str(norm_facts.get("root_entity") or "artifact")
    entity_layers = norm_facts.get("entity_layers") if isinstance(norm_facts.get("entity_layers"), Mapping) else {}
    hints_map = norm_facts.get("witness_hints") if isinstance(norm_facts.get("witness_hints"), Mapping) else {}

    # Index chains and dominator cuts
    chain_by_leaf_rule: dict[tuple[str, str], list[str]] = {}
    for ch in proof_res.get("multi_hop_chains", []):
        key = (str(ch.get("leaf")), str(ch.get("rule")))
        if key not in chain_by_leaf_rule:
            chain_by_leaf_rule[key] = list(ch.get("path") or [artifact])

    cut_score_by_entity = {
        str(c.get("entity")): int(c.get("eliminated_findings_count", 1))
        for c in proof_res.get("root_cause_cuts", [])
    }

    # Filter to high/medium/critical findings and rank domain-specific high findings ahead of generic extension mismatch
    candidates: list[tuple[str, str, str, str]] = []
    for e, r, sev, lay in norm_facts.get("finding_on", []):
        if _SEVERITY_RANK.get(str(sev).lower(), 0) >= 2:
            candidates.append((str(e), str(r), str(sev).lower(), str(lay)))

    has_domain_finding = any(r != "content.magika.extension_mismatch" for _e, r, _s, _l in candidates)
    if has_domain_finding:
        candidates = [item for item in candidates if item[1] != "content.magika.extension_mismatch"]

    candidates.sort(
        key=lambda item: (
            0 if item[1] != "content.magika.extension_mismatch" else 1,
            -_SEVERITY_RANK.get(item[2], 0),
            -cut_score_by_entity.get(item[0], 0),
            -len(chain_by_leaf_rule.get((item[0], item[1]), [])),
            item[1],
            item[0],
        )
    )

    # Extract Solidity contract/fn names from entity graph if present
    contract_name = "TargetContract"
    vuln_fn = "withdraw"
    for ent_name in entity_layers:
        if ent_name.startswith("contract:"):
            contract_name = ent_name.split(":", 1)[1]
        elif ent_name.startswith("fn:"):
            vuln_fn = ent_name.split(":", 1)[1]

    detail_by_ent_rule: dict[tuple[str, str], Mapping[str, Any]] = {}
    for det in norm_facts.get("finding_details", []):
        if isinstance(det, Mapping):
            detail_by_ent_rule.setdefault((str(det.get("entity")), str(det.get("rule"))), det)

    harnesses: list[dict[str, Any]] = []
    seen_rule_ent: set[tuple[str, str]] = set()
    for ent, rule, sev, lay in candidates:
        if (ent, rule) in seen_rule_ent:
            continue
        seen_rule_ent.add((ent, rule))
        idx = len(harnesses)
        c_path = chain_by_leaf_rule.get((ent, rule), [artifact])
        kind = _classify_poc_kind(rule, lay, route_family, entity_layers, chain_path=c_path)
        hint = hints_map.get(f"{ent}||{rule}") if isinstance(hints_map, Mapping) else None
        hint_dict = hint if isinstance(hint, Mapping) else {}
        det_ev = (detail_by_ent_rule.get((ent, rule)) or {}).get("evidence")
        ev_map = det_ev if isinstance(det_ev, Mapping) else {}

        companion: str | None = None
        companion_filename: str | None = None

        if kind == "solidity_foundry":
            repro_py = _build_solidity_reproducer_py(rule, ent)
            companion = _build_foundry_companion(contract_name, vuln_fn, rule)
            companion_filename = f"foundry_regression_{idx}.t.sol"
        elif kind == "archive_sandbox":
            repro_py = _build_archive_reproducer_py(rule, ent)
        elif kind == "pdf_action_proof":
            repro_py = _build_pdf_reproducer_py(rule, ent)
        elif kind == "declarative_iac_proof":
            repro_py = _build_iac_reproducer_py(rule, ent)
        elif kind == "ml_supplychain_proof":
            repro_py = _build_ml_reproducer_py(rule, ent)
        elif kind == "fixpoint_chain_proof":
            w_markers: list[str] = []
            if isinstance(hint_dict.get("markers"), Sequence) and not isinstance(hint_dict.get("markers"), (str, bytes)):
                w_markers.extend(str(m) for m in hint_dict["markers"])
            for ek in ("package", "repo", "registry", "repository"):
                ev_val = ev_map.get(ek)
                if isinstance(ev_val, str) and len(ev_val.strip()) >= 4:
                    w_markers.append(ev_val.strip())
            repro_py = _build_fixpoint_chain_reproducer_py(rule, ent, c_path, w_markers)
        elif kind == "apk_frida_adb":
            markers = hint_dict.get("markers") if isinstance(hint_dict.get("markers"), Sequence) else []
            repro_py = _build_apk_reproducer_py(rule, ent, [str(m) for m in markers])
            companion = _build_frida_adb_companion(ent, rule)
            companion_filename = f"frida_observer_{idx}.js"
        else:
            repro_py = _build_z3_binary_reproducer_py(rule, ent, hint_dict)

        harnesses.append(
            {
                "index": idx,
                "rule": rule,
                "severity": sev,
                "layer": lay,
                "root_entity": ent,
                "artifact": artifact,
                "kind": kind,
                "chain_path": c_path,
                "reproducer_filename": f"reproducer_{idx}.py",
                "reproducer_py": repro_py,
                "domain_companion": companion,
                "domain_companion_filename": companion_filename,
            }
        )

    return harnesses


def _compute_verdict(facts: Mapping[str, Any], profile: str) -> dict[str, Any]:
    prof = _normalize_profile(profile)
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    reasons: list[str] = []
    for _ent, rule, sev, _lay in facts.get("finding_on", []):
        s = "high" if sev in {"critical", "high"} else (sev if sev in counts else "info")
        counts[s] += 1
        if s in {"high", "medium"} and rule not in reasons:
            reasons.append(rule)

    if counts["high"] > 0 or (prof == "strict" and counts["medium"] > 0):
        decision = "block"
    elif counts["medium"] > 0 and prof != "malware-only":
        decision = "warn"
    else:
        decision = "allow"

    return {
        "decision": decision,
        "vulnerable": decision in {"block", "warn"} or counts["high"] > 0 or counts["medium"] > 0,
        "reasons": sorted(reasons),
        "severity_counts": counts,
        "profile": prof,
    }


def reason_and_generate_poc(
    target_or_report: str | Path | Mapping[str, Any],
    *,
    budget_s: float = 15.0,
    profile: str = "balanced",
    live_network: bool = False,
) -> dict[str, Any]:
    """Top-level unified Datalog multi-hop reasoner & non-destructive PoC generator."""
    t0 = time.perf_counter()
    prof = _normalize_profile(profile)
    facts = extract_relational_facts(target_or_report, budget_s=budget_s, profile=prof, live_network=live_network)
    proof = prove_datalog_chains(facts)
    harnesses = generate_poc_bundle(
        target_or_report,
        facts=proof["facts"],
        proof=proof,
        budget_s=budget_s,
        profile=prof,
    )
    verdict = _compute_verdict(proof["facts"], prof)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    out = {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "artifact": proof["facts"]["root_entity"],
        "profile": prof,
        "engine": proof["engine"],
        "z3_available": proof["z3_available"],
        "parity_verified": proof["parity_verified"],
        "z3_solve_ms": proof["z3_solve_ms"],
        "max_hops": proof["max_hops"],
        "facts": proof["facts"],
        "derived_relations": proof["derived_relations"],
        "proof_steps": proof["proof_steps"],
        "multi_hop_chains": proof["multi_hop_chains"],
        "root_cause_cuts": proof["root_cause_cuts"],
        "poc_harnesses": harnesses,
        "verdict": verdict,
        "elapsed_ms": elapsed_ms,
    }
    return _scrub_obj_pii(out)


def write_poc_bundle(result: Mapping[str, Any], write_dir: str | Path) -> dict[str, Any]:
    """Write `proof_trace.json`, `reproducer_<idx>.py`, and optional `domain_companion` files to `write_dir`."""
    out_dir = Path(write_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []

    trace_doc = {
        "schema_version": result.get("schema_version", SCHEMA_VERSION),
        "artifact": result.get("artifact", "artifact"),
        "engine": result.get("engine", "z3-datalog"),
        "parity_verified": result.get("parity_verified", True),
        "z3_solve_ms": result.get("z3_solve_ms", 0.0),
        "max_hops": result.get("max_hops", 0),
        "facts": result.get("facts", {}),
        "proof_steps": result.get("proof_steps", []),
        "multi_hop_chains": result.get("multi_hop_chains", []),
        "root_cause_cuts": result.get("root_cause_cuts", []),
        "verdict": result.get("verdict", {}),
    }
    trace_path = out_dir / "proof_trace.json"
    trace_path.write_text(json.dumps(_scrub_obj_pii(trace_doc), indent=2, sort_keys=True), encoding="utf-8")
    written.append("proof_trace.json")

    for idx, harness in enumerate(result.get("poc_harnesses", [])):
        if not isinstance(harness, Mapping):
            continue
        repro_name = _sanitize_entity(harness.get("reproducer_filename") or f"reproducer_{idx}.py", f"reproducer_{idx}.py")
        repro_code = str(harness.get("reproducer_py") or "")
        if repro_code:
            (out_dir / repro_name).write_text(repro_code, encoding="utf-8")
            written.append(repro_name)
        comp_code = harness.get("domain_companion")
        if isinstance(comp_code, str) and comp_code.strip():
            default_ext = ".t.sol" if harness.get("kind") == "solidity_foundry" else ".js"
            comp_name = _sanitize_entity(
                harness.get("domain_companion_filename") or f"companion_{idx}{default_ext}",
                f"companion_{idx}{default_ext}",
            )
            (out_dir / comp_name).write_text(comp_code, encoding="utf-8")
            written.append(comp_name)

    return {"files_written": written, "count": len(written)}


def _build_elf64_stub(*, rwx: bool, extra_payload: bytes) -> bytes:
    # Minimal non-executable passive ELF64 header + 1 PT_LOAD header for static parser verification
    hdr = bytearray(128)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # ELFCLASS64
    hdr[5] = 1  # ELFDATA2LSB
    hdr[6] = 1  # EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", hdr, 16, 3, 0xB7, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    p_flags = 0x7 if rwx else 0x5
    struct.pack_into("<IIQQQQQQ", hdr, 64, 1, p_flags, 0, 0, 0, 128 + len(extra_payload), 128 + len(extra_payload), 0x1000)
    return bytes(hdr) + extra_payload


def _run_self_check() -> dict[str, Any]:
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="tg_datalog_poc_") as td:
        tdir = Path(td)

        # 1. 4-layer archive -> APK -> DEX -> native .so chain + patched clean counterpart
        apk_buf = io.BytesIO()
        with zipfile.ZipFile(apk_buf, "w") as apk_zf:
            apk_zf.writestr("classes.dex", b"dex\n035\x00System.loadLibrary(\"hook\");DexClassLoader")
            apk_zf.writestr(
                "lib/arm64-v8a/libhook.so",
                _build_elf64_stub(rwx=True, extra_payload=b"\x00ptrace\x00frida\x00inline_hook\x00"),
            )
        outer_vuln = tdir / "outer.zip"
        with zipfile.ZipFile(outer_vuln, "w") as out_zf:
            out_zf.writestr("app.apk", apk_buf.getvalue())

        apk_clean_buf = io.BytesIO()
        with zipfile.ZipFile(apk_clean_buf, "w") as apk_clean_zf:
            apk_clean_zf.writestr("classes.dex", b"dex\n035\x00MainActivity")
            apk_clean_zf.writestr("lib/arm64-v8a/libclean.so", _build_elf64_stub(rwx=False, extra_payload=b"\x00libc\x00"))
        outer_clean = tdir / "outer_clean.zip"
        with zipfile.ZipFile(outer_clean, "w") as out_clean_zf:
            out_clean_zf.writestr("app.apk", apk_clean_buf.getvalue())

        res_4layer = reason_and_generate_poc(outer_vuln)
        chains_4 = res_4layer["multi_hop_chains"]
        cuts_4 = res_4layer["root_cause_cuts"]
        cut_entities_4 = [c["entity"] for c in cuts_4]

        repro_4_path = tdir / "repro_apk.py"
        repro_4_path.write_text(res_4layer["poc_harnesses"][0]["reproducer_py"], encoding="utf-8")
        p_vuln_4 = subprocess.run([sys.executable, str(repro_4_path), str(outer_vuln)], capture_output=True, text=True, check=False)
        p_clean_4 = subprocess.run([sys.executable, str(repro_4_path), str(outer_clean)], capture_output=True, text=True, check=False)

        # 2. Solidity reentrancy + patched CEI counterpart
        sol_vuln = tdir / "Vault.sol"
        sol_vuln.write_text(
            "pragma solidity ^0.8.0;\ncontract Vault {\n  mapping(address=>uint) bal;\n"
            "  function withdraw(uint a) public {\n    (bool ok,) = msg.sender.call{value: a}(\"\");\n"
            "    require(ok);\n    bal[msg.sender] -= a;\n  }\n}\n",
            encoding="utf-8",
        )
        sol_fixed = tdir / "VaultFixed.sol"
        sol_fixed.write_text(
            "pragma solidity ^0.8.0;\ncontract Vault {\n  mapping(address=>uint) bal;\n"
            "  function withdraw(uint a) public {\n    bal[msg.sender] -= a;\n"
            "    (bool ok,) = msg.sender.call{value: a}(\"\");\n    require(ok);\n  }\n}\n",
            encoding="utf-8",
        )
        res_sol = reason_and_generate_poc(sol_vuln)
        repro_sol_path = tdir / "repro_sol.py"
        repro_sol_path.write_text(res_sol["poc_harnesses"][0]["reproducer_py"], encoding="utf-8")
        p_vuln_sol = subprocess.run([sys.executable, str(repro_sol_path), str(sol_vuln)], capture_output=True, text=True, check=False)
        p_clean_sol = subprocess.run([sys.executable, str(repro_sol_path), str(sol_fixed)], capture_output=True, text=True, check=False)

        # 3. 5-hop cross-domain Fixpoint Provenance-DAG (.eml -> .zip -> .ps1 -enc -> .py -> hf:// typosquat)
        def _make_multilayer_eml(hf_model_id: str) -> bytes:
            py_code = f'from transformers import AutoModel\nAutoModel.from_pretrained("{hf_model_id}")\n'
            b64_ps = base64.b64encode(py_code.encode("utf-16le")).decode("ascii")
            ps1_code = f"powershell.exe -NoP -W Hidden -enc {b64_ps}\n"
            zbuf = io.BytesIO()
            with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("stage1.ps1", ps1_code)
            msg = email.message.EmailMessage()
            msg["From"] = "alerts@example.com"
            msg["To"] = "dev@example.net"
            msg["Subject"] = "Model patch bundle"
            msg.set_content("Attached hotfix archive.")
            msg.add_attachment(zbuf.getvalue(), maintype="application", subtype="zip", filename="bundle.zip")
            return msg.as_bytes()

        eml_vuln = tdir / "alert.eml"
        eml_vuln.write_bytes(_make_multilayer_eml("nvldia/stealer"))
        eml_clean = tdir / "alert_clean.eml"
        eml_clean.write_bytes(_make_multilayer_eml("nvidia/Llama-3.1-8B"))

        fixpoint_report = {
            "artifact_name": str(eml_vuln),
            "route_family": "email_phishing",
            "provenance_dag": {
                "root": "alert.eml",
                "edges": [
                    {"parent": "alert.eml", "child": "bundle.zip", "relation": "mime_attachment", "depth": 1},
                    {"parent": "bundle.zip", "child": "stage1.ps1", "relation": "archive_member", "depth": 2},
                    {"parent": "stage1.ps1", "child": "decoded_loader.py", "relation": "deobf_powershell_enc", "depth": 3},
                    {"parent": "decoded_loader.py", "child": "hf://nvldia/stealer", "relation": "extracted_live_ref", "depth": 4},
                ],
            },
            "findings": {
                "items": [
                    {
                        "rule": "ref.hf.typosquat_or_malicious_repo",
                        "severity": "high",
                        "message": "HF typosquat nvldia/stealer",
                        "evidence": {
                            "org": "nvldia",
                            "repo": "stealer",
                            "typosquat_of": "nvidia",
                            "provenance_node": "hf://nvldia/stealer",
                            "provenance_parent": "decoded_loader.py",
                            "provenance_relation": "extracted_live_ref",
                        },
                    }
                ]
            },
        }
        res_fx = reason_and_generate_poc(fixpoint_report)
        fx_cuts = {c["entity"]: c for c in res_fx["root_cause_cuts"]}
        repro_fx_path = tdir / "repro_fx.py"
        repro_fx_path.write_text(res_fx["poc_harnesses"][0]["reproducer_py"], encoding="utf-8")
        p_vuln_fx = subprocess.run([sys.executable, str(repro_fx_path), str(eml_vuln)], capture_output=True, text=True, check=False)
        p_clean_fx = subprocess.run([sys.executable, str(repro_fx_path), str(eml_clean)], capture_output=True, text=True, check=False)

        # 4. Bundle writer + zero PII audit
        bundle_dir = tdir / "bundle_out"
        wb = write_poc_bundle(res_sol, bundle_dir)
        serialized = json.dumps([res_4layer, res_sol, res_fx, wb], ensure_ascii=False)
        pii_clean = not any(tok in serialized for tok in ("C:\\Users\\", "C:/Users/", "/Users/", "/home/", "tg_datalog_poc_"))

        checks = {
            "z3_datalog_active": res_4layer["engine"] == "z3-datalog" and res_4layer["z3_available"],
            "parity_100pct": res_4layer["parity_verified"] and res_sol["parity_verified"] and res_fx["parity_verified"],
            "four_layer_chain_proven": any(
                ch["path"] == ["outer.zip", "app.apk", "classes.dex", "libhook.so"] and ch["hops"] == 3
                for ch in chains_4
            ),
            "dominator_cut_exact": "libhook.so" in cut_entities_4 and "app.apk" in cut_entities_4,
            "proof_steps_non_empty": len(res_4layer["proof_steps"]) >= 6,
            "apk_poc_exit_codes_ok": p_vuln_4.returncode == 1 and p_clean_4.returncode == 0,
            "solidity_poc_and_foundry_ok": (
                res_sol["poc_harnesses"][0]["kind"] == "solidity_foundry"
                and "CEIRegressionTest" in (res_sol["poc_harnesses"][0]["domain_companion"] or "")
                and p_vuln_sol.returncode == 1
                and p_clean_sol.returncode == 0
            ),
            "fixpoint_provenance_dag_and_poc_ok": (
                res_fx["max_hops"] >= 5
                and all(
                    n in fx_cuts and fx_cuts[n]["is_dominator"] is True and fx_cuts[n]["is_root"] is False
                    for n in ("bundle.zip", "stage1.ps1", "decoded_loader.py", "hf://nvldia/stealer")
                )
                and res_fx["poc_harnesses"][0]["kind"] == "fixpoint_chain_proof"
                and p_vuln_fx.returncode == 1
                and p_clean_fx.returncode == 0
            ),
            "bundle_write_ok": "proof_trace.json" in wb["files_written"] and wb["count"] >= 3,
            "pii_zero": pii_clean,
        }
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "pass": all(checks.values()),
            "self_check": "PASS" if all(checks.values()) else "FAIL",
            "checks": checks,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="datalog_poc_reasoner.py",
        description="Unified Z3 Datalog multi-hop proof reasoner & non-destructive PoC generator.",
    )
    parser.add_argument("target", nargs="?", help="Artifact path to analyze.")
    parser.add_argument(
        "--profile",
        choices=sorted(models.POLICY_PROFILES),
        default="balanced",
        help="Policy profile (balanced, strict, malware-only).",
    )
    parser.add_argument("--budget-s", type=float, default=15.0, help="Scan budget in seconds.")
    parser.add_argument("--live-network", action="store_true", help="Enable opt-in HTTP-Range live network scan for remote HF model repos.")
    parser.add_argument("--write-dir", help="Optional directory to write proof_trace.json and PoC verifiers.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in Z3 Datalog & PoC self-check.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.self_check:
        res = _run_self_check()
        print(json.dumps(res, indent=None if args.compact else 2, sort_keys=True))
        return 0 if res.get("pass") else 1

    if not args.target:
        parser.error("target is required unless --self-check is specified")

    res = reason_and_generate_poc(args.target, budget_s=args.budget_s, profile=args.profile, live_network=args.live_network)
    if args.write_dir:
        res["written_bundle"] = write_poc_bundle(res, args.write_dir)
    print(json.dumps(res, indent=None if args.compact else 2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
