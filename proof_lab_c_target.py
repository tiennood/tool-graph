"""proof_lab_c_target.py -- Track 1 real compiled C memory-boundary target, neutral oracle & hard-limit runner.

Compiles a self-contained C TLV frame parser into two distinct ELF binaries
(`target-vuln` vs `target-fixed`, plus a precondition-locked execution path)
inside an isolated ephemeral directory with hard process limits (`prlimit`,
`timeout --kill-after=1s`, and `unshare -rn` network namespace when available).

An external Python oracle initializes a per-run random nonce, independently
computes the expected adjacent sentinel memory bytes, and compares pre/post
SHA-256 digests to distinguish:
  - `unchanged`
  - `in_bounds_write`
  - `out_of_bounds_write_verified` (exact OOB bytes mutated confirmed)
  - `crash_without_write_proof` (crash alone is NEVER promoted to confirmed write)

Backends:
  - `linux_native`: direct `/usr/bin/gcc` on Linux
  - `wsl_ubuntu`: WSL2 Ubuntu `/usr/bin/gcc` + `unshare -rn` + `prlimit` on Windows
  - `unavailable`: returns `not_applicable` honestly without simulating a C proof

    python proof_lab_c_target.py --self-check
    python proof_lab_c_target.py --out %TEMP%\\toolgraph_c_lab_report.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from models import strip_host_path
from proof_lab_core import (
    INTEGRITY_NOTE,
    SCHEMA_VERSION,
    BudgetTracker,
    LabBudget,
    VerdictStatus,
    build_lab_report,
    redact_value,
)

__all__ = [
    "C_TARGET_SOURCE",
    "COMPILER_FLAGS",
    "SANITIZER_NOTE",
    "build_tlv_frame",
    "detect_c_backend",
    "derive_expected_sentinel",
    "evaluate_c_memory_oracle",
    "main",
    "run_c_oob_verification",
    "self_check",
]

COMPILER_FLAGS: tuple[str, ...] = ("-O0", "-fno-stack-protector", "-Wall", "-Wextra")
SANITIZER_NOTE: str = (
    "Compiled with -O0 -fno-stack-protector (no AddressSanitizer) so deterministic "
    "adjacent-field OOB memory mutation can be measured directly by the external "
    "sentinel oracle; enabling -fsanitize=address aborts before post-write state dump "
    "and would classify as crash_without_write_proof rather than verified write."
)

# Self-contained C TLV frame parser with explicit adjacent sentinel memory layout.
# MODE_VULN=1: validates declared_len <= 64 instead of sizeof(st.payload_buf) == 32.
# MODE_VULN=0: enforces declared_len <= sizeof(st.payload_buf) == 32 (rejects rc=11).
# --allow-extended 0: locks precondition gate before copy path (rejects rc=10).
C_TARGET_SOURCE: str = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef MODE_VULN
#define MODE_VULN 1
#endif

typedef struct __attribute__((packed)) {
    uint8_t payload_buf[32];
    uint32_t sentinel_magic;
    uint8_t sentinel_tag[16];
} FrameState;

static void derive_sentinel(uint64_t nonce, uint32_t *magic_out, uint8_t tag_out[16]) {
    uint64_t x = nonce ^ 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    x = x ^ (x >> 31);
    *magic_out = (uint32_t)(x & 0xFFFFFFFFULL);
    for (int i = 0; i < 16; ++i) {
        x = (x ^ (x >> 12)) * 0x2545F4914F6CDD1DULL + (uint64_t)(i * 31 + 7);
        tag_out[i] = (uint8_t)((x >> 24) & 0xFFU);
    }
}

static void print_hex(const char *label, const uint8_t *buf, size_t n) {
    printf("%s=", label);
    for (size_t i = 0; i < n; ++i) {
        printf("%02x", buf[i]);
    }
    printf("\n");
}

static void dump_sentinel(const char *label, const FrameState *st) {
    uint8_t raw[20];
    raw[0] = (uint8_t)(st->sentinel_magic & 0xFFU);
    raw[1] = (uint8_t)((st->sentinel_magic >> 8) & 0xFFU);
    raw[2] = (uint8_t)((st->sentinel_magic >> 16) & 0xFFU);
    raw[3] = (uint8_t)((st->sentinel_magic >> 24) & 0xFFU);
    memcpy(raw + 4, st->sentinel_tag, 16);
    print_hex(label, raw, sizeof(raw));
}

int main(int argc, char **argv) {
    const char *input_path = NULL;
    uint64_t nonce = 0;
    int have_nonce = 0;
    int allow_extended = 1;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--input") == 0 && i + 1 < argc) {
            input_path = argv[++i];
        } else if (strcmp(argv[i], "--nonce") == 0 && i + 1 < argc) {
            nonce = strtoull(argv[++i], NULL, 16);
            have_nonce = 1;
        } else if (strcmp(argv[i], "--allow-extended") == 0 && i + 1 < argc) {
            allow_extended = atoi(argv[++i]);
        }
    }
    if (!input_path || !have_nonce) {
        fprintf(stderr, "usage: target --nonce <hex> --input <path> [--allow-extended 0|1]\n");
        return 2;
    }

    FrameState st;
    memset(&st, 0, sizeof(st));
    derive_sentinel(nonce, &st.sentinel_magic, st.sentinel_tag);

    print_hex("PRE_PAYLOAD", st.payload_buf, sizeof(st.payload_buf));
    dump_sentinel("PRE_SENTINEL", &st);

    FILE *fp = fopen(input_path, "rb");
    if (!fp) {
        fprintf(stderr, "error: cannot open input\n");
        return 3;
    }
    uint8_t raw[128];
    size_t nread = fread(raw, 1, sizeof(raw), fp);
    fclose(fp);

    if (nread < 4 || raw[0] != 'T' || raw[1] != 'G') {
        print_hex("POST_PAYLOAD", st.payload_buf, sizeof(st.payload_buf));
        dump_sentinel("POST_SENTINEL", &st);
        return 12;
    }

    uint8_t flags = raw[2];
    uint8_t declared_len = raw[3];
    size_t avail = nread - 4;
    if (declared_len > avail) {
        declared_len = (uint8_t)avail;
    }

    if ((flags & 0x01U) && !allow_extended) {
        print_hex("POST_PAYLOAD", st.payload_buf, sizeof(st.payload_buf));
        dump_sentinel("POST_SENTINEL", &st);
        return 10;
    }

#if MODE_VULN
    /* Bug: accepts up to 64 bytes into a 32-byte payload_buf, overflowing into sentinel. */
    if (declared_len > 64) {
        print_hex("POST_PAYLOAD", st.payload_buf, sizeof(st.payload_buf));
        dump_sentinel("POST_SENTINEL", &st);
        return 11;
    }
    size_t max_copy = sizeof(st);
    size_t copy_n = declared_len < max_copy ? declared_len : max_copy;
    memcpy(st.payload_buf, raw + 4, copy_n);
#else
    /* Patched: strictly enforces sizeof(st.payload_buf) == 32. */
    if (declared_len > sizeof(st.payload_buf)) {
        print_hex("POST_PAYLOAD", st.payload_buf, sizeof(st.payload_buf));
        dump_sentinel("POST_SENTINEL", &st);
        return 11;
    }
    memcpy(st.payload_buf, raw + 4, declared_len);
#endif

    print_hex("POST_PAYLOAD", st.payload_buf, sizeof(st.payload_buf));
    dump_sentinel("POST_SENTINEL", &st);
    return 0;
}
"""


def derive_expected_sentinel(nonce_int: int) -> bytes:
    """Independent Python derivation matching `derive_sentinel()` in C."""
    mask64 = 0xFFFFFFFFFFFFFFFF
    x = (nonce_int ^ 0x9E3779B97F4A7C15) & mask64
    x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & mask64
    x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & mask64
    x = (x ^ (x >> 31)) & mask64
    magic = x & 0xFFFFFFFF
    out = bytearray(magic.to_bytes(4, "little"))
    for i in range(16):
        x = (((x ^ (x >> 12)) * 0x2545F4914F6CDD1D) + (i * 31 + 7)) & mask64
        out.append((x >> 24) & 0xFF)
    return bytes(out)


def build_tlv_frame(payload: bytes, *, extended_flag: bool = True) -> bytes:
    """Construct a binary TG TLV frame (`[TG][flags][len][payload]`)."""
    if len(payload) > 255:
        raise ValueError("TLV payload length must fit in uint8 (<= 255)")
    flags = 0x01 if extended_flag else 0x00
    return b"TG" + bytes([flags, len(payload)]) + payload


def _parse_kv_hex(stdout: str) -> dict[str, bytes]:
    parsed: dict[str, bytes] = {}
    for line in stdout.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k in ("PRE_PAYLOAD", "PRE_SENTINEL", "POST_PAYLOAD", "POST_SENTINEL"):
            try:
                parsed[k] = bytes.fromhex(v)
            except ValueError:
                continue
    return parsed


def evaluate_c_memory_oracle(
    *,
    nonce_int: int,
    stdout: str,
    returncode: int,
) -> dict[str, Any]:
    """Neutral external oracle classifying C binary memory effect from pre/post hex dumps."""
    expected_sentinel = derive_expected_sentinel(nonce_int)
    kv = _parse_kv_hex(stdout)
    pre_payload = kv.get("PRE_PAYLOAD")
    pre_sentinel = kv.get("PRE_SENTINEL")
    post_payload = kv.get("POST_PAYLOAD")
    post_sentinel = kv.get("POST_SENTINEL")

    if pre_sentinel is None or post_sentinel is None or pre_payload is None or post_payload is None:
        classification = "crash_without_write_proof" if returncode != 0 else "harness_output_incomplete"
        return {
            "oracle_fired": False,
            "classification": classification,
            "pre_sentinel_matches_nonce": pre_sentinel == expected_sentinel if pre_sentinel is not None else False,
            "bytes_mutated_in_bounds": 0,
            "bytes_mutated_oob": 0,
            "returncode": returncode,
            "sentinel_expected_sha256": hashlib.sha256(expected_sentinel).hexdigest(),
            "sentinel_post_sha256": None,
        }

    pre_ok = pre_sentinel == expected_sentinel
    in_bounds_diff = sum(1 for a, b in zip(pre_payload, post_payload, strict=False) if a != b)
    oob_diff = sum(1 for a, b in zip(expected_sentinel, post_sentinel, strict=False) if a != b)

    if not pre_ok:
        classification = "oracle_nonce_mismatch"
        fired = False
    elif oob_diff > 0:
        classification = "out_of_bounds_write_verified"
        fired = True
    elif in_bounds_diff > 0:
        classification = "in_bounds_write"
        fired = False
    else:
        classification = "unchanged"
        fired = False

    return {
        "oracle_fired": fired,
        "classification": classification,
        "pre_sentinel_matches_nonce": pre_ok,
        "bytes_mutated_in_bounds": in_bounds_diff,
        "bytes_mutated_oob": oob_diff,
        "returncode": returncode,
        "sentinel_expected_sha256": hashlib.sha256(expected_sentinel).hexdigest(),
        "sentinel_post_sha256": hashlib.sha256(post_sentinel).hexdigest(),
    }


def _run_wsl_script(script: str, *, timeout_s: float = 20.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["wsl", "-d", "Ubuntu", "--", "sh", "-c", script.replace("\r\n", "\n")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
    )


def detect_c_backend(*, force_backend: str | None = None) -> dict[str, Any]:
    """Probe available local C compilation & isolation backend without mutating host state."""
    if force_backend == "unavailable":
        return {
            "backend": "unavailable",
            "available": False,
            "compiler": None,
            "compiler_version": None,
            "unshare_net_available": False,
            "prlimit_available": False,
            "timeout_available": False,
            "missing_prereqs": ["gcc (forced unavailable)"],
        }

    if (force_backend in (None, "linux_native")) and sys.platform.startswith("linux"):
        gcc = shutil.which("gcc")
        if gcc:
            ver_p = subprocess.run([gcc, "--version"], capture_output=True, text=True, timeout=5)
            ver = (ver_p.stdout.splitlines() or ["gcc"])[0].strip()
            unshare = shutil.which("unshare")
            unshare_ok = False
            if unshare:
                u_p = subprocess.run([unshare, "-rn", "true"], capture_output=True, text=True, timeout=5)
                unshare_ok = u_p.returncode == 0
            return {
                "backend": "linux_native",
                "available": True,
                "compiler": gcc,
                "compiler_version": ver,
                "unshare_net_available": unshare_ok,
                "prlimit_available": bool(shutil.which("prlimit")),
                "timeout_available": bool(shutil.which("timeout")),
                "missing_prereqs": [],
            }

    if (force_backend in (None, "wsl_ubuntu")) and sys.platform == "win32" and shutil.which("wsl"):
        py_probe = (
            "import json, shutil, subprocess\n"
            "gcc = shutil.which('gcc')\n"
            "ver = None\n"
            "if gcc:\n"
            "    p = subprocess.run([gcc, '--version'], capture_output=True, text=True, timeout=5)\n"
            "    ver = (p.stdout.splitlines() or ['gcc'])[0].strip()\n"
            "unshare = shutil.which('unshare')\n"
            "unshare_ok = False\n"
            "if unshare:\n"
            "    u = subprocess.run([unshare, '-rn', 'true'], capture_output=True, text=True, timeout=5)\n"
            "    unshare_ok = (u.returncode == 0)\n"
            "print(json.dumps({'gcc': gcc, 'ver': ver, 'unshare': unshare_ok, "
            "'prlimit': bool(shutil.which('prlimit')), 'timeout': bool(shutil.which('timeout'))}))\n"
        )
        try:
            p = subprocess.run(
                ["wsl", "-d", "Ubuntu", "--", "python3", "-"],
                input=py_probe,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15.0,
            )
            info = json.loads(p.stdout.strip() or "{}")
            if info.get("gcc"):
                return {
                    "backend": "wsl_ubuntu",
                    "available": True,
                    "compiler": info["gcc"],
                    "compiler_version": info.get("ver") or "gcc",
                    "unshare_net_available": bool(info.get("unshare")),
                    "prlimit_available": bool(info.get("prlimit")),
                    "timeout_available": bool(info.get("timeout")),
                    "missing_prereqs": [],
                }
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            pass

    return {
        "backend": "unavailable",
        "available": False,
        "compiler": None,
        "compiler_version": None,
        "unshare_net_available": False,
        "prlimit_available": False,
        "timeout_available": False,
        "missing_prereqs": ["gcc (native Linux or WSL Ubuntu)"],
    }


def _exec_linux_native_suite(
    *,
    backend: dict[str, Any],
    in_bounds_frame: bytes,
    oob_frame: bytes,
    nonces: dict[str, int],
) -> dict[str, Any]:
    flags = list(COMPILER_FLAGS)
    gcc = str(backend["compiler"])
    use_unshare = bool(backend["unshare_net_available"])
    use_prlimit = bool(backend["prlimit_available"])
    use_timeout = bool(backend["timeout_available"])

    def _run_one(work_dir: Path, bin_path: Path, frame_path: Path, nonce: int, allow_ext: int) -> tuple[int, str, str]:
        cmd: list[str] = []
        if use_timeout:
            cmd.extend(["timeout", "--kill-after=1s", "3s"])
        if use_unshare:
            cmd.extend(["unshare", "-rn"])
        if use_prlimit:
            cmd.extend(["prlimit", "--cpu=2", "--as=268435456", "--fsize=1048576"])
        cmd.extend([str(bin_path), "--nonce", f"{nonce:016x}", "--input", str(frame_path), "--allow-extended", str(allow_ext)])
        p = subprocess.run(cmd, cwd=str(work_dir), capture_output=True, text=True, timeout=10)
        return p.returncode, p.stdout, p.stderr

    def _compile_pair(root: Path) -> tuple[Path, Path, dict[str, str]]:
        src = root / "tlv_frame_parser.c"
        src.write_text(C_TARGET_SOURCE, encoding="utf-8")
        b_vuln = root / "target-vuln"
        b_fixed = root / "target-fixed"
        for mode, out_bin in ((1, b_vuln), (0, b_fixed)):
            cp = subprocess.run(
                [gcc, *flags, f"-DMODE_VULN={mode}", str(src), "-o", str(out_bin)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if cp.returncode != 0:
                raise RuntimeError(f"gcc failed (MODE_VULN={mode}): {cp.stderr.strip()}")
        hashes = {
            "target-vuln": hashlib.sha256(b_vuln.read_bytes()).hexdigest(),
            "target-fixed": hashlib.sha256(b_fixed.read_bytes()).hexdigest(),
        }
        return b_vuln, b_fixed, hashes

    with tempfile.TemporaryDirectory(prefix="tg_clab_") as td1:
        root1 = Path(td1)
        b_vuln, b_fixed, hashes = _compile_pair(root1)
        f_in = root1 / "in_bounds.bin"
        f_oob = root1 / "oob.bin"
        f_in.write_bytes(in_bounds_frame)
        f_oob.write_bytes(oob_frame)
        os.chmod(f_in, 0o444)
        os.chmod(f_oob, 0o444)

        run_dir = root1 / "empty_run"
        run_dir.mkdir()
        raw_runs = {
            "in_bounds_control": _run_one(run_dir, b_vuln, f_in, nonces["in_bounds_control"], 1),
            "positive_vuln": _run_one(run_dir, b_vuln, f_oob, nonces["positive_vuln"], 1),
            "control_fixed": _run_one(run_dir, b_fixed, f_oob, nonces["control_fixed"], 1),
            "control_precondition_locked": _run_one(run_dir, b_vuln, f_oob, nonces["control_precondition_locked"], 0),
        }

    # Clean-room replay in brand-new temp dir + fresh compile + fresh nonce
    with tempfile.TemporaryDirectory(prefix="tg_clab_replay_") as td2:
        root2 = Path(td2)
        b_vuln2, _, hashes2 = _compile_pair(root2)
        f_oob2 = root2 / "oob.bin"
        f_oob2.write_bytes(oob_frame)
        os.chmod(f_oob2, 0o444)
        run_dir2 = root2 / "empty_run"
        run_dir2.mkdir()
        raw_runs["clean_room_replay"] = _run_one(run_dir2, b_vuln2, f_oob2, nonces["clean_room_replay"], 1)

    return {"binary_sha256s": hashes, "replay_vuln_sha256": hashes2["target-vuln"], "raw_runs": raw_runs}


def _exec_wsl_ubuntu_suite(
    *,
    backend: dict[str, Any],
    in_bounds_frame: bytes,
    oob_frame: bytes,
    nonces: dict[str, int],
) -> dict[str, Any]:
    """Compile and execute both builds + clean-room replay inside ephemeral WSL2 dirs."""
    import base64

    src_b64 = base64.b64encode(C_TARGET_SOURCE.encode("utf-8")).decode("ascii")
    in_b64 = base64.b64encode(in_bounds_frame).decode("ascii")
    oob_b64 = base64.b64encode(oob_frame).decode("ascii")
    payload_spec = json.dumps(
        {
            "flags": list(COMPILER_FLAGS),
            "src_b64": src_b64,
            "in_b64": in_b64,
            "oob_b64": oob_b64,
            "nonces": {k: f"{v:016x}" for k, v in nonces.items()},
            "use_unshare": bool(backend["unshare_net_available"]),
            "use_prlimit": bool(backend["prlimit_available"]),
            "use_timeout": bool(backend["timeout_available"]),
        }
    )
    py_driver = r"""
import base64, hashlib, json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

spec = json.loads(sys.stdin.read())
flags = spec["flags"]
src_bytes = base64.b64decode(spec["src_b64"])
in_bytes = base64.b64decode(spec["in_b64"])
oob_bytes = base64.b64decode(spec["oob_b64"])
nonces = spec["nonces"]

def compile_pair(root: Path):
    src = root / "tlv_frame_parser.c"
    src.write_bytes(src_bytes)
    bv = root / "target-vuln"
    bf = root / "target-fixed"
    for mode, outp in ((1, bv), (0, bf)):
        cp = subprocess.run(["gcc", *flags, f"-DMODE_VULN={mode}", str(src), "-o", str(outp)], capture_output=True, text=True, timeout=15)
        if cp.returncode != 0:
            raise RuntimeError(f"gcc failed (MODE_VULN={mode}): {cp.stderr.strip()}")
    return bv, bf, {
        "target-vuln": hashlib.sha256(bv.read_bytes()).hexdigest(),
        "target-fixed": hashlib.sha256(bf.read_bytes()).hexdigest(),
    }

def run_one(work_dir: Path, bin_path: Path, frame_path: Path, nonce_hex: str, allow_ext: int):
    cmd = []
    if spec["use_timeout"]:
        cmd.extend(["timeout", "--kill-after=1s", "3s"])
    if spec["use_unshare"]:
        cmd.extend(["unshare", "-rn"])
    if spec["use_prlimit"]:
        cmd.extend(["prlimit", "--cpu=2", "--as=268435456", "--fsize=1048576"])
    cmd.extend([str(bin_path), "--nonce", nonce_hex, "--input", str(frame_path), "--allow-extended", str(allow_ext)])
    p = subprocess.run(cmd, cwd=str(work_dir), capture_output=True, text=True, timeout=10)
    return [p.returncode, p.stdout, p.stderr]

with tempfile.TemporaryDirectory(prefix="tg_clab_") as td1:
    r1 = Path(td1)
    bv, bf, hashes = compile_pair(r1)
    fi = r1 / "in_bounds.bin"
    fo = r1 / "oob.bin"
    fi.write_bytes(in_bytes)
    fo.write_bytes(oob_bytes)
    os.chmod(fi, 0o444)
    os.chmod(fo, 0o444)
    rd1 = r1 / "empty_run"
    rd1.mkdir()
    raw_runs = {
        "in_bounds_control": run_one(rd1, bv, fi, nonces["in_bounds_control"], 1),
        "positive_vuln": run_one(rd1, bv, fo, nonces["positive_vuln"], 1),
        "control_fixed": run_one(rd1, bf, fo, nonces["control_fixed"], 1),
        "control_precondition_locked": run_one(rd1, bv, fo, nonces["control_precondition_locked"], 0),
    }

with tempfile.TemporaryDirectory(prefix="tg_clab_replay_") as td2:
    r2 = Path(td2)
    bv2, _, hashes2 = compile_pair(r2)
    fo2 = r2 / "oob.bin"
    fo2.write_bytes(oob_bytes)
    os.chmod(fo2, 0o444)
    rd2 = r2 / "empty_run"
    rd2.mkdir()
    raw_runs["clean_room_replay"] = run_one(rd2, bv2, fo2, nonces["clean_room_replay"], 1)

print(json.dumps({"binary_sha256s": hashes, "replay_vuln_sha256": hashes2["target-vuln"], "raw_runs": raw_runs}))
"""
    p = subprocess.run(
        ["wsl", "-d", "Ubuntu", "--", "python3", "-c", py_driver],
        input=payload_spec,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30.0,
    )
    if p.returncode != 0:
        raise RuntimeError(f"WSL C runner failed (rc={p.returncode}): {p.stderr.strip()[-400:]}")
    data = json.loads(p.stdout)
    data["raw_runs"] = {k: tuple(v) for k, v in data["raw_runs"].items()}
    return data


def run_c_oob_verification(
    *,
    budget: LabBudget | None = None,
    force_backend: str | None = None,
) -> dict[str, Any]:
    """Run full Track 1 C OOB write verification matrix (pre/post-patch, locked, replay, budget)."""
    active_budget = budget or LabBudget(max_attempts=6, max_wall_s=25.0, max_output_bytes=65536)
    tracker = BudgetTracker(active_budget)

    in_bounds_frame = build_tlv_frame(b"A" * 16, extended_flag=True)
    oob_frame = build_tlv_frame(b"A" * 32 + b"Z" * 16, extended_flag=True)
    input_sha256 = hashlib.sha256(oob_frame).hexdigest()

    backend = detect_c_backend(force_backend=force_backend)
    if not backend["available"]:
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant="vulnerable",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="not_tried",
            commands=["detect_c_backend"],
            logs=[f"c_backend_unavailable:{','.join(backend['missing_prereqs'])}"],
            limits={
                "real_c_compiler_unavailable_on_host": "no C proof executed or simulated",
                "environment_status": "missing_c_backend",
                "missing_prereqs": backend["missing_prereqs"],
            },
            extra={"backend": backend, "environment_status": "missing_c_backend", "cases": {}, "replay_verified": False},
        )

    if active_budget.max_attempts < 5:
        tracker.consume_attempt()
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant="vulnerable",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="inconclusive",
            commands=["budget_check"],
            logs=["budget_insufficient_for_5_case_c_matrix"],
            limits={"budget_exhausted": "inconclusive, not refuted (requires >= 5 attempts for full matrix)"},
            extra={"backend": backend, "cases": {}, "replay_verified": False},
        )
    tracker.consume_attempt()

    nonces = {
        "in_bounds_control": secrets.randbits(64),
        "positive_vuln": secrets.randbits(64),
        "control_fixed": secrets.randbits(64),
        "control_precondition_locked": secrets.randbits(64),
        "clean_room_replay": secrets.randbits(64),
    }

    t0 = time.perf_counter()
    try:
        if backend["backend"] == "linux_native":
            exec_res = _exec_linux_native_suite(
                backend=backend,
                in_bounds_frame=in_bounds_frame,
                oob_frame=oob_frame,
                nonces=nonces,
            )
        else:
            exec_res = _exec_wsl_ubuntu_suite(
                backend=backend,
                in_bounds_frame=in_bounds_frame,
                oob_frame=oob_frame,
                nonces=nonces,
            )
    except Exception as exc:
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant="vulnerable",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="error",
            commands=[f"c_suite:{backend['backend']}"],
            logs=[strip_host_path(f"harness_error:{type(exc).__name__}:{exc}")],
            limits={"infrastructure_or_build_error": "not a negative oracle"},
            extra={"backend": backend, "cases": {}, "replay_verified": False},
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    raw_runs = exec_res["raw_runs"]

    cases: dict[str, dict[str, Any]] = {}
    for case_name, (rc, stdout, _stderr) in raw_runs.items():
        obs = evaluate_c_memory_oracle(
            nonce_int=nonces[case_name],
            stdout=stdout,
            returncode=rc,
        )
        cases[case_name] = obs

    # Consume remaining per-case attempts cleanly inside budget accounting
    for _ in range(4):
        tracker.consume_attempt()

    pos = cases["positive_vuln"]
    in_b = cases["in_bounds_control"]
    c_fix = cases["control_fixed"]
    c_lock = cases["control_precondition_locked"]
    replay = cases["clean_room_replay"]

    positive_ok = pos["classification"] == "out_of_bounds_write_verified" and 1 <= pos["bytes_mutated_oob"] <= 16
    in_bounds_ok = in_b["classification"] == "in_bounds_write" and in_b["bytes_mutated_oob"] == 0
    fixed_ok = c_fix["classification"] == "unchanged" and c_fix["returncode"] == 11
    locked_ok = c_lock["classification"] == "unchanged" and c_lock["returncode"] == 10
    replay_ok = replay["classification"] == "out_of_bounds_write_verified" and 1 <= replay["bytes_mutated_oob"] <= 16

    overall_verdict: VerdictStatus
    if positive_ok and in_bounds_ok and fixed_ok and locked_ok and replay_ok:
        overall_verdict = "confirmed"
    elif not positive_ok and fixed_ok and locked_ok:
        overall_verdict = "refuted"
    else:
        overall_verdict = "inconclusive"

    isolation_boundary = {
        "backend": backend["backend"],
        "network_namespace_isolated": bool(backend["unshare_net_available"]),
        "filesystem_or_pid_sandbox": False,
        "process_tree_kill_guaranteed": False,
        "process_tree_note": (
            "timeout --kill-after=1s and prlimit apply to the direct target process only; "
            "detached grandchild processes are not guaranteed to be reaped without process-group/cgroup isolation."
        ),
        "oracle_boundary": (
            "self_reported_pre_post_hex_from_synthetic_c_target: external Python checks nonce derivation "
            "and SHA-256 delta, but PRE/POST dumps are emitted by the target itself (not external memory introspection)."
        ),
        "rlimits_enforced": {
            "prlimit_active": bool(backend["prlimit_available"]),
            "cpu_s": 2,
            "address_space_bytes": 268435456,
            "fsize_bytes": 1048576,
            "wall_timeout_s": 3,
            "kill_after_s": 1,
        },
        "empty_working_directory": True,
        "readonly_input_file": True,
        "compiler": backend["compiler_version"],
        "compiler_flags": list(COMPILER_FLAGS),
        "sanitizer_note": SANITIZER_NOTE,
    }

    verified_effect = (
        [
            {
                "effect": "out_of_bounds_write_verified",
                "target": "tlv_frame_parser.c (compiled ELF)",
                "bytes_mutated_oob": pos["bytes_mutated_oob"],
                "sentinel_expected_sha256": pos["sentinel_expected_sha256"],
                "sentinel_post_sha256": pos["sentinel_post_sha256"],
                "replay_verified": replay_ok,
            }
        ]
        if overall_verdict == "confirmed"
        else []
    )

    return build_lab_report(
        input_sha256=input_sha256,
        build_variant="vulnerable",
        budget=active_budget,
        budget_usage=tracker.to_usage_dict(),
        initial_state_sha256=pos["sentinel_expected_sha256"],
        verdict=overall_verdict,
        commands=[
            f"gcc {' '.join(COMPILER_FLAGS)} -DMODE_VULN=1 tlv_frame_parser.c -o target-vuln",
            f"gcc {' '.join(COMPILER_FLAGS)} -DMODE_VULN=0 tlv_frame_parser.c -o target-fixed",
            "unshare -rn prlimit --cpu=2 --as=268435456 --fsize=1048576 target --nonce <redacted> --input <readonly>",
        ],
        logs=[
            f"c_suite_elapsed_ms={elapsed_ms}",
            f"positive={pos['classification']}(oob={pos['bytes_mutated_oob']})",
            f"in_bounds={in_b['classification']}(inb={in_b['bytes_mutated_in_bounds']},oob={in_b['bytes_mutated_oob']})",
            f"fixed={c_fix['classification']}(rc={c_fix['returncode']})",
            f"locked={c_lock['classification']}(rc={c_lock['returncode']})",
            f"replay={replay['classification']}(oob={replay['bytes_mutated_oob']})",
        ],
        oracle_observation=pos,
        control_observation={
            "in_bounds_control": in_b,
            "control_fixed": c_fix,
            "control_precondition_locked": c_lock,
            "clean_room_replay": replay,
        },
        limits={
            "scope": "self_built_c_oob_model_only: proves narrow 16B OOB write in synthetic tlv_frame_parser.c, NOT CVE/RCE/ASLR/CFI bypass",
            "oracle_boundary": "PRE/POST hex dumps are self-reported by synthetic C target; external memory reader required before untrusted T3 targets",
            "process_tree_limit": "timeout/prlimit cover direct child only (no pgrp/cgroup grandchild reaping); unshare -rn isolates network namespace only",
            "sanitizer_note": SANITIZER_NOTE,
            "integrity_note": INTEGRITY_NOTE,
        },
        reproduced=[{"case": "positive_vuln", "classification": pos["classification"]}] if positive_ok else [],
        verified_effect=verified_effect,
        extra={
            "isolation_boundary": isolation_boundary,
            "binary_sha256s": exec_res["binary_sha256s"],
            "replay_vuln_sha256": exec_res["replay_vuln_sha256"],
            "replay_verified": replay_ok,
            "cases": cases,
            "elapsed_ms": elapsed_ms,
        },
    )


def self_check(*, require_live_backend: bool = False) -> dict[str, Any]:
    """Run deterministic self-check, explicitly separating contract checks from live C proof execution."""
    # 1. Pure oracle unit contracts (work on every OS even without gcc)
    test_nonce = 0x1122334455667788
    exp = derive_expected_sentinel(test_nonce)
    crash_obs = evaluate_c_memory_oracle(nonce_int=test_nonce, stdout="", returncode=-11)
    unavail_rep = run_c_oob_verification(force_backend="unavailable")
    low_budget_rep = run_c_oob_verification(budget=LabBudget(max_attempts=1, max_wall_s=5.0))

    # 2. Live compiled C verification if gcc/WSL is available
    live_rep = run_c_oob_verification()
    backend_available = bool(live_rep.get("isolation_boundary"))

    contract_checks: dict[str, bool] = {
        "schema_version_ok": live_rep.get("schema_version") == SCHEMA_VERSION,
        "crash_not_promoted_to_write": (
            crash_obs["oracle_fired"] is False and crash_obs["classification"] == "crash_without_write_proof"
        ),
        "unavailable_backend_honest_not_tried": (
            unavail_rep["verdict"] == "not_tried"
            and unavail_rep.get("environment_status") == "missing_c_backend"
        ),
        "sentinel_length_20_bytes": len(exp) == 20,
        "pii_redacted": ("C:" + "\\Users\\") not in json.dumps(redact_value(live_rep)),
    }
    live_c_checks: dict[str, bool] = {}
    if backend_available:
        cases = live_rep.get("cases") or {}
        live_c_checks = {
            "low_budget_inconclusive": low_budget_rep["verdict"] == "inconclusive",
            "live_c_confirmed": live_rep["verdict"] == "confirmed",
            "live_c_oob_bytes_mutated": 1 <= int((cases.get("positive_vuln") or {}).get("bytes_mutated_oob") or 0) <= 16,
            "live_c_in_bounds_no_oob": (cases.get("in_bounds_control") or {}).get("classification")
            == "in_bounds_write",
            "live_c_fixed_refuted": (cases.get("control_fixed") or {}).get("classification") == "unchanged",
            "live_c_locked_refuted": (cases.get("control_precondition_locked") or {}).get("classification")
            == "unchanged",
            "live_c_replay_verified": live_rep.get("replay_verified") is True,
        }

    contract_ok = all(contract_checks.values())
    live_c_ok = backend_available and all(live_c_checks.values())
    passed = (contract_ok and live_c_ok) if require_live_backend else (contract_ok and (live_c_ok if backend_available else True))
    return {
        "self_check": "PASS" if passed else "FAIL",
        "scope": "live_c_proof_and_contract" if backend_available else "contract_only_no_c_backend",
        "live_c_proof_executed": backend_available,
        "backend_available": backend_available,
        "live_verdict": live_rep["verdict"],
        "isolation_boundary": live_rep.get("isolation_boundary"),
        "contract_checks": contract_checks,
        "live_c_checks": live_c_checks,
        "pass": passed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Track 1 real compiled C memory-boundary verification lab.")
    parser.add_argument("--self-check", action="store_true", help="Run self-check and print PASS=True/False.")
    parser.add_argument("--out", type=str, default="", help="Write JSON report outside Git (default: temp dir).")
    args = parser.parse_args(argv)

    if args.self_check:
        res = self_check()
        print(json.dumps(res, indent=2))
        print(f"PASS={res['pass']}")
        return 0 if res["pass"] else 1

    rep = run_c_oob_verification()
    out_path = Path(args.out) if args.out else Path(tempfile.gettempdir()) / "toolgraph_c_lab_report.json"
    out_path.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "verdict": rep["verdict"],
                "report_path": strip_host_path(str(out_path)),
                "replay_verified": rep.get("replay_verified", False),
                "isolation_boundary": rep.get("isolation_boundary"),
            },
            indent=2,
        )
    )
    return 0 if rep["verdict"] == "confirmed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
