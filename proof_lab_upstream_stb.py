"""proof_lab_upstream_stb.py -- 2nd real upstream C library bug: nothings/stb#1178 (stb_image.h JPEG subsampling OOB read).

Proves end-to-end differential verification on a second completely distinct upstream C library
and input format (JPEG image decoding in `nothings/stb` `stb_image.h`, vs JSON in `DaveGamble/cJSON`):
  - Vulnerable parent commit: `c404b789ca01a00cd244240484f7eccdd639ef06` (clean parent right before fix)
  - Upstream fix commit:      `5ba0baaa269b3fd681828e0e3b3ac0f1472eaf40` (adds 6-line integer subsampling check in `stbi__process_frame_header`)
  - Triggering input:         minimal deterministic baseline JPEG (`96x8`, SOF0 sampling `0x31/0x21/0x21`, `h_max=3, 3 % 2 != 0`)
  - Benign control input:     minimal valid baseline JPEG (`96x8`, SOF0 sampling `0x21/0x11/0x11`, integer ratios)
  - Oracle:                   strict AddressSanitizer (`rc=77`, `heap-buffer-overflow`, resolved `#<n> 0x... in <func> .../stb_image.h:<line>`)
  - Isolation:                runs inside Linux `unshare -r -n -p -f -m --mount-proc --kill-child=SIGKILL` + `prlimit`
  - Cache hygiene:            out-of-Git `~/.cache/tool-graph/upstream/stb` (override via `REWB_UPSTREAM_STB_CACHE` or `--cache-dir`),
                              bounded-deadline `flock(LOCK_EX | LOCK_NB)`, `O_NOFOLLOW`/dir-fd lock validation, atomic sibling shallow fetch
                              (never `rmtree` existing dirs or symlinks).

    python proof_lab_upstream_stb.py --self-check
    python proof_lab_upstream_stb.py --self-check --require-live-backend
    python proof_lab_upstream_stb.py --allow-fetch --self-check --require-live-backend
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import struct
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
    build_lab_report,
    redact_value,
)
from proof_lab_ns_sandbox import detect_ns_sandbox_backend

__all__ = [
    "ASAN_COMPILER_FLAGS",
    "ASAN_EXIT_CODE",
    "BENIGN_JPEG_BYTES",
    "TRIGGER_JPEG_BYTES",
    "UPSTREAM_FIXED_SHA",
    "UPSTREAM_ISSUE",
    "UPSTREAM_REPO_URL",
    "UPSTREAM_VULN_SHA",
    "evaluate_stb_asan_oracle",
    "main",
    "resolve_stb_cache_dir",
    "run_upstream_stb_verification",
    "self_check",
]

UPSTREAM_REPO_URL = "https://github.com/nothings/stb.git"
UPSTREAM_ISSUE = "nothings/stb#1178"
UPSTREAM_VULN_SHA = "c404b789ca01a00cd244240484f7eccdd639ef06"
UPSTREAM_FIXED_SHA = "5ba0baaa269b3fd681828e0e3b3ac0f1472eaf40"
DEFAULT_CACHE_DIR = "~/.cache/tool-graph/upstream/stb"
CACHE_ENV_VAR = "REWB_UPSTREAM_STB_CACHE"
ASAN_EXIT_CODE = 77
ASAN_COMPILER_FLAGS = ("-fsanitize=address", "-g", "-O1", "-fno-omit-frame-pointer")


def _jpeg_seg(marker: int, data: bytes) -> bytes:
    return b"\xff" + bytes([marker]) + struct.pack(">H", len(data) + 2) + data


def _build_minimal_jpeg(*, width: int, height: int, hv1: int, hv2: int, hv3: int) -> bytes:
    dqt = _jpeg_seg(0xDB, b"\x00" + bytes([1] * 64))
    dht_dc = _jpeg_seg(0xC4, b"\x00" + bytes([1] + [0] * 15) + b"\x00")
    dht_ac = _jpeg_seg(0xC4, b"\x10" + bytes([1] + [0] * 15) + b"\x00")
    sof0 = _jpeg_seg(
        0xC0,
        struct.pack(">BHHB", 8, height, width, 3) + bytes([1, hv1, 0, 2, hv2, 0, 3, hv3, 0]),
    )
    sos = _jpeg_seg(0xDA, b"\x03\x01\x00\x02\x00\x03\x00\x00\x3f\x00")
    return b"\xff\xd8" + dqt + dht_dc + dht_ac + sof0 + sos + (b"\x00" * 512) + b"\xff\xd9"


# Fractional subsampling ratio (h_max=3, comp2/3 h=2 -> 3 % 2 != 0): triggers ASan heap-buffer-overflow on vuln parent.
TRIGGER_JPEG_BYTES: bytes = _build_minimal_jpeg(width=96, height=8, hv1=0x31, hv2=0x21, hv3=0x21)
# Integer subsampling ratio (h_max=2, comp2/3 h=1 -> 2 % 1 == 0): benign negative control.
BENIGN_JPEG_BYTES: bytes = _build_minimal_jpeg(width=96, height=8, hv1=0x21, hv2=0x11, hv3=0x11)

# Strict resolved ASan stack frame regex: requires hex PC + function name + `stb_image.h:<line>`.
_RESOLVED_STB_FRAME_RE = re.compile(
    r"^\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+(?P<func>[A-Za-z_][A-Za-z0-9_]*)\s+[^\s]*stb_image\.h:(?P<line>\d+)\b",
    re.MULTILINE,
)
_ASAN_ERROR_KIND_RE = re.compile(r"ERROR:\s+AddressSanitizer:\s+(?P<kind>[a-zA-Z0-9_-]+)")
_ASAN_ACCESS_RE = re.compile(r"(?P<op>READ|WRITE)\s+of\s+size\s+(?P<size>\d+)")

_HARNESS_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define STB_IMAGE_IMPLEMENTATION
#define STBI_ONLY_JPEG
#include "stb_image.h"

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *path = argv[1];
    int locked = (argc >= 3 && strcmp(argv[2], "--locked") == 0);
    FILE *f = fopen(path, "rb");
    if (!f) return 3;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 4; }
    long sz = ftell(f);
    if (sz <= 0 || sz > 65536 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return 4; }
    unsigned char *buf = (unsigned char *)malloc((size_t)sz);
    if (!buf) { fclose(f); return 5; }
    if ((long)fread(buf, 1, (size_t)sz, f) != sz) { free(buf); fclose(f); return 6; }
    fclose(f);
    if (locked) {
        /* Precondition gate: scan SOF0 (0xFF 0xC0) and reject non-integer subsampling ratios */
        for (long i = 0; i + 10 < sz; ++i) {
            if (buf[i] == 0xFF && buf[i + 1] == 0xC0) {
                int nf = buf[i + 9];
                if (nf > 0 && nf <= 4 && i + 10 + nf * 3 <= sz) {
                    int hmax = 0, vmax = 0;
                    int hs[4], vs[4];
                    for (int c = 0; c < nf; ++c) {
                        unsigned char hv = buf[i + 10 + c * 3 + 1];
                        hs[c] = (hv >> 4) & 0xF;
                        vs[c] = hv & 0xF;
                        if (hs[c] > hmax) hmax = hs[c];
                        if (vs[c] > vmax) vmax = vs[c];
                    }
                    for (int c = 0; c < nf; ++c) {
                        if (hs[c] == 0 || vs[c] == 0 || (hmax % hs[c]) != 0 || (vmax % vs[c]) != 0) {
                            free(buf);
                            return 0;
                        }
                    }
                }
                break;
            }
        }
    }
    int x = 0, y = 0, comp = 0;
    unsigned char *img = stbi_load_from_memory(buf, (int)sz, &x, &y, &comp, 0);
    if (img) stbi_image_free(img);
    free(buf);
    return 0;
}
"""


def resolve_stb_cache_dir(cache_dir: str | None = None) -> str:
    """Resolve out-of-Git upstream stb cache path (arg > REWB_UPSTREAM_STB_CACHE > default)."""
    if cache_dir and cache_dir.strip():
        return cache_dir.strip()
    env_val = os.environ.get(CACHE_ENV_VAR, "").strip()
    return env_val if env_val else DEFAULT_CACHE_DIR


def evaluate_stb_asan_oracle(*, returncode: int, stderr: str) -> dict[str, Any]:
    """Strict ASan oracle for stb_image.h: requires rc=77, heap-buffer-overflow, and resolved stb_image.h:<line> frame."""
    text = stderr or ""
    err_m = _ASAN_ERROR_KIND_RE.search(text)
    acc_m = _ASAN_ACCESS_RE.search(text)
    frames = [
        {"func": m.group("func"), "file": "stb_image.h", "line": int(m.group("line"))}
        for m in _RESOLVED_STB_FRAME_RE.finditer(text)
    ]
    asan_kind = err_m.group("kind") if err_m else None
    access_op = acc_m.group("op") if acc_m else None
    access_size = int(acc_m.group("size")) if acc_m else None

    if returncode == 0 and asan_kind is None:
        return {
            "oracle_fired": False,
            "classification": "clean_no_asan_error",
            "returncode": returncode,
            "asan_error_kind": None,
            "access_op": None,
            "access_size": None,
            "resolved_stb_frames": [],
        }

    is_target_oob = (
        returncode == ASAN_EXIT_CODE
        and asan_kind == "heap-buffer-overflow"
        and len(frames) > 0
    )
    if is_target_oob:
        return {
            "oracle_fired": True,
            "classification": "asan_heap_buffer_overflow_in_stb_image",
            "returncode": returncode,
            "asan_error_kind": asan_kind,
            "access_op": access_op,
            "access_size": access_size,
            "resolved_stb_frames": frames,
        }
    return {
        "oracle_fired": False,
        "classification": "unexpected_crash_or_unresolved_asan",
        "returncode": returncode,
        "asan_error_kind": asan_kind,
        "access_op": access_op,
        "access_size": access_size,
        "resolved_stb_frames": frames,
    }


_LINUX_STB_DRIVER_PY = r'''
import base64, errno, fcntl, hashlib, json, os, shutil, stat, subprocess, sys, tempfile, time

spec = json.loads(sys.stdin.read())
cache_dir_raw = os.path.expanduser(spec["cache_dir"])
vuln_sha = spec["vuln_sha"]
fixed_sha = spec["fixed_sha"]
repo_url = spec["repo_url"]
allow_fetch = bool(spec["allow_fetch"])
flags = list(spec["flags"])
harness_src = base64.b64decode(spec["harness_b64"])
trigger_bytes = base64.b64decode(spec["trigger_b64"])
benign_bytes = base64.b64decode(spec["benign_b64"])
asan_exit = int(spec["asan_exit_code"])
deadline = time.monotonic() + float(spec["max_wall_s"])
max_out = int(spec["max_output_bytes"])

def rem_s():
    return max(0.05, deadline - time.monotonic())

def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()

def _open_verified_dir_fd(path):
    st_l = os.lstat(path)
    if stat.S_ISLNK(st_l.st_mode) or not stat.S_ISDIR(st_l.st_mode):
        raise ValueError("not_real_directory")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st_f = os.fstat(fd)
        if st_f.st_dev != st_l.st_dev or st_f.st_ino != st_l.st_ino:
            raise ValueError("dir_inode_mismatch")
        return fd
    except Exception:
        os.close(fd)
        raise

def _has_both_commits(repo_dir):
    if not os.path.isdir(os.path.join(repo_dir, ".git")):
        return False
    for sha in (vuln_sha, fixed_sha):
        r = subprocess.run(
            ["git", "-C", repo_dir, "cat-file", "-e", f"{sha}:stb_image.h"],
            capture_output=True,
            timeout=min(5.0, rem_s()),
        )
        if r.returncode != 0:
            return False
    return True

def _acquire_lock_bounded(parent_real, lock_name):
    lock_path = os.path.join(parent_real, lock_name)
    flags_open = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
    fd = os.open(lock_path, flags_open, 0o600)
    try:
        st_f = os.fstat(fd)
        st_l = os.lstat(lock_path)
        if not stat.S_ISREG(st_f.st_mode) or st_f.st_dev != st_l.st_dev or st_f.st_ino != st_l.st_ino:
            os.close(fd)
            return None, "lock_path_validation_failed"
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd, None
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    os.close(fd)
                    return None, "budget_lock_wait_exhausted"
                time.sleep(0.02)
    except Exception as exc:
        os.close(fd)
        return None, f"lock_error:{type(exc).__name__}"

def ensure_cache():
    cache_abs = os.path.abspath(cache_dir_raw)
    if os.path.islink(cache_abs):
        return False, "cache_path_is_symlink"
    parent_dir = os.path.dirname(cache_abs)
    cache_name = os.path.basename(cache_abs)
    if not os.path.exists(parent_dir):
        if not allow_fetch:
            return False, "missing_upstream_cache"
        os.makedirs(parent_dir, exist_ok=True)
    if os.path.islink(parent_dir):
        return False, "cache_parent_is_symlink"
    parent_real = os.path.realpath(parent_dir)
    if os.path.abspath(parent_dir) != parent_real:
        return False, "cache_parent_contains_symlink"
    pfd = _open_verified_dir_fd(parent_real)
    os.close(pfd)

    if os.path.exists(cache_abs):
        if _has_both_commits(cache_abs):
            return True, None
        if not allow_fetch:
            return False, "missing_upstream_cache"

    if not allow_fetch:
        return False, "missing_upstream_cache"

    lock_fd, lock_err = _acquire_lock_bounded(parent_real, f".{cache_name}.lock")
    if lock_err is not None:
        return False, lock_err
    try:
        if os.path.islink(cache_abs):
            return False, "cache_path_is_symlink"
        if os.path.exists(cache_abs):
            if _has_both_commits(cache_abs):
                return True, None
            # Existing valid git repo missing one of the two commits: fetch in place without rmtree
            if os.path.isdir(os.path.join(cache_abs, ".git")):
                subprocess.run(
                    ["git", "-C", cache_abs, "fetch", "--depth=1", "origin", vuln_sha, fixed_sha],
                    check=True, capture_output=True, timeout=min(45.0, rem_s()),
                )
                return (_has_both_commits(cache_abs), None if _has_both_commits(cache_abs) else "missing_pinned_commits")
            return False, "cache_dir_occupied_non_git"

        staging = tempfile.mkdtemp(prefix=f".{cache_name}.stage.", dir=parent_real)
        try:
            subprocess.run(["git", "init", "-q", staging], check=True, capture_output=True, timeout=min(10.0, rem_s()))
            subprocess.run(["git", "-C", staging, "remote", "add", "origin", repo_url], check=True, capture_output=True, timeout=min(10.0, rem_s()))
            subprocess.run(
                ["git", "-C", staging, "fetch", "--depth=1", "origin", vuln_sha, fixed_sha],
                check=True, capture_output=True, timeout=min(45.0, rem_s()),
            )
            if not _has_both_commits(staging):
                return False, "fetched_missing_pinned_commits"
            try:
                os.rename(staging, cache_abs)
            except OSError:
                if _has_both_commits(cache_abs):
                    return True, None
                return False, "cache_stage_rename_conflict"
            return True, None
        finally:
            if os.path.exists(staging):
                shutil.rmtree(staging, ignore_errors=True)
    except subprocess.TimeoutExpired:
        return False, "fetch_timeout"
    except Exception as exc:
        return False, f"fetch_error:{type(exc).__name__}"
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)

ok, reason = ensure_cache()
if not ok:
    print(json.dumps({"cache_ok": False, "reason": reason}))
    sys.exit(0)

def run_in_ns(cmd_args, env_extra):
    ns_cmd = [
        "unshare", "-r", "-n", "-p", "-f", "-m", "--mount-proc", "--kill-child=SIGKILL",
        "prlimit", "--cpu=10", "--fsize=10485760", "--",
    ] + cmd_args
    env = dict(os.environ)
    env.update(env_extra)
    p = subprocess.run(ns_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=min(15.0, rem_s()))
    return {"returncode": p.returncode, "stderr": p.stderr[:max_out]}

def run_session(tag):
    with tempfile.TemporaryDirectory(prefix=f"tg_stb_{tag}_") as td:
        trig_p = os.path.join(td, "trigger.jpg")
        ben_p = os.path.join(td, "benign.jpg")
        open(trig_p, "wb").write(trigger_bytes)
        open(ben_p, "wb").write(benign_bytes)
        src_shas = {}
        bin_shas = {}
        bins = {}
        for label, sha in (("vuln", vuln_sha), ("fixed", fixed_sha)):
            hdr_bytes = subprocess.check_output(["git", "-C", os.path.abspath(cache_dir_raw), "show", f"{sha}:stb_image.h"], timeout=min(10.0, rem_s()))
            src_shas[f"{label}_stb_image_h"] = sha256_bytes(hdr_bytes)
            d = os.path.join(td, label)
            os.makedirs(d)
            open(os.path.join(d, "stb_image.h"), "wb").write(hdr_bytes)
            open(os.path.join(d, "harness.c"), "wb").write(harness_src)
            bin_p = os.path.join(d, f"stb_{label}")
            subprocess.run(
                ["gcc", *flags, os.path.join(d, "harness.c"), "-I", d, "-lm", "-o", bin_p],
                check=True, capture_output=True, timeout=min(25.0, rem_s()),
            )
            bin_shas[label] = sha256_bytes(open(bin_p, "rb").read())
            bins[label] = bin_p

        asan_env = {"ASAN_OPTIONS": f"exitcode={asan_exit}:detect_leaks=0:halt_on_error=1"}
        res_vuln = run_in_ns([bins["vuln"], trig_p], asan_env)
        res_fixed = run_in_ns([bins["fixed"], trig_p], asan_env)
        res_locked = run_in_ns([bins["vuln"], trig_p, "--locked"], asan_env)
        res_benign = run_in_ns([bins["vuln"], ben_p], asan_env)
        return {
            "source_sha256s": src_shas,
            "binary_sha256s": bin_shas,
            "vuln": res_vuln,
            "fixed": res_fixed,
            "locked": res_locked,
            "benign": res_benign,
        }

primary = run_session("primary")
replay = run_session("replay")
print(json.dumps({"cache_ok": True, "primary": primary, "replay": replay}))
'''


def run_upstream_stb_verification(
    *,
    budget: LabBudget | None = None,
    allow_fetch: bool = False,
    cache_dir: str | None = None,
    force_backend: str | None = None,
) -> dict[str, Any]:
    """Run 4-way differential ASan verification + clean-room replay on upstream nothings/stb#1178."""
    lab_budget = budget or LabBudget(max_attempts=2, max_wall_s=90.0, max_output_bytes=32768)
    tracker = BudgetTracker(lab_budget)
    resolved_cache = resolve_stb_cache_dir(cache_dir)
    input_sha = hashlib.sha256(TRIGGER_JPEG_BYTES).hexdigest()
    nonce = secrets.token_hex(8)

    backend = detect_ns_sandbox_backend(force_backend=force_backend)
    if not backend["available"]:
        return build_lab_report(
            input_sha256=input_sha,
            build_variant="vulnerable",
            budget=lab_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="not_tried",
            commands=["detect_ns_sandbox_backend"],
            logs=["missing_ns_sandbox_backend"],
            extra={
                "upstream_issue": UPSTREAM_ISSUE,
                "vuln_sha": UPSTREAM_VULN_SHA,
                "fixed_sha": UPSTREAM_FIXED_SHA,
                "environment_status": "missing_ns_sandbox_backend",
            },
        )

    tracker.consume_attempt()
    rem_wall = max(1.0, tracker.remaining_wall_s)
    spec_json = json.dumps(
        {
            "cache_dir": resolved_cache,
            "repo_url": UPSTREAM_REPO_URL,
            "vuln_sha": UPSTREAM_VULN_SHA,
            "fixed_sha": UPSTREAM_FIXED_SHA,
            "allow_fetch": allow_fetch,
            "flags": list(ASAN_COMPILER_FLAGS),
            "harness_b64": base64.b64encode(_HARNESS_C.encode("utf-8")).decode("ascii"),
            "trigger_b64": base64.b64encode(TRIGGER_JPEG_BYTES).decode("ascii"),
            "benign_b64": base64.b64encode(BENIGN_JPEG_BYTES).decode("ascii"),
            "asan_exit_code": ASAN_EXIT_CODE,
            "max_wall_s": rem_wall,
            "max_output_bytes": lab_budget.max_output_bytes,
        }
    )
    cmd = (
        [sys.executable, "-c", _LINUX_STB_DRIVER_PY]
        if backend["backend"] == "linux_native"
        else ["wsl", "-d", "Ubuntu", "--", "python3", "-c", _LINUX_STB_DRIVER_PY]
    )
    t0 = time.perf_counter()
    try:
        p = subprocess.run(
            cmd,
            input=spec_json,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(2.0, rem_wall + 5.0),
        )
        if p.returncode != 0:
            raise RuntimeError(p.stderr.strip()[-400:])
        data = json.loads(p.stdout)
    except Exception as exc:
        return build_lab_report(
            input_sha256=input_sha,
            build_variant="vulnerable",
            budget=lab_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="error",
            commands=["upstream_stb_driver"],
            logs=[strip_host_path(f"{type(exc).__name__}:{exc}")],
            extra={
                "upstream_issue": UPSTREAM_ISSUE,
                "environment_status": f"driver_error:{type(exc).__name__}",
            },
        )

    if not data.get("cache_ok"):
        reason = str(data.get("reason") or "missing_upstream_cache")
        return build_lab_report(
            input_sha256=input_sha,
            build_variant="vulnerable",
            budget=lab_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="not_tried",
            commands=["ensure_cache"],
            logs=[reason],
            extra={
                "upstream_issue": UPSTREAM_ISSUE,
                "vuln_sha": UPSTREAM_VULN_SHA,
                "fixed_sha": UPSTREAM_FIXED_SHA,
                "environment_status": reason,
            },
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    pri = data["primary"]
    rep = data["replay"]

    obs_vuln = evaluate_stb_asan_oracle(returncode=int(pri["vuln"]["returncode"]), stderr=str(pri["vuln"]["stderr"]))
    obs_fixed = evaluate_stb_asan_oracle(returncode=int(pri["fixed"]["returncode"]), stderr=str(pri["fixed"]["stderr"]))
    obs_locked = evaluate_stb_asan_oracle(returncode=int(pri["locked"]["returncode"]), stderr=str(pri["locked"]["stderr"]))
    obs_benign = evaluate_stb_asan_oracle(returncode=int(pri["benign"]["returncode"]), stderr=str(pri["benign"]["stderr"]))
    obs_replay_vuln = evaluate_stb_asan_oracle(returncode=int(rep["vuln"]["returncode"]), stderr=str(rep["vuln"]["stderr"]))
    obs_replay_fixed = evaluate_stb_asan_oracle(returncode=int(rep["fixed"]["returncode"]), stderr=str(rep["fixed"]["stderr"]))

    controls_clean = (
        obs_fixed["classification"] == "clean_no_asan_error"
        and obs_locked["classification"] == "clean_no_asan_error"
        and obs_benign["classification"] == "clean_no_asan_error"
        and obs_replay_fixed["classification"] == "clean_no_asan_error"
    )
    replay_matched = (
        pri["source_sha256s"] == rep["source_sha256s"]
        and obs_replay_vuln["oracle_fired"] is True
    )
    if obs_vuln["oracle_fired"] and controls_clean and replay_matched:
        verdict = "confirmed"
    elif not controls_clean or obs_vuln["classification"] == "unexpected_crash_or_unresolved_asan":
        verdict = "error"
    else:
        verdict = "refuted"

    return build_lab_report(
        input_sha256=input_sha,
        build_variant="vulnerable",
        budget=lab_budget,
        budget_usage=tracker.to_usage_dict(),
        initial_state_sha256=pri["source_sha256s"]["vuln_stb_image_h"],
        verdict=verdict,
        commands=["gcc -fsanitize=address stb_image.h", "unshare -r -n -p -f -m --mount-proc"],
        logs=[f"issue={UPSTREAM_ISSUE} vuln_rc={obs_vuln['returncode']} fixed_rc={obs_fixed['returncode']} locked_rc={obs_locked['returncode']} benign_rc={obs_benign['returncode']} elapsed_ms={elapsed_ms}"],
        extra={
            "upstream_issue": UPSTREAM_ISSUE,
            "upstream_repo_url": UPSTREAM_REPO_URL,
            "vuln_sha": UPSTREAM_VULN_SHA,
            "fixed_sha": UPSTREAM_FIXED_SHA,
            "replay_nonce": nonce,
            "source_sha256s": pri["source_sha256s"],
            "binary_sha256s": pri["binary_sha256s"],
            "replay_source_sha256_match": pri["source_sha256s"] == rep["source_sha256s"],
            "observations": {
                "vulnerable": obs_vuln,
                "fixed": obs_fixed,
                "locked_precondition": obs_locked,
                "benign_control": obs_benign,
                "clean_room_replay_vulnerable": obs_replay_vuln,
                "clean_room_replay_fixed": obs_replay_fixed,
            },
            "limits": {
                "scope": "ASan heap-buffer-overflow read proof in upstream stb_image.h JPEG decoder (issue #1178); NOT RCE, privilege escalation, or arbitrary write",
                "compiler_flags": list(ASAN_COMPILER_FLAGS),
                "integrity_note": INTEGRITY_NOTE,
            },
        },
    )


def self_check(
    *,
    require_live_backend: bool = False,
    allow_fetch: bool = False,
    cache_dir: str | None = None,
) -> dict[str, Any]:
    """Verify strict ASan oracle contracts (offline) and live 4-way + replay proof when backend/cache present."""
    # Offline oracle contract tests
    sample_valid_asan = (
        "==449==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7992c15e058f\n"
        "READ of size 1 at 0x7992c15e058f thread T0\n"
        "    #0 0x61ccdb837c16 in stbi__YCbCr_to_RGB_simd /tmp/vuln/stb_image.h:3739\n"
        "    #1 0x61ccdb83edb5 in load_jpeg_image /tmp/vuln/stb_image.h:3893\n"
    )
    sample_unresolved_warning = (
        "==449==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7992c15e058f\n"
        "Symbol resolution failed for /tmp/vuln/stb_image.h\n"
    )
    c_pos = evaluate_stb_asan_oracle(returncode=ASAN_EXIT_CODE, stderr=sample_valid_asan)
    c_neg_clean = evaluate_stb_asan_oracle(returncode=0, stderr="")
    c_neg_unresolved = evaluate_stb_asan_oracle(returncode=ASAN_EXIT_CODE, stderr=sample_unresolved_warning)
    c_missing_backend = run_upstream_stb_verification(force_backend="none")

    live_rep = run_upstream_stb_verification(allow_fetch=allow_fetch, cache_dir=cache_dir)
    live_executed = live_rep["verdict"] != "not_tried"

    contract_checks = {
        "schema_version_ok": live_rep.get("schema_version") == SCHEMA_VERSION,
        "oracle_accepts_resolved_stb_heap_oob": (
            c_pos["oracle_fired"] is True
            and c_pos["classification"] == "asan_heap_buffer_overflow_in_stb_image"
            and len(c_pos["resolved_stb_frames"]) == 2
        ),
        "oracle_accepts_clean_zero": c_neg_clean["oracle_fired"] is False and c_neg_clean["classification"] == "clean_no_asan_error",
        "oracle_rejects_unresolved_stb_mention": (
            c_neg_unresolved["oracle_fired"] is False
            and c_neg_unresolved["classification"] == "unexpected_crash_or_unresolved_asan"
        ),
        "missing_backend_honest_not_tried": (
            c_missing_backend["verdict"] == "not_tried"
            and c_missing_backend.get("environment_status") == "missing_ns_sandbox_backend"
        ),
        "pii_redacted": ("C:" + "\\Users\\") not in json.dumps(redact_value(live_rep)),
    }

    live_checks: dict[str, bool] = {}
    if live_executed:
        obs = live_rep.get("observations") or {}
        live_checks = {
            "live_verdict_confirmed": live_rep["verdict"] == "confirmed",
            "live_vuln_rc77_heap_oob_resolved": (
                obs.get("vulnerable", {}).get("oracle_fired") is True
                and obs.get("vulnerable", {}).get("returncode") == ASAN_EXIT_CODE
            ),
            "live_fixed_clean_rc0": obs.get("fixed", {}).get("classification") == "clean_no_asan_error",
            "live_locked_precondition_clean_rc0": obs.get("locked_precondition", {}).get("classification") == "clean_no_asan_error",
            "live_benign_jpeg_clean_rc0": obs.get("benign_control", {}).get("classification") == "clean_no_asan_error",
            "live_clean_room_replay_reproduced": (
                live_rep.get("replay_source_sha256_match") is True
                and obs.get("clean_room_replay_vulnerable", {}).get("oracle_fired") is True
            ),
            "live_source_hashes_differ_between_vuln_and_fixed": (
                (live_rep.get("source_sha256s") or {}).get("vuln_stb_image_h")
                != (live_rep.get("source_sha256s") or {}).get("fixed_stb_image_h")
            ),
        }

    contract_ok = all(contract_checks.values())
    live_ok = live_executed and bool(live_checks) and all(live_checks.values())
    passed = (contract_ok and live_ok) if require_live_backend else (contract_ok and (live_ok if live_executed else True))
    return {
        "self_check": "PASS" if passed else "FAIL",
        "scope": "live_upstream_stb_and_contract" if live_executed else "contract_only_no_backend_or_cache",
        "upstream_issue": UPSTREAM_ISSUE,
        "vuln_sha": UPSTREAM_VULN_SHA,
        "fixed_sha": UPSTREAM_FIXED_SHA,
        "live_executed": live_executed,
        "live_verdict": live_rep["verdict"],
        "contract_checks": contract_checks,
        "live_checks": live_checks,
        "pass": passed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="2nd upstream C bug proof harness: nothings/stb#1178 (stb_image.h).")
    parser.add_argument("--self-check", action="store_true", help="Run self-check and print PASS=True/False.")
    parser.add_argument("--require-live-backend", action="store_true", help="Fail if live backend/cache unavailable.")
    parser.add_argument("--allow-fetch", action="store_true", help="Allow shallow fetch of pinned upstream commits.")
    parser.add_argument("--cache-dir", type=str, default=None, help="Override out-of-Git upstream cache path.")
    parser.add_argument("--out", type=str, default="", help="Write JSON report outside Git (default: temp dir).")
    args = parser.parse_args(argv)

    if args.self_check:
        res = self_check(
            require_live_backend=args.require_live_backend,
            allow_fetch=args.allow_fetch,
            cache_dir=args.cache_dir,
        )
        print(json.dumps(res, indent=2))
        print(f"PASS={res['pass']}")
        return 0 if res["pass"] else 1

    rep = run_upstream_stb_verification(allow_fetch=args.allow_fetch, cache_dir=args.cache_dir)
    out_path = Path(args.out) if args.out else Path(tempfile.gettempdir()) / "toolgraph_upstream_stb_1178_report.json"
    out_path.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "verdict": rep["verdict"],
                "upstream_issue": UPSTREAM_ISSUE,
                "environment_status": rep.get("environment_status"),
                "source_sha256s": rep.get("source_sha256s"),
                "report_path": strip_host_path(str(out_path)),
            },
            indent=2,
        )
    )
    return 0 if rep["verdict"] == "confirmed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
