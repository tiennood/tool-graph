"""proof_lab_upstream_cjson.py -- Real upstream C parser PoC verification (DaveGamble/cJSON #800).

Compiles unmodified upstream `DaveGamble/cJSON` (`cJSON.c` + `cJSON.h`) at two
pinned commits:
  - Vulnerable: `826cd6f842ae7e46ee38bbc097f9a34f2947388d` (pre-patch #800)
  - Fixed:      `3ef4e4e730e5efd381be612df41e1ff3f5bb3c32` (5-line upstream fix)

Runs a minimal C harness calling `cJSON_ParseWithLength()` on an exact-sized
heap buffer inside unprivileged Linux namespaces:
  - `unshare -r -n -p -f -m --mount-proc --kill-child=SIGKILL`
  - Read-only self-bind-mounted input directory (no secrets anywhere on disk)
  - `prlimit --cpu=2 --fsize=1048576` + wall-clock timeout

External oracle (ASan runtime, zero target self-reporting):
  - Compiled with `-fsanitize=address -g -O1 -fno-omit-frame-pointer`
  - `ASAN_OPTIONS=halt_on_error=1:abort_on_error=0:exitcode=77:detect_leaks=0:symbolize=1`
  - Confirms ONLY when `returncode == 77` AND ASan stderr reports
    `ERROR: AddressSanitizer: heap-buffer-overflow` inside `parse_object` / `cJSON.c`.
  - Explicitly bounded scope: proves an upstream ASan heap-buffer-overflow read
    in `cJSON_ParseWithLength`, NOT RCE or privilege escalation.

Offline-first discipline:
  - Reads upstream source from an out-of-Git cache (`/tmp/tg_upstream_cache/cJSON`
    by default, or `REWB_UPSTREAM_CJSON_CACHE`).
  - Never accesses the network unless `--allow-fetch` is explicitly passed.
  - When C/namespace backend or cache is missing, returns `not_tried` honestly
    (exit `2` from CLI `main()`), never simulates a proof.

    python proof_lab_upstream_cjson.py --allow-fetch --self-check --require-live-backend
    python proof_lab_upstream_cjson.py --self-check
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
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
from proof_lab_ns_sandbox import detect_ns_sandbox_backend

__all__ = [
    "ASAN_EXIT_CODE",
    "UPSTREAM_FIXED_SHA",
    "UPSTREAM_ISSUE",
    "UPSTREAM_REPO_URL",
    "UPSTREAM_REPRODUCER_TEST_SHA",
    "UPSTREAM_VULN_SHA",
    "evaluate_asan_oracle",
    "main",
    "resolve_cache_dir",
    "run_upstream_cjson_verification",
    "self_check",
]

UPSTREAM_REPO_URL: str = "https://github.com/DaveGamble/cJSON.git"
UPSTREAM_ISSUE: str = "DaveGamble/cJSON#800"
UPSTREAM_VULN_SHA: str = "98f9eb0412067a852ec107c68e49180fe4e472dc"
UPSTREAM_REPRODUCER_TEST_SHA: str = "826cd6f842ae7e46ee38bbc097f9a34f2947388d"
UPSTREAM_FIXED_SHA: str = "3ef4e4e730e5efd381be612df41e1ff3f5bb3c32"
ASAN_EXIT_CODE: int = 77
ASAN_COMPILER_FLAGS: tuple[str, ...] = ("-fsanitize=address", "-g", "-O1", "-fno-omit-frame-pointer")
DEFAULT_CACHE_DIR: str = "~/.cache/tool-graph/upstream/cJSON"


def resolve_cache_dir(cache_dir: str | None = None) -> str:
    """Resolve out-of-Git upstream cache path honoring `REWB_UPSTREAM_CJSON_CACHE`."""
    raw = (cache_dir if cache_dir is not None else os.environ.get("REWB_UPSTREAM_CJSON_CACHE", "")).strip()
    target = raw or DEFAULT_CACHE_DIR
    norm = target.rstrip("/") or "/"
    forbidden = {"/", ".", "..", "~", "/tmp", "/var", "/etc", "/usr", "/home", "/root"}
    if norm in forbidden or norm.startswith("..") or ".." in Path(norm).parts:
        raise ValueError(f"refusing unsafe cache_dir: {target!r}")
    return norm

# Minimal C harness calling unmodified upstream cJSON_ParseWithLength().
# --null-terminate 0: allocates exact `malloc(len)` heap buffer (precondition met).
# --null-terminate 1: allocates `malloc(len + 1)` with trailing NUL (precondition locked).
_HARNESS_C: str = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cJSON.h"

int main(int argc, char **argv) {
    const char *input_path = NULL;
    int null_terminate = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--input") == 0 && i + 1 < argc) {
            input_path = argv[++i];
        } else if (strcmp(argv[i], "--null-terminate") == 0 && i + 1 < argc) {
            null_terminate = atoi(argv[++i]);
        }
    }
    if (!input_path) return 2;

    FILE *fp = fopen(input_path, "rb");
    if (!fp) return 3;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return 4;
    }
    long sz = ftell(fp);
    if (sz < 0 || sz > 65536) {
        fclose(fp);
        return 4;
    }
    rewind(fp);

    size_t len = (size_t)sz;
    size_t alloc_len = null_terminate ? (len + 1) : (len > 0 ? len : 1);
    char *buf = (char *)malloc(alloc_len);
    if (!buf) {
        fclose(fp);
        return 5;
    }
    if (len > 0 && fread(buf, 1, len, fp) != len) {
        free(buf);
        fclose(fp);
        return 6;
    }
    fclose(fp);
    if (null_terminate) {
        buf[len] = '\0';
    }

    cJSON *parsed = cJSON_ParseWithLength(buf, len);
    if (parsed) {
        cJSON_Delete(parsed);
    }
    free(buf);
    return 0;
}
"""

_ASAN_ERROR_RE = re.compile(r"ERROR:\s+AddressSanitizer:\s+([a-zA-Z0-9_-]+)")
_ASAN_RESOLVED_FRAME_RE = re.compile(
    r"^\s*#\d+\s+(?:0x[0-9a-fA-F]+\s+)?in\s+(?P<func>[a-zA-Z_][a-zA-Z0-9_]*)\s+(?P<loc>\S+:\d+)(?::\d+)?(?:\s+\([^)]*\))?\s*$",
    re.MULTILINE,
)
_CJSON_TARGET_FUNCS: frozenset[str] = frozenset(
    {"parse_object", "buffer_skip_whitespace", "parse_value", "cJSON_ParseWithLengthOpts", "cJSON_ParseWithLength"}
)


def evaluate_asan_oracle(*, returncode: int, stderr: str) -> dict[str, Any]:
    """External ASan oracle parsing ONLY fully resolved `func file:line` stack frames."""
    text = stderr or ""
    m_err = _ASAN_ERROR_RE.search(text)
    error_kind = m_err.group(1) if m_err else None
    resolved_frames = [
        (m.group("func"), m.group("loc"))
        for m in _ASAN_RESOLVED_FRAME_RE.finditer(text)
    ][:8]
    frames = [f"{fn}@{Path(loc).name}" for fn, loc in resolved_frames]
    in_cjson = any(
        fn in _CJSON_TARGET_FUNCS and Path(loc.split(":", 1)[0]).name == "cJSON.c"
        for fn, loc in resolved_frames
    )

    if returncode == ASAN_EXIT_CODE and error_kind == "heap-buffer-overflow" and in_cjson:
        return {
            "oracle_fired": True,
            "classification": "asan_heap_buffer_overflow_verified",
            "asan_error_kind": error_kind,
            "stack_frames": frames,
            "returncode": returncode,
        }
    if returncode == 0 and error_kind is None:
        return {
            "oracle_fired": False,
            "classification": "clean_exit_no_asan_error",
            "asan_error_kind": None,
            "stack_frames": [],
            "returncode": returncode,
        }
    return {
        "oracle_fired": False,
        "classification": "unexpected_crash_or_exit",
        "asan_error_kind": error_kind,
        "stack_frames": frames,
        "returncode": returncode,
    }


_LINUX_UPSTREAM_DRIVER_PY: str = r"""
import base64, fcntl, hashlib, json, os, shutil, stat, subprocess, sys, tempfile, time
from pathlib import Path

spec = json.loads(sys.stdin.read())
cache_dir = Path(spec["cache_dir"]).expanduser()
repo_url = spec["repo_url"]
vuln_sha = spec["vuln_sha"]
fixed_sha = spec["fixed_sha"]
allow_fetch = bool(spec["allow_fetch"])
flags = spec["flags"]
harness_src = base64.b64decode(spec["harness_b64"])
inputs = {k: base64.b64decode(v) for k, v in spec["inputs_b64"].items()}
asan_exit = int(spec["asan_exit_code"])
deadline = time.monotonic() + float(spec.get("max_wall_s", 60.0))

def git_has_commit(repo: Path, sha: str) -> bool:
    if not (repo / ".git").exists():
        return False
    p = subprocess.run(["git", "-C", str(repo), "cat-file", "-e", f"{sha}^{{commit}}"], capture_output=True)
    return p.returncode == 0

def git_pinned_commit(fd, sha):
    # Change to the inherited fd before executing the short-lived Git child.
    # Timeout kills and reaps the child; no network or pathname fallback.
    keep = os.dup(fd)
    os.set_inheritable(keep, True)
    try:
        proc = subprocess.Popen(
            ["git", "--no-optional-locks", "cat-file", "-e", sha + "^{commit}"],
            preexec_fn=lambda: os.fchdir(keep), pass_fds=(keep,),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            return proc.wait(timeout=max(0.05, deadline - time.monotonic())) == 0
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            return False
    finally:
        os.close(keep)


def ensure_cache() -> dict:
    base = cache_dir.parent
    if not is_resolved_dir(base):
        return {"ok": False, "reason": "refused_unresolved_cache_parent"}
    parent = os.path.realpath(base)
    if not allow_fetch:
        if pinned_cache(cache_dir.name, parent):
            return {"ok": True, "fetched": False}
        return {"ok": False, "reason": "missing_upstream_cache"}
    lock_fd, error = acquire_lock(base / f".{cache_dir.name}.lock", parent, deadline)
    if lock_fd is None:
        return {"ok": False, "reason": error}
    try:
        if not is_resolved_dir(base) or os.path.realpath(base) != parent:
            return {"ok": False, "reason": "refused_cache_parent_changed"}
        if parent != os.path.realpath(cache_dir.parent):
            return {"ok": False, "reason": "refused_symlink_cache_dir"}
        if pinned_cache(cache_dir.name, parent):
            return {"ok": True, "fetched": False}
        if os.path.lexists(parent + "/" + cache_dir.name):
            return {"ok": False, "reason": "refused_existing_incomplete_cache_dir"}
        staging = Path(tempfile.mkdtemp(prefix=".tg_clone_", dir=parent))
        try:
            shutil.rmtree(staging)
            rem = max(1.0, deadline - time.monotonic())
            p = subprocess.run(
                ["git", "clone", "--filter=blob:none", "--no-checkout", repo_url, str(staging)],
                capture_output=True, text=True, timeout=rem,
            )
            if p.returncode != 0:
                shutil.rmtree(staging, ignore_errors=True)
                return {"ok": False, "reason": f"git_clone_failed:{p.stderr.strip()[:200]}"}
            if not (git_has_commit(staging, vuln_sha) and git_has_commit(staging, fixed_sha)):
                shutil.rmtree(staging, ignore_errors=True)
                return {"ok": False, "reason": "pinned_commits_not_found_after_clone"}
            try:
                os.rename(staging, parent + "/" + cache_dir.name)
            except OSError:
                shutil.rmtree(staging, ignore_errors=True)
                if parent == os.path.realpath(cache_dir.parent) and pinned_cache(cache_dir.name, parent):
                    return {"ok": True, "fetched": False}
                return {"ok": False, "reason": "refused_existing_incomplete_cache_dir"}
        except Exception as exc:
            shutil.rmtree(staging, ignore_errors=True)
            return {"ok": False, "reason": f"cache_stage_failed:{type(exc).__name__}"}
    finally:
        os.close(lock_fd)
    return {"ok": True, "fetched": True}

def is_resolved_dir(path):
    try:
        info = os.lstat(path)
        return not stat.S_ISLNK(info.st_mode) and stat.S_ISDIR(info.st_mode) and os.path.realpath(path) == os.fspath(path)
    except OSError:
        return False

def pin_dir_fd(path):
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        fds = os.fstat(fd)
        lst = os.lstat(path)
        if not stat.S_ISDIR(fds.st_mode) or (fds.st_dev, fds.st_ino) != (lst.st_dev, lst.st_ino):
            raise OSError(errno.EINVAL, "directory changed during validation")
        return fd
    except BaseException:
        os.close(fd)
        raise

def acquire_lock(lock_path, parent, deadline):
    try:
        if os.path.realpath(parent) != os.fspath(parent):
            return None, "refused_unresolved_cache_parent"
        parent_fd = pin_dir_fd(parent)
    except OSError:
        return None, "refused_unresolved_cache_parent"
    fd = None
    try:
        name = lock_path.name
        flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(name, flags, 0o600, dir_fd=parent_fd)
        info = os.fstat(fd)
        link_stat = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (link_stat.st_dev, link_stat.st_ino):
            os.close(fd)
            fd = None
            return None, "refused_lock_identity_change"
        while True:
            try:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None, "budget_lock_wait_exhausted"
                time.sleep(min(0.025, remaining))
        current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
            return None, "refused_lock_identity_change"
        return fd, None
    except OSError as exc:
        if fd is not None:
            os.close(fd)
        return None, f"refused_lock_path:{type(exc).__name__}"
    finally:
        os.close(parent_fd)

def pinned_cache(name, parent):
    # This revalidates the same name in the already-pinned directory.
    # It does not accept an arbitrary cache chosen via a second directory lookup.
    try:
        p_fd = pin_dir_fd(parent)
    except OSError:
        return False
    try:
        try:
            d_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=p_fd)
        except OSError:
            return False
        try:
            return git_pinned_commit(d_fd, vuln_sha) and git_pinned_commit(d_fd, fixed_sha) and is_resolved_dir(parent)
        finally:
            os.close(d_fd)
    finally:
        os.close(p_fd)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def build_at_commit(root: Path, sha: str, label: str) -> tuple[Path, str, str]:
    bdir = root / f"build_{label}"
    bdir.mkdir(parents=True)
    cjson_c = subprocess.run(["git", "-C", str(cache_dir), "show", f"{sha}:cJSON.c"], capture_output=True, check=True).stdout
    cjson_h = subprocess.run(["git", "-C", str(cache_dir), "show", f"{sha}:cJSON.h"], capture_output=True, check=True).stdout
    (bdir / "cJSON.c").write_bytes(cjson_c)
    (bdir / "cJSON.h").write_bytes(cjson_h)
    (bdir / "harness.c").write_bytes(harness_src)
    out_bin = bdir / f"cjson_{label}"
    cp = subprocess.run(
        ["gcc", *flags, "-I", str(bdir), str(bdir / "cJSON.c"), str(bdir / "harness.c"), "-o", str(out_bin)],
        capture_output=True, text=True, timeout=25,
    )
    if cp.returncode != 0:
        raise RuntimeError(f"gcc failed for {label} ({sha[:7]}): {cp.stderr.strip()[:300]}")
    return out_bin, sha256_bytes(out_bin.read_bytes()), sha256_bytes(cjson_c)

def run_isolated(root: Path, bin_path: Path, data: bytes, null_term: int) -> dict:
    # Stage input in a dedicated directory, self-bind RO inside mount namespace,
    # run in net+pid+mount namespace with --kill-child=SIGKILL. No secrets on disk.
    rdir = root / f"run_{os.urandom(4).hex()}"
    in_dir = rdir / "input_dir"
    work_dir = rdir / "empty_cwd"
    in_dir.mkdir(parents=True)
    work_dir.mkdir(parents=True)
    in_file = in_dir / "payload.json"
    in_file.write_bytes(data)
    os.chmod(in_file, 0o444)

    env = dict(os.environ)
    env["ASAN_OPTIONS"] = f"halt_on_error=1:abort_on_error=0:exitcode={asan_exit}:detect_leaks=0:symbolize=1"

    sh_cmd = (
        f"mount --bind '{in_dir}' '{in_dir}' && "
        f"mount -o remount,ro,bind '{in_dir}' && "
        f"exec prlimit --cpu=2 --fsize=1048576 '{bin_path}' --input '{in_file}' --null-terminate {null_term}"
    )
    cmd = [
        "unshare", "-r", "-n", "-p", "-f", "-m", "--mount-proc", "--kill-child=SIGKILL",
        "sh", "-c", sh_cmd,
    ]
    p = subprocess.Popen(cmd, cwd=str(work_dir), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    timed_out = False
    try:
        rc = p.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        timed_out = True
        p.kill()
        rc = p.wait(timeout=3.0)
    stderr_txt = p.stderr.read().decode("utf-8", errors="replace") if p.stderr else ""
    return {"returncode": rc, "timed_out": timed_out, "stderr": stderr_txt[:2500]}

cache_state = ensure_cache()
if not cache_state["ok"]:
    print(json.dumps({"cache_ok": False, "reason": cache_state["reason"]}))
    sys.exit(0)

gcc_ver = subprocess.run(["gcc", "--version"], capture_output=True, text=True).stdout.splitlines()[0].strip()

with tempfile.TemporaryDirectory(prefix="tg_cjson_") as td1:
    r1 = Path(td1)
    b_vuln, bin_vuln_sha, src_vuln_sha = build_at_commit(r1, vuln_sha, "vuln")
    b_fixed, bin_fixed_sha, src_fixed_sha = build_at_commit(r1, fixed_sha, "fixed")
    runs = {
        "benign_json": run_isolated(r1, b_vuln, inputs["benign"], 0),
        "positive_vuln": run_isolated(r1, b_vuln, inputs["poc"], 0),
        "control_fixed": run_isolated(r1, b_fixed, inputs["poc"], 0),
        "control_precondition_locked": run_isolated(r1, b_vuln, inputs["poc"], 1),
    }

# Clean-room replay from brand-new ephemeral temp dir + fresh compile from pinned commit
with tempfile.TemporaryDirectory(prefix="tg_cjson_replay_") as td2:
    r2 = Path(td2)
    b_vuln2, bin_vuln2_sha, _ = build_at_commit(r2, vuln_sha, "vuln")
    runs["clean_room_replay"] = run_isolated(r2, b_vuln2, inputs["poc"], 0)

print(json.dumps({
    "cache_ok": True,
    "fetched": cache_state["fetched"],
    "compiler": gcc_ver,
    "source_sha256s": {"vuln_cJSON_c": src_vuln_sha, "fixed_cJSON_c": src_fixed_sha},
    "binary_sha256s": {"cjson_vuln": bin_vuln_sha, "cjson_fixed": bin_fixed_sha, "replay_vuln": bin_vuln2_sha},
    "runs": runs,
}))
"""


def run_upstream_cjson_verification(
    *,
    budget: LabBudget | None = None,
    allow_fetch: bool = False,
    cache_dir: str | None = None,
    force_backend: str | None = None,
) -> dict[str, Any]:
    """Run real upstream DaveGamble/cJSON#800 pre/post-patch + locked + replay verification."""
    active_budget = budget or LabBudget(max_attempts=5, max_wall_s=45.0, max_output_bytes=65536)
    tracker = BudgetTracker(active_budget)
    resolved_cache = resolve_cache_dir(cache_dir)

    inputs = {
        "benign": b'{"ok":true}',
        "poc": b'{"1":1,',
    }
    input_sha256 = hashlib.sha256(inputs["poc"]).hexdigest()

    backend = detect_ns_sandbox_backend(force_backend=force_backend)
    if not backend["available"]:
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant="vulnerable",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="not_tried",
            commands=["detect_ns_sandbox_backend"],
            logs=["missing_ns_sandbox_backend"],
            limits={"environment_status": "missing_ns_sandbox_backend", "no_proof_simulated": True},
            extra={"backend": backend, "environment_status": "missing_ns_sandbox_backend", "replay_verified": False},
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
            logs=["budget_insufficient_for_5_case_upstream_matrix"],
            limits={"budget_exhausted": "inconclusive, not refuted (requires >= 5 attempts)"},
            extra={"backend": backend, "replay_verified": False},
        )

    spec_json = json.dumps(
        {
            "cache_dir": resolved_cache,
            "repo_url": UPSTREAM_REPO_URL,
            "vuln_sha": UPSTREAM_VULN_SHA,
            "fixed_sha": UPSTREAM_FIXED_SHA,
            "allow_fetch": allow_fetch,
            "flags": list(ASAN_COMPILER_FLAGS),
            "harness_b64": base64.b64encode(_HARNESS_C.encode("utf-8")).decode("ascii"),
            "inputs_b64": {k: base64.b64encode(v).decode("ascii") for k, v in inputs.items()},
            "asan_exit_code": ASAN_EXIT_CODE,
            "max_wall_s": 55.0,
        }
    )

    cmd = (
        [sys.executable, "-c", _LINUX_UPSTREAM_DRIVER_PY]
        if backend["backend"] == "linux_native"
        else ["wsl", "-d", "Ubuntu", "--", "python3", "-c", _LINUX_UPSTREAM_DRIVER_PY]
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
            timeout=60.0,
        )
        if p.returncode != 0:
            raise RuntimeError(f"driver failed (rc={p.returncode}): {p.stderr.strip()[-300:]}")
        data = json.loads(p.stdout)
    except Exception as exc:
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant="vulnerable",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="error",
            commands=[f"upstream_driver:{backend['backend']}"],
            logs=[strip_host_path(f"harness_error:{type(exc).__name__}:{exc}")],
            limits={"infrastructure_or_build_error": "not a negative oracle"},
            extra={"backend": backend, "replay_verified": False},
        )

    if not data.get("cache_ok"):
        reason = str(data.get("reason") or "missing_upstream_cache")
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant="vulnerable",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="not_tried",
            commands=["ensure_upstream_cache"],
            logs=[reason],
            limits={"environment_status": reason, "hint": "pass --allow-fetch once to populate out-of-Git cache"},
            extra={"backend": backend, "environment_status": reason, "replay_verified": False},
        )

    for _ in range(5):
        tracker.consume_attempt()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    cases: dict[str, dict[str, Any]] = {}
    for name, raw in (data.get("runs") or {}).items():
        obs = evaluate_asan_oracle(returncode=int(raw["returncode"]), stderr=str(raw.get("stderr") or ""))
        obs["timed_out"] = bool(raw.get("timed_out"))
        cases[name] = obs

    benign_ok = cases["benign_json"]["classification"] == "clean_exit_no_asan_error"
    pos_ok = cases["positive_vuln"]["classification"] == "asan_heap_buffer_overflow_verified"
    fixed_ok = cases["control_fixed"]["classification"] == "clean_exit_no_asan_error"
    locked_ok = cases["control_precondition_locked"]["classification"] == "clean_exit_no_asan_error"
    replay_ok = cases["clean_room_replay"]["classification"] == "asan_heap_buffer_overflow_verified"

    verdict: VerdictStatus
    if benign_ok and pos_ok and fixed_ok and locked_ok and replay_ok:
        verdict = "confirmed"
    elif not pos_ok and fixed_ok and locked_ok:
        verdict = "refuted"
    else:
        verdict = "inconclusive"

    return build_lab_report(
        input_sha256=input_sha256,
        build_variant="vulnerable",
        budget=active_budget,
        budget_usage=tracker.to_usage_dict(),
        initial_state_sha256=data["source_sha256s"]["vuln_cJSON_c"],
        verdict=verdict,
        commands=[
            f"git show {UPSTREAM_VULN_SHA[:12]}:cJSON.c -> gcc {' '.join(ASAN_COMPILER_FLAGS)}",
            f"git show {UPSTREAM_FIXED_SHA[:12]}:cJSON.c -> gcc {' '.join(ASAN_COMPILER_FLAGS)}",
            "unshare -r -n -p -f -m --mount-proc --kill-child=SIGKILL prlimit --cpu=2 --fsize=1048576 cjson --input <ro_bind>",
        ],
        logs=[
            f"upstream={UPSTREAM_ISSUE}",
            f"elapsed_ms={elapsed_ms}",
            f"benign={cases['benign_json']['classification']}",
            f"positive_vuln={cases['positive_vuln']['classification']}(rc={cases['positive_vuln']['returncode']})",
            f"control_fixed={cases['control_fixed']['classification']}(rc={cases['control_fixed']['returncode']})",
            f"control_locked={cases['control_precondition_locked']['classification']}(rc={cases['control_precondition_locked']['returncode']})",
            f"replay={cases['clean_room_replay']['classification']}(rc={cases['clean_room_replay']['returncode']})",
        ],
        oracle_observation=cases["positive_vuln"],
        control_observation={
            "benign_json": cases["benign_json"],
            "control_fixed": cases["control_fixed"],
            "control_precondition_locked": cases["control_precondition_locked"],
            "clean_room_replay": cases["clean_room_replay"],
        },
        limits={
            "scope": (
                f"real_upstream_c_parser_poc ({UPSTREAM_ISSUE}): proves ASan heap-buffer-overflow read in "
                "cJSON_ParseWithLength on pre-patch commit vs clean exit on post-patch commit; NOT RCE or privilege escalation"
            ),
            "secrets_on_target_path": "none (zero secrets staged on disk; oracle inspects external ASan runtime exit/stderr only)",
            "isolation_note": "unshare -r -n -p -f -m --mount-proc --kill-child=SIGKILL + RO self-bind input dir; no seccomp/pivot_root",
            "integrity_note": INTEGRITY_NOTE,
        },
        reproduced=[{"case": "positive_vuln", "issue": UPSTREAM_ISSUE}] if pos_ok else [],
        verified_effect=(
            [
                {
                    "effect": "asan_heap_buffer_overflow_verified",
                    "upstream_issue": UPSTREAM_ISSUE,
                    "vuln_commit": UPSTREAM_VULN_SHA,
                    "fixed_commit": UPSTREAM_FIXED_SHA,
                    "stack_frames": cases["positive_vuln"]["stack_frames"],
                    "replay_verified": replay_ok,
                }
            ]
            if verdict == "confirmed"
            else []
        ),
        extra={
            "upstream": {
                "repo": UPSTREAM_REPO_URL,
                "issue": UPSTREAM_ISSUE,
                "vuln_sha": UPSTREAM_VULN_SHA,
                "reproducer_test_sha": UPSTREAM_REPRODUCER_TEST_SHA,
                "fixed_sha": UPSTREAM_FIXED_SHA,
                "fetched_this_run": bool(data.get("fetched")),
            },
            "compiler": data.get("compiler"),
            "compiler_flags": list(ASAN_COMPILER_FLAGS),
            "source_sha256s": data["source_sha256s"],
            "binary_sha256s": data["binary_sha256s"],
            "replay_verified": replay_ok,
            "cases": cases,
            "elapsed_ms": elapsed_ms,
        },
    )


def self_check(
    *,
    require_live_backend: bool = False,
    allow_fetch: bool = False,
    cache_dir: str | None = None,
) -> dict[str, Any]:
    """Separate offline oracle/contract checks from live upstream cJSON compilation & proof."""
    resolved_cache = resolve_cache_dir(cache_dir)
    unavail = run_upstream_cjson_verification(
        allow_fetch=allow_fetch,
        cache_dir=resolved_cache,
        force_backend="unavailable",
    )
    missing_cache = run_upstream_cjson_verification(
        allow_fetch=False,
        cache_dir="/tmp/tg_nonexistent_cache_probe_never_created",
    )
    asan_pos = evaluate_asan_oracle(
        returncode=ASAN_EXIT_CODE,
        stderr="==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1234\n    #0 0x401234 in parse_object cJSON.c:1665\n",
    )
    asan_clean = evaluate_asan_oracle(returncode=0, stderr="")
    asan_other = evaluate_asan_oracle(returncode=139, stderr="Segmentation fault")
    asan_non_frame = evaluate_asan_oracle(
        returncode=ASAN_EXIT_CODE,
        stderr="==1==ERROR: AddressSanitizer: heap-buffer-overflow\n#0 0x401234 in unknown (Symbol resolution failed; cJSON.c)\n",
    )

    live = run_upstream_cjson_verification(allow_fetch=allow_fetch, cache_dir=resolved_cache)
    live_executed = live["verdict"] not in ("not_tried",)

    contract_checks = {
        "schema_version_ok": live.get("schema_version") == SCHEMA_VERSION,
        "unavailable_backend_not_tried": (
            unavail["verdict"] == "not_tried"
            and unavail.get("environment_status") == "missing_ns_sandbox_backend"
        ),
        "missing_cache_without_fetch_not_tried": (
            missing_cache["verdict"] == "not_tried"
            and missing_cache.get("environment_status") in ("missing_upstream_cache", "missing_ns_sandbox_backend")
        ),
        "asan_oracle_detects_heap_oob": asan_pos["oracle_fired"] is True and asan_pos["classification"] == "asan_heap_buffer_overflow_verified",
        "asan_oracle_clean_exit_negative": asan_clean["oracle_fired"] is False and asan_clean["classification"] == "clean_exit_no_asan_error",
        "asan_oracle_raw_segfault_not_promoted": asan_other["oracle_fired"] is False and asan_other["classification"] == "unexpected_crash_or_exit",
        "asan_oracle_non_frame_cjson_mention_rejected": (
            asan_non_frame["oracle_fired"] is False and asan_non_frame["classification"] == "unexpected_crash_or_exit"
        ),
        "pii_redacted": ("C:" + "\\Users\\") not in json.dumps(redact_value(live)),
    }

    live_checks: dict[str, bool] = {}
    if live_executed:
        cases = live.get("cases") or {}
        low_b = run_upstream_cjson_verification(
            budget=LabBudget(max_attempts=1, max_wall_s=10.0),
            allow_fetch=False,
            cache_dir=resolved_cache,
        )
        live_checks = {
            "low_budget_inconclusive": low_b["verdict"] == "inconclusive",
            "live_upstream_confirmed": live["verdict"] == "confirmed",
            "benign_json_clean": (cases.get("benign_json") or {}).get("classification") == "clean_exit_no_asan_error",
            "vuln_commit_heap_oob_verified": (cases.get("positive_vuln") or {}).get("classification") == "asan_heap_buffer_overflow_verified",
            "fixed_commit_clean": (cases.get("control_fixed") or {}).get("classification") == "clean_exit_no_asan_error",
            "precondition_locked_clean": (cases.get("control_precondition_locked") or {}).get("classification") == "clean_exit_no_asan_error",
            "clean_room_replay_verified": live.get("replay_verified") is True,
        }

    contract_ok = all(contract_checks.values())
    live_ok = live_executed and bool(live_checks) and all(live_checks.values())
    passed = (contract_ok and live_ok) if require_live_backend else (contract_ok and (live_ok if live_executed else True))
    return {
        "self_check": "PASS" if passed else "FAIL",
        "scope": "live_upstream_cjson_poc_and_contract" if live_executed else "contract_only_no_backend_or_cache",
        "live_upstream_proof_executed": live_executed,
        "live_verdict": live["verdict"],
        "environment_status": live.get("environment_status"),
        "upstream": live.get("upstream"),
        "source_sha256s": live.get("source_sha256s"),
        "binary_sha256s": live.get("binary_sha256s"),
        "contract_checks": contract_checks,
        "live_checks": live_checks,
        "pass": passed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Real upstream C parser PoC verification (DaveGamble/cJSON#800).")
    parser.add_argument("--self-check", action="store_true", help="Run self-check and print PASS=True/False.")
    parser.add_argument("--require-live-backend", action="store_true", help="Fail if backend or upstream cache is unavailable.")
    parser.add_argument("--allow-fetch", action="store_true", help="Allow cloning pinned upstream repo into out-of-Git cache if absent.")
    parser.add_argument("--cache-dir", type=str, default=None, help="Override out-of-Git upstream cache path (or set REWB_UPSTREAM_CJSON_CACHE).")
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

    rep = run_upstream_cjson_verification(allow_fetch=args.allow_fetch, cache_dir=args.cache_dir)
    out_path = Path(args.out) if args.out else Path(tempfile.gettempdir()) / "toolgraph_upstream_cjson_report.json"
    out_path.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "verdict": rep["verdict"],
                "upstream": rep.get("upstream"),
                "replay_verified": rep.get("replay_verified", False),
                "report_path": strip_host_path(str(out_path)),
            },
            indent=2,
        )
    )
    return 0 if rep["verdict"] == "confirmed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
