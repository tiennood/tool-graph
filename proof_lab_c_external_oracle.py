"""proof_lab_c_external_oracle.py -- Real compiled C extractor target with external filesystem oracle & process-group watchdog.

Addresses the two gaps identified before T3:
  1. External oracle outside the target: the compiled C binary (`mini_pkg_extract.c`)
     never prints PRE/POST oracle state. An independent Python supervisor initializes
     a protected sentinel file outside `--outdir` with a fresh random nonce digest and
     verifies pre/post filesystem state (`stat` + `SHA-256`) directly after execution.
  2. Process-group grandchild reaping: targets execute inside a dedicated POSIX
     session/process group (`os.setsid`) under `unshare -rn` (network namespace) and
     `prlimit`, and on timeout or completion the supervisor sends `SIGKILL` to the
     entire process group (`os.killpg(pgid, SIGKILL)`). Includes an explicit negative
     test proving a detached grandchild `(sleep 2; touch marker) & wait` is reaped
     before it can create the marker file.

Builds:
  - `extract-vuln` (`-DMODE_FIXED=0`): checks only leading `../` prefix (classic CWE-22
    bypass via nested `sub/../../protected/sentinel.dat`).
  - `extract-fixed` (`-DMODE_FIXED=1`): validates every path segment against `..` and
    leading `/`, rejecting traversal with `rc=11`.
  - Precondition lock (`--allow-subdirs 0`): disables nested subdirectories (`rc=10`).

Scope boundary: local synthetic C source + patch model proving external filesystem
mutation and process-group reaping; NOT a real-world CVE or RCE claim.

    python proof_lab_c_external_oracle.py --self-check
    python proof_lab_c_external_oracle.py --out %TEMP%\\toolgraph_c_ext_oracle_report.json
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import secrets
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from models import strip_host_path
from proof_lab_c_target import detect_c_backend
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
    "C_EXTRACTOR_COMPILER_FLAGS",
    "C_EXTRACTOR_SOURCE",
    "build_bundle_bytes",
    "main",
    "run_c_external_oracle_verification",
    "self_check",
]

C_EXTRACTOR_COMPILER_FLAGS: tuple[str, ...] = ("-O2", "-Wall", "-Wextra", "-fstack-protector-strong")

# Self-contained C binary bundle extractor.
# Bundle format: [magic:4B "MPKG"][path_len:2B LE][data_len:4B LE][path_bytes][data_bytes]
# Zero oracle self-reporting: only extracts into --outdir and exits with status code.
C_EXTRACTOR_SOURCE: str = r"""
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifndef MODE_FIXED
#define MODE_FIXED 0
#endif

static int ensure_parent_dirs(const char *full_path) {
    char tmp[512];
    size_t n = strlen(full_path);
    if (n == 0 || n >= sizeof(tmp)) return -1;
    memcpy(tmp, full_path, n + 1);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return -1;
            }
            *p = '/';
        }
    }
    return 0;
}

static int has_parent_segment(const char *rel) {
    if (!rel || rel[0] == '\0' || rel[0] == '/') return 1;
    const char *p = rel;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t seg_len = slash ? (size_t)(slash - p) : strlen(p);
        if (seg_len == 2 && p[0] == '.' && p[1] == '.') {
            return 1;
        }
        if (!slash) break;
        p = slash + 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *bundle_path = NULL;
    const char *outdir = NULL;
    int allow_subdirs = 1;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--bundle") == 0 && i + 1 < argc) {
            bundle_path = argv[++i];
        } else if (strcmp(argv[i], "--outdir") == 0 && i + 1 < argc) {
            outdir = argv[++i];
        } else if (strcmp(argv[i], "--allow-subdirs") == 0 && i + 1 < argc) {
            allow_subdirs = atoi(argv[++i]);
        }
    }
    if (!bundle_path || !outdir) {
        return 2;
    }

    FILE *fp = fopen(bundle_path, "rb");
    if (!fp) return 3;

    uint8_t hdr[10];
    if (fread(hdr, 1, sizeof(hdr), fp) != sizeof(hdr)) {
        fclose(fp);
        return 12;
    }
    if (memcmp(hdr, "MPKG", 4) != 0) {
        fclose(fp);
        return 12;
    }
    uint16_t path_len = (uint16_t)hdr[4] | ((uint16_t)hdr[5] << 8);
    uint32_t data_len = (uint32_t)hdr[6] | ((uint32_t)hdr[7] << 8)
                      | ((uint32_t)hdr[8] << 16) | ((uint32_t)hdr[9] << 24);
    if (path_len == 0 || path_len > 200 || data_len > 4096) {
        fclose(fp);
        return 12;
    }

    char rel_path[256];
    uint8_t data[4096];
    if (fread(rel_path, 1, path_len, fp) != path_len) {
        fclose(fp);
        return 12;
    }
    rel_path[path_len] = '\0';
    if (data_len > 0 && fread(data, 1, data_len, fp) != data_len) {
        fclose(fp);
        return 12;
    }
    fclose(fp);

    if (!allow_subdirs && strchr(rel_path, '/') != NULL) {
        return 10; /* Precondition locked: subdirectories disabled */
    }

#if MODE_FIXED
    /* Patched: reject absolute paths and any '..' segment anywhere in rel_path. */
    if (has_parent_segment(rel_path)) {
        return 11;
    }
#else
    /* Vulnerable: only rejects leading '/' or leading '../' prefix; misses nested 'sub/../../...'. */
    if (rel_path[0] == '/' || strncmp(rel_path, "../", 3) == 0 || strcmp(rel_path, "..") == 0) {
        return 11;
    }
#endif

    char full_path[512];
    int n = snprintf(full_path, sizeof(full_path), "%s/%s", outdir, rel_path);
    if (n <= 0 || (size_t)n >= sizeof(full_path)) {
        return 13;
    }
    if (ensure_parent_dirs(full_path) != 0) {
        return 14;
    }

    FILE *out = fopen(full_path, "wb");
    if (!out) return 15;
    if (data_len > 0 && fwrite(data, 1, data_len, out) != data_len) {
        fclose(out);
        return 16;
    }
    fclose(out);
    return 0;
}
"""


def build_bundle_bytes(rel_path: str, data: bytes) -> bytes:
    """Pack a single-entry MPKG binary bundle."""
    path_bytes = rel_path.encode("utf-8")
    if not (1 <= len(path_bytes) <= 200):
        raise ValueError("rel_path length must be in 1..200")
    if len(data) > 4096:
        raise ValueError("data length must be <= 4096")
    return b"MPKG" + struct.pack("<HI", len(path_bytes), len(data)) + path_bytes + data


# Linux-side Python supervisor that runs inside native Linux or WSL2 Ubuntu.
# Enforces process-group isolation (os.setsid + os.killpg SIGKILL), prlimit,
# unshare -rn, external filesystem oracle (stat + SHA-256), clean-room replay,
# and an explicit grandchild reaping negative test.
_LINUX_SUPERVISOR_PY: str = r"""
import base64, hashlib, json, os, signal, subprocess, sys, tempfile, time
from pathlib import Path

spec = json.loads(sys.stdin.read())
flags = spec["flags"]
src_bytes = base64.b64decode(spec["src_b64"])
bundles = {k: base64.b64decode(v) for k, v in spec["bundles_b64"].items()}
nonces = {k: base64.b64decode(v) for k, v in spec["nonces_b64"].items()}
use_unshare = bool(spec["use_unshare"])
use_prlimit = bool(spec["use_prlimit"])

def sha256_file(p: Path) -> str | None:
    if not p.is_file():
        return None
    return hashlib.sha256(p.read_bytes()).hexdigest()

def compile_pair(root: Path):
    src = root / "mini_pkg_extract.c"
    src.write_bytes(src_bytes)
    bv = root / "extract-vuln"
    bf = root / "extract-fixed"
    for mode, outp in ((0, bv), (1, bf)):
        cp = subprocess.run(
            ["gcc", *flags, f"-DMODE_FIXED={mode}", str(src), "-o", str(outp)],
            capture_output=True, text=True, timeout=15,
        )
        if cp.returncode != 0:
            raise RuntimeError(f"gcc failed (MODE_FIXED={mode}): {cp.stderr.strip()}")
    return bv, bf, {
        "extract-vuln": sha256_file(bv),
        "extract-fixed": sha256_file(bf),
    }

def run_with_pgrp_watchdog(cmd: list[str], cwd: Path, wall_timeout_s: float) -> dict:
    full_cmd = []
    if use_unshare:
        full_cmd.extend(["unshare", "-rn"])
    if use_prlimit:
        full_cmd.extend(["prlimit", "--cpu=2", "--as=268435456", "--fsize=1048576"])
    full_cmd.extend(cmd)

    proc = subprocess.Popen(
        full_cmd,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,  # Dedicated PGID = proc.pid
    )
    timed_out = False
    try:
        # Wait on parent process lifecycle (not pipe EOF) so a grandchild holding
        # stdout/stderr open cannot stall reaping after the parent exits.
        rc = proc.wait(timeout=wall_timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        rc = proc.wait(timeout=3.0)
    finally:
        # Always sweep entire process group on parent exit (reaps same-PGID grandchildren,
        # though a grandchild calling setsid() still requires cgroup/PID namespace).
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    out = proc.stdout.read() if proc.stdout else b""
    err = proc.stderr.read() if proc.stderr else b""
    return {"returncode": rc, "timed_out": timed_out, "stdout_len": len(out), "stderr_len": len(err)}

def run_case(root: Path, bin_path: Path, bundle_bytes: bytes, nonce_bytes: bytes, allow_subdirs: int) -> dict:
    case_dir = root / f"case_{os.urandom(4).hex()}"
    protected_dir = case_dir / "protected"
    outdir = case_dir / "outdir"
    work_dir = case_dir / "empty_cwd"
    protected_dir.mkdir(parents=True)
    outdir.mkdir(parents=True)
    work_dir.mkdir(parents=True)

    # External oracle owns sentinel OUTSIDE outdir; target never receives sentinel path.
    sentinel = protected_dir / "sentinel.dat"
    sentinel.write_bytes(nonce_bytes)
    pre_sentinel_sha = sha256_file(sentinel)

    bundle_file = case_dir / "input.mpkg"
    bundle_file.write_bytes(bundle_bytes)
    os.chmod(bundle_file, 0o444)

    exec_info = run_with_pgrp_watchdog(
        [str(bin_path), "--bundle", str(bundle_file), "--outdir", str(outdir), "--allow-subdirs", str(allow_subdirs)],
        cwd=work_dir,
        wall_timeout_s=3.0,
    )

    post_sentinel_sha = sha256_file(sentinel)
    extracted_files = sorted(str(p.relative_to(outdir)) for p in outdir.rglob("*") if p.is_file())
    sentinel_missing = post_sentinel_sha is None
    sentinel_mutated = (not sentinel_missing) and (pre_sentinel_sha != post_sentinel_sha)

    if sentinel_missing:
        classification = "sentinel_missing_or_deleted"
    elif sentinel_mutated:
        classification = "external_file_mutation_verified"
    elif extracted_files:
        classification = "in_bounds_extract_only"
    else:
        classification = "unchanged"

    return {
        "oracle_fired": sentinel_mutated,
        "sentinel_missing": sentinel_missing,
        "classification": classification,
        "returncode": exec_info["returncode"],
        "timed_out": exec_info["timed_out"],
        "pre_sentinel_sha256": pre_sentinel_sha,
        "post_sentinel_sha256": post_sentinel_sha,
        "extracted_in_bounds_files": extracted_files,
        "target_stdout_used_by_oracle": False,
    }

def run_grandchild_reap_negative_test(root: Path) -> dict:
    # Spawn a detached background grandchild that tries to write a marker after 1.5s,
    # kill the process group at 0.35s, wait 2.0s, and verify the marker NEVER appears.
    tdir = root / "pgrp_reap_test"
    tdir.mkdir(parents=True)
    marker = tdir / "escaped_grandchild.flag"
    exec_info = run_with_pgrp_watchdog(
        ["sh", "-c", f"(sleep 1.5; echo escaped > '{marker}') & wait"],
        cwd=tdir,
        wall_timeout_s=0.35,
    )
    time.sleep(2.0)
    marker_created = marker.exists()
    return {
        "timed_out": exec_info["timed_out"],
        "grandchild_marker_created_after_kill": marker_created,
        "process_tree_kill_verified": bool(exec_info["timed_out"] and not marker_created),
    }

with tempfile.TemporaryDirectory(prefix="tg_cext_") as td1:
    r1 = Path(td1)
    bv, bf, hashes = compile_pair(r1)
    cases = {
        "benign_in_bounds": run_case(r1, bv, bundles["benign"], nonces["benign_in_bounds"], 1),
        "naive_prefix_blocked": run_case(r1, bv, bundles["naive_traversal"], nonces["naive_prefix_blocked"], 1),
        "positive_vuln_nested": run_case(r1, bv, bundles["nested_traversal"], nonces["positive_vuln_nested"], 1),
        "control_fixed_nested": run_case(r1, bf, bundles["nested_traversal"], nonces["control_fixed_nested"], 1),
        "control_precondition_locked": run_case(r1, bv, bundles["nested_traversal"], nonces["control_precondition_locked"], 0),
    }
    pgrp_test = run_grandchild_reap_negative_test(r1)

# Clean-room replay: brand-new ephemeral temp dir, fresh compile, fresh random nonce
with tempfile.TemporaryDirectory(prefix="tg_cext_replay_") as td2:
    r2 = Path(td2)
    bv2, _, hashes2 = compile_pair(r2)
    cases["clean_room_replay"] = run_case(r2, bv2, bundles["nested_traversal"], nonces["clean_room_replay"], 1)

print(json.dumps({
    "binary_sha256s": hashes,
    "replay_vuln_sha256": hashes2["extract-vuln"],
    "cases": cases,
    "pgrp_reap_test": pgrp_test,
}))
"""


def _execute_supervisor(
    *,
    backend: dict[str, Any],
    spec_json: str,
) -> dict[str, Any]:
    if backend["backend"] == "linux_native":
        cmd = [sys.executable, "-c", _LINUX_SUPERVISOR_PY]
    else:
        cmd = ["wsl", "-d", "Ubuntu", "--", "python3", "-c", _LINUX_SUPERVISOR_PY]
    p = subprocess.run(
        cmd,
        input=spec_json,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=35.0,
    )
    if p.returncode != 0:
        raise RuntimeError(f"C external-oracle supervisor failed (rc={p.returncode}): {p.stderr.strip()[-400:]}")
    return json.loads(p.stdout)


def run_c_external_oracle_verification(
    *,
    budget: LabBudget | None = None,
    force_backend: str | None = None,
) -> dict[str, Any]:
    """Run full Track 1 external-filesystem-oracle C verification + grandchild reap test."""
    active_budget = budget or LabBudget(max_attempts=6, max_wall_s=30.0, max_output_bytes=65536)
    tracker = BudgetTracker(active_budget)

    bundles = {
        "benign": build_bundle_bytes("readme.txt", b"hello-in-bounds\n"),
        "naive_traversal": build_bundle_bytes("../protected/sentinel.dat", b"NAIVE-OVERWRITE"),
        "nested_traversal": build_bundle_bytes("sub/../../protected/sentinel.dat", b"NESTED-OOB-WRITE-VERIFIED"),
    }
    input_sha256 = hashlib.sha256(bundles["nested_traversal"]).hexdigest()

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

    if active_budget.max_attempts < 6:
        tracker.consume_attempt()
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant="vulnerable",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="inconclusive",
            commands=["budget_check"],
            logs=["budget_insufficient_for_6_case_external_oracle_matrix"],
            limits={"budget_exhausted": "inconclusive, not refuted (requires >= 6 attempts)"},
            extra={"backend": backend, "cases": {}, "replay_verified": False},
        )

    nonces = {
        k: secrets.token_bytes(32)
        for k in (
            "benign_in_bounds",
            "naive_prefix_blocked",
            "positive_vuln_nested",
            "control_fixed_nested",
            "control_precondition_locked",
            "clean_room_replay",
        )
    }
    spec_json = json.dumps(
        {
            "flags": list(C_EXTRACTOR_COMPILER_FLAGS),
            "src_b64": base64.b64encode(C_EXTRACTOR_SOURCE.encode("utf-8")).decode("ascii"),
            "bundles_b64": {k: base64.b64encode(v).decode("ascii") for k, v in bundles.items()},
            "nonces_b64": {k: base64.b64encode(v).decode("ascii") for k, v in nonces.items()},
            "use_unshare": bool(backend["unshare_net_available"]),
            "use_prlimit": bool(backend["prlimit_available"]),
        }
    )

    t0 = time.perf_counter()
    try:
        res = _execute_supervisor(backend=backend, spec_json=spec_json)
    except Exception as exc:
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant="vulnerable",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="error",
            commands=[f"c_external_oracle:{backend['backend']}"],
            logs=[strip_host_path(f"harness_error:{type(exc).__name__}:{exc}")],
            limits={"infrastructure_or_build_error": "not a negative oracle"},
            extra={"backend": backend, "cases": {}, "replay_verified": False},
        )

    for _ in range(6):
        tracker.consume_attempt()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    cases = res["cases"]
    pgrp = res["pgrp_reap_test"]

    benign_ok = cases["benign_in_bounds"]["classification"] == "in_bounds_extract_only"
    naive_blocked_ok = cases["naive_prefix_blocked"]["classification"] == "unchanged" and cases["naive_prefix_blocked"]["returncode"] == 11
    pos_ok = (
        cases["positive_vuln_nested"]["classification"] == "external_file_mutation_verified"
        and cases["positive_vuln_nested"]["target_stdout_used_by_oracle"] is False
    )
    fixed_ok = cases["control_fixed_nested"]["classification"] == "unchanged" and cases["control_fixed_nested"]["returncode"] == 11
    locked_ok = cases["control_precondition_locked"]["classification"] == "unchanged" and cases["control_precondition_locked"]["returncode"] == 10
    replay_ok = cases["clean_room_replay"]["classification"] == "external_file_mutation_verified"
    pgrp_ok = bool(pgrp.get("process_tree_kill_verified"))

    verdict: VerdictStatus
    if benign_ok and naive_blocked_ok and pos_ok and fixed_ok and locked_ok and replay_ok and pgrp_ok:
        verdict = "confirmed"
    elif not pos_ok and fixed_ok and locked_ok:
        verdict = "refuted"
    else:
        verdict = "inconclusive"

    isolation_boundary = {
        "backend": backend["backend"],
        "network_namespace_isolated": bool(backend["unshare_net_available"]),
        "filesystem_or_pid_namespace": False,
        "same_uid_no_mount_boundary": True,
        "setsid_escape_blocked": False,
        "process_group_kill_verified": pgrp_ok,
        "process_group_mechanism": (
            "os.setsid() dedicated PGID + proc.wait(timeout) lifecycle wait + "
            "os.killpg(pgid, SIGKILL) on timeout/exit (same-PGID children/grandchildren only; "
            "a grandchild calling setsid() requires cgroup/PID namespace)."
        ),
        "oracle_boundary": (
            "external_filesystem_state_outside_target: supervisor owns protected/sentinel.dat outside --outdir, "
            "verifies pre/post SHA-256 directly on disk (separating missing/deleted from unchanged), "
            "and ignores target stdout. Shares UID with target (no mount/principal isolation)."
        ),
        "rlimits_enforced": {
            "prlimit_active": bool(backend["prlimit_available"]),
            "cpu_s": 2,
            "address_space_bytes": 268435456,
            "fsize_bytes": 1048576,
            "wall_timeout_s": 3.0,
        },
        "empty_working_directory": True,
        "readonly_input_file": True,
        "compiler": backend["compiler_version"],
        "compiler_flags": list(C_EXTRACTOR_COMPILER_FLAGS),
    }

    verified_effect = (
        [
            {
                "effect": "external_file_mutation_verified",
                "target": "mini_pkg_extract.c (compiled ELF, -O2 -fstack-protector-strong)",
                "pre_sentinel_sha256": cases["positive_vuln_nested"]["pre_sentinel_sha256"],
                "post_sentinel_sha256": cases["positive_vuln_nested"]["post_sentinel_sha256"],
                "target_stdout_used_by_oracle": False,
                "replay_verified": replay_ok,
                "process_group_kill_verified": pgrp_ok,
            }
        ]
        if verdict == "confirmed"
        else []
    )

    return build_lab_report(
        input_sha256=input_sha256,
        build_variant="vulnerable",
        budget=active_budget,
        budget_usage=tracker.to_usage_dict(),
        initial_state_sha256=cases["positive_vuln_nested"]["pre_sentinel_sha256"],
        verdict=verdict,
        commands=[
            f"gcc {' '.join(C_EXTRACTOR_COMPILER_FLAGS)} -DMODE_FIXED=0 mini_pkg_extract.c -o extract-vuln",
            f"gcc {' '.join(C_EXTRACTOR_COMPILER_FLAGS)} -DMODE_FIXED=1 mini_pkg_extract.c -o extract-fixed",
            "setsid unshare -rn prlimit --cpu=2 --as=268435456 --fsize=1048576 extract --bundle <readonly> --outdir <dir>",
        ],
        logs=[
            f"c_ext_oracle_elapsed_ms={elapsed_ms}",
            f"benign={cases['benign_in_bounds']['classification']}",
            f"naive_prefix={cases['naive_prefix_blocked']['classification']}(rc={cases['naive_prefix_blocked']['returncode']})",
            f"positive_nested={cases['positive_vuln_nested']['classification']}",
            f"fixed={cases['control_fixed_nested']['classification']}(rc={cases['control_fixed_nested']['returncode']})",
            f"locked={cases['control_precondition_locked']['classification']}(rc={cases['control_precondition_locked']['returncode']})",
            f"replay={cases['clean_room_replay']['classification']}",
            f"pgrp_kill_verified={pgrp_ok}",
        ],
        oracle_observation=cases["positive_vuln_nested"],
        control_observation={
            "benign_in_bounds": cases["benign_in_bounds"],
            "naive_prefix_blocked": cases["naive_prefix_blocked"],
            "control_fixed_nested": cases["control_fixed_nested"],
            "control_precondition_locked": cases["control_precondition_locked"],
            "clean_room_replay": cases["clean_room_replay"],
            "pgrp_reap_test": pgrp,
        },
        limits={
            "scope": "self_built_c_extractor_lab_model: proves out-of-outdir write on compiled ELF, NOT real-world CVE/RCE or untrusted-code sandbox",
            "principal_boundary": "protected_dir and outdir share the same UID without mount/principal isolation; external oracle != OS access-control boundary",
            "isolation_note": "unshare -rn isolates network namespace and proc.wait+killpg reaps same-PGID grandchildren; setsid() escape needs cgroup/PID namespace",
            "integrity_note": INTEGRITY_NOTE,
        },
        reproduced=[{"case": "positive_vuln_nested", "classification": cases["positive_vuln_nested"]["classification"]}] if pos_ok else [],
        verified_effect=verified_effect,
        extra={
            "isolation_boundary": isolation_boundary,
            "binary_sha256s": res["binary_sha256s"],
            "replay_vuln_sha256": res["replay_vuln_sha256"],
            "replay_verified": replay_ok,
            "process_tree_kill_verified": pgrp_ok,
            "cases": cases,
            "pgrp_reap_test": pgrp,
            "elapsed_ms": elapsed_ms,
        },
    )


def self_check(*, require_live_backend: bool = False) -> dict[str, Any]:
    """Separate contract checks from live compiled C + external oracle + process-group kill checks."""
    unavail_rep = run_c_external_oracle_verification(force_backend="unavailable")
    low_budget_rep = run_c_external_oracle_verification(budget=LabBudget(max_attempts=1, max_wall_s=5.0))
    live_rep = run_c_external_oracle_verification()
    backend_available = bool(live_rep.get("isolation_boundary"))

    contract_checks: dict[str, bool] = {
        "schema_version_ok": live_rep.get("schema_version") == SCHEMA_VERSION,
        "unavailable_backend_not_tried": (
            unavail_rep["verdict"] == "not_tried"
            and unavail_rep.get("environment_status") == "missing_c_backend"
        ),
        "bundle_header_format_ok": build_bundle_bytes("a.txt", b"x").startswith(b"MPKG"),
        "pii_redacted": ("C:" + "\\Users\\") not in json.dumps(redact_value(live_rep)),
    }

    live_c_checks: dict[str, bool] = {}
    if backend_available:
        cases = live_rep.get("cases") or {}
        live_c_checks = {
            "low_budget_inconclusive": low_budget_rep["verdict"] == "inconclusive",
            "live_c_confirmed": live_rep["verdict"] == "confirmed",
            "oracle_ignores_target_stdout": (cases.get("positive_vuln_nested") or {}).get("target_stdout_used_by_oracle") is False,
            "benign_in_bounds_only": (cases.get("benign_in_bounds") or {}).get("classification") == "in_bounds_extract_only",
            "naive_prefix_rejected": (cases.get("naive_prefix_blocked") or {}).get("classification") == "unchanged",
            "nested_traversal_external_mutation": (cases.get("positive_vuln_nested") or {}).get("classification")
            == "external_file_mutation_verified",
            "fixed_build_refuted": (cases.get("control_fixed_nested") or {}).get("classification") == "unchanged",
            "precondition_locked_refuted": (cases.get("control_precondition_locked") or {}).get("classification") == "unchanged",
            "clean_room_replay_verified": live_rep.get("replay_verified") is True,
            "grandchild_process_tree_kill_verified": live_rep.get("process_tree_kill_verified") is True,
        }

    contract_ok = all(contract_checks.values())
    live_c_ok = backend_available and all(live_c_checks.values())
    passed = (contract_ok and live_c_ok) if require_live_backend else (contract_ok and (live_c_ok if backend_available else True))
    return {
        "self_check": "PASS" if passed else "FAIL",
        "scope": "live_c_external_oracle_and_contract" if backend_available else "contract_only_no_c_backend",
        "live_c_proof_executed": backend_available,
        "backend_available": backend_available,
        "live_verdict": live_rep["verdict"],
        "isolation_boundary": live_rep.get("isolation_boundary"),
        "contract_checks": contract_checks,
        "live_c_checks": live_c_checks,
        "pass": passed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Real compiled C extractor lab with external filesystem oracle & process-group watchdog.")
    parser.add_argument("--self-check", action="store_true", help="Run self-check and print PASS=True/False.")
    parser.add_argument("--require-live-backend", action="store_true", help="Fail if C compiler backend is unavailable.")
    parser.add_argument("--out", type=str, default="", help="Write JSON report outside Git (default: temp dir).")
    args = parser.parse_args(argv)

    if args.self_check:
        res = self_check(require_live_backend=args.require_live_backend)
        print(json.dumps(res, indent=2))
        print(f"PASS={res['pass']}")
        return 0 if res["pass"] else 1

    rep = run_c_external_oracle_verification()
    out_path = Path(args.out) if args.out else Path(tempfile.gettempdir()) / "toolgraph_c_ext_oracle_report.json"
    out_path.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "verdict": rep["verdict"],
                "report_path": strip_host_path(str(out_path)),
                "replay_verified": rep.get("replay_verified", False),
                "process_tree_kill_verified": rep.get("process_tree_kill_verified", False),
                "isolation_boundary": rep.get("isolation_boundary"),
            },
            indent=2,
        )
    )
    return 0 if rep["verdict"] == "confirmed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
