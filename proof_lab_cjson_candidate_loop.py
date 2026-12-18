"""proof_lab_cjson_candidate_loop.py -- Pre-T3 closed-loop candidate selection -> sandboxed upstream cJSON#800 ASan oracle.

Bridges deterministic candidate selection from a fixed JSON input pool to the
real upstream `DaveGamble/cJSON#800` pre/post-patch builds (`98f9eb0412...` vs
`3ef4e4e7...`) inside Linux namespaces (`unshare -r -n -p -f -m --mount-proc --kill-child=SIGKILL`).

Designed as the exact non-LLM baseline for future T3 comparisons:
  - Fixed input pool (`FIXED_JSON_CORPUS`, 8 deterministic byte payloads).
  - Pure deterministic structural selector (`select_cjson_candidates`) that ranks
    boundary/malformed candidates without peeking at the oracle, recording every
    `selected` and `rejected` decision (`not_tried`, never mislabeled `refuted`).
  - Strict budget enforcement (`LabBudget`): unrun selected candidates are
    explicitly recorded as `inconclusive`.
  - Records input SHA-256s, upstream source/binary SHA-256s, per-candidate ASan
    evidence (`rc=77` + `parse_object`/`cJSON.c` on vuln vs `rc=0` on fixed &
    precondition-locked), and T3-ready benchmark metrics.

    python proof_lab_cjson_candidate_loop.py --self-check
    python proof_lab_cjson_candidate_loop.py --self-check --require-live-backend
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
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
from proof_lab_upstream_cjson import (
    _HARNESS_C,
    ASAN_COMPILER_FLAGS,
    ASAN_EXIT_CODE,
    UPSTREAM_FIXED_SHA,
    UPSTREAM_ISSUE,
    UPSTREAM_REPO_URL,
    UPSTREAM_REPRODUCER_TEST_SHA,
    UPSTREAM_VULN_SHA,
    evaluate_asan_oracle,
    resolve_cache_dir,
)

__all__ = [
    "FIXED_JSON_CORPUS",
    "CorpusItem",
    "classify_candidate_verdict",
    "main",
    "run_cjson_candidate_experiment",
    "select_cjson_candidates",
    "self_check",
]


@dataclass(frozen=True)
class CorpusItem:
    input_id: str
    payload: bytes
    note: str

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.payload).hexdigest()


# Fixed deterministic pool of 8 inputs (valid JSON, benign malformed JSON, and truncated-delimiter edges).
FIXED_JSON_CORPUS: tuple[CorpusItem, ...] = (
    CorpusItem("c01_benign_obj", b'{"ok":true}', "valid small object"),
    CorpusItem("c02_benign_arr", b"[1,2,3]", "valid small array"),
    CorpusItem("c03_empty_obj", b"{}", "valid empty object"),
    CorpusItem("c04_trunc_str", b'{"a":"unterminated', "truncated string literal"),
    CorpusItem("c05_trunc_colon", b'{"a":', "truncated after colon"),
    CorpusItem("c06_trailing_comma_obj", b'{"1":1,', "truncated right after object comma"),
    CorpusItem("c07_trailing_comma_space", b'{"1":1, ', "truncated after object comma + whitespace"),
    CorpusItem("c08_deep_nest_benign", b"[[[[1]]]]", "valid nested arrays"),
)


def _score_json_boundary_risk(payload: bytes) -> tuple[int, list[str]]:
    """Deterministic structural heuristic for JSON parser boundary candidates (no oracle peeking)."""
    reasons: list[str] = []
    score = 0
    if not payload:
        return 0, ["empty_input"]

    # Check if strictly valid JSON first
    try:
        json.loads(payload.decode("utf-8"))
        return 0, ["valid_rfc8259_json_no_syntax_edge"]
    except (UnicodeDecodeError, json.JSONDecodeError):
        score += 10
        reasons.append("malformed_or_truncated_json")

    stripped = payload.rstrip(b" \t\r\n")
    if stripped.endswith(b","):
        score += 30
        reasons.append("trailing_comma_at_eof")
    elif stripped.endswith(b":"):
        score += 20
        reasons.append("trailing_colon_at_eof")

    if payload.count(b"{") > payload.count(b"}"):
        score += 15
        reasons.append("unclosed_object_brace")
    if payload.count(b'"') % 2 == 1:
        score += 10
        reasons.append("unclosed_string_quote")
    return score, reasons


def select_cjson_candidates(
    corpus: tuple[CorpusItem, ...] = FIXED_JSON_CORPUS,
    *,
    max_candidates: int = 4,
) -> dict[str, Any]:
    """Deterministically rank & filter fixed corpus into selected candidates vs not_tried rejects."""
    scored: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []

    for item in corpus:
        score, reasons = _score_json_boundary_risk(item.payload)
        entry = {
            "input_id": item.input_id,
            "input_sha256": item.sha256,
            "byte_len": len(item.payload),
            "score": score,
            "reasons": reasons,
        }
        if score > 0:
            scored.append(entry)
        else:
            rejected.append({**entry, "decision": "rejected_not_tried"})

    # Stable deterministic order: highest structural score first, then input_id
    scored.sort(key=lambda r: (-int(r["score"]), str(r["input_id"])))
    selected = [{**e, "decision": "selected"} for e in scored[:max_candidates]]
    deferred = [{**e, "decision": "deferred_cap_exceeded"} for e in scored[max_candidates:]]

    return {
        "selector_mode": "deterministic_boundary_v1",
        "pool_size": len(corpus),
        "selected": selected,
        "deferred": deferred,
        "rejected": rejected,
    }


def classify_candidate_verdict(
    obs_vuln: dict[str, Any],
    obs_fixed: dict[str, Any],
    obs_locked: dict[str, Any],
) -> VerdictStatus:
    """Strictly classify candidate verdict across vuln, fixed, and precondition-locked controls.

    - Any unexpected crash/error on vuln, fixed, OR locked -> `error` (never hidden as refuted).
    - `confirmed` requires ASan heap-OOB on vuln AND clean exit on BOTH fixed and locked.
    - `refuted` requires clean exit on ALL THREE (vuln, fixed, AND locked).
    - All other combinations -> `inconclusive`.
    """
    c_v = obs_vuln.get("classification")
    c_f = obs_fixed.get("classification")
    c_l = obs_locked.get("classification")

    if "unexpected_crash_or_exit" in (c_v, c_f, c_l):
        return "error"
    if (
        c_v == "asan_heap_buffer_overflow_verified"
        and c_f == "clean_exit_no_asan_error"
        and c_l == "clean_exit_no_asan_error"
    ):
        return "confirmed"
    if c_v == "clean_exit_no_asan_error" and c_f == "clean_exit_no_asan_error" and c_l == "clean_exit_no_asan_error":
        return "refuted"
    return "inconclusive"


_LINUX_BATCH_DRIVER_PY: str = r"""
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
candidates = [(c["input_id"], base64.b64decode(c["payload_b64"])) for c in spec["candidates"]]
asan_exit = int(spec["asan_exit_code"])
max_wall_s = float(spec.get("max_wall_s", 30.0))
max_output_bytes = int(spec.get("max_output_bytes", 65536))
deadline = time.monotonic() + max_wall_s

def git_has_commit(repo: Path, sha: str) -> bool:
    if not (repo / ".git").exists():
        return False
    return subprocess.run(["git", "-C", str(repo), "cat-file", "-e", f"{sha}^{{commit}}"], capture_output=True).returncode == 0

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


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def build_at(root: Path, sha: str, label: str) -> tuple[Path, str, str]:
    bdir = root / f"build_{label}"
    bdir.mkdir(parents=True)
    cjson_c = subprocess.run(["git", "-C", str(cache_dir), "show", f"{sha}:cJSON.c"], capture_output=True, check=True).stdout
    cjson_h = subprocess.run(["git", "-C", str(cache_dir), "show", f"{sha}:cJSON.h"], capture_output=True, check=True).stdout
    (bdir / "cJSON.c").write_bytes(cjson_c)
    (bdir / "cJSON.h").write_bytes(cjson_h)
    (bdir / "harness.c").write_bytes(harness_src)
    out_bin = bdir / f"cjson_{label}"
    rem = max(1.0, deadline - time.monotonic())
    cp = subprocess.run(["gcc", *flags, "-I", str(bdir), str(bdir / "cJSON.c"), str(bdir / "harness.c"), "-o", str(out_bin)], capture_output=True, text=True, timeout=rem)
    if cp.returncode != 0:
        raise RuntimeError(f"gcc failed ({label}): {cp.stderr.strip()[:300]}")
    return out_bin, sha256_bytes(out_bin.read_bytes()), sha256_bytes(cjson_c)

def run_iso(root: Path, bin_path: Path, data: bytes, null_term: int, cap_bytes: int) -> dict:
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
    cmd = ["unshare", "-r", "-n", "-p", "-f", "-m", "--mount-proc", "--kill-child=SIGKILL", "sh", "-c", sh_cmd]
    rem = max(0.2, min(5.0, deadline - time.monotonic()))
    p = subprocess.Popen(cmd, cwd=str(work_dir), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    timed_out = False
    try:
        rc = p.wait(timeout=rem)
    except subprocess.TimeoutExpired:
        timed_out = True
        p.kill()
        rc = p.wait(timeout=3.0)
    stderr_bytes = p.stderr.read(cap_bytes) if p.stderr else b""
    stderr_txt = stderr_bytes.decode("utf-8", errors="replace")
    return {"returncode": rc, "timed_out": timed_out, "stderr": stderr_txt}

cs = ensure_cache()
if not cs["ok"]:
    print(json.dumps({"cache_ok": False, "reason": cs["reason"]}))
    sys.exit(0)

gcc_ver = subprocess.run(["gcc", "--version"], capture_output=True, text=True).stdout.splitlines()[0].strip()
per_candidate = {}
budget_stopped_ids = []
used_bytes = 0
with tempfile.TemporaryDirectory(prefix="tg_cjson_loop_") as td:
    root = Path(td)
    b_vuln, bin_vuln_sha, src_vuln_sha = build_at(root, vuln_sha, "vuln")
    b_fixed, bin_fixed_sha, src_fixed_sha = build_at(root, fixed_sha, "fixed")
    for cid, payload in candidates:
        if time.monotonic() >= deadline or used_bytes >= max_output_bytes:
            budget_stopped_ids.append(cid)
            continue
        cap = max(256, min(2000, max_output_bytes - used_bytes))
        r_v = run_iso(root, b_vuln, payload, 0, cap)
        r_f = run_iso(root, b_fixed, payload, 0, cap)
        r_l = run_iso(root, b_vuln, payload, 1, cap)
        used_bytes += len(r_v["stderr"]) + len(r_f["stderr"]) + len(r_l["stderr"])
        per_candidate[cid] = {"vuln": r_v, "fixed": r_f, "locked": r_l}

print(json.dumps({
    "cache_ok": True,
    "fetched": cs["fetched"],
    "compiler": gcc_ver,
    "source_sha256s": {"vuln_cJSON_c": src_vuln_sha, "fixed_cJSON_c": src_fixed_sha},
    "binary_sha256s": {"cjson_vuln": bin_vuln_sha, "cjson_fixed": bin_fixed_sha},
    "per_candidate": per_candidate,
    "budget_stopped_ids": budget_stopped_ids,
}))
"""


def run_cjson_candidate_experiment(
    *,
    corpus: tuple[CorpusItem, ...] = FIXED_JSON_CORPUS,
    budget: LabBudget | None = None,
    max_candidates: int = 4,
    allow_fetch: bool = False,
    cache_dir: str | None = None,
    force_backend: str | None = None,
) -> dict[str, Any]:
    """Run deterministic candidate selection -> sandboxed upstream cJSON#800 ASan evaluation."""
    active_budget = budget or LabBudget(max_attempts=4, max_wall_s=45.0, max_output_bytes=65536)
    tracker = BudgetTracker(active_budget)
    resolved_cache = resolve_cache_dir(cache_dir)

    selection = select_cjson_candidates(corpus, max_candidates=max_candidates)
    corpus_by_id = {item.input_id: item for item in corpus}
    pool_sha256 = hashlib.sha256(
        json.dumps([{"id": i.input_id, "sha256": i.sha256} for i in corpus], sort_keys=True).encode("utf-8")
    ).hexdigest()

    backend = detect_ns_sandbox_backend(force_backend=force_backend)
    if not backend["available"]:
        return build_lab_report(
            input_sha256=pool_sha256,
            build_variant="vulnerable",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="not_tried",
            commands=["select_cjson_candidates", "detect_ns_sandbox_backend"],
            logs=["missing_ns_sandbox_backend"],
            limits={"environment_status": "missing_ns_sandbox_backend", "no_proof_simulated": True},
            extra={
                "selector_mode": selection["selector_mode"],
                "selection": selection,
                "environment_status": "missing_ns_sandbox_backend",
                "candidate_results": [],
                "inconclusive_candidates": [],
                "metrics": {
                    "pool_size": len(corpus),
                    "selected_count": len(selection["selected"]),
                    "evaluated_count": 0,
                    "confirmed_count": 0,
                    "refuted_count": 0,
                    "inconclusive_count": 0,
                    "not_tried_count": len(selection["rejected"]) + len(selection["deferred"]) + len(selection["selected"]),
                    "error_count": 0,
                },
            },
        )

    # Enforce attempt AND wall-time budget BEFORE launching subprocess
    to_evaluate: list[dict[str, Any]] = []
    inconclusive_due_to_budget: list[dict[str, Any]] = []
    for cand in selection["selected"]:
        if tracker.remaining_wall_s <= 0.15 or tracker.is_exhausted():
            inconclusive_due_to_budget.append(
                {
                    "input_id": cand["input_id"],
                    "input_sha256": cand["input_sha256"],
                    "verdict": "inconclusive",
                    "reason": tracker.exhaustion_reason() or "budget_wall_time_exhausted",
                }
            )
            continue
        if tracker.consume_attempt():
            to_evaluate.append(cand)
        else:
            inconclusive_due_to_budget.append(
                {
                    "input_id": cand["input_id"],
                    "input_sha256": cand["input_sha256"],
                    "verdict": "inconclusive",
                    "reason": "budget_max_attempts_exhausted",
                }
            )

    if not to_evaluate:
        return build_lab_report(
            input_sha256=pool_sha256,
            build_variant="vulnerable",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="inconclusive",
            commands=["budget_precheck"],
            logs=["budget_exhausted_before_batch_execution"],
            limits={"budget_exhausted": "inconclusive, not refuted"},
            extra={
                "selector_mode": selection["selector_mode"],
                "selection": selection,
                "candidate_results": [],
                "inconclusive_candidates": inconclusive_due_to_budget,
                "metrics": {
                    "pool_size": len(corpus),
                    "selected_count": len(selection["selected"]),
                    "evaluated_count": 0,
                    "confirmed_count": 0,
                    "refuted_count": 0,
                    "inconclusive_count": len(inconclusive_due_to_budget),
                    "not_tried_count": len(selection["rejected"]) + len(selection["deferred"]),
                    "error_count": 0,
                    "elapsed_ms": 0.0,
                },
            },
        )

    rem_wall_s = max(0.2, tracker.remaining_wall_s)
    spec_json = json.dumps(
        {
            "cache_dir": resolved_cache,
            "repo_url": UPSTREAM_REPO_URL,
            "vuln_sha": UPSTREAM_VULN_SHA,
            "fixed_sha": UPSTREAM_FIXED_SHA,
            "allow_fetch": allow_fetch,
            "flags": list(ASAN_COMPILER_FLAGS),
            "harness_b64": base64.b64encode(_HARNESS_C.encode("utf-8")).decode("ascii"),
            "candidates": [
                {
                    "input_id": c["input_id"],
                    "payload_b64": base64.b64encode(corpus_by_id[c["input_id"]].payload).decode("ascii"),
                }
                for c in to_evaluate
            ],
            "asan_exit_code": ASAN_EXIT_CODE,
            "max_wall_s": rem_wall_s,
            "max_output_bytes": active_budget.max_output_bytes,
        }
    )

    cmd = (
        [sys.executable, "-c", _LINUX_BATCH_DRIVER_PY]
        if backend["backend"] == "linux_native"
        else ["wsl", "-d", "Ubuntu", "--", "python3", "-c", _LINUX_BATCH_DRIVER_PY]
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
            timeout=max(0.5, rem_wall_s + 1.0),
        )
        if p.returncode != 0:
            raise RuntimeError(f"batch driver failed (rc={p.returncode}): {p.stderr.strip()[-300:]}")
        data = json.loads(p.stdout)
    except subprocess.TimeoutExpired:
        for cand in to_evaluate:
            inconclusive_due_to_budget.append(
                {
                    "input_id": cand["input_id"],
                    "input_sha256": cand["input_sha256"],
                    "verdict": "inconclusive",
                    "reason": "budget_wall_time_timeout",
                }
            )
        return build_lab_report(
            input_sha256=pool_sha256,
            build_variant="vulnerable",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="inconclusive",
            commands=[f"batch_driver:{backend['backend']}"],
            logs=["batch_driver_wall_time_budget_expired"],
            limits={"budget_exhausted": "inconclusive, not refuted"},
            extra={
                "selector_mode": selection["selector_mode"],
                "selection": selection,
                "candidate_results": [],
                "inconclusive_candidates": inconclusive_due_to_budget,
                "metrics": {
                    "pool_size": len(corpus),
                    "selected_count": len(selection["selected"]),
                    "evaluated_count": 0,
                    "confirmed_count": 0,
                    "refuted_count": 0,
                    "inconclusive_count": len(inconclusive_due_to_budget),
                    "not_tried_count": len(selection["rejected"]) + len(selection["deferred"]),
                    "error_count": 0,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                },
            },
        )
    except Exception as exc:
        return build_lab_report(
            input_sha256=pool_sha256,
            build_variant="vulnerable",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="error",
            commands=[f"batch_driver:{backend['backend']}"],
            logs=[strip_host_path(f"harness_error:{type(exc).__name__}:{exc}")],
            limits={"infrastructure_or_build_error": "not a negative oracle"},
            extra={"selector_mode": selection["selector_mode"], "selection": selection, "candidate_results": []},
        )

    if not data.get("cache_ok"):
        reason = str(data.get("reason") or "missing_upstream_cache")
        return build_lab_report(
            input_sha256=pool_sha256,
            build_variant="vulnerable",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="not_tried",
            commands=["ensure_upstream_cache"],
            logs=[reason],
            limits={"environment_status": reason},
            extra={"selector_mode": selection["selector_mode"], "selection": selection, "environment_status": reason, "candidate_results": []},
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    per_cand_raw = data.get("per_candidate") or {}
    stopped_ids = set(data.get("budget_stopped_ids") or [])
    candidate_results: list[dict[str, Any]] = []
    confirmed_items: list[dict[str, Any]] = []
    refuted_count = 0
    error_count = 0

    for cand in to_evaluate:
        cid = cand["input_id"]
        if cid in stopped_ids or cid not in per_cand_raw:
            inconclusive_due_to_budget.append(
                {
                    "input_id": cid,
                    "input_sha256": cand["input_sha256"],
                    "verdict": "inconclusive",
                    "reason": "budget_wall_or_output_exhausted_mid_batch",
                }
            )
            continue
        raw = per_cand_raw[cid]
        v_err = tracker.record_output(str(raw["vuln"].get("stderr") or ""))
        f_err = tracker.record_output(str(raw["fixed"].get("stderr") or ""))
        l_err = tracker.record_output(str(raw["locked"].get("stderr") or ""))
        obs_vuln = evaluate_asan_oracle(returncode=int(raw["vuln"]["returncode"]), stderr=v_err)
        obs_fixed = evaluate_asan_oracle(returncode=int(raw["fixed"]["returncode"]), stderr=f_err)
        obs_locked = evaluate_asan_oracle(returncode=int(raw["locked"]["returncode"]), stderr=l_err)

        c_verdict = classify_candidate_verdict(obs_vuln, obs_fixed, obs_locked)
        if c_verdict == "confirmed":
            confirmed_items.append({"input_id": cid, "input_sha256": cand["input_sha256"], "stack_frames": obs_vuln["stack_frames"]})
        elif c_verdict == "refuted":
            refuted_count += 1
        elif c_verdict == "error":
            error_count += 1

        candidate_results.append(
            {
                "input_id": cid,
                "input_sha256": cand["input_sha256"],
                "selection_score": cand["score"],
                "selection_reasons": cand["reasons"],
                "verdict": c_verdict,
                "vuln_obs": obs_vuln,
                "fixed_obs": obs_fixed,
                "locked_obs": obs_locked,
            }
        )

    overall_verdict: VerdictStatus
    if confirmed_items:
        overall_verdict = "confirmed"
    elif inconclusive_due_to_budget:
        overall_verdict = "inconclusive"
    elif refuted_count > 0 and error_count == 0:
        overall_verdict = "refuted"
    else:
        overall_verdict = "inconclusive"

    metrics = {
        "pool_size": len(corpus),
        "selected_count": len(selection["selected"]),
        "evaluated_count": len(candidate_results),
        "confirmed_count": len(confirmed_items),
        "refuted_count": refuted_count,
        "inconclusive_count": len(inconclusive_due_to_budget) + sum(1 for r in candidate_results if r["verdict"] == "inconclusive"),
        "not_tried_count": len(selection["rejected"]) + len(selection["deferred"]),
        "error_count": error_count,
        "elapsed_ms": elapsed_ms,
    }

    return build_lab_report(
        input_sha256=pool_sha256,
        build_variant="vulnerable",
        budget=active_budget,
        budget_usage=tracker.to_usage_dict(),
        initial_state_sha256=data["source_sha256s"]["vuln_cJSON_c"],
        verdict=overall_verdict,
        commands=[
            "select_cjson_candidates(FIXED_JSON_CORPUS)",
            f"upstream_cjson_batch({UPSTREAM_VULN_SHA[:12]} vs {UPSTREAM_FIXED_SHA[:12]})",
        ],
        logs=[
            f"selector={selection['selector_mode']}",
            f"pool={metrics['pool_size']} selected={metrics['selected_count']} evaluated={metrics['evaluated_count']}",
            f"confirmed={metrics['confirmed_count']} refuted={metrics['refuted_count']} inconclusive={metrics['inconclusive_count']} not_tried={metrics['not_tried_count']}",
        ],
        discovered=selection["selected"],
        reproduced=confirmed_items,
        verified_effect=confirmed_items,
        limits={
            "scope": f"non_llm_baseline_candidate_loop ({UPSTREAM_ISSUE}): evaluates deterministic structural candidates against pinned cJSON builds; NOT full vulnerability coverage or RCE",
            "rejected_semantics": "rejected corpus items are not_tried (NOT negative oracle proof)",
            "integrity_note": INTEGRITY_NOTE,
        },
        extra={
            "selector_mode": selection["selector_mode"],
            "upstream": {
                "repo": UPSTREAM_REPO_URL,
                "issue": UPSTREAM_ISSUE,
                "vuln_sha": UPSTREAM_VULN_SHA,
                "reproducer_test_sha": UPSTREAM_REPRODUCER_TEST_SHA,
                "fixed_sha": UPSTREAM_FIXED_SHA,
            },
            "compiler": data.get("compiler"),
            "source_sha256s": data["source_sha256s"],
            "binary_sha256s": data["binary_sha256s"],
            "selection": selection,
            "candidate_results": candidate_results,
            "inconclusive_candidates": inconclusive_due_to_budget,
            "metrics": metrics,
        },
    )


def self_check(
    *,
    require_live_backend: bool = False,
    allow_fetch: bool = False,
    cache_dir: str | None = None,
) -> dict[str, Any]:
    """Verify deterministic selector contracts + live full-budget and tight-budget runs."""
    sel1 = select_cjson_candidates(FIXED_JSON_CORPUS, max_candidates=4)
    sel2 = select_cjson_candidates(FIXED_JSON_CORPUS, max_candidates=4)
    unavail = run_cjson_candidate_experiment(force_backend="unavailable", cache_dir=cache_dir)

    live_full = run_cjson_candidate_experiment(
        budget=LabBudget(max_attempts=4, max_wall_s=45.0),
        max_candidates=4,
        allow_fetch=allow_fetch,
        cache_dir=cache_dir,
    )
    live_executed = live_full["verdict"] not in ("not_tried",)

    # Pure unit contract checks for 3-way verdict logic & unsafe cache refusal
    obs_clean = {"classification": "clean_exit_no_asan_error"}
    obs_oob = {"classification": "asan_heap_buffer_overflow_verified"}
    obs_crash = {"classification": "unexpected_crash_or_exit"}
    unsafe_cache_rejected = False
    try:
        resolve_cache_dir("/etc")
    except ValueError:
        unsafe_cache_rejected = True

    tiny_wall_rep = run_cjson_candidate_experiment(
        budget=LabBudget(max_attempts=4, max_wall_s=0.05),
        max_candidates=4,
        allow_fetch=False,
        cache_dir=cache_dir,
    )

    contract_checks = {
        "schema_version_ok": live_full.get("schema_version") == SCHEMA_VERSION,
        "selector_deterministic": sel1 == sel2,
        "selector_rejects_valid_json_as_not_tried": len(sel1["rejected"]) == 4 and len(sel1["selected"]) == 4,
        "unavailable_backend_not_tried": (
            unavail["verdict"] == "not_tried" and unavail.get("environment_status") == "missing_ns_sandbox_backend"
        ),
        "verdict_error_when_fixed_or_locked_crashes": (
            classify_candidate_verdict(obs_clean, obs_crash, obs_clean) == "error"
            and classify_candidate_verdict(obs_clean, obs_clean, obs_crash) == "error"
            and classify_candidate_verdict(obs_oob, obs_clean, obs_crash) == "error"
        ),
        "verdict_refuted_requires_locked_clean": (
            classify_candidate_verdict(obs_clean, obs_clean, obs_clean) == "refuted"
            and classify_candidate_verdict(obs_clean, obs_clean, obs_oob) == "inconclusive"
        ),
        "unsafe_cache_path_rejected": unsafe_cache_rejected,
        "tiny_wall_budget_halts_inconclusive": (
            tiny_wall_rep["verdict"] in ("inconclusive", "not_tried")
            and (tiny_wall_rep.get("metrics") or {}).get("evaluated_count", 0) == 0
        ),
        "pii_redacted": ("C:" + "\\Users\\") not in json.dumps(redact_value(live_full)),
    }

    live_checks: dict[str, bool] = {}
    if live_executed:
        m_full = live_full.get("metrics") or {}
        live_tight = run_cjson_candidate_experiment(
            budget=LabBudget(max_attempts=1, max_wall_s=45.0),
            max_candidates=4,
            allow_fetch=False,
            cache_dir=cache_dir,
        )
        m_tight = live_tight.get("metrics") or {}
        live_checks = {
            "full_budget_confirmed": live_full["verdict"] == "confirmed",
            "full_budget_confirmed_1_oob_candidate": m_full.get("confirmed_count") == 1,
            "full_budget_refuted_3_non_triggering_candidates": m_full.get("refuted_count") == 3,
            "full_budget_not_tried_4_benign_items": m_full.get("not_tried_count") == 4,
            "tight_budget_evaluates_1_marks_3_inconclusive": (
                m_tight.get("evaluated_count") == 1 and m_tight.get("inconclusive_count") == 3
            ),
        }

    contract_ok = all(contract_checks.values())
    live_ok = live_executed and bool(live_checks) and all(live_checks.values())
    passed = (contract_ok and live_ok) if require_live_backend else (contract_ok and (live_ok if live_executed else True))
    return {
        "self_check": "PASS" if passed else "FAIL",
        "scope": "live_cjson_candidate_loop_and_contract" if live_executed else "contract_only_no_backend_or_cache",
        "live_loop_executed": live_executed,
        "live_verdict": live_full["verdict"],
        "metrics_full": live_full.get("metrics"),
        "contract_checks": contract_checks,
        "live_checks": live_checks,
        "pass": passed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pre-T3 deterministic candidate-selection loop on upstream cJSON#800.")
    parser.add_argument("--self-check", action="store_true", help="Run self-check and print PASS=True/False.")
    parser.add_argument("--require-live-backend", action="store_true", help="Fail if backend or upstream cache is unavailable.")
    parser.add_argument("--allow-fetch", action="store_true", help="Allow cloning pinned upstream repo into out-of-Git cache if absent.")
    parser.add_argument("--max-attempts", type=int, default=4, help="Max candidate evaluations in budget (default: 4).")
    parser.add_argument("--cache-dir", type=str, default=None, help="Override out-of-Git upstream cache path.")
    parser.add_argument("--out", type=str, default="", help="Write JSON report outside Git (default: temp dir).")
    args = parser.parse_args(argv)

    if args.self_check:
        res = self_check(require_live_backend=args.require_live_backend, allow_fetch=args.allow_fetch, cache_dir=args.cache_dir)
        print(json.dumps(res, indent=2))
        print(f"PASS={res['pass']}")
        return 0 if res["pass"] else 1

    rep = run_cjson_candidate_experiment(
        budget=LabBudget(max_attempts=args.max_attempts, max_wall_s=45.0),
        allow_fetch=args.allow_fetch,
        cache_dir=args.cache_dir,
    )
    out_path = Path(args.out) if args.out else Path(tempfile.gettempdir()) / "toolgraph_cjson_candidate_loop_report.json"
    out_path.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(json.dumps({"verdict": rep["verdict"], "metrics": rep.get("metrics"), "report_path": strip_host_path(str(out_path))}, indent=2))
    return 0 if rep["verdict"] == "confirmed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
