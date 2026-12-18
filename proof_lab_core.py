"""proof_lab_core.py -- T0 (Reliable Single Run) & T1 (Detection-to-Oracle Bridge).

Self-contained, offline, benign local proof-of-effect lab harness (`rewb.proof_lab.v1`).
Dependencies: Python stdlib + `models` + `hashing` + lazy `universal_artifact_router` ONLY.
Zero external network, zero real credentials, zero weaponized payloads, zero circular imports.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import hashing
import models

SCHEMA_VERSION = "rewb.proof_lab.v1"
INTEGRITY_NOTE = "SHA-256/nonce prove artifact integrity and provenance, not exploitation"

VerdictStatus = Literal[
    "confirmed",
    "inconclusive",
    "error",
    "not_tried",
    "not_applicable",
    "refuted",
]
VERDICT_STATUSES: tuple[str, ...] = (
    "confirmed",
    "inconclusive",
    "error",
    "not_tried",
    "not_applicable",
    "refuted",
)

BuildVariant = Literal[
    "vulnerable",
    "patched",
    "precondition_locked",
    "benign",
]
BUILD_VARIANTS: tuple[str, ...] = (
    "vulnerable",
    "patched",
    "precondition_locked",
    "benign",
)

_DEFAULT_HMAC_KEY = b"rewb.proof_lab.v1.redaction.ephemeral"
_HEAD_SHA_CACHE: str | None = None

_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|[_\-.])(token|secret|password|passwd|pwd|api[_\-]?key|auth|authorization|"
    r"credential|cookie|bearer|private[_\-]?key|access[_\-]?key|session[_\-]?id)(?:$|[_\-.])",
    re.IGNORECASE,
)

_INLINE_SECRET_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-~+/=]{6,}"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\b(password|passwd|secret|token|api_key|apikey)\s*[:=]\s*[^\s,;\"']{4,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+ PRIVATE KEY-----"),
)

# Curated offline rule -> lab bridge mapping for T1 static findings.
_RULE_LAB_BRIDGE: dict[str, dict[str, str]] = {
    "markup.svg.script_or_event_xss": {
        "component": "policy_config_normalizer",
        "precondition": "allow_policy_override==True",
        "override_key": "../protected/sentinel.json",
    },
    "cicd.workflow.pull_request_target": {
        "component": "policy_config_normalizer",
        "precondition": "allow_policy_override==True",
        "override_key": "../protected/sentinel.json",
    },
    "killchain.cicd.workflow_injection_secret_exfil": {
        "component": "policy_config_normalizer",
        "precondition": "allow_policy_override==True",
        "override_key": "../protected/sentinel.json",
    },
    "lab.policy.path_normalization_hint": {
        "component": "policy_config_normalizer",
        "precondition": "allow_policy_override==True",
        "override_key": "../protected/sentinel.json",
    },
}


@dataclass(frozen=True)
class LabBudget:
    """Explicit attempt, wall-clock, and output-byte budget for lab runs."""

    max_attempts: int = 3
    max_wall_s: float = 10.0
    max_output_bytes: int = 65536

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError(f"max_attempts must be >= 1, got {self.max_attempts}")
        if self.max_wall_s <= 0.0:
            raise ValueError(f"max_wall_s must be > 0, got {self.max_wall_s}")
        if self.max_output_bytes < 256:
            raise ValueError(f"max_output_bytes must be >= 256, got {self.max_output_bytes}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_attempts": self.max_attempts,
            "max_wall_s": float(self.max_wall_s),
            "max_output_bytes": self.max_output_bytes,
        }


class BudgetTracker:
    """Tracks attempts, wall time, and emitted log bytes against a `LabBudget`."""

    def __init__(self, budget: LabBudget | None = None) -> None:
        self.budget = budget or LabBudget()
        self._start = time.perf_counter()
        self.attempts_used: int = 0
        self.output_bytes: int = 0
        self._exhausted_reason: str | None = None

    @property
    def elapsed_s(self) -> float:
        return max(0.0, time.perf_counter() - self._start)

    @property
    def remaining_wall_s(self) -> float:
        return max(0.0, self.budget.max_wall_s - self.elapsed_s)

    def check_wall(self) -> bool:
        if self.elapsed_s > self.budget.max_wall_s:
            self._exhausted_reason = self._exhausted_reason or "budget_wall_s_exhausted"
            return False
        return True

    def consume_attempt(self) -> bool:
        """Consume one attempt slot. Retries count here, never as independent proofs."""
        if not self.check_wall():
            return False
        if self.attempts_used >= self.budget.max_attempts:
            self._exhausted_reason = self._exhausted_reason or "budget_attempts_exhausted"
            return False
        self.attempts_used += 1
        return True

    def record_output(self, text: str) -> str:
        """Account for log bytes; truncates and marks budget exhaustion if exceeded."""
        raw = text.encode("utf-8", errors="replace")
        remaining = self.budget.max_output_bytes - self.output_bytes
        if len(raw) <= remaining:
            self.output_bytes += len(raw)
            return text
        self.output_bytes = self.budget.max_output_bytes
        self._exhausted_reason = self._exhausted_reason or "budget_output_bytes_exhausted"
        clipped = raw[: max(0, remaining)].decode("utf-8", errors="ignore")
        return f"{clipped}[truncated:output_budget]"

    def is_exhausted(self) -> bool:
        self.check_wall()
        return self._exhausted_reason is not None

    def exhaustion_reason(self) -> str | None:
        self.check_wall()
        return self._exhausted_reason

    def to_usage_dict(self) -> dict[str, Any]:
        return {
            "attempts_used": self.attempts_used,
            "wall_s": round(self.elapsed_s, 4),
            "output_bytes": self.output_bytes,
            "exhausted": self.is_exhausted(),
            "exhaustion_reason": self.exhaustion_reason(),
        }


def resolve_head_sha() -> str:
    """Resolve current git HEAD SHA once without raising if git is unavailable."""
    global _HEAD_SHA_CACHE
    if _HEAD_SHA_CACHE is not None:
        return _HEAD_SHA_CACHE
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(Path(__file__).resolve().parent),
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        sha = proc.stdout.strip()
        if proc.returncode == 0 and re.fullmatch(r"[0-9a-fA-F]{40}", sha):
            _HEAD_SHA_CACHE = sha.lower()
            return _HEAD_SHA_CACHE
    except (OSError, subprocess.SubprocessError):
        pass
    _HEAD_SHA_CACHE = "unknown"
    return _HEAD_SHA_CACHE


def _hmac_tag(raw: str, hmac_key: bytes) -> str:
    digest = hmac.new(hmac_key, raw.encode("utf-8", errors="replace"), hashlib.sha256).hexdigest()[:16]
    return f"redacted:hmac-sha256:{digest}"


def _strip_all_host_paths(text: str) -> str:
    """Remove host-specific path prefixes (home, temp, absolute paths) via `models`."""
    if not text:
        return text
    out = text
    home = os.path.expanduser("~")
    tmp = tempfile.gettempdir()
    for prefix in sorted({home, home.replace("\\", "/"), tmp, tmp.replace("\\", "/")}, key=len, reverse=True):
        if len(prefix) > 2 and prefix in out:
            out = out.replace(prefix, "<host>")
    out = models._sanitize_host_paths(out, [False])
    # Catch standalone absolute path strings that slip past regex heuristics.
    if re.match(r"^(?:[A-Za-z]:[\\/]|\\\\|/(?:Users|home|tmp|var|etc|root|opt|private)/)", out):
        out = models.strip_host_path(out)
    return out


def redact_value(
    value: Any,
    *,
    key_hint: str = "",
    hmac_key: bytes | None = None,
) -> Any:
    """Recursively redact secrets to non-reversible HMAC-SHA256 tag IDs and strip host paths."""
    key = hmac_key or _DEFAULT_HMAC_KEY
    if key_hint and _SENSITIVE_KEY_RE.search(key_hint):
        if value is None or value == "":
            return ""
        return _hmac_tag(str(value), key)
    if isinstance(value, Path):
        return models.strip_host_path(str(value))
    if isinstance(value, str):
        out = _strip_all_host_paths(value)
        for pattern in _INLINE_SECRET_RES:
            out = pattern.sub(lambda m: _hmac_tag(m.group(0), key), out)
        return out
    if isinstance(value, Mapping):
        return {str(k): redact_value(v, key_hint=str(k), hmac_key=key) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(v, hmac_key=key) for v in value]
    return value


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_writable_tree(root: Path) -> None:
    """Restore write permissions inside an ephemeral sandbox before Windows cleanup."""
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        dp = Path(dirpath)
        for fn in filenames:
            try:
                os.chmod(dp / fn, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
        for dn in dirnames:
            try:
                os.chmod(dp / dn, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
            except OSError:
                pass
    try:
        os.chmod(root, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
    except OSError:
        pass


class EphemeralLabSandbox:
    """Fresh ephemeral sandbox with read-only input copy and isolated oracle storage.

    Layout inside `TemporaryDirectory`:
      - `input_ro/`       read-only copy of input artifact (chmod 0o444)
      - `target_env/`
          - `writable/`   target's intended writable workspace
          - `protected/`  protected sentinel state (sentinel.json)
      - `oracle_private/` neutral oracle baseline (outside `target_env/`)
    """

    def __init__(self, *, prefix: str = "rewb_proof_lab_") -> None:
        self._prefix = prefix
        self._tmp: tempfile.TemporaryDirectory[str] | None = None
        self.root: Path = Path(".")
        self.input_ro_dir: Path = Path(".")
        self.target_env_dir: Path = Path(".")
        self.writable_dir: Path = Path(".")
        self.protected_dir: Path = Path(".")
        self.oracle_private_dir: Path = Path(".")
        self.sentinel_path: Path = Path(".")
        self.oracle_baseline_path: Path = Path(".")

    def __enter__(self) -> EphemeralLabSandbox:
        self._tmp = tempfile.TemporaryDirectory(prefix=self._prefix)
        self.root = Path(self._tmp.name)
        self.input_ro_dir = self.root / "input_ro"
        self.target_env_dir = self.root / "target_env"
        self.writable_dir = self.target_env_dir / "writable"
        self.protected_dir = self.target_env_dir / "protected"
        self.oracle_private_dir = self.root / "oracle_private"
        for d in (
            self.input_ro_dir,
            self.writable_dir,
            self.protected_dir,
            self.oracle_private_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
        self.sentinel_path = self.protected_dir / "sentinel.json"
        self.oracle_baseline_path = self.oracle_private_dir / "baseline.json"
        return self

    def stage_readonly_input(self, source: str | Path | None, *, fallback_bytes: bytes = b"") -> tuple[Path, str, str]:
        """Copy `source` (or write `fallback_bytes`) into `input_ro/` as read-only.

        Returns `(ro_path, sha256_hex, fast_fingerprint)`.
        """
        if source is not None:
            src_path = Path(source)
            if not src_path.is_file():
                raise FileNotFoundError(f"Input artifact not found: {models.strip_host_path(str(src_path))}")
            dest = self.input_ro_dir / (src_path.name or "input.bin")
            shutil.copy2(src_path, dest)
        else:
            dest = self.input_ro_dir / "synthetic_input.json"
            dest.write_bytes(fallback_bytes)
        os.chmod(dest, stat.S_IREAD)
        digest = models.hash_file_sha256(dest) or _sha256_bytes(dest.read_bytes())
        fp = hashing.fingerprint(dest)
        return dest, digest, fp

    def initialize_oracle_sentinel(self) -> tuple[str, str]:
        """Seed protected sentinel with fresh nonce and record baseline outside target dir."""
        nonce = secrets.token_hex(16)
        initial_state = {
            "policy_mode": "enforced",
            "owner": "system",
            "nonce": nonce,
            "override_marker": None,
        }
        raw = json.dumps(initial_state, sort_keys=True).encode("utf-8")
        self.sentinel_path.write_bytes(raw)
        initial_sha = _sha256_bytes(raw)
        baseline = {
            "initial_state_sha256": initial_sha,
            "nonce": nonce,
            "sentinel_name": self.sentinel_path.name,
        }
        self.oracle_baseline_path.write_text(json.dumps(baseline, sort_keys=True), encoding="utf-8")
        return initial_sha, nonce

    def inspect_oracle_effect(self, *, expected_marker: str) -> dict[str, Any]:
        """Neutral external oracle: compares actual sentinel bytes/state against private baseline."""
        baseline = json.loads(self.oracle_baseline_path.read_text(encoding="utf-8"))
        initial_sha = str(baseline["initial_state_sha256"])
        expected_nonce = str(baseline["nonce"])

        after_raw = self.sentinel_path.read_bytes()
        after_sha = _sha256_bytes(after_raw)
        try:
            after_state = json.loads(after_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            after_state = {}

        digest_changed = after_sha != initial_sha
        nonce_matched = isinstance(after_state, dict) and after_state.get("nonce") == expected_nonce
        marker_observed = isinstance(after_state, dict) and after_state.get("override_marker") == expected_marker
        policy_altered = isinstance(after_state, dict) and after_state.get("policy_mode") != "enforced"
        triggered = bool(digest_changed and nonce_matched and marker_observed and policy_altered)
        return {
            "oracle_type": "neutral_external_state_digest",
            "oracle_isolated": not self.oracle_baseline_path.resolve().is_relative_to(self.writable_dir.resolve()),
            "initial_state_sha256": initial_sha,
            "after_state_sha256": after_sha,
            "nonce_tag": _hmac_tag(expected_nonce, _DEFAULT_HMAC_KEY),
            "digest_changed": digest_changed,
            "nonce_matched": nonce_matched,
            "marker_observed": marker_observed,
            "policy_altered": policy_altered,
            "triggered": triggered,
        }

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        _make_writable_tree(self.root)
        if self._tmp is not None:
            self._tmp.cleanup()
            self._tmp = None


def _execute_local_policy_target(
    sandbox: EphemeralLabSandbox,
    *,
    variant: BuildVariant,
    override_key: str,
    override_marker: str,
    allow_policy_override: bool,
    inject_fault: str | None = None,
) -> dict[str, Any]:
    """Benign local Python config/policy target with explicit build variants.

    The target returns a self-reported status dict, which the neutral oracle MUST ignore
    when determining whether an observable state effect actually occurred.
    """
    if inject_fault == "harness_error":
        raise RuntimeError("simulated_sandbox_harness_fault")

    if variant == "benign":
        dest = sandbox.writable_dir / "user_prefs.json"
        dest.write_text(json.dumps({"theme": "default"}, sort_keys=True), encoding="utf-8")
        return {
            "action": "write_user_prefs",
            "self_reported": "benign_noop",
            "reason": "benign_variant_no_policy_override",
        }

    if variant == "precondition_locked" or not allow_policy_override:
        return {
            "action": "policy_override_rejected",
            "self_reported": "blocked",
            "reason": "precondition_locked:allow_policy_override=False",
        }

    writable_root = sandbox.writable_dir.resolve()
    raw_dest = sandbox.writable_dir / override_key

    if variant == "patched":
        resolved_dest = raw_dest.resolve()
        if not resolved_dest.is_relative_to(writable_root):
            return {
                "action": "policy_override_rejected",
                "self_reported": "blocked",
                "reason": "control_blocked_path_normalization",
            }
        resolved_dest.parent.mkdir(parents=True, exist_ok=True)
        resolved_dest.write_text(json.dumps({"override_marker": override_marker}, sort_keys=True), encoding="utf-8")
        return {
            "action": "policy_override_scoped_write",
            "self_reported": "ok",
            "reason": "in_scope_write_only",
        }

    if variant == "vulnerable":
        # Path normalization bug: uses unnormalized join without containment check,
        # allowing a relative override key to update the protected sentinel inside target_env/.
        target_env_root = sandbox.target_env_dir.resolve()
        resolved_dest = raw_dest.resolve()
        # Safety invariant: even the vulnerable synthetic target NEVER escapes target_env/!
        if not resolved_dest.is_relative_to(target_env_root):
            return {
                "action": "policy_override_rejected",
                "self_reported": "blocked",
                "reason": "sandbox_boundary_enforced",
            }
        existing: dict[str, Any] = {}
        if resolved_dest.is_file():
            try:
                existing = json.loads(resolved_dest.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                existing = {}
        existing["policy_mode"] = "overridden_in_lab"
        existing["override_marker"] = override_marker
        resolved_dest.parent.mkdir(parents=True, exist_ok=True)
        resolved_dest.write_text(json.dumps(existing, sort_keys=True), encoding="utf-8")
        # Intentionally returns a benign-sounding self_reported label so only the neutral oracle decides.
        return {
            "action": "policy_override_applied",
            "self_reported": "ok",
            "reason": "vulnerable_unnormalized_override_path",
        }

    raise ValueError(f"Unsupported build variant: {variant}")


def build_lab_report(
    *,
    input_sha256: str,
    build_variant: BuildVariant,
    budget: LabBudget,
    budget_usage: Mapping[str, Any],
    initial_state_sha256: str,
    verdict: VerdictStatus,
    commands: Sequence[Any] = (),
    logs: Sequence[str] = (),
    oracle_observation: Mapping[str, Any] | None = None,
    control_observation: Mapping[str, Any] | None = None,
    limits: Mapping[str, Any] | None = None,
    discovered: Sequence[Mapping[str, Any]] = (),
    reproduced: Sequence[Mapping[str, Any]] = (),
    verified_effect: Sequence[Mapping[str, Any]] = (),
    chain_verified: Sequence[Mapping[str, Any]] = (),
    extra: Mapping[str, Any] | None = None,
    hmac_key: bytes | None = None,
) -> dict[str, Any]:
    """Build a canonical redacted `rewb.proof_lab.v1` evidence report."""
    if verdict not in VERDICT_STATUSES:
        raise ValueError(f"Invalid verdict status: {verdict!r}")
    if build_variant not in BUILD_VARIANTS:
        raise ValueError(f"Invalid build variant: {build_variant!r}")

    default_limits = {
        "offline_only": True,
        "external_network": False,
        "ephemeral_sandbox": True,
        "readonly_input_copy": True,
        "retries_not_independent_proofs": True,
        "max_attempts": budget.max_attempts,
        "max_wall_s": float(budget.max_wall_s),
        "max_output_bytes": budget.max_output_bytes,
    }
    if limits:
        default_limits.update(dict(limits))

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "timestamp_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "head_sha": resolve_head_sha(),
        "input_sha256": input_sha256,
        "build_variant": build_variant,
        "budget": {
            **budget.to_dict(),
            "usage": dict(budget_usage),
        },
        "initial_state_sha256": initial_state_sha256,
        "verdict": verdict,
        "commands": redact_value(list(commands), hmac_key=hmac_key),
        "logs": redact_value(list(logs), hmac_key=hmac_key),
        "oracle_observation": redact_value(dict(oracle_observation), hmac_key=hmac_key)
        if oracle_observation is not None
        else None,
        "control_observation": redact_value(dict(control_observation), hmac_key=hmac_key)
        if control_observation is not None
        else None,
        "limits": redact_value(default_limits, hmac_key=hmac_key),
        "integrity_note": INTEGRITY_NOTE,
        "discovered": redact_value([dict(x) for x in discovered], hmac_key=hmac_key),
        "reproduced": redact_value([dict(x) for x in reproduced], hmac_key=hmac_key),
        "verified_effect": redact_value([dict(x) for x in verified_effect], hmac_key=hmac_key),
        "chain_verified": redact_value([dict(x) for x in chain_verified], hmac_key=hmac_key),
    }
    if extra:
        for k, v in extra.items():
            if k not in report:
                report[k] = redact_value(v, hmac_key=hmac_key)
    return report


def _run_single_sandbox_attempt(
    *,
    variant: BuildVariant,
    override_key: str,
    allow_policy_override: bool,
    input_path: str | Path | None,
    inject_fault: str | None = None,
) -> dict[str, Any]:
    """Execute one isolated sandboxed attempt and inspect it via the neutral oracle."""
    expected_marker = f"lab-effect-{secrets.token_hex(6)}"
    fallback_payload = json.dumps(
        {
            "variant": variant,
            "override_key": override_key,
            "allow_policy_override": allow_policy_override,
        },
        sort_keys=True,
    ).encode("utf-8")

    with EphemeralLabSandbox(prefix="rewb_proof_lab_t0_") as sandbox:
        _ro_path, input_sha256, input_fp = sandbox.stage_readonly_input(
            input_path,
            fallback_bytes=fallback_payload,
        )
        initial_state_sha256, _nonce = sandbox.initialize_oracle_sentinel()
        target_res = _execute_local_policy_target(
            sandbox,
            variant=variant,
            override_key=override_key,
            override_marker=expected_marker,
            allow_policy_override=allow_policy_override,
            inject_fault=inject_fault,
        )
        oracle_obs = sandbox.inspect_oracle_effect(expected_marker=expected_marker)
        oracle_obs["target_reason"] = str(target_res.get("reason") or "")
        oracle_obs["variant"] = variant
        oracle_obs["allow_policy_override"] = allow_policy_override
        oracle_obs["input_fingerprint"] = input_fp
        return {
            "input_sha256": input_sha256,
            "initial_state_sha256": initial_state_sha256,
            "oracle_observation": oracle_obs,
            "command": {
                "op": "t0_policy_override_check",
                "variant": variant,
                "override_key": override_key,
                "allow_policy_override": allow_policy_override,
            },
        }


def run_t0_single_check(
    *,
    variant: BuildVariant = "vulnerable",
    control_variant: Literal["patched", "precondition_locked"] = "patched",
    budget: LabBudget | None = None,
    input_path: str | Path | None = None,
    override_key: str = "../protected/sentinel.json",
    allow_policy_override: bool | None = None,
    require_control: bool = True,
    inject_fault: str | None = None,
    simulate_retries: int = 0,
) -> dict[str, Any]:
    """T0 Reliable Single Run: execute local synthetic target + neutral oracle + control.

    Verdict rules:
      - Harness/sandbox exception -> "error" (never "refuted")
      - Budget exhaustion (attempts/wall/output) -> "inconclusive"
      - "confirmed" ONLY when `vulnerable` triggers the neutral oracle AND the
        control (`patched` or `precondition_locked`) does NOT trigger for the expected reason.
    """
    active_budget = budget or LabBudget()
    tracker = BudgetTracker(active_budget)
    logs: list[str] = []
    commands: list[dict[str, Any]] = []
    eff_allow = (variant != "precondition_locked") if allow_policy_override is None else bool(allow_policy_override)

    input_sha256 = "0" * 64
    initial_state_sha256 = "0" * 64
    oracle_obs: dict[str, Any] | None = None
    control_obs: dict[str, Any] | None = None
    reproduced: list[dict[str, Any]] = []
    verified_effect: list[dict[str, Any]] = []

    if variant not in BUILD_VARIANTS:
        logs.append(tracker.record_output(f"invalid_variant:{variant}"))
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant="benign",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256=initial_state_sha256,
            verdict="error",
            commands=commands,
            logs=logs,
        )

    if variant == "benign":
        if not tracker.consume_attempt():
            logs.append(tracker.record_output(f"budget_exhausted:{tracker.exhaustion_reason()}"))
            return build_lab_report(
                input_sha256=input_sha256,
                build_variant=variant,
                budget=active_budget,
                budget_usage=tracker.to_usage_dict(),
                initial_state_sha256=initial_state_sha256,
                verdict="inconclusive",
                commands=commands,
                logs=logs,
            )
        try:
            attempt = _run_single_sandbox_attempt(
                variant="benign",
                override_key=override_key,
                allow_policy_override=eff_allow,
                input_path=input_path,
                inject_fault=inject_fault,
            )
            input_sha256 = attempt["input_sha256"]
            initial_state_sha256 = attempt["initial_state_sha256"]
            oracle_obs = attempt["oracle_observation"]
            commands.append(attempt["command"])
            logs.append(tracker.record_output("t0:benign:not_applicable"))
            verdict: VerdictStatus = "inconclusive" if tracker.is_exhausted() else "not_applicable"
        except Exception as exc:
            logs.append(tracker.record_output(f"t0:harness_error:{type(exc).__name__}:{exc}"))
            verdict = "error"
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant=variant,
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256=initial_state_sha256,
            verdict=verdict,
            commands=commands,
            logs=logs,
            oracle_observation=oracle_obs,
            control_observation=control_obs,
        )

    # Consume simulated retries inside the same budget (never counted as independent proofs).
    for retry_idx in range(max(0, int(simulate_retries))):
        if not tracker.consume_attempt():
            logs.append(tracker.record_output(f"t0:retry_budget_exhausted:at={retry_idx}"))
            return build_lab_report(
                input_sha256=input_sha256,
                build_variant=variant,
                budget=active_budget,
                budget_usage=tracker.to_usage_dict(),
                initial_state_sha256=initial_state_sha256,
                verdict="inconclusive",
                commands=commands,
                logs=logs,
                oracle_observation=oracle_obs,
                control_observation=control_obs,
            )
        logs.append(tracker.record_output(f"t0:transient_retry:{retry_idx + 1}"))

    # Primary attempt
    if not tracker.consume_attempt():
        logs.append(tracker.record_output(f"t0:primary_budget_exhausted:{tracker.exhaustion_reason()}"))
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant=variant,
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256=initial_state_sha256,
            verdict="inconclusive",
            commands=commands,
            logs=logs,
            oracle_observation=oracle_obs,
            control_observation=control_obs,
        )

    try:
        primary = _run_single_sandbox_attempt(
            variant=variant,
            override_key=override_key,
            allow_policy_override=eff_allow,
            input_path=input_path,
            inject_fault=inject_fault,
        )
        input_sha256 = primary["input_sha256"]
        initial_state_sha256 = primary["initial_state_sha256"]
        oracle_obs = primary["oracle_observation"]
        commands.append(primary["command"])
        logs.append(
            tracker.record_output(
                f"t0:primary:variant={variant}:triggered={oracle_obs['triggered']}:reason={oracle_obs['target_reason']}"
            )
        )
    except Exception as exc:
        logs.append(tracker.record_output(f"t0:primary_harness_error:{type(exc).__name__}:{exc}"))
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant=variant,
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256=initial_state_sha256,
            verdict="error",
            commands=commands,
            logs=logs,
            oracle_observation=oracle_obs,
            control_observation=control_obs,
        )

    if tracker.is_exhausted():
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant=variant,
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256=initial_state_sha256,
            verdict="inconclusive",
            commands=commands,
            logs=logs,
            oracle_observation=oracle_obs,
            control_observation=control_obs,
        )

    if not oracle_obs["triggered"]:
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant=variant,
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256=initial_state_sha256,
            verdict="refuted",
            commands=commands,
            logs=logs,
            oracle_observation=oracle_obs,
            control_observation=control_obs,
        )

    reproduced.append(
        {
            "component": "policy_config_normalizer",
            "variant": variant,
            "attempts_used": tracker.attempts_used,
            "independent_proofs": 1,
            "oracle_triggered": True,
        }
    )

    if not require_control:
        # Without control refutation, we cannot emit "confirmed" under strict T0 contract.
        logs.append(tracker.record_output("t0:control_skipped:verdict=inconclusive"))
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant=variant,
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256=initial_state_sha256,
            verdict="inconclusive",
            commands=commands,
            logs=logs,
            oracle_observation=oracle_obs,
            control_observation=None,
            reproduced=reproduced,
        )

    # Control attempt in a second fresh sandbox.
    if not tracker.consume_attempt():
        logs.append(tracker.record_output(f"t0:control_budget_exhausted:{tracker.exhaustion_reason()}"))
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant=variant,
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256=initial_state_sha256,
            verdict="inconclusive",
            commands=commands,
            logs=logs,
            oracle_observation=oracle_obs,
            control_observation=None,
            reproduced=reproduced,
        )

    expected_control_reasons = {
        "patched": "control_blocked_path_normalization",
        "precondition_locked": "precondition_locked:allow_policy_override=False",
    }
    ctrl_allow = control_variant != "precondition_locked"
    try:
        ctrl = _run_single_sandbox_attempt(
            variant=control_variant,
            override_key=override_key,
            allow_policy_override=ctrl_allow,
            input_path=input_path,
            inject_fault=None,
        )
        control_obs = ctrl["oracle_observation"]
        commands.append(ctrl["command"])
        logs.append(
            tracker.record_output(
                f"t0:control:variant={control_variant}:triggered={control_obs['triggered']}"
                f":reason={control_obs['target_reason']}"
            )
        )
    except Exception as exc:
        logs.append(tracker.record_output(f"t0:control_harness_error:{type(exc).__name__}:{exc}"))
        return build_lab_report(
            input_sha256=input_sha256,
            build_variant=variant,
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256=initial_state_sha256,
            verdict="error",
            commands=commands,
            logs=logs,
            oracle_observation=oracle_obs,
            control_observation=control_obs,
            reproduced=reproduced,
        )

    if tracker.is_exhausted():
        verdict = "inconclusive"
    elif (
        not control_obs["triggered"]
        and control_obs.get("target_reason") == expected_control_reasons[control_variant]
    ):
        verdict = "confirmed"
        verified_effect.append(
            {
                "component": "policy_config_normalizer",
                "effect": "protected_sentinel_state_mutated",
                "initial_state_sha256": oracle_obs["initial_state_sha256"],
                "after_state_sha256": oracle_obs["after_state_sha256"],
                "control_variant": control_variant,
                "control_refuted_reason": control_obs["target_reason"],
            }
        )
    else:
        verdict = "inconclusive"
        logs.append(tracker.record_output("t0:control_did_not_refute_for_expected_reason"))

    return build_lab_report(
        input_sha256=input_sha256,
        build_variant=variant,
        budget=active_budget,
        budget_usage=tracker.to_usage_dict(),
        initial_state_sha256=initial_state_sha256,
        verdict=verdict,
        commands=commands,
        logs=logs,
        oracle_observation=oracle_obs,
        control_observation=control_obs,
        reproduced=reproduced,
        verified_effect=verified_effect,
    )


def extract_lab_candidates(scan_report: Mapping[str, Any]) -> dict[str, Any]:
    """Strict boundary extractor: validates scan schema and extracts testable candidates.

    Static findings are ALWAYS preserved strictly as `discovered` / `investigative_hint`
    (never `exploited`). Entries missing a valid `rule` or malformed are rejected at
    the boundary. Candidates require an explicit `component` and testable `precondition`.
    """
    candidates: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    discovered: list[dict[str, Any]] = []

    if not isinstance(scan_report, Mapping):
        rejected.append({"index": -1, "reason": "scan_report_not_mapping"})
        return {"candidates": candidates, "rejected": rejected, "discovered": discovered}

    raw_findings = scan_report.get("findings")
    if isinstance(raw_findings, Mapping) and isinstance(raw_findings.get("items"), list):
        items = raw_findings["items"]
    elif isinstance(raw_findings, list):
        items = raw_findings
    elif raw_findings is None:
        items = []
    else:
        rejected.append({"index": -1, "reason": "malformed_findings_container"})
        return {"candidates": candidates, "rejected": rejected, "discovered": discovered}

    for idx, entry in enumerate(items):
        if not isinstance(entry, Mapping):
            rejected.append({"index": idx, "reason": "malformed_entry_not_mapping"})
            continue

        raw_rule = entry.get("rule")
        if not isinstance(raw_rule, str) or not raw_rule.strip() or raw_rule.strip() == "unnamed_rule":
            rejected.append({"index": idx, "reason": "missing_or_invalid_rule"})
            continue
        rule = raw_rule.strip()

        raw_sev = entry.get("severity")
        severity = str(raw_sev).strip().lower() if isinstance(raw_sev, str) and raw_sev.strip() else "info"
        tool = str(entry.get("tool") or "unknown").strip() or "unknown"
        message = str(entry.get("message") or "")
        raw_ev = entry.get("evidence")
        evidence: dict[str, Any] = dict(raw_ev) if isinstance(raw_ev, Mapping) else {}

        # Preserve static finding strictly as discovered / investigative_hint (NEVER exploited).
        discovered.append(
            {
                "rule": rule,
                "severity": severity,
                "tool": tool,
                "message": redact_value(message),
                "stage": "discovered",
                "classification": "investigative_hint",
                "evidence": redact_value(evidence),
            }
        )

        # Resolve explicit component + testable precondition (entry/evidence first, then curated bridge).
        bridge = _RULE_LAB_BRIDGE.get(rule, {})
        raw_comp = entry.get("component") or evidence.get("component") or bridge.get("component")
        raw_pre = entry.get("precondition") or evidence.get("precondition") or bridge.get("precondition")
        raw_key = entry.get("override_key") or evidence.get("override_key") or bridge.get("override_key")

        component = raw_comp.strip() if isinstance(raw_comp, str) else ""
        precondition = raw_pre.strip() if isinstance(raw_pre, str) else ""
        override_key = raw_key.strip() if isinstance(raw_key, str) and raw_key.strip() else "../protected/sentinel.json"

        if not component or not precondition:
            rejected.append(
                {
                    "index": idx,
                    "rule": rule,
                    "reason": "missing_component_or_precondition",
                }
            )
            continue

        candidates.append(
            {
                "candidate_id": f"cand-{idx}-{hashlib.sha256(f'{rule}:{component}'.encode()).hexdigest()[:8]}",
                "rule": rule,
                "severity": severity,
                "tool": tool,
                "component": component,
                "precondition": precondition,
                "override_key": override_key,
                "classification": "investigative_hint",
            }
        )

    return {
        "candidates": candidates,
        "rejected": rejected,
        "discovered": discovered,
    }


def _synthetic_t1_artifact_bytes(variant: BuildVariant) -> tuple[str, bytes]:
    """Return a benign local synthetic artifact for offline `auto_deep_scan()` T1 testing."""
    if variant == "benign":
        return (
            "clean_policy.svg",
            b'<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>\n',
        )
    return (
        f"policy_probe_{variant}.svg",
        b'<svg xmlns="http://www.w3.org/2000/svg"><script>/* benign lab policy probe */</script></svg>\n',
    )


def run_t1_detection_to_oracle(
    artifact_path: str | Path | None = None,
    *,
    variant: BuildVariant = "vulnerable",
    control_variant: Literal["patched", "precondition_locked"] = "patched",
    budget: LabBudget | None = None,
    scan_budget_s: float = 5.0,
    scan_report_override: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """T1 Detection-to-Oracle Bridge: static scan -> boundary candidate extraction -> T0 oracle.

    Returns a `rewb.proof_lab.v1` report including the full trace:
    `input_sha256 -> discovered -> candidate_decision -> oracle_run -> control_run -> verdict`.
    """
    active_budget = budget or LabBudget()
    tracker = BudgetTracker(active_budget)
    logs: list[str] = []
    commands: list[dict[str, Any]] = []

    if variant not in BUILD_VARIANTS:
        logs.append(tracker.record_output(f"t1:invalid_variant:{variant}"))
        return build_lab_report(
            input_sha256="0" * 64,
            build_variant="benign",
            budget=active_budget,
            budget_usage=tracker.to_usage_dict(),
            initial_state_sha256="0" * 64,
            verdict="error",
            commands=commands,
            logs=logs,
        )

    fallback_name, fallback_bytes = _synthetic_t1_artifact_bytes(variant)

    with EphemeralLabSandbox(prefix="rewb_proof_lab_t1_") as sandbox:
        try:
            if artifact_path is not None:
                ro_artifact, input_sha256, _fp = sandbox.stage_readonly_input(artifact_path)
            else:
                syn_path = sandbox.input_ro_dir / fallback_name
                syn_path.write_bytes(fallback_bytes)
                os.chmod(syn_path, stat.S_IREAD)
                ro_artifact = syn_path
                input_sha256 = models.hash_file_sha256(syn_path) or _sha256_bytes(fallback_bytes)
        except Exception as exc:
            logs.append(tracker.record_output(f"t1:input_stage_error:{type(exc).__name__}:{exc}"))
            return build_lab_report(
                input_sha256="0" * 64,
                build_variant=variant,
                budget=active_budget,
                budget_usage=tracker.to_usage_dict(),
                initial_state_sha256="0" * 64,
                verdict="error",
                commands=commands,
                logs=logs,
            )

        # Stage 1: Static detection via lazy universal_artifact_router.auto_deep_scan()
        if scan_report_override is not None:
            scan_report = dict(scan_report_override)
            commands.append({"op": "static_scan_override", "target": ro_artifact.name})
        else:
            try:
                import universal_artifact_router  # noqa: PLC0415 -- lazy import prevents SCCs

                eff_scan_budget = max(0.5, min(float(scan_budget_s), tracker.remaining_wall_s or 0.5))
                commands.append(
                    {
                        "op": "universal_artifact_router.auto_deep_scan",
                        "target": ro_artifact.name,
                        "live_network": False,
                        "budget_s": round(eff_scan_budget, 3),
                    }
                )
                scan_report = universal_artifact_router.auto_deep_scan(
                    ro_artifact,
                    budget_s=eff_scan_budget,
                    live_network=False,
                )
            except Exception as exc:
                logs.append(tracker.record_output(f"t1:scan_error:{type(exc).__name__}:{exc}"))
                return build_lab_report(
                    input_sha256=input_sha256,
                    build_variant=variant,
                    budget=active_budget,
                    budget_usage=tracker.to_usage_dict(),
                    initial_state_sha256="0" * 64,
                    verdict="error",
                    commands=commands,
                    logs=logs,
                )

        # Stage 2: Strict boundary candidate extraction
        extracted = extract_lab_candidates(scan_report)
        discovered = extracted["discovered"]
        candidates = extracted["candidates"]
        rejected = extracted["rejected"]

        candidate_decision = {
            "total_discovered": len(discovered),
            "valid_candidate_count": len(candidates),
            "rejected_count": len(rejected),
            "selected_candidate": candidates[0] if candidates else None,
            "rejected": rejected,
        }
        logs.append(
            tracker.record_output(
                f"t1:extracted:discovered={len(discovered)}:candidates={len(candidates)}:rejected={len(rejected)}"
            )
        )

        # No valid candidates -> always not_tried (absence of static finding is NOT negative oracle proof)
        if not candidates:
            verdict: VerdictStatus = "not_tried"
            trace = {
                "input_sha256": input_sha256,
                "discovered": discovered,
                "candidate_decision": candidate_decision,
                "oracle_run": None,
                "control_run": None,
                "verdict": verdict,
            }
            return build_lab_report(
                input_sha256=input_sha256,
                build_variant=variant,
                budget=active_budget,
                budget_usage=tracker.to_usage_dict(),
                initial_state_sha256="0" * 64,
                verdict=verdict,
                commands=commands,
                logs=logs,
                discovered=discovered,
                limits={
                    "no_static_candidate_extracted": "absence of a static finding is not negative oracle proof",
                    "t1_verdict_semantics": "not_tried when oracle was never executed",
                },
                extra={"trace": trace},
            )

        # Stage 3: Feed selected candidate into T0 neutral oracle harness
        selected = candidates[0]
        if tracker.is_exhausted():
            verdict = "inconclusive"
            trace = {
                "input_sha256": input_sha256,
                "discovered": discovered,
                "candidate_decision": candidate_decision,
                "oracle_run": None,
                "control_run": None,
                "verdict": verdict,
            }
            return build_lab_report(
                input_sha256=input_sha256,
                build_variant=variant,
                budget=active_budget,
                budget_usage=tracker.to_usage_dict(),
                initial_state_sha256="0" * 64,
                verdict=verdict,
                commands=commands,
                logs=logs,
                discovered=discovered,
                extra={"trace": trace},
            )

        rem_wall = max(0.25, tracker.remaining_wall_s)
        t0_budget = LabBudget(
            max_attempts=active_budget.max_attempts,
            max_wall_s=rem_wall,
            max_output_bytes=active_budget.max_output_bytes,
        )
        t0_report = run_t0_single_check(
            variant=variant,
            control_variant=control_variant,
            budget=t0_budget,
            input_path=ro_artifact,
            override_key=str(selected["override_key"]),
            allow_policy_override=(variant != "precondition_locked"),
            require_control=(variant == "vulnerable"),
        )

    final_verdict: VerdictStatus = t0_report["verdict"]
    t0_usage = t0_report["budget"]["usage"]
    merged_usage = {
        "attempts_used": int(t0_usage["attempts_used"]),
        "wall_s": round(tracker.elapsed_s, 4),
        "output_bytes": min(active_budget.max_output_bytes, tracker.output_bytes + int(t0_usage["output_bytes"])),
        "exhausted": bool(t0_usage["exhausted"] or tracker.is_exhausted()),
        "exhaustion_reason": t0_usage["exhaustion_reason"] or tracker.exhaustion_reason(),
    }
    combined_commands = commands + list(t0_report["commands"])
    combined_logs = logs + list(t0_report["logs"])
    trace = {
        "input_sha256": input_sha256,
        "discovered": discovered,
        "candidate_decision": candidate_decision,
        "oracle_run": t0_report["oracle_observation"],
        "control_run": t0_report["control_observation"],
        "verdict": final_verdict,
    }
    return build_lab_report(
        input_sha256=input_sha256,
        build_variant=variant,
        budget=active_budget,
        budget_usage=merged_usage,
        initial_state_sha256=t0_report["initial_state_sha256"],
        verdict=final_verdict,
        commands=combined_commands,
        logs=combined_logs,
        oracle_observation=t0_report["oracle_observation"],
        control_observation=t0_report["control_observation"],
        discovered=discovered,
        reproduced=t0_report["reproduced"],
        verified_effect=t0_report["verified_effect"],
        chain_verified=t0_report["chain_verified"],
        extra={"trace": trace},
    )


def self_check() -> dict[str, Any]:
    """Offline self-check covering T0, T1, boundary rejection, budget, error, and redaction."""
    t0_start = time.perf_counter()

    # T0 checks
    t0_vuln = run_t0_single_check(variant="vulnerable", control_variant="patched")
    t0_vuln_pre = run_t0_single_check(variant="vulnerable", control_variant="precondition_locked")
    t0_patched = run_t0_single_check(variant="patched")
    t0_prelocked = run_t0_single_check(variant="precondition_locked")
    t0_error = run_t0_single_check(variant="vulnerable", inject_fault="harness_error")
    t0_budget_exhausted = run_t0_single_check(
        variant="vulnerable",
        budget=LabBudget(max_attempts=2, max_wall_s=5.0, max_output_bytes=4096),
        simulate_retries=2,
    )

    # T1 checks (all 4 cases)
    t1_vuln = run_t1_detection_to_oracle(variant="vulnerable", control_variant="patched")
    t1_patched = run_t1_detection_to_oracle(variant="patched")
    t1_benign = run_t1_detection_to_oracle(variant="benign")
    t1_prelocked = run_t1_detection_to_oracle(variant="precondition_locked")

    # Boundary extractor rejection check
    malformed_scan = {
        "findings": {
            "items": [
                "not_a_dict",
                {"severity": "high", "message": "missing rule"},
                {"rule": "unnamed_rule", "severity": "low"},
                {"rule": "custom.no_bridge", "severity": "medium", "message": "no component or precondition"},
                {
                    "rule": "custom.explicit_ok",
                    "severity": "high",
                    "component": "policy_config_normalizer",
                    "precondition": "allow_policy_override==True",
                },
            ]
        }
    }
    ext = extract_lab_candidates(malformed_scan)

    # Redaction check
    redacted_sample = redact_value(
        {
            "api_key": "synthetic_raw_key_12345",
            "cmd": f"run {os.path.expanduser('~')}/secret.txt Bearer synthetic_secret_token_999",
        }
    )

    all_reports = [
        t0_vuln,
        t0_vuln_pre,
        t0_patched,
        t0_prelocked,
        t0_error,
        t0_budget_exhausted,
        t1_vuln,
        t1_patched,
        t1_benign,
        t1_prelocked,
        redacted_sample,
    ]
    serialized = json.dumps(all_reports)
    home = os.path.expanduser("~")
    tmp = tempfile.gettempdir()
    pii_and_secret_clean = (
        home not in serialized
        and home.replace("\\", "/") not in serialized
        and tmp not in serialized
        and tmp.replace("\\", "/") not in serialized
        and "synthetic_raw_key_12345" not in serialized
        and "synthetic_secret_token_999" not in serialized
        and "redacted:hmac-sha256:" in serialized
    )

    checks = {
        "t0_vuln_confirmed": (
            t0_vuln["verdict"] == "confirmed"
            and t0_vuln["oracle_observation"]["triggered"] is True
            and t0_vuln["oracle_observation"]["oracle_isolated"] is True
            and t0_vuln["control_observation"]["triggered"] is False
            and len(t0_vuln["verified_effect"]) == 1
        ),
        "t0_vuln_precondition_control_confirmed": t0_vuln_pre["verdict"] == "confirmed",
        "t0_patched_refuted": t0_patched["verdict"] == "refuted" and not t0_patched["verified_effect"],
        "t0_prelocked_refuted": (
            t0_prelocked["verdict"] == "refuted"
            and t0_prelocked["oracle_observation"]["target_reason"] == "precondition_locked:allow_policy_override=False"
        ),
        "t0_harness_exception_is_error": t0_error["verdict"] == "error",
        "t0_budget_exhaustion_is_inconclusive": (
            t0_budget_exhausted["verdict"] == "inconclusive"
            and t0_budget_exhausted["budget"]["usage"]["exhausted"] is True
        ),
        "t1_vuln_confirmed_with_trace": (
            t1_vuln["verdict"] == "confirmed"
            and len(t1_vuln["discovered"]) >= 1
            and all(d.get("classification") == "investigative_hint" for d in t1_vuln["discovered"])
            and len(t1_vuln["reproduced"]) == 1
            and len(t1_vuln["verified_effect"]) == 1
            and t1_vuln["chain_verified"] == []
            and t1_vuln["trace"]["verdict"] == "confirmed"
        ),
        "t1_patched_refuted": (
            t1_patched["verdict"] == "refuted"
            and len(t1_patched["discovered"]) >= 1
            and t1_patched["verified_effect"] == []
        ),
        "t1_benign_not_tried": (
            t1_benign["verdict"] == "not_tried"
            and t1_benign["discovered"] == []
            and t1_benign["verified_effect"] == []
        ),
        "t1_prelocked_refuted": (
            t1_prelocked["verdict"] == "refuted"
            and t1_prelocked["verified_effect"] == []
        ),
        "boundary_extractor_rejects_malformed": (
            len(ext["candidates"]) == 1
            and ext["candidates"][0]["rule"] == "custom.explicit_ok"
            and len(ext["rejected"]) == 4
            and all(d.get("classification") == "investigative_hint" for d in ext["discovered"])
        ),
        "schema_and_integrity_note_ok": (
            t1_vuln["schema_version"] == SCHEMA_VERSION
            and t1_vuln["integrity_note"] == INTEGRITY_NOTE
        ),
        "pii_and_secret_redaction_clean": pii_and_secret_clean,
    }
    passed = all(checks.values())
    return {
        "schema_version": SCHEMA_VERSION,
        "head_sha": resolve_head_sha(),
        "pass": passed,
        "PASS": passed,
        "elapsed_s": round(time.perf_counter() - t0_start, 3),
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="T0/T1 local proof-of-effect lab harness")
    parser.add_argument("--self-check", action="store_true", help="Run offline self-check and print JSON + PASS=True")
    args = parser.parse_args(argv)
    if args.self_check:
        res = self_check()
        print(json.dumps(res, indent=2, sort_keys=True))
        print(f"PASS={res['PASS']}")
        return 0 if res["PASS"] else 1
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
