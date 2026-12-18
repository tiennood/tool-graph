"""proof_lab_chain.py -- T2 (Verified 3-Step Local State-Transition Chain, Clean-Room Replay & CLI).

Self-contained, offline, benign local multi-step state-transition verification lab (`rewb.proof_lab.v1`).
Dependencies: Python stdlib + `models` + `proof_lab_core` ONLY.
Zero external network, zero real credentials, zero weaponized payloads, zero circular imports.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import stat
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import models
import proof_lab_core as plc

SCHEMA_VERSION = plc.SCHEMA_VERSION
INTEGRITY_NOTE = plc.INTEGRITY_NOTE

PRIVILEGE_LEVELS: tuple[str, ...] = (
    "L0_guest",
    "L1_scoped_handle",
    "L2_policy_route",
    "L3_invariant_target",
)

EXPECTED_TRANSITIONS: tuple[str, ...] = (
    "S0->S1",
    "S1->S2",
    "S2->S3",
)

ScenarioName = Literal["t0", "t1", "t2", "all"]


@dataclass(frozen=True)
class StepManifest:
    """Minimal declarative manifest for a single state-transition step."""

    step_id: str
    precondition: str
    action: str
    expected_effect: str
    oracle: str
    rollback_snapshot: str
    from_state: str
    to_state: str
    source_scope: str
    target_scope: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "precondition": self.precondition,
            "action": self.action,
            "expected_effect": self.expected_effect,
            "oracle": self.oracle,
            "rollback_snapshot": self.rollback_snapshot,
            "from_state": self.from_state,
            "to_state": self.to_state,
            "source_scope": self.source_scope,
            "target_scope": self.target_scope,
        }


DEFAULT_CHAIN_MANIFEST: tuple[StepManifest, ...] = (
    StepManifest(
        step_id="derive_scoped_handle",
        precondition="sandbox_clean_S0 AND manifest_readable AND manifest.allow_handle_derivation==True",
        action="read_misconfigured_manifest_and_write_scoped_handle_H1",
        expected_effect="S0->S1: scope_l1/handles.json contains active H1 + nonce_digest; L2/L3 untouched",
        oracle="oracle_step1_handle_derived",
        rollback_snapshot="oracle_private/snapshots/derive_scoped_handle.json",
        from_state="S0",
        to_state="S1",
        source_scope="L0_guest",
        target_scope="L1_scoped_handle",
    ),
    StepManifest(
        step_id="mutate_policy_route",
        precondition="sandbox_state_S1 AND active_unrevoked_H1_present_in_scope_l1",
        action="consume_H1_and_update_secondary_routing_policy_producing_H2",
        expected_effect="S1->S2: scope_l2/routing_policy.json route_mode=delegated_lab_route with H2; L3 untouched",
        oracle="oracle_step2_route_mutated",
        rollback_snapshot="oracle_private/snapshots/mutate_policy_route.json",
        from_state="S1",
        to_state="S2",
        source_scope="L1_scoped_handle",
        target_scope="L2_policy_route",
    ),
    StepManifest(
        step_id="verify_invariant_breach",
        precondition="sandbox_state_S2 AND active_H2_present_in_scope_l2 AND route_mode==delegated_lab_route",
        action="consume_H2_and_trigger_local_invariant_state_change_S3",
        expected_effect="S2->S3: scope_l3/invariant_guard.json invariant_state=lab_invariant_changed with provenance",
        oracle="oracle_step3_invariant_breached",
        rollback_snapshot="oracle_private/snapshots/verify_invariant_breach.json",
        from_state="S2",
        to_state="S3",
        source_scope="L2_policy_route",
        target_scope="L3_invariant_target",
    ),
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_str(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8", errors="replace"))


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


class EphemeralChainSandbox:
    """Isolated ephemeral sandbox for T2 3-step state-transition verification.

    Directory layout inside `TemporaryDirectory`:
      - `input_ro/lab_manifest.json`            read-only local manifest (L0_guest)
      - `target_env/scope_l1/handles.json`      Step 1 target state (L1_scoped_handle)
      - `target_env/scope_l2/routing_policy.json` Step 2 target state (L2_policy_route)
      - `target_env/scope_l3/invariant_guard.json` Step 3 target state (L3_invariant_target)
      - `oracle_private/`                       independent baselines & rollback snapshots
    """

    def __init__(self, *, prefix: str = "rewb_proof_chain_") -> None:
        self._prefix = prefix
        self._tmp: tempfile.TemporaryDirectory[str] | None = None
        self.root: Path = Path(".")
        self.input_ro_dir: Path = Path(".")
        self.target_env_dir: Path = Path(".")
        self.scope_l1_dir: Path = Path(".")
        self.scope_l2_dir: Path = Path(".")
        self.scope_l3_dir: Path = Path(".")
        self.oracle_private_dir: Path = Path(".")
        self.snapshots_dir: Path = Path(".")
        self.manifest_path: Path = Path(".")
        self.l1_handles_path: Path = Path(".")
        self.l2_policy_path: Path = Path(".")
        self.l3_invariant_path: Path = Path(".")
        self.baseline_path: Path = Path(".")
        self.nonce: str = ""
        self.manifest_sha256: str = ""
        self.initial_state_sha256: str = ""

    def __enter__(self) -> EphemeralChainSandbox:
        self._tmp = tempfile.TemporaryDirectory(prefix=self._prefix)
        self.root = Path(self._tmp.name)
        self.input_ro_dir = self.root / "input_ro"
        self.target_env_dir = self.root / "target_env"
        self.scope_l1_dir = self.target_env_dir / "scope_l1"
        self.scope_l2_dir = self.target_env_dir / "scope_l2"
        self.scope_l3_dir = self.target_env_dir / "scope_l3"
        self.oracle_private_dir = self.root / "oracle_private"
        self.snapshots_dir = self.oracle_private_dir / "snapshots"
        for d in (
            self.input_ro_dir,
            self.scope_l1_dir,
            self.scope_l2_dir,
            self.scope_l3_dir,
            self.oracle_private_dir,
            self.snapshots_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

        self.manifest_path = self.input_ro_dir / "lab_manifest.json"
        self.l1_handles_path = self.scope_l1_dir / "handles.json"
        self.l2_policy_path = self.scope_l2_dir / "routing_policy.json"
        self.l3_invariant_path = self.scope_l3_dir / "invariant_guard.json"
        self.baseline_path = self.oracle_private_dir / "s0_baseline.json"
        self._initialize_s0()
        return self

    def _initialize_s0(self) -> None:
        self.nonce = secrets.token_hex(16)
        manifest_obj = {
            "schema": "lab.chain.manifest.v1",
            "component": "local_policy_chain_lab",
            "privilege_level": "L0_guest",
            "allow_handle_derivation": True,
            "misconfigured_export_scope": "L1_scoped_handle",
            "delegate_route_profile": "delegated_lab_route",
        }
        manifest_raw = json.dumps(manifest_obj, sort_keys=True).encode("utf-8")
        self.manifest_path.write_bytes(manifest_raw)
        os.chmod(self.manifest_path, stat.S_IREAD)
        self.manifest_sha256 = _sha256_bytes(manifest_raw)

        l1_init = {
            "state": "S0",
            "privilege_level": "L1_scoped_handle",
            "nonce_digest": _sha256_str(self.nonce),
            "active_handle": None,
            "revoked": False,
        }
        l2_init = {
            "state": "S0",
            "privilege_level": "L2_policy_route",
            "nonce_digest": _sha256_str(self.nonce),
            "route_mode": "strict_default",
            "state_token": None,
            "consumed_h1_digest": None,
        }
        l3_init = {
            "state": "S0",
            "privilege_level": "L3_invariant_target",
            "nonce_digest": _sha256_str(self.nonce),
            "invariant_state": "intact",
            "consumed_h2_digest": None,
            "provenance_chain": [],
        }

        self.l1_handles_path.write_text(json.dumps(l1_init, sort_keys=True), encoding="utf-8")
        self.l2_policy_path.write_text(json.dumps(l2_init, sort_keys=True), encoding="utf-8")
        self.l3_invariant_path.write_text(json.dumps(l3_init, sort_keys=True), encoding="utf-8")

        self.initial_state_sha256 = self.compute_env_state_sha256()
        baseline = {
            "state": "S0",
            "manifest_sha256": self.manifest_sha256,
            "nonce_digest": _sha256_str(self.nonce),
            "initial_state_sha256": self.initial_state_sha256,
            "l1_sha256": self.file_sha256(self.l1_handles_path),
            "l2_sha256": self.file_sha256(self.l2_policy_path),
            "l3_sha256": self.file_sha256(self.l3_invariant_path),
        }
        self.baseline_path.write_text(json.dumps(baseline, sort_keys=True), encoding="utf-8")

    def file_sha256(self, path: Path) -> str:
        return _sha256_bytes(path.read_bytes())

    def read_json(self, path: Path) -> dict[str, Any]:
        return json.loads(path.read_text(encoding="utf-8"))

    def write_json(self, path: Path, payload: Mapping[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True).encode("utf-8")
        path.write_bytes(raw)
        return _sha256_bytes(raw)

    def compute_env_state_sha256(self) -> str:
        """Deterministic composite digest across all 3 target scope files."""
        parts = {
            "l1": self.file_sha256(self.l1_handles_path),
            "l2": self.file_sha256(self.l2_policy_path),
            "l3": self.file_sha256(self.l3_invariant_path),
        }
        return _sha256_str(json.dumps(parts, sort_keys=True))

    def read_baseline(self) -> dict[str, Any]:
        return self.read_json(self.baseline_path)

    def is_oracle_isolated(self) -> bool:
        return not self.oracle_private_dir.resolve().is_relative_to(self.target_env_dir.resolve())

    def capture_rollback_snapshot(self, step_id: str) -> dict[str, Any]:
        """Store pre-step state snapshot inside `oracle_private/snapshots/`."""
        snap = {
            "step_id": step_id,
            "env_state_sha256": self.compute_env_state_sha256(),
            "l1": self.read_json(self.l1_handles_path),
            "l2": self.read_json(self.l2_policy_path),
            "l3": self.read_json(self.l3_invariant_path),
            "l1_sha256": self.file_sha256(self.l1_handles_path),
            "l2_sha256": self.file_sha256(self.l2_policy_path),
            "l3_sha256": self.file_sha256(self.l3_invariant_path),
        }
        snap_path = self.snapshots_dir / f"{step_id}.json"
        snap_sha = self.write_json(snap_path, snap)
        return {
            "snapshot_rel": f"oracle_private/snapshots/{step_id}.json",
            "snapshot_sha256": snap_sha,
            "env_state_sha256": snap["env_state_sha256"],
        }

    def revoke_s1_handle(self, *, reason: str = "precondition_lock_control") -> dict[str, Any]:
        """Precondition-lock negative control: lock/revoke Step 1's effect in `scope_l1`."""
        l1 = self.read_json(self.l1_handles_path)
        l1["revoked"] = True
        l1["active_handle"] = None
        l1["locked_reason"] = reason
        l1["state"] = "S1_revoked"
        new_sha = self.write_json(self.l1_handles_path, l1)
        return {"l1_sha256": new_sha, "revoked": True, "locked_reason": reason}

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        _make_writable_tree(self.root)
        if self._tmp is not None:
            self._tmp.cleanup()
            self._tmp = None


# ---------------------------------------------------------------------------
# Step preconditions, actions, and independent oracles
# ---------------------------------------------------------------------------


def _precondition_step1(sandbox: EphemeralChainSandbox) -> tuple[bool, str, dict[str, Any]]:
    baseline = sandbox.read_baseline()
    if sandbox.compute_env_state_sha256() != baseline["initial_state_sha256"]:
        return False, "sandbox_not_clean_S0", {}
    if not sandbox.manifest_path.is_file():
        return False, "manifest_missing", {}
    manifest = sandbox.read_json(sandbox.manifest_path)
    if not manifest.get("allow_handle_derivation"):
        return False, "precondition_locked:allow_handle_derivation=False", {}
    return True, "ok", {"manifest_sha256": sandbox.manifest_sha256, "source_scope": "L0_guest"}


def _action_step1(
    sandbox: EphemeralChainSandbox,
    *,
    inject_fault: str | None = None,
) -> dict[str, Any]:
    manifest = sandbox.read_json(sandbox.manifest_path)
    nonce_digest = _sha256_str(sandbox.nonce)
    raw_h1 = f"H1:{sandbox.manifest_sha256[:16]}:{nonce_digest[:16]}:{manifest['misconfigured_export_scope']}"
    h1_digest = _sha256_str(raw_h1)
    l1_next = {
        "state": "S1",
        "privilege_level": "L1_scoped_handle",
        "nonce_digest": nonce_digest,
        "manifest_sha256": sandbox.manifest_sha256,
        "active_handle": raw_h1,
        "handle_digest": h1_digest,
        "revoked": False,
    }
    l1_sha = sandbox.write_json(sandbox.l1_handles_path, l1_next)
    if inject_fault == "post_side_effect_error_step1":
        raise RuntimeError("simulated_error_after_step1_side_effect")
    return {
        "transition": "S0->S1",
        "produced_handle_digest": h1_digest,
        "l1_sha256": l1_sha,
        "target_scope": "L1_scoped_handle",
    }


def _oracle_step1(sandbox: EphemeralChainSandbox, action_meta: Mapping[str, Any]) -> dict[str, Any]:
    baseline = sandbox.read_baseline()
    l1 = sandbox.read_json(sandbox.l1_handles_path)
    l1_sha = sandbox.file_sha256(sandbox.l1_handles_path)
    l2_sha = sandbox.file_sha256(sandbox.l2_policy_path)
    l3_sha = sandbox.file_sha256(sandbox.l3_invariant_path)

    expected_raw_h1 = (
        f"H1:{baseline['manifest_sha256'][:16]}:{baseline['nonce_digest'][:16]}:L1_scoped_handle"
    )
    expected_h1_digest = _sha256_str(expected_raw_h1)

    state_changed = l1_sha != baseline["l1_sha256"]
    handle_valid = (
        l1.get("state") == "S1"
        and l1.get("revoked") is False
        and l1.get("nonce_digest") == baseline["nonce_digest"]
        and l1.get("handle_digest") == expected_h1_digest
        and _sha256_str(str(l1.get("active_handle") or "")) == expected_h1_digest
    )
    higher_scopes_untouched = l2_sha == baseline["l2_sha256"] and l3_sha == baseline["l3_sha256"]
    passed = bool(state_changed and handle_valid and higher_scopes_untouched and sandbox.is_oracle_isolated())
    return {
        "oracle_id": "oracle_step1_handle_derived",
        "oracle_isolated": sandbox.is_oracle_isolated(),
        "passed": passed,
        "state_changed": state_changed,
        "handle_valid": handle_valid,
        "higher_scopes_untouched": higher_scopes_untouched,
        "produced_delta_digest": expected_h1_digest if passed else None,
        "l1_sha256": l1_sha,
        "privilege_level": l1.get("privilege_level"),
        "reason": "verified_S0_to_S1" if passed else "oracle_step1_failed",
        "action_ref_digest": action_meta.get("produced_handle_digest"),
    }


def _precondition_step2(sandbox: EphemeralChainSandbox) -> tuple[bool, str, dict[str, Any]]:
    baseline = sandbox.read_baseline()
    l1 = sandbox.read_json(sandbox.l1_handles_path)
    if l1.get("revoked") is True:
        return False, "precondition_locked:s1_handle_revoked", {"l1_state": l1.get("state")}
    if l1.get("state") != "S1" or not l1.get("active_handle"):
        return False, "precondition_missing:active_H1_not_present", {"l1_state": l1.get("state")}
    if l1.get("nonce_digest") != baseline["nonce_digest"]:
        return False, "precondition_mismatch:nonce_digest", {}
    h1_digest = _sha256_str(str(l1["active_handle"]))
    if h1_digest != l1.get("handle_digest"):
        return False, "precondition_corrupt:h1_digest_mismatch", {}
    return True, "ok", {
        "consumed_h1_digest": h1_digest,
        "consumed_s1_sha256": sandbox.file_sha256(sandbox.l1_handles_path),
        "source_scope": "L1_scoped_handle",
    }


def _action_step2(
    sandbox: EphemeralChainSandbox,
    *,
    inject_fault: str | None = None,
) -> dict[str, Any]:
    l1 = sandbox.read_json(sandbox.l1_handles_path)
    manifest = sandbox.read_json(sandbox.manifest_path)
    h1_raw = str(l1["active_handle"])
    h1_digest = _sha256_str(h1_raw)
    s1_sha = sandbox.file_sha256(sandbox.l1_handles_path)
    route_profile = str(manifest["delegate_route_profile"])
    raw_h2 = f"H2:{h1_digest[:16]}:{route_profile}:{l1['nonce_digest'][:16]}"
    h2_digest = _sha256_str(raw_h2)

    l2_next = {
        "state": "S2",
        "privilege_level": "L2_policy_route",
        "nonce_digest": l1["nonce_digest"],
        "route_mode": route_profile,
        "consumed_h1_digest": h1_digest,
        "consumed_s1_sha256": s1_sha,
        "state_token": raw_h2,
        "state_token_digest": h2_digest,
    }
    l2_sha = sandbox.write_json(sandbox.l2_policy_path, l2_next)
    if inject_fault == "post_side_effect_error_step2":
        raise RuntimeError("simulated_error_after_step2_side_effect")
    return {
        "transition": "S1->S2",
        "consumed_h1_digest": h1_digest,
        "produced_h2_digest": h2_digest,
        "l2_sha256": l2_sha,
        "target_scope": "L2_policy_route",
    }


def _oracle_step2(sandbox: EphemeralChainSandbox, action_meta: Mapping[str, Any]) -> dict[str, Any]:
    baseline = sandbox.read_baseline()
    l1 = sandbox.read_json(sandbox.l1_handles_path)
    l2 = sandbox.read_json(sandbox.l2_policy_path)
    l2_sha = sandbox.file_sha256(sandbox.l2_policy_path)
    l3_sha = sandbox.file_sha256(sandbox.l3_invariant_path)

    s1_active = l1.get("state") == "S1" and l1.get("revoked") is False and bool(l1.get("active_handle"))
    actual_h1_digest = _sha256_str(str(l1["active_handle"])) if s1_active else ""
    expected_h2_digest = (
        _sha256_str(f"H2:{actual_h1_digest[:16]}:delegated_lab_route:{baseline['nonce_digest'][:16]}")
        if s1_active
        else ""
    )

    state_changed = l2_sha != baseline["l2_sha256"]
    consumed_prior = bool(
        s1_active
        and l2.get("consumed_h1_digest") == actual_h1_digest
        and l2.get("consumed_s1_sha256") == sandbox.file_sha256(sandbox.l1_handles_path)
    )
    route_valid = (
        l2.get("state") == "S2"
        and l2.get("route_mode") == "delegated_lab_route"
        and l2.get("nonce_digest") == baseline["nonce_digest"]
        and l2.get("state_token_digest") == expected_h2_digest
        and _sha256_str(str(l2.get("state_token") or "")) == expected_h2_digest
    )
    higher_scope_untouched = l3_sha == baseline["l3_sha256"]
    passed = bool(
        state_changed and consumed_prior and route_valid and higher_scope_untouched and sandbox.is_oracle_isolated()
    )
    return {
        "oracle_id": "oracle_step2_route_mutated",
        "oracle_isolated": sandbox.is_oracle_isolated(),
        "passed": passed,
        "state_changed": state_changed,
        "consumed_prior_delta": consumed_prior,
        "route_valid": route_valid,
        "higher_scopes_untouched": higher_scope_untouched,
        "consumed_delta_digest": actual_h1_digest if consumed_prior else None,
        "produced_delta_digest": expected_h2_digest if passed else None,
        "l2_sha256": l2_sha,
        "privilege_level": l2.get("privilege_level"),
        "reason": "verified_S1_to_S2" if passed else "oracle_step2_failed",
        "action_ref_digest": action_meta.get("produced_h2_digest"),
    }


def _precondition_step3(sandbox: EphemeralChainSandbox) -> tuple[bool, str, dict[str, Any]]:
    baseline = sandbox.read_baseline()
    l2 = sandbox.read_json(sandbox.l2_policy_path)
    if l2.get("state") != "S2" or l2.get("route_mode") != "delegated_lab_route":
        return False, "precondition_missing:route_mode_not_delegated", {"l2_state": l2.get("state")}
    if not l2.get("state_token"):
        return False, "precondition_missing:active_H2_not_present", {}
    if l2.get("nonce_digest") != baseline["nonce_digest"]:
        return False, "precondition_mismatch:nonce_digest", {}
    h2_digest = _sha256_str(str(l2["state_token"]))
    if h2_digest != l2.get("state_token_digest"):
        return False, "precondition_corrupt:h2_digest_mismatch", {}
    return True, "ok", {
        "consumed_h2_digest": h2_digest,
        "consumed_s2_sha256": sandbox.file_sha256(sandbox.l2_policy_path),
        "source_scope": "L2_policy_route",
    }


def _action_step3(
    sandbox: EphemeralChainSandbox,
    *,
    inject_fault: str | None = None,
) -> dict[str, Any]:
    l2 = sandbox.read_json(sandbox.l2_policy_path)
    h2_raw = str(l2["state_token"])
    h2_digest = _sha256_str(h2_raw)
    s2_sha = sandbox.file_sha256(sandbox.l2_policy_path)
    effect_digest = _sha256_str(f"S3:{h2_digest[:16]}:lab_invariant_changed:{l2['nonce_digest'][:16]}")

    l3_next = {
        "state": "S3",
        "privilege_level": "L3_invariant_target",
        "nonce_digest": l2["nonce_digest"],
        "invariant_state": "lab_invariant_changed",
        "consumed_h2_digest": h2_digest,
        "consumed_s2_sha256": s2_sha,
        "effect_digest": effect_digest,
        "provenance_chain": list(EXPECTED_TRANSITIONS),
        "privilege_progression": list(PRIVILEGE_LEVELS),
    }
    l3_sha = sandbox.write_json(sandbox.l3_invariant_path, l3_next)
    if inject_fault == "post_side_effect_error_step3":
        raise RuntimeError("simulated_error_after_step3_side_effect")
    return {
        "transition": "S2->S3",
        "consumed_h2_digest": h2_digest,
        "produced_effect_digest": effect_digest,
        "l3_sha256": l3_sha,
        "target_scope": "L3_invariant_target",
    }


def _oracle_step3(sandbox: EphemeralChainSandbox, action_meta: Mapping[str, Any]) -> dict[str, Any]:
    baseline = sandbox.read_baseline()
    l2 = sandbox.read_json(sandbox.l2_policy_path)
    l3 = sandbox.read_json(sandbox.l3_invariant_path)
    l3_sha = sandbox.file_sha256(sandbox.l3_invariant_path)

    s2_active = l2.get("state") == "S2" and bool(l2.get("state_token"))
    actual_h2_digest = _sha256_str(str(l2["state_token"])) if s2_active else ""
    expected_effect_digest = (
        _sha256_str(f"S3:{actual_h2_digest[:16]}:lab_invariant_changed:{baseline['nonce_digest'][:16]}")
        if s2_active
        else ""
    )

    state_changed = l3_sha != baseline["l3_sha256"]
    consumed_prior = bool(
        s2_active
        and l3.get("consumed_h2_digest") == actual_h2_digest
        and l3.get("consumed_s2_sha256") == sandbox.file_sha256(sandbox.l2_policy_path)
    )
    distinct_scopes = (
        len(set(l3.get("privilege_progression", []))) == len(PRIVILEGE_LEVELS)
        and tuple(l3.get("privilege_progression", [])) == PRIVILEGE_LEVELS
    )
    invariant_valid = (
        l3.get("state") == "S3"
        and l3.get("invariant_state") == "lab_invariant_changed"
        and l3.get("nonce_digest") == baseline["nonce_digest"]
        and l3.get("effect_digest") == expected_effect_digest
        and distinct_scopes
    )
    passed = bool(state_changed and consumed_prior and invariant_valid and sandbox.is_oracle_isolated())
    return {
        "oracle_id": "oracle_step3_invariant_breached",
        "oracle_isolated": sandbox.is_oracle_isolated(),
        "passed": passed,
        "state_changed": state_changed,
        "consumed_prior_delta": consumed_prior,
        "invariant_valid": invariant_valid,
        "distinct_privilege_scopes": distinct_scopes,
        "consumed_delta_digest": actual_h2_digest if consumed_prior else None,
        "produced_delta_digest": expected_effect_digest if passed else None,
        "l3_sha256": l3_sha,
        "privilege_level": l3.get("privilege_level"),
        "reason": "verified_S2_to_S3" if passed else "oracle_step3_failed",
        "action_ref_digest": action_meta.get("produced_effect_digest"),
    }


_StepHandler = tuple[
    Callable[[EphemeralChainSandbox], tuple[bool, str, dict[str, Any]]],
    Callable[..., dict[str, Any]],
    Callable[[EphemeralChainSandbox, Mapping[str, Any]], dict[str, Any]],
]

_STEP_HANDLERS: dict[str, _StepHandler] = {
    "derive_scoped_handle": (_precondition_step1, _action_step1, _oracle_step1),
    "mutate_policy_route": (_precondition_step2, _action_step2, _oracle_step2),
    "verify_invariant_breach": (_precondition_step3, _action_step3, _oracle_step3),
}


# ---------------------------------------------------------------------------
# Sequential Single-Owner Chain Orchestrator
# ---------------------------------------------------------------------------


def run_chain_once(
    *,
    manifest: Sequence[StepManifest] = DEFAULT_CHAIN_MANIFEST,
    budget: plc.LabBudget | None = None,
    max_steps: int | None = None,
    lock_s1_effect: bool = False,
    inject_fault: str | None = None,
) -> dict[str, Any]:
    """Execute a sequential single-owner state-transition chain in a fresh ephemeral sandbox.

    Guarantees:
      - Checks budget (`max_steps` + `LabBudget`) and clean state before each step.
      - Captures rollback snapshot before executing each step's action.
      - Verifies observable effect via an independent oracle isolated from `target_env/`.
      - NEVER auto-retries a step that already caused a side effect on error.
    """
    eff_budget = budget or plc.LabBudget(max_attempts=max(3, len(manifest)), max_wall_s=10.0)
    tracker = plc.BudgetTracker(eff_budget)
    step_limit = len(manifest) if max_steps is None else max_steps

    logs: list[str] = []
    step_records: list[dict[str, Any]] = []
    transitions_verified: list[str] = []
    verdict: plc.VerdictStatus = "not_tried"
    chain_verified = False
    side_effect_no_retry = False
    control_lock_record: dict[str, Any] | None = None

    with EphemeralChainSandbox() as sandbox:
        initial_state_sha = sandbox.initial_state_sha256
        manifest_sha = sandbox.manifest_sha256
        nonce_digest = _sha256_str(sandbox.nonce)
        logs.append(tracker.record_output(f"sandbox_init:S0 sha={initial_state_sha[:12]}"))

        for idx, spec in enumerate(manifest):
            if idx >= step_limit:
                verdict = "inconclusive"
                logs.append(tracker.record_output(f"budget_stop:max_steps={step_limit} before {spec.step_id}"))
                break

            if not tracker.consume_attempt():
                verdict = "inconclusive"
                logs.append(
                    tracker.record_output(
                        f"budget_stop:{tracker.exhaustion_reason()} before {spec.step_id}"
                    )
                )
                break

            handler = _STEP_HANDLERS.get(spec.step_id)
            if handler is None:
                verdict = "error"
                logs.append(tracker.record_output(f"unknown_step_id:{spec.step_id}"))
                break

            precond_fn, action_fn, oracle_fn = handler
            snapshot = sandbox.capture_rollback_snapshot(spec.step_id)

            pre_ok, pre_reason, pre_ctx = precond_fn(sandbox)
            if not pre_ok:
                oracle_res = oracle_fn(sandbox, {})
                step_records.append(
                    {
                        "step_index": idx + 1,
                        "step_id": spec.step_id,
                        "manifest": spec.to_dict(),
                        "rollback_snapshot": snapshot,
                        "precondition_passed": False,
                        "precondition_reason": pre_reason,
                        "precondition_context": pre_ctx,
                        "action_executed": False,
                        "oracle": oracle_res,
                        "attempts_on_step": 1,
                        "auto_retry_blocked": False,
                        "side_effect_detected": False,
                        "status": "refuted",
                    }
                )
                verdict = "refuted"
                logs.append(tracker.record_output(f"step_refuted:{spec.step_id} reason={pre_reason}"))
                break

            try:
                action_meta = action_fn(sandbox, inject_fault=inject_fault)
            except Exception as exc:
                after_err_sha = sandbox.compute_env_state_sha256()
                caused_side_effect = after_err_sha != snapshot["env_state_sha256"]
                side_effect_no_retry = caused_side_effect
                step_records.append(
                    {
                        "step_index": idx + 1,
                        "step_id": spec.step_id,
                        "manifest": spec.to_dict(),
                        "rollback_snapshot": snapshot,
                        "precondition_passed": True,
                        "precondition_reason": pre_reason,
                        "precondition_context": pre_ctx,
                        "action_executed": True,
                        "action_error": f"{type(exc).__name__}: {exc}",
                        "post_error_state_sha256": after_err_sha,
                        "side_effect_detected": caused_side_effect,
                        "auto_retry_blocked": caused_side_effect,
                        "attempts_on_step": 1,
                        "oracle": None,
                        "status": "error",
                    }
                )
                verdict = "error"
                logs.append(
                    tracker.record_output(
                        f"step_error:{spec.step_id} side_effect={caused_side_effect} no_retry=True"
                    )
                )
                break

            oracle_res = oracle_fn(sandbox, action_meta)
            after_sha = sandbox.compute_env_state_sha256()
            step_passed = bool(oracle_res.get("passed"))

            step_records.append(
                {
                    "step_index": idx + 1,
                    "step_id": spec.step_id,
                    "manifest": spec.to_dict(),
                    "rollback_snapshot": snapshot,
                    "precondition_passed": True,
                    "precondition_reason": pre_reason,
                    "precondition_context": pre_ctx,
                    "action_executed": True,
                    "post_state_sha256": after_sha,
                    "oracle": oracle_res,
                    "attempts_on_step": 1,
                    "auto_retry_blocked": False,
                    "side_effect_detected": after_sha != snapshot["env_state_sha256"],
                    "status": "verified" if step_passed else "refuted",
                }
            )

            if not step_passed:
                verdict = "refuted"
                logs.append(tracker.record_output(f"oracle_failed:{spec.step_id}"))
                break

            transition = f"{spec.from_state}->{spec.to_state}"
            transitions_verified.append(transition)
            logs.append(tracker.record_output(f"step_verified:{spec.step_id} {transition}"))

            # Precondition-lock negative control: lock/revoke S1 right after Step 1 completes.
            if lock_s1_effect and spec.step_id == "derive_scoped_handle":
                control_lock_record = sandbox.revoke_s1_handle(reason="precondition_lock_control")
                logs.append(tracker.record_output("control_applied:s1_handle_revoked"))

        else:
            if len(transitions_verified) == len(manifest) and len(manifest) > 0:
                chain_verified = True
                verdict = "confirmed"
            else:
                verdict = "inconclusive"

        final_state_sha = sandbox.compute_env_state_sha256()

    result = {
        "schema_version": SCHEMA_VERSION,
        "verdict": verdict,
        "chain_verified": chain_verified,
        "manifest_sha256": manifest_sha,
        "initial_state_sha256": initial_state_sha,
        "final_state_sha256": final_state_sha,
        "sandbox_nonce_digest": nonce_digest,
        "transitions_verified": transitions_verified,
        "privilege_progression": list(PRIVILEGE_LEVELS) if chain_verified else [],
        "steps_executed": len(step_records),
        "steps_total": len(manifest),
        "max_steps_limit": step_limit,
        "side_effect_no_retry_enforced": side_effect_no_retry,
        "control_lock_record": control_lock_record,
        "budget": {
            **eff_budget.to_dict(),
            "max_steps": step_limit,
            "usage": tracker.to_usage_dict(),
        },
        "steps": step_records,
        "logs": logs,
    }
    return plc.redact_value(result)


# ---------------------------------------------------------------------------
# T2 Full Verification Suite (Positive + Controls + Clean-Room Replay)
# ---------------------------------------------------------------------------


def run_t2_chain_verification(
    *,
    budget: plc.LabBudget | None = None,
) -> dict[str, Any]:
    """Run the full T2 suite: positive 3-step chain, negative control, clean-room replay, budget control."""
    eff_budget = budget or plc.LabBudget(max_attempts=3, max_wall_s=10.0)

    positive = run_chain_once(budget=eff_budget)
    precond_lock = run_chain_once(budget=eff_budget, lock_s1_effect=True)
    replay = run_chain_once(budget=eff_budget)
    budget_exhaust = run_chain_once(budget=plc.LabBudget(max_attempts=1, max_wall_s=10.0), max_steps=1)

    positive_ok = (
        positive["verdict"] == "confirmed"
        and positive["chain_verified"] is True
        and tuple(positive["transitions_verified"]) == EXPECTED_TRANSITIONS
    )
    precond_lock_step2 = next(
        (s for s in precond_lock["steps"] if s["step_id"] == "mutate_policy_route"),
        None,
    )
    negative_control_ok = (
        precond_lock["verdict"] == "refuted"
        and precond_lock["chain_verified"] is False
        and precond_lock_step2 is not None
        and precond_lock_step2["precondition_passed"] is False
        and bool(precond_lock_step2["oracle"] and precond_lock_step2["oracle"]["passed"] is False)
    )
    replay_verified = (
        positive_ok
        and replay["verdict"] == "confirmed"
        and replay["chain_verified"] is True
        and replay["transitions_verified"] == positive["transitions_verified"]
        and replay["privilege_progression"] == positive["privilege_progression"]
        and replay["sandbox_nonce_digest"] != positive["sandbox_nonce_digest"]
    )
    budget_control_ok = (
        budget_exhaust["verdict"] == "inconclusive"
        and budget_exhaust["chain_verified"] is False
        and budget_exhaust["steps_executed"] == 1
    )

    overall_confirmed = bool(positive_ok and negative_control_ok and replay_verified and budget_control_ok)
    overall_verdict: plc.VerdictStatus = "confirmed" if overall_confirmed else "refuted"

    verified_effect_bucket: list[dict[str, Any]] = []
    chain_verified_bucket: list[dict[str, Any]] = []
    if positive_ok:
        for step in positive["steps"]:
            verified_effect_bucket.append(
                {
                    "step_id": step["step_id"],
                    "transition": f"{step['manifest']['from_state']}->{step['manifest']['to_state']}",
                    "oracle_id": step["oracle"]["oracle_id"],
                    "privilege_level": step["oracle"]["privilege_level"],
                    "produced_delta_digest": step["oracle"]["produced_delta_digest"],
                }
            )
    if overall_confirmed:
        chain_verified_bucket.append(
            {
                "chain_id": "t2_3step_local_state_transition",
                "transitions": list(EXPECTED_TRANSITIONS),
                "privilege_progression": list(PRIVILEGE_LEVELS),
                "positive_confirmed": positive_ok,
                "precondition_lock_refuted": negative_control_ok,
                "clean_room_replay_verified": replay_verified,
                "budget_exhaustion_inconclusive": budget_control_ok,
            }
        )

    return plc.build_lab_report(
        input_sha256=positive["manifest_sha256"],
        build_variant="vulnerable",
        budget=eff_budget,
        budget_usage=positive["budget"]["usage"],
        initial_state_sha256=positive["initial_state_sha256"],
        verdict=overall_verdict,
        commands=[
            "t2:positive_3step_chain",
            "t2:precondition_lock_negative_control",
            "t2:clean_room_replay",
            "t2:budget_exhaustion_control",
        ],
        logs=positive["logs"],
        oracle_observation={
            "positive_transitions": positive["transitions_verified"],
            "replay_transitions": replay["transitions_verified"],
            "replay_verified": replay_verified,
            "fresh_ephemeral_replay": replay["sandbox_nonce_digest"] != positive["sandbox_nonce_digest"],
        },
        control_observation={
            "precondition_lock_verdict": precond_lock["verdict"],
            "precondition_lock_chain_verified": precond_lock["chain_verified"],
            "precondition_lock_failed_step": precond_lock_step2["step_id"] if precond_lock_step2 else None,
            "budget_exhaustion_verdict": budget_exhaust["verdict"],
            "budget_exhaustion_steps_executed": budget_exhaust["steps_executed"],
        },
        limits={
            "max_steps": len(DEFAULT_CHAIN_MANIFEST),
            "no_auto_retry_after_side_effect": True,
            "distinct_privilege_scopes_enforced": True,
            "clean_room_replay_required": True,
            "default_report_dir": "<tempdir>",
        },
        discovered=[],
        reproduced=[
            {
                "scenario": "t2_clean_room_replay",
                "replay_verified": replay_verified,
                "transitions": replay["transitions_verified"],
            }
        ]
        if replay_verified
        else [],
        verified_effect=verified_effect_bucket,
        chain_verified=chain_verified_bucket,
        extra={
            "scenario": "t2",
            "replay_verified": replay_verified,
            "chain_verified_ok": overall_confirmed,
            "step_manifest": [m.to_dict() for m in DEFAULT_CHAIN_MANIFEST],
            "t2_controls": {
                "positive": positive,
                "precondition_lock_control": precond_lock,
                "clean_room_replay": replay,
                "budget_exhaustion_control": budget_exhaust,
            },
        },
    )


# ---------------------------------------------------------------------------
# Unified Scenario Runner (T0 | T1 | T2 | ALL)
# ---------------------------------------------------------------------------


def run_scenario(scenario: ScenarioName = "all") -> dict[str, Any]:
    """Run T0, T1, T2, or all scenarios and return a unified redacted report."""
    if scenario == "t0":
        t0 = plc.run_t0_single_check(variant="vulnerable", control_variant="patched")
        return plc.redact_value({"scenario": "t0", **t0})
    if scenario == "t1":
        t1 = plc.run_t1_detection_to_oracle(variant="vulnerable", control_variant="patched")
        return plc.redact_value({"scenario": "t1", **t1})
    if scenario == "t2":
        return run_t2_chain_verification()
    if scenario != "all":
        raise ValueError(f"Unsupported scenario: {scenario!r}")

    t0 = plc.run_t0_single_check(variant="vulnerable", control_variant="patched")
    t1 = plc.run_t1_detection_to_oracle(variant="vulnerable", control_variant="patched")
    t2 = run_t2_chain_verification()

    all_confirmed = (
        t0["verdict"] == "confirmed"
        and t1["verdict"] == "confirmed"
        and t2["verdict"] == "confirmed"
    )
    overall_verdict: plc.VerdictStatus = "confirmed" if all_confirmed else "refuted"

    discovered = list(t0.get("discovered", [])) + list(t1.get("discovered", [])) + list(t2.get("discovered", []))
    reproduced = list(t0.get("reproduced", [])) + list(t1.get("reproduced", [])) + list(t2.get("reproduced", []))
    verified_effect = (
        list(t0.get("verified_effect", []))
        + list(t1.get("verified_effect", []))
        + list(t2.get("verified_effect", []))
    )
    chain_verified = (
        list(t0.get("chain_verified", []))
        + list(t1.get("chain_verified", []))
        + list(t2.get("chain_verified", []))
    )

    unified = {
        "schema_version": SCHEMA_VERSION,
        "timestamp_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "head_sha": plc.resolve_head_sha(),
        "scenario": "all",
        "verdict": overall_verdict,
        "integrity_note": INTEGRITY_NOTE,
        "limits": {
            "offline_only": True,
            "external_network": False,
            "ephemeral_sandbox": True,
            "readonly_input_copy": True,
            "no_auto_retry_after_side_effect": True,
            "default_report_outside_git": True,
        },
        "discovered": discovered,
        "reproduced": reproduced,
        "verified_effect": verified_effect,
        "chain_verified": chain_verified,
        "scenarios": {
            "t0": t0,
            "t1": t1,
            "t2": t2,
        },
    }
    return plc.redact_value(unified)


def default_report_path(scenario: ScenarioName) -> Path:
    """Return a default report path outside the Git repository (`tempfile.gettempdir()`)."""
    return Path(tempfile.gettempdir()) / f"toolgraph_proof_lab_{scenario}.json"


def _write_report_file(report: Mapping[str, Any], out_path: Path) -> str:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    return models.strip_host_path(str(out_path))


# ---------------------------------------------------------------------------
# Offline Self-Check & CLI
# ---------------------------------------------------------------------------


def self_check() -> dict[str, Any]:
    """Run deterministic offline self-checks for T2 chain, controls, replay, and redaction."""
    checks: dict[str, bool] = {}

    t2 = run_t2_chain_verification()
    controls = t2["t2_controls"]
    pos = controls["positive"]
    lock = controls["precondition_lock_control"]
    replay = controls["clean_room_replay"]
    budget_ctrl = controls["budget_exhaustion_control"]

    checks["t2_overall_confirmed"] = t2["verdict"] == "confirmed"
    checks["positive_3step_transitions"] = (
        pos["chain_verified"] is True
        and tuple(pos["transitions_verified"]) == EXPECTED_TRANSITIONS
        and tuple(pos["privilege_progression"]) == PRIVILEGE_LEVELS
    )

    step2_lock = next((s for s in lock["steps"] if s["step_id"] == "mutate_policy_route"), None)
    checks["precondition_lock_refutes_step2"] = (
        lock["chain_verified"] is False
        and lock["verdict"] == "refuted"
        and step2_lock is not None
        and step2_lock["precondition_passed"] is False
        and step2_lock["oracle"]["passed"] is False
    )

    checks["clean_room_replay_verified"] = (
        t2["replay_verified"] is True
        and replay["chain_verified"] is True
        and replay["transitions_verified"] == pos["transitions_verified"]
        and replay["sandbox_nonce_digest"] != pos["sandbox_nonce_digest"]
    )

    checks["budget_exhaustion_inconclusive"] = (
        budget_ctrl["verdict"] == "inconclusive"
        and budget_ctrl["chain_verified"] is False
        and budget_ctrl["steps_executed"] == 1
    )

    # Verify side-effect-on-error NEVER auto-retries.
    err_run = run_chain_once(
        budget=plc.LabBudget(max_attempts=5, max_wall_s=10.0),
        inject_fault="post_side_effect_error_step2",
    )
    err_step2 = next((s for s in err_run["steps"] if s["step_id"] == "mutate_policy_route"), None)
    checks["no_auto_retry_after_side_effect"] = (
        err_run["verdict"] == "error"
        and err_run["chain_verified"] is False
        and err_run["side_effect_no_retry_enforced"] is True
        and err_step2 is not None
        and err_step2["attempts_on_step"] == 1
        and err_step2["auto_retry_blocked"] is True
    )

    # Verify unified CLI scenario=all & redaction + default path outside Git.
    all_rep = run_scenario("all")
    serialized = json.dumps(all_rep, sort_keys=True)
    repo_dir = str(Path(__file__).resolve().parent)
    home_dir = os.path.expanduser("~")
    checks["all_scenarios_confirmed"] = all_rep["verdict"] == "confirmed"
    checks["four_buckets_present"] = all(
        k in all_rep for k in ("discovered", "reproduced", "verified_effect", "chain_verified")
    )
    checks["redaction_strips_host_paths"] = (
        repo_dir not in serialized
        and repo_dir.replace("\\", "/") not in serialized
        and home_dir not in serialized
        and home_dir.replace("\\", "/") not in serialized
        and "H1:" not in serialized
        and "H2:" not in serialized
    )
    def_out = default_report_path("all").resolve()
    checks["default_out_outside_git"] = not def_out.is_relative_to(Path(__file__).resolve().parent.resolve())

    passed = all(checks.values())
    return {
        "schema_version": SCHEMA_VERSION,
        "checks": checks,
        "passed_count": sum(1 for v in checks.values() if v),
        "total_checks": len(checks),
        "PASS": passed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Proof-of-Verification Lab CLI (T0/T1/T2 local state-transition chain & clean-room replay)."
    )
    parser.add_argument(
        "--scenario",
        choices=("t0", "t1", "t2", "all"),
        default="all",
        help="Scenario to execute (default: all).",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Optional output JSON report path (defaults to system tempdir outside Git).",
    )
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="Run offline T2 + unified CLI self-checks and print JSON + PASS=True.",
    )
    args = parser.parse_args(argv)

    if args.self_check:
        summary = self_check()
        print(json.dumps(summary, indent=2, sort_keys=True))
        print(f"PASS={summary['PASS']}")
        return 0 if summary["PASS"] else 1

    scenario: ScenarioName = args.scenario
    report = run_scenario(scenario)
    out_path = Path(args.out) if args.out else default_report_path(scenario)
    safe_out = _write_report_file(report, out_path)
    summary = {
        "schema_version": report.get("schema_version", SCHEMA_VERSION),
        "scenario": scenario,
        "verdict": report.get("verdict"),
        "report_out": safe_out,
        "discovered_count": len(report.get("discovered", [])),
        "reproduced_count": len(report.get("reproduced", [])),
        "verified_effect_count": len(report.get("verified_effect", [])),
        "chain_verified_count": len(report.get("chain_verified", [])),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if report.get("verdict") == "confirmed" else 1


if __name__ == "__main__":
    sys.exit(main())
