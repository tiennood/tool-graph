"""concolic_c2_protocol_fuzzer.py -- Z3 Concolic Branch Solver & Offline Mock C2 Responder.

Layer 14 concolic trigger solver and offline C2 protocol fuzzer:
  1. Solves hidden trigger / kill-switch path constraints (magic header, epoch/date gate,
     XOR checksum, printable-ASCII byte-sum, equality/range gates) via Z3 ``BitVec``
     to synthesize concrete triggering inputs (``concolic_witness``) that unlock hidden
     Stage-2 branches -> ``concolic.trigger.hidden_branch_unlocked`` (``high``, ``T1497``).
  2. Infers a deterministic offline Mock C2 Protocol Responder schema from extracted
     endpoints and JSON keys (``{"status": "ok", "key": "valid", "payload_url": ...}``)
     to probe Stage-2 logic safely with zero network I/O ->
     ``concolic.c2.protocol_schema_inferred`` (``medium``, ``T1071``).

Zero hand-tuned weights, basename-only evidence (0 PII), zero network I/O, zero external CLI spawns.

Standalone CLI:
    python concolic_c2_protocol_fuzzer.py [<artifact>] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import importlib
import json
import re
import threading
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

__all__ = [
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "OfflineMockC2Responder",
    "analyze_concolic_c2",
    "extract_trigger_constraints_from_bytes",
    "infer_c2_protocol_schema",
    "main",
    "solve_trigger_constraints",
]

SCHEMA_VERSION = "rewb.concolic_c2.v1"
TOOL_NAME = "concolic_c2_protocol_fuzzer"

_MAX_SCAN_BYTES = 4 * 1024 * 1024
_MAX_ENDPOINTS = 16
_MAX_KEYS = 32
_DEFAULT_SOLVER_TIMEOUT_MS = 2_000
_DEFAULT_MOCK_STAGE2_URL = "http://127.0.0.1:0/mock-stage2.bin"
_DEFAULT_MOCK_EPOCH = 1_767_225_600

_URL_RE = re.compile(r"https?://[A-Za-z0-9._:-]+(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?")
_JSON_KEY_RE = re.compile(r'"([a-zA-Z_][a-zA-Z0-9_]{1,31})"\s*:')
_MAGIC_EQ_RE = re.compile(r"\bmagic\s*==\s*0x([0-9a-fA-F]{4,16})\b")
_EPOCH_GE_RE = re.compile(r"\b(?:epoch|timestamp|ts)\s*>=\s*(\d{9,11})\b")
_EPOCH_LE_RE = re.compile(r"\b(?:epoch|timestamp|ts)\s*<=\s*(\d{9,11})\b")
_XOR_EQ_RE = re.compile(
    r"\b([a-zA-Z_][a-zA-Z0-9_]{0,23})\s*\^\s*0x([0-9a-fA-F]{2,16})\s*==\s*0x([0-9a-fA-F]{2,16})\b"
)

_C2_PROTOCOL_KEYS: dict[str, Any] = {
    "status": "ok",
    "state": "active",
    "result": "ok",
    "ok": True,
    "success": True,
    "key": "valid",
    "license": "valid",
    "license_key": "valid",
    "token": "mock-session-token",
    "auth": True,
    "authenticated": True,
    "verified": True,
    "kill_switch": False,
    "enabled": True,
    "payload_url": _DEFAULT_MOCK_STAGE2_URL,
    "download_url": _DEFAULT_MOCK_STAGE2_URL,
    "stage2_url": _DEFAULT_MOCK_STAGE2_URL,
    "next_url": _DEFAULT_MOCK_STAGE2_URL,
    "update_url": _DEFAULT_MOCK_STAGE2_URL,
    "cmd": "noop_probe",
    "command": "noop_probe",
    "action": "noop_probe",
    "task": "noop_probe",
    "sleep": 0,
    "interval": 0,
    "epoch": _DEFAULT_MOCK_EPOCH,
    "timestamp": _DEFAULT_MOCK_EPOCH,
    "config": {},
}

_MOD_LOCK = threading.Lock()
_Z3_MOD: Any = False


def _get_z3() -> Any:
    global _Z3_MOD  # noqa: PLW0603
    if _Z3_MOD is not False:
        return _Z3_MOD
    with _MOD_LOCK:
        if _Z3_MOD is False:
            try:
                _Z3_MOD = importlib.import_module("z3")
            except ImportError:
                _Z3_MOD = None
    return _Z3_MOD


def _safe_basename(name: str | Path) -> str:
    raw = str(name or "memory.bin")
    base = Path(raw.replace("\\", "/")).name
    return base or "memory.bin"


def _int_to_witness_entry(val: int, bits: int) -> dict[str, Any]:
    nbytes = max(1, (bits + 7) // 8)
    mask = (1 << bits) - 1
    uval = int(val) & mask
    raw = uval.to_bytes(nbytes, "big")
    ascii_text = raw.decode("ascii") if all(0x20 <= b <= 0x7E for b in raw) else None
    entry: dict[str, Any] = {
        "bits": bits,
        "int": uval,
        "hex": f"0x{uval:0{nbytes * 2}x}",
        "bytes_hex": raw.hex(),
    }
    if ascii_text is not None:
        entry["ascii"] = ascii_text
    return entry


def _verify_witness_concrete(
    constraints: Sequence[Mapping[str, Any]],
    witness: Mapping[str, Mapping[str, Any]],
) -> bool:
    for item in constraints:
        kind = str(item.get("kind", "")).strip()
        var = str(item.get("var", "")).strip()
        if var not in witness:
            return False
        bits = int(item.get("bits", 32))
        mask = (1 << bits) - 1
        val = int(witness[var]["int"]) & mask
        if kind == "magic_header":
            expected = (
                int(str(item["expected_hex"]), 16)
                if "expected_hex" in item
                else int(item["expected_int"])
            ) & mask
            if val != expected:
                return False
        elif kind == "epoch_gate":
            min_ep = item.get("min_epoch")
            max_ep = item.get("max_epoch")
            if min_ep is not None and val < int(min_ep):
                return False
            if max_ep is not None and val > int(max_ep):
                return False
        elif kind == "xor_checksum":
            xor_mask = int(item["mask"]) & mask
            target = int(item["target"]) & mask
            add_const = int(item.get("add_const", 0)) & mask
            if (((val ^ xor_mask) + add_const) & mask) != target:
                return False
        elif kind == "byte_sum_eq":
            nbytes = max(1, bits // 8)
            raw = val.to_bytes(nbytes, "big")
            if sum(raw) != int(item["target_sum"]):
                return False
            if item.get("ascii_printable", False) and not all(0x20 <= b <= 0x7E for b in raw):
                return False
        elif kind == "eq":
            if val != (int(item["value"]) & mask):
                return False
        elif kind == "ne":
            if val == (int(item["value"]) & mask):
                return False
        elif kind == "range":
            lo = item.get("min")
            hi = item.get("max")
            if lo is not None and val < int(lo):
                return False
            if hi is not None and val > int(hi):
                return False
        else:
            return False
    return True


def solve_trigger_constraints(
    constraints: Sequence[Mapping[str, Any]],
    *,
    artifact_name: str = "trigger.bin",
    timeout_ms: int = _DEFAULT_SOLVER_TIMEOUT_MS,
) -> dict[str, Any]:
    """Solve hidden trigger/kill-switch path constraints via Z3 BitVec."""
    t0 = time.perf_counter()
    safe_name = _safe_basename(artifact_name)
    if not constraints:
        return {
            "schema_version": SCHEMA_VERSION,
            "artifact": safe_name,
            "z3_available": _get_z3() is not None,
            "status": "empty",
            "unlocked": False,
            "verified": False,
            "constraints_count": 0,
            "concolic_witness": {},
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    z3 = _get_z3()
    if z3 is None:
        return {
            "schema_version": SCHEMA_VERSION,
            "artifact": safe_name,
            "z3_available": False,
            "status": "z3_unavailable",
            "unlocked": False,
            "verified": False,
            "constraints_count": len(constraints),
            "concolic_witness": {},
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    solver = z3.Solver()
    solver.set("timeout", max(100, int(timeout_ms)))
    sym_vars: dict[str, tuple[Any, int]] = {}
    kinds_used: list[str] = []

    def _get_var(name: str, bits: int) -> Any:
        if name in sym_vars:
            return sym_vars[name][0]
        bv = z3.BitVec(name, bits)
        sym_vars[name] = (bv, bits)
        return bv

    for item in constraints:
        kind = str(item.get("kind", "")).strip()
        var_name = str(item.get("var", "")).strip()
        if not kind or not var_name:
            continue
        bits = int(item.get("bits", 64 if kind == "epoch_gate" else 32))
        if bits not in (8, 16, 32, 64):
            bits = 32
        bv = _get_var(var_name, bits)
        kinds_used.append(kind)

        if kind == "magic_header":
            expected = (
                int(str(item["expected_hex"]), 16)
                if "expected_hex" in item
                else int(item["expected_int"])
            )
            solver.add(bv == z3.BitVecVal(expected, bits))
        elif kind == "epoch_gate":
            if item.get("min_epoch") is not None:
                solver.add(z3.UGE(bv, z3.BitVecVal(int(item["min_epoch"]), bits)))
            if item.get("max_epoch") is not None:
                solver.add(z3.ULE(bv, z3.BitVecVal(int(item["max_epoch"]), bits)))
        elif kind == "xor_checksum":
            xor_mask = z3.BitVecVal(int(item["mask"]), bits)
            target = z3.BitVecVal(int(item["target"]), bits)
            add_const = int(item.get("add_const", 0))
            expr = (bv ^ xor_mask) + z3.BitVecVal(add_const, bits) if add_const else (bv ^ xor_mask)
            solver.add(expr == target)
        elif kind == "byte_sum_eq":
            nbytes = max(1, bits // 8)
            byte_terms = []
            for idx in range(nbytes):
                hi = bits - 1 - (idx * 8)
                lo = hi - 7
                byte_bv = z3.Extract(hi, lo, bv)
                if item.get("ascii_printable", False):
                    solver.add(z3.UGE(byte_bv, z3.BitVecVal(0x20, 8)))
                    solver.add(z3.ULE(byte_bv, z3.BitVecVal(0x7E, 8)))
                byte_terms.append(z3.ZeroExt(8, byte_bv))
            total = byte_terms[0]
            for term in byte_terms[1:]:
                total = total + term
            solver.add(total == z3.BitVecVal(int(item["target_sum"]), 16))
        elif kind == "eq":
            solver.add(bv == z3.BitVecVal(int(item["value"]), bits))
        elif kind == "ne":
            solver.add(bv != z3.BitVecVal(int(item["value"]), bits))
        elif kind == "range":
            if item.get("min") is not None:
                solver.add(z3.UGE(bv, z3.BitVecVal(int(item["min"]), bits)))
            if item.get("max") is not None:
                solver.add(z3.ULE(bv, z3.BitVecVal(int(item["max"]), bits)))

    check_res = solver.check()
    status = str(check_res)
    witness: dict[str, dict[str, Any]] = {}
    verified = False
    findings: list[dict[str, Any]] = []

    if check_res == z3.sat:
        model = solver.model()
        for var_name, (bv, bits) in sym_vars.items():
            val_obj = model.eval(bv, model_completion=True)
            witness[var_name] = _int_to_witness_entry(val_obj.as_long(), bits)
        verified = _verify_witness_concrete(constraints, witness)
        if verified:
            summary_txt = (
                f"Z3 BitVec solved {len(constraints)} trigger constraint(s) "
                f"({', '.join(sorted(set(kinds_used)))}) and synthesized a verified witness."
            )
            findings.append(
                {
                    "rule": "concolic.trigger.hidden_branch_unlocked",
                    "rule_id": "concolic.trigger.hidden_branch_unlocked",
                    "severity": "high",
                    "message": summary_txt,
                    "summary": summary_txt,
                    "mitre": ["T1497"],
                    "tool": TOOL_NAME,
                    "artifact": safe_name,
                    "evidence": {
                        "constraint_kinds": sorted(set(kinds_used)),
                        "variables": sorted(witness.keys()),
                        "witness_hex": {k: v["hex"] for k, v in sorted(witness.items())},
                    },
                }
            )

    return {
        "schema_version": SCHEMA_VERSION,
        "artifact": safe_name,
        "z3_available": True,
        "status": status,
        "unlocked": check_res == z3.sat and verified,
        "verified": verified,
        "constraints_count": len(constraints),
        "concolic_witness": witness,
        "findings": findings,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


def extract_trigger_constraints_from_bytes(payload: bytes) -> list[dict[str, Any]]:
    """Deterministically extract common trigger/kill-switch constraints from text/binary bytes."""
    text = payload[:_MAX_SCAN_BYTES].decode("latin-1", errors="ignore")
    out: list[dict[str, Any]] = []

    magic_m = _MAGIC_EQ_RE.search(text)
    if magic_m:
        hex_str = magic_m.group(1)
        bits = 64 if len(hex_str) > 8 else 32
        out.append({"kind": "magic_header", "var": "magic", "expected_hex": hex_str, "bits": bits})

    ep_ge = _EPOCH_GE_RE.search(text)
    ep_le = _EPOCH_LE_RE.search(text)
    if ep_ge or ep_le:
        gate: dict[str, Any] = {"kind": "epoch_gate", "var": "epoch", "bits": 64}
        if ep_ge:
            gate["min_epoch"] = int(ep_ge.group(1))
        if ep_le:
            gate["max_epoch"] = int(ep_le.group(1))
        out.append(gate)

    for xor_m in _XOR_EQ_RE.finditer(text):
        var_name, mask_hex, target_hex = xor_m.group(1), xor_m.group(2), xor_m.group(3)
        bits = 64 if max(len(mask_hex), len(target_hex)) > 8 else 32
        out.append(
            {
                "kind": "xor_checksum",
                "var": var_name,
                "mask": int(mask_hex, 16),
                "target": int(target_hex, 16),
                "bits": bits,
            }
        )
        if len(out) >= 16:
            break

    return out


class OfflineMockC2Responder:
    """Deterministic zero-network mock C2 responder built from inferred protocol schemas."""

    def __init__(self, schema: Mapping[str, Any]) -> None:
        self._schema = dict(schema)
        self._routes: dict[str, dict[str, Any]] = {
            str(path): dict(resp)
            for path, resp in dict(schema.get("routes", {})).items()
        }
        self._default_body: dict[str, Any] = dict(schema.get("response_template", {}))

    @property
    def schema(self) -> dict[str, Any]:
        return dict(self._schema)

    def respond(
        self,
        endpoint: str,
        request_body: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return a deterministic offline HTTP-like JSON response with zero network I/O."""
        parsed = urlsplit(endpoint)
        route_path = parsed.path or "/"
        body = dict(self._routes.get(route_path, self._default_body))
        if request_body:
            for key in ("nonce", "session_id", "client_id", "request_id"):
                if key in request_body and key not in body:
                    body[key] = str(request_body[key])
        return {
            "http_status": 200,
            "offline_mock": True,
            "network_io": False,
            "route": route_path,
            "headers": {"Content-Type": "application/json", "X-Mock-C2": "offline"},
            "body": body,
        }


def infer_c2_protocol_schema(
    *,
    raw_text: str = "",
    endpoints: Sequence[str] = (),
    json_keys: Sequence[str] = (),
    witness: Mapping[str, Mapping[str, Any]] | None = None,
    artifact_name: str = "beacon.bin",
) -> dict[str, Any]:
    """Infer an offline Mock C2 protocol schema from endpoints and JSON keys (0 network I/O)."""
    safe_name = _safe_basename(artifact_name)
    found_urls: list[str] = []
    seen_urls: set[str] = set()
    for url in list(endpoints) + _URL_RE.findall(raw_text):
        cleaned = url.strip().rstrip(".,;\"')")
        if cleaned and cleaned not in seen_urls:
            seen_urls.add(cleaned)
            found_urls.append(cleaned)
            if len(found_urls) >= _MAX_ENDPOINTS:
                break

    found_keys: list[str] = []
    seen_keys: set[str] = set()
    for key in list(json_keys) + _JSON_KEY_RE.findall(raw_text):
        low = key.strip().lower()
        if low and low not in seen_keys:
            seen_keys.add(low)
            found_keys.append(low)
            if len(found_keys) >= _MAX_KEYS:
                break

    matched_protocol_keys = [k for k in found_keys if k in _C2_PROTOCOL_KEYS]
    response_template: dict[str, Any] = {}
    for key in matched_protocol_keys:
        val = _C2_PROTOCOL_KEYS[key]
        if key in ("epoch", "timestamp") and witness and "epoch" in witness:
            val = int(witness["epoch"]["int"])
        response_template[key] = val

    routes: dict[str, dict[str, Any]] = {}
    for url in found_urls:
        path = urlsplit(url).path or "/"
        routes[path] = dict(response_template) if response_template else {"status": "ok"}

    inferred = bool(found_urls and matched_protocol_keys)
    findings: list[dict[str, Any]] = []
    if inferred:
        summary_txt = (
            f"Inferred offline C2 mock schema across {len(routes)} route(s) "
            f"and {len(matched_protocol_keys)} protocol key(s)."
        )
        findings.append(
            {
                "rule": "concolic.c2.protocol_schema_inferred",
                "rule_id": "concolic.c2.protocol_schema_inferred",
                "severity": "medium",
                "message": summary_txt,
                "summary": summary_txt,
                "mitre": ["T1071"],
                "tool": TOOL_NAME,
                "artifact": safe_name,
                "evidence": {
                    "routes": sorted(routes.keys()),
                    "protocol_keys": sorted(matched_protocol_keys),
                    "response_template": response_template,
                    "network_io": False,
                },
            }
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "artifact": safe_name,
        "inferred": inferred,
        "network_io": False,
        "endpoints_count": len(found_urls),
        "routes": routes,
        "matched_protocol_keys": matched_protocol_keys,
        "response_template": response_template,
        "findings": findings,
    }


def analyze_concolic_c2(
    *,
    artifact_path: str | Path | None = None,
    raw_bytes: bytes | None = None,
    constraints: Sequence[Mapping[str, Any]] | None = None,
    endpoints: Sequence[str] = (),
    json_keys: Sequence[str] = (),
    artifact_name: str = "artifact.bin",
    timeout_ms: int = _DEFAULT_SOLVER_TIMEOUT_MS,
) -> dict[str, Any]:
    """Run Layer 14 Z3 concolic trigger solver + offline Mock C2 schema inference."""
    t0 = time.perf_counter()
    if artifact_path is not None:
        p = Path(artifact_path)
        safe_name = _safe_basename(p)
        data = p.read_bytes()[:_MAX_SCAN_BYTES] if p.is_file() else b""
    else:
        safe_name = _safe_basename(artifact_name)
        data = (raw_bytes or b"")[:_MAX_SCAN_BYTES]

    effective_constraints = (
        list(constraints) if constraints is not None else extract_trigger_constraints_from_bytes(data)
    )
    solver_res = solve_trigger_constraints(
        effective_constraints,
        artifact_name=safe_name,
        timeout_ms=timeout_ms,
    )
    raw_text = data.decode("latin-1", errors="ignore") if data else ""
    c2_res = infer_c2_protocol_schema(
        raw_text=raw_text,
        endpoints=endpoints,
        json_keys=json_keys,
        witness=solver_res.get("concolic_witness"),
        artifact_name=safe_name,
    )
    findings = list(solver_res["findings"]) + list(c2_res["findings"])
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "artifact": safe_name,
        "z3_available": solver_res["z3_available"],
        "network_io": False,
        "concolic": {
            "status": solver_res["status"],
            "unlocked": solver_res["unlocked"],
            "verified": solver_res["verified"],
            "constraints_count": solver_res["constraints_count"],
            "concolic_witness": solver_res["concolic_witness"],
        },
        "mock_c2": {
            "inferred": c2_res["inferred"],
            "routes": c2_res["routes"],
            "matched_protocol_keys": c2_res["matched_protocol_keys"],
            "response_template": c2_res["response_template"],
        },
        "findings": findings,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


def _self_check() -> dict[str, Any]:
    t0 = time.perf_counter()

    # 1. Multi-gate SAT trigger (magic header + epoch gate + XOR checksum + printable ASCII byte sum)
    sat_constraints = [
        {"kind": "magic_header", "var": "hdr", "expected_hex": "52455742", "bits": 32},
        {
            "kind": "epoch_gate",
            "var": "epoch",
            "min_epoch": 1_767_225_600,
            "max_epoch": 1_798_761_600,
            "bits": 64,
        },
        {
            "kind": "xor_checksum",
            "var": "key",
            "mask": 0x5A5A5A5A,
            "target": 0x1337C0DE,
            "bits": 32,
        },
        {
            "kind": "byte_sum_eq",
            "var": "token",
            "bits": 32,
            "target_sum": 0x144,
            "ascii_printable": True,
        },
    ]
    sat_res = solve_trigger_constraints(sat_constraints, artifact_name="synthetic_trigger.bin")

    # 2. Contradictory UNSAT constraint -> 0 findings (0 FP)
    unsat_res = solve_trigger_constraints(
        [
            {"kind": "eq", "var": "gate", "value": 1, "bits": 32},
            {"kind": "eq", "var": "gate", "value": 2, "bits": 32},
        ],
        artifact_name="unsat_trigger.bin",
    )

    # 3. Offline Mock C2 Protocol Responder inferred from synthetic Stage-1 beacon payload
    beacon_payload = (
        b'POST https://c2.invalid/api/v1/gate '
        b'{"status": "ok", "key": "valid", "payload_url": "https://c2.invalid/s2.bin", "cmd": "exec"}'
    )
    c2_res = infer_c2_protocol_schema(
        raw_text=beacon_payload.decode("ascii"),
        witness=sat_res["concolic_witness"],
        artifact_name="synthetic_beacon.bin",
    )
    responder = OfflineMockC2Responder(c2_res)
    mock_reply = responder.respond("https://c2.invalid/api/v1/gate", {"nonce": "abc123"})

    # 4. Clean benign text -> 0 findings (0 FP)
    clean_res = analyze_concolic_c2(
        raw_bytes=b"hello world regular application log without triggers or c2 endpoints",
        artifact_name="clean.log",
    )

    sat_rules = [f["rule_id"] for f in sat_res["findings"]]
    c2_rules = [f["rule_id"] for f in c2_res["findings"]]

    payload = {
        "schema_version": SCHEMA_VERSION,
        "z3_available": sat_res["z3_available"],
        "sat_status": sat_res["status"],
        "sat_unlocked": sat_res["unlocked"],
        "sat_verified": sat_res["verified"],
        "sat_witness_hdr_ascii": sat_res["concolic_witness"].get("hdr", {}).get("ascii"),
        "sat_witness_key_hex": sat_res["concolic_witness"].get("key", {}).get("hex"),
        "sat_rules": sat_rules,
        "unsat_status": unsat_res["status"],
        "unsat_findings": len(unsat_res["findings"]),
        "c2_inferred": c2_res["inferred"],
        "c2_rules": c2_rules,
        "mock_reply_status": mock_reply["body"].get("status"),
        "mock_reply_key": mock_reply["body"].get("key"),
        "mock_reply_payload_url": mock_reply["body"].get("payload_url"),
        "mock_reply_network_io": mock_reply["network_io"],
        "clean_findings": len(clean_res["findings"]),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }

    serialized = json.dumps(payload, sort_keys=True)
    pii_clean = re.search(r"[A-Za-z]:[/\\]Users[/\\]", serialized) is None and "/home/" not in serialized
    passed = (
        bool(sat_res["z3_available"])
        and sat_res["unlocked"] is True
        and sat_res["verified"] is True
        and sat_res["concolic_witness"].get("hdr", {}).get("ascii") == "REWB"
        and sat_res["concolic_witness"].get("key", {}).get("int") == (0x1337C0DE ^ 0x5A5A5A5A)
        and sat_rules == ["concolic.trigger.hidden_branch_unlocked"]
        and unsat_res["status"] == "unsat"
        and len(unsat_res["findings"]) == 0
        and c2_res["inferred"] is True
        and c2_rules == ["concolic.c2.protocol_schema_inferred"]
        and mock_reply["body"].get("status") == "ok"
        and mock_reply["body"].get("key") == "valid"
        and mock_reply["body"].get("payload_url") == _DEFAULT_MOCK_STAGE2_URL
        and mock_reply["network_io"] is False
        and len(clean_res["findings"]) == 0
        and pii_clean
    )
    payload["pii_clean"] = pii_clean
    payload["pass"] = passed
    return payload


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Z3 Concolic Trigger Solver & Offline Mock C2 Protocol Responder",
    )
    parser.add_argument("artifact", nargs="?", help="Optional artifact file to analyze.")
    parser.add_argument("--compact", action="store_true", help="Emit single-line JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in verification.")
    args = parser.parse_args(argv)

    if args.self_check:
        res = _self_check()
        print(json.dumps(res, indent=None if args.compact else 2, sort_keys=True))
        return 0 if res.get("pass") else 1

    if not args.artifact:
        parser.error("provide an <artifact> path or --self-check")

    res = analyze_concolic_c2(artifact_path=args.artifact)
    print(json.dumps(res, indent=None if args.compact else 2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
