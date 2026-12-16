"""verify_perf_v73.py -- Verification gate for v73 performance upgrades.

Verifies:
  1. `bitmask_fusion_engine.py`: 72/72 rule parity, 0 mismatches, <50 us/eval ceiling
     (graceful 250 us/eval ceiling on slow CI runners).
  2. `convergence_formal_verifier.py`: Z3 72/72 rules proved; when `python-sat` is
     installed, CaDiCaL 1.9.5 matches Z3 on all 4 theorems and all 72/72 rules
     (graceful skip of CaDiCaL sub-check if `python-sat` is absent).
  3. `granian_server.py`: in-process ASGI app handles 401 unauthorized, 200 `/health`,
     200 `/v1/k8s/validate` (benign allowed, privileged 403), and 0 host PII leaks.
"""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import sys
from typing import Any

import bitmask_fusion_engine as bfe
import convergence_formal_verifier as cfv
import granian_server as gs


def _assert_no_pii(obj: Any, label: str) -> None:
    txt = json.dumps(obj, ensure_ascii=False)
    for bad in ("C:\\Users\\", "C:/Users/", "/home/", "/Users/"):
        assert bad not in txt, f"PII leak {bad!r} in {label}: {txt[:300]}"


def _verify_bitmask() -> dict[str, Any]:
    rep = bfe.verify_self_check()
    assert rep["pass"] is True, f"bitmask_fusion_engine self-check failed: {rep}"
    assert rep["rule_count"] == 72, f"expected 72 rules, got {rep['rule_count']}"
    assert rep["rules_fired_witness"] == 72, f"expected 72 witness fires, got {rep['rules_fired_witness']}"
    assert rep["mismatches"] == 0, f"expected 0 mismatches, got {rep['mismatches']}"
    ceiling_us = 250.0 if os.environ.get("CI") else 50.0
    full_us = float(rep["bitmask_full_us_per_eval"])
    assert full_us < ceiling_us, f"bitmask_full_us_per_eval={full_us} >= {ceiling_us}"
    return {
        "rule_count": rep["rule_count"],
        "rules_fired_witness": rep["rules_fired_witness"],
        "mismatches": rep["mismatches"],
        "full_us_per_eval": full_us,
        "raw_us_per_eval": float(rep["bitmask_raw_us_per_eval"]),
        "ceiling_us": ceiling_us,
    }


def _verify_formal_solvers() -> dict[str, Any]:
    z3_cert = cfv.verify_all_theorems(include_live_lattice=True, solver="z3")
    assert z3_cert["all_theorems_proved"] is True, f"Z3 formal check failed: {z3_cert}"
    z3_sound = z3_cert["theorems"]["soundness"]
    z3_nv = z3_cert["theorems"]["non_vacuity"]
    assert z3_sound["rules_checked"] == 72, f"Z3 soundness rules_checked={z3_sound['rules_checked']}"
    assert z3_nv["rules_proved"] == 72, f"Z3 non_vacuity rules_proved={z3_nv['rules_proved']}"
    assert not z3_nv["unreachable_rules"], f"Z3 unreachable rules: {z3_nv['unreachable_rules']}"

    summary: dict[str, Any] = {
        "z3_solver": z3_cert["solver"],
        "z3_elapsed_ms": z3_cert["elapsed_ms"],
        "z3_rules_proved": z3_nv["rules_proved"],
        "cadical_available": cfv.has_cadical(),
        "cadical_skipped": not cfv.has_cadical(),
    }

    if cfv.has_cadical():
        cad_cert = cfv.verify_formal_cadical(include_live_lattice=True)
        assert cad_cert["all_theorems_proved"] is True, f"CaDiCaL formal check failed: {cad_cert}"
        for name, z3_t in z3_cert["theorems"].items():
            cad_t = cad_cert["theorems"][name]
            assert cad_t["proved"] is z3_t["proved"] is True, f"theorem mismatch on {name}"
        cad_sound = cad_cert["theorems"]["soundness"]
        cad_nv = cad_cert["theorems"]["non_vacuity"]
        assert cad_sound["rules_checked"] == 72
        assert cad_nv["rules_proved"] == 72
        assert set(cad_nv["minimal_witnesses"]) == set(z3_nv["minimal_witnesses"])
        for rule_id, witness in cad_nv["minimal_witnesses"].items():
            fired = bfe.evaluate_bitmask(witness)
            assert rule_id in fired, f"CaDiCaL witness for {rule_id} did not fire in bitmask engine: {witness}"
        summary["cadical_solver"] = cad_cert["solver"]
        summary["cadical_elapsed_ms"] = cad_cert["elapsed_ms"]
        summary["cadical_rules_proved"] = cad_nv["rules_proved"]
        summary["cadical_z3_parity_72"] = True

    return summary


def _verify_granian_asgi() -> dict[str, Any]:
    prev_tok = os.environ.get(gs.TOKEN_ENV)
    tok = secrets.token_hex(32)
    os.environ[gs.TOKEN_ENV] = tok

    benign_pod = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "v73-benign",
            "object": {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "web-ok"},
                "spec": {
                    "containers": [
                        {
                            "name": "nginx",
                            "image": "nginx:1.27.1",
                            "securityContext": {"runAsNonRoot": True, "readOnlyRootFilesystem": True},
                        }
                    ]
                },
            },
        },
    }
    priv_pod = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "v73-priv",
            "object": {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "priv-escape"},
                "spec": {
                    "hostNetwork": True,
                    "hostPID": True,
                    "containers": [
                        {
                            "name": "pwn",
                            "image": "alpine:latest",
                            "securityContext": {"privileged": True, "runAsUser": 0},
                        }
                    ],
                },
            },
        },
    }

    async def _run() -> dict[str, Any]:
        s401_missing, b401_missing = await gs._call_asgi("GET", "/health")
        s401_wrong, b401_wrong = await gs._call_asgi("GET", "/health", token="invalid-token")
        s200_health, b200_health = await gs._call_asgi("GET", "/health", token=tok)
        s200_benign, b_benign = await gs._call_asgi("POST", "/v1/k8s/validate", body=benign_pod, token=tok)
        s200_priv, b_priv = await gs._call_asgi("POST", "/v1/k8s/validate", body=priv_pod, token=tok)

        assert s401_missing == 401 and s401_wrong == 401, f"expected 401, got {(s401_missing, s401_wrong)}"
        assert s200_health == 200 and b200_health.get("ok") is True, f"bad /health: {s200_health} {b200_health}"
        assert s200_benign == 200 and (b_benign.get("response") or {}).get("allowed") is True, f"benign denied: {b_benign}"
        priv_resp = b_priv.get("response") or {}
        priv_code = (priv_resp.get("status") or {}).get("code")
        assert s200_priv == 200 and priv_resp.get("allowed") is False and priv_code == 403, f"priv not 403: {b_priv}"

        for label, payload in (
            ("auth_missing", b401_missing),
            ("auth_wrong", b401_wrong),
            ("health", b200_health),
            ("k8s_benign", b_benign),
            ("k8s_priv", b_priv),
        ):
            _assert_no_pii(payload, label)

        return {
            "auth_401": [s401_missing, s401_wrong],
            "health_200": s200_health,
            "k8s_benign_allowed": True,
            "k8s_priv_allowed": False,
            "k8s_priv_code": priv_code,
            "pii_leaks": 0,
        }

    try:
        return asyncio.run(_run())
    finally:
        if prev_tok is None:
            os.environ.pop(gs.TOKEN_ENV, None)
        else:
            os.environ[gs.TOKEN_ENV] = prev_tok


def main() -> int:
    report = {
        "bitmask": _verify_bitmask(),
        "formal_solvers": _verify_formal_solvers(),
        "granian_asgi": _verify_granian_asgi(),
    }
    _assert_no_pii(report, "final_report")
    print(json.dumps(report, indent=2, sort_keys=True))
    print("PASS=True")
    return 0


if __name__ == "__main__":
    sys.exit(main())
