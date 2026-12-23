"""repro_manifest.py -- Deterministic SLSA-Style Build & Proof Provenance Manifest (`rewb.repro.v1`).

Produces a portable, PII-free provenance manifest binding:
  * All top-level tracked Python source files (`*.py`) and `pyproject.toml`
    (sorted relative POSIX paths, `size_bytes`, SHA-256 + optional BLAKE3)
  * Empirical `cost_model.audit()` monotonicity proof (`inversions == 0`)
  * Z3 SMT `convergence_formal_verifier.verify_all_theorems()` proof summary
  * Canonical `manifest_sha256` over deterministic JSON (`sort_keys=True`)
  * Optional Ed25519 cryptographic attestation reusing `ed25519_signer.py`

Zero hand-tuned weights, zero absolute user paths, zero PII.
"""

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_src = _tg_Path(__file__).resolve().parent / "src"
if _tg_src.is_dir() and str(_tg_src) not in _tg_sys.path:
    _tg_sys.path.insert(0, str(_tg_src))
__import__("toolgraph_sec")

import argparse
import hashlib
import json
import tomllib
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import ed25519_signer
import evidence_bundle

try:
    import blake3 as _blake3  # type: ignore[import-not-found]
except ImportError:
    _blake3 = None

__all__ = [
    "SCHEMA_VERSION",
    "build_repro_manifest",
    "sign_repro_manifest",
    "verify_repro_manifest",
    "verify_signed_repro_manifest",
]

SCHEMA_VERSION = "rewb.repro.v1"
_IGNORED_SCRATCH_FILES = frozenset({
    "_probe.py",
    "ban_probe.py",
    "elite_blowup.py",
    "elite_profile.py",
    "memo_probe.py",
    "timing_probe.py",
})


def _hash_file(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    sha256_hex = hashlib.sha256(raw).hexdigest()
    blake3_hex = _blake3.blake3(raw).hexdigest() if _blake3 is not None else None
    return {
        "size_bytes": len(raw),
        "sha256": sha256_hex,
        "blake3": blake3_hex,
    }


def _collect_source_files(root: Path) -> list[dict[str, Any]]:
    candidates: list[Path] = []
    for item in sorted(root.iterdir(), key=lambda p: p.name):
        if not item.is_file():
            continue
        if item.name in _IGNORED_SCRATCH_FILES:
            continue
        if item.suffix == ".py" or item.name == "pyproject.toml":
            candidates.append(item)

    entries: list[dict[str, Any]] = []
    for path in candidates:
        rel = path.relative_to(root).as_posix()
        digests = _hash_file(path)
        entries.append({"path": rel, **digests})
    return entries


def _read_project_meta(root: Path) -> tuple[str, str]:
    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        return "tool-graph", "0.0.0"
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        proj = data.get("project") if isinstance(data.get("project"), dict) else {}
        return str(proj.get("name") or "tool-graph"), str(proj.get("version") or "0.0.0")
    except (OSError, tomllib.TOMLDecodeError):
        return "tool-graph", "0.0.0"


def _collect_cost_audit() -> dict[str, Any]:
    import cost_model  # noqa: PLC0415
    import planner_runtime  # noqa: F401, PLC0415

    report = cost_model.audit()
    inversions = int(report.get("inversions", -1))
    return {
        "tools_compared": int(report.get("tools", 0)),
        "inversions": inversions,
        "monotonic": inversions == 0,
        "unpriceable": sorted(str(x) for x in (report.get("unpriceable") or [])),
    }


def _collect_formal_proof() -> dict[str, Any]:
    import convergence_formal_verifier as cfv  # noqa: PLC0415

    cert = cfv.verify_all_theorems()
    theorems_raw = cert.get("theorems") if isinstance(cert.get("theorems"), dict) else {}
    theorem_statuses = {
        str(name): bool(info.get("proved")) if isinstance(info, dict) else bool(info)
        for name, info in sorted(theorems_raw.items())
    }
    nv = theorems_raw.get("non_vacuity") if isinstance(theorems_raw.get("non_vacuity"), dict) else {}
    rule_count = int(nv.get("rules_checked") or len(nv.get("witnesses") or {}))
    return {
        "all_proven": bool(cert.get("all_theorems_proved")),
        "solver": str(cert.get("solver") or "z3"),
        "theorems": theorem_statuses,
        "rule_count": rule_count,
    }


def _canonical_body_hash(manifest: dict[str, Any]) -> str:
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    return hashlib.sha256(evidence_bundle.canonical_json_bytes(body)).hexdigest()


def build_repro_manifest(
    repo_root: str | Path | None = None,
    *,
    include_formal: bool = True,
    include_cost_audit: bool = True,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic, PII-free `rewb.repro.v1` SLSA-style provenance manifest."""
    root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parent
    if not root.is_dir():
        raise FileNotFoundError(f"repository root not found: {root}")

    project_name, project_version = _read_project_meta(root)
    files = _collect_source_files(root)
    source_tree_sha256 = hashlib.sha256(evidence_bundle.canonical_json_bytes(files)).hexdigest()
    ts = created_at or datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")

    manifest: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "project": project_name,
        "version": project_version,
        "created_at": ts,
        "hash_algorithms": ["sha256", "blake3"] if _blake3 is not None else ["sha256"],
        "file_count": len(files),
        "source_tree_sha256": source_tree_sha256,
        "files": files,
        "cost_audit": _collect_cost_audit() if include_cost_audit else None,
        "formal_proof": _collect_formal_proof() if include_formal else None,
    }
    manifest["manifest_sha256"] = _canonical_body_hash(manifest)
    return manifest


def _coerce_manifest(manifest: dict[str, Any] | bytes | str | Path) -> dict[str, Any]:
    if isinstance(manifest, dict):
        return manifest
    if isinstance(manifest, Path):
        data = json.loads(manifest.read_bytes().decode("utf-8"))
    elif isinstance(manifest, (bytes, bytearray, memoryview)):
        data = json.loads(bytes(manifest).decode("utf-8"))
    elif isinstance(manifest, str):
        cand = Path(manifest)
        if not manifest.lstrip().startswith("{") and cand.is_file():
            data = json.loads(cand.read_bytes().decode("utf-8"))
        else:
            data = json.loads(manifest)
    else:
        raise TypeError(f"unsupported manifest type: {type(manifest).__name__}")
    if not isinstance(data, dict):
        raise ValueError("repro manifest root must be a JSON object")
    return data


def verify_repro_manifest(
    manifest: dict[str, Any] | bytes | str | Path,
    *,
    repo_root: str | Path | None = None,
) -> dict[str, Any]:
    """Verify a `rewb.repro.v1` manifest offline (catching 1-byte source tampers or missing files)."""
    errors: list[str] = []
    try:
        data = _coerce_manifest(manifest)
    except Exception as exc:
        return {
            "valid": False,
            "schema": "",
            "manifest_sha256": "",
            "checked_files": 0,
            "missing_files": [],
            "tampered_files": [],
            "checks": {"schema": False, "manifest_sha256": False, "source_tree_sha256": False, "files_on_disk": None},
            "errors": [f"invalid_manifest:{exc}"],
        }

    schema = str(data.get("schema") or data.get("schema_version") or "")
    schema_ok = schema == SCHEMA_VERSION
    if not schema_ok:
        errors.append(f"unexpected_schema:{schema}")

    recomputed_manifest_sha = _canonical_body_hash(data)
    manifest_sha_ok = str(data.get("manifest_sha256") or "") == recomputed_manifest_sha
    if not manifest_sha_ok:
        errors.append("manifest_sha256_mismatch")

    files = data.get("files")
    if not isinstance(files, list):
        errors.append("missing_files_list")
        files = []

    recomputed_tree_sha = hashlib.sha256(evidence_bundle.canonical_json_bytes(files)).hexdigest()
    tree_sha_ok = str(data.get("source_tree_sha256") or "") == recomputed_tree_sha
    if not tree_sha_ok:
        errors.append("source_tree_sha256_mismatch")

    checked = 0
    missing_files: list[str] = []
    tampered_files: list[str] = []
    disk_ok: bool | None = None

    if repo_root is not None:
        root = Path(repo_root)
        disk_ok = True
        for entry in files:
            if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                disk_ok = False
                errors.append("malformed_file_entry")
                continue
            rel = entry["path"]
            if rel.startswith("/") or ".." in Path(rel).parts:
                disk_ok = False
                errors.append(f"unsafe_relative_path:{rel}")
                continue
            target = root / rel
            if not target.is_file():
                disk_ok = False
                missing_files.append(rel)
                errors.append(f"missing_file:{rel}")
                continue
            actual = _hash_file(target)
            checked += 1
            if actual["sha256"] != entry.get("sha256"):
                disk_ok = False
                tampered_files.append(rel)
                errors.append(f"tampered_file_sha256:{rel}")
            elif (
                actual["blake3"] is not None
                and entry.get("blake3") is not None
                and actual["blake3"] != entry.get("blake3")
            ):
                disk_ok = False
                tampered_files.append(rel)
                errors.append(f"tampered_file_blake3:{rel}")

    valid = schema_ok and manifest_sha_ok and tree_sha_ok and (disk_ok is not False) and not errors
    return {
        "valid": valid,
        "schema": schema,
        "manifest_sha256": recomputed_manifest_sha,
        "checked_files": checked,
        "missing_files": missing_files,
        "tampered_files": tampered_files,
        "checks": {
            "schema": schema_ok,
            "manifest_sha256": manifest_sha_ok,
            "source_tree_sha256": tree_sha_ok,
            "files_on_disk": disk_ok,
        },
        "errors": errors,
    }


def sign_repro_manifest(
    manifest: dict[str, Any],
    private_key_pem: str | bytes | Path,
    *,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Sign a `rewb.repro.v1` manifest via `ed25519_signer.sign_payload`."""
    return ed25519_signer.sign_payload(manifest, private_key_pem, key_id=key_id)


def verify_signed_repro_manifest(
    envelope: dict[str, Any] | bytes | str | Path,
    public_key_pem: str | bytes | Path,
    *,
    repo_root: str | Path | None = None,
) -> dict[str, Any]:
    """Verify Ed25519 signature + inner `rewb.repro.v1` manifest (and optional on-disk files)."""
    att = ed25519_signer.verify_attestation(envelope, public_key_pem)
    errors = list(att.get("errors", []))
    manifest_ver: dict[str, Any] | None = None
    try:
        env_dict = ed25519_signer._coerce_envelope(envelope)
        payload = env_dict.get("payload")
        if isinstance(payload, dict):
            manifest_ver = verify_repro_manifest(payload, repo_root=repo_root)
            if not manifest_ver["valid"]:
                errors.extend(f"manifest:{e}" for e in manifest_ver["errors"])
        else:
            errors.append("missing_manifest_payload")
    except Exception as exc:
        errors.append(f"envelope_decode_error:{exc}")

    valid = bool(att.get("valid")) and bool(manifest_ver and manifest_ver.get("valid")) and not errors
    return {
        "valid": valid,
        "attestation": att,
        "manifest_verification": manifest_ver,
        "errors": errors,
    }


def _run_self_check() -> int:
    import statistics
    import tempfile
    import time

    # 1. Build live repo manifest (cost_audit + Z3 formal proof + all top-level .py + pyproject.toml)
    t0 = time.perf_counter()
    live_manifest = build_repro_manifest(include_formal=True, include_cost_audit=True)
    live_ms = (time.perf_counter() - t0) * 1e3
    live_ver = verify_repro_manifest(live_manifest, repo_root=Path(__file__).resolve().parent)

    # 2. Isolated temp repo tamper + missing-file + Ed25519 sign/verify checks
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "alpha.py").write_text("x = 1\n", encoding="utf-8")
        (root / "beta.py").write_text("y = 2\n", encoding="utf-8")
        (root / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "1.3.0"\n', encoding="utf-8")

        m = build_repro_manifest(root, include_formal=False, include_cost_audit=False)
        v_clean = verify_repro_manifest(m, repo_root=root)

        # Sign & verify with Ed25519
        kp = ed25519_signer.generate_keypair()
        signed = sign_repro_manifest(m, kp["private_key_pem"])
        v_signed = verify_signed_repro_manifest(signed, kp["public_key_pem"], repo_root=root)

        # 1-byte source tamper on disk -> MUST catch!
        (root / "alpha.py").write_text("x = 2\n", encoding="utf-8")
        v_tamper = verify_repro_manifest(m, repo_root=root)
        v_signed_tamper = verify_signed_repro_manifest(signed, kp["public_key_pem"], repo_root=root)

        # Missing file -> MUST catch!
        (root / "alpha.py").write_text("x = 1\n", encoding="utf-8")
        (root / "beta.py").unlink()
        v_missing = verify_repro_manifest(m, repo_root=root)

        # Manifest hash tamper -> MUST catch!
        bad_m = dict(m)
        bad_m["version"] = "9.9.9"
        v_bad_hash = verify_repro_manifest(bad_m)

    # Micro-benchmark source-only manifest build + verify on live repo (10 reps)
    repo_root = Path(__file__).resolve().parent
    b_ms, v_ms = [], []
    for _ in range(10):
        t0 = time.perf_counter()
        bm = build_repro_manifest(repo_root, include_formal=False, include_cost_audit=False)
        b_ms.append((time.perf_counter() - t0) * 1e3)
        t1 = time.perf_counter()
        vr = verify_repro_manifest(bm, repo_root=repo_root)
        v_ms.append((time.perf_counter() - t1) * 1e3)
        assert vr["valid"]

    ok = (
        live_ver["valid"]
        and live_manifest["cost_audit"]["monotonic"]
        and live_manifest["formal_proof"]["all_proven"]
        and v_clean["valid"]
        and v_signed["valid"]
        and not v_tamper["valid"]
        and "alpha.py" in v_tamper["tampered_files"]
        and not v_signed_tamper["valid"]
        and not v_missing["valid"]
        and "beta.py" in v_missing["missing_files"]
        and not v_bad_hash["valid"]
        and "manifest_sha256_mismatch" in v_bad_hash["errors"]
    )
    print(
        f"SCHEMA={SCHEMA_VERSION} files={live_manifest['file_count']} "
        f"full_build={live_ms:.1f}ms | src_build={statistics.median(b_ms):.2f}ms "
        f"src_verify={statistics.median(v_ms):.2f}ms | "
        f"inversions={live_manifest['cost_audit']['inversions']} "
        f"formal={live_manifest['formal_proof']['all_proven']} PASS={ok}"
    )
    return 0 if ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build or verify a rewb.repro.v1 provenance manifest.")
    parser.add_argument("--root", default=None, help="Repository root directory")
    parser.add_argument("--no-formal", action="store_true", help="Skip Z3 formal proof summary")
    parser.add_argument("--no-cost-audit", action="store_true", help="Skip cost_model monotonicity audit")
    parser.add_argument("--verify", default=None, help="Verify an existing manifest JSON file")
    parser.add_argument("--self-check", action="store_true", help="Run standalone self-checks")
    args = parser.parse_args(argv)
    if args.self_check:
        return _run_self_check()
    if args.verify:
        res = verify_repro_manifest(args.verify, repo_root=args.root)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1
    manifest = build_repro_manifest(
        args.root,
        include_formal=not args.no_formal,
        include_cost_audit=not args.no_cost_audit,
    )
    print(json.dumps(manifest, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
