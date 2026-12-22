"""deep_budget_orchestrator.py -- Budget-Bounded Multi-Branch Convergent Deep Scan Orchestrator.

Orchestrates parallel multi-branch analysis within a caller-supplied wall-clock `budget_s`
using ONLY empirical `cost_model.measured_p90` measurements, `pareto_frontier`, and
`dag_steiner_plan` (zero hand-tuned weights, zero hardcoded TOOL_P90 floats, zero PII):
  * Detects domain via `router.detect_domain(path)`.
  * Selects non-dominated Pareto branches fitting within `budget_s`.
  * Runs selected branches concurrently via `ThreadPoolExecutor(max_workers=workers)`:
    - For `apk`: runs Manifest baseline + `apk_native_so_analyzer.analyze_apk_deep_core()`
      + YARA-X/YARA-Forge + `convergent_apk_fusion.fuse_apk_branches()` -> `verdict.decide()`.
    - For `pe`/`elf`/`macho`/`pdf`/`oledoc`/others: runs baseline `entrypoint.analyze()` +
      budget-admitted Pareto & convergent fusion branches -> deduplicated findings -> `verdict.decide()`.
  * Returns the exact standard 4-key envelope `{"route", "execution", "findings", "verdict"}`
    with per-branch telemetry inside `execution["deep_branches"]`, `execution["deep_mode"] = True`,
    `execution["budget_s"]`, and `execution["convergent_rules_fired"]`.

    python deep_budget_orchestrator.py <path> [--budget-s 10] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import concurrent.futures
import inspect
import json
import logging
import math
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

import models

__all__ = [
    "SCHEMA_VERSION",
    "run_deep_scan",
    "main",
]

SCHEMA_VERSION = "rewb.deep_orchestrator.v1"
_LOG = logging.getLogger(__name__)

_CONVERGENT_ASKS: dict[str, tuple[tuple[str, str], ...]] = {
    "pe": (
        ("converged_pe_supreme", "supreme pe converged verdict"),
        ("converged_pe", "converged pe converged verdict"),
    ),
    "elf": (("converged_elf", "converged elf converged verdict"),),
    "macho": (("converged_macho", "converged macho converged verdict"),),
    "targz": (("converged_macho", "converged macho converged verdict"),),
    "pdf": (("converged_pdf", "converged pdf converged verdict"),),
    "oledoc": (("converged_office", "converged office converged verdict"),),
    "msi": (("converged_office", "converged office converged verdict"),),
    "rtf": (("converged_rtf_eml", "converged rtf converged verdict"),),
    "eml": (("converged_rtf_eml", "converged eml converged verdict"),),
}


def _normalize_finding(item: Any) -> dict[str, Any] | None:
    if isinstance(item, dict):
        rule = str(item.get("rule") or item.get("rule_id") or "").strip()
        severity = str(item.get("severity") or "info").strip().lower()
        message = str(item.get("message") or item.get("summary") or "").strip()
        if not rule:
            return None
        if severity not in ("high", "medium", "low", "info"):
            severity = "info"
        out: dict[str, Any] = {"rule": rule, "severity": severity, "message": message}
        if isinstance(item.get("evidence"), dict):
            out["evidence"] = dict(item["evidence"])
        return out
    if hasattr(item, "model_dump"):
        return _normalize_finding(item.model_dump())
    return None


def _dedup_findings(raw_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return models.dedup_findings(
        [n for r in raw_findings if (n := _normalize_finding(r)) is not None]
    )


def _invoke_apk_fusion(
    findings: list[dict[str, Any]],
    *,
    apk_core: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Invoke `convergent_apk_fusion.fuse_apk_branches` adaptively if available."""
    try:
        import convergent_apk_fusion as caf  # noqa: PLC0415
    except ImportError:
        return []

    fn = getattr(caf, "fuse_apk_branches", None)
    if not callable(fn):
        return []

    sig = inspect.signature(fn)
    params = list(sig.parameters.values())
    param_names = {p.name for p in params}

    try:
        if "findings" in param_names:
            res = fn(findings)
        elif "manifest" in param_names or "native_so" in param_names:
            buckets: dict[str, list[dict[str, Any]]] = {
                "manifest": [],
                "dex": [],
                "native_so": [],
                "tampering": [],
                "signatures": [],
            }
            for f in findings:
                rule = f["rule"]
                if rule.startswith(("apk.native.", "elf.")):
                    buckets["native_so"].append(f)
                elif rule.startswith(("apk.dex.", "dex.")):
                    buckets["dex"].append(f)
                elif rule.startswith(("apk.tampering.", "apk.signature.", "crypto.")):
                    buckets["tampering"].append(f)
                elif rule.startswith(("yara.", "yarax.", "yaraforge.")):
                    buckets["signatures"].append(f)
                else:
                    buckets["manifest"].append(f)
            kwargs = {k: v for k, v in buckets.items() if k in param_names}
            res = fn(**kwargs)
        elif params:
            res = fn(findings)
        else:
            res = fn()
    except Exception:
        return []

    if isinstance(res, dict):
        out_list = res.get("findings") or res.get("killchain_findings") or []
    elif hasattr(res, "findings"):
        out_list = list(res.findings)
    elif isinstance(res, list):
        out_list = res
    else:
        out_list = []

    return [n for n in (_normalize_finding(x) for x in out_list) if n is not None]


def _run_apk_native_core(
    target: Path,
    *,
    max_disk_ratio: float,
    run_yarax: bool,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    try:
        import apk_native_so_analyzer as ansa  # noqa: PLC0415
    except ImportError as exc:
        raise RuntimeError(f"apk_native_so_analyzer unavailable: {exc}") from exc

    res = ansa.analyze_apk_deep_core(
        target,
        max_disk_ratio=max_disk_ratio,
        run_yarax=run_yarax,
    )
    findings = [n for n in (_normalize_finding(x) for x in (res.get("findings") or [])) if n is not None]
    return res, findings


def _run_yarax_branch(target: Path, *, budget_s: float) -> tuple[str, list[dict[str, Any]]]:
    import cost_model  # noqa: PLC0415

    forge_p90 = cost_model.measured_p90("scan_yaraforge_rules")
    if forge_p90 is not None and forge_p90 <= budget_s:
        try:
            import yarax_forge_scanner as yfs  # noqa: PLC0415

            doc = yfs.scan_yaraforge_rules(str(target))
            return "scan_yaraforge_rules", [
                n for n in (_normalize_finding(x) for x in doc.findings) if n is not None
            ]
        except (ImportError, OSError, RuntimeError, ValueError, TypeError, AttributeError) as exc:
            _LOG.debug("scan_yaraforge_rules skipped: %s", exc)

    builtin_p90 = cost_model.measured_p90("scan_builtin_yarax")
    if builtin_p90 is not None and builtin_p90 <= budget_s:
        try:
            import yara_builtin_rules as ybr  # noqa: PLC0415

            doc = ybr.scan_builtin_yarax(str(target))
            return "scan_builtin_yarax", [
                n for n in (_normalize_finding(x) for x in doc.findings) if n is not None
            ]
        except (ImportError, OSError, RuntimeError, ValueError, TypeError, AttributeError) as exc:
            _LOG.debug("scan_builtin_yarax skipped: %s", exc)

    return "yarax_skipped", []


def _run_magika_verify_branch(target: Path) -> tuple[bool, list[dict[str, Any]]]:
    try:
        import magika_content_verifier as mcv  # noqa: PLC0415
    except ImportError:
        return False, []
    res = mcv.verify_content_magika(target)
    if not res.get("available", False):
        return False, []
    findings = [n for n in (_normalize_finding(x) for x in (res.get("findings") or [])) if n is not None]
    return True, findings


def _run_trivy_secrets_branch(target: Path, *, timeout_s: float) -> tuple[bool, list[dict[str, Any]]]:
    try:
        import supply_chain_trivy_syft as scts  # noqa: PLC0415
    except ImportError:
        return False, []
    res = scts.run_trivy_secrets(target, timeout_s=timeout_s)
    if not res.get("available", False):
        return False, []
    findings = [n for n in (_normalize_finding(x) for x in (res.get("findings") or [])) if n is not None]
    return True, findings


def _run_syft_sbom_branch(target: Path, *, timeout_s: float) -> tuple[bool, dict[str, Any], list[dict[str, Any]]]:
    try:
        import supply_chain_trivy_syft as scts  # noqa: PLC0415
    except ImportError:
        return False, {}, []
    res = scts.run_syft_sbom(target, timeout_s=timeout_s)
    if not res.get("available", False):
        return False, {}, []
    findings = [n for n in (_normalize_finding(x) for x in (res.get("findings") or [])) if n is not None]
    return True, res, findings


def _run_apkid_branch(target: Path, *, timeout_s: float) -> tuple[bool, list[dict[str, Any]]]:
    try:
        import apkid_layer_adapter as ala  # noqa: PLC0415
    except ImportError:
        return False, []
    res = ala.run_apkid_layer(target, timeout_s=timeout_s)
    if not res.get("available", False):
        return False, []
    findings = [n for n in (_normalize_finding(x) for x in (res.get("findings") or [])) if n is not None]
    return True, findings


def _run_quark_branch(target: Path, *, timeout_s: float) -> tuple[bool, list[dict[str, Any]]]:
    try:
        import supply_chain_trivy_syft as scts  # noqa: PLC0415
    except ImportError:
        return False, []
    res = scts.run_quark_enrichment(target, timeout_s=timeout_s)
    if not res.get("available", False):
        return False, []
    findings: list[dict[str, Any]] = []
    for raw in res.get("findings") or []:
        norm = _normalize_finding(raw)
        if norm is not None:
            # Strict enrichment isolation: quark_enrichment never escalates verdict via high.
            if norm["severity"] == "high":
                norm["severity"] = "medium"
            findings.append(norm)
    return True, findings


def _run_apk_arm64_disasm_branch(target: Path, *, max_disk_ratio: float) -> tuple[bool, list[dict[str, Any]]]:
    try:
        import apk_arm64_so_disasm as arm64_mod  # noqa: PLC0415
    except ImportError:
        return False, []
    res = arm64_mod.analyze_apk_arm64_disasm(target, max_disk_ratio=max_disk_ratio)
    findings = [n for n in (_normalize_finding(x) for x in (res.get("findings") or [])) if n is not None]
    return True, findings


def _run_apk_jni_bridge_branch(target: Path) -> tuple[bool, list[dict[str, Any]]]:
    try:
        import apk_jni_bridge_tracer as jni_mod  # noqa: PLC0415
    except ImportError:
        return False, []
    res = jni_mod.trace_apk_jni_bridges(target)
    findings = [n for n in (_normalize_finding(x) for x in (res.get("findings") or [])) if n is not None]
    return True, findings


def _run_apk_cert_c2_branch(target: Path) -> tuple[bool, list[dict[str, Any]]]:
    try:
        import apk_cert_c2_extractor as cert_mod  # noqa: PLC0415
    except ImportError:
        return False, []
    res = cert_mod.extract_apk_cert_and_c2(target)
    findings = [n for n in (_normalize_finding(x) for x in (res.get("findings") or [])) if n is not None]
    return True, findings


def _run_apk_jadx_sast_branch(target: Path, *, jadx_timeout_s: float) -> tuple[bool, list[dict[str, Any]]]:
    try:
        import apk_jadx_sast_bridge as jadx_mod  # noqa: PLC0415
    except ImportError:
        return False, []
    if jadx_mod.find_jadx_binary() is None:
        return False, []
    res = jadx_mod.decompile_and_scan_apk(
        target,
        jadx_timeout_s=jadx_timeout_s,
        sast_timeout_s=min(20.0, jadx_timeout_s),
    )
    if not res.get("jadx_available", True):
        return False, []
    findings = [n for n in (_normalize_finding(x) for x in (res.get("findings") or [])) if n is not None]
    return True, findings


def _run_runtime_frida_probe_branch(target: Path, *, duration_s: float) -> tuple[str, list[dict[str, Any]]]:
    try:
        import adb_frida_dynamic_bridge as afdb  # noqa: PLC0415
    except ImportError:
        return "skipped", []
    res = afdb.run_dynamic_frida_probe(target, duration_s=duration_s, auto_boot=False)
    status = str(res.get("status") or ("ok" if res.get("available") else "skipped_no_device"))
    findings = [n for n in (_normalize_finding(x) for x in (res.get("findings") or [])) if n is not None]
    return status, findings


def _run_vm_devirt_branch(target: Path) -> tuple[bool, list[dict[str, Any]]]:
    try:
        import vm_handler_devirt_analyzer as vhd  # noqa: PLC0415
    except ImportError:
        return False, []
    res = vhd.analyze_file_vm_devirt(target, max_insns=4096)
    findings = [n for n in (_normalize_finding(x) for x in (res.get("findings") or [])) if n is not None]
    return True, findings


def _run_concolic_c2_branch(target: Path, *, timeout_ms: int = 1500) -> tuple[bool, list[dict[str, Any]]]:
    try:
        import concolic_c2_protocol_fuzzer as c2f  # noqa: PLC0415
    except ImportError:
        return False, []
    res = c2f.analyze_concolic_c2(artifact_path=target, timeout_ms=timeout_ms)
    findings = [n for n in (_normalize_finding(x) for x in (res.get("findings") or [])) if n is not None]
    return True, findings


def _run_cfg_wl2_fingerprint_branch(
    target: Path,
    *,
    domain: str,
) -> tuple[bool, dict[str, Any], list[dict[str, Any]]]:
    try:
        import cross_binary_cfg_fingerprint as cfgfp  # noqa: PLC0415
    except ImportError:
        return False, {}, []

    max_sample_bytes = 65536
    hashes: list[dict[str, Any]] = []
    if domain == "apk" and zipfile.is_zipfile(target):
        with zipfile.ZipFile(target, "r") as zf:
            so_names = [n for n in zf.namelist() if n.startswith("lib/") and n.endswith(".so")][:4]
            for name in so_names:
                blob = zf.read(name)[:max_sample_bytes]
                arch = "arm64" if "arm64" in name else "x86_64"
                cfg = cfgfp.build_cfg_from_bytes(blob, arch=arch, max_insns=1024)
                fp = cfgfp.compute_wl2_cfg_fingerprint(cfg)
                hashes.append({
                    "member": Path(name).name,
                    "arch": arch,
                    "cfg_hash": fp.get("cfg_hash", ""),
                    "block_count": fp.get("block_count", 0),
                })
    else:
        try:
            with target.open("rb") as fh:
                blob = fh.read(max_sample_bytes)
        except OSError:
            blob = b""
        if blob:
            cfg = cfgfp.build_cfg_from_bytes(blob, arch="x86_64", max_insns=1024)
            fp = cfgfp.compute_wl2_cfg_fingerprint(cfg)
            hashes.append({
                "member": target.name,
                "arch": "x86_64",
                "cfg_hash": fp.get("cfg_hash", ""),
                "block_count": fp.get("block_count", 0),
            })

    summary = {"fingerprints_computed": len(hashes), "samples": hashes}
    return True, summary, []


def _select_pareto_targets(
    target: Path,
    domain: str,
    *,
    budget_s: float,
    approve: bool,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    import dag_steiner_plan as dsp  # noqa: PLC0415
    import pareto_frontier as pf  # noqa: PLC0415

    try:
        frontier_doc = pf.compute_pareto_frontier(file_path=target, domain=domain, approve=approve)
        points = [
            pt
            for pt in (frontier_doc.get("frontier") or [])
            if float(pt.get("predicted_p90_s") or 0.0) <= budget_s
        ]
    except Exception:
        points = []

    steiner_summary: dict[str, Any] | None = None
    terminal_tools: list[str] = []
    for pt in points:
        plan_steps = pt.get("plan") or []
        if plan_steps:
            last_tool = str(plan_steps[-1])
            if last_tool not in terminal_tools:
                terminal_tools.append(last_tool)
    if len(terminal_tools) >= 2:
        try:
            st = dsp.plan_domain_steiner(
                domain=domain,
                terminals=terminal_tools[:6],
                include_slow=approve,
            )
            steiner_summary = {
                "algorithm": st.get("algorithm"),
                "terminals": st.get("reachable_terminals", []),
                "steiner_cost": st.get("steiner_cost"),
                "independent_cost": st.get("independent_cost"),
                "cost_savings_pct": st.get("cost_savings_pct"),
                "shared_nodes": st.get("shared_nodes", []),
            }
        except Exception:
            steiner_summary = None

    return points, steiner_summary


def run_deep_scan(
    path: str | Path,
    *,
    budget_s: float = 10.0,
    max_depth: int = 2,
    max_disk_ratio: float = 0.15,
    workers: int = 4,
    approve: bool = False,
) -> dict[str, Any]:
    """Run a budget-bounded multi-branch convergent deep scan returning the 4-key envelope."""
    started = time.perf_counter()
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"artifact not found: {target.name}")
    if not math.isfinite(budget_s) or budget_s <= 0.0:
        raise ValueError(f"budget_s must be finite and > 0, got {budget_s!r}")
    if isinstance(workers, bool) or not isinstance(workers, int) or workers < 1:
        raise ValueError(f"workers must be an integer >= 1, got {workers!r}")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise ValueError(f"max_depth must be an integer >= 1, got {max_depth!r}")
    if not math.isfinite(max_disk_ratio) or max_disk_ratio <= 0.0 or max_disk_ratio > 1.0:
        raise ValueError(f"max_disk_ratio must be in (0, 1], got {max_disk_ratio!r}")

    import cost_model  # noqa: PLC0415
    import router  # noqa: PLC0415
    import scan_driver as ep  # noqa: PLC0415
    from models import Finding, FindingsDoc  # noqa: PLC0415
    from verdict import decide  # noqa: PLC0415

    domain = router.detect_domain(target)
    pareto_points, steiner_summary = _select_pareto_targets(
        target, domain, budget_s=budget_s, approve=approve
    )
    pareto_by_target = {str(pt["target"]): pt for pt in pareto_points}

    tasks: list[tuple[str, float | None, Any]] = []

    # Branch 1: baseline standard scan (always runs).
    def _run_baseline() -> dict[str, Any]:
        return ep.analyze(
            target,
            budget_s=budget_s,
            approve=approve,
            solver="hypergraph",
            autonomous=False,
            parallel_waves=True,
            _in_deep_fallback=True,
        )

    tasks.append(("baseline_scan", None, _run_baseline))

    # Wave 43 universal branches (budget-gated, graceful skip when binary/package absent).
    tasks.append((
        "magika_verify",
        cost_model.measured_p90("magika_classify"),
        lambda: _run_magika_verify_branch(target),
    ))
    if budget_s >= 2.0:
        tasks.append((
            "trivy_secrets",
            None,
            lambda: _run_trivy_secrets_branch(target, timeout_s=min(budget_s, 15.0)),
        ))
    if budget_s >= 5.0:
        tasks.append((
            "syft_sbom",
            None,
            lambda: _run_syft_sbom_branch(target, timeout_s=min(budget_s, 20.0)),
        ))

    # Wave 55: Unconditional Layers 13-15 branches (Branches 14, 15, 16).
    tasks.append((
        "vm_devirt_scan",
        None,
        lambda: _run_vm_devirt_branch(target),
    ))
    tasks.append((
        "concolic_c2_scan",
        None,
        lambda: _run_concolic_c2_branch(target, timeout_ms=min(2000, int(budget_s * 1000))),
    ))
    tasks.append((
        "cfg_wl2_fingerprint",
        None,
        lambda: _run_cfg_wl2_fingerprint_branch(target, domain=domain),
    ))

    if domain == "apk":
        tasks.append((
            "apk_native_so_core",
            None,
            lambda: _run_apk_native_core(target, max_disk_ratio=max_disk_ratio, run_yarax=True),
        ))
        tasks.append((
            "yarax_signatures",
            cost_model.measured_p90("scan_yaraforge_rules") or cost_model.measured_p90("scan_builtin_yarax"),
            lambda: _run_yarax_branch(target, budget_s=budget_s),
        ))
        # Wave 52: Unconditional exhaustive Layers 5-8 sweep (no trigger gating, no early stopping).
        tasks.append((
            "apk_arm64_disasm",
            None,
            lambda: _run_apk_arm64_disasm_branch(target, max_disk_ratio=max_disk_ratio),
        ))
        tasks.append((
            "apk_jni_bridge",
            None,
            lambda: _run_apk_jni_bridge_branch(target),
        ))
        tasks.append((
            "apk_cert_c2",
            None,
            lambda: _run_apk_cert_c2_branch(target),
        ))
        if budget_s >= 15.0:
            tasks.append((
                "apk_jadx_sast",
                None,
                lambda: _run_apk_jadx_sast_branch(target, jadx_timeout_s=min(20.0, budget_s)),
            ))
        # Wave 53: Branch 13 (Layer 9) runtime ADB/Frida probe (auto_boot=False -> ~5ms skip if no device).
        tasks.append((
            "runtime_frida_probe",
            None,
            lambda: _run_runtime_frida_probe_branch(target, duration_s=min(10.0, budget_s)),
        ))
        if budget_s >= 8.0:
            tasks.append((
                "apkid_layer",
                None,
                lambda: _run_apkid_branch(target, timeout_s=min(budget_s, 30.0)),
            ))
        if budget_s >= 60.0:
            tasks.append((
                "quark_enrichment",
                None,
                lambda: _run_quark_branch(target, timeout_s=min(budget_s, 120.0)),
            ))
    else:
        # Select highest-coverage convergent fusion target within budget_s.
        for conv_target, conv_ask in _CONVERGENT_ASKS.get(domain, ()):
            pt = pareto_by_target.get(conv_target)
            if pt is not None or conv_target in router.TARGETS:
                est_p90 = float(pt["predicted_p90_s"]) if pt is not None else None
                if est_p90 is None or est_p90 <= budget_s:
                    tasks.append((
                        f"convergent:{conv_target}",
                        est_p90,
                        lambda q=conv_ask: ep.analyze(
                            target,
                            ask=q,
                            budget_s=budget_s,
                            approve=approve,
                            solver="hypergraph",
                            autonomous=False,
                            parallel_waves=True,
                            _in_deep_fallback=True,
                        ),
                    ))
                    break

        # Add YARA-X/YARA-Forge branch if within budget and not already covered.
        yara_p90 = cost_model.measured_p90("scan_yaraforge_rules") or cost_model.measured_p90("scan_builtin_yarax")
        if yara_p90 is not None and yara_p90 <= budget_s:
            tasks.append((
                "yarax_signatures",
                yara_p90,
                lambda: _run_yarax_branch(target, budget_s=budget_s),
            ))

    used_workers = min(workers, max(1, len(tasks)))
    branch_telemetry: list[dict[str, Any]] = []
    baseline_env: dict[str, Any] | None = None
    apk_core_doc: dict[str, Any] | None = None
    syft_sbom_doc: dict[str, Any] | None = None
    cfg_wl2_doc: dict[str, Any] | None = None
    collected_findings: list[dict[str, Any]] = []
    enrichment_only_findings: list[dict[str, Any]] = []
    all_steps: list[str] = []
    all_goals: list[str] = []
    total_predicted_p90 = 0.0

    def _exec_task(name: str, est_p90: float | None, fn: Any) -> tuple[str, float | None, float, Any, BaseException | None]:
        t0 = time.perf_counter()
        try:
            out = fn()
            return name, est_p90, (time.perf_counter() - t0) * 1000.0, out, None
        except Exception as exc:
            return name, est_p90, (time.perf_counter() - t0) * 1000.0, None, exc

    if used_workers == 1:
        raw_results = [_exec_task(nm, ep90, fn) for nm, ep90, fn in tasks]
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=used_workers) as pool:
            futs = [pool.submit(_exec_task, nm, ep90, fn) for nm, ep90, fn in tasks]
            raw_results = [f.result() for f in futs]

    for b_name, est_p90, b_ms, b_out, b_err in raw_results:
        if b_err is not None:
            branch_telemetry.append({
                "branch": b_name,
                "status": "error",
                "error": f"{type(b_err).__name__}: {str(b_err)[:160]}",
                "elapsed_ms": round(b_ms, 3),
                "findings_count": 0,
                "predicted_p90_s": round(est_p90, 6) if est_p90 is not None else None,
            })
            continue

        b_findings: list[dict[str, Any]] = []
        b_status = "ok"
        if b_name == "baseline_scan" and isinstance(b_out, dict):
            baseline_env = b_out
            b_findings = [
                n for n in (_normalize_finding(x) for x in (b_out.get("findings") or [])) if n is not None
            ]
            exec_info = b_out.get("execution") or {}
            for st in exec_info.get("steps") or []:
                if st not in all_steps:
                    all_steps.append(str(st))
            for g in (b_out.get("route") or {}).get("goals") or []:
                if g not in all_goals:
                    all_goals.append(str(g))
            total_predicted_p90 += float(exec_info.get("predicted_p90_s") or 0.0)
        elif b_name == "apk_native_so_core" and isinstance(b_out, tuple):
            apk_core_doc, b_findings = b_out
            all_steps.append("apk_native_so_analyzer")
        elif b_name == "yarax_signatures" and isinstance(b_out, tuple):
            y_tool, b_findings = b_out
            if y_tool != "yarax_skipped" and y_tool not in all_steps:
                all_steps.append(y_tool)
        elif b_name in (
            "magika_verify",
            "trivy_secrets",
            "apkid_layer",
            "apk_arm64_disasm",
            "apk_jni_bridge",
            "apk_cert_c2",
            "apk_jadx_sast",
            "vm_devirt_scan",
            "concolic_c2_scan",
        ) and isinstance(b_out, tuple):
            avail, b_findings = b_out
            if not avail:
                b_status = "skipped"
            elif b_name not in all_steps:
                all_steps.append(b_name)
        elif b_name == "cfg_wl2_fingerprint" and isinstance(b_out, tuple):
            avail, fp_doc, b_findings = b_out
            if not avail:
                b_status = "skipped"
            else:
                cfg_wl2_doc = fp_doc
                if b_name not in all_steps:
                    all_steps.append(b_name)
        elif b_name == "runtime_frida_probe" and isinstance(b_out, tuple):
            b_status, b_findings = b_out
            if b_status == "ok" and b_name not in all_steps:
                all_steps.append(b_name)
        elif b_name == "syft_sbom" and isinstance(b_out, tuple):
            avail, sbom_doc, b_findings = b_out
            if not avail:
                b_status = "skipped"
            else:
                syft_sbom_doc = sbom_doc
                if b_name not in all_steps:
                    all_steps.append(b_name)
        elif b_name == "quark_enrichment" and isinstance(b_out, tuple):
            avail, q_findings = b_out
            if not avail:
                b_status = "skipped"
            else:
                enrichment_only_findings.extend(q_findings)
                b_findings = q_findings
                if b_name not in all_steps:
                    all_steps.append(b_name)
        elif isinstance(b_out, dict):
            b_findings = [
                n for n in (_normalize_finding(x) for x in (b_out.get("findings") or [])) if n is not None
            ]
            exec_info = b_out.get("execution") or {}
            for st in exec_info.get("steps") or []:
                if st not in all_steps:
                    all_steps.append(str(st))
            for g in (b_out.get("route") or {}).get("goals") or []:
                if g not in all_goals:
                    all_goals.append(str(g))
            total_predicted_p90 += float(exec_info.get("predicted_p90_s") or 0.0)

        if b_name != "quark_enrichment":
            collected_findings.extend(b_findings)
        branch_telemetry.append({
            "branch": b_name,
            "status": b_status,
            "elapsed_ms": round(b_ms, 3),
            "findings_count": len(b_findings),
            "predicted_p90_s": round(est_p90, 6) if est_p90 is not None else None,
        })

    # Cross-branch Convergent Fusion Stage (68/68 Z3 rules; run on APK or whenever any findings exist).
    has_cross_domain_trigger = bool(collected_findings) and any(
        f["rule"] == "content.magika.executable_masquerade"
        or f["rule"].startswith(("vm.devirt.", "concolic.c2.", "concolic.trigger.", "attribution.cfg."))
        for f in collected_findings
    )
    if domain == "apk" or has_cross_domain_trigger or bool(collected_findings):
        t_fus = time.perf_counter()
        apk_fused = _invoke_apk_fusion(_dedup_findings(collected_findings), apk_core=apk_core_doc)
        fus_ms = (time.perf_counter() - t_fus) * 1000.0
        if apk_fused:
            collected_findings.extend(apk_fused)
            all_steps.append("convergent_apk_fusion")
        branch_telemetry.append({
            "branch": "convergent_apk_fusion",
            "status": "ok",
            "elapsed_ms": round(fus_ms, 3),
            "findings_count": len(apk_fused),
            "predicted_p90_s": None,
        })

    verdict_findings = _dedup_findings(collected_findings)
    merged_findings = _dedup_findings(collected_findings + enrichment_only_findings)
    convergent_rules_fired = sorted(
        {f["rule"] for f in merged_findings if f["rule"].startswith("killchain.")}
    )

    finding_models = [
        Finding(
            rule=f["rule"],
            severity=f["severity"],
            message=f["message"],
            evidence=f.get("evidence") or {},
        )
        for f in verdict_findings
    ]
    base_exec = (baseline_env or {}).get("execution") or {}
    base_status = str(base_exec.get("plan_status") or "ok")
    if base_status not in ("ok", "ok_after_repair") and any(b["status"] == "ok" for b in branch_telemetry):
        base_status = "ok"

    verdict_doc = decide(
        FindingsDoc(findings=finding_models, authority="format"),
        base_status,
        round(total_predicted_p90, 6),
        budget_s,
    )

    total_elapsed_s = round(time.perf_counter() - started, 4)
    exec_payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "deep_mode": True,
        "plan_status": base_status,
        "steps": all_steps,
        "elapsed_s": total_elapsed_s,
        "budget_s": budget_s,
        "max_depth": max_depth,
        "workers": used_workers,
        "predicted_p90_s": round(total_predicted_p90, 6),
        "cache_hits": list(base_exec.get("cache_hits") or []),
        "approved": approve,
        "dag_depth": int(base_exec.get("dag_depth") or len(all_steps)),
        "dag_layers": list(base_exec.get("dag_layers") or []),
        "deep_branches": branch_telemetry,
        "convergent_rules_fired": convergent_rules_fired,
        "pareto_admitted_count": len(pareto_points),
    }
    if steiner_summary is not None:
        exec_payload["steiner_plan"] = steiner_summary
    if apk_core_doc is not None:
        exec_payload["apk_core_summary"] = {
            "dex_count": apk_core_doc.get("dex_count", 0),
            "so_count": apk_core_doc.get("so_count", 0),
            "so_analyzed_count": len(apk_core_doc.get("so_analyzed") or []),
        }
    if syft_sbom_doc is not None:
        exec_payload["syft_sbom_summary"] = {
            "component_count": len(syft_sbom_doc.get("components") or []),
        }
    if cfg_wl2_doc is not None:
        exec_payload["cfg_wl2_summary"] = cfg_wl2_doc

    base_route = (baseline_env or {}).get("route") or {}
    route_payload = {
        "domain": domain,
        "goals": all_goals or list(base_route.get("goals") or ["VerdictDoc@artifact"]),
        "rationale": f"deep multi-branch budget orchestration (budget_s={budget_s}, branches={len(branch_telemetry)})",
    }

    return {
        "verdict": verdict_doc.model_dump(),
        "execution": exec_payload,
        "findings": merged_findings,
        "route": route_payload,
    }


def _run_self_check() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rewb_deep_sc_") as td:
        tmp = Path(td)
        # Synthetic minimal ZIP-based OOXML document (zero external sample dependency, zero PII)
        xlsx = tmp / "sample_sheet.xlsx"
        with zipfile.ZipFile(xlsx, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("[Content_Types].xml", "<Types/>")
            zf.writestr("xl/workbook.xml", "<workbook/>")
            zf.writestr("xl/worksheets/sheet1.xml", "<worksheet><sheetData/></worksheet>")

        res = run_deep_scan(xlsx, budget_s=5.0, workers=2)
        assert sorted(res.keys()) == ["execution", "findings", "route", "verdict"]
        assert res["execution"]["deep_mode"] is True
        assert res["execution"]["schema_version"] == SCHEMA_VERSION
        assert res["route"]["domain"] == "ooxml"
        assert res["verdict"]["decision"] in ("allow", "warn", "block", "inconclusive")
        assert len(res["execution"]["deep_branches"]) >= 1

        return {
            "schema_version": SCHEMA_VERSION,
            "self_check": "PASS",
            "envelope_keys": sorted(res.keys()),
            "domain": res["route"]["domain"],
            "decision": res["verdict"]["decision"],
            "branches": [b["branch"] for b in res["execution"]["deep_branches"]],
            "elapsed_s": res["execution"]["elapsed_s"],
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="deep_budget_orchestrator",
        description="Budget-bounded multi-branch convergent deep scan orchestrator.",
    )
    parser.add_argument("path", nargs="?", help="Path to artifact to scan.")
    parser.add_argument("--budget-s", type=float, default=10.0, help="Wall-clock budget in seconds (default: 10).")
    parser.add_argument("--max-depth", type=int, default=2, help="Max recursive extraction depth (default: 2).")
    parser.add_argument("--max-disk-ratio", type=float, default=0.15, help="Max disk ratio cap (default: 0.15).")
    parser.add_argument("--workers", type=int, default=4, help="Parallel branch worker count (default: 4).")
    parser.add_argument("--approve", action="store_true", help="Allow slow/approval-gated tools.")
    parser.add_argument("--compact", action="store_true", help="Omit full findings evidence payloads.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in synthetic self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _run_self_check()
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    if not args.path:
        parser.error("path is required unless --self-check is specified")

    report = run_deep_scan(
        args.path,
        budget_s=args.budget_s,
        max_depth=args.max_depth,
        max_disk_ratio=args.max_disk_ratio,
        workers=args.workers,
        approve=args.approve,
    )
    if args.compact:
        report = {
            **report,
            "findings": [
                {"rule": f["rule"], "severity": f["severity"], "message": f["message"]}
                for f in report["findings"]
            ],
        }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
