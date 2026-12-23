"""plugin_loader.py -- drop a file in plugins/, get a graph node.

Two plugin kinds, because the honest boundary is "what a declaration can say":

  *.toml  run a command, map some JSON into FindingsDoc. Covers most scanners
          (capa, yara-with-wrapper, exiftool, custom CLI tools).
  *.py    everything else: produces a directory, needs a rule engine, wants a
          post-script. Still no core edit -- it imports the same registration
          API the loader uses.

Capability probe runs before registration: a tool that cannot run on this box
must not exist in the graph (binwalk taught that lesson).
"""
import importlib
import importlib.util
import json
import math
import os
import shutil
import subprocess
import tempfile
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import cost_model
import tools_re
from models import Finding, FindingsDoc, HashDoc, InfoDoc, JsonDoc, PackingDoc, SectionsDoc, StringsDoc
from typed_graph import REG, Domain, NonEmpty

from ..core._paths import TOOLGRAPH_ROOT

PLUGIN_DIR = Path(os.environ.get("REWB_PLUGINS", TOOLGRAPH_ROOT / "plugins"))
# Generated plugins live here and nowhere else. The generator that wrote a
# plugin straight into config.py / typed_graph.py mid-import cost a torn read
# ("DomainLattice has no attribute _parent_of") and silently dropped whole
# config sections -- see reflexion_lessons.jsonl.
AUTO_DIR = PLUGIN_DIR / "auto"
PACKS_DIR = PLUGIN_DIR / "packs"
AUTO_SUFFIXES = {".toml", ".py"}
# Never writable by a generator, whatever path it computes.
CORE_NAMES = frozenset({
    "config.py", "typed_graph.py", "router.py", "verdict.py", "planner_runtime.py",
    "planner_types.py", "scan_driver.py",
    "consumers.py", "tools_re.py", "models.py", "hashing.py", "cache.py",
    "entrypoint.py", "plan_cache.py", "rewb_config.toml",
    "cost_model.py", "latency_ledger.py",
    "cold_probe.py", "scan_tools.py", "retrieval_scaling.py",
    "advanced_planner.py", "runtime_healing.py", "online_adaptation.py",
    "wave_executor.py", "inproc_tools.py", "warm_daemon.py",
    "fast_pe_mmap.py", "fast_elf_macho_mmap.py", "fast_strings_mmap.py",
    "content_cas.py", "parallel_batch.py", "tier5_analyzers.py",
    "native_accelerators.py",
    "compiled_hypergraph.py", "dotnet_clr_analyzer.py", "micro_emulator.py",
    "smt_deobfuscator.py", "forensic_analyzers.py", "isal_stream.py",
    "similarity_engine.py",
    "stream_carver.py", "image_polyglot.py", "jvm_bytecode_analyzer.py",
    "crypto_attribution.py", "structured_data_audit.py",
    "pdf_ocr_bridge.py", "archive_deep_carver.py", "script_auditor.py",
    "campaign_correlator.py",
    "go_rust_attribution.py", "ole2_msi_auditor.py", "elf_dynamic_audit.py",
    "recursive_bridges.py", "watch_daemon.py", "fast_serializer.py",
    "yara_builtin_rules.py",
    "pe_authenticode_audit.py", "dotnet_il_decompiler.py",
    "macho_entitlements_audit.py", "ioc_extractor_simd.py",
    "windows_lnk_pe_resource.py", "sarif_stix_exporter.py",
    "async_daemon_client.py",
    "shellcode_sifter.py", "office_rtf_ole_audit.py", "firmware_rom_audit.py",
    "evtx_syslog_audit.py", "entropy_heatmap_simd.py", "html_report_generator.py",
    "yara_rule_compiler_cache.py", "graph_visualizer.py", "pe_overlay_carver.py",
    "binary_toolchain_fp.py", "pdf_active_streams.py",
    "convergent_pe_fusion.py", "convergent_unix_fusion.py",
    "convergent_doc_fusion.py", "convergent_dynamic_fusion.py",
    "stacked_payload_bridges.py", "yarax_forge_scanner.py",
    "signify_authenticode_verifier.py", "oletools_macro_deobf.py",
    "malduck_config_extractor.py", "convergent_meta_fusion.py",
    "counterfactual_explainer.py", "supply_chain_diff.py",
    "evidence_bundle.py", "vendor_bootstrap.py",
    "live_explorer_ui.py", "convergence_formal_verifier.py", "plugin_sdk.py",
    "streaming_pipeline.py", "behavioral_index.py", "benchmark_gate.py",
    "policy_engine.py", "cyclonedx_exporter.py",
    "ed25519_signer.py", "metrics_exporter.py",
    "conformal_monitor.py",
    "pareto_frontier.py", "corpus_threat_graph.py", "ledger_recalibrator.py",
    "openapi_spec.py", "policy_optimizer.py",
    "sdk_client_generator.py", "rule_coverage_analyzer.py", "repro_manifest.py",
    "stix2_exporter.py", "dag_dot_exporter.py", "corpus_diff_report.py",
    "yara_rule_synthesizer.py", "in_toto_statement.py", "verdict_certificate.py",
    "sigma_rule_synthesizer.py", "triage_queue_scheduler.py", "evidence_transparency_log.py",
    "shapley_rule_attribution.py", "oci_cosign_bundle.py", "daemon_rate_limiter.py",
    "merkle_log_consistency.py", "k8s_admission_webhook.py", "github_sarif_pr_comment.py",
    "banzhaf_power_index.py", "spdx3_sbom_exporter.py",
    "policy_z3_equivalence.py", "mcp_server_stdio.py",
    "policy_z3_synthesizer.py", "tlog_signed_checkpoint.py", "otel_trace_exporter.py",
    "k_of_n_threshold_signer.py", "dag_critical_path.py", "rego_policy_compiler.py",
    "cedar_policy_compiler.py", "k8s_helm_chart_generator.py", "verdict_coalition_core.py",
    "cel_policy_compiler.py", "dag_min_cut_analyzer.py", "slsa_provenance_v1.py",
    "policy_multi_target_compiler.py", "dag_dominator_tree.py", "csaf_vex_exporter.py",
    "ocsf_event_exporter.py", "dag_betweenness_centrality.py",
    "policy_z3_conflict_minimizer.py", "dag_tarjan_bridges.py", "github_sarif_baseline_gate.py",
    "dag_spectral_analysis.py", "verdict_owen_coalition.py", "exchange_format_matrix.py",
    "dag_steiner_plan.py", "verdict_deegan_packel.py", "verifiable_audit_pack.py",
    "apk_native_so_analyzer.py", "convergent_apk_fusion.py", "deep_budget_orchestrator.py",
    "apkid_layer_adapter.py", "magika_content_verifier.py", "supply_chain_trivy_syft.py",
    "oci_container_layer_scanner.py", "package_ecosystem_deep_scanner.py", "workspace_sept_deep_scanner.py",
    "opengrep_ast_scanner.py", "gitleaks_secret_scanner.py",
    "apk_jadx_sast_bridge.py", "deep_verdict_explainer.py",
    "elf_pe_callgraph_taint.py", "wasm_bytecode_deep_analyzer.py", "signed_deep_verdict_pack.py",
    "firmware_elf_iot_analyzer.py",
    "campaign_correlator_graph.py", "document_payload_deep_extractor.py",
    "policy_proof_carrying_verdict.py", "universal_artifact_router.py", "community_health_audit.py",
    "adversarial_evasion_audit.py", "binary_patch_diff_analyzer.py",
    "apk_arm64_so_disasm.py", "apk_jni_bridge_tracer.py", "apk_cert_c2_extractor.py",
    "adb_frida_dynamic_bridge.py",
    "runtime_memory_unpacker.py", "native_unicorn_z3_deobf.py", "kernel_pcap_trace_analyzer.py",
    "vm_handler_devirt_analyzer.py", "concolic_c2_protocol_fuzzer.py", "cross_binary_cfg_fingerprint.py",
    "web_url_surface_analyzer.py", "ip_domain_recon_analyzer.py",
    "iac_cicd_supplychain_analyzer.py", "ml_model_supplychain_analyzer.py",
    "smart_contract_evm_analyzer.py", "email_phishing_forensics.py",
    "setup_tools.py",
    "primitive_recursive_unpacker.py", "primitive_declarative_text.py",
    "primitive_live_resolver.py", "primitive_forensic_binary.py",
    "fixpoint_decomposer.py", "datalog_poc_reasoner.py",
    "osv_grype_vuln_adapter.py", "floss_qpdf_adapter.py",
    "proof_lab_core.py", "proof_lab_chain.py", "proof_lab_c_target.py", "proof_lab_c_external_oracle.py", "proof_lab_ns_sandbox.py", "proof_lab_upstream_cjson.py", "proof_lab_cjson_candidate_loop.py", "proof_lab_t3_benchmark.py", "proof_lab_upstream_stb.py", "proof_lab_node_chain.py", "proof_lab_node_boundary.py",
})
LESSONS = cost_model.LESSONS
# A structural analyser speaks with this authority; anything else may describe
# bytes but may not ground a verdict (consumers.evaluate_verdict enforces it).
FORMAT_AUTHORITY = "format"
# Intent registration has to survive the import order: planner_runtime calls
# load_all() while router is still initialising, so a plugin's keywords are
# queued and flushed by router once register_intent exists.
_PENDING_INTENTS: list[tuple] = []
_REGISTER_INTENT_HOOK: Callable[..., Any] | None = None
_PENDING_DOMAINS: list[dict[str, Any]] = []
_REGISTER_DOMAIN_HOOK: Callable[..., Any] | None = None
_PENDING_DEEP_ROUTES: list[dict[str, Any]] = []
_REGISTER_DEEP_ROUTE_HOOK: Callable[..., Any] | None = None
_PENDING_SAFE_DOMAINS: list[str] = []
_ENABLE_SAFE_DOMAIN_HOOK: Callable[[str], Any] | None = None
_DYNAMIC_CORE_CACHE: frozenset[str] | None = None


def _protected_core_names() -> frozenset[str]:
    """Union of static CORE_NAMES and live repository Python/config filenames."""
    global _DYNAMIC_CORE_CACHE
    if _DYNAMIC_CORE_CACHE is not None:
        return _DYNAMIC_CORE_CACHE
    names = set(CORE_NAMES)
    for folder in (
        TOOLGRAPH_ROOT,
        TOOLGRAPH_ROOT / "scripts",
        TOOLGRAPH_ROOT / "promote",
    ):
        if folder.is_dir():
            names.update(p.name for p in folder.glob("*.py"))
    pkg_dir = TOOLGRAPH_ROOT / "src" / "toolgraph_sec"
    if pkg_dir.is_dir():
        names.update(p.name for p in pkg_dir.rglob("*.py"))
    _DYNAMIC_CORE_CACHE = frozenset(names)
    return _DYNAMIC_CORE_CACHE

# Port type names a plugin may reference. Resolved from real classes, so a typo
# fails at load instead of producing a node nothing can bind.
PORT_TYPES = {
    "ArtifactPath": tools_re.ArtifactPath,
    "TextDoc": tools_re.TextDoc,
    "JsonDoc": __import__("models").JsonDoc,
    "FindingsDoc": FindingsDoc,
    "InfoDoc": InfoDoc,
    "SectionsDoc": SectionsDoc,
    "StringsDoc": StringsDoc,
    "PackingDoc": PackingDoc,
    "HashDoc": HashDoc,
}


def _dig(payload, path: str, default=None):
    current = payload
    for part in str(path).split("."):
        if isinstance(current, dict):
            current = current.get(part)
        else:
            return default
        if current is None:
            return default
    return current


def lesson(kind: str, detail: str) -> None:
    """Append to the reflexion log. One JSON object per line, never rewritten."""
    cost_model.lesson(kind, detail, path=LESSONS)


def write_gate(target: Path) -> Path:
    """The only path a generated plugin may be written to.

    Resolved before checking, so `plugins/auto/../../config.py` is rejected
    rather than merely looking local.
    """
    resolved = Path(target).resolve()
    allowed = AUTO_DIR.resolve()
    if allowed != resolved and allowed not in resolved.parents:
        raise PermissionError(f"plugins may only be written under {allowed}: {resolved}")
    if resolved.name in _protected_core_names():
        raise PermissionError(f"core file is not a plugin target: {resolved.name}")
    if resolved.suffix not in AUTO_SUFFIXES:
        raise PermissionError(f"plugin must be one of {sorted(AUTO_SUFFIXES)}: {resolved.name}")
    return resolved


def install_plugin(name: str, text: str, suffix: str = ".toml") -> Path:
    """Write a generated plugin atomically, or refuse.

    tmp + os.replace: a loader that imports a half-written file is how a
    syntactically broken plugin turns into a startup that fails once and
    succeeds the next time.
    """
    safe = "".join(ch for ch in name if ch.isalnum() or ch in "_-")
    if not safe or safe != name:
        raise ValueError(f"unsafe plugin name: {name!r}")
    target = write_gate(AUTO_DIR / f"{safe}{suffix}")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, target)
    return target


def _is_auto(path: Path) -> bool:
    try:
        return path.resolve().parent == AUTO_DIR.resolve()
    except OSError:
        return False


def _check_authority(
    declared: object,
    origin: str,
    *,
    is_pack: bool = False,
    in_domain: str = "artifact",
) -> tuple[str | None, str | None]:
    """(authority, rejection).

    `plugins/auto/` may never claim `format`. Reviewed Domain Packs under
    `plugins/packs/<pack>/pack.toml` may claim `format` ONLY for a concrete
    domain they parse (`in_domain` not in `{'', 'any', 'artifact'}`).
    """
    if declared is None or str(declared).strip() == "":
        return None, "missing authority"
    value = str(declared).strip()
    if value == FORMAT_AUTHORITY:
        if not is_pack:
            return None, f"authority {FORMAT_AUTHORITY!r} is reserved for core structure analysers"
        dom = in_domain.strip()
        if dom in ("", "any", "artifact"):
            return None, f"format authority in pack {origin!r} requires a concrete in_domain, got {dom!r}"
    return value, None


def _parse_magic_list(spec: dict[str, Any]) -> tuple[bytes, ...]:
    out: list[bytes] = []
    for hx in spec.get("magic_hex") or ():
        raw = str(hx).strip().replace(" ", "")
        if raw:
            out.append(bytes.fromhex(raw))
    for asc in spec.get("magic_ascii") or ():
        if asc:
            out.append(str(asc).encode("utf-8"))
    return tuple(dict.fromkeys(out))


def queue_domain(
    name: str,
    *,
    parent: str = "artifact",
    exts: tuple[str, ...] | list[str] = (),
    magic: tuple[bytes, ...] | list[bytes] = (),
) -> None:
    _PENDING_DOMAINS.append({
        "name": name,
        "parent": parent,
        "exts": tuple(exts),
        "magic": tuple(magic),
    })
    flush_domains()


def flush_domains(register_fn: Callable[..., Any] | None = None) -> int:
    """Flush queued Domain Pack lattice entries via injected `LAT.register_domain`."""
    global _REGISTER_DOMAIN_HOOK
    if register_fn is not None:
        _REGISTER_DOMAIN_HOOK = register_fn
    fn = register_fn or _REGISTER_DOMAIN_HOOK
    if not _PENDING_DOMAINS or fn is None:
        return 0
    flushed = 0
    while _PENDING_DOMAINS:
        item = _PENDING_DOMAINS.pop(0)
        fn(item["name"], parent=item["parent"], exts=item["exts"], magic=item["magic"])
        flushed += 1
    return flushed


def queue_deep_route(route_spec: dict[str, Any]) -> None:
    _PENDING_DEEP_ROUTES.append(route_spec)
    flush_deep_routes()


def flush_deep_routes(register_fn: Callable[..., Any] | None = None) -> int:
    """Flush queued Domain Pack deep routes via injected `register_deep_route`."""
    global _REGISTER_DEEP_ROUTE_HOOK
    if register_fn is not None:
        _REGISTER_DEEP_ROUTE_HOOK = register_fn
    fn = register_fn or _REGISTER_DEEP_ROUTE_HOOK
    if not _PENDING_DEEP_ROUTES or fn is None:
        return 0
    flushed = 0
    while _PENDING_DEEP_ROUTES:
        item = _PENDING_DEEP_ROUTES.pop(0)
        fn(**item)
        flushed += 1
    return flushed


def queue_safe_domain(domain: str) -> None:
    _PENDING_SAFE_DOMAINS.append(domain)
    flush_safe_domains()


def flush_safe_domains(enable_fn: Callable[[str], Any] | None = None) -> int:
    """Enable `safe`/`verdict` routing for concrete Domain Pack formats."""
    global _ENABLE_SAFE_DOMAIN_HOOK
    if enable_fn is not None:
        _ENABLE_SAFE_DOMAIN_HOOK = enable_fn
    fn = enable_fn or _ENABLE_SAFE_DOMAIN_HOOK
    if not _PENDING_SAFE_DOMAINS or fn is None:
        return 0
    flushed = 0
    while _PENDING_SAFE_DOMAINS:
        fn(_PENDING_SAFE_DOMAINS.pop(0))
        flushed += 1
    return flushed


def _make_runner(spec: dict, authority: str | None = None, out_py=FindingsDoc):
    command = spec["command"]
    output = spec.get("output", {})
    timeout = float(spec.get("timeout_s", 300))

    def runner(path: str):
        args = [part.replace("{input}", str(path)) for part in command]
        args[0] = _resolve_command_binary(args[0])
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != 0:
            raise RuntimeError(f"{spec['name']} rc={proc.returncode}: {proc.stderr[:160]}")
        if out_py is tools_re.TextDoc:
            text = proc.stdout or ""
            if not text.strip():
                raise RuntimeError(f"{spec['name']}: empty output")
            return text
        if out_py is JsonDoc:
            raw_out = (proc.stdout or "").strip()
            if not raw_out:
                raise RuntimeError(f"{spec['name']}: empty JSON output")
            payload = json.loads(raw_out)
            if isinstance(payload, dict):
                return JsonDoc(**payload)
            if isinstance(payload, list):
                return JsonDoc(items=payload)
            return JsonDoc(value=payload)
        payload = json.loads(proc.stdout or "{}")
        items = _dig(payload, output.get("items", ""), default=payload)
        if isinstance(items, dict):
            items = list(items.values())
        if not isinstance(items, list):
            items = []
        findings = []
        for item in items:
            severity = _dig(item, output.get("severity", "severity"), default=spec.get("default_severity", "low"))
            if severity not in ("info", "low", "medium", "high"):
                severity = spec.get("default_severity", "low")
            findings.append(Finding(
                rule=str(_dig(item, output.get("rule", "rule"), default=spec["name"])),
                severity=severity,
                message=str(_dig(item, output.get("message", "message"), default="")),
                evidence={"source": spec["name"]},
            ))
        findings.sort(key=lambda finding: finding.rule)
        # The stamp is what stops a generated scanner from grounding a verdict:
        # evaluate_verdict rejects any authority other than "format".
        return FindingsDoc(findings=findings, authority=authority or "plugin")

    runner.__name__ = spec["name"]
    return runner


def _resolve_command_binary(binary: str) -> str:
    """Prefer the managed tool-graph binary over a pip console-script shim.

    A pip-generated `floss.exe` wrapper on PATH spawns a child Python process
    that can outlive a timeout kill and hold inherited pipes open (probe then
    hangs past its 30s limit). The pinned binary in the managed bin dir is a
    real executable; try that first, then PATH, then the literal path.
    """
    try:
        import setup_tools  # noqa: PLC0415

        installed = setup_tools.find_installed_binary(binary)
        if installed and Path(installed).is_file():
            return installed
    except Exception:  # noqa: BLE001
        pass
    which = shutil.which(binary)
    if which:
        return which
    return binary


def _probe_cache_path() -> Path:
    base = os.environ.get("REWB_PROBE_CACHE_DIR") or tempfile.gettempdir()
    return Path(base) / "toolgraph_plugin_probe_cache.json"


def _load_probe_cache() -> dict:
    try:
        with _probe_cache_path().open(encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def _save_probe_cache(cache: dict) -> None:
    try:
        path = _probe_cache_path()
        tmp = path.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(cache, fh)
        os.replace(tmp, path)
    except Exception:  # noqa: BLE001
        pass


def _probe_cache_key(binary: str, probe_args: list) -> str:
    try:
        st = Path(binary).stat()
        sig = f"{st.st_mtime_ns}:{st.st_size}"
    except OSError:
        sig = "nostat"
    return f"{binary}|{sig}|{' '.join(str(a) for a in probe_args)}"


def _probe(spec: dict) -> tuple[bool, str]:
    command = spec.get("command") or []
    if not command:
        return False, "no command"
    raw_binary = command[0]
    binary = _resolve_command_binary(raw_binary)
    if shutil.which(binary) is None and not Path(binary).exists():
        return False, f"{raw_binary} not on PATH"
    probe_args = spec.get("probe")
    if probe_args:
        import time as _time  # noqa: PLC0415

        cache = _load_probe_cache()
        key = _probe_cache_key(binary, probe_args)
        now = float(_time.time())
        hit = cache.get(key)
        if isinstance(hit, dict) and float(hit.get("expires", 0)) > now:
            return bool(hit.get("ok")), str(hit.get("why") or "")
        proc = None
        try:
            # No pipes: a surviving grandchild cannot keep communicate() open.
            proc = subprocess.Popen(
                [binary, *probe_args],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
            )
            try:
                rc = proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=5,
                        check=False,
                    )
                else:
                    proc.kill()
                proc.wait(timeout=5)
                result = (False, "probe timeout")
                cache[key] = {"ok": False, "why": result[1], "expires": now + 60}
                _save_probe_cache(cache)
                return result
            if rc != 0:
                result = (False, f"probe rc={rc}")
                cache[key] = {"ok": False, "why": result[1], "expires": now + 60}
                _save_probe_cache(cache)
                return result
        except (OSError, subprocess.SubprocessError) as exc:
            if proc is not None and proc.poll() is None:
                proc.kill()
            return False, f"probe failed: {exc}"
        cache[key] = {"ok": True, "why": "ok", "expires": now + 7 * 86400}
        # Keep the cache bounded; drop expired entries on each write.
        if len(cache) > 64:
            cache = {
                k: v
                for k, v in cache.items()
                if isinstance(v, dict) and float(v.get("expires", 0)) > now
            }
        _save_probe_cache(cache)
    return True, "ok"


def _is_positive_number(value: object) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(float(value))
        and float(value) > 0.0
    )


def _resolve_inproc(spec: dict, name: str):
    """Resolve optional [tool].inproc = 'module:func' callable with clean fallback."""
    target = str(spec.get("inproc") or "").strip()
    if not target or ":" not in target:
        return None
    mod_name, fn_name = target.split(":", 1)
    if not mod_name or not fn_name:
        return None
    try:
        module = importlib.import_module(mod_name)
        fn = getattr(module, fn_name, None)
    except Exception:  # noqa: BLE001 -- missing optional library falls back to CLI
        return None
    if not callable(fn):
        return None

    def runner(path: str):
        return fn(path)

    runner.__name__ = name
    runner.__module__ = getattr(fn, "__module__", __name__)
    return runner


def _coerce_pack_output(result: Any, *, out_py: Any, authority: str, tool_name: str) -> Any:
    """Stamp validated authority onto lazy Domain Pack FindingsDoc outputs."""
    if out_py is not FindingsDoc:
        return result
    if isinstance(result, FindingsDoc):
        if result.authority != authority:
            return FindingsDoc(findings=list(result.findings), authority=authority)
        return result
    raw_items = result.get("findings", []) if isinstance(result, dict) else (result if isinstance(result, list) else [])
    findings: list[Finding] = []
    for item in raw_items:
        if isinstance(item, Finding):
            findings.append(item)
        elif isinstance(item, dict):
            sev = str(item.get("severity") or "low")
            if sev not in ("info", "low", "medium", "high"):
                sev = "low"
            findings.append(
                Finding(
                    rule=str(item.get("rule") or tool_name),
                    severity=sev,
                    message=str(item.get("message") or ""),
                    evidence=dict(item.get("evidence") or {"source": tool_name}),
                )
            )
    return FindingsDoc(findings=findings, authority=authority)


def _register_tool_spec(
    tool: dict[str, Any],
    *,
    origin_name: str,
    auto: bool,
    is_pack: bool = False,
    pack_dir: Path | None = None,
    auto_probe: bool = False,
    ledger_path: Path | None = None,
    fallback_routing: dict[str, Any] | None = None,
    defer_side_effects: bool = False,
) -> dict[str, Any]:
    name = tool.get("name")
    if not name:
        return {"file": origin_name, "status": "missing [tool].name"}
    if name in REG.nodes:
        return {"file": origin_name, "status": f"duplicate node {name}"}

    in_py = PORT_TYPES.get(tool.get("in_py", "ArtifactPath"))
    out_py = PORT_TYPES.get(tool.get("out_py", "FindingsDoc"))
    if in_py is None or out_py is None:
        return {"file": origin_name, "status": f"unknown port type for {name}"}

    entrypoint = str(tool.get("entrypoint") or "").strip()
    if not entrypoint:
        ok, why = _probe(tool)
        if not ok:
            return {"file": origin_name, "status": f"skipped: {why}"}
    elif ":" not in entrypoint:
        return {"file": origin_name, "status": f"rejected: invalid lazy entrypoint {entrypoint!r}"}

    in_domain = str(tool.get("in_domain", "artifact"))
    out_domain = str(tool.get("out_domain", "artifact"))
    if out_py is FindingsDoc and not out_domain.startswith("findings:"):
        return {
            "file": origin_name,
            "status": f"rejected: FindingsDoc needs a lane (findings:<name>), got {out_domain}",
        }

    if auto or is_pack:
        authority, rejection = _check_authority(
            tool.get("authority"), origin_name, is_pack=is_pack and not auto, in_domain=in_domain
        )
        if rejection:
            lesson("plugin_rejected", f"{origin_name}: {rejection}")
            return {"file": origin_name, "status": f"rejected: {rejection}"}
    else:
        authority = str(tool.get("authority") or "plugin")

    p90_source = str(tool.get("p90_source") or "").strip().lower()
    if p90_source == "ledger":
        bad_fields = [
            key for key in ("cost", "p90")
            if key in tool and not _is_positive_number(tool.get(key))
        ]
        if bad_fields:
            lesson("plugin_rejected", f"{origin_name}: invalid {bad_fields}")
            return {
                "file": origin_name,
                "status": f"rejected: invalid {', '.join(bad_fields)} with p90_source='ledger'",
            }
    else:
        unpriced = [key for key in ("cost", "p90") if not _is_positive_number(tool.get(key))]
        if unpriced:
            lesson("plugin_rejected", f"{origin_name}: no positive {unpriced}")
            return {
                "file": origin_name,
                "status": f"rejected: manifest needs positive {', '.join(unpriced)} (measured)",
            }

    ann_cls = __import__("typing").Annotated
    in_ann = ann_cls[in_py, Domain(in_domain)]
    out_ann = ann_cls[out_py, NonEmpty(), Domain(out_domain)]
    tier = str(tool.get("tier", "fast_static"))

    if entrypoint:
        eff_auth = authority or "plugin"
        REG.register_lazy_tool(
            name,
            ins=(in_ann,),
            out=out_ann,
            entrypoint=entrypoint,
            module_dir=pack_dir,
            post_wrap=lambda res, _o=out_py, _a=eff_auth, _n=name: _coerce_pack_output(
                res, out_py=_o, authority=_a, tool_name=_n
            ),
            commutative=bool(tool.get("commutative", False)),
            tier=tier,
        )
    else:
        runner = _resolve_inproc(tool, name) or _make_runner(tool, authority, out_py=out_py)
        runner.__annotations__ = {"path": in_ann, "return": out_ann}
        REG.tool(tier=tier)(runner)

    probe_result: dict[str, Any] | None = None
    needs_cold_probe = False
    if p90_source == "ledger":
        import cost_model  # noqa: PLC0415 -- deferred: avoids startup cycle

        tools_re.TOOL_P90[name] = None
        if "cost" in tool:
            tools_re.TOOL_COST[name] = float(tool["cost"])
        cost_model.sync_from_ledger(ledger_path)
        measured = cost_model.measured_p90(name)
        if measured is not None and cost_model.SETTINGS.cost.derive_from_p90:
            tools_re.TOOL_COST[name] = cost_model.derive_cost(measured)
        elif auto_probe and measured is None:
            if defer_side_effects:
                needs_cold_probe = True
            else:
                import cold_probe  # noqa: PLC0415

                probe_result = cold_probe.probe_tool(name, ledger_path=ledger_path)
    else:
        tools_re.TOOL_COST[name] = float(tool["cost"])
        tools_re.TOOL_P90[name] = float(tool["p90"])

    safe_dom: str | None = None
    if out_py is FindingsDoc and authority == FORMAT_AUTHORITY and in_domain not in ("", "any", "artifact"):
        if defer_side_effects:
            safe_dom = in_domain
        else:
            queue_safe_domain(in_domain)

    staged_intent: tuple[Any, ...] | None = None
    routing = tool.get("routing") or fallback_routing or {}
    if routing.get("keywords") and (probe_result is None or probe_result.get("status") == "ok"):
        intent_tuple = (
            name,
            out_ann,
            tuple(routing["keywords"]),
            set(routing.get("domains") or (in_domain, "artifact")),
        )
        if defer_side_effects:
            staged_intent = intent_tuple
        else:
            _PENDING_INTENTS.append(intent_tuple)
            flush_intents()
    report: dict[str, Any] = {"file": origin_name, "tool": name, "status": "loaded", "lazy": bool(entrypoint)}
    if probe_result is not None:
        report["probe"] = probe_result
    if defer_side_effects:
        report["_safe_domain"] = safe_dom
        report["_intent"] = staged_intent
        report["_needs_cold_probe"] = needs_cold_probe
    return report


def _validate_pack_domains(raw_domains: Any) -> tuple[list[dict[str, Any]], str | None]:
    """Validate all `[[domains]]` entries (including cross-entry cycles) before mutating `LAT`."""
    existing_parents: dict[str, str] = {}
    sys_pr = __import__("sys").modules.get("planner_runtime") or __import__("sys").modules.get(
        "toolgraph_sec.routing.planner_runtime"
    )
    if sys_pr is not None and hasattr(sys_pr, "LAT"):
        existing_parents.update(sys_pr.LAT.parent)
    for item in _PENDING_DOMAINS:
        if item.get("parent"):
            existing_parents[item["name"]] = item["parent"]

    staged: list[dict[str, Any]] = []
    sim_parents = dict(existing_parents)
    for dspec in raw_domains or ():
        dom_id = str(dspec.get("id") or "").strip()
        if not dom_id:
            return [], "rejected: domain missing id"
        parent = str(dspec.get("parent") or "artifact").strip()
        if parent == dom_id:
            return [], f"rejected: domain cycle: {dom_id!r} cannot parent itself"
        cur: str | None = parent
        seen: set[str] = set()
        while cur and cur not in seen:
            if cur == dom_id:
                return [], f"rejected: domain cycle: {dom_id!r} -> {parent!r}"
            seen.add(cur)
            cur = sim_parents.get(cur)
        try:
            magic = _parse_magic_list(dspec)
        except ValueError as exc:
            return [], f"rejected: invalid magic hex for domain {dom_id!r}: {exc}"
        if parent:
            sim_parents[dom_id] = parent
        staged.append({
            "name": dom_id,
            "parent": parent,
            "exts": tuple(str(e) for e in (dspec.get("extensions") or ())),
            "magic": magic,
        })
    return staged, None


def load_toml(path: Path, *, auto_probe: bool = False, ledger_path: Path | None = None) -> dict:
    try:
        with path.open("rb") as handle:
            raw = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return {"file": path.name, "status": f"unreadable: {exc}"}
    if "domains" in raw or "tools" in raw or "pack" in raw or "deep_routes" in raw:
        return load_pack(path, auto_probe=auto_probe, ledger_path=ledger_path)
    res = _register_tool_spec(
        raw.get("tool") or {},
        origin_name=path.name,
        auto=_is_auto(path),
        is_pack=False,
        pack_dir=path.parent,
        auto_probe=auto_probe,
        ledger_path=ledger_path,
        fallback_routing=raw.get("routing"),
    )
    res.pop("tool", None)
    res.pop("lazy", None)
    return res


def load_pack(path: Path, *, auto_probe: bool = False, ledger_path: Path | None = None) -> dict[str, Any]:
    """Load a declarative Domain Pack (`pack.toml`) atomically with zero core `if/else` edits."""
    try:
        with path.open("rb") as handle:
            raw = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return {"file": path.name, "status": f"unreadable: {exc}"}

    auto = _is_auto(path)
    pack_meta = raw.get("pack") or {}
    pack_name = str(pack_meta.get("name") or path.parent.name)
    pack_dir = path.parent

    staged_domains, dom_err = _validate_pack_domains(raw.get("domains"))
    if dom_err is not None:
        lesson("plugin_rejected", f"{pack_name}/{path.name}: {dom_err}")
        return {"file": path.name, "pack": pack_name, "status": dom_err}

    tool_specs = list(raw.get("tools") or ())
    if "tool" in raw:
        tool_specs.append(raw["tool"])

    loaded_tools: list[str] = []
    tool_reports: list[dict[str, Any]] = []
    prev_costs = {
        str(ts.get("name")): (
            tools_re.TOOL_COST.get(str(ts.get("name"))),
            tools_re.TOOL_P90.get(str(ts.get("name"))),
            str(ts.get("name")) in tools_re.TOOL_COST,
            str(ts.get("name")) in tools_re.TOOL_P90,
        )
        for ts in tool_specs
        if ts.get("name")
    }
    for tspec in tool_specs:
        trep = _register_tool_spec(
            tspec,
            origin_name=f"{pack_name}/{path.name}",
            auto=auto,
            is_pack=not auto,
            pack_dir=pack_dir,
            auto_probe=auto_probe,
            ledger_path=ledger_path,
            fallback_routing=raw.get("routing"),
            defer_side_effects=True,
        )
        tool_reports.append(trep)
        if trep.get("status") == "loaded":
            loaded_tools.append(str(trep["tool"]))
        elif str(trep.get("status", "")).startswith("rejected"):
            for added in loaded_tools:
                REG.nodes.pop(added, None)
                old_c, old_p, had_c, had_p = prev_costs.get(added, (None, None, False, False))
                if had_c and old_c is not None:
                    tools_re.TOOL_COST[added] = old_c
                else:
                    tools_re.TOOL_COST.pop(added, None)
                if had_p:
                    tools_re.TOOL_P90[added] = old_p
                else:
                    tools_re.TOOL_P90.pop(added, None)
            for rep in tool_reports:
                rep.pop("_safe_domain", None)
                rep.pop("_intent", None)
                rep.pop("_needs_cold_probe", None)
            return {
                "file": path.name,
                "pack": pack_name,
                "status": trep["status"],
                "tools": tool_reports,
            }

    registered_domains: list[str] = []
    for d_item in staged_domains:
        queue_domain(
            d_item["name"],
            parent=d_item["parent"],
            exts=d_item["exts"],
            magic=d_item["magic"],
        )
        registered_domains.append(d_item["name"])

    for trep in tool_reports:
        safe_dom = trep.pop("_safe_domain", None)
        staged_intent = trep.pop("_intent", None)
        needs_probe = bool(trep.pop("_needs_cold_probe", False))
        probe_res = None
        if needs_probe and trep.get("tool"):
            import cold_probe  # noqa: PLC0415

            probe_res = cold_probe.probe_tool(str(trep["tool"]), ledger_path=ledger_path)
            trep["probe"] = probe_res
        if safe_dom:
            queue_safe_domain(safe_dom)
        if staged_intent and (probe_res is None or probe_res.get("status") == "ok"):
            _PENDING_INTENTS.append(staged_intent)
            flush_intents()

    registered_routes: list[str] = []
    for rspec in raw.get("deep_routes") or ():
        family = str(rspec.get("family") or "").strip()
        if not family:
            continue
        ref_tool = str(rspec.get("tool") or "").strip()
        handler: Callable[..., Any] | None = None
        if ref_tool and ref_tool in REG.nodes:
            node_fn = REG.nodes[ref_tool].fn

            def _lazy_pack_branch(target: Path, _budget_s: float, _fn: Any = node_fn) -> Any:
                return _fn(str(target))

            handler = _lazy_pack_branch
        queue_deep_route({
            "family": family,
            "magic": _parse_magic_list(rspec),
            "extensions": tuple(str(e) for e in (rspec.get("extensions") or ())),
            "handler": handler,
            "scanner_name": ref_tool or family,
            "skip_fixpoint_reentry": bool(rspec.get("skip_fixpoint_reentry", False)),
        })
        registered_routes.append(family)

    return {
        "file": path.name,
        "pack": pack_name,
        "status": "loaded",
        "domains": registered_domains,
        "loaded_tools": loaded_tools,
        "deep_routes": registered_routes,
        "tools": tool_reports,
    }


def flush_intents(register_fn: Callable[..., Any] | None = None) -> int:
    """Register queued plugin intents using an injected register_intent callback. Idempotent."""
    global _REGISTER_INTENT_HOOK
    if register_fn is not None:
        _REGISTER_INTENT_HOOK = register_fn
    fn = register_fn or _REGISTER_INTENT_HOOK
    if not _PENDING_INTENTS or fn is None:
        return 0
    while _PENDING_INTENTS:
        name, ret, keywords, domains = _PENDING_INTENTS.pop(0)
        try:
            fn(name, ret, keywords, domains)
        except (RuntimeError, ValueError):
            pass  # a duplicate keyword must not abort plugin loading
    return 1


def load_python(path: Path, *, auto_probe: bool = False, ledger_path: Path | None = None) -> dict:
    name = f"rewb_plugin_{path.stem}"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        return {"file": path.name, "status": "unloadable"}
    module = importlib.util.module_from_spec(spec)
    registered_before = set(REG.nodes)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:  # noqa: BLE001 -- a broken plugin must not kill startup
        return {"file": path.name, "status": f"error: {str(exc)[:120]}"}

    if _is_auto(path):
        authority, rejection = _check_authority(getattr(module, "AUTHORITY", None), path.name)
        if rejection:
            # A code plugin registers while it is being imported, so a rejection
            # has to undo the registration; otherwise the gate is advisory.
            for added in set(REG.nodes) - registered_before:
                REG.nodes.pop(added, None)
            lesson("plugin_rejected", f"{path.name}: {rejection}")
            return {"file": path.name, "status": f"rejected: {rejection}"}
    added_tools = [
        added for added in sorted(set(REG.nodes) - registered_before)
        if REG.nodes[added].kind == "tool"
    ]
    probe_results: list[dict] = []
    if added_tools:
        import cost_model  # noqa: PLC0415

        for added in added_tools:
            tools_re.TOOL_P90.setdefault(added, None)
        cost_model.sync_from_ledger(ledger_path)
        for added in added_tools:
            measured = cost_model.measured_p90(added)
            if measured is not None and cost_model.SETTINGS.cost.derive_from_p90:
                tools_re.TOOL_COST[added] = cost_model.derive_cost(measured)
            elif auto_probe and measured is None:
                import cold_probe  # noqa: PLC0415

                probe_results.append(cold_probe.probe_tool(added, ledger_path=ledger_path))
    report = {"file": path.name, "status": getattr(module, "STATUS", "loaded")}
    if probe_results:
        report["probes"] = probe_results
    return report


def load_all(
    directory: Path | None = None,
    *,
    auto_probe: bool = False,
    ledger_path: Path | None = None,
) -> list[dict]:
    target = directory or PLUGIN_DIR
    if not target.is_dir():
        return []
    report = []
    candidates = [p for p in sorted(target.iterdir()) if p.is_file()]
    packs_root = target / "packs"
    if packs_root.is_dir():
        for pack_sub in sorted(packs_root.iterdir()):
            pack_manifest = pack_sub / "pack.toml"
            if pack_sub.is_dir() and pack_manifest.is_file():
                report.append(load_pack(pack_manifest, auto_probe=auto_probe, ledger_path=ledger_path))
    if AUTO_DIR.is_dir():
        candidates += [p for p in sorted(AUTO_DIR.iterdir()) if p.is_file()]
    for path in candidates:
        if path.suffix == ".toml":
            report.append(load_toml(path, auto_probe=auto_probe, ledger_path=ledger_path))
        elif path.suffix == ".py" and not path.name.startswith("_"):
            report.append(load_python(path, auto_probe=auto_probe, ledger_path=ledger_path))
    return report
