"""verify_plugin_gate.py -- the two locks the auto-generated plugin bypassed.

1. WRITE JAIL: a generator may only put files under plugins/auto/, atomically,
   and never on a core module. It previously rewrote config.py / typed_graph.py
   while they were being imported, which produced a torn read and lost whole
   config sections.
2. AUTHORITY GATE: a generated plugin must declare an authority that is not
   "format". Without it, selfcheck_scan produced FindingsDoc@artifact and won
   every verdict plan, turning the WePlay APK and a UPX-packed PE into "allow".

    python verify_plugin_gate.py
"""

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_root = _tg_Path(__file__).resolve().parents[1]
for _tg_p in (_tg_root / "src", _tg_root):
    if _tg_p.is_dir() and str(_tg_p) not in _tg_sys.path:
        _tg_sys.path.insert(0, str(_tg_p))
__import__("toolgraph_sec")

import json
import sys
import tempfile
from pathlib import Path

import consumers  # noqa: F401 -- registers evaluate_verdict
import plugin_loader
import tools_re
from models import FindingsDoc
from typed_graph import REG

HERE = Path(__file__).resolve().parents[1]
CORE = (
    "src/toolgraph_sec/core/config.py",
    "src/toolgraph_sec/core/typed_graph.py",
    "src/toolgraph_sec/routing/router.py",
    "src/toolgraph_sec/core/verdict.py",
    "rewb_config.toml",
)

PLUGIN_OK = """
[tool]
name = "{name}"
command = [{py}, "-c", "import json;print(json.dumps({{'findings':[{{'rule':'x.demo','severity':'low','message':'ok'}}]}}))", "{{input}}"]
probe = ["-c", "print(1)"]
cost = 0.3
p90 = 1.0
out_py = "FindingsDoc"
out_domain = "{out_domain}"
{extra}
"""


def _write_plugin(directory: Path, name: str, extra: str,
                  out_domain: str = "findings:probe") -> Path:
    target = directory / f"{name}.toml"
    target.write_text(
        PLUGIN_OK.format(name=name, py=json.dumps(sys.executable), extra=extra, out_domain=out_domain),
        encoding="utf-8",
    )
    return target


def main() -> None:
    checks: dict[str, object] = {}
    core_before = {name: (HERE / name).stat().st_mtime_ns for name in CORE
                   if (HERE / name).exists()}

    with tempfile.TemporaryDirectory() as tmp:
        auto = Path(tmp) / "auto"
        auto.mkdir()
        original = plugin_loader.AUTO_DIR, plugin_loader.PLUGIN_DIR
        plugin_loader.AUTO_DIR = auto
        plugin_loader.PLUGIN_DIR = Path(tmp)
        try:
            # --- write jail -------------------------------------------------
            refusals = []
            for target in (HERE / "config.py", auto / ".." / ".." / "rewb_config.toml",
                           auto / "payload.exe"):
                try:
                    plugin_loader.write_gate(target)
                    refusals.append(f"ALLOWED {target}")
                except PermissionError:
                    pass
            checks["core_writes_refused"] = not refusals
            checks["refusal_detail"] = refusals

            written = plugin_loader.install_plugin("generated_ok", "[tool]\nname = 'x'\n")
            checks["auto_install_lands_in_auto"] = written.parent == auto.resolve()
            checks["atomic_no_tmp_left"] = not list(auto.glob("*.tmp"))

            # --- authority gate ---------------------------------------------
            no_auth = plugin_loader.load_toml(_write_plugin(auto, "no_auth", ""))
            checks["missing_authority_rejected"] = no_auth["status"].startswith("rejected")

            fake_format = plugin_loader.load_toml(
                _write_plugin(auto, "claims_format", 'authority = "format"'))
            checks["format_authority_rejected"] = fake_format["status"].startswith("rejected")

            # The loader also refuses a FindingsDoc that does not name its lane:
            # an unlabelled findings document is one more way to reach the
            # verdict with evidence nobody classified.
            no_lane = plugin_loader.load_toml(
                _write_plugin(auto, "no_lane", 'authority = "auto_plugin"',
                              out_domain="artifact"))
            checks["findings_needs_lane"] = no_lane["status"].startswith("rejected")

            stamped = plugin_loader.load_toml(
                _write_plugin(auto, "declares_plugin", 'authority = "auto_plugin"'))
            checks["valid_plugin_loads"] = stamped["status"] == "loaded"
            checks["valid_plugin_status"] = stamped["status"]
            if "declares_plugin" in REG.nodes:
                doc = REG.nodes["declares_plugin"].fn(str(HERE / "src/toolgraph_sec/core/config.py"))
                checks["authority_stamped"] = doc.authority == "auto_plugin"
                # The whole point: such a document cannot ground a verdict.
                try:
                    consumers.evaluate_verdict(doc, None)
                    checks["verdict_refuses_plugin_findings"] = False
                except RuntimeError:
                    checks["verdict_refuses_plugin_findings"] = True
                REG.nodes.pop("declares_plugin", None)
                tools_re.TOOL_COST.pop("declares_plugin", None)
                tools_re.TOOL_P90.pop("declares_plugin", None)
            else:
                checks["authority_stamped"] = False
                checks["verdict_refuses_plugin_findings"] = False

            # --- dynamic core protection (Bottleneck D) ---------------------
            dynamic_refusals = []
            for dyn_core in ("doctor.py", "pricing_contract.py"):
                try:
                    plugin_loader.write_gate(auto / dyn_core)
                    dynamic_refusals.append(f"ALLOWED {dyn_core}")
                except PermissionError:
                    pass
            checks["dynamic_core_writes_refused"] = not dynamic_refusals

            # --- Domain Pack + Lazy Manifest + Zero-if/else proof -----------
            import time

            import entrypoint
            import planner_runtime as P
            import router
            import universal_artifact_router as uar
            from models import ExecutionContext
            from typed_graph import PortSpec, Registry, known_domain
            from verdict import VerdictDoc

            packs_dir = Path(tmp) / "packs"
            pack_dir = packs_dir / "parquet_forensics"
            pack_dir.mkdir(parents=True)

            # 1) Security: pack claiming format authority on generic 'artifact' MUST be rejected
            bad_pack = packs_dir / "bad_generic_format"
            bad_pack.mkdir(parents=True)
            (bad_pack / "pack.toml").write_text(
                '[pack]\nname = "bad_generic_format"\n'
                '[[tools]]\nname = "bad_generic_fmt"\nentrypoint = "mod:run"\n'
                'in_domain = "artifact"\nout_py = "FindingsDoc"\nout_domain = "findings:bad"\n'
                'authority = "format"\ncost = 0.1\np90 = 0.01\n',
                encoding="utf-8",
            )
            bad_rep = plugin_loader.load_pack(bad_pack / "pack.toml")
            checks["pack_generic_format_rejected"] = str(bad_rep.get("status", "")).startswith("rejected")

            # 2) Valid Domain Pack for a brand-new format ('parquet', magic 'PAR1')
            (pack_dir / "parquet_analyzer.py").write_text(
                "from pathlib import Path\n"
                "def audit_parquet(path: str) -> dict:\n"
                "    data = Path(path).read_bytes()\n"
                "    if b'__reduce__' in data:\n"
                "        return {'findings': [{'rule': 'data.parquet.poisoned_metadata', "
                "'severity': 'high', 'message': 'Pickle payload inside Parquet footer'}]}\n"
                "    return {'findings': []}\n",
                encoding="utf-8",
            )
            (pack_dir / "pack.toml").write_text(
                '[pack]\nname = "parquet_forensics"\nversion = "1.0.0"\n\n'
                '[[domains]]\nid = "family:columnar"\nparent = "artifact"\n\n'
                '[[domains]]\nid = "parquet"\nparent = "family:columnar"\n'
                'extensions = [".parquet"]\nmagic_ascii = ["PAR1"]\n\n'
                '[[tools]]\nname = "audit_parquet_pack"\n'
                'entrypoint = "parquet_analyzer:audit_parquet"\n'
                'in_py = "ArtifactPath"\nin_domain = "parquet"\n'
                'out_py = "FindingsDoc"\nout_domain = "findings:parquet"\n'
                'authority = "format"\ncost = 0.01\np90 = 0.005\n\n'
                '[[deep_routes]]\nfamily = "parquet_forensics"\n'
                'magic_ascii = ["PAR1"]\nextensions = [".parquet"]\n'
                'tool = "audit_parquet_pack"\nskip_fixpoint_reentry = true\n',
                encoding="utf-8",
            )

            pack_rep = plugin_loader.load_pack(pack_dir / "pack.toml")
            try:
                checks["pack_loaded"] = pack_rep.get("status") == "loaded"
                checks["pack_domain_in_lattice"] = (
                    known_domain("parquet", P.LAT)
                    and P.LAT.is_subtype("parquet", "family:columnar")
                    and P.LAT.is_subtype("parquet", "artifact")
                )

                lazy_fn = REG.nodes["audit_parquet_pack"].fn
                mod_alias = "rewb_pack_parquet_forensics_parquet_analyzer"
                checks["lazy_not_imported_on_load"] = (
                    getattr(lazy_fn, "is_loaded", None) is False and mod_alias not in sys.modules
                )

                # Planning via compiled_hypergraph MUST NOT import the Python module!
                seeds = {
                    "seed:0": P.Sym("seed:0", PortSpec(tools_re.ArtifactPath, "parquet")),
                    "ctx:0": P.Sym("ctx:0", PortSpec(ExecutionContext, "artifact")),
                }
                plan_res = P.plan(PortSpec(VerdictDoc, "artifact"), seeds, lambda _t, _s: True, solver="hypergraph")
                plan_steps = [s[0] for s in plan_res[0]] if plan_res else []
                checks["hypergraph_planned_new_domain"] = plan_steps == ["audit_parquet_pack", "evaluate_verdict"]
                checks["lazy_still_unimported_after_plan"] = (
                    getattr(lazy_fn, "is_loaded", None) is False and mod_alias not in sys.modules
                )

                # End-to-end execution through BOTH entrypoint.analyze AND auto_deep_scan
                clean_pq = Path(tmp) / "clean.parquet"
                clean_pq.write_bytes(b"PAR1\x00\x00column_schema_ok\x00PAR1")
                evil_pq = Path(tmp) / "poisoned.bin"  # disguised extension: proves content-first magic!
                evil_pq.write_bytes(b"PAR1\x00\x00__reduce__(os.system)\x00PAR1")

                checks["router_detects_new_magic_disguised"] = router.detect_domain(evil_pq) == "parquet"

                env_clean = entrypoint.analyze(str(clean_pq), "check safety")
                env_evil = entrypoint.analyze(str(evil_pq), "check safety")
                deep_evil = uar.auto_deep_scan(str(evil_pq))

                checks["lazy_loaded_only_on_exec"] = getattr(lazy_fn, "is_loaded", None) is True
                checks["entrypoint_clean_allow"] = env_clean.get("verdict", {}).get("decision") == "allow"
                checks["entrypoint_evil_block"] = env_evil.get("verdict", {}).get("decision") == "block"
                checks["auto_deep_routed_zero_ifelse"] = (
                    deep_evil.get("route_family") == "parquet_forensics"
                    and "audit_parquet_pack" in (deep_evil.get("scanners_invoked") or [])
                    and deep_evil.get("verdict", {}).get("decision") == "block"
                )

                # Scale benchmark: registering 1,000 lazy tools into a fresh Registry takes <100 ms & 0 imports
                scale_reg = Registry()
                in_t = REG.nodes["audit_parquet_pack"].ins
                out_t = REG.nodes["audit_parquet_pack"].out
                t0 = time.perf_counter()
                for idx in range(1000):
                    scale_reg.register_lazy_tool(
                        f"synthetic_pack_tool_{idx}",
                        ins=in_t,
                        out=out_t,
                        entrypoint=f"nonexistent_pack_mod_{idx}:run",
                    )
                scale_ms = (time.perf_counter() - t0) * 1000.0
                checks["lazy_1000_tools_under_100ms"] = len(scale_reg.nodes) == 1000 and scale_ms < 100.0
                checks["lazy_1000_tools_ms"] = round(scale_ms, 2)

                # 8-thread concurrent cold load of two lazy tools sharing ONE pack module (zero torn-load race)
                import concurrent.futures  # noqa: PLC0415
                import threading  # noqa: PLC0415

                race_dir = packs_dir / "race_pack"
                race_dir.mkdir(parents=True, exist_ok=True)
                (race_dir / "race_mod.py").write_text(
                    "import time\n"
                    "time.sleep(0.02)\n"
                    "def run_a(path: str):\n"
                    "    return [{'rule': 'race.a', 'severity': 'info', 'message': 'ok'}]\n"
                    "def run_b(path: str):\n"
                    "    return [{'rule': 'race.b', 'severity': 'info', 'message': 'ok'}]\n",
                    encoding="utf-8",
                )
                race_reg = Registry()
                race_reg.register_lazy_tool("race_tool_a", ins=in_t, out=out_t, entrypoint="race_mod:run_a", module_dir=race_dir)
                race_reg.register_lazy_tool("race_tool_b", ins=in_t, out=out_t, entrypoint="race_mod:run_b", module_dir=race_dir)
                barrier = threading.Barrier(8)

                def _worker(idx: int) -> list[dict]:
                    barrier.wait(timeout=5.0)
                    fn = race_reg.nodes["race_tool_a" if idx % 2 == 0 else "race_tool_b"].fn
                    return fn(str(clean_pq))

                try:
                    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                        outs = list(pool.map(_worker, range(8)))
                    checks["lazy_concurrent_thread_safe"] = len(outs) == 8 and all(len(o) == 1 for o in outs)
                finally:
                    sys.modules.pop("rewb_pack_race_pack_race_mod", None)

                # Atomic rollback: multi-tool pack where tool #2 is invalid MUST roll back tool #1, domains & intents
                atomic_dir = packs_dir / "atomic_reject_pack"
                atomic_dir.mkdir(parents=True, exist_ok=True)
                (atomic_dir / "pack.toml").write_text(
                    '[pack]\nname = "atomic_reject_pack"\n\n'
                    '[[domains]]\nid = "atomic_dom"\nparent = "artifact"\nextensions = [".atmc"]\nmagic_ascii = ["ATMC"]\n\n'
                    '[[tools]]\nname = "tool_atomic_ok"\nentrypoint = "parquet_analyzer:scan_parquet"\n'
                    'in_domain = "atomic_dom"\nout_domain = "findings:atomic_ok"\nauthority = "format"\ncost = 0.05\np90 = 0.005\n'
                    '[tools.routing]\nkeywords = ["atomickw99"]\n\n'
                    '[[tools]]\nname = "tool_atomic_bad"\nentrypoint = "parquet_analyzer:scan_parquet"\n'
                    'in_domain = "artifact"\nout_domain = "findings:atomic_bad"\nauthority = "format"\ncost = 0.05\np90 = 0.005\n',
                    encoding="utf-8",
                )
                atomic_rep = plugin_loader.load_pack(atomic_dir / "pack.toml")
                checks["rejected_pack_atomic_rollback"] = (
                    str(atomic_rep.get("status", "")).startswith("rejected")
                    and "tool_atomic_ok" not in REG.nodes
                    and "tool_atomic_bad" not in REG.nodes
                    and "atomic_dom" not in P.LAT.parent
                    and "atomic_dom" not in router.DOMAIN_SCOPE.get("safe", set())
                    and "tool_atomic_ok" not in router.INTENTS
                )

                # Canonical Merkle JSON: invariant across -0.0, unsorted sets, scientific floats, and raw UTF-8 U+2028
                import evidence_bundle  # noqa: PLC0415

                canon_raw = evidence_bundle.canonical_json_bytes(
                    {"neg_zero": -0.0, "tags": {"beta", "alpha"}, "score": 1e-6, "u": "a\u2028b"}
                )
                checks["canonical_json_deterministic"] = (
                    canon_raw == b'{"neg_zero":0.0,"score":1e-06,"tags":["alpha","beta"],"u":"a\xe2\x80\xa8b"}'
                )
            finally:
                REG.nodes.pop("audit_parquet_pack", None)
                tools_re.TOOL_COST.pop("audit_parquet_pack", None)
                tools_re.TOOL_P90.pop("audit_parquet_pack", None)
                P.LAT.parent.pop("parquet", None)
                P.LAT.parent.pop("family:columnar", None)
                P.LAT.exts.pop("parquet", None)
                P.LAT.magic.pop("parquet", None)
                P.LAT._version += 1
                P.LAT._sync_cache()
                router.disable_safe_domain("parquet")
                uar.unregister_deep_route("parquet_forensics")
                sys.modules.pop("rewb_pack_parquet_forensics_parquet_analyzer", None)

            # A hand-written plugin may still be a real analyser.
            checks["core_analysis_still_allowed"] = getattr(
                FindingsDoc(findings=[]), "authority", "format") == "format"
        finally:
            plugin_loader.AUTO_DIR, plugin_loader.PLUGIN_DIR = original

    core_after = {name: (HERE / name).stat().st_mtime_ns for name in CORE
                  if (HERE / name).exists()}
    checks["core_files_untouched"] = core_before == core_after

    # The reflexion log is the durable half of the gate: a rejection that is not
    # recorded teaches the loop nothing.
    log = plugin_loader.LESSONS
    checks["lesson_recorded"] = log.is_file() and "missing authority" in log.read_text(
        encoding="utf-8")

    print(json.dumps(checks, indent=2, ensure_ascii=False))
    informational = {"refusal_detail", "valid_plugin_status", "lazy_1000_tools_ms"}
    print(f"\nPASS={all(v for k, v in checks.items() if k not in informational)}")


if __name__ == "__main__":
    main()
