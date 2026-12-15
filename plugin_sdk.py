"""plugin_sdk.py -- Community Plugin SDK, Scaffolder & Static/RPG Validation Gate.

Provides two core workflows for external contributors building `tool-graph` plugins:
  1. `scaffold_plugin(name, domain, output_dir)`: generates ready-to-run, ruff-clean
     Python (`@REG.tool`) and TOML (`p90_source = "ledger"`) plugin templates with
     `TOOL_P90[name] = None`, `authority="enrichment"`, 64 MiB anti-bomb caps, and
     guaranteed `finally:` handle cleanup for Windows `unlink()`.
  2. `validate_plugin(path)`: static AST + TOML contract gate enforcing zero hardcoded
     `TOOL_P90`, zero float weights, zero `pickle`/`eval`/`exec`, non-`"format"`
     authority, `finally:` cleanup for `mmap`/`os.open`, and an isolated `0/0` RPG
     truncation dry-run (plus optional `cold_probe` calibration).

CLI:
    python plugin_sdk.py scaffold my_scanner --domain pe --out ./my_plugins
    python plugin_sdk.py validate ./my_plugins/my_scanner.py
"""
import argparse
import ast
import importlib.util
import json
import os
import re
import tomllib
from pathlib import Path
from typing import Any

import plugin_loader
import tools_re
from models import FindingsDoc, HashDoc, ImportsDoc, InfoDoc, SectionsDoc
from typed_graph import REG, PortSpec

_VALID_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,48}$")
_VALID_DOMAIN_RE = re.compile(r"^[a-z][a-z0-9_:]{0,63}$")
_UNSAFE_IMPORTS = frozenset({"pickle", "cPickle", "marshal", "shelve", "dill"})
_UNSAFE_CALLS = frozenset({"eval", "exec"})


def _py_template(name: str, domain: str) -> str:
    return f'''"""{name}.py -- custom tool-graph enrichment plugin for `{domain}` artifacts."""
import mmap
import os
from pathlib import Path
from typing import Annotated

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

AUTHORITY = "enrichment"
_MAX_SCAN_BYTES = 64 * 1024 * 1024


@REG.tool
def {name}(
    f: Annotated[tools_re.ArtifactPath, Domain("{domain}")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:{name}")]:
    """Bounded zero-copy enrichment scanner for `{domain}` artifacts."""
    target = Path(str(f))
    if not target.is_file():
        raise RuntimeError(f"{name}: file not found: {{f}}")

    findings: list[Finding] = []
    fd = os.open(str(target), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        file_size = os.fstat(fd).st_size
        if file_size > 0:
            mm = mmap.mmap(fd, min(file_size, _MAX_SCAN_BYTES), access=mmap.ACCESS_READ)
            try:
                _head = mm[:64]
                if not _head:
                    findings.append(
                        Finding(
                            rule="{name}.empty_header",
                            severity="info",
                            message="Artifact header is empty",
                            evidence={{"bytes": file_size}},
                        )
                    )
            finally:
                mm.close()
    finally:
        os.close(fd)

    return FindingsDoc(findings=findings, authority="enrichment")


tools_re.TOOL_P90["{name}"] = None
'''


def _toml_template(name: str, domain: str) -> str:
    return (
        f"# Declarative tool-graph plugin manifest for `{name}` (p90 measured empirically in ledger).\n"
        "[tool]\n"
        f'name = "{name}"\n'
        f'inproc = "{name}:{name}"\n'
        f'command = ["python", "-m", "{name}", "{{input}}"]\n'
        'probe = ["--version"]\n'
        'authority = "enrichment"\n'
        'p90_source = "ledger"\n'
        'in_py = "ArtifactPath"\n'
        f'in_domain = "{domain}"\n'
        'out_py = "FindingsDoc"\n'
        f'out_domain = "enrich:findings:{name}"\n'
        "timeout_s = 30\n\n"
        "[routing]\n"
        f'keywords = ["{name}"]\n'
        f'domains = ["{domain}"]\n'
    )


def _atomic_write(target: Path, content: str, *, overwrite: bool) -> None:
    if target.exists() and not overwrite:
        raise FileExistsError(f"refusing to overwrite existing file: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, target)


def scaffold_plugin(
    name: str,
    domain: str,
    output_dir: str | Path,
    *,
    mode: str = "both",
    kind: str | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Generate a ready-to-run plugin `.py` and/or `.toml` template in `output_dir`."""
    eff_mode = kind if kind is not None else mode
    if not _VALID_NAME_RE.match(name):
        raise ValueError(f"invalid plugin name {name!r}: must match {_VALID_NAME_RE.pattern}")
    if "test" in name.lower():
        raise ValueError(f"plugin name must not contain 'test': {name!r}")
    if f"{name}.py" in plugin_loader.CORE_NAMES:
        raise ValueError(f"plugin name collides with core module: {name!r}")
    if not _VALID_DOMAIN_RE.match(domain):
        raise ValueError(f"invalid domain {domain!r}: must match {_VALID_DOMAIN_RE.pattern}")
    if eff_mode not in ("py", "toml", "both"):
        raise ValueError(f"invalid mode {eff_mode!r}: expected 'py', 'toml', or 'both'")

    out_dir = Path(output_dir)
    created: list[str] = []
    if eff_mode in ("py", "both"):
        py_path = out_dir / f"{name}.py"
        _atomic_write(py_path, _py_template(name, domain), overwrite=overwrite)
        created.append(str(py_path))
    if eff_mode in ("toml", "both"):
        toml_path = out_dir / f"{name}.toml"
        _atomic_write(toml_path, _toml_template(name, domain), overwrite=overwrite)
        created.append(str(toml_path))

    return {
        "name": name,
        "domain": domain,
        "output_dir": str(out_dir),
        "files": created,
    }


def _is_numeric_literal(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        return _is_numeric_literal(node.operand)
    return False


def _static_audit_python(path: Path) -> tuple[dict[str, bool], list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    if "test" in path.name.lower():
        errors.append(f"filename must not contain 'test': {path.name}")

    try:
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
    except (OSError, SyntaxError) as exc:
        return {"parse_ok": False}, [f"syntax/read error: {exc}"], warnings

    unsafe_imports: list[str] = []
    unsafe_calls: list[str] = []
    hardcoded_p90: list[int] = []
    float_literals: list[tuple[int, float]] = []
    format_authority = False
    uses_raw_handle = False
    has_try_finally = False
    has_reg_tool = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in _UNSAFE_IMPORTS:
                    unsafe_imports.append(root)
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            if root in _UNSAFE_IMPORTS:
                unsafe_imports.append(root)
        elif isinstance(node, ast.Constant) and isinstance(node.value, float):
            float_literals.append((getattr(node, "lineno", 0), node.value))
        elif isinstance(node, ast.Try) and node.finalbody:
            has_try_finally = True
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if (
                    isinstance(tgt, ast.Subscript)
                    and (
                        (isinstance(tgt.value, ast.Name) and tgt.value.id == "TOOL_P90")
                        or (isinstance(tgt.value, ast.Attribute) and tgt.value.attr == "TOOL_P90")
                    )
                    and _is_numeric_literal(node.value)
                ):
                    hardcoded_p90.append(getattr(node, "lineno", 0))
                if (
                    isinstance(tgt, ast.Name)
                    and tgt.id == "AUTHORITY"
                    and isinstance(node.value, ast.Constant)
                    and str(node.value.value).strip() == "format"
                ):
                    format_authority = True
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _UNSAFE_CALLS:
                unsafe_calls.append(node.func.id)
            elif (
                isinstance(node.func, ast.Name)
                and node.func.id == "Domain"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and str(node.args[0].value).strip() == "findings"
            ):
                format_authority = True
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr == "tool":
                    has_reg_tool = True
                if (
                    node.func.attr in ("mmap", "open")
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in ("mmap", "os")
                ):
                    uses_raw_handle = True
                if (
                    node.func.attr == "update"
                    and (
                        (isinstance(node.func.value, ast.Name) and node.func.value.id == "TOOL_P90")
                        or (isinstance(node.func.value, ast.Attribute) and node.func.value.attr == "TOOL_P90")
                    )
                    and node.args
                    and isinstance(node.args[0], ast.Dict)
                ):
                    for val in node.args[0].values:
                        if _is_numeric_literal(val):
                            hardcoded_p90.append(getattr(node, "lineno", 0))
            for kw in node.keywords:
                if (
                    kw.arg == "authority"
                    and isinstance(kw.value, ast.Constant)
                    and str(kw.value.value).strip() == "format"
                ):
                    format_authority = True

    if unsafe_imports:
        errors.append(f"unsafe import(s) forbidden: {sorted(set(unsafe_imports))}")
    if unsafe_calls:
        errors.append(f"unsafe call(s) forbidden: {sorted(set(unsafe_calls))}")
    if hardcoded_p90:
        errors.append(f"hardcoded numeric TOOL_P90 at line(s) {hardcoded_p90}; must initialize to None")
    if float_literals:
        errors.append(f"float literal(s) detected (zero-weight policy): {float_literals[:6]}")
    if format_authority:
        errors.append("authority='format' is reserved for core structural analyzers; use 'enrichment' or 'plugin'")
    if uses_raw_handle and not has_try_finally:
        errors.append("raw mmap/os.open handle usage requires try...finally cleanup for Windows unlink safety")
    if not has_reg_tool:
        warnings.append("no @REG.tool decorator found in module")

    checks = {
        "parse_ok": True,
        "no_unsafe_imports": not unsafe_imports,
        "no_unsafe_calls": not unsafe_calls,
        "no_hardcoded_p90": not hardcoded_p90,
        "no_float_weights": not float_literals,
        "authority_ok": not format_authority,
        "handle_cleanup_ok": (not uses_raw_handle) or has_try_finally,
    }
    return checks, errors, warnings


def _rpg_truncation_dry_run(path: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Load plugin into an isolated snapshot of REG/tools_re and verify 0/0 RPG truncations."""
    import planner_runtime as P  # noqa: PLC0415 -- deferred to avoid startup cycle

    saved_nodes = dict(REG.nodes)
    saved_p90 = dict(tools_re.TOOL_P90)
    saved_cost = dict(tools_re.TOOL_COST)
    saved_domains = dict(tools_re.SEMANTIC_DOMAINS)
    errors: list[str] = []
    summary: dict[str, Any] = {}

    try:
        mod_name = f"_sdk_validate_{path.stem}"
        spec = importlib.util.spec_from_file_location(mod_name, path)
        if spec is None or spec.loader is None:
            return False, [f"could not load module spec for {path}"], summary
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        added = sorted(set(REG.nodes) - set(saved_nodes))
        summary["registered_nodes"] = added

        # Temporarily give added nodes a positive dummy price in-memory ONLY to exercise RPG fan-out.
        for name in added:
            tools_re.TOOL_P90[name] = 1
            tools_re.TOOL_COST[name] = 1

        workloads = {
            "pe_5": (
                PortSpec(InfoDoc, "family:executable"),
                PortSpec(ImportsDoc, "pe:imports"),
                PortSpec(SectionsDoc, "pe:sections"),
                PortSpec(HashDoc, "any"),
                PortSpec(FindingsDoc, "artifact"),
            ),
            "elf_3": (
                PortSpec(SectionsDoc, "elf:sections"),
                PortSpec(HashDoc, "any"),
                PortSpec(FindingsDoc, "artifact"),
            ),
        }
        for wname, goals in workloads.items():
            seed = {"s": P.Sym("s", PortSpec(tools_re.ArtifactPath, "elf" if wname.startswith("elf") else "pe"))}
            P.TRUNCATIONS.update(bindings=0, rpg=0)
            P._RPG_WARNED.clear()
            found = P.plan(goals, dict(seed), lambda _t, _s: True, heuristic="hadd", max_depth=8)
            tb = P.TRUNCATIONS["bindings"]
            tr = P.TRUNCATIONS["rpg"]
            summary[wname] = {"found": found is not None, "truncated_bindings": tb, "truncated_rpg": tr}
            if tb > 0 or tr > 0 or found is None:
                errors.append(f"RPG dry-run failed on {wname}: found={found is not None}, bindings={tb}, rpg={tr}")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"RPG dry-run import/exec error: {exc}")
    finally:
        REG.nodes.clear()
        REG.nodes.update(saved_nodes)
        tools_re.TOOL_P90.clear()
        tools_re.TOOL_P90.update(saved_p90)
        tools_re.TOOL_COST.clear()
        tools_re.TOOL_COST.update(saved_cost)
        tools_re.SEMANTIC_DOMAINS.clear()
        tools_re.SEMANTIC_DOMAINS.update(saved_domains)

    return not errors, errors, summary


def _validate_toml(path: Path) -> tuple[dict[str, bool], list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    if "test" in path.name.lower():
        errors.append(f"filename must not contain 'test': {path.name}")
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return {"toml_parse_ok": False}, [f"TOML parse error: {exc}"], warnings

    tool = raw.get("tool") or {}
    name = str(tool.get("name") or "")
    if not name or not _VALID_NAME_RE.match(name):
        errors.append(f"invalid or missing [tool].name: {name!r}")
    p90_source = str(tool.get("p90_source") or "").strip().lower()
    if p90_source != "ledger":
        errors.append(f"manifest must declare p90_source = 'ledger' (got {p90_source!r})")
    if "p90" in tool or "cost" in tool:
        errors.append("manifest must not hardcode 'p90' or 'cost' floats")
    authority = str(tool.get("authority") or "").strip()
    if not authority or authority == plugin_loader.FORMAT_AUTHORITY:
        errors.append(f"invalid authority {authority!r} (cannot be empty or 'format')")
    in_py = str(tool.get("in_py") or "ArtifactPath")
    out_py = str(tool.get("out_py") or "FindingsDoc")
    if in_py not in plugin_loader.PORT_TYPES or out_py not in plugin_loader.PORT_TYPES:
        errors.append(f"unknown port type in_py={in_py!r}, out_py={out_py!r}")
    out_domain = str(tool.get("out_domain") or "")
    if out_py == "FindingsDoc" and not (out_domain.startswith("enrich:findings:") or out_domain.startswith("findings:")):
        errors.append(f"FindingsDoc out_domain must start with 'enrich:findings:' or 'findings:' (got {out_domain!r})")

    checks = {
        "toml_parse_ok": True,
        "name_ok": bool(name and _VALID_NAME_RE.match(name)),
        "p90_source_ledger": p90_source == "ledger",
        "no_hardcoded_p90_or_cost": "p90" not in tool and "cost" not in tool,
        "authority_ok": bool(authority and authority != plugin_loader.FORMAT_AUTHORITY),
        "ports_ok": in_py in plugin_loader.PORT_TYPES and out_py in plugin_loader.PORT_TYPES,
    }
    return checks, errors, warnings


def validate_plugin(
    path: str | Path,
    *,
    run_truncation_check: bool = False,
    run_rpg_check: bool | None = None,
    calibrate: bool = False,
    ledger_path: Path | None = None,
) -> dict[str, Any]:
    """Validate a `.py` or `.toml` plugin against static AST, contract, and RPG gates."""
    do_rpg = run_truncation_check if run_rpg_check is None else run_rpg_check
    target = Path(path)
    if not target.is_file():
        return {
            "valid": False,
            "path": str(target),
            "kind": "missing",
            "checks": {},
            "errors": [f"file not found: {target}"],
            "warnings": [],
        }

    suffix = target.suffix.lower()
    if suffix == ".py":
        checks, errors, warnings = _static_audit_python(target)
        rpg_summary: dict[str, Any] = {}
        if do_rpg and not errors:
            rpg_ok, rpg_errs, rpg_summary = _rpg_truncation_dry_run(target)
            checks["rpg_zero_truncation"] = rpg_ok
            errors.extend(rpg_errs)
        report: dict[str, Any] = {
            "valid": not errors,
            "path": str(target),
            "kind": "python",
            "checks": checks,
            "errors": errors,
            "warnings": warnings,
        }
        if rpg_summary:
            report["rpg"] = rpg_summary
        if calibrate and not errors and rpg_summary.get("registered_nodes"):
            import cold_probe  # noqa: PLC0415

            report["calibration"] = [
                cold_probe.probe_tool(n, ledger_path=ledger_path) for n in rpg_summary["registered_nodes"]
            ]
        return report

    if suffix == ".toml":
        checks, errors, warnings = _validate_toml(target)
        return {
            "valid": not errors,
            "path": str(target),
            "kind": "toml",
            "checks": checks,
            "errors": errors,
            "warnings": warnings,
        }

    return {
        "valid": False,
        "path": str(target),
        "kind": "unsupported",
        "checks": {},
        "errors": [f"unsupported plugin suffix {suffix!r}: expected .py or .toml"],
        "warnings": [],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="tool-graph Community Plugin SDK & Validator.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scaf = sub.add_parser("scaffold", help="Generate starter .py and .toml plugin files")
    p_scaf.add_argument("name", help="Plugin identifier (lowercase_snake_case)")
    p_scaf.add_argument("--domain", default="artifact", help="Input domain (e.g. pe, elf, pdf, blob)")
    p_scaf.add_argument("--out", default="plugins/auto", help="Output directory")
    p_scaf.add_argument("--kind", choices=("py", "toml", "both"), default="both")
    p_scaf.add_argument("--overwrite", action="store_true")

    p_val = sub.add_parser("validate", help="Run static AST, manifest, and optional RPG truncation checks")
    p_val.add_argument("path", help="Path to plugin .py or .toml file")
    p_val.add_argument("--rpg", action="store_true", help="Run isolated 0/0 RPG truncation dry-run")
    p_val.add_argument("--calibrate", action="store_true", help="Run cold_probe calibration if valid")
    p_val.add_argument("--ledger", type=Path, default=None, help="Optional ledger path for --calibrate")

    args = parser.parse_args(argv)
    if args.cmd == "scaffold":
        res = scaffold_plugin(args.name, args.domain, args.out, mode=args.kind, overwrite=args.overwrite)
        print(json.dumps(res, indent=2))
        return 0

    res = validate_plugin(
        args.path,
        run_truncation_check=args.rpg,
        calibrate=args.calibrate,
        ledger_path=args.ledger,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
