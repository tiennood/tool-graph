"""scan_tools.py -- discover installed machine tools and safely onboard via cold probe.

Pure Python standard library + repo modules only. Zero hardcoded p90/cost
floats: every generated plugin manifest declares `p90_source = "ledger"`,
runs Cold-Start Auto-Probe on a real local fixture before installation, and is
atomically installed into plugins/<name>.toml ONLY when the probe passes.

    python scan_tools.py --report
    python scan_tools.py --onboard [--plugins-dir plugins] [--ledger latency_ledger.jsonl]
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import cost_model
import latency_ledger
import planner_runtime  # noqa: F401 -- registers built-in nodes & existing plugins
import plugin_loader
import tools_re
from typed_graph import REG

from ..core._paths import TOOLGRAPH_ROOT

HERE = TOOLGRAPH_ROOT
DEFAULT_DATASET_DIR = Path(
    os.environ.get("REWB_TOOL_DATASET") or (HERE.parent / "tool-dataset")
)

# Declarative candidate specifications for runnable CLIs not yet built into core.
# Zero hardcoded p90 or cost values: all onboarded plugins use p90_source="ledger".
CANDIDATES: tuple[dict, ...] = (
    {
        "name": "magika_classify",
        "binaries": ("magika",),
        "args": ("--json", "{input}"),
        "probe": ("--version",),
        "in_domain": "artifact",
        "out_py": "JsonDoc",
        "out_domain": "meta:magika",
        "timeout_s": 30,
        "keywords": ("magika", "mime"),
        "domains": ("pe", "elf", "apk", "pdf", "artifact"),
    },
    {
        "name": "exiftool_meta",
        "binaries": ("ExifTool", "exiftool"),
        "args": ("-j", "{input}"),
        "probe": ("-ver",),
        "in_domain": "artifact",
        "out_py": "JsonDoc",
        "out_domain": "meta:exiftool",
        "timeout_s": 30,
        "keywords": ("exiftool", "exif", "metadata"),
        "domains": ("pe", "elf", "apk", "pdf", "artifact"),
    },
    {
        "name": "strings64_extract",
        "binaries": ("strings64",),
        "args": ("-accepteula", "-nobanner", "-n", "8", "{input}"),
        "probe": (),
        "in_domain": "family:executable",
        "out_py": "TextDoc",
        "out_domain": "meta:strings64",
        "timeout_s": 30,
        "keywords": ("strings64", "sysinternals strings"),
        "domains": ("pe", "elf"),
    },
    {
        "name": "checksec_elf",
        "binaries": ("checksec",),
        "args": ("--file", "{input}"),
        "probe": ("--help",),
        "in_domain": "elf",
        "out_py": "TextDoc",
        "out_domain": "meta:checksec",
        "timeout_s": 30,
        "keywords": ("checksec", "relro", "canary"),
        "domains": ("elf",),
    },
    {
        "name": "floss_static_strings",
        "binaries": ("floss",),
        "args": ("--only", "static", "-j", "{input}"),
        "probe": ("--version",),
        "in_domain": "pe",
        "out_py": "JsonDoc",
        "out_domain": "meta:floss",
        "timeout_s": 60,
        "keywords": ("floss",),
        "domains": ("pe",),
    },
    {
        "name": "pypdfium2_text",
        "binaries": ("pypdfium2",),
        "args": ("extract-text", "{input}"),
        "probe": ("--version",),
        "in_domain": "pdf",
        "out_py": "TextDoc",
        "out_domain": "pdf",
        "timeout_s": 30,
        "keywords": (),
        "domains": ("pdf",),
    },
    {
        "name": "ftguess_type",
        "binaries": ("ftguess",),
        "args": ("{input}",),
        "probe": ("--help",),
        "in_domain": "family:document",
        "out_py": "TextDoc",
        "out_domain": "meta:ftguess",
        "timeout_s": 30,
        "keywords": ("ftguess", "oletools"),
        "domains": ("pdf",),
    },
    {
        "name": "sevenzip_list",
        "binaries": ("7z", r"C:\Program Files\7-Zip\7z.exe"),
        "args": ("l", "-slt", "{input}"),
        "probe": ("i",),
        "in_domain": "apk",
        "out_py": "TextDoc",
        "out_domain": "meta:7z",
        "timeout_s": 30,
        "keywords": ("7z", "sevenzip", "archive list"),
        "domains": ("apk",),
    },
    {
        "name": "apkinspector_scan",
        "binaries": ("apkInspector",),
        "args": ("-apk", "{input}", "-a"),
        "probe": ("-v",),
        "in_domain": "apk",
        "out_py": "TextDoc",
        "out_domain": "meta:apkinspector",
        "timeout_s": 30,
        "keywords": ("apkinspector", "apk tampering"),
        "domains": ("apk",),
    },
)

WSL_PROBES = ("file", "nm", "size", "pdfinfo", "pdftotext", "aapt", "aapt2", "7z", "unzip", "binwalk")


def _read_csv_catalog(dataset_dir: Path) -> dict:
    """Read user's tool-dataset CSV files when present (non-fatal if absent)."""
    summary: dict[str, object] = {"dataset_dir": str(dataset_dir), "present": dataset_dir.is_dir(), "files": {}}
    if not dataset_dir.is_dir():
        return summary
    for filename, col in (
        ("path-tools.csv", "name"),
        ("installed-apps.csv", "display_name"),
        ("python-packages.csv", "name"),
    ):
        fpath = dataset_dir / filename
        if not fpath.is_file():
            continue
        names: list[str] = []
        try:
            with fpath.open("r", encoding="utf-8", errors="replace", newline="") as handle:
                reader = csv.DictReader(handle)
                for row in reader:
                    val = (row.get(col) or "").strip()
                    if val:
                        names.append(val)
        except OSError:
            continue
        summary["files"][filename] = {"rows": len(names), "sample": names[:5]}
    return summary


def _resolve_binary(candidates: tuple[str, ...]) -> tuple[str | None, str | None]:
    """Return (command_token, resolved_path) if present on PATH or disk."""
    for item in candidates:
        p = Path(item)
        if p.is_absolute() or "\\" in item or "/" in item:
            if p.is_file():
                return str(p), str(p)
            continue
        found = shutil.which(item)
        if found is not None:
            return item, found
    return None, None


def _probe_wsl_tools() -> list[str]:
    if shutil.which("wsl") is None:
        return []
    try:
        import config  # noqa: PLC0415

        distro = config.settings().wsl.distro
    except Exception:
        distro = "Ubuntu"
    cmd = " ; ".join(f"command -v {name} >/dev/null 2>&1 && echo {name}" for name in WSL_PROBES)
    try:
        proc = subprocess.run(
            ["wsl", "-d", distro, "--", "sh", "-c", cmd],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=10,
        )
        if proc.returncode != 0 and not proc.stdout.strip():
            return []
        return sorted(line.strip() for line in proc.stdout.splitlines() if line.strip())
    except (OSError, subprocess.SubprocessError):
        return []


def _toml_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _toml_list(items: tuple[str, ...] | list[str]) -> str:
    return "[" + ", ".join(_toml_str(x) for x in items) + "]"


def render_manifest(spec: dict, binary_token: str) -> str:
    """Render a zero-hardcoded-p90 TOML plugin manifest (p90_source = 'ledger')."""
    command = [binary_token, *spec["args"]]
    lines = [
        "# Auto-onboarded by scan_tools.py (p90 measured empirically in latency_ledger.jsonl).",
        "[tool]",
        f'name = {_toml_str(spec["name"])}',
        f"command = {_toml_list(command)}",
    ]
    if spec.get("probe"):
        lines.append(f"probe = {_toml_list(spec['probe'])}")
    lines.extend([
        'authority = "plugin"',
        'p90_source = "ledger"',
        'in_py = "ArtifactPath"',
        f'in_domain = {_toml_str(spec["in_domain"])}',
        f'out_py = {_toml_str(spec["out_py"])}',
        f'out_domain = {_toml_str(spec["out_domain"])}',
        f'timeout_s = {int(spec.get("timeout_s", 30))}',
    ])
    if spec.get("keywords"):
        lines.extend([
            "",
            "[routing]",
            f"keywords = {_toml_list(spec['keywords'])}",
            f"domains = {_toml_list(spec.get('domains', ('artifact',)))}",
        ])
    return "\n".join(lines) + "\n"


def scan_report(*, dataset_dir: Path = DEFAULT_DATASET_DIR) -> dict:
    """Build a read-only inventory report of CSV catalog, live tools, and candidates."""
    registered = sorted(n for n, node in REG.nodes.items() if node.kind == "tool")
    unmeasured = sorted(
        n for n in (set(tools_re.TOOL_P90) | set(REG.nodes))
        if cost_model.measured_p90(n) is None
    )
    runnable_candidates = []
    missing_candidates = []
    for spec in CANDIDATES:
        token, resolved = _resolve_binary(spec["binaries"])
        entry = {
            "name": spec["name"],
            "already_registered": spec["name"] in REG.nodes,
            "in_domain": spec["in_domain"],
            "out_py": spec["out_py"],
            "out_domain": spec["out_domain"],
            "binary": resolved,
        }
        if token is not None:
            runnable_candidates.append(entry)
        else:
            missing_candidates.append(entry)

    return {
        "csv_catalog": _read_csv_catalog(dataset_dir),
        "integrated_tools": len(registered),
        "registered": registered,
        "unmeasured": unmeasured,
        "runnable_candidates": runnable_candidates,
        "missing_candidates": missing_candidates,
        "wsl_additional_tools": _probe_wsl_tools(),
    }


def onboard_candidates(
    *,
    plugins_dir: Path | None = None,
    ledger_path: Path | None = None,
    names: set[str] | None = None,
    candidates: tuple[dict, ...] = CANDIDATES,
    extra_roots: tuple[str | os.PathLike[str], ...] = (),
) -> list[dict]:
    """Stage each runnable candidate, run Cold-Start Auto-Probe, install ONLY on pass."""
    target_dir = Path(plugins_dir) if plugins_dir is not None else plugin_loader.PLUGIN_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    results: list[dict] = []

    for spec in candidates:
        name = spec["name"]
        if names is not None and name not in names:
            continue
        if name in REG.nodes:
            results.append({"tool": name, "status": "already_registered"})
            continue

        token, resolved = _resolve_binary(spec["binaries"])
        if token is None:
            results.append({"tool": name, "status": "unavailable", "detail": f"missing {spec['binaries']}"})
            continue

        manifest_text = render_manifest(spec, token)
        prev_fixtures = os.environ.get("REWB_PROBE_FIXTURES")
        if extra_roots:
            joined = os.pathsep.join(str(Path(r)) for r in extra_roots)
            os.environ["REWB_PROBE_FIXTURES"] = (
                f"{joined}{os.pathsep}{prev_fixtures}" if prev_fixtures else joined
            )
        try:
            with tempfile.TemporaryDirectory(prefix=f"scan_stage_{name}_") as stage_dir:
                staged = Path(stage_dir) / f"{name}.toml"
                staged.write_text(manifest_text, encoding="utf-8")
                load_res = plugin_loader.load_toml(staged, auto_probe=True, ledger_path=ledger_path)
        finally:
            if extra_roots:
                if prev_fixtures is None:
                    os.environ.pop("REWB_PROBE_FIXTURES", None)
                else:
                    os.environ["REWB_PROBE_FIXTURES"] = prev_fixtures

        probe_info = load_res.get("probe")
        measured_p90 = cost_model.measured_p90(name)
        load_ok = load_res.get("status") == "loaded"
        probe_ok = (probe_info is None and measured_p90 is not None) or (
            isinstance(probe_info, dict) and probe_info.get("status") == "ok" and measured_p90 is not None
        )

        if load_ok and probe_ok:
            dest = target_dir / f"{name}.toml"
            tmp = dest.with_suffix(".toml.tmp")
            tmp.write_text(manifest_text, encoding="utf-8")
            os.replace(tmp, dest)
            results.append({
                "tool": name,
                "status": "onboarded",
                "plugin_file": str(dest),
                "binary": resolved,
                "p90_s": measured_p90,
                "cost": tools_re.TOOL_COST.get(name),
                "probe": probe_info,
            })
        else:
            # Undo registration so a failed candidate never lingers in REG.
            REG.nodes.pop(name, None)
            tools_re.TOOL_COST.pop(name, None)
            tools_re.TOOL_P90[name] = None
            results.append({
                "tool": name,
                "status": "rejected",
                "binary": resolved,
                "load": load_res,
                "p90_s": None,
            })

    return results


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Scan machine tools and onboard via Cold-Start Auto-Probe.")
    parser.add_argument("--report", action="store_true", help="Print JSON inventory of CSV + live machine tools")
    parser.add_argument("--onboard", action="store_true", help="Probe and install runnable candidate plugins")
    parser.add_argument("--plugins-dir", type=Path, default=None, help="Target plugins directory (default: plugins/)")
    parser.add_argument("--ledger", type=Path, default=None, help="Override latency_ledger.jsonl path")
    parser.add_argument("--dataset-dir", type=Path, default=DEFAULT_DATASET_DIR, help="Path to tool-dataset CSV dir")
    parser.add_argument("--tools", default="", help="Comma-separated candidate tool names to onboard")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    opts = _parse_args(sys.argv[1:] if argv is None else argv)
    selected = {t.strip() for t in opts.tools.split(",") if t.strip()} or None

    if opts.onboard:
        res = onboard_candidates(
            plugins_dir=opts.plugins_dir,
            ledger_path=opts.ledger,
            names=selected,
        )
        print(json.dumps({
            "ledger": str(latency_ledger.resolve_ledger_path(opts.ledger)),
            "plugins_dir": str(opts.plugins_dir or plugin_loader.PLUGIN_DIR),
            "results": res,
            "onboarded": [r["tool"] for r in res if r["status"] == "onboarded"],
            "rejected": [r["tool"] for r in res if r["status"] == "rejected"],
        }, indent=2, ensure_ascii=False))
        return

    # Default or --report
    print(json.dumps(scan_report(dataset_dir=opts.dataset_dir), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
