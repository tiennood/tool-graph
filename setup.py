"""setup.py -- dynamic py_modules shim discovery for wheel & editable installs.

The canonical modules live under `src/toolgraph_sec/`; the repository root keeps
thin compatibility shims as `py_modules` so flat imports and old command lines
continue to resolve. Runtime assets (`latency_ledger.jsonl`, `rewb_config.toml`,
`tool_manifest.json`, `rules/`, `plugins/`, `integrations/`) land beside them. `data_files` alone installs
into the interpreter prefix, where `Path(__file__).with_name(...)` can never see
them -- a wheel build without these assets prices every tool as unmeasured and
refuses every plan. `build_py` copies them into `build_lib` so the wheel root
carries both modules and data.
"""

from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py

_HERE = Path(__file__).resolve().parent
_EXCLUDE_PREFIXES = ("verify_", "bench_", "elite_", "_")
_EXCLUDE_NAMES = {
    "setup.py",
    "gen_domains.py",
    "ci_runner.py",
    "run_suite.py",
    "suite_xdist_plugin.py",
    "install_git_hooks.py",
    "corpus_eval.py",
    "diag_androguard.py",
    "measure_unseen.py",
    "mime_spine.py",
}

py_modules = sorted(
    p.stem
    for p in _HERE.glob("*.py")
    if not p.name.startswith(_EXCLUDE_PREFIXES)
    # cold_probe has a packaged implementation and is imported by the plugin loader.
    and (not p.name.endswith("_probe.py") or p.name == "cold_probe.py")
    and p.name not in _EXCLUDE_NAMES
)

_RUNTIME_FILES = (
    "tool_manifest.json",
    "rewb_config.toml",
    "latency_ledger.jsonl",
    "rules/declarative_formats.toml",
)
_RUNTIME_GLOBS = (
    "rules/yara/*.yar",
    "integrations/*",
    "plugins/*.toml",
    "plugins/packs/*/*.toml",
    "plugins/packs/*/*.py",
)


def runtime_assets() -> list[str]:
    """Repo-relative paths of data files the CLI reads next to its modules."""
    assets: list[str] = [rel for rel in _RUNTIME_FILES if (_HERE / rel).is_file()]
    for pattern in _RUNTIME_GLOBS:
        assets.extend(
            p.relative_to(_HERE).as_posix()
            for p in sorted(_HERE.glob(pattern))
            if p.is_file()
        )
    return assets


class build_py(_build_py):
    """Copy runtime assets into the wheel root beside the flat py_modules."""

    def run(self) -> None:
        super().run()
        root = Path(self.build_lib)
        for rel in runtime_assets():
            dst = root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            self.copy_file(str(_HERE / rel), str(dst), preserve_mode=False)


setup(
    py_modules=py_modules,
    cmdclass={"build_py": build_py},
)
