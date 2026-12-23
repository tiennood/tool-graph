"""setup.py -- package build hooks for wheel & editable installs.

Canonical modules live under `src/toolgraph_sec/`. `build_py` writes a 1-line
`toolgraph_sec_compat.pth` file so flat legacy imports resolve to the canonical
package automatically without shipping 200+ root shim files, and copies runtime
assets (`latency_ledger.jsonl`, `rewb_config.toml`, `tool_manifest.json`,
`rules/`, `plugins/`, `integrations/`) into `build_lib` beside the package.
"""

from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py

_HERE = Path(__file__).resolve().parent
_EXCLUDE_PREFIXES = ("verify_", "bench_", "elite_", "_")
_EXCLUDE_NAMES = {
    "setup.py",
    "ci_runner.py",
    "run_suite.py",
    "suite_xdist_plugin.py",
    "install_git_hooks.py",
    "corpus_eval.py",
}

py_modules = sorted(
    p.stem
    for p in _HERE.glob("*.py")
    if not p.name.startswith(_EXCLUDE_PREFIXES)
    and not p.name.endswith("_probe.py")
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
    """Copy runtime assets and flat-import .pth hook into the wheel root."""

    def run(self) -> None:
        super().run()
        root = Path(self.build_lib)
        (root / "toolgraph_sec_compat.pth").write_text("import toolgraph_sec\n", encoding="utf-8")
        for rel in runtime_assets():
            dst = root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            self.copy_file(str(_HERE / rel), str(dst), preserve_mode=False)


setup(
    py_modules=py_modules,
    cmdclass={"build_py": build_py},
)
