"""setup.py -- dynamic flat-layout py_modules discovery for wheel & editable installs."""

from pathlib import Path

from setuptools import setup

_HERE = Path(__file__).resolve().parent
_EXCLUDE_PREFIXES = ("verify_", "bench_", "elite_", "_")
_EXCLUDE_SUFFIXES = ("_probe.py",)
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
    and not p.name.endswith(_EXCLUDE_SUFFIXES)
    and p.name not in _EXCLUDE_NAMES
)

data_files: list[tuple[str, list[str]]] = []
if (_HERE / "tool_manifest.json").is_file():
    data_files.append(("", ["tool_manifest.json"]))
if (_HERE / "rules" / "declarative_formats.toml").is_file():
    data_files.append(("rules", ["rules/declarative_formats.toml"]))
if (_HERE / "integrations").is_dir():
    _integrations = sorted(
        f"integrations/{p.name}"
        for p in (_HERE / "integrations").iterdir()
        if p.is_file()
    )
    if _integrations:
        data_files.append(("integrations", _integrations))
if (_HERE / "plugins").is_dir():
    _plugins = sorted(
        f"plugins/{p.name}"
        for p in (_HERE / "plugins").glob("*.toml")
        if p.is_file()
    )
    if _plugins:
        data_files.append(("plugins", _plugins))

setup(py_modules=py_modules, data_files=data_files)
