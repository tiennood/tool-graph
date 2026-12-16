"""suite_xdist_plugin.py -- pytest plugin for running run_suite.SUITE via xdist / testmon.

Usage:
    python -m pytest -p suite_xdist_plugin -q verify_wave60.py
    python -m pytest -p suite_xdist_plugin -n auto -q
    python -m pytest -p suite_xdist_plugin --testmon -q
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import run_suite

SCHEMA_VERSION = "rewb.suite_xdist_plugin.v1"
_SUITE_ARGS: dict[str, list[str]] = {name: list(args) for name, args in run_suite.SUITE}


class SuiteCheckFailure(Exception):
    """Raised when a run_suite.SUITE check exits non-zero or omits PASS=True."""

    def __init__(self, row: dict[str, Any]) -> None:
        self.row = row
        super().__init__(
            f"{row.get('check')} {row.get('status')} exit={row.get('exit')} detail={row.get('detail')}"
        )


class SuiteVerifyItem(pytest.Item):
    """Single verification script item executed with isolated temp ledger & state."""

    def __init__(
        self,
        *,
        name: str,
        parent: pytest.Collector,
        script_name: str,
        script_args: list[str],
    ) -> None:
        super().__init__(name=name, parent=parent)
        self.script_name = script_name
        self.script_args = script_args

    def runtest(self) -> None:
        row = run_suite._run_one(
            self.script_name,
            self.script_args,
            cache_entries=None,
            use_cache=False,
        )
        if row.get("status") != "PASS":
            raise SuiteCheckFailure(row)

    def repr_failure(self, excinfo: pytest.ExceptionInfo[BaseException], style: Any = None) -> str:
        if isinstance(excinfo.value, SuiteCheckFailure):
            row = excinfo.value.row
            return (
                f"Suite check failed: {row.get('check')}\n"
                f"  status: {row.get('status')}\n"
                f"  exit:   {row.get('exit')}\n"
                f"  detail: {row.get('detail')}"
            )
        return str(super().repr_failure(excinfo, style=style))

    def reportinfo(self) -> tuple[Path, int | None, str]:
        return self.path, 0, f"suite:{self.script_name}"


class SuiteVerifyFile(pytest.File):
    """Collector wrapping a single verify_*.py script registered in run_suite.SUITE."""

    def collect(self) -> list[SuiteVerifyItem]:
        script_name = self.path.name
        script_args = _SUITE_ARGS.get(script_name)
        if script_args is None:
            return []
        return [
            SuiteVerifyItem.from_parent(
                self,
                name=script_name,
                script_name=script_name,
                script_args=list(script_args),
            )
        ]


def pytest_collect_file(file_path: Path, parent: pytest.Collector) -> SuiteVerifyFile | None:
    if file_path.suffix != ".py":
        return None
    if file_path.name not in _SUITE_ARGS:
        return None
    try:
        if file_path.resolve().parent != run_suite.HERE:
            return None
    except OSError:
        return None
    return SuiteVerifyFile.from_parent(parent, path=file_path)
