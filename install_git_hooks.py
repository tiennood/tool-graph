"""install_git_hooks.py -- Install fast pre-push control gate into .git/hooks/pre-push.

Enforces before every `git push` (~6s; full 89-check normal+masked matrix runs in GitHub CI/Release):
  1. `ruff check . --no-cache` (0 lint errors)
  2. `benchmark_gate.py --skip-cost --skip-ruff` (formal_z3, pii_hygiene, hotpath, fusion_parity, schema_contract, arch_boundary)
  3. `scripts/quality.py check-docs` (zero generated docs drift)
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def build_pre_push_script(python_exe: str) -> str:
    py_posix = python_exe.replace("\\", "/")
    return f"""#!/usr/bin/env sh
set -e
REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

PY_BIN="{py_posix}"
if [ ! -x "$PY_BIN" ]; then
  if command -v python3 >/dev/null 2>&1; then
    PY_BIN="python3"
  else
    PY_BIN="python"
  fi
fi

echo "[pre-push gate 1/3] ruff check . --no-cache"
"$PY_BIN" -m ruff check . --no-cache

echo "[pre-push gate 2/3] benchmark_gate.py --skip-cost --skip-ruff"
"$PY_BIN" benchmark_gate.py --skip-cost --skip-ruff >/dev/null

echo "[pre-push gate 3/3] scripts/quality.py check-docs"
"$PY_BIN" scripts/quality.py check-docs >/dev/null
"""


def install_pre_push_hook(repo: Path = HERE, *, python_exe: str | None = None) -> dict[str, object]:
    git_dir = repo / ".git"
    if not git_dir.is_dir():
        raise FileNotFoundError("not a git repository (.git directory missing)")
    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-push"
    py = python_exe or sys.executable
    hook_path.write_text(build_pre_push_script(py), encoding="utf-8", newline="\n")
    mode = hook_path.stat().st_mode
    hook_path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return {
        "installed": True,
        "hook": ".git/hooks/pre-push",
        "executable": bool(os.access(hook_path, os.X_OK) or os.name == "nt"),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Install git pre-push control gate.")
    ap.add_argument("--check", action="store_true", help="Verify pre-push hook is installed.")
    opts = ap.parse_args(argv)
    hook_path = HERE / ".git" / "hooks" / "pre-push"
    if opts.check:
        ok = hook_path.is_file() and "benchmark_gate.py --skip-cost --skip-ruff" in hook_path.read_text(encoding="utf-8", errors="replace")
        print(json.dumps({"installed": ok, "hook": ".git/hooks/pre-push"}, indent=2))
        return 0 if ok else 1
    rep = install_pre_push_hook(HERE)
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
