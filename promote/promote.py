"""promote.py -- move one staged plugin into plugins/auto as a transaction.

Snapshot -> .ready -> install -> config patch -> smoke. Any failure restores
from `previous/`, drops `.ready`, and records a plugin_loader lesson. A reader
of the live tree therefore never sees the tree in a half-promoted state.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import config_writer, staging
from .staging import StagingTask, write_atomic

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SMOKE_TIMEOUT_S = 120.0
DEFAULT_SMOKE = (sys.executable, "-c",
                 "import planner_runtime; print(len(planner_runtime.REG.nodes))")


def _auto_dir() -> Path:
    return PROJECT_ROOT / "plugins" / "auto"


def _graph():
    """plugin_loader when the graph stack imports on this box, else None.

    A broken optional analyser dependency must not stop a promotion from being
    rolled back, so this import is best-effort by design.
    """
    try:
        if str(PROJECT_ROOT) not in sys.path:
            sys.path.insert(0, str(PROJECT_ROOT))
        import plugin_loader  # noqa: PLC0415 -- deferred: imports the whole graph stack
    except Exception:  # noqa: BLE001
        return None
    return plugin_loader


def _discover(task_dir: Path) -> list[str]:
    """Plugin files in a task dir when its manifest lists no `files`."""
    return sorted(item.name for item in task_dir.iterdir()
                  if item.is_file() and item.suffix in {".py", ".toml"}
                  and not item.name.startswith("."))


def _smoke(command: list[str]) -> tuple[bool, str]:
    try:
        proc = subprocess.run(list(command), cwd=str(PROJECT_ROOT), capture_output=True,
                              text=True, encoding="utf-8", errors="replace",
                              timeout=SMOKE_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return False, f"smoke timed out after {SMOKE_TIMEOUT_S:.0f}s"
    except OSError as exc:
        return False, f"smoke could not run: {exc}"
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()
        return False, f"smoke rc={proc.returncode}: {tail[-1] if tail else 'no output'}"
    tail = (proc.stdout or "").strip().splitlines()
    return True, tail[-1] if tail else "ok"


def _rollback(previous: Path, targets: list[Path], snapshotted: set[str],
              backup: Path | None, ready: Path) -> list[str]:
    """Put every touched file back, then drop the commit marker."""
    restored: list[str] = []
    for target in targets:
        if target.name in snapshotted:
            write_atomic(target, (previous / target.name).read_text(encoding="utf-8"))
            restored.append(target.name)
        else:
            target.unlink(missing_ok=True)
            restored.append(f"-{target.name}")
    if backup is not None and Path(backup).is_file():
        config_target = config_writer.config_file()
        write_atomic(config_target, Path(backup).read_text(encoding="utf-8"))
        restored.append(config_target.name)
    ready.unlink(missing_ok=True)
    return restored


def promote(task: StagingTask, *, smoke_cmd: list[str] | None = None) -> dict:
    """Promote a staged task, or roll back. Returns a status dict, never a half tree.

    Pre-commit problems (missing staging dir/file) raise: nothing has been
    written at that point. Failures after `.ready` are rolled back and returned
    as {"status": "rolled_back", ...}.
    """
    started = time.monotonic()
    task_dir = staging.assert_inside_staging(staging.STAGING_ROOT / task.task_id)
    if not task_dir.is_dir():
        raise FileNotFoundError(f"no staging directory for {task.task_id}: {task_dir}")
    names = [str(name) for name in task.files] or _discover(task_dir)
    if not names:
        raise FileNotFoundError(f"no plugin files staged for {task.task_id}")
    sources = [staging.assert_inside_staging(task_dir / name) for name in names]
    missing = [str(path) for path in sources if not path.is_file()]
    if missing:
        raise FileNotFoundError(f"staged file missing: {missing}")

    manifest = task.to_manifest()
    auto = _auto_dir()
    auto.mkdir(parents=True, exist_ok=True)
    previous = auto / task.task_id / "previous"
    targets = [auto / source.name for source in sources]

    # 1. snapshot whatever is live now, before the commit marker exists.
    snapshotted: set[str] = set()
    for target in targets:
        if target.exists():
            previous.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target, previous / target.name)
            snapshotted.add(target.name)

    # 2. `.ready` is the point of no return; only a rollback removes it.
    ready = staging.assert_inside_staging(task_dir / ".ready")
    write_atomic(ready, json.dumps({"task_id": task.task_id, "pid": os.getpid(),
                                    "at": staging._now(),
                                    "files": [target.name for target in targets]},
                                   ensure_ascii=False))

    loader = _graph()
    backup: Path | None = None
    try:
        for source, target in zip(sources, targets, strict=False):
            text = source.read_text(encoding="utf-8")
            if loader is not None:
                loader.install_plugin(source.stem, text, source.suffix)
            else:
                # Same gate install_plugin normally enforces: only a .py/.toml
                # lands under plugins/auto.
                if source.suffix not in {".py", ".toml"}:
                    raise PermissionError(f"not a plugin file: {source.name}")
                write_atomic(target, text)
        patch = manifest.get("config_patch")
        if patch:
            backup = config_writer.config_patch(patch)["backup"]
        ok, detail = _smoke(smoke_cmd or list(DEFAULT_SMOKE))
        if not ok:
            raise RuntimeError(detail)
    except Exception as exc:  # noqa: BLE001 -- every failure has to roll back
        restored = _rollback(previous, targets, snapshotted, backup, ready)
        if loader is not None:
            try:
                loader.lesson("promote_rolled_back", f"{task.task_id}: {exc} "
                              f"(restored {', '.join(restored) or 'nothing'})")
            except Exception:  # noqa: BLE001 -- a log must not mask the rollback
                pass
        return {"status": "rolled_back", "reason": str(exc), "task_id": task.task_id,
                "files": [str(target) for target in targets], "restored": restored,
                "backup": str(backup) if backup else None,
                "elapsed_s": round(time.monotonic() - started, 3)}
    return {"status": "promoted", "task_id": task.task_id,
            "files": [str(target) for target in targets],
            "backup": str(backup) if backup else None,
            "smoke": detail, "elapsed_s": round(time.monotonic() - started, 3)}
