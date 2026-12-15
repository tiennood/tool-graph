"""config_writer.py -- patch rewb_config.toml without a torn read or a lost section.

Three hazards this closes:
  * a reader importing config while the file is mid-write  -> .tmp + os.replace
  * two promoters racing the same file                     -> O_EXCL lock
  * a patch that says [planner] and wipes the rest         -> deep merge
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import time
import tomllib
from datetime import UTC, date, datetime
from datetime import time as clock_time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_NAME = "rewb_config.toml"
LOCK_STALE_S = 60.0


def config_file() -> Path:
    """The config `config_patch` targets when no path is passed."""
    return Path(os.environ.get("REWB_CONFIG") or PROJECT_ROOT / CONFIG_NAME)


def _assert_inside_project(path: Path) -> Path:
    root = PROJECT_ROOT.resolve()
    resolved = Path(path).resolve()
    if resolved != root and root not in resolved.parents:
        raise PermissionError(f"config write refused outside project root {root}: {resolved}")
    return resolved


@contextlib.contextmanager
def lock(path: Path):
    """Hold an exclusive lock file at `path`, reclaiming it if it is stale.

    O_CREAT|O_EXCL is the atomic part; a lock older than LOCK_STALE_S is
    reclaimed exactly once, so a crashed promoter cannot wedge the next one.
    Released in finally, including when the body raises.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = None
    for attempt in (0, 1):
        try:
            fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, f"pid={os.getpid()} at={_now()}\n".encode())
            break
        except FileExistsError:
            try:
                age = time.time() - target.stat().st_mtime
            except FileNotFoundError:
                continue  # the previous holder released it just now; retry
            if age <= LOCK_STALE_S or attempt:
                raise TimeoutError(f"config lock held for {age:.1f}s: {target}") from None
            target.unlink(missing_ok=True)
    try:
        yield target
    finally:
        if fd is not None:
            try:
                os.close(fd)
            finally:
                target.unlink(missing_ok=True)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _read(path: Path) -> dict:
    if not path.exists():
        return {}
    with path.open("rb") as handle:
        return tomllib.load(handle)


def _deep_merge(base: dict, patch: dict) -> dict:
    """Merge dicts recursively: a patched section keeps its unpatched keys."""
    merged = dict(base)
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _flatten(data: dict, prefix: str = "") -> dict:
    flat: dict = {}
    for key, value in data.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            flat.update(_flatten(value, name + "."))
        else:
            flat[name] = value
    return flat


def _changed(before: dict, after: dict) -> list[str]:
    old, new = _flatten(before), _flatten(after)
    return sorted(key for key in set(old) | set(new) if old.get(key) != new.get(key))


def _validate(merged: dict) -> None:
    """Let config.Settings reject a bad patch before it reaches disk."""
    try:
        import config  # noqa: PLC0415 -- deferred: config pulls in pydantic-settings
    except ImportError:
        return
    config.Settings(**merged)


_BARE_KEY = re.compile(r"^[A-Za-z0-9_-]+$")


def _key(key: object) -> str:
    text = str(key)
    return text if _BARE_KEY.match(text) else json.dumps(text, ensure_ascii=False)


def _value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value != value:
            return "nan"
        if value in (float("inf"), float("-inf")):
            return "inf" if value > 0 else "-inf"
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (datetime, date, clock_time)):
        return value.isoformat()
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_value(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{_key(k)} = {_value(v)}" for k, v in value.items()) + " }"
    raise TypeError(f"cannot serialise {type(value).__name__} to TOML: {value!r}")


def _dump_table(table: dict, path: tuple[str, ...], lines: list[str]) -> None:
    if path:
        lines.append("")
        lines.append("[" + ".".join(_key(part) for part in path) + "]")
    for key, value in table.items():
        if not isinstance(value, dict):
            lines.append(f"{_key(key)} = {_value(value)}")
    for key, value in table.items():
        if isinstance(value, dict):
            _dump_table(value, path + (key,), lines)


def _dump_toml(data: dict) -> str:
    """Serialise the parsed tree back to TOML (tomllib has no writer).

    Whole-file rewrite: comments in the original survive only in the .bak copy.
    Output is deterministic for the same tree, so two patches diff cleanly.
    """
    lines: list[str] = []
    _dump_table(data, (), lines)
    return "\n".join(lines).lstrip("\n") + "\n"


def config_patch(patch: dict, config_path: Path | None = None) -> dict:
    """Deep-merge `patch` into a TOML config under a lock; return changed keys + backup.

    Validates through config.Settings when the graph stack is importable, backs
    the old file up as `<name>.bak.<timestamp>`, and swaps the new file in with
    os.replace. Raises PermissionError for any path outside the project root.
    """
    if not isinstance(patch, dict):
        raise TypeError("patch must be a dict")
    target = _assert_inside_project(Path(config_path) if config_path else config_file())
    with lock(target.with_name(target.name + ".lock")):
        before = _read(target)
        merged = _deep_merge(before, patch)
        _validate(merged)
        changed = _changed(before, merged)
        if not changed and target.exists():
            return {"changed": [], "backup": None}
        text = _dump_toml(merged)
        tmp = target.with_name(target.name + ".tmp")
        backup: Path | None = None
        try:
            tmp.write_text(text, encoding="utf-8")
            if target.exists():
                stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S_%f")
                backup = target.with_name(f"{target.name}.bak.{stamp}")
                shutil.copy2(target, backup)
            os.replace(tmp, target)
        finally:
            tmp.unlink(missing_ok=True)
    return {"changed": changed, "backup": backup}
