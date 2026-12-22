"""cache.py -- TTL + LRU + disk-pressure eviction for %TEMP%/rg_cache.

Two lessons are baked into this file:

  * Shallow only. The first version sized every entry with rglob, which walked
    98k files inside Ghidra project trees and cost 4.9s per sweep -- on every
    cache write. An entry is a directory; deleting it is one rmtree. Size caps
    are opt-in for exactly that reason.

  * The sweep must not be able to stall the caller. Its own duration decides how
    long to wait before the next one (elapsed / overhead_budget), so a slow sweep
    self-throttles instead of repeating.
"""
import os
import shutil
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(tempfile.gettempdir()) / "rg_cache"
# Directories from before versioning existed. Nothing records which schema
# produced them, so they can never be trusted again.
ORPHANS = ("ghidra_projects",)
# A crash between taking the lock and releasing it must not block sweeps for the
# cache TTL (7 days). Sweeps take milliseconds; a lock older than this is dead.
LOCK_STALE_S = float(os.environ.get("REWB_CACHE_LOCK_STALE_S", "60"))


@dataclass(frozen=True)
class CachePolicy:
    ttl_s: float
    overhead_budget: float  # fraction of wall time the sweeps may consume
    max_disk_ratio: float  # evict oldest when free space drops below this
    keep: int

    @classmethod
    def from_env(cls) -> "CachePolicy":
        return cls(
            ttl_s=float(os.environ.get("REWB_CACHE_TTL_S", str(7 * 24 * 3600))),
            overhead_budget=float(os.environ.get("REWB_CLEANUP_BUDGET", "0.01")),
            max_disk_ratio=float(os.environ.get("REWB_CACHE_MAX_DISK_RATIO", "0.15")),
            keep=int(os.environ.get("REWB_CACHE_KEEP", "12")),
        )


POLICY = CachePolicy.from_env()


def is_fresh(path: str | Path, ttl_s: float | None = None, now: float | None = None) -> bool:
    target = Path(path)
    if not target.exists():
        return False
    ttl = POLICY.ttl_s if ttl_s is None else ttl_s
    current = time.time() if now is None else now
    return (current - target.stat().st_mtime) <= ttl


def touch(path: str | Path) -> None:
    """A hit makes an entry the most recently used one."""
    try:
        os.utime(path, None)
    except OSError:
        pass


def evict(paths: list[str | Path]) -> None:
    for path in paths:
        target = Path(path)
        if target.is_dir():
            shutil.rmtree(target, ignore_errors=True)
        elif target.exists():
            target.unlink(missing_ok=True)


def _top_level(base: Path) -> list[os.DirEntry]:
    try:
        with os.scandir(base) as scan:
            return [entry for entry in scan if not entry.name.startswith(".")]
    except OSError:
        return []


def _free_ratio(base: Path) -> float:
    try:
        usage = shutil.disk_usage(base)
    except OSError:
        return 1.0
    return usage.free / usage.total if usage.total else 1.0


def cleanup(
    root: str | Path | None = None,
    ttl_s: float | None = None,
    now: float | None = None,
    keep: int | None = None,
    orphans: tuple[str, ...] = ORPHANS,
) -> dict[str, int]:
    """Expire, orphan-clean, enforce the count cap, then relieve disk pressure.

    Never recurses: every entry is removed as a whole by rmtree.
    """
    base = Path(root) if root is not None else ROOT
    policy_ttl = POLICY.ttl_s if ttl_s is None else ttl_s
    policy_keep = POLICY.keep if keep is None else keep
    removed = {"expired": 0, "orphan": 0, "lru": 0, "disk": 0}
    if not base.is_dir():
        return removed

    for name in orphans:
        target = base / name
        if target.exists():
            evict([target])
            removed["orphan"] += 1

    current = time.time() if now is None else now
    entries = _top_level(base)
    survivors = []
    for entry in entries:
        try:
            age = current - entry.stat().st_mtime
        except OSError:
            continue
        if age > policy_ttl:
            evict([entry.path])
            removed["expired"] += 1
        else:
            survivors.append(entry)

    survivors.sort(key=lambda entry: entry.stat().st_mtime)
    while len(survivors) > policy_keep:
        evict([survivors.pop(0).path])
        removed["lru"] += 1

    # Disk pressure: drop oldest until free space is back above the policy ratio.
    while survivors and _free_ratio(base) < POLICY.max_disk_ratio:
        evict([survivors.pop(0).path])
        removed["disk"] += 1

    return removed


class AdaptiveCleaner:
    """Runs a sweep at most once per (last_duration / overhead_budget) seconds."""

    def __init__(self, root: str | Path | None = None, budget: float | None = None) -> None:
        self.root = Path(root) if root is not None else ROOT
        self.budget = max(0.001, min(budget if budget is not None else POLICY.overhead_budget, 0.5))
        self._next_run = 0.0
        self._lock = self.root / ".cleanup.lock"

    def maybe_cleanup(self) -> bool:
        if time.monotonic() < self._next_run:
            return False
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            fd = os.open(self._lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
        except FileExistsError:
            # A worker that died mid-sweep must not hold the lock forever. The
            # cache TTL (7 days) is far too long for a lock held for milliseconds.
            try:
                if time.time() - self._lock.stat().st_mtime > LOCK_STALE_S:
                    self._lock.unlink(missing_ok=True)
            except OSError:
                pass
            return False
        except OSError:
            return False

        started = time.perf_counter()
        try:
            cleanup(self.root)
        finally:
            self._lock.unlink(missing_ok=True)
            elapsed = time.perf_counter() - started
            # 4.9s sweep -> ~490s before the next one: the cost never lands twice in a row.
            self._next_run = time.monotonic() + elapsed / self.budget
        return True


CLEANER = AdaptiveCleaner()


def maybe_cleanup() -> bool:
    return CLEANER.maybe_cleanup()
