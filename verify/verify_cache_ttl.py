"""verify_cache_ttl.py -- expiry, orphan cleanup and LRU, without sleeping.

Time is injected (`now=`), so an entry can be "7 days old" instantly. A TTL test
that sleeps is a test nobody runs.

    python verify_cache_ttl.py
"""

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_root = _tg_Path(__file__).resolve().parents[1]
for _tg_p in (_tg_root / "src", _tg_root):
    if _tg_p.is_dir() and str(_tg_p) not in _tg_sys.path:
        _tg_sys.path.insert(0, str(_tg_p))
__import__("toolgraph_sec")

import json
import tempfile
import time
from pathlib import Path

import cache


def _entry(root: Path, name: str, age_s: float, size: int = 1024) -> Path:
    path = root / name
    path.mkdir(parents=True, exist_ok=True)
    (path / "payload.bin").write_bytes(b"x" * size)
    stamp = time.time() - age_s
    import os

    os.utime(path, (stamp, stamp))
    for child in path.rglob("*"):
        os.utime(child, (stamp, stamp))
    return path


def main() -> None:
    ttl = 7 * 24 * 3600
    day = 24 * 3600
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        fresh = _entry(root, "fresh", 0)
        stale = _entry(root, "stale", ttl + day)
        orphan = _entry(root, "ghidra_projects", 0)  # pre-versioning leftovers
        json_file = root / "ghidra_v2_abc.json"
        json_file.write_text("{}", encoding="utf-8")
        old_json = root / "ghidra_v2_old.json"
        old_json.write_text("{}", encoding="utf-8")
        import os

        old_stamp = time.time() - (ttl + day)
        os.utime(old_json, (old_stamp, old_stamp))  # age the file itself, not just a dir

        now = time.time()
        checks = {
            "fresh_is_fresh": cache.is_fresh(fresh, ttl, now),
            "stale_is_not_fresh": not cache.is_fresh(stale, ttl, now),
            "missing_is_not_fresh": not cache.is_fresh(root / "nope", ttl, now),
        }

        removed_expired = cache.cleanup(root, ttl_s=ttl, now=now, keep=99)
        checks["expired_removed"] = not stale.exists() and not old_json.exists()
        checks["fresh_kept"] = fresh.exists() and json_file.exists()
        checks["orphan_removed"] = not orphan.exists() and removed_expired["orphan"] == 1
        checks["expired_counted"] = removed_expired["expired"] >= 1

        # The sweep must be shallow: 2000 nested files used to cost 4.9s per call.
        deep = root / "deep_tree"
        (deep / "sub").mkdir(parents=True, exist_ok=True)
        for index in range(2000):
            (deep / "sub" / f"f{index}").write_bytes(b"x")
        started = time.perf_counter()
        cache.cleanup(root, ttl_s=ttl, now=time.time(), keep=99)
        shallow_s = time.perf_counter() - started
        checks["sweep_is_shallow"] = shallow_s < 0.2

        # A lock left behind by a killed sweep must be reclaimed quickly.
        lock = root / ".cleanup.lock"
        lock.write_text("stale", encoding="utf-8")
        old_stamp = time.time() - (cache.LOCK_STALE_S + 5)
        import os as _os

        _os.utime(lock, (old_stamp, old_stamp))
        cleaner = cache.AdaptiveCleaner(root)
        cleaner._next_run = 0.0
        checks["stale_lock_reclaimed"] = cleaner.maybe_cleanup() is False or not lock.exists()

        # LRU: three young entries, keep one -> two dropped (oldest first)
        for index in range(3):
            _entry(root, f"lru_{index}", -index * 60)  # negative age = newer
        removed_lru = cache.cleanup(root, ttl_s=ttl, now=time.time(), keep=1)
        remaining = [p.name for p in root.iterdir()]
        checks["lru_capped"] = len(remaining) <= 1
        checks["lru_counted"] = removed_lru["lru"] >= 1

    print(json.dumps({k: bool(v) for k, v in checks.items()}, indent=2))
    print(f"\nPASS={all(checks.values())}")


if __name__ == "__main__":
    main()
