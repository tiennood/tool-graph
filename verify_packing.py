"""verify_packing.py -- packing is decided by a measurement, not an entropy guess.

`packed = entropy > 7.2` was one number with nothing behind it. The rule is now:
measure how much redundancy deflate can still remove, and cut between two
MEASURED bands ([packing] in rewb_config.toml). This test keeps both bands
honest -- a sample drifting out of its band fails here instead of quietly
retuning a threshold.

    python verify_packing.py <packed.exe> <clean.exe>
"""
import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import config
import planner_runtime  # noqa: F401 -- registers nodes, prices become final
import tools_re
from hashing import packing_ratio, shannon

BANDS = config.settings().packing


def case_bands(packed: Path, clean: Path) -> dict:
    rows = {}
    for label, path in (("packed", packed), ("clean", clean)):
        if not path.is_file():
            rows[label] = {"missing": str(path)}
            continue
        ratio = packing_ratio(path)
        rows[label] = {
            "file": path.name,
            "size": path.stat().st_size,
            "entropy": round(shannon(path), 3),  # reported, decides nothing
            "deflate_ratio": round(ratio, 3),
            "band_ok": (ratio >= BANDS.packed_min_ratio if label == "packed"
                        else ratio <= BANDS.clean_max_ratio),
            "is_packed": tools_re.is_packed(path),
        }
    return {
        "threshold": round(BANDS.threshold, 3),
        "rows": rows,
        "bands_hold": all(row.get("band_ok", False) for row in rows.values()),
        "packed_detected": rows.get("packed", {}).get("is_packed") is True,
        "clean_not_packed": rows.get("clean", {}).get("is_packed") is False,
    }


def case_no_self_overlap() -> dict:
    """The sampler must not hand zlib the same bytes twice.

    Regression: the old sampler overlapped for files between 256KB and 1MB, so a
    298KB UPX PE measured a deflate ratio of 0.25 ("4x compressible") because the
    same 64KB was read four times. 512KB of urandom has no redundancy at all, so
    the ratio must be >= 1 (stored blocks only add overhead).
    """
    data = os.urandom(512 * 1024)
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as handle:
        handle.write(data)
        path = Path(handle.name)
    try:
        ratio = packing_ratio(path)
    finally:
        path.unlink()
    return {"ratio": round(ratio, 4), "no_overlap": ratio >= 1.0}


def main() -> None:
    packed = Path(sys.argv[1] if len(sys.argv) > 1 else "_packed.exe")
    clean = Path(sys.argv[2] if len(sys.argv) > 2 else "_clean.exe")
    checks = {
        "bands": case_bands(packed, clean),
        "sampler": case_no_self_overlap(),
    }
    print(json.dumps(checks, indent=2, ensure_ascii=False))
    ok = (
        checks["bands"]["bands_hold"]
        and checks["bands"]["packed_detected"]
        and checks["bands"]["clean_not_packed"]
        and checks["sampler"]["no_overlap"]
    )
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
