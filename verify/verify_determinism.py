"""verify_determinism.py -- two cheap guards against non-deterministic tools.

1. repeat-run check: androguard_manifest 5x, compare model_dump(). The exported
   count once varied 6..23 across identical runs because the tool used
   apk.get_attribute_value(tag, attr), which scans every node of that tag and
   returns an arbitrary one. A wrong count silently moved VerdictDoc from warn
   to block.
2. static guard: that helper must never come back. It is banned by name, because
   the call looks correct at a glance -- it takes (tag, attr) and returns a str.

    python verify_determinism.py [sample.apk]
"""

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_root = _tg_Path(__file__).resolve().parents[1]
for _tg_p in (_tg_root / "src", _tg_root):
    if _tg_p.is_dir() and str(_tg_p) not in _tg_sys.path:
        _tg_sys.path.insert(0, str(_tg_p))
__import__("toolgraph_sec")

import json
import sys
from pathlib import Path

BANNED = "get_attribute_value("
TOOLS = Path(__file__).resolve().parents[1] / "src/toolgraph_sec/core/tools_re.py"


def static_guard() -> dict:
    hits = [
        f"{TOOLS.name}:{number}"
        for number, line in enumerate(TOOLS.read_text(encoding="utf-8").splitlines(), start=1)
        if BANNED in line and not line.lstrip().startswith("#")
    ]
    return {"banned_call": BANNED, "occurrences": hits, "pass": not hits}


def repeat_run(apk: Path, rounds: int = 5) -> dict:
    import consumers  # noqa: F401 -- nodes must be registered
    from typed_graph import REG

    tool = REG.nodes["androguard_manifest"].fn
    dumps = []
    for _ in range(rounds):
        doc = tool(str(apk))
        dumps.append(json.dumps(doc.model_dump(), sort_keys=True, default=str))
    unique = len(set(dumps))
    counts = [json.loads(d)["exported_components"] and len(json.loads(d)["exported_components"]) for d in dumps]
    return {
        "rounds": rounds,
        "distinct_outputs": unique,
        "exported_counts": counts,
        "pass": unique == 1,
    }


def main() -> None:
    report = {"static_guard": static_guard()}
    apk = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    ok = report["static_guard"]["pass"]
    if ok and apk is not None and not apk.is_file():
        report["repeat_run"] = {"error": "specified APK fixture is not a file", "pass": False}
        ok = False
    elif ok and apk is not None:
        report["repeat_run"] = repeat_run(apk)
        ok = report["repeat_run"]["pass"]
    elif ok:
        report["repeat_run"] = {"skipped": "no APK fixture"}
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if not ok:
        print("\nPASS=False")
        raise SystemExit(1)
    print("\nSKIP=True" if "skipped" in report["repeat_run"] else "\nPASS=True")


if __name__ == "__main__":
    main()
