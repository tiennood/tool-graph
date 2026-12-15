"""verify_determinism.py -- two cheap guards against non-deterministic tools.

1. repeat-run check: androguard_manifest 5x, compare model_dump(). The exported
   count once varied 6..23 across identical runs because the tool used
   apk.get_attribute_value(tag, attr), which scans every node of that tag and
   returns an arbitrary one. A wrong count silently moved VerdictDoc from warn
   to block.
2. static guard: that helper must never come back. It is banned by name, because
   the call looks correct at a glance -- it takes (tag, attr) and returns a str.

    python verify_determinism.py <sample.apk>
"""
import json
import sys
from pathlib import Path

BANNED = "get_attribute_value("
TOOLS = Path(__file__).with_name("tools_re.py")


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
    if apk and apk.exists():
        report["repeat_run"] = repeat_run(apk)
    else:
        report["repeat_run"] = {"skipped": "no APK fixture"}
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nPASS={all(section.get('pass', True) for section in report.values())}")


if __name__ == "__main__":
    main()
