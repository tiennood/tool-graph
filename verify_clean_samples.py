"""verify_clean_samples.py -- the allow path on REAL fixtures, no synthetic data.

Dirty APK (WePlay base) must block. The ABI-split APK and a small .so are
real-world clean samples: if the pipeline also blocks those, the rules are
noise, not signal.

    python verify_clean_samples.py <dirty.apk> <split.apk> <small.so>
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = sys.executable


def scan(path: Path, ask: str) -> dict:
    run = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "scan", str(path), "--ask", ask],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE,
    )
    payload = json.loads(run.stdout)
    payload["exit"] = run.returncode
    return payload


def main() -> None:
    dirty = Path(sys.argv[1])
    split = Path(sys.argv[2])
    so = Path(sys.argv[3])

    rows = {
        "dirty_apk": scan(dirty, "app này có nguy hiểm không"),
        "split_apk": scan(split, "app này có nguy hiểm không"),
        "small_elf": scan(so, "file này có an toàn không"),
    }
    summary = {
        name: {
            "decision": row["verdict"]["decision"],
            "exit": row["exit"],
            "severity": row["verdict"]["severity_counts"],
            "steps": row["execution"]["steps"],
            "rules": [f["rule"] for f in row["findings"]],
        }
        for name, row in rows.items()
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))

    ok = (
        summary["dirty_apk"]["decision"] == "block"
        and summary["dirty_apk"]["exit"] == 2
        and summary["split_apk"]["decision"] in ("allow", "warn")
        and summary["small_elf"]["decision"] in ("allow", "warn")
        # the verdict node is on every path: one definition of a verdict
        and "evaluate_verdict" in summary["split_apk"]["steps"]
        and "evaluate_verdict" in summary["small_elf"]["steps"]
    )
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
