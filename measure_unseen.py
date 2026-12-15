"""measure_unseen.py -- does the (state, action) table converge, or does it need a model?

Four experiments, two state representations:

  A  3 fixtures x 20 runs   content-state   (the run that was asked for)
  B  3 fixtures x 20 runs   feature-state   (same runs, coarse representation)
  C  N real EXEs x 3 runs   content-state   (new inputs, the hard case)
  D  N real EXEs x 3 runs   feature-state

The comparison A vs B and C vs D is the whole point: with content-addressed
state a lookup table can never generalise, so unseen stays high no matter what
model you bolt on. With feature state it collapses. The model question is
downstream of the representation question.

    python measure_unseen.py
"""
import json
from pathlib import Path

import planner_runtime as P
import tools_re
from typed_graph import PortSpec

DOWNLOADS = Path(__file__).resolve().parent.parent
GOAL = PortSpec(tools_re.JsonDoc, "family:executable")


def _extra_seeds() -> dict[str, PortSpec]:
    audit = P.audit_reachability([PortSpec(tools_re.ArtifactPath, "pe")])
    extra: dict[str, PortSpec] = {}
    index = 0
    for tool, ports in audit["missing"].items():
        for text in ports:
            for candidate in P.REG.nodes[tool].ins:
                if str(P.parse_port(candidate)) == text:
                    extra[f"seed:{index}:{text}"] = P.parse_port(candidate)
                    index += 1
    return extra


def experiment(label: str, files: list[Path], reps: int, mode: str, extra: dict) -> dict:
    P.LOG.unlink(missing_ok=True)
    P.STATE_MODE = mode
    rows: list[dict] = []
    for i in range(reps):
        for target in files:
            result = P.run(f"{label}#{i + 1}", target, "pe", GOAL, extra_seeds=extra)
            result["file"] = target.name
            rows.append(result)

    logged = [r for r in rows if r["pairs_logged"]]
    pairs = [r["pairs_logged"] for r in rows]
    fresh = [r["unseen_pairs"] for r in rows]
    tail = rows[-10:]
    tail_total = sum(r["pairs_logged"] for r in tail)
    seen = {json.loads(line)["pair"] for line in P.LOG.read_text(encoding="utf-8").splitlines()}
    states = {pair.split("|")[0] for pair in seen}
    rejected = sum(1 for r in rows for g in r["guards"] if g["verdict"] == "reject")
    return {
        "exp": label,
        "mode": mode,
        "runs": len(rows),
        "runs_with_plan": len(logged),
        "pairs_total": sum(pairs),
        "distinct_pairs": len(seen),
        "distinct_states": len(states),
        "unseen_cumulative": round(sum(fresh) / sum(pairs), 3) if sum(pairs) else None,
        "unseen_tail10": round(sum(r["unseen_pairs"] for r in tail) / tail_total, 3) if tail_total else None,
        "guard_rejects": rejected,
        "plans": sum(1 for r in rows if r["plan"]),
    }


def main() -> None:
    extra = _extra_seeds()
    fixtures = [
        Path(__import__("tempfile").gettempdir()) / "rgtest" / name
        for name in ("packed.exe", "orig.exe", "fake.exe")
    ]
    fixtures = [p for p in fixtures if p.exists()]
    exes = sorted(DOWNLOADS.glob("*.exe"))[:6]
    variants = _same_class_variants(exes[0] if exes else fixtures[0], 20)

    results = [
        experiment("A", fixtures, 20, "content", extra),
        experiment("B", fixtures, 20, "feature", extra),
        experiment("C", exes, 3, "content", extra),
        experiment("D", exes, 3, "feature", extra),
        experiment("E", variants, 1, "content", extra),
        experiment("F", variants, 1, "feature", extra),
    ]
    print(json.dumps(results, indent=2, ensure_ascii=False))
    print()
    header = (
        f"{'exp':3s} {'mode':8s} {'runs':>4s} {'pairs':>6s} {'dist':>5s} {'states':>6s} "
        f"{'cum%':>6s} {'tail10%':>8s} {'rejects':>7s}"
    )
    print(header)
    for r in results:
        print(
            f"{r['exp']:3s} {r['mode']:8s} {r['runs']:4d} {r['pairs_total']:6d} "
            f"{r['distinct_pairs']:5d} {r['distinct_states']:6d} "
            f"{r['unseen_cumulative']!s:>6s} {r['unseen_tail10']!s:>8s} "
            f"{r['guard_rejects']:7d}"
        )
    print()
    print(json.dumps(_state_split_check(fixtures[0]), indent=2, ensure_ascii=False))


def _state_split_check(packed: Path) -> dict:
    """Pass criterion 1, isolated on the packing axis.

    Padding is NOT a valid test: appending 537KB of zeros to the packed sample
    makes it compressible, so the keys differ because padding diluted the
    measurement, not because the state learned anything. The real question is
    two files with IDENTICAL size and IDENTICAL domain, differing only in how
    packed they are. Build that pair explicitly.
    """
    import random
    import tempfile

    out_dir = Path(tempfile.gettempdir()) / "rg_variants"
    out_dir.mkdir(exist_ok=True)
    P.STATE_MODE = "feature"

    unpacked = packed.with_name(f"{packed.stem}_unpacked{packed.suffix}")
    base = unpacked if unpacked.exists() else packed
    raw = base.read_bytes()
    # same length, same MZ header, near-incompressible body -> entropy goes up
    noisy = raw[:4096] + bytes(random.getrandbits(8) for _ in range(len(raw) - 4096))
    dense = out_dir / f"{base.stem}_dense{base.suffix}"
    dense.write_bytes(noisy)

    rows = {}
    for name, path in ((f"{base.stem}", base), (f"{base.stem}_dense", dense)):
        rows[name] = {
            "size": path.stat().st_size,
            "entropy": round(P._shannon(path), 3),
            "deflate_ratio": round(P._packing_ratio(path), 3),
            "bucket": P._packing_bucket(path),
            "state_key": P._value_key(str(path), "pe"),
        }
    sizes = {row["size"] for row in rows.values()}
    size_buckets = {row["state_key"].split("|")[-1] for row in rows.values()}
    keys = {row["state_key"] for row in rows.values()}
    return {
        "iso_same_size": len(sizes) == 1,
        "iso_same_size_bucket": len(size_buckets) == 1,
        "distinct_state_keys": len(keys),
        "pass_separated_on_packing_alone": len(sizes) == 1 and len(keys) == len(rows),
        "rows": rows,
    }


def _same_class_variants(base: Path, count: int) -> list[Path]:
    """N files of the SAME class (PE, same size bucket), different bytes.

    This is the case that separates the two state representations: real work
    sees thousands of distinct samples of a handful of classes.
    """
    import tempfile

    out_dir = Path(tempfile.gettempdir()) / "rg_variants"
    out_dir.mkdir(exist_ok=True)
    blob = base.read_bytes()
    paths = []
    for i in range(count):
        path = out_dir / f"variant_{i:02d}.exe"
        path.write_bytes(blob + b"\x00" * i)
        paths.append(path)
    return paths


if __name__ == "__main__":
    main()
