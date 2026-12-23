"""verify_multiseed.py -- two artifacts, same feature, different content.

Check that identical feature strings keep distinct slots, that binding is
independent of insertion order and that the executor receives both filenames.

    python verify_multiseed.py <sample.exe>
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
import tempfile
from pathlib import Path
from typing import Annotated

import cold_probe
import planner_runtime as P
import tools_re
from typed_graph import REG, Domain, NonEmpty, PortSpec

ART = tools_re.ArtifactPath
PE_PORT = PortSpec(ART, "pe")


@REG.tool
def wer_pair(
    left: Annotated[ART, Domain("pe")],
    right: Annotated[ART, Domain("pe")],
) -> Annotated[tools_re.TextDoc, NonEmpty()]:
    """Two same-type inputs: the minimal shape that forces _bind to choose."""
    return f"{Path(left).name}+{Path(right).name}"


def _twins(sample: Path, out: Path) -> tuple[Path, Path]:
    """Same size, same entropy bucket, different bytes."""
    blob = bytearray(sample.read_bytes())
    a = out / "twin_a.exe"
    b = out / "twin_b.exe"
    a.write_bytes(bytes(blob))
    for i in range(len(blob) - 64, len(blob)):
        blob[i] ^= 0xFF
    b.write_bytes(bytes(blob))
    return a, b


def _check(a: Path, b: Path) -> bool:
    feats = {p.name: P._value_key(str(p), "pe") for p in (a, b)}
    same_feature = len(set(feats.values())) == 1

    rt = P.Runtime({"seed:a": str(a), "seed:b": str(b)}, {"seed:a": PE_PORT, "seed:b": PE_PORT})
    state = rt.state_key()

    avail_ab = {"seed:a": P.Sym("seed:a", PE_PORT), "seed:b": P.Sym("seed:b", PE_PORT)}
    avail_ba = {"seed:b": P.Sym("seed:b", PE_PORT), "seed:a": P.Sym("seed:a", PE_PORT)}
    node = REG.nodes["wer_pair"]
    bind_ab = P._bind(node, avail_ab, lambda _tool, _sym: True)
    bind_ba = P._bind(node, avail_ba, lambda _tool, _sym: True)

    # Execute the fixture itself: a generic TextDoc goal can select an unrelated
    # external program and never exercise the two-slot binding under test.
    if bind_ab:
        P.execute([("wer_pair", bind_ab, "pair")], rt, P.Metrics(), "twins")

    report = {
        "same_size": a.stat().st_size == b.stat().st_size,
        "features": feats,
        "same_feature_string": same_feature,
        "state_elements": len(state),
        "state": sorted(state),
        "A_state_keeps_them_apart": len(state) == 2 and same_feature,
        "bind_order_ab": bind_ab,
        "bind_order_ba": bind_ba,
        "B_bind_stable": bind_ab == bind_ba == ("seed:a", "seed:b"),
        "pair_received": rt.values.get("pair") == f"{a.name}+{b.name}",
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return report["A_state_keeps_them_apart"] and report["B_bind_stable"] and report["pair_received"]


def main() -> int:
    if len(sys.argv) == 1:
        print("No PE fixture supplied\nSKIP=True")
        return 0
    sample = Path(sys.argv[1])
    if not sample.is_file() or not cold_probe._is_valid_pe(sample):
        print("Missing or invalid PE fixture\nPASS=False")
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        P.STATE_MODE = "feature"
        passed = _check(*_twins(sample, Path(tmp)))
    print(f"PASS={passed}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
