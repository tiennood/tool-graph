"""Maintenance-only integration checks. Synthetic data must never authorize a release."""

import contextlib
import io
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import check_quality_guard
import quality as q
from quality_fixtures import self_check
from quality_perf import _self_check


def main():
    if not __debug__:
        raise SystemExit("Verification needs assertions enabled")
    with contextlib.redirect_stdout(io.StringIO()):
        check_quality_guard.main()
        self_check()
        _self_check()
    sample = check_quality_guard.fixture()
    records = sample["evidence"]
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        for i, run in enumerate(records["runs"]):
            q.save(root / f"{i}.ci.json", run)
        for bench in records["benchmarks"]:
            q.save(root / (bench["os"] + ".bench.json"), bench)
        q.save(root / "package.json", records["package"])
        assert q.evidence(root)["runs"] == records["runs"]
        assert not q.guard.evaluate(**(sample | {"evidence": q.evidence(root)}))
        with patch.object(q.ci_runner, "CI_CHECKS", sample["checks"]):

            def statuses():
                return [item["status"] for item in q.matrix(records["runs"], sample["version"], sample["commit"])]

            assert statuses() == ["PASS"] * 4
            records["runs"][0]["results"][0]["status"] = "SKIP"
            assert statuses().count("INCOMPLETE") == 1
            records["runs"][0]["commit"] = ""
            assert statuses().count("UNBOUND") == 1
        (root / "bad.ci.json").write_bytes(b'{"exit":1,"exit":0}')
        try:
            q.evidence(root)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted duplicate keys")
    payload = {"version": "</script><script>unexpected()</script>"}
    html = q.render(payload)
    assert payload["version"] not in html and "@@REPORT@@" not in html
    assert json.loads(html.split('type="application/json">', 1)[1].split("</script>", 1)[0]) == payload
    sys.path.insert(0, str(q.ROOT / "src"))
    from scripts.check_wheel import ASSETS
    from toolgraph_sec.servers import doctor

    assert set(doctor._ASSETS) == set(ASSETS)
    project = q.tomllib.loads((q.ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    checks = doctor.diagnose()["checks"]
    assert project["requires-python"] == checks["python"]["required"]
    assert {k + v["required"] for k, v in checks.items() if "required" in v and k != "python"} == set(
        project["dependencies"]
    )
    print("PASS=True")


if __name__ == "__main__":
    main()
