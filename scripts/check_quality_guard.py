"""Synthetic evidence only: no checkout, runner, package or network access."""

from copy import deepcopy

from quality_guard import evaluate


def fixture(version="8.0.1", commit="a" * 40):
    identity = {"version": version, "commit": commit}
    checks = ["verify_one.py", "verify_determinism.py"]
    gates = ["ruff", "arch_boundary"]
    artifacts = {f"toolgraph_sec-{version}-py3-none-any.whl": "b" * 64, f"toolgraph_sec-{version}.tar.gz": "c" * 64}
    evidence = {
        "runs": [
            {
                **identity, "schema": "tg.ci.v1", "os": system, "mode": mode, "python": "3.12.10",
                "results": [
                    {"script": script, "status": "PASS", "exit": 0, "elapsed_s": i / 10}
                    for i, script in enumerate(reversed(checks))
                ],
            }
            for system in ("linux", "windows") for mode in ("masked", "normal")
        ],
        "benchmarks": [{**identity, "os": system, "gates": dict.fromkeys(gates, True)} for system in ("windows", "linux")],
        "package": {**identity, "artifacts": artifacts.copy(), "installed": True, "twine": True, "matched": True},
    }
    return {**identity, "checks": checks, "gates": gates, "artifacts": artifacts, "evidence": evidence}


def main():
    if not __debug__:
        raise SystemExit("Verification needs Python assertions enabled")
    good = fixture()
    assert evaluate(**good) == [] and good == fixture()
    assert evaluate(**fixture(commit="f" * 64)) == []
    for version in ("", "bad", "8.0.1.dev0", "8.0.1.DEV1"):
        assert evaluate(**fixture(version=version)), version
    for commit in (None, "", "1234567", "x" * 40):
        assert evaluate(**fixture(commit=commit)), commit

    runs = good["evidence"]["runs"]
    results = runs[0]["results"]
    benchmarks = good["evidence"]["benchmarks"]
    wheel, sdist = good["artifacts"]
    cases = {
        "checks": [[], [""], ["a", "a"], [[]]],
        "gates": [[], ["a", "a"], [{}]],
        "evidence": [[], None, {}],
        "evidence.runs": [None, {}, runs[:-1], runs + runs[:1]],
        "evidence.runs.0": [None, runs[1]],
        "evidence.runs.0.schema": [None, "tg.ci.v0"],
        "evidence.runs.0.os": [[], "macos"],
        "evidence.runs.0.mode": [{}, "subset"],
        "evidence.runs.0.python": [3.12, "3.12", "3.12.x", "3.13.0"],
        "evidence.runs.0.results": [None, results[:1], results + results[:1]],
        "evidence.runs.0.results.0": [[], results[1]],
        "evidence.runs.0.results.0.script": [None, [], "unregistered.py"],
        "evidence.runs.0.results.0.status": [None, "FAIL", "SKIP", "pass", True],
        "evidence.runs.0.results.0.exit": [False, 0.0, None, 1],
        "evidence.runs.0.results.0.elapsed_s": [False, None, "0", -1, float("nan"), float("inf"), 10**400],
        "evidence.benchmarks": [None, benchmarks[:1], benchmarks + benchmarks[:1]],
        "evidence.benchmarks.0": [[], benchmarks[1]],
        "evidence.benchmarks.0.os": [{}, "other"],
        "evidence.benchmarks.0.gates": [[], {"ruff": True}, {**benchmarks[0]["gates"], "extra": True}],
        "evidence.benchmarks.0.gates.ruff": [False, 1, "true"],
        "evidence.package": [None, {}],
        "evidence.package.artifacts": [{}, {**good["artifacts"], wheel: "d" * 64}],
    }
    for section in ("runs.0", "benchmarks.0", "package"):
        cases[f"evidence.{section}.commit"] = ["", "b" * 40]
        cases[f"evidence.{section}.version"] = [None, "8.0.2"]
    for flag in ("installed", "twine", "matched"):
        cases[f"evidence.package.{flag}"] = [False, 1, "true"]
    for path, values in cases.items():
        for value in values:
            args = deepcopy(good)
            target = args
            *parents, field = path.split(".")
            for key in parents:
                target = target[int(key) if isinstance(target, list) else key]
            target[int(field) if isinstance(target, list) else field] = value
            blockers = evaluate(**args)
            assert blockers and len(blockers) == len(set(blockers)), path

    # Equal manifests alone are not proof: also validate the trusted side.
    for artifacts in (
        {}, {wheel: "b" * 64}, {sdist: "c" * 64}, {**good["artifacts"], "extra": "d" * 64},
        {wheel: "b" * 64, "other-8.0.1.tar.gz": "c" * 64},
        {wheel.replace("8.0.1", "8.0.2"): "b" * 64, sdist: "c" * 64},
        {"../" + wheel: "b" * 64, sdist: "c" * 64},
        *({wheel: digest, sdist: "c" * 64} for digest in (None, [], "", "d" * 63, "z" * 64)),
    ):
        args = fixture()
        args["artifacts"] = args["evidence"]["package"]["artifacts"] = artifacts
        assert evaluate(**args), artifacts
    print("PASS=True")


if __name__ == "__main__":
    main()
