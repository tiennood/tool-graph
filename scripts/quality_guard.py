"""Offline release decision. The caller supplies checkout and artifact identities."""

import re
import sys

OS_NAMES = ("windows", "linux")
MODES = ("normal", "masked")
PYTHON_MINOR = "3.12"


def _matches(pattern: str, value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _names(values: list[str]) -> bool:
    return (
        isinstance(values, list)
        and bool(values)
        and all(isinstance(name, str) and name.strip() for name in values)
        and len(set(values)) == len(values)
    )


def _check_results(results: list, checks: list[str], label: str) -> list[str]:
    if not isinstance(results, list) or len(results) != len(checks):
        return [f"{label}: expected {len(checks)} CI results"]
    pending = set(checks)
    blockers = []
    for row in results:
        if not isinstance(row, dict) or not isinstance(row.get("script"), str) or row["script"] not in pending:
            return [f"{label}: malformed, unknown or duplicate CI result"]
        script = row["script"]
        pending.remove(script)
        if row.get("status") != "PASS" or type(row.get("exit")) is not int or row["exit"] != 0:
            blockers.append(f"{label}: {script} requires PASS and exit 0")
        seconds = row.get("elapsed_s")
        if type(seconds) not in (int, float) or not 0 <= seconds <= sys.float_info.max:
            blockers.append(f"{label}: {script} invalid elapsed_s")
    return blockers


def evaluate(
    evidence: dict, *, version: str, commit: str, checks: list[str], gates: list[str], artifacts: dict[str, str]
) -> list[str]:
    """Return blockers, or [] only for complete, passing evidence for this exact release."""
    if not isinstance(evidence, dict):
        return ["Expected an evidence object"]
    if not _names(checks) or not _names(gates):
        return ["Expected nonempty, unique CI check and benchmark gate names"]
    if not isinstance(version, str) or not isinstance(commit, str):
        return ["Invalid version or commit"]
    blockers = []
    if not _matches(r"[0-9]+(?:\.[0-9]+)+(?:[ab][0-9]+|rc[0-9]+)?(?:\.post[0-9]+)?", version):
        blockers.append("Invalid release version or .dev build")
    if not _matches(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", commit):
        blockers.append("Expected a full Git commit ID")

    def current(record: dict) -> bool:
        return record.get("version") == version and record.get("commit") == commit

    runs = evidence.get("runs")
    pending = {(system, mode) for system in OS_NAMES for mode in MODES}
    if not isinstance(runs, list) or len(runs) != len(pending):
        blockers.append("Expected four CI runs: Windows and Linux, normal and masked")
    else:
        for run in runs:
            if not isinstance(run, dict) or run.get("os") not in OS_NAMES or run.get("mode") not in MODES:
                blockers.append("Invalid CI run or OS/mode")
                continue
            key = run["os"], run["mode"]
            label = "/".join(key)
            if key not in pending:
                blockers.append(f"{label}: duplicate CI run")
                continue
            pending.remove(key)
            if run.get("schema") != "tg.ci.v1" or not current(run):
                blockers.append(f"{label}: wrong CI schema, version or commit")
            if not _matches(re.escape(PYTHON_MINOR) + r"\.[0-9]+", run.get("python")):
                blockers.append(f"{label}: expected Python {PYTHON_MINOR}.x")
            blockers.extend(_check_results(run.get("results"), checks, label))

    benchmarks = evidence.get("benchmarks")
    remaining = set(OS_NAMES)
    if not isinstance(benchmarks, list) or len(benchmarks) != len(remaining):
        blockers.append("Expected Windows and Linux benchmarks")
    else:
        for bench in benchmarks:
            if not isinstance(bench, dict) or bench.get("os") not in OS_NAMES or bench["os"] not in remaining:
                blockers.append("Invalid or duplicate benchmark OS")
                continue
            system = bench["os"]
            remaining.remove(system)
            if not current(bench):
                blockers.append(f"{system}: wrong benchmark version or commit")
            scores = bench.get("gates")
            if not isinstance(scores, dict) or scores.keys() != set(gates):
                blockers.append(f"{system}: benchmark gate inventory mismatch")
            else:
                blockers.extend(f"{system}: {gate} did not pass" for gate in gates if scores[gate] is not True)

    package = evidence.get("package")
    if not isinstance(package, dict) or not current(package):
        blockers.append("Missing package evidence or wrong version or commit")
    else:
        for field in ("installed", "twine", "matched"):
            if package.get(field) is not True:
                blockers.append(f"Package check not passed: {field}")
        if (
            not isinstance(artifacts, dict)
            or artifacts.keys() != {f"toolgraph_sec-{version}-py3-none-any.whl", f"toolgraph_sec-{version}.tar.gz"}
            or not all(_matches(r"[0-9a-f]{64}", digest) for digest in artifacts.values())
            or package.get("artifacts") != artifacts
        ):
            blockers.append("Expected matching toolgraph_sec wheel and sdist names and SHA-256 digests")
    return list(dict.fromkeys(blockers))
