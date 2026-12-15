"""diag_androguard.py -- isolate the 50% flake in androguard_manifest.

Runs the tool 10x in ONE process, then 10x in fresh subprocesses (different
PYTHONHASHSEED), printing the numbers that differ between a warn run and a
block run: len(exported_components), len(activities), and the raw XML facts of
the first <provider>.

    python diag_androguard.py <sample.apk>
"""
import json
import os
import subprocess
import sys


def probe(apk: str) -> dict:
    import consumers  # noqa: F401 -- registration side effects
    from typed_graph import REG

    doc = REG.nodes["androguard_manifest"].fn(apk)
    from loguru import logger

    logger.remove()

    from androguard.core.apk import APK

    raw = APK(apk)
    xml = raw.get_android_manifest_xml()
    providers = [e for e in xml.iter() if str(e.tag).rsplit("}", 1)[-1] == "provider"]
    first = providers[0] if providers else None
    return {
        "exported": len(doc.exported_components),
        "activities": len(doc.activities),
        "perms": len(doc.permissions),
        "unprotected": sum(1 for c in doc.exported_components if not c.permission),
        "provider_count": len(providers),
        "first_provider_tag": str(first.tag) if first is not None else None,
        "first_provider_attribs": sorted(first.attrib) if first is not None else [],
        "first_provider_exported": first.get("{http://schemas.android.com/apk/res/android}exported")
        if first is not None
        else None,
        "helper_exported": raw.get_attribute_value("provider", "exported"),
    }


def main() -> None:
    apk = sys.argv[1]
    if len(sys.argv) > 2 and sys.argv[2] == "--child":
        print(json.dumps(probe(apk)))
        return

    same_process = [probe(apk) for _ in range(10)]
    print("same-process:", json.dumps(
        sorted({json.dumps(row, sort_keys=True) for row in same_process}), ensure_ascii=False
    ))

    children = []
    for seed in range(10):
        env = dict(os.environ, PYTHONHASHSEED=str(seed))
        out = subprocess.run(
            [sys.executable, __file__, apk, "--child"],
            capture_output=True, text=True, env=env, encoding="utf-8",
        )
        try:
            children.append(json.loads(out.stdout.strip().splitlines()[-1]))
        except Exception:
            children.append({"error": out.stderr.strip()[-200:]})

    variants = {json.dumps(row, sort_keys=True) for row in children}
    print(f"subprocess variants: {len(variants)}")
    for variant in sorted(variants):
        print("  ", variant)

    def stable_key(row: dict) -> str:
        # helper_exported is Androguard's own by-tag helper, kept in the output
        # only to show that IT is the unstable part. Excluded from stability.
        return json.dumps({k: v for k, v in row.items() if k != "helper_exported"}, sort_keys=True)

    in_process_variants = {stable_key(r) for r in same_process}
    cross_variants = {stable_key(r) for r in children}
    helper_values = {r.get("helper_exported") for r in same_process}
    print(f"\ntool stable in one process: {len(in_process_variants) == 1} "
          f"({len(in_process_variants)} variant)")
    print(f"tool stable across processes: {len(cross_variants) == 1} "
          f"({len(cross_variants)} variant)")
    print(f"androguard by-tag helper values seen: {sorted(map(str, helper_values))}")
    print("verdict: " + (
        "tool is deterministic; the unstable call was apk.get_attribute_value()"
        if len(in_process_variants) == 1 and len(cross_variants) == 1
        else "still unstable -- real defect remains"
    ))


if __name__ == "__main__":
    main()
