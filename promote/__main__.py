"""python -m promote <task_id>   -> promote and print the result as JSON
python -m promote --selfcheck  -> exercise writer, gate, config patch, promote in temp
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

from . import config_writer, staging
from .staging import StagingTask


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m promote",
        description="Promote a staging task into plugins/auto, or roll back.")
    parser.add_argument("task_id", nargs="?", help="staging task directory name")
    parser.add_argument("--selfcheck", action="store_true",
                        help="run the self-check in a temp tree (never touches rewb_config.toml)")
    args = parser.parse_args(argv)
    if args.selfcheck:
        return _selfcheck()
    if not args.task_id:
        parser.error("task_id is required (or pass --selfcheck)")
    promote_module = importlib.import_module(__package__ + ".promote")
    try:
        manifest = staging.assert_inside_staging(
            staging.STAGING_ROOT / args.task_id / staging.MANIFEST_NAME)
        result = promote_module.promote(StagingTask.from_manifest(manifest))
    except Exception as exc:  # noqa: BLE001 -- CLI reports, does not traceback
        print(json.dumps({"status": "error", "reason": str(exc)}, ensure_ascii=False, indent=2))
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("status") == "promoted" else 1


def _selfcheck() -> int:
    """Temp tree only: write_atomic, staging gate, config lock/deep-merge, promote.

    The real rewb_config.toml and plugins/auto are never opened for writing: the
    module-level roots and the plugin_loader hook are patched inside the temp
    tree and restored in finally.
    """
    promote_module = importlib.import_module(__package__ + ".promote")
    tmp = Path(tempfile.mkdtemp(prefix="promote-selfcheck-"))
    fake_staging = tmp / "staging"
    steps: list[dict] = []
    saved = (staging.STAGING_ROOT, config_writer.PROJECT_ROOT, promote_module.PROJECT_ROOT,
             promote_module._graph, os.environ.get("REWB_CONFIG"))
    try:
        staging.STAGING_ROOT = fake_staging
        config_writer.PROJECT_ROOT = tmp
        promote_module.PROJECT_ROOT = tmp
        promote_module._graph = lambda: None  # never touch the real plugins/auto
        fake_config = tmp / "rewb_config.toml"
        os.environ["REWB_CONFIG"] = str(fake_config)
        fake_config.write_text("[planner]\nmax_bindings = 32\nrpg_sweeps = 32\n",
                               encoding="utf-8")

        # 1. atomic write; nested parents created; no .tmp left behind.
        written = staging.write_atomic(fake_staging / "task-x" / "nested" / "a.txt", "hello\n")
        steps.append({"step": "write_atomic",
                      "ok": written.read_text(encoding="utf-8") == "hello\n"
                            and not written.with_name(written.name + ".tmp").exists(),
                      "path": str(written)})

        # 2. the staging gate accepts inside, refuses outside.
        inside = staging.assert_inside_staging(fake_staging / "task-x" / "a.txt")
        try:
            staging.assert_inside_staging(tmp / "escape.txt")
            refused = False
        except PermissionError:
            refused = True
        steps.append({"step": "assert_inside_staging",
                      "ok": inside.is_relative_to(fake_staging.resolve()) and refused,
                      "inside": str(inside), "outside_refused": refused})

        # 3. deep merge keeps unpatched keys, backup written, lock released.
        patched = config_writer.config_patch({"planner": {"max_bindings": 48}})
        merged = tomllib.loads(fake_config.read_text(encoding="utf-8"))
        steps.append({"step": "config_patch_merge",
                      "ok": merged["planner"]["max_bindings"] == 48
                            and merged["planner"]["rpg_sweeps"] == 32
                            and patched["changed"] == ["planner.max_bindings"]
                            and Path(patched["backup"]).is_file()
                            and not fake_config.with_name(fake_config.name + ".lock").exists(),
                      "changed": patched["changed"],
                      "backup": Path(patched["backup"]).name,
                      "merged_planner": merged["planner"]})

        # 4. config writes outside the project root are refused.
        try:
            config_writer.config_patch({"planner": {"max_bindings": 1}},
                                       tmp.parent / "outside.toml")
            outside_refused = False
        except PermissionError:
            outside_refused = True
        steps.append({"step": "config_patch_outside_refused", "ok": outside_refused,
                      "outside_refused": outside_refused})

        # 5. a good promotion lands both the plugin and its config patch.
        task_dir = fake_staging / "task-ok"
        task_dir.mkdir(parents=True, exist_ok=True)
        (task_dir / "graph_addon.py").write_text("STATUS = 'stub'\n", encoding="utf-8")
        (task_dir / staging.MANIFEST_NAME).write_text(json.dumps({
            "task_id": "task-ok", "blindspot": "selfcheck",
            "files": [{"path": "graph_addon.py", "kind": "python"}],
            "expected_ports": [{"py": "ArtifactPath", "dom": "artifact"}],
            "acceptance": {"cases": ["case-1"], "min_score": 0.9}, "notes": "temp",
            "config_patch": {"planner": {"max_bindings": 50}}}), encoding="utf-8")
        good = promote_module.promote(StagingTask.from_manifest(task_dir / staging.MANIFEST_NAME),
                                     smoke_cmd=[sys.executable, "-c", "print(1)"])
        promoted_file = tmp / "plugins" / "auto" / "graph_addon.py"
        steps.append({"step": "promote_ok",
                      "ok": good["status"] == "promoted" and promoted_file.is_file()
                            and (task_dir / ".ready").is_file()
                            and tomllib.loads(fake_config.read_text(
                                encoding="utf-8"))["planner"]["max_bindings"] == 50,
                      "status": good["status"], "files": good["files"],
                      "ready_marker": (task_dir / ".ready").is_file()})

        # 6. failed smoke restores the previous file and removes `.ready`.
        before_rollback = promoted_file.read_text(encoding="utf-8")
        task_dir2 = fake_staging / "task-bad"
        task_dir2.mkdir(parents=True, exist_ok=True)
        (task_dir2 / "graph_addon.py").write_text("STATUS = 'broken'\n", encoding="utf-8")
        (task_dir2 / staging.MANIFEST_NAME).write_text(json.dumps({
            "task_id": "task-bad", "files": [{"path": "graph_addon.py", "kind": "python"}],
            "acceptance": {"cases": [], "min_score": 0.0}}), encoding="utf-8")
        bad = promote_module.promote(StagingTask.from_manifest(task_dir2 / staging.MANIFEST_NAME),
                                     smoke_cmd=[sys.executable, "-c", "raise SystemExit(3)"])
        steps.append({"step": "promote_rollback",
                      "ok": bad["status"] == "rolled_back"
                            and promoted_file.read_text(encoding="utf-8") == before_rollback
                            and not (task_dir2 / ".ready").exists(),
                      "status": bad["status"], "reason": bad["reason"],
                      "restored": bad["restored"],
                      "file_after": promoted_file.read_text(encoding="utf-8").strip()})
    finally:
        (staging.STAGING_ROOT, config_writer.PROJECT_ROOT, promote_module.PROJECT_ROOT,
         promote_module._graph, saved_config) = saved
        if saved_config is None:
            os.environ.pop("REWB_CONFIG", None)
        else:
            os.environ["REWB_CONFIG"] = saved_config
        shutil.rmtree(tmp, ignore_errors=True)
    ok = all(step["ok"] for step in steps)
    print(json.dumps({"selfcheck": "ok" if ok else "FAILED", "steps": steps},
                     ensure_ascii=False, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
