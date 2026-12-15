"""staging.py -- the only place a promotion may read a plugin from.

Deliberately imports nothing from the graph stack: a staging task has to be
readable while the rest of the tree is being rewritten, which is exactly the
moment `config.py` / `typed_graph.py` are least safe to import.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STAGING_ROOT = PROJECT_ROOT / "staging"
MANIFEST_NAME = "manifest.json"


def ensure_staging_root() -> Path:
    """Create STAGING_ROOT on demand and return it."""
    STAGING_ROOT.mkdir(parents=True, exist_ok=True)
    return STAGING_ROOT


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def write_atomic(path: Path, text: str) -> Path:
    """Write `text` through a sibling .tmp file and os.replace it into place.

    A concurrent reader sees either the old file or the new one, never a
    half-written file. Parent directories are created.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, target)
    return target


def assert_inside_staging(path: Path) -> Path:
    """Resolve `path` and refuse anything outside STAGING_ROOT.

    Every write a promotion performs on its own task is gated through here, so
    `task_id = "../config"` is a PermissionError rather than a core edit.
    """
    root = STAGING_ROOT.resolve()
    resolved = Path(path).resolve()
    if resolved != root and root not in resolved.parents:
        raise PermissionError(f"path is outside the staging root {root}: {resolved}")
    return resolved


def _kind(path: str) -> str:
    suffix = Path(path).suffix.lstrip(".")
    return {"py": "python"}.get(suffix, suffix or "file")


@dataclass
class StagingTask:
    """One staged plugin plus the evidence that made it worth promoting.

    `files` are paths relative to the task directory; `extra` keeps manifest
    keys this class does not model (e.g. `config_patch`) alive across a
    from_manifest -> to_manifest round trip.
    """

    task_id: str
    blindspot: str = ""
    files: list[str] = field(default_factory=list)
    acceptance: dict = field(default_factory=lambda: {"cases": [], "min_score": 0.0})
    created_at: str = field(default_factory=_now)
    expected_ports: list[dict] = field(default_factory=list)
    notes: str = ""
    kinds: dict[str, str] = field(default_factory=dict)
    extra: dict = field(default_factory=dict)
    source: str = ""

    @classmethod
    def from_manifest(cls, path: Path) -> StagingTask:
        """Read a task manifest. Paths in `files` are relative to its directory."""
        manifest_path = Path(path)
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"manifest is not an object: {manifest_path}")
        task_id = str(data.get("task_id") or manifest_path.parent.name)
        files: list[str] = []
        kinds: dict[str, str] = {}
        for item in data.get("files") or []:
            if isinstance(item, str):
                name = item
            else:
                name = str((item or {}).get("path") or "")
                if (item or {}).get("kind"):
                    kinds[name] = str(item["kind"])
            if name:
                files.append(name)
        known = {"task_id", "blindspot", "created_at", "files", "expected_ports",
                 "acceptance", "notes"}
        return cls(
            task_id=task_id,
            blindspot=str(data.get("blindspot") or ""),
            files=files,
            acceptance=dict(data.get("acceptance") or {"cases": [], "min_score": 0.0}),
            created_at=str(data.get("created_at") or _now()),
            expected_ports=list(data.get("expected_ports") or []),
            notes=str(data.get("notes") or ""),
            kinds=kinds,
            extra={key: value for key, value in data.items() if key not in known},
            source=str(manifest_path),
        )

    def to_manifest(self) -> dict:
        """Render the manifest dict the schema documents, extra keys preserved."""
        manifest = {
            "task_id": self.task_id,
            "blindspot": self.blindspot,
            "created_at": self.created_at,
            "files": [{"path": name, "kind": self.kinds.get(name) or _kind(name)}
                      for name in self.files],
            "expected_ports": list(self.expected_ports),
            "acceptance": dict(self.acceptance),
            "notes": self.notes,
        }
        for key, value in self.extra.items():
            manifest.setdefault(key, value)
        return manifest
