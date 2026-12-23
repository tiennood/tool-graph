"""Temporary, byte-reproducible maintenance inputs, never real sample substitutes."""
import argparse
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from zipfile import ZipFile, ZipInfo

TEXT = b"maintenance input 1\n"
FILES = {
    "input.txt": TEXT,
    "pyproject.toml": b'[project]\nname = "offline-fixture"\nversion = "0.0.0"\n',
    "integrations/fixture.conf": b"enabled = false\n",
    "verify_fixture.py": b"# Placeholder for the mocked suite subprocess.\n",
}


@contextmanager
def fixture_tree() -> Iterator[Path]:
    """Yield a fresh private tree; callers may mutate it until context exit."""
    with tempfile.TemporaryDirectory(prefix="tg-fixtures-") as tmp:
        root = Path(tmp)
        for name, data in FILES.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        with ZipFile(root / "input.zip", "x") as archive:
            member = ZipInfo("input.txt", (2000, 1, 1, 0, 0, 0))
            member.create_system = 3  # Avoid host-dependent ZIP headers on Windows.
            member.external_attr = 0o100644 << 16
            archive.writestr(member, TEXT)
        yield root


def self_check() -> None:
    with fixture_tree() as left, fixture_tree() as right:
        for root in (left, right):
            contents = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
            if contents != {**FILES, "input.zip": (left / "input.zip").read_bytes()}:
                raise SystemExit("Unexpected or non-reproducible fixture contents")
        with ZipFile(left / "input.zip") as archive:
            if archive.namelist() != ["input.txt"] or archive.read("input.txt") != TEXT:
                raise SystemExit("Unexpected ZIP contents")
        (left / "input.txt").write_bytes(b"changed")
        if (right / "input.txt").read_bytes() != TEXT:
            raise SystemExit("Fixture trees overlap")
    if left.exists() or right.exists():
        raise SystemExit("Fixture tree not cleaned up")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-check", action="store_true", required=True, help="Check reproducibility and isolation")
    parser.parse_args()
    self_check()
    print("PASS=True")
