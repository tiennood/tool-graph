"""mime_spine.py -- derive the domain axis from real standards, not a hand-written spine.

Sources, in order of authority:
  * freedesktop.org shared-mime-info  -> sub-class-of hierarchy + offset-0 magic
  * tool-dataset/signatures.json      -> domain vocabulary the tools already speak
  * Google Magika                     -> content-first detector behind PreGuard

Nothing here is authored by hand. Every number printed is measured.

    python mime_spine.py            report only
    python mime_spine.py --write    also emit id_map.json
"""
import json
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

from typed_graph import TOP_DOMAIN, DomainLattice, PreGuard

DATA = Path(__file__).resolve().parent / "data"
REPO = Path(__file__).resolve().parent.parent
SIG = REPO / "tool-dataset" / "signatures.json"
XDG = DATA / "freedesktop.org.xml"
INPUT_TYPES = REPO / "tool-dataset"


# --------------------------------------------------------------------------- #
# freedesktop shared-mime-info
# --------------------------------------------------------------------------- #


def _tag(elem) -> str:
    return elem.tag.rsplit("}", 1)[-1]


def _literal(match: dict) -> bytes | None:
    """Offset-0 fixed literal as bytes, or None when the rule is not a prefix.

    ponytail: nested/range/masked rules are skipped -- only exact prefixes are
    useful to a file-head guard, and guessing the rest would be unsound.
    """
    value = match.get("value", "")
    if not value or "~" in value or "-" in value.lstrip("0x"):
        return None
    kind = match.get("type", "string")
    try:
        if kind == "string":
            return value.encode("latin-1")
        if kind in ("little16", "big16"):
            return int(value, 0).to_bytes(2, "little" if kind == "little16" else "big")
        if kind in ("little32", "big32"):
            return int(value, 0).to_bytes(4, "little" if kind == "little32" else "big")
    except (ValueError, OverflowError):
        return None
    return None


def parse_freedesktop(path: Path = XDG) -> dict:
    root = ET.parse(path).getroot()
    parents: dict[str, str] = {}
    alias: dict[str, str] = {}
    globs: dict[str, set[str]] = defaultdict(set)
    magic: dict[str, set[bytes]] = defaultdict(set)
    total = 0

    for mime in root:
        if _tag(mime) != "mime-type":
            continue
        name = mime.get("type")
        if not name:
            continue
        total += 1
        for child in mime:
            kind = _tag(child)
            if kind == "sub-class-of" and child.get("type"):
                parents[name] = child.get("type")
            elif kind == "alias" and child.get("type"):
                alias[child.get("type")] = name
            elif kind == "glob":
                pat = child.get("pattern") or ""
                if pat.startswith("*.") and "*" not in pat[2:]:
                    globs[pat[2:].lower()].add(name)
            elif kind == "magic":
                for match in child:
                    if _tag(match) != "match" or match.get("offset") not in (None, "0"):
                        continue
                    blob = _literal(match.attrib)
                    if blob:
                        magic[name].add(blob)

    return {
        "total": total,
        "parents": parents,
        "alias": alias,
        "globs": globs,
        "magic": magic,
    }


def merge(signatures: DomainLattice, fd: dict) -> tuple[DomainLattice, dict]:
    """freedesktop wins on hierarchy; signatures.json keeps its extra vocabulary."""
    parent = dict(signatures.parent)
    parent.update(fd["parents"])  # standard beats Tika on ancestry
    exts = {m: tuple(sorted(e)) for m, e in fd["globs"].items() if e}
    magic = {m: tuple(sorted(p)) for m, p in fd["magic"].items() if p}
    for mime, pats in signatures.magic.items():
        magic.setdefault(mime, pats)
    for mime, suffixes in signatures.exts.items():
        exts.setdefault(mime, suffixes)
    merged = DomainLattice(parent, exts, magic)
    stats = {
        "fd_types": fd["total"],
        "fd_edges": len(fd["parents"]),
        "fd_aliases": len(fd["alias"]),
        "fd_magic_types": len(fd["magic"]),
    }
    return merged, stats


class DomainTree:
    """DomainLattice plus alias resolution and depth reporting."""

    def __init__(self, lattice: DomainLattice, alias: dict[str, str]) -> None:
        self.lattice = lattice
        self.alias = alias

    def canon(self, mime: str) -> str:
        return self.alias.get(mime, mime)

    def is_subtype(self, a: str, b: str) -> bool:
        if a == b:
            return True
        if b == TOP_DOMAIN:
            return True
        return self.lattice.is_subtype(self.canon(a), b)

    def depth(self, mime: str) -> int:
        seen, cur, n = set(), self.canon(mime), 0
        while cur in self.lattice.parent and cur not in seen:
            seen.add(cur)
            cur = self.lattice.parent[cur]
            n += 1
        return n

    def guard(self, dom: str) -> PreGuard:
        return self.lattice.guard(dom)


# --------------------------------------------------------------------------- #
# Magika-backed content-first guard
# --------------------------------------------------------------------------- #


class MagikaGuard:
    """Detect real content, then place it on the domain axis.

    Magika answers "what is this", the tree answers "is that acceptable here".
    Neither can be skipped: labels alone have no hierarchy, hierarchy alone has
    no detector for types whose magic rule is missing.

    Returns a TRI-STATE verdict. A learned detector that is unsure must not be
    read as a rejection -- on synthetic, truncated or tiny samples Magika emits
    `unknown` at low score, and rejecting there is a false negative.
    """

    def __init__(self, tree: DomainTree) -> None:
        from magika import Magika

        self._magika = Magika()
        self.tree = tree

    def identify(self, path: str | Path) -> tuple[str, str, float]:
        result = self._magika.identify_path(str(path))
        out = result.output
        return out.label, self.tree.canon(out.mime_type), float(result.score)

    def check(self, path: str | Path, required: str, min_score: float = 0.5) -> tuple[str, str]:
        """min_score 0.5 = the Bayes boundary for a posterior under equal losses.

        Not a tuned cut: to move it you need a cost model for a wrong accept vs
        a wrong reject, and there is none -- so the symmetric boundary stands.
        """
        label, mime, score = self.identify(path)
        detail = f"{label}->{mime} (score {score:.2f})"
        if label == "unknown" or score < min_score:
            return "inconclusive", detail
        return ("accept" if self.tree.is_subtype(mime, required) else "reject"), detail


class CascadeGuard:
    """Detector first, magic rules second, extension last and advisory only."""

    def __init__(self, tree: DomainTree) -> None:
        self.tree = tree
        self.magika = MagikaGuard(tree) if _magika_available() else None

    def check(self, path: str | Path, required: str, min_score: float = 0.5) -> tuple[str, str]:
        if self.magika is not None:
            verdict, how = self.magika.check(path, required, min_score)
            if verdict != "inconclusive":
                return verdict, f"detector {how}"
            prior = how
        else:
            prior = "no detector"
        guard = self.tree.guard(required)
        if guard.magic:
            if guard.magic_hit(path):  # content only -- never let an extension pass
                return "accept", f"magic:{required} (fallback after {prior})"
            return "reject", f"no magic match for {required} (fallback after {prior})"
        return "inconclusive", f"no magic rule for {required} (after {prior})"


# --------------------------------------------------------------------------- #
# mapping the 77 input_types.py ids onto MIME
# --------------------------------------------------------------------------- #


def map_input_types(globs: dict[str, set[str]]) -> dict[str, list[str]]:
    sys.path.insert(0, str(INPUT_TYPES))
    try:
        import input_types  # noqa: PLC0415  (only imported when the map is built)
    finally:
        sys.path.pop(0)
    out: dict[str, list[str]] = {}
    for entry in getattr(input_types, "RAW", []):
        mimes: set[str] = set()
        for suffix in entry.get("exts") or ():
            mimes |= globs.get(str(suffix).lower().lstrip("."), set())
        out[entry["id"]] = sorted(mimes)
    return out


# --------------------------------------------------------------------------- #
# report
# --------------------------------------------------------------------------- #


def _hist(lat: DomainLattice, universe: set[str]) -> Counter:
    def depth(mime: str) -> int:
        seen, cur, n = set(), mime, 0
        while cur in lat.parent and cur not in seen:
            seen.add(cur)
            cur = lat.parent[cur]
            n += 1
        return n

    return Counter(depth(m) for m in universe)


def main(write: bool) -> None:
    from typed_graph import load_domain_lattice

    sig = load_domain_lattice(SIG)
    sig_mimes = set(sig.parent) | set(sig.exts) | set(sig.magic)
    before = _hist(sig, sig_mimes)
    fd = parse_freedesktop()
    merged, stats = merge(sig, fd)
    tree = DomainTree(merged, fd["alias"])
    after = _hist(merged, sig_mimes)

    resolved = [m for m in sig_mimes if m in fd["parents"] or m in fd["alias"]]
    orphan = sorted(sig_mimes - set(resolved))

    print(f"freedesktop  types={stats['fd_types']} sub-class-of={stats['fd_edges']} "
          f"aliases={stats['fd_aliases']} magic-types={stats['fd_magic_types']}")
    print(f"signatures   mimes={len(sig_mimes)} parents={len(sig.parent)}")
    print(f"resolved     {len(resolved)}/{len(sig_mimes)} signatures mimes now have ancestry")
    print(f"depth before {dict(sorted(before.items()))}")
    print(f"depth after  {dict(sorted(after.items()))}")

    # the payoff: Magika's own label lands inside the tree the tools speak
    for probe_mime in ("application/x-dosexec", "application/x-executable", "application/zip"):
        print(f"  {probe_mime:32s} depth={tree.depth(probe_mime)} chain={_chain(tree, probe_mime)}")

    id_map = map_input_types(fd["globs"])
    one = sum(1 for v in id_map.values() if len(v) == 1)
    multi = sum(1 for v in id_map.values() if len(v) > 1)
    none = sum(1 for v in id_map.values() if not v)
    print(f"input_types  {len(id_map)} ids -> unique {one}, ambiguous {multi}, unmapped {none}")
    for iid, mimes in list(id_map.items())[:6]:
        print(f"  {iid:10s} {mimes}")

    exact = sum(1 for m in sig_mimes if m in fd["parents"])
    via_alias = sum(1 for m in sig_mimes if m not in fd["parents"] and m in fd["alias"])
    fd_by_ext: dict[str, set[str]] = defaultdict(set)
    for ext, mimes in fd["globs"].items():
        for mime in mimes:
            fd_by_ext[ext].add(mime)
    bridgeable = [
        m for m in orphan
        if any(fd_by_ext.get(e) for e in (sig.exts.get(m) or ()))
    ]
    print(f"bridge       exact={exact} alias={via_alias} "
          f"orphans-with-ext-match={len(bridgeable)}/{len(orphan)}")

    if "magika" in sys.modules or _magika_available():
        _demo_guard(tree)

    if orphan:
        print(f"orphans      {len(orphan)} (not in freedesktop): {orphan[:6]}")
    if write:
        out = DATA / "id_map.json"
        out.write_text(json.dumps(id_map, indent=2), encoding="utf-8")
        print(f"wrote {out}")


def _magika_available() -> bool:
    try:
        import magika  # noqa: F401, PLC0415
    except ImportError:
        return False
    return True


def _demo_guard(tree: DomainTree) -> None:
    """Content-first really beats extension: a PE renamed .txt still passes,
    a text file renamed .exe does not."""
    import tempfile

    guard = CascadeGuard(tree)
    with tempfile.TemporaryDirectory() as tmp:
        fake_pe = Path(tmp) / "renamed.txt"
        fake_pe.write_bytes(b"MZ" + b"\x90" * 512 + b"PE\x00\x00")
        fake_text = Path(tmp) / "renamed.exe"
        fake_text.write_bytes(b"just some notes about the weather\n" * 20)

        # realistic sample: this file is a real, sizeable Python source
        real = Path(__file__).resolve()
        for label, target, need in (
            ("real-py    ", real, "text/x-python"),
            ("synthetic-PE", fake_pe, "application/x-msdownload"),
            ("text-as-.exe", fake_text, "application/x-msdownload"),
        ):
            verdict, how = guard.check(target, need)
            print(f"guard        {label:14s} need={need:26s} {verdict:12s} [{how}]")


def _chain(tree: DomainTree, mime: str) -> str:
    parts, cur, seen = [], tree.canon(mime), set()
    while cur and cur not in seen:
        parts.append(cur.split("/")[-1])
        seen.add(cur)
        cur = tree.lattice.parent.get(cur)
    return " <= ".join(parts)


if __name__ == "__main__":
    main("--write" in sys.argv)
