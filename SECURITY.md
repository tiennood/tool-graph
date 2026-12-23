# Security Policy

## Scope & Threat Model

`tool-graph` analyzes **untrusted, potentially malicious files** (executables, mobile packages, archives, documents, memory dumps, packet captures, and scripts). Every analyzer and bridge is designed under a strict untrusted-input threat model:

- **Static-first, zero OS execution**: Native parsers use read-only zero-copy `mmap` (`ACCESS_READ`) or bounded reads. CPU micro-emulation (`micro_emulator.py` via Unicorn) runs in an isolated in-memory address space with a hard 10,000-instruction cap and **zero host OS syscalls**.
- **Anti-bomb & resource caps**: Archive/stream/decompression/emulation/SMT analyzers enforce strict bounds (`<= 64 MiB` scan/extract caps, bounded xref/table/section counts, per-query Z3 SMT timeouts, and XML DTD `<!ENTITY` blocking against Billion Laughs).
- **Path-traversal containment**: Every selective extractor rejects absolute paths, drive prefixes, NUL bytes, symlinks, and `..` traversal components before writing to isolated cache directories.
- **Authenticated local daemons & sandboxing**: Both `warm_daemon.py` and `granian_server.py` bind **strictly to `127.0.0.1`** (refusing non-loopback addresses), enforce per-launch `secrets.token_hex(32)` Bearer tokens stored atomically with `0o600` permissions in `<state_dir>/daemon.json` (`secrets.compare_digest`), default live outbound network scans to off (`REWB_ALLOW_LIVE_NETWORK=0`), and support host-path containment via `REWB_ALLOWED_ROOT`.
- **Plugin & Domain Pack authority isolation**: Auto-generated plugins under `plugins/auto/` are strictly forbidden from claiming `authority="format"` and blocked from overwriting any repository Python module. Reviewed Domain Packs under `plugins/packs/<pack>/pack.toml` may claim `authority="format"` only for concrete domains (`in_domain not in {"", "any", "artifact"}`), load lazily under `_LAZY_IMPORT_LOCK`, and roll back atomically on any validation error.
- **No unsafe deserialization**: Disk-backed CAS (`content_cas.py`) uses LZ4/Zstd + `msgspec`/`orjson` with cryptographic checksum verification and allowlisted Pydantic models — **never `pickle`**. ML model scanning uses pure static `pickletools.genops()` with zero execution.
- **Deterministic canonical hashing & handle cleanup**: `evidence_bundle.canonical_json_bytes()` uses pure deterministic normalization (independent of optional C/Rust serializers and `PYTHONHASHSEED`) for RFC 6962 Merkle roots and Ed25519 signatures. All `mmap` views, file descriptors, `olefile` handles, and `pymupdf` documents are closed in `finally:` blocks.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `8.0.x` (`main`) | Yes |
| `< 8.0` | No |

## Reporting a Vulnerability

If you discover a security vulnerability (such as a parser crash/DoS, zip-slip bypass, sandbox escape, XSS in HTML reports, or daemon authentication flaw):

1. **Do not** open a public GitHub issue with exploit details.
2. Use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the Security tab) with:
   - Affected module and function name
   - Minimal reproduction steps or redacted sample metadata
   - Impact assessment
3. We aim to acknowledge reports within 48 hours and release a verified fix with a regression check in `verify_*.py`.
