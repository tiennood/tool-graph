# Delta 2.750.2046 — full evidence text dump (sanitized)

This folder is a copy of every text artifact (<2 MB) from the working evidence directory
`api-re-glue/testdata/delta-2.750.2046/` (gitignored outside this repo): 219 files, ~1.15 MB.
Large binaries (`.so`, `.apk`, `.bin`, `.idsig`, `.pem`, harness executables) are included too — sizes and sha256 prefixes are listed in `MANIFEST_EXCLUDED_BINARIES.md` (file name kept for link stability; the manifest now records included binaries).

## What is inside

- Top-level docs: `END_TO_END.md`, `ACCOUNTS_AND_BOLA.md`, `run-summary.json`, tool-graph APK scan
  outputs (`apk-core.json`, `apk-arm64.json`, `apk-jni.json`), Frida captures (`frida-*.json`,
  `delta-capture.json`, `delta-h2-transactions.json`), helper scripts (`*.py`).
- `so/`: `SURVEY.md`, `DEEP_DIVE.md`, `manifest.json`, `analysis/*.json` (auto-deep ELF summaries).
- `so/delta-engine-dump/`: `EXTRACTION_REPORT.md` and `init-progress/` — 80 round notes
  (`GOAL_R*.md`, `API_*`, `E2E_LOGIN_JOIN_ROUND22.md`, `DELTA_AUTOEXEC_DISCOVERY.md`,
  `SESSION_20261224_25_COMPLETE_LOG.md`), gate disassembler outputs are binary (excluded), plus
  all small probe scripts saved during the session.

## Secret handling (samples only)

- The Roblox password for the allowlisted test account was replaced by the literal
  `<redacted-password-sample>` in `GOAL_R25_SWIFT_LOGIN_POW.md` (1 redaction).
- Cookies in these files were already placeholders such as `.ROBLOSECURITY=<new>` /
  `<payload>`; glue reports store `Set-Cookie: <redacted>`. Actual cookies live only in
  `~/.vmoscloud/roblox/accounts/<username>.json` outside every repo and are NOT copied here.
- Scan result: 0 real cookie/password/JWT/PAT/private-key patterns in this folder.

## Reading order

1. `../reports/DELTA_2_750_EXECUTOR_E2E_REPORT.md` (sanitized digest)
2. `../reports/DELTA_2_750_GATE_LUA_DISASM_NOTES.md`
3. `../reports/DELTA_2_750_STANDALONE_ENGINE_AND_ROUNDS_NOTES.md`
4. `../DELTA_GETKEY_API_WORKFLOW.md`
5. This folder for raw notes and captures.
