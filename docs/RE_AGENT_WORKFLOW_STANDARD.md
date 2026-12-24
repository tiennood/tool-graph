# Industrial-grade agent workflow standard (RE / dynamic analysis)

This is the operating standard for multi-step reverse-engineering (RE) and
dynamic-analysis work driven by agents (tool-graph is the repository this
standard lives in). It was distilled from the Delta 2.750 / VMOSCloud ARM64
engagement: the work succeeded technically but drifted without this contract.

## 1. Cycle contract (every continuation turn)

1. **Re-orient from evidence, not memory** — read last `run-summary.json` /
   report; state where artifacts live and what is already proven.
2. **Claim one hypothesis** — write it as a falsifiable statement
   (`dlopen(foo) succeeds`, `attr X is read by function Y`), not as a vague
   activity.
3. **Run the smallest distinguishing test** — one tool/command that can fail.
4. **Record observation** — exact command, exit code, stdout/stderr excerpt,
   artifact path + sha256. Never "looks good".
5. **Update the report and run-summary** before touching the next hypothesis.
6. **Only then advance / clean up / commit.** No silent state.

## 2. Evidence and artifact hygiene

- Every claimed result has: **command + exit code + byte size or hash + path**.
- Binary dumps: compute SHA-256 twice from independent runs; record both.
- Screenshots/logs are evidence only if the file path is written down.
- Artifacts live under a single run directory (e.g.
  `api-re-glue/testdata/<target>/`), gitignored when binary/PII.
- Cookies, SSH keys, AK/SK, CSRF tokens never enter tracked files or chat
  output; stored in `~/.vmoscloud/**` outside repos and referenced by path.
- Destructive calls (`logout`, reset, delete) require explicit confirmation
  in the prompt; a CSRF probe must never invalidate a session.

## 3. Dynamic Android RE pipeline (VMOSCloud ARM64, no KVM needed)

```
APK ── tool-graph static (curated: apk-core / apk-arm64 / apk-jni / auto-deep)
  └── real ARM64 phone: VMOSCloud API -> SSH tunnel -> adb connect
        ├── eBPF tools (stackplz/ecapture): FAIL on VMOS kernel (bpf map EPERM) — know before trying
        ├── Frida 16.7.19 server (arm64) + python 16.7.19 venv on host (port 27043)
        │     ├── plaintext HTTPS: hook libssl.so SSL_read/SSL_write; H2 decode: hpack+hyperframe; gzip bodies
        │     └── module memory dump: enumerateRanges + readByteArray
        ├── JNI shim tests: FalsoJNI (C fake JVM) / fake_invoke — good for JNI_OnLoad smoke only
        └── real ART: minimal Android APK (aapt2+javac+d8+zipalign+apksigner), JNIEnv/JavaVM real
```

## 4. Packed/native library extraction checklist

1. Identify real engine inside decoy libraries: look for Rust build paths,
   `luau-lifter`, ImGui, DobbyHook, OpenSSL/curl strings while exports are
   pure wrapper names (`zstd-jni`, `backtrace`, etc.).
2. Dump runtime `r-x`/`rw`/`r--` ranges of the module via Frida; compare
   entropy against on-disk packed sections (`.data` 8.000 → runtime ~6.975).
3. Rebuild ELF: overwrite runtime segments at original file offsets; preserve
   headers/sections/dynsym.
4. Do **not** assume reconstructed ELF dlopens. Constructor re-unpack twice
   corrupts code: verify by reading the loaded word at fault PC versus file
   word. Build an inert ELF (zero `DT_INIT_ARRAYSZ`/`DT_FINI_ARRAYSZ`) to test
   basic loadability, then copy runtime `rw` snapshot into the mapped region.
5. JNI_OnLoad callability is not engine initialization. If custom ABI crashes
   with real ART JNIEnv/JavaVM, reverse the ABI from disassembly at the
   exported entry (what struct does `[x0]+0xNNN` read?) — do not throw random
   fake tables at it.
6. **Verified correction (later rounds): do not rebuild/replay the packed
   library at all.** The original on-disk `libzstd-jni-1.5.7-6.so` unpacks
   itself in its own 750 constructors when simply `dlopen`ed in any real
   Android app (real ART JNIEnv) — `.init_array` 750/750 non-zero, JNI
   exports callable (`Zstd_magicNumber` = `0xfd2fb528`). inert2 / rw-snapshot
   / init_array replay was a detour that failed on the bss seed at
   `0x1249618` and stale heap pointers.
7. Standalone rehost IS usable for the **luau-lifter** backend:
   `base+0xee1a98(bytecode, len, 1, 0)` returns `Str16{ptr,len}` lifted Lua
   source; `api-re-glue/tools/delta-exec` (Luau 0.751 static libs) runs
   scripts with loadstring, cooperative `task.*`, `--sandbox`, `--max-steps`,
   `--timeout-ms`, `--memory-mb`. It is still NOT an in-Roblox executor
   (no game state/Luau state/Delta UI).
8. In the packed app, Delta's `com.roblox.gloop.Loader` JNI methods
   (`getDownloadUrl`/`nativeContext`) are not registered in this build
   (`UnsatisfiedLinkError`); engine globals in libzstd bss appear only after
   a fresh process enters a game. Gate/key logic is server-authoritative
   (see `docs/reports/DELTA_2_750_EXECUTOR_E2E_REPORT.md`).

## 5. Tooling gates (tool-graph)

Before committing workflow/integration changes run:

```
python -m ruff check . --no-cache
python generate_arch_map.py --write
python benchmark_gate.py --skip-formal --skip-cost
python scripts/check_maintenance.py
python scripts/check_quality.py
python scripts/quality.py check-docs
python ci_runner.py --only vmoscloud --workers 1
```

## 6. Repo placement

- Workflow standards and runbooks → `docs/`.
- Provider adapters (API signing + ADB tunnel) → `integrations/`.
- Offline contract checks → `verify/verify_<name>.py`, registered in
  `ci_runner.CI_CHECKS`, print `PASS=True`.
- Dynamic glue (capture → signer → replay/fuzz/diff) → `api-re-glue` repo.
- `tool-graph` stays a static/cross-surface scanner; it never embeds live
  cookies, private dumps or vendor binaries.
