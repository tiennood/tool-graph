# Dynamic Android RE + API verification workflow (VMOSCloud ARM64 / Delta findings)

This runbook captures the end-to-end procedure validated in this workspace
and where it stops. It complements `docs/RE_AGENT_WORKFLOW_STANDARD.md`.

## A. Cloud phone bring-up (VMOSCloud)

1. Store AK/SK only in `~/.vmoscloud/config.json` (or env
   `VMOSCLOUD_ACCESS_KEY`/`VMOSCLOUD_SECRET_KEY`).
2. `python integrations/vmoscloud_cloudphone.py devices` — list account
   phones. Live verified: `padCode=APP64P6U8VNV2KN4`, Android 13, arm64-v8a.
3. `adb-info --pad <PAD>` — saves full ADB/SSH record to
   `~/.vmoscloud/<pad>.adb.json`, prints sanitized view (no password).
4. `tunnel --pad <PAD>` (paramiko loopback forward) then
   `python integrations/vmoscloud_cloudphone.py adb --pad <PAD> -- shell id`.
   Verified: uid=0, kernel 6.1.158 aarch64, Android 13.

## B. On-phone instrumentation

- eBPF (`ecapture`, `stackplz`) fails on VMOS kernel: `bpf()` map create EPERM
  even as root with all caps, `unprivileged_bpf_disabled=0`, seccomp=0.
  Do not waste time on eBPF there; use Frida or ARM64 host/KVM.
- Frida: host venv with `frida==16.7.19` (`api-re-glue/tools/frida16/venv`),
  push `frida-server-16.7.19-android-arm64` to `/data/local/tmp`, run on
  `0.0.0.0:27043`, `adb forward tcp:27043 tcp:27043`. Frida 17.31 Java bridge
  hangs on Roblox/ART; 16.7.19 works.
- Plaintext HTTPS: hook exported `libssl.so` `SSL_read`/`SSL_write`; capture
  raw blocks. HTTP/2 HPACK+gzip decode with Python `hpack`/`hyperframe`.
  Verified real requests: AppsFlyer settings/events (H1.1), Roblox locale /
  clientsettingscdn / ephemeralcounters (H2).
- Memory dump: `Process.getModuleByName('libzstd-jni-1.5.7-6.so')`,
  `enumerateRanges('r--'/'r-x'/'rw-')`, `readByteArray` → `.bin` + sha256.

## C. Packed libzstd-jni (Delta engine) analysis

- Decoy: 148 zstd JNI exports + `JNI_OnLoad`; real engine is Rust
  (`luau-lifter/src/...`, Dear ImGui 1.92.9, DobbyHook, OpenSSL/curl).
- Disk `.data@0x614000` entropy 8.000; runtime `rx` dump 11,771,904 B entropy
  6.975, hash stable across 2 dumps (`5f0aa8d9...`).
- `init_array` 750 constructors (relocated pointers in runtime dump) all in
  unpacked region; `.ady` custom AX section 172,032 B.
- Reconstructed ELF overwritten with runtime bytes: dlopen ok only after
  zeroing INIT/FINI sizes (`inert2`); raw reconstructed crashes because
  constructor re-runs unpack pass on already-unpacked code (RAM word at fault
  PC differs from file). Inert loads; copy runtime rw snapshot into
  `base+0x1205000` works.
- **Correction (later rounds): standalone init WORKS with the ORIGINAL packed
  `.so` inside a real Android app.** `inert2`/rw-snapshot/ctor-replay was a
  detour. In our minimal app `com.glue.deltaloader` (real ART JNIEnv) bundle
  the untouched on-disk `libzstd-jni-1.5.7-6.so` as `libzstd-orig.so` and
  `dlopen(RTLD_NOW|RTLD_LOCAL)`: its own constructors unpack it in place —
  `.init_array` 750/750 non-zero inside `[base+0x614000, base+0x1178000)`,
  `Zstd_magicNumber` = `0xfd2fb528`, `Zstd_isError(1)` = 0, `Zstd_errNoError`
  = 0, `Zstd_maxCompressionLevel` = 22, `Zstd_getErrorName(1)` =
  `"No error detected"`, `Zstd_compressBound(1024)` = 1091. No Roblox process
  or rw snapshot needed. A fresh rw dump from this app (299,008 B) differs
  from the Roblox-process dump in ~20,657 bytes (fresh heap/seed).
- FalsoJNI `&jni` / inert2 JNI_OnLoad experiments remain valid only as a
  negative result: fake JVM or stale rw snapshot (ctor0 seed at bss
  `0x1249618`, 750 ctors replayed → 747 OK, 3 SIGSEGV on stale heap pointers)
  is not the way; use the original packed library in a real app.
- Standalone rehost IS usable: `delta-exec` (arm64 PIE static binary, NDK
  clang++ + Luau 0.751 static libs, at `api-re-glue/tools/delta-exec`) embeds
  the Luau 0.751 VM/compiler and dlopens the original packed engine for the
  **luau-lifter** call `base+0xee1a98(bytecode, len, mode=1, flags=0)` →
  Rust `Str16{ptr,len}` lifted Lua source. Verified: arithmetic/loops lifted,
  `print(3)`, `loadstring`/`load` via embedded compiler, cooperative `task.*`
  scheduler (wait/spawn/defer/delay), `--sandbox`, `--max-steps`,
  `--timeout-ms` wall-clock, `--memory-mb` via custom `lua_Alloc`, Roblox-style
  globals (`getgenv`, `warn`, `tick`, `typeof`…). It is a standalone Luau
  runner, NOT an in-Roblox executor (no game/Luau state, no Delta UI).
- In the real app `com.roblox.client`, Delta's engine loader class
  `com.roblox.gloop.Loader` (`classes4.dex`; `ActivitySplash.onCreate` →
  `Loader.get().startLib(this)` → native `nativeStart(Activity, Loader)`) has
  **no registered JNI symbols** in either `libroblox.so` or `libzstd-jni`, so
  `getDownloadUrl()`/`nativeContext()` throw `UnsatisfiedLinkError`; static
  `nativeStart` returns 0 silently. `libtrampoline.so` (crashpad-style
  `main(argc,argv)` → `dlopen(argv[1])` → `dlsym("CrashpadHandlerMain")`) is
  never mapped; `libzstd` has no `CrashpadHandlerMain` export (dlsym → NULL).
  Engine global table in libzstd bss only becomes populated **after a fresh
  process has entered a game** (see §E).

## D. API verification (api-re-glue)

- Cookie login: normalize `.ROBLOSECURITY` to payload after `|_`; never call
  `/v2/logout` for CSRF probing (invalidates session).
- BOLA/IDOR: `glue diff` with 5 real accounts × 5 owner cases. Verified
  protected endpoints: economy currency/transactions (owner 200 / others
  403, 100 obs → 0 verdicts). Public endpoints (`/v1/users/{id}` etc.) are
  public-by-design; `/v1/users/authenticated` yields caller own identity
  (false-positive calibration).
- Signer RPC: `tools/runidbg-win/.../runidbg-cli.exe serve
  api-re-glue/signer/runidbg_signer.js -- listen ...`; dynamic signing of
  request bodies verified against HMAC expected value.

## E. Roblox/Delta end-to-end state (API-only, verified 2026-12-24/25)

- Full report: `docs/reports/DELTA_2_750_EXECUTOR_E2E_REPORT.md`; gate Luau
  disassembly notes: `docs/reports/DELTA_2_750_GATE_LUA_DISASM_NOTES.md`.
- Account allowlist: only the 6 user-supplied clone accounts may be used
  (SwiftSolar9g5y, HunterJelly201785, Plasma_Titanzhj, MightyCyber201387,
  JamesCircuit33455, IrisBlade71359); never any other account. 5 clones were
  `User is moderated` (403); `SwiftSolar9g5y` cookie was re-issued by solving
  Roblox proof-of-work (see `docs/ROBLOX_COOKIE_LOGIN.md`).
- Delta engine initializes in-game on this VMOS Android 13 phone: after a
  fresh launch + joining place 1818 (`GameLoaded`), libzstd bss holds the
  executor global table (getgenv, loadstring, hookfunction, request, …) and
  `base+0x123fe88` is an array of 64-bit pointers to heap ARM64
  `lua_CFunction` thunks (861 pointers). In login/home state the table is
  empty.
- Delta gate = Luau script in a 417,792 B live heap region (`Welcome Back`,
  `is_unlocked`, `GrantAccess`, `OpenDelta`, `autoexec`). `GrantAccess` →
  `LoadAutoRuns` → `dispatch(1)/(2)` is the only autoexec path; the validator
  accepts only a server-valid key string, boolean true, or keyless upvalue.
  Key redeem/poll is server-side (`platoboost`, `%s/public/redeem/%s`).
- Autoexec marker tests (writefile side-effect, dirs Autoexecute/autoexec/
  AutoExec, .lua/.luau/.LUA/.script.lua, rejoin/fresh join) all negative;
  libc `open/openat/opendir` hooks during rejoin saw zero Delta/autoexec
  opens. `is_unlocked` heap slots previously patched turned out to be Luau
  Proto constant slots (inert). Status: **partially complete, blocked at
  in-game script execution** — needs a valid key/keyless or in-VM call to
  GrantAccess/LoadAutoRuns/checkkey.
- Keysystem API workflow (verified API-only, see
  `docs/DELTA_GETKEY_API_WORKFLOW.md` + `api-re-glue/scripts/delta-getkey-api.py`):
  `POST {host}/public/start {service:6, identifier, screen_x, screen_y, dpi}`
  → platorelay ticket; `PUT /api/session/step` (browser Continue) → LootLabs
  locker URL; `GET /public/flag/6?name=keyless` = false; fake key
  `/public/expires` valid:false and `/public/redeem/6` → "key is invalid.".
  Key issuance is server-side after LootLabs tasks; no public API bypass.


## F. Tooling installed on this host for agentic maintenance (2026-12-25)

- `SWE-agent` v1.1.0 cloned at `SWE-agent/` (Windows Python 3.12 editable install works for imports only; SWE-ReX local runtime needs `pexpect.spawn`, unavailable on Windows). Working runtime: WSL Ubuntu 26.04 Python 3.14 (`~/.local` user install of SWE-agent; run as `wsl -u root`, `git config --global --add safe.directory` for both repo and target, `litellm.drop_params=True`, cost limits 0, `max_input_tokens` set).
- Local OpenAI-compatible gateway: `CLIProxyAPI_8.1.35_windows_amd64/cli-proxy-api.exe --config config.yaml` on `127.0.0.1:8317` (models `gpt-6.3-astra`, `gpt-6.1-sol`; empty `api-keys` = open local). WSL reaches it through a small Windows TCP forwarder `0.0.0.0:18317 -> 127.0.0.1:8317` via gateway IP `172.21.192.1:18317`.
- Smoke test: tiny repo with `calc.py` bug (`return a - b`) fixed by SWE-agent in 4 steps (`return a + b`, `add(2,3)=5`).
- `mini-swe-agent` 3.1.0 installed in Windows Python 3.12 (`import minisweagent` OK; CLI `mini` needs a real Windows console/TTY, fails in piped pwsh with `NoConsoleScreenBufferError`).
- WSL: `/mnt/c` is empty (drvfs not mounted), so repos must be copied/cloned inside `/home/tein` for SWE-agent; Docker Desktop is stopped (`docker version` cannot connect), so SWE-bench local eval / SWE-smith / CodeClash are not runnable until Docker starts. `codeclash` (`codeclash-ai/codeclash`, 221 stars) needs uv + Docker + Ubuntu 22.04; arenas BattleSnake, Bomberland, CoreWar, CybORG, Halite, HuskyBench, RoboCode, RobotRumble, SCML. `sb-cli` needs `sb-cli gen-api-key <email>` (email verification). SWE-bench repo overview: `swebench eval verified -p preds.json`, `swebench infer verified -m <model> -o preds`, `swebench images build`, `swebench report`.
- VMOSCloud tunnel refresh: `python integrations/vmoscloud_cloudphone.py adb-info --pad APP64P6U8VNV2KN4` rewrites `APP64P6U8VNV2KN4.adb.json` (new expireTime + local port); copy it over `~/.vmoscloud/adb-info.json` before starting a tunnel; `tunnel.py` hardcodes the port from that file. If binding the assigned port fails with `WinError 10013`, bind an alternate local port.
