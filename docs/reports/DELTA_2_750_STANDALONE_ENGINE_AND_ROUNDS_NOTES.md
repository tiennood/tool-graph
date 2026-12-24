# Delta 2.750.2046 core + standalone engine — technical deep notes

Companion to [DELTA_2_750_EXECUTOR_E2E_REPORT.md](DELTA_2_750_EXECUTOR_E2E_REPORT.md) and [DELTA_2_750_GATE_LUA_DISASM_NOTES.md](DELTA_2_750_GATE_LUA_DISASM_NOTES.md). Covers the standalone-engine work (earlier rounds) and the full session round log digest.

## 1. Packed engine `libzstd-jni-1.5.7-6.so` (gloop)

- On-disk 19,128,424 B; mapped 19,193,856 B. Decoy exports: 148 zstd JNI functions + `JNI_OnLoad`; `.data@0x614000` entropy 8.000 (packed), `.rodata@0xd0000` 6.35 MB, `.text` only ~0x4718 (unpacker stub). Runtime `rx` dump 11,771,904 B entropy 6.975, stable hash `5f0aa8d9…`.
- `init_array` 750 constructors (relocations in `.rela.dyn`; runtime targets in unpacked region). `ctor0 @0x114e058` uses `.bss` seed at `0x1249618` (`adrp x26,#0x1249000; ldr x10,[x26,#0x618]`) and unpacks `.data` in place.
- Rust engine internals (strings in rodata): `luau-lifter/src/...`, Dear ImGui 1.92.9, DobbyHook, OpenSSL/curl 8.21, `gloop-deps-build/...`; `getgenv`/`loadstring`/`hookfunction`/`DeltaSignal` global table is written into bss at runtime only after the app enters a game (`base+0x123f000..0x1249900`, 861 pointer entries at `base+0x123fe88` → RWX heap ARM64 `lua_CFunction` thunks).
- `libtrampoline.so` (5,104 B): crashpad-style `main(argc,argv)` → `dlopen(argv[1],RTLD_NOW)` → `dlsym("CrashpadHandlerMain")` → tail call; never mapped in the Roblox process; `libzstd` has no `CrashpadHandlerMain` export (dlsym NULL).
- `com.roblox.gloop.Loader` (classes4.dex): `ActivitySplash.onCreate` → `Loader.get().startLib(this)` → native `nativeStart(Activity, Loader)`; native methods `getDownloadUrl/nativeContext/nativeResize` are NOT registered (`UnsatisfiedLinkError: No implementation found`) in this build; static `nativeStart` returns 0 silently.

## 2. Standalone init via original packed library in own Android app (verified)

- Own minimal app `com.glue.deltaloader` (real ART JNIEnv) bundles untouched on-disk lib as `libzstd-orig.so`; `dlopen(RTLD_NOW|RTLD_LOCAL)` → its own constructors unpack: `.init_array` 750/750 non-zero in `[base+0x614000, base+0x1178000)`, JNI callable: `Zstd_magicNumber` = `0xfd2fb528` (4247762216), `Zstd_isError(1)` = 0, `Zstd_errNoError` = 0, `Zstd_maxCompressionLevel` = 22, `Zstd_getErrorName(1)` = `"No error detected"`, `Zstd_compressBound(1024)` = 1091, `Zstd_compressByteArray` not in dynsym.
- inert2 path (negative result, kept for reference): reconstructed ELF with runtime bytes loads only after zeroing INIT/FINI sizes (`inert2`); raw reconstructed crashes because ctor re-runs unpack on already-unpacked code. Replay of 750 init_array entries after restoring a rw snapshot with pointer rebasing (506 qwords) and bss seed: 747/750 OK; 3 fault (`index 721 @0xbe66f0`, `725 @0xc1bd6c`, `732 @0xc38b18`, SIGSEGV fault=0x53530072657573 bytes "suer\0SS") on stale heap pointers captured in the snapshot. `FalsoJNI &jni` executes `JNI_OnLoad @base+0x11759fc` to `ret 0xffffffc0`; ctor0 then aborts on invalid DirectBuffer handle 0xf; real ART JNIEnv/JavaVM via minimal APK SIGSEGV/SIGABRT in `ReleasePrimitiveArrayCritical`. Conclusion: do not replay; dlopen the original packed lib.
- Candidate luau-lifter: `lib.rs` Locations 0x11f4250… ← code 0xee0678/0xee0ca8/0xee3bac/0xee3c0c (panic paths of fn `0xee1a98`); `lifter.rs` 0x11f7148 ← 0xf898b4; `0xf9e830` region 0xf9e830..0xfa1318. Calling `0xee1a98(buf,8,0,0)` with wrong ABI → SIGSEGV; later solved: signature `(bytecode, len, mode=1, flags=0)` → returns `Str16{ptr,len}` lifted Lua source (mode 1 = pretty Lua). Burning `0xee1a98` on 297-byte compiled bytecode yields e.g. `local v1 = 0 + 1 + ... + 10; print("sum", v1)...`.

## 3. `delta-exec` standalone Luau runner (api-re-glue/tools/delta-exec)

- arm64 Android static PIE binary ~12.1 MB, NDK clang++ + Luau 0.751 static libs (libLuau.VM/.Compiler/.Ast/.Bytecode/.Common.a), `-static-libstdc++ -ldl`. Source `api-re-glue/tools/delta-exec/deltaexec_main.cpp` (copies in `init-progress/deltaexec_main_v16..v22.cpp`). Uses original packed engine for the lifter only (`/data/local/tmp/libzstd-orig.so`, self-unpack on dlopen, base via `dl_iterate_phdr`).
- Verified features (versions v16–v22):
  - file/stdin/`--eval` execution; `--lift-only`, `--show-lifted`; runtime error rc 7, syntax error rc 6 (`luau_load failed: executor:1: Expected identifier…`), missing file rc 2.
  - `--max-steps N` (default 20,000,000) via `lua_callbacks(L)->interrupt` → rc 7 `instruction limit exceeded (N)`; `--sandbox` nils io/os/package/debug/dofile/loadfile/require + `luaL_sandbox`.
  - `--timeout-ms` wall-clock checked every 256 safepoints before step budget → rc 7 `wall-clock timeout exceeded (N ms)`; `--name CHUNK` chunkname; `--help`.
  - `loadstring`/`load` via embedded `luau_compile` (O1/debug1) + `luau_load` → function; errors nil+msg; `--sandbox` keeps loadstring.
  - cooperative coroutine scheduler `task.wait/spawn/defer/delay/cancel/synchronize/desynchronize`, globals `wait/spawn/delay/warn/tick/time/typeof/getgenv/getrenv/cloneref/unpack`; `delay` real wake times; child error propagates rc 7.
  - `--memory-mb N` via custom `lua_Alloc` (lua_newstate): 16 MB ok (peak 371 KB), 1 MB string loop → rc 7 `not enough memory` peak 763 KB, 2 MB 5MB string → rc 7 peak 347 KB; prints peak/limit KB.
  - Lua VM stdlib present: string.split, table.find/create, buffer, utf8, vector, debug, bit32, coroutine, os; io nil. Host helper `api-re-glue/scripts/delta-exec-run.py` (base64 push, flags, exit code).
- Ceiling: standalone runner only — no Roblox game/Luau state, no Delta UI/autoexec; NOT an in-Roblox executor.

## 4. Roblox client (libroblox.so) VM anchors (earlier goal rounds)

- Stripped libroblox: 1,205 dynsyms, 599 JNI exports, no `lua_*`. Anchors: typeerror helper `0x23f6090`; VM handler table `0x6579d88` (0x800 B); handlers `0x31c18cc`/`0x31c7328` (dispatch `ldrb w8,[x28]; ldr x8,[x25,x8,lsl#3]; br x8`, x25=table base); interpreter `0x31c14c0`; `luaD_call` equivalent `0x31c0ae8(L, func StkId, nresults, flags)` confirmed by args and hits, BL callers `0x23748a4`, `0x23efcdc`, `0x31c1360`; VM context init `0x2270404/0x227051c`.
- Byte reader `0x31bd27c` (`sub sp,#0x170`) called from `0x31bc7ec` (in `0x31bc788`) and `0x31bcdb0` (in `0x31bcd08`); contains xrefs to `bytecode type version mismatch` 0x40b883 & `bytecode corrupted` 0x2c1371; **hooking `0x31bd27c` caused SIGTRAP in RBX_Worker_B → crash; never hook loader internals; hook only `0x31c7328`**.
- Live `lua_State` layout (Roblox fork): `top@0x28`, `base@0x20`, `ci@0x30`, `global@0x18`; TValue 16 B, `tt@+12` (number=3, string=5, table=6, closure=7, boolean=1). `luaD_call` verified hot in-game (233+ hits/3 s; 643 calls/5 s with 6 unique Lua closures).
- Missing: public `luau_load`/`lua_pushcclosure`/`lua_pushlstring` slab addresses; fingerprints from NDK clang18 Luau 0.751 (lua_pcall #0x1f40, lua_pushcclosurek #0x1f3f0/stack limit 0x1f3f0) zero matches in Roblox clang19 fork → cannot create closure in libroblox VM directly. Manual TValue forging covers numbers only.

## 5. Full session round log (compact index; details in init-progress files)

- Pre-goal 15–24: static anchors, API-only login/cookie injection rounds 18–21 (reboot recovery; native cookie persists across reboot), E2E login+join round 22 (old MuMu `endfu` account — later forbidden), in-game VM rounds 23–24, goal rounds 1–12 earlier anchors (luaD_call, crash recovery, fingerprints), standalone init / delta-exec rounds 6–13 (v9–v22), discovery of `/sdcard/Delta/Autoexecute` + `.deltaconfig.json` (AutoExecute true).
- Round 25 (resume): allowlist rule; solved Roblox proof-of-work login for `SwiftSolar9g5y`; injected cookie; DID_LOG_IN; place 920587237 captcha-gated, place 1818 joined. Rounds 25b/25c/26: gloop.Loader JNI missing (UnsatisfiedLinkError), jadx confirms `ActivitySplash.onCreate → Loader.get().startLib(this) → nativeStart`; libtrampoline never mapped.
- R27: 3.5 GB heap scan no gate strings (only Roblox SDUI GrantAccess); R28: after fresh launch + join, libzstd bss executor globals populated; gate Luau heap region 417,792 B dumped (`gate_region_18174.bin`) + disassembled (`gate18174_disasm.txt`, v14/types v3); R28c–R31: tried setting `is_unlocked` TValue → no autoexec; R30: VM/luaD_call probes, `dispatch` TString; R31: 32-byte node layout.
- R32–R34: pid killed by heavy JS heap scan → relaunched pid 5976; dispatch table candidates inconclusive; case-sensitivity tests (autoexec/Autoexecute/AutoExec, 00_marker.lua); file-writing marker side-effect (`DELTA_PROOF_20261225.txt`, `proofdir`) negative.
- R35–R44: LoadAutoRuns body `dispatch(1)/dispatch(2)`; heap churn/realloc on rejoin; engine bss table 861 pointer thunks (ARM64 code); `AutoExecute` true boolean nodes found; libc fs hooks during rejoin: 0 Delta/autoexec opens while locked; keyless TString refs string/nil only; 26 main-chunk SETGLOBALs listed; no key/token files written by Delta.
- R45–R46: key flow server-authoritative (RedeemKey POST `{identifier,key,gethwid}` to `%s/public/redeem/%s`, _GetDataForKey polls up to 200, IsKeyless only via Fn 356); correction: earlier `is_unlocked` patched slots were Luau Proto constant slots (inert); `dispatch` is callable engine object; `dispatch(37)` returns table with GrantAccess/is_unlocked. Goal marked blocked.
- R47–R49 (full API freedom): hooked engine CFunction thunks — hot indices 25/30/21 (~10–14k/5 s), all thunks high-frequency (no 1/s gate thunk), x0 are bionic-tagged allocator pointers (`0xb4000074…`, not Roblox lua_State layout). Located gate global `checkkey` closure: TString checkkey data `0x735b5a97a8`/base `0x735b5a9790`; ref `0x733cae01b0` key tt=5 value tt=7 → closure `0x734d8dd600` (header `00 07 02 00 02 00 00 00`, +8 Proto `0x735af1f1e0`). `GrantAccess` only string constants inside Proto constant arrays (TStrings base `0x733debd470`, `0x734e366370`), no closure TValue; 62 pointers to page `0x733cae0000` are mimalloc metadata; `0x735b939250` not Luau code. Autoexec marker still NOT executed.

## 6. Current blocked state (as of 2026-12-25 ~01:30)

- Phone: Delta pid 5976 logged in `SwiftSolar9g5y`, in-game place 1818; frida-server167 killed; adb/tunnel OK.
- Marker files on device (writefile side-effect variant, 279 B) in `/sdcard/Delta/Autoexecute/{marker.lua,00_marker.lua,zz_marker.luau,zz_marker.LUA,zz_marker.script.lua}` and `/sdcard/Delta/autoexec/{marker.lua,00_marker.lua,zz_marker.luau}`. None executed; `Workspace` empty; no crash files new.
- Unblock: (1) valid Delta key/keyless from server, (2) invoke `GrantAccess`/`LoadAutoRuns`/`validator(true)`/`dispatch(1)/(2)` inside gate's engine Luau VM (need engine lua_State or working call path; checkkey closure/Proto known), (3) patch checkkey Proto bytecode in live state, (4) different build/environment where gate is unlocked/keyless.

## 7. Evidence index (gitignored, outside repo)

`api-re-glue/testdata/delta-2.750.2046/so/delta-engine-dump/init-progress/`:
- `SESSION_20261224_25_COMPLETE_LOG.md` (full chronological log), `ROUND_SCRIPTS_20261224_25.zip` (452 probe scripts + Roblox Challenge.js/ReactLogin.js + marker variants)
- `GOAL_R25…R49` notes (40 files), `GOAL_R2…R12b`, `INGAME_VM_ROUND23/24`, `API_COOKIE_INJECT_ROUND19`, `API_LOGIN_ROUND18`, `API_ROUND21_REBOOT_AND_COOKIE`, `API_STATUS_ROUND20`, `E2E_LOGIN_JOIN_ROUND22`, `ACCOUNT_ALLOWLIST_RULE`, `WORK_RULES_API_ONLY`, `DELTA_AUTOEXEC_DISCOVERY`
- standalone engine evidence: `STANDALONE_INIT_SUCCESS.md`, `CTOR_REPLAY_REPORT.md`, `JNI_FUNCTIONAL_TEST_v11.md`, `EXECUTOR_PROTOTYPE_v15.md`, `DELTA_EXEC_CLI.md`, `DELTA_EXEC_HARDENING_v17.md`, `ROBLOX_GLOBALS_v18.md`, `WALLCLOCK_TIMEOUT_v19.md`, `SCHEDULER_v20.md`, `LOADSTRING_v21.md`, `MEMORY_LIMIT_v22.md`, `HOST_HELPER_AND_STDLIB.md`, `LUAU_LIFTER_CALLABLE.md`, `VM_HOOK_ROUND15.md`, `deltaexec_main_v16..v22.cpp`, `deltaloader*.c`, `deltaloader-v*.log`
- `gate_region_18174.bin` (417,792 B, sha256 prefix 6C63C85C961BE7D6), `gate18174_disasm.txt` (2,283,507 B, sha256 prefix 2F40D703B03C2747)
- `../EXTRACTION_REPORT.md` (80 sections appended per round), `../libzstd_dump_*.so`, `../engine-memory-image.bin`, etc.


## 8. Complete per-file index of init-progress evidence (69 .md files) + key constants

Every evidence file under `api-re-glue/testdata/delta-2.750.2046/so/delta-engine-dump/init-progress/` (69 markdown notes) is enumerated here so nothing is lost from the sanitized repo digest.

- Standalone engine / `delta-exec` v9–v22: `STANDALONE_INIT_SUCCESS.md`, `CTOR_REPLAY_REPORT.md`, `JNI_FUNCTIONAL_TEST_v11.md`, `EXECUTOR_PROTOTYPE_v15.md`, `DELTA_EXEC_CLI.md`, `DELTA_EXEC_HARDENING_v17.md`, `ROBLOX_GLOBALS_v18.md`, `WALLCLOCK_TIMEOUT_v19.md`, `SCHEDULER_v20.md`, `LOADSTRING_v21.md`, `MEMORY_LIMIT_v22.md`, `HOST_HELPER_AND_STDLIB.md`, `LUAU_LIFTER_CALLABLE.md`.
- Roblox VM / in-game anchors (earlier goal rounds): `VM_HOOK_ROUND15.md`, `INGAME_VM_ROUND23.md`, `INGAME_VM_ROUND24.md`, `GOAL_R2_CRASH_RECOVER.md`, `GOAL_R3_LOADER_ANALYSIS.md`, `GOAL_R4_LUAD_CALL.md`, `GOAL_R5_NOTES.md`, `GOAL_R6_FINGERPRINTS.md`, `GOAL_R7_STATE_LAYOUT.md`, `GOAL_R8_NOTES.md`, `GOAL_R9_NOTES.md`, `GOAL_R10_NOTES.md`, `GOAL_R11_NOTES.md`, `GOAL_R12_NOTES.md`, `GOAL_R12b_NOTES.md`, `GOAL_BLOCKED_REPORT.md`.
- API-only login/cookie rounds: `WORK_RULES_API_ONLY.md`, `API_LOGIN_ROUND18.md`, `API_COOKIE_INJECT_ROUND19.md`, `API_STATUS_ROUND20.md`, `API_ROUND21_REBOOT_AND_COOKIE.md`, `E2E_LOGIN_JOIN_ROUND22.md`, `ACCOUNT_ALLOWLIST_RULE.md`.
- Allowlist rule + discovery: `DELTA_AUTOEXEC_DISCOVERY.md`, `ACCOUNT_ALLOWLIST_RULE.md`.
- Goal rounds 25–49 (this session): `GOAL_R25_SWIFT_LOGIN_POW.md`, `GOAL_R25B_ENGINE_LOAD.md`, `GOAL_R25C_JADX.md`, `GOAL_R25_FINAL_STATE.md`, `GOAL_R26_STARTLIB_NOJNI.md`, `GOAL_R27_HEAP_SCAN.md`, `GOAL_R28_ENGINE_POPULATED.md`, `GOAL_R28_GATE_FOUND.md`, `GOAL_R28_ISUNLOCKED_TRUE.md`, `GOAL_R28_FINAL.md`, `GOAL_R29_ISUNLOCKED_LIVE.md`, `GOAL_R30_VM_AND_GATE.md`, `GOAL_R31_NODE_LAYOUT.md`, `GOAL_R32_STATE.md`, `GOAL_R33_CASE_TEST.md`, `GOAL_R34_SIDE_EFFECT_TEST.md`, `GOAL_R35_DISPATCH_INSIGHT.md`, `GOAL_R36_HEAP_CHURN.md`, `GOAL_R37_ENGINE_TABLE_PTRS.md`, `GOAL_R38_ENGINE_CFUNCS.md`, `GOAL_R39_EPHEMERAL.md`, `GOAL_R40_EXT_TEST.md`, `GOAL_R41_AUTOEXEC_TRUE.md`, `GOAL_R42_FS_HOOK.md`, `GOAL_R43_KEYLESS_PROBE.md`, `GOAL_R44_BLOCKER_SUMMARY.md`, `GOAL_R45_KEYLESS_SERVER.md`, `GOAL_R46_CONSTANT_CORRECTION.md`, `GOAL_R47_CHECKKEY_CLOSURE.md`, `GOAL_R48_THUNK_HOT.md`, `GOAL_R49_FULL_ATTEMPT.md`.
- Session-level artifacts: `SESSION_20261224_25_COMPLETE_LOG.md`, `ROUND_SCRIPTS_20261224_25.zip` (452 probe scripts + `roblox_chal.js`, `roblox_reactlogin.js`, marker variants), `gate_region_18174.bin` (417,792 B, sha256 prefix `6C63C85C961BE7D6`), `gate18174_disasm.txt` (2,283,507 B, sha256 prefix `2F40D703B03C2747`).
- Host docs updated: `docs/DYNAMIC_ANDROID_RE_WORKFLOW.md` §C/§E, `docs/RE_AGENT_WORKFLOW_STANDARD.md`, `docs/ROBLOX_COOKIE_LOGIN.md`, `docs/reports/DELTA_2_750_EXECUTOR_E2E_REPORT.md` (+§10 addendum), `docs/reports/DELTA_2_750_GATE_LUA_DISASM_NOTES.md`, `verify/verify_delta_reports_docs.py`, `README.md`.

### Extra constants / addresses worth keeping (verified during the session)

- Gate heap region observed at different pids: `0x77605c1000` (pid 18174, 417,792 B), `0x736f1f2000` (pid 5976, same size) — address changes per process / rejoin.
- Roblox VM: interpreter `0x31c14c0`; dispatch table base `libroblox+0x6579478` (set in prologue), opcode table `0x6579d88`; `luaD_call` `0x31c0ae8` → precall `0x235c304`; xrefs: `0x40b883` (`bytecode type version mismatch`), `0x2c1371` (`bytecode corrupted`).
- Engine: `JNI_OnLoad` `base+0x11759fc`; ctor0 `0x114e058`; bss seed `0x1249618`; cfunction pointer table `base+0x123fe88`; loader thunks 126 non-null; hot indices 21/25/30 (≈10–14k calls per 5 s).
- `Zstd_magicNumber` JNI `Java_com_github_luben_zstd_Zstd_magicNumber` returns 4247762216 = `0xfd2fb528`.
- PoW/TLS/API endpoints used: `auth.roblox.com/v2/login`, `apis.roblox.com/proof-of-work-service/v1/pow-puzzle`, `apis.roblox.com/challenge/v1/continue`, `gamejoin.roblox.com/v1/join-game`, `users.roblox.com/v1/users/authenticated`, `economy.roblox.com/v1/user/currency`; gamejoin for 920587237 answers `403 rblx-challenge-type: captchav2`; place 1818 joins.
- `roblox://experiences/start?placeId=1818` deep link; logcat markers `DID_LOG_IN`, `onGameLoaded() SessionReporterState_GameLoaded placeId:1818`.
- `.deltaconfig.json` exact content: `{"FocusBlur":true,"ScriptImages":true,"Theme":"Default","FPSCap":"60","Sidebar":true,"ShowStats":true,"AutoExecute":true,"AntiAFK":false,"ConsoleRedirection":true,"LocaleId":"vi"}`.
- Marker script v2 content (279 B): `local marker = "DELTA_INJECT_MARKER_20261224"` + print/warn + `pcall(writefile("DELTA_PROOF_20261225.txt", marker .. "\n"))` + `appendfile` + `makefolder("proofdir")` + `return marker`.
- 6 allowlisted accounts with ids: SwiftSolar9g5y 12244916561, HunterJelly201785 12280479978, Plasma_Titanzhj 12280442474, MightyCyber201387 12280452901, JamesCircuit33455 12280449889, IrisBlade71359 12280464660.
