# Delta 2.750.2046 executor E2E — final report (API-only, VMOSCloud ARM64 Android 13)

Status: **PARTIAL / BLOCKED at in-game script execution**. Everything up to (and including) account login, game join, Delta engine initialization and gate-logic reverse engineering is verified. Autoexec marker execution was never achieved.

Evidence origin (gitignored binary/PII): `api-re-glue/testdata/delta-2.750.2046/so/delta-engine-dump/EXTRACTION_REPORT.md` and `init-progress/GOAL_R*.md`. This document is the sanitized digest; no cookies, credentials, SSH keys or host paths are included.

## 1. Target facts

- APK: Delta `2.750.2046-03` (Roblox client package, versionName `2.750.2046`), installed on VMOSCloud cloud phone (Android 13, arm64-v8a, root adbd available).
- Native libs: `libroblox.so` (111,912,920 B), `libzstd-jni-1.5.7-6.so` (19,128,424 B on disk; 19,193,856 B mapped), `libtrampoline.so` (5,104 B), `libbacktrace-native.so`.
- `libzstd-jni` is the camouflaged Delta engine: zstd JNI exports + Rust engine (ImGui, luau-lifter, curl/OpenSSL), packed in `.data@0x614000` (entropy 8.0), unpacked at runtime into `base+0x614000` region.

## 2. Accounts (allowlist rule)

- Only the 6 user-supplied clone accounts are allowed: `SwiftSolar9g5y`, `HunterJelly201785`, `Plasma_Titanzhj`, `MightyCyber201387`, `JamesCircuit33455`, `IrisBlade71359`. No other account (e.g. the old MuMu cookie account) may be used.
- Five newer clones returned `403 {"errors":[{"code":0,"message":"User is moderated"}]}` on `users.roblox.com/v1/users/authenticated` and in-app (`User is moderated`); password login hit Roblox captcha.
- `SwiftSolar9g5y`: stored cookie invalidated earlier by a logout probe (**never call `/v2/logout`**). Re-login succeeded by solving Roblox's proof-of-work challenge (see below).
- App login: cookie injected via Frida Java `android.webkit.CookieManager.setCookie("https://www.roblox.com", ".ROBLOSECURITY=<value>")` plus `NativeSettingsInterface.nativeSetMultipleCookies(".roblox.com", ".ROBLOSECURITY=<value>")`, then app restart → logcat `onDataModelNotification() type:DID_LOG_IN data:{"username":"SwiftSolar9g5y",...,"userId":...}` and `INIT_STATE_DONE_OK`.

## 3. Roblox proof-of-work login (new, reusable)

Web `/v2/login` returned `403` with `rblx-challenge-type: proofofwork`, `rblx-challenge-id`, and base64 `rblx-challenge-metadata` (`sessionId`, `sharedParameters.genericChallengeId`). Flow decoded from Roblox web `Challenge.js` / `ReactLogin.js`:

1. `POST https://auth.roblox.com/v2/login` (form/JSON with `ctype/cvalue/password`), fetch `x-csrf-token` from the 403, retry → proof-of-work challenge headers.
2. `GET https://apis.roblox.com/proof-of-work-service/v1/pow-puzzle?sessionID=<sessionId>` → `artifacts` JSON `{N, A, T}` (N 1024-bit, T=400000).
3. Solution = `A^(2^T) mod N`; ~0.85 s in pure Python (`x=A; repeat T: x=x*x%N`). Must submit **decimal string** (hex → `answerCorrect:false, MalformedNumber`).
4. `POST .../proof-of-work-service/v1/pow-puzzle` with `{sessionID, solution}` (+ CSRF header) → `{"answerCorrect":true,"redemptionToken":"<uuid>"}`.
5. `POST https://apis.roblox.com/challenge/v1/continue` with `{challengeId: genericChallengeId, challengeType:"proofofwork", challengeMetadata: JSON.stringify({redemptionToken, sessionId})}` → `200 {challengeType:""}`.
6. Retry `POST /v2/login` with headers `rblx-challenge-id`, `rblx-challenge-type: proofofwork`, `rblx-challenge-metadata: base64(JSON.stringify({redemptionToken, sessionId}))` → `200` user object + `Set-Cookie .ROBLOSECURITY`.

Cookie then validated with `GET users.roblox.com/v1/users/authenticated` → 200.

## 4. Game join

- `placeId=920587237` (Adopt Me) returned `403 rblx-challenge-type: captchav2` on `gamejoin.roblox.com/v1/join-game` (Arkose) — not bypassed. `placeId=1818` returns `200` join script.
- Deep link via adb: `am start -a android.intent.action.VIEW -d 'roblox://experiences/start?placeId=1818' -p com.roblox.client` → logcat `! Joining game '<jobId>' place 1818`, `Handshake complete`, `Connection accepted`, `onGameLoaded() SessionReporterState_GameLoaded placeId:1818`.
- Roblox Luau VM verified live: handler `libroblox+0x31c7328` hits ~10k/3 s; `luaD_call` `libroblox+0x31c0ae8` signature `(lua_State* L, StkId func, int nresults, int flags)` confirmed by intercepting (func TValue tt=7 Lua closure).

## 5. Delta engine initialization (in-game)

- Earlier fresh-launch/login state had `libzstd` bss global table empty and `gloop.Loader` JNI methods throwing `UnsatisfiedLinkError` (getDownloadUrl/nativeContext).
- After a fresh process (pid 18174) + joining place 1818, engine global table in `libzstd` bss (`base+0x123f000..0x1249900`) is populated with executor globals: `getgenv`, `getrenv`, `loadstring`, `hookfunction`, `restorefunction`, `replaceclosure`, `hookfunc`, `newcclosure`, `checkcaller`, `hookmetamethod`, `isourclosure`, `DeltaSignal`, `request`, `http_request`, `setclipboard`, `setfpscap`, `gethwid`, `getfflag`, `setfflag`, `glooperror`, `getrawmetatable`, `setrawmetatable`, `getnamecallmethod`, `fireclickdetector`, `firetouchinterest`, `fireproximityprompt`, `sethiddenproperty`, `getinstances`, `gethui`, `getnilinstances`, `saveinstance`, `queue_on_teleport`, `identifyexecutor`, `getexecutorname`, `readfile`, `writefile`, `listfiles`, `loadfile`, `dofile`, `getcustomasset`, `isreadonly`, `iswritable`, `getscriptbytecode`, `getscriptclosure`, `getscripthash`, `getscripts`, `iscorescript`, `isgamescriptconnection`, `cloneref`, `generatekey`, base64/lz4/zstd helpers, `rconsole*`, etc.
- At `base+0x123fe88` lies a table of 64-bit pointers to heap ARM64 thunks (verified code bytes) = engine `lua_CFunction` implementations. 861 pointers counted in the region.
- `ActivitySplash.onCreate` calls `Loader.get().startLib(this)`; `startLib` calls static native `nativeStart(Activity, Loader)` which returned 0; engine writes assets to `/sdcard/Delta/Internals/Assets` from APK `assets/gloop/dlt.zip` (74 PNG/font entries, no logic).
- `libtrampoline.so` main is a crashpad-style launcher (`dlopen(argv[1])` + `dlsym("CrashpadHandlerMain")` + tail call); not mapped in the live process; `libzstd` has no `CrashpadHandlerMain` export in the loaded image (dlsym returned 0).
- Many native `libzstd-jni` exports are pure zstd (149 exports), no `gloooader_Loader_*` JNI symbols.

## 6. Delta gate (key system) script — live heap dump and disassembly

- In-game heap contains a 417,792-byte anonymous region holding the Delta gate script's Luau bytecode chunk + string table. Live hits: `Welcome Back` (`+0xfb68`), `is_unlocked` (`+0xf228`), `GrantAccess` (`+0xf25b`), `OpenDelta` (`+0xf28e`), `Access Delta by completing the key system...` (`+0x4103`), `autoexec` ×14.
- Dumped region, sliced Luau chunk at offset `0xb90` (header `0e 03 ...` = version 14 / types v3), disassembled successfully: 58,512 lines (`gate18174_disasm.txt`, sha256 prefix `2F40D703B03C2747`; dump sha256 prefix `6C63C85C961BE7D6`). See `DELTA_2_750_GATE_LUA_DISASM_NOTES.md` for function-level logic.
- Gate structure summary: `dispatch` is a callable engine object (`GETIMPORT dispatch; LOADN R<opcode>; CALLFB`), with opcodes e.g. 1, 2, 30, 31, 33, 37; `dispatch(37)` returns a table on which the script does `SETTABLEKS` for `is_unlocked`, `GrantAccess`, `StartUp`, etc. Global functions set by main chunk include `OpenDelta`, `CloseDelta`, `checkkey`, `ListServers`, `Teleport`, `showModal`, etc.
- `Function 231`: if `dispatch.is_unlocked` then `OpenDelta()`; sets `Ui` enabled. It does not call `GrantAccess` or `LoadAutoRuns`.
- `Function 219 GrantAccess`: `rLib.End()`, `Ui.Enabled=false`, `dispatch.is_unlocked=true`, tween/sidebar restore, then at end `U4:LoadAutoRuns()`.
- `Function 311` validator: `typeof(arg)=='string'` and checker `U0(arg)` true → `GrantAccess()`; or `arg==true` boolean → `GrantAccess()`; or `U1('keyless')` true → `GrantAccess()`; else false.
- `Function 312` watchdog (coroutine): loops `checkkey()`, if false `task.wait(1)` → `rLib.End()` → `Ui.Enabled=true` → `StartUp()`.
- `Function 106/107/108` settings module returns `{LoadAutoRuns}`; its body: if `dispatch` and `dispatch.AutoExecute` then `dispatch(1)` then `dispatch(2)`.
- `Function 610` (settings module init/OnOpen) calls `U3:LoadAutoRuns()` directly.
- Key flow is server-authoritative:
  - `Function 359 _GetDataForKey`: if `obj.KeyData` absent, loops `task.wait` + `request(...)` up to 200 attempts, parses `data`/`expiration`, `CalculateOffset`, `SetExpireUnix`.
  - `Function 361 RedeemKey(identifier, key)`: `request` POST body `{identifier, key, gethwid}` to `%s/public/redeem/%s`, checks `StatusCode==200`, `success`, `data`, `valid` → `SetLocalKey(...)`; 429 → `platoboost.ratelimited`; invalid → `platoboost.invalidkey`; else `platoboost.cachefail`.
  - `Function 354 IsKeyless` reads `obj.IsKeyless` (set only by `Function 356`).

## 7. Autoexec tests — all negative

Marker script placed at `/sdcard/Delta/Autoexecute/marker.lua` (and copies) initially `print/warn("DELTA_INJECT_MARKER_20261224")`, later extended with `pcall(function() writefile("DELTA_PROOF_20261225.txt", ...) end)` + `appendfile` + `makefolder("proofdir")` to detect silent execution. Matrix:

| Variant | Result |
|---|---|
| `/sdcard/Delta/Autoexecute/marker.lua` (existing dir + config `AutoExecute:true`, `ConsoleRedirection:true`) | no marker |
| lowercase `/sdcard/Delta/autoexec/marker.lua` + `00_marker.lua` | no marker |
| `AutoExec`, `Autoexecute` dirs; `00_marker.lua`; `.luau`, `.LUA`, `.script.lua` | no marker |
| fresh launch + join place 1818 (multiple pids 39889, 8653, 9489, 18174, 5976) | no marker |
| rejoin 1818 after writing `is_unlocked=true` TValue candidates | no marker |
| marker writefile side-effect search over `/sdcard` and app data (`DELTA_PROOF*`, `proofdir`) | none |
| Delta crash file (`/sdcard/Delta/Crashes/Crash-75002-1798120186.txt`, `Scripts Ran:false`, `Last Action: LOAD UI`, 21:49) | only stale file from earlier manual-UI attempt; no new crash from autoexec |

- libc fs hooks (`open/openat/opendir`) during rejoin: **0 calls** matching `Delta|autoexec|Autoexecute` → while locked, neither engine nor gate ever opens the autoexec directory.
- `dispatch.AutoExecute` was located as boolean true nodes (TValue keys `AutoExecute`), and `.deltaconfig.json` says `AutoExecute:true`, but `LoadAutoRuns` is never invoked without `GrantAccess`.
- `is_unlocked` TString refs found in heap (tt values) were later recognised as **Luau Proto constant-array slots**, not hash-table nodes; writing `{v=1,tt=1}` there was inert (and address churn/GC reused slots across rejoin). `keyless` TString refs were string/nil only (no boolean flag).
- Optional extra artifact: standalone rehost `delta-exec` CLI in `api-re-glue` can run Luau scripts via the unpacked engine (lifter/compiler) but it is **not** an in-Roblox executor.

## 8. Why blocked

Autoexec requires the gate to call `GrantAccess()` (→ `LoadAutoRuns()` → `dispatch(1)/(2)` → engine runs `/sdcard/Delta/autoexec` scripts) or the server to mark the session keyless (`IsKeyless`). `GrantAccess` is only reachable through the script's validator with a valid server-issued key string, a boolean `true` argument from inside the script, or the `keyless` upvalue. No client-side file, flag, directory, extension, or heap-constant edit tested from outside the engine Luau environment triggered it.

What would unblock:
1. A valid Delta key (or server keyless mode) for this instance so the gate itself calls `GrantAccess`, or
2. Native instrumentation inside the engine Luau VM to call the gate-local `GrantAccess`/`LoadAutoRuns`/`dispatch(1)/(2)` (e.g. via the callable `dispatch` object), or
3. Patching the `checkkey` validator / key check in the live gate Lua state.

## 9. Evidence index (gitignored, outside repo)

`api-re-glue/testdata/delta-2.750.2046/so/delta-engine-dump/`:
- `EXTRACTION_REPORT.md` (appended every round; 77 sections)
- `init-progress/GOAL_R25_SWIFT_LOGIN_POW.md` … `GOAL_R46_CONSTANT_CORRECTION.md` (40 `GOAL_R*.md` files)
- `init-progress/gate_region_18174.bin`, `init-progress/gate18174_disasm.txt`
- earlier: `init-progress/E2E_LOGIN_JOIN_ROUND22.md`, `ACCOUNT_ALLOWLIST_RULE.md`, `WORK_RULES_API_ONLY.md`, `DONE`/round notes, `so/runtime-dump*`, `delta-engine-dump/*` engine images.

## 10. Addendum — full-API rounds 47–49 (engine thunk hooks, checkkey closure, GrantAccess search)

- Hooked the engine `lua_CFunction` thunk table at `libzstd` `base+0x123fe88` (861 slots, RWX heap thunks, 126 non-null attachable). Hit counts over 5 s: idx25=10908, idx30=9999, idx21=8686, idx27=2525, idx28=2424, idx26=909, idx33=808, idx31=707, idx19/20/34=606, idx17/18=303, idx14/15/74/94=202, idx6/16/23/29/32/35/43/66=101. The thunks are hot game-side engine hooks; **no low-frequency (~1/s) thunk** exists (the gate watchdog is not one of these C functions).
- First thunk argument (`x0`) is a bionic-tagged allocator pointer (`0xb4000074d22fc5d0`, `0xb4000075f245e7d0`, `0xb4000074d22c0770`…); stripped dump does not match the Roblox `lua_State` layout — engine Lua VM state is still unidentified.
- Gate global `checkkey` closure located: TString `checkkey` data `0x735b5a97a8` (base `0x735b5a9790`), TValue ref `0x733cae01b0` (key tt=5, value tt=7) → Lua closure `0x734d8dd600` → Proto `0x735af1f1e0`.
- `GrantAccess` exists only as string constants inside Proto constant arrays (TStrings `0x733debd470`, `0x734e366370`); all refs are tt=5 strings, no closure TValue tt=7 → not reachable as a global value.
- 62 pointers to page `0x733cae0000` near the `checkkey` node are mimalloc page metadata, not a Lua table; `0x735b939250` is not a Luau instruction stream.
- Autoexecute marker (writefile side-effect variant) still not executed. Delta pid 5976, SwiftSolar9g5y, in-game place 1818; frida-server167 killed.

Evidence: `init-progress/GOAL_R47_CHECKKEY_CLOSURE.md`, `GOAL_R48_THUNK_HOT.md`, `GOAL_R49_FULL_ATTEMPT.md`, `SESSION_20261224_25_COMPLETE_LOG.md`, `ROUND_SCRIPTS_20261224_25.zip` (452 probe scripts + Roblox Challenge.js/ReactLogin.js + marker variants).
