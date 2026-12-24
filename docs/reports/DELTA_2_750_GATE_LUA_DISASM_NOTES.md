# Delta 2.750.2046 gate script (Luau) — disassembly notes

Companion to [DELTA_2_750_EXECUTOR_E2E_REPORT.md](DELTA_2_750_EXECUTOR_E2E_REPORT.md). All findings come from the live in-game heap dump of the gate script (`gate_region_18174.bin`, 417,792 B; Luau chunk at offset `0xb90`, version 14 / types v3; disassembled with the Luau bytecode disassembler to `gate18174_disasm.txt`).

## Entry / env

- `dispatch` is a callable engine object imported via `GETIMPORT`. Calls look like `dispatch(37)` returning the dispatch table (`GETIMPORT dispatch; LOADN R1 <opcode>; CALLFB`), then `GETTABLEKS` / `SETTABLEKS` on the result. Known opcodes seen: `1`, `2`, `17`, `24`, `30`, `31`, `33`, `37`, `9`, `4`, `29`, `3`, `5`, `13`, `21`, `161`.
- `dispatch(37)` → table carrying `is_unlocked`, `GrantAccess`, `StartUp`, `rLib`, `Ui`, `AutoExecute`, `AntiAFK`, etc.
- Globals set by the main chunk (26 `SETGLOBAL`): `cloneref`, `loadAssets`, `getAsset`, `getProgress`, `total_tabs`, `Title`, `OpenDelta`, `CloseDelta`, `originalPos`, `ListServers`, `TPReturner`, `Teleport`, `antijew`, `cacheLink`, `split_locale`, `searchTranslationVector`, `showModal`, `checkkey`, `ConsoleLogsModalContainer`, `_DELTADEBUG`, `HTTP_GET`, `_`.

## Key decision functions

| Function | Lines in disasm | Behaviour |
|---|---|---|
| 231 | ~line 17607 | `if dispatch.is_unlocked then OpenDelta() end`; then `Ui.Enabled=true`; returns. Does **not** call GrantAccess/LoadAutoRuns. |
| 219 `GrantAccess` | starts ~line 16662 | `dispatch.rLib.End()`, `Ui.Enabled=false`, `dispatch.is_unlocked=true` (bool), sidebar/menu tween, `Ui` restore, ends with `GETUPVAL R0 U4; NAMECALL R0 K35 ['LoadAutoRuns']; CALLFB; RETURN`. |
| 311 validator | ~line 21660 | `typeof(arg)=='string'` → `U0(arg)` check → true: `GrantAccess(); return true`; `typeof(arg)=='boolean' and arg==true` → `GrantAccess(); return true`; `U1('keyless')` truthy → `GrantAccess(); return true`; else false. |
| 312 watchdog coroutine | ~line 21671 | `if not checkkey() then task.wait(1); dispatch(37).rLib:End(); Ui.Enabled=true; StartUp() else Ui.Enabled=true end`. |
| 313 | ~line 21710 | `pcall(closure)` with `Report('[OLD UI] Key', err)` on failure. |
| 106 `LoadAutoRuns` body | ~line 8905 | `if dispatch and dispatch.AutoExecute then dispatch(1); dispatch(2) end`. |
| 107/108 | ~line 8925 | cache modules returning `{LoadAutoRuns=closure}`. |
| 592 | ~line 56620 | `settings.AutoExecute = value` setter. |
| 610 | ~line 57320 | settings module init: `U0:CheckLoad()`, set `OnOpen`, then `U3:LoadAutoRuns()` unconditionally at load; debug `_DELTADEBUG` → Notify. |
| 354 `IsKeyless` | ~line 41200 | reads `obj.IsKeyless`; else formats expiry from `dispatch(33)`. |
| 356 | ~line 41357 | `obj.IsKeyless = true`. |
| 357–358 | ~line 41365 | `CalculateOffset`, `SetExpireUnix(ExpireUnix, PlatoUnixOffset)`. |
| 359 `_GetDataForKey` | ~line 41375 | if `obj.KeyData` missing: loop `task.wait` + `request(...)` up to 200 attempts; parse `data/expiration`, `CalculateOffset`, `SetExpireUnix`. |
| 361 `RedeemKey(identifier,key)` | ~line 41565 | `request` POST `{identifier,key,gethwid}` to `%s/public/redeem/%s`; StatusCode 200/success/data/valid → `SetLocalKey(...)`; 429 → `platobost.ratelimited`; invalid → `platobost.invalidkey`; else `platobost.cachefail`. |

## autoexec & key strings in the chunk

- `autoexec` ×14 (UI toggle text in 10 locales + `Auto Execute` title/description "automatically execute scripts in your autoexec file upon attached.").
- `LoadAutoRuns` ×8; `AutoExecute` (setting key).
- Gate UI strings: `Welcome Back`, `Access Delta by completing the key system, doesn't take long!`, `Get key`, `Enter key`, `KEY_example`, `Invalid key!`, `Keyless`, `Delta is currently keyless, enjoy!`, `BEFORE YOU CONTINUE`, `Reselect UI`.
- Scriptblox / repo strings: `sourceuloadstring(game:HttpGetAsync('https://raw.githubusercontent.com/AZYsGithub/Delta-Scripts/main/MobileKeyboard.txt'))()`, `./DeltaAssets/`, `readfile("IY_FE.iy")`, `https://discord.gg/deltax`, `https://gloop-cdn.pages.dev/assets/content/Delta/`.
- Localization keys: `platobost.keyless`, `platobost.lifetime`, `platobost.expired`, `platobost.invalidkey`, `platobost.ratelimited`, `platobost.cachefail`, `notifications.keyless`, `settings.safety.options.autoexecute.title/description`.

## Practical consequences

- Setting `dispatch.is_unlocked=true` only makes Function 231 open the UI; it never runs autoexec. Autoexec is only triggered by `LoadAutoRuns` (inside `GrantAccess`, or settings module load), and `LoadAutoRuns` only emits `dispatch(1)/(2)` when `dispatch.AutoExecute` is truthy.
- `AutoExecute` is already `true` in `.deltaconfig.json`; therefore the missing piece is reaching `GrantAccess`/`LoadAutoRuns` inside the gate's Luau VM.
- The validator accepts only: (a) a string accepted by the server-key checker, (b) boolean `true`, (c) `keyless` upvalue. Key validation is server-side (`platoboost` redeem/poll); there is no client-local flag/file that flips it.
