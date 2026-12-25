# Round 25 (goal resume, API-only) - 2026-12-24 22:48

## Breakthrough 1: SwiftSolar9g5y re-login via Roblox Proof-of-Work
- Web /v2/login returned 403 with headers:
  - rblx-challenge-type: proofofwork
  - rblx-challenge-id: us-central-...
  - rblx-challenge-metadata (base64): sessionId + sharedParameters.genericChallengeId
- Flow decoded from Roblox web Challenge.js (fetched via phone curl; saved %TEMP%\roblox_chal.js, %TEMP%\roblox_reactlogin.js):
  1. POST https://auth.roblox.com/v2/login with CSRF token -> 403 rblx-challenge-* headers; meta.sessionId
  2. GET https://apis.roblox.com/proof-of-work-service/v1/pow-puzzle?sessionID=<sessionId> -> artifacts JSON {N, A, T}; N 1024-bit, T=400000
  3. solution = A^(2^T) mod N, decimal string. Python pow loop solved in ~0.85s.
  4. POST https://apis.roblox.com/proof-of-work-service/v1/pow-puzzle {sessionID, solution:"<decimal>"} (with CSRF token in header) -> {"answerCorrect":true,"redemptionToken":"<uuid>"}
     - Must send decimal string, NOT hex ("MalformedNumber").
  5. POST https://apis.roblox.com/challenge/v1/continue {challengeId: genericChallengeId, challengeType:"proofofwork", challengeMetadata: JSON.stringify({redemptionToken, sessionId})} -> 200 {"challengeId":"us-central-...","challengeType":"","challengeMetadata":""}
  6. POST /v2/login again with headers:
     rblx-challenge-id: <original cid>
     rblx-challenge-type: proofofwork
     rblx-challenge-metadata: base64(JSON.stringify({redemptionToken, sessionId}))
     -> 200 user SwiftSolar9g5y id 12244916561 + Set-Cookie .ROBLOSECURITY (len 1032).
- Saved fresh cookie to ~/.vmoscloud/roblox/accounts/SwiftSolar9g5y.json (auth endpoint 200, robux 0). Password for SwiftSolar = prefix of cookie_full in session.json: <redacted-password-sample>.

## Injected + logged in on Delta
- Frida Java: CookieManager.setCookie(https://www.roblox.com, .ROBLOSECURITY=<new>) x2 + flush; NativeSettingsInterface.nativeSetMultipleCookies(".roblox.com", ".ROBLOSECURITY=<new>") -> both ok.
- killed frida-server167; restarted Delta -> logcat:
  `onDataModelNotification() type:DID_LOG_IN data:{"username":"SwiftSolar9g5y",...,"userId":12244916561}`
  `InitHelper ... INIT_STATE_DONE_OK`
- So allowlisted account now logged in on Delta.

## Game join: Adopt Me 920587237 is CAPTCHA-gated; place 1818 works
- POST gamejoin.roblox.com/v1/join-game placeId 920587237 -> 403 rblx-challenge-type: captchav2 (Arkose). Not solved.
- placeId 1818 (Classic Crossroads) -> 200 joinScript, and deep link:
  `am start -a android.intent.action.VIEW -d 'roblox://experiences/start?placeId=1818' -p com.roblox.client`
  -> logcat: Joining game '<jobid>' place 1818, Handshake complete, Connection accepted, onGameLoaded place 1818. In game confirmed luau VM handler 0x31c7328 hit 14206 times/4s via Frida.
- NOTE: 920587237 still captcha-blocked for this account/IP; use 1818 for executor E2E.

## Autoexecute marker test: NOT executed yet
- /sdcard/Delta/Autoexecute/marker.lua exists (88B) with print/warn("DELTA_INJECT_MARKER_20261224").
- After fresh boot + login + join 1818: no "DELTA_INJECT_MARKER" in logcat/internal logs/stdout; no new /sdcard/Delta/Crashes file (old crash only).
- Frida libs in game pid 39889: only libroblox.so + libzstd-jni-1.5.7-6.so loaded; no Lua output hook saw marker. gloop.Loader Java methods reflected: startLib(Activity), attachContext(Context), nativeStart(Activity, Loader) static returns int, nativeContext(Context), nativeResize(int,int), getDownloadUrl(), getClipboard(), setClipboard, showToast, showWebDialog, openWebsite.
- Frida Java.choose fails (JVMTI 99) so can't enumerate Loader instances.
- Antigra docs mention Delta libzstd-jni = gloop engine with ImGui + Luau env; gatekeeper is_verified/autoexec_frozen in an older version (2.743), not validated for 2.750.

## Phone note
- After stopping frida+force-stop, zygote stalled again (pendingStart=true, app wouldn't fork); rebooted phone 22:45 -> healthy. Tunnel already restarted; adb root works.
- Current: Delta pid 3730 logged in SwiftSolar9g5y, in place 1818, frida-server167 killed, adb working.

## Next
1. Verify whether gloop engine is actually loading in this Delta build (no libzstd activity logs). Try hooking gloop.Loader.nativeStart/startLib via Frida to see if called; if never called, maybe Delta UI only loads after some trigger (game join? already in game). Check Delta APK dex for what calls Loader.startLib/attachContext (smali/xref) and conditions.
2. If engine loads: find autoexec freeze gate in libzstd 2.750 memory (strings "Welcome Back!", autoexec paths, Luau env). Then unfreeze via memory patch or call exposed functions; verify marker in logcat/stdout.
