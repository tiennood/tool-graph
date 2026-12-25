# Goal round 2/256 (round 27) - 23:15-23:27

## New data points (still no executor)
- Current Delta pid 12489 (SwiftSolar9g5y logged in, in place 1818).
- Scanned entire 3.5GB rw- heap for gate strings from prior 20x12 session ("Welcome Back!", "Welcome back!", "is_unlocked", "Access Delta by completing the key", "dispatch", "GrantAccess"): ONLY "GrantAccess" hits are Roblox's own SDUI localization strings ("LoginOtherDevice.enterDeviceCode.grantAccess..."), NOT Delta gate. No gate script strings in heap => Delta UI/gate script never loaded in this run.
- libzstd-jni live: exports 149 = zstd JNI only; no gloop JNI names; no "getgenv", "getgc", "has_authority", "DeltaSignal", "executescript", "runautoexec" strings in mapped ranges. Only Rust assertion "is_unlocked(state)" @0x4c8551 and "key as usize != KEY_SENTVAL" @0x4c84e4 (key sentinel assertion present).
- Native.isLoaded true, Zstd.magicNumber works (-47205080 = 0xfd2fb528). libzstd is genuine zstd at runtime.
- Loader.getDownloadUrl/nativeContext throw UnsatisfiedLinkError; nativeStart(static) returns 0 (registered or stub). No libtrampoline mapped in any process.
- Prior 20x12/antigra sessions on 2.750 DID show Delta gate UI + gate heap (417KB) and even unlocked state. So engine can work on 2.750 but not in this VMOS Android 13 POCO environment/launch path. Possible env-specific blocker (Android 13 vs 15, egl/GLES, activity lifecycle) unresolved.
- Thread names in pid 12489: no gloop/imgui/delta threads.
- libtrampoline.so is a crashpad-style entry (main takes argc/argv, dlopen(argv[1]), dlsym CrashpadHandlerMain, calls it) - not loaded.
