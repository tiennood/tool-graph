# Round 25c - jadx decompile + startLib path
- jadx output at %USERPROFILE%\AppData\Local\Temp\jadx_delta_gloop\sources
- com.roblox.gloop.Loader.startLib(activity): sets this.activity=_activity; addFlags on window; addOnLayoutChangeListener; requestPermissions(); then nativeStart(activity, this). If exception -> showToast("Failed to start lib.")
- ActivitySplash.onCreate() line 302: calls Loader.get().startLib(this) unconditionally.
- In our runs ActivitySplash.onCreate DOES run (logcat: ActivitySplash.onCreate / onResume), but no Loader exceptions appear in logcat and no libtrampoline mapped, nativeStart apparently returned 0 silently. Yet native JNI methods throw UnsatisfiedLinkError when called via Frida -> means JNI_OnLoad of libzstd-jni doesn't register gloop Loader symbols in this 2.750 build, or registration occurs via RegisterNatives names not found. (libzstd exports only zstd JNI + JNI_OnLoad; no Java_com_roblox_gloop.)
- Frida spawn attempt timed out (transport) but phone/app stayed alive; frida-server167 pid 10790. Current Delta pid 10979 logged in? check next.
