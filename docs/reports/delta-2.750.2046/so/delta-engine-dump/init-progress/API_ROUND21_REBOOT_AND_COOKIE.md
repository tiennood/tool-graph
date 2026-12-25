# Round 21 (API-only, "làm được cho tôi"):
- Diagnosed Delta not starting: zygote64 had been poisoned by frida agent threads (gum-js-loop/gmain/gdbus) causing system-wide fork stall (9 processes pendingStart=true, no app could start). Killed frida-server167 -> threads remained; `adb reboot` via API -> phone restarted (uptime 7 min), zygote64/system_server fresh.
- Restarted tunnel + adb, started frida-server167 (pid 5079), Delta launched cleanly pid 4786 and stayed alive.
- Native cookie store persisted across reboot: NativeSettingsInterface.nativeGetCookiesForDomain('roblox.com') contains 7 cookies incl `.ROBLOSECURITY` (len 1569 total) -> login injection survived.
- Delta still does not auto-login from cookie alone; no auth-ticket/login log lines in logcat. App native session requires login flow (webview cookie -> native bridge or auth-ticket -> native).
- Frida Java.choose(WebView) blocked by JVMTI (error 99). No screenshots/click used.
- Next API-only: trigger login flow programmatically (e.g. hook/emulate native cookie bridge or call activity/intent for WebView login) or auth-ticket exchange. Phone now healthy.
