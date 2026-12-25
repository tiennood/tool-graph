# NEW DISCOVERY (goal round 13): Delta has on-device Autoexecute folder + config!
- /sdcard/Delta dirs: Autoexecute, Scripts, Workspace, Crashes, Internals/{Settings,Secured,Cache,Assets}
- /sdcard/Delta/Internals/Settings/.deltaconfig.json = {"FocusBlur":true,"ScriptImages":true,"Theme":"Default","FPSCap":"60","Sidebar":true,"ShowStats":true,"AutoExecute":true,"AntiAFK":false,"ConsoleRedirection":true,"LocaleId":"vi"} -> AutoExecute TRUE already, ConsoleRedirection true.
- Autoexecute dir empty currently; Scripts, Workspace empty.
- Internals/Secured/DEV_README.txt explains allowrobux/disableantiscam/allowteleports files: join game creates user_id file, copy into allowrobux etc.
# So Delta executor likely automatically executes every .lua file placed in /sdcard/Delta/Autoexecute (or enables AutoExecute toggle). We can drop marker script there via adb + relaunch app/join game -> check logcat for marker / ConsoleRedirection output!
