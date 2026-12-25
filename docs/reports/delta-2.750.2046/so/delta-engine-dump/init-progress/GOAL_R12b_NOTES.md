# Goal round 12/256 (new objective wording "cấm đi sai hướng"):
- Confirmed libroblox non-JNI exports: only __start/__stop section markers, CrashpadHandlerMain, FMOD/GameActivity JNI; no lua/executor exports. engine only zstd JNI + JNI_OnLoad.
- Live Delta pid 26646 in game; libroblox base 0x7869248000, engine base 0x789e6ad000 with rw ranges 0x789f8b2000 (237568B), 0x789f8ec000 (61440B).
- Still no path to run Luau source: loader lambdas 0x31bc784/0x31bcd04 have no direct callers; alternatives (JNI script APIs, bytecode hijack/Proto patch) assessed as not viable quickly.
