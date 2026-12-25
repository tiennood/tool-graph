# Goal round 3/256 (round 28) - 23:27-23:36

## BREAKTHROUGH: engine globals populate AFTER joining game on fresh pid!
- Fresh launch pid 18174 (am start LauncherAliasMain) -> DID_LOG_IN SwiftSolar9g5y.
- In login/home state, libzstd bss tail 0x1245569 was zeros (no getgenv).
- After deep link join placeId 1818 (GameLoaded), scanned libzstd rw: engine string table IS POPULATED:
  - "getgenv" @ 0x1245569, "getcallingscript","getscriptfromthread","isexecutorclosure","is_delta_closure","isdeltafunction","is_executor_closure",
  - "loadstring" @0x1240f81, "hookfunction" @0x1240fa1, "DeltaSignal" @0x1243209, "request","http_request","setclipboard","setfpscap","gethwid","getfflag","setfflag","glooperror",
  - "getrawmetatable","setrawmetatable","getnamecallmethod","setnamecallmethod","fireclickdetector","firetouchinterest","fireproximityprompt","sethiddenproperty","getinstances","gethui","getnilinstances","saveinstance","queue_on_teleport","identifyexecutor","getexecutorname","readfile","listfiles","isreadonly","iswritable","getscriptbytecode","getscriptclosure","getscripthash","getscripts","iscorescript","isgamescriptconnection","generatekey".
- So Delta executor engine DOES initialize on this phone once game loads (nativeStart path works!). Earlier pid 12489 was stale logged-in home→we checked before join? Actually earlier join on 12489 happened, but maybe engine init only on fresh process join. Now confirmed working engine in-game on pid 18174.
- Still no "autoexec"/"executescript"/"runautoexec"/"Welcome Back"/"is_unlocked" strings in libzstd any protection. Autoexecute marker still NOT executed (no log/crash).
- Threads 140 in-game.
