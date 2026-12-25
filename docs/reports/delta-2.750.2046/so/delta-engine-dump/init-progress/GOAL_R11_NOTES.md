# Goal round 11/256:
- Rechecked loader functions: 0x31bcd04/0x31bc784 have no BL/B callers and no RELATIVE pointer refs in lib; they're likely local lambdas/tail-called via PLT-like thunk or compiler outlined blocks reached via fallthrough from a dispatcher. Caller to discover requires tracing at runtime when they are hit (hook 0x31bcd04/0x31bc784) but hooking loader crashed earlier at 0x31bd27c; not attempted again.
- State: Delta pid 26646 in Adopt Me, endfu auto-logged-in, frida-server167 running 27043. API-only login+join verified. No closure API yet.
