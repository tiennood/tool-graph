# Goal round 12/256:
- Read upstream luaF_newCclosure: allocates Closure via luaM_newgco sizeCclosure(nelems), luaC_init(L,c,LUA_TFUNCTION), c->isC=1, c->env=e, nupvalues, stacksize=LUA_MINSTACK, c.f=NULL. Roblox fork likely differs.
- Considered forging fake CClosure in Frida memory + luaD_call with shellcode f(L) (could push numbers via L->top@0x28 and return) — proves call capability but cannot run Luau source without luau_load/luaS_newlstr; not pursued.
- Status unchanged: no script execution path; API login+join verified.
