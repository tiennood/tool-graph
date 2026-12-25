local s = string.format("num=%d hex=%x", 255, 255)
print(s, string.upper("abc"), string.rep("x", 3))
local t = {5, 3, 9, 1}
table.sort(t)
print(table.concat(t, ","))
print(math.floor(3.7), math.max(1, 7, 2), math.sqrt(16))
local mt = { __add = function(a, b) return a.v + b.v end }
local a = setmetatable({v = 4}, mt)
local b = setmetatable({v = 6}, mt)
print("meta", a + b, rawget(a, "v"), rawequal(a, a))
local co = coroutine.create(function(x) local y = coroutine.yield(x + 1); return y * 2 end)
local ok, v = coroutine.resume(co, 10)
print("co", ok, v)
local ok2, v2 = coroutine.resume(co, 21)
print("co2", ok2, v2)
print("bit", bit32.bxor(5, 3), bit32.lshift(1, 4))
local f = loadstring and loadstring("return 6 * 7") or nil
print("load", f and f() or "nil")
print("xpcall", xpcall(function() error("E") end, function(m) return "caught:" .. tostring(m) end))