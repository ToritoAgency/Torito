-- Editable base implementations of the stateless Winsock stubs.
local network = torito.CAT.NETWORK
local function bind(proc)
    proc:log_hook(network, string.format("bind(s: 0x%X) -> 0 (success)", proc:get_arg(0)))
    return 0
end
torito.hook("ws2_32!bind", {argc = 3, override = "hook_bind"}, bind)
torito.hook("ws2_32!Bind", {argc = 3, override = "hook_bind"}, bind)

local function swap32(proc)
    local v = proc:get_arg(0) & 0xFFFFFFFF
    local swapped = ((v & 0xFF) << 24) | ((v & 0xFF00) << 8) | ((v >> 8) & 0xFF00) | ((v >> 24) & 0xFF)
    proc:log_hook(torito.CAT.NONE, string.format("byte_swap(value: 0x%X) -> Swapped: 0x%X", v, swapped))
    return swapped
end
local function swap16(proc)
    local v = proc:get_arg(0) & 0xFFFF
    local swapped = ((v >> 8) | (v << 8)) & 0xFFFF
    proc:log_hook(torito.CAT.NONE, string.format("byte_swap(value: 0x%X) -> Swapped: 0x%X", v, swapped))
    return swapped
end
for _, name in ipairs({"htonl", "ntohl"}) do torito.hook("ws2_32!" .. name, {argc = 1, override = "hook_htonl"}, swap32) end
for _, name in ipairs({"htons", "ntohs"}) do torito.hook("ws2_32!" .. name, {argc = 1, override = "hook_htons"}, swap16) end

torito.hook("ws2_32!inet_addr", {argc = 1, override = "hook_inet_addr"}, function(proc)
    local ptr = proc:get_arg(0)
    local dotted = ptr ~= 0 and proc:read_string(ptr, 0x1000000) or ""
    local addr, octet, value, valid = 0, 0, 0, true
    for c in (dotted .. "."):gmatch("[\0-\255]") do
        if c == "." then
            if octet >= 4 then valid = false; break end
            addr = addr | ((value & 0xFF) << (octet * 8))
            octet, value = octet + 1, 0
        elseif c >= "0" and c <= "9" then value = value * 10 + tonumber(c)
        else valid = false; break end
    end
    if not valid or octet ~= 4 then addr = 0 end
    proc:log_hook(torito.CAT.NONE, string.format('inet_addr(cp: 0x%X ("%s")) -> 0x%X', ptr, dotted, addr))
    return addr
end)

torito.hook("ws2_32!ioctlsocket", {argc = 3, override = "hook_ioctlsocket"}, function(proc)
    proc:log_hook(network, string.format("ioctlsocket(s: 0x%X, cmd: 0x%X) -> 0 (success)", proc:get_arg(0), proc:get_arg(1) & 0xFFFFFFFF))
    return 0
end)
local function listen(proc)
    local s, backlog = proc:get_arg(0), proc:get_arg(1) & 0xFFFFFFFF
    proc:log_hook(network, string.format("listen(s: 0x%X, backlog: %d) -> 0 (success)", s, backlog))
    proc:telemetry(network, string.format("listen on socket 0x%X", s), {api = "listen", socket = s, backlog = backlog}, 0)
    return 0
end
for _, name in ipairs({"listen", "Listen"}) do torito.hook("ws2_32!" .. name, {argc = 2, override = "hook_listen"}, listen) end

torito.hook("ws2_32!select", {argc = 5, override = "hook_select"}, function(proc)
    proc:log_hook(network, string.format("select(nfds: %d) -> 0 (timeout)", proc:get_arg(0) & 0xFFFFFFFF))
    return 0
end)
torito.hook("ws2_32!setsockopt", {argc = 5, override = "hook_setsockopt"}, function(proc)
    proc:log_hook(network, string.format("setsockopt(s: 0x%X, level: %d, optname: %d) -> 0 (success)", proc:get_arg(0), proc:get_arg(1) & 0xFFFFFFFF, proc:get_arg(2) & 0xFFFFFFFF))
    return 0
end)
torito.hook("ws2_32!WSACleanup", {argc = 0, override = "hook_wsaCleanup"}, function(proc)
    proc:log_hook(torito.CAT.NONE, "WSACleanup() -> Return: 0")
    return 0
end)
torito.hook("ws2_32!WSAIoctl", {argc = 9, override = "hook_WSAIoctl"}, function(proc)
    proc:log_hook(network, string.format("WSAIoctl(s: 0x%X, dwIoControlCode: 0x%X) -> 0 (success, stub)", proc:get_arg(0), proc:get_arg(1) & 0xFFFFFFFF))
    return 0
end)
local function send(proc)
    proc:log_hook(network, string.format("WSASend(s: 0x%X) -> 0 (success, stub)", proc:get_arg(0)))
    return 0
end
torito.hook("ws2_32!WSASend", {argc = 7, override = "hook_WSASend"}, send)
torito.hook("ws2_32!WSASendTo", {argc = 9, override = "hook_WSASend"}, send)
torito.hook("ws2_32!WSASendMsg", {argc = 6, override = "hook_WSASend"}, send)
-- The first four WSADATA bytes contain the requested and high versions; the rest is zero.
torito.hook("ws2_32!WSAStartup", {argc = 2, override = "hook_wsaStartup"}, function(proc)
    local version, ptr = proc:get_arg(0), proc:get_arg(1)
    if ptr ~= 0 then
        local lo, hi = version & 0xFF, (version >> 8) & 0xFF
        proc:write_bytes(ptr, string.char(lo, hi, lo, hi) .. string.rep("\0", 396))
    end
    proc:log_hook(torito.CAT.NONE, string.format("WSAStartup(wVersionRequested: 0x%X, lpWSAData: 0x%X) -> Return: 0", version, ptr))
    return 0
end)
