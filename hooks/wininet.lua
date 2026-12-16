-- Editable WinINet hooks. Handle allocation and last-error state remain in C++.
local function register(name, argc, override, fn)
    torito.hook('wininet!' .. name, {argc = argc, override = 'hook_' .. override}, fn)
end
local function stub(p)
    p:log_hook(torito.CAT.NONE, 'wininet stub -> TRUE')
    return 1
end
register('FtpPutFileA', 5, 'wininetStub', stub)
for _, suffix in ipairs({'A', 'W'}) do
    register('InternetConfirmZoneCrossing' .. suffix, 4, 'wininetStub', stub)
    register('HttpEndRequest' .. suffix, 4, 'HttpEndRequest', function(p)
        p:log_hook(torito.CAT.NONE, string.format('HttpEndRequest(hRequest: 0x%X) -> TRUE (stub)', p:get_arg(0)))
        return 1
    end)
    register('HttpSendRequestEx' .. suffix, 5, 'HttpSendRequestEx', function(p)
        p:log_hook(torito.CAT.NETWORK, string.format('HttpSendRequestEx(hRequest: 0x%X) -> TRUE (stub)', p:get_arg(0)))
        return 1
    end)
    register('InternetCrackUrl' .. suffix, 4, 'InternetCrackUrl' .. suffix, function(p)
        local ptr = p:get_arg(0)
        local url = ptr ~= 0 and (suffix == 'A' and p:read_string(ptr, 1024) or p:read_wstring(ptr, 1024)) or ''
        p:log_hook(torito.CAT.NONE, string.format('InternetCrackUrl%s(url: "%s") -> TRUE (stub)', suffix, url))
        return 1
    end)
end
for _, suffix in ipairs({'', 'A', 'W'}) do
    register('HttpAddRequestHeaders' .. suffix, 4, 'HttpAddRequestHeaders', function(p)
        local ptr = p:get_arg(1)
        local headers = ptr ~= 0 and p:read_string(ptr, 1024) or ''
        p:log_hook(torito.CAT.NONE, string.format('HttpAddRequestHeaders(hRequest: 0x%X, headers: "%s") -> TRUE', p:get_arg(0), headers))
        return 1
    end)
end
register('HttpSendRequestA', 5, 'HttpSendRequestA', function(p)
    local h, ptr = p:get_arg(0), p:get_arg(1)
    local headers = ptr ~= 0 and p:read_string(ptr, 1024) or ''
    p:log_hook(torito.CAT.NETWORK, string.format('HttpSendRequestA(hRequest: 0x%X, headers: "%s") -> TRUE (stub)', h, headers))
    p:telemetry(torito.CAT.NETWORK, string.format('HttpSendRequestA hRequest=0x%X', h), {api='HttpSendRequestA', headers=headers}, 0)
    return 1
end)
register('HttpSendRequestW', 5, 'HttpSendRequestW', function(p)
    local h = p:get_arg(0)
    p:log_hook(torito.CAT.NETWORK, string.format('HttpSendRequestW(hRequest: 0x%X) -> TRUE (stub)', h))
    p:telemetry(torito.CAT.NETWORK, string.format('HttpSendRequestW hRequest=0x%X', h), {api='HttpSendRequestW'}, 0)
    return 1
end)
register('InternetCloseHandle', 1, 'InternetCloseHandle', function(p)
    p:log_hook(torito.CAT.NONE, string.format('InternetCloseHandle(hInternet: 0x%X) -> TRUE', p:get_arg(0)))
    return 1
end)
register('InternetGetConnectedState', 2, 'InternetGetConnectedState', function(p)
    p:log_hook(torito.CAT.NETWORK, 'InternetGetConnectedState() -> FALSE (not connected)')
    return 0
end)
register('InternetSetOptionA', 4, 'InternetSetOptionA', function(p)
    p:log_hook(torito.CAT.NONE, string.format('InternetSetOptionA(hInternet: 0x%X, dwOption: %d) -> TRUE (stub)', p:get_arg(0), p:get_arg(1) & 0xffffffff))
    return 1
end)
register('InternetReadFileExA', 4, 'InternetReadFileExA', function(p)
    p:log_hook(torito.CAT.NETWORK, string.format('InternetReadFileExA(hFile: 0x%X) -> TRUE, stub', p:get_arg(0)))
    return 1
end)
-- Reads immediately reach end of file; writes report all bytes accepted without sending them.
register('InternetReadFile', 4, 'InternetReadFile', function(p)
    local h, n, out = p:get_arg(0), p:get_arg(2) & 0xffffffff, p:get_arg(3)
    if out ~= 0 then p:write_u32(out, 0) end
    p:log_hook(torito.CAT.NETWORK, string.format('InternetReadFile(hFile: 0x%X, dwBytesToRead: %d) -> TRUE, 0 bytes', h, n))
    p:telemetry(torito.CAT.NETWORK, string.format('InternetReadFile %d bytes', n), {api='InternetReadFile', handle=h, requested=n}, 0)
    return 1
end)
register('InternetWriteFile', 4, 'InternetWriteFile', function(p)
    local h, buffer, n, out = p:get_arg(0), p:get_arg(1), p:get_arg(2) & 0xffffffff, p:get_arg(3)
    if out ~= 0 then p:write_u32(out, n) end
    p:log_hook(torito.CAT.NETWORK, string.format('InternetWriteFile(hFile: 0x%X, dwBytes: %d) -> TRUE (stub)', h, n))
    p:telemetry(torito.CAT.NETWORK, string.format('InternetWriteFile %d bytes', n), {api='InternetWriteFile', handle=h, size=n}, buffer)
    return 1
end)

-- These hooks use snapshot-sensitive process state. The wrapper leaves their C++ behavior intact.
for _, name in ipairs({
    'InternetOpenA', 'InternetOpenW', 'InternetConnectA', 'InternetConnectW',
    'HttpOpenRequestA', 'HttpOpenRequestW', 'InternetOpenUrlA', 'InternetOpenUrlW',
    'HttpQueryInfoA', 'HttpQueryInfoW',
}) do
    torito.wrap('wininet!' .. name, function(p) return p:original() end)
end
