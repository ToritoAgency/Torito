-- Stateless kernel32 bases. Stateful thread, FLS and identity hooks remain in C++.
local function base(name, argc, override, fn)
    torito.hook("kernel32!" .. name, {argc=argc, override=override}, fn)
end
local function fixed(name, argc, override, category, message, value)
    base(name, argc, override, function(proc)
        proc:log_hook(category, message)
        return value
    end)
end
fixed("AreFileApisANSI", 0, "hook_areFileApisANSI", torito.CAT.NONE, "AreFileApisANSI() -> Return value: 0x0", 0)
torito.hook("kernelbase!AreFileApisANSI", {argc=0, override="hook_areFileApisANSI"}, function(proc)
    proc:log_hook(torito.CAT.NONE, "AreFileApisANSI() -> Return value: 0x0")
    return 0
end)
for _, name in ipairs({"DecodePointer", "EncodePointer"}) do
    local verb = name == "DecodePointer" and "Decoded" or "Encoded"
    base(name, 1, "hook_" .. name:sub(1,1):lower() .. name:sub(2), function(proc)
        local p = proc:get_arg(0)
        proc:log_hook(torito.CAT.NONE, string.format("%s(Ptr: 0x%X) -> %s pointer: 0x%X", name, p, verb, p))
        return p
    end)
end
for _, name in ipairs({"DecryptFileA", "DecryptFileW", "EncryptFileA", "EncryptFileW"}) do
    local argc = name:sub(1, 7) == "Decrypt" and 2 or 1
    base(name, argc, "hook_" .. name:sub(1,1):lower() .. name:sub(2), function(proc)
        local p = proc:get_arg(0)
        local file = p == 0 and "" or (name:sub(-1) == "W" and proc:read_wstring(p, 1024) or proc:read_string(p, 1024))
        proc:log_hook(torito.CAT.MEMORY, string.format('%s(lpFileName: "%s") -> Success: 1 (stub)', name, file))
        proc:telemetry(torito.CAT.MEMORY, string.format('%s "%s"', name, file), {api=name, file=file}, 0)
        return 1
    end)
end
for _, name in ipairs({"EnumCalendarInfoA", "EnumCalendarInfoW", "EnumTimeFormatsA", "EnumTimeFormatsW"}) do
    local calendar = name:find("Calendar") ~= nil
    fixed(name, calendar and 4 or 3, "hook_" .. name:sub(1,1):lower() .. name:sub(2), torito.CAT.ANTI_ANALYSIS,
        name .. "(...) -> Success: 1 (0 " .. (calendar and "calendars" or "formats") .. " enumerated)", 1)
end
base("EnumSystemFirmwareTables", 3, "hook_enumSystemFirmwareTables", function(proc)
    proc:log_hook(torito.CAT.ANTI_ANALYSIS, string.format("EnumSystemFirmwareTables(FirmwareTableProviderSignature: 0x%X, pFirmwareTableEnumBuffer: 0x%X, BufferSize: %d) -> 0", proc:get_arg(0) & 0xffffffff, proc:get_arg(1), proc:get_arg(2) & 0xffffffff))
    return 0
end)
base("EnumSystemLocalesA", 2, "hook_enumSystemLocalesA", function(proc)
    proc:log_hook(torito.CAT.ANTI_ANALYSIS, string.format("EnumSystemLocalesA(lpLocaleEnumProc: 0x%X, dwFlags: 0x%X) -> Success: 1 (0 locales enumerated, callback not invoked)", proc:get_arg(0), proc:get_arg(1) & 0xffffffff))
    return 1
end)
local function flsFree(proc)
    proc:log_hook(torito.CAT.NONE, string.format("FlsFree(dwFlsIndex: %d) -> Success: 1", proc:get_arg(0) & 0xffffffff))
    return 1
end
base("FlsFree", 1, "hook_flsFree", flsFree)
torito.hook("kernelbase!FlsFree", {argc=1, override="hook_flsFree"}, flsFree)
fixed("FlushEfsCache", 1, "hook_flushEfsCache", torito.CAT.ANTI_ANALYSIS, "FlushEfsCache(...) -> Success: 1", 1)
fixed("GetACP", 0, "hook_getACP", torito.CAT.NONE, "GetACP() -> Code page: 1252", 1252)
fixed("GetConsoleOutputCP", 0, "hook_getConsoleOutputCP", torito.CAT.NONE, "GetConsoleOutputCP() -> Code page: 437", 437)
fixed("GetCurrentProcess", 0, "hook_getCurrentProcess", torito.CAT.NONE, "GetCurrentProcess() -> -1 (pseudo-handle)", -1)
fixed("GetCurrentThread", 0, "hook_getCurrentThread", torito.CAT.NONE, "GetCurrentThread() -> -2 (pseudo-handle)", -2)
base("GetDiskFreeSpaceA", 5, "hook_getDiskFreeSpaceA", function(proc)
    for i, value in ipairs({8, 512, 0x2000000, 0x4000000}) do
        local p = proc:get_arg(i)
        if p ~= 0 then proc:write_u32(p, value) end
    end
    proc:log_hook(torito.CAT.ANTI_ANALYSIS, "GetDiskFreeSpaceA() -> Success: 1 (67108864 total clusters, 33554432 free)")
    return 1
end)
for _, name in ipairs({"ExitThread", "FlsAlloc", "FlsGetValue", "FreeLibraryAndExitThread", "GetCurrentProcessId", "GetCurrentThreadId"}) do
    torito.wrap("kernel32!" .. name, function(proc) return proc:original() end)
end
torito.wrap("kernelbase!FlsAlloc", function(proc) return proc:original() end)
torito.wrap("kernelbase!FlsGetValue", function(proc) return proc:original() end)

-- C runtime startup
local function both(name, argc, override, fn)
    torito.hook("kernel32!" .. name, {argc=argc, override=override}, fn)
    torito.hook("kernelbase!" .. name, {argc=argc, override=override}, fn)
end
local function fail(proc, message, error)
    proc:set_last_error(error)
    proc:log_hook(torito.CAT.NONE, message)
    return 0
end

both("GetVersionExW", 1, "hook_getVersionExW", function(proc)
    local info = proc:get_arg(0)
    local size = info == 0 and 0 or proc:read_u32(info)
    -- Accept OSVERSIONINFOW and OSVERSIONINFOEXW; 122 is ERROR_INSUFFICIENT_BUFFER.
    if size ~= 0x114 and size ~= 0x11C then
        return fail(proc, string.format("GetVersionExW(lpVersionInformation: 0x%X) -> Success: 0", info), 122)
    end
    -- Values come from KUSER_SHARED_DATA, as for GetVersionExA; szCSDVersion is empty
    local shared = 0x7FFE0000
    local major, minor, build = proc:read_u32(shared + 0x26C), proc:read_u32(shared + 0x270), proc:read_u32(shared + 0x260)
    proc:write_bytes(info + 4, string.pack("<I4I4I4I4I2", major, minor, build, 2, 0))
    if size == 0x11C then
        local product = proc:read_bytes(shared + 0x268, 1) ~= "\0" and proc:read_u32(shared + 0x264) or 0
        proc:write_bytes(info + 0x114, string.pack("<I2I2I2I1I1", 0, 0, proc:read_u32(shared + 0x2D0) & 0xFFFF, product & 0xFF, 0))
    end
    proc:log_hook(torito.CAT.ANTI_ANALYSIS, string.format("GetVersionExW(lpVersionInformation: 0x%X) -> Success: 1 (%d.%d.%d)", info, major, minor, build))
    return 1
end)

both("InitializeCriticalSectionAndSpinCount", 2, "hook_initializeCriticalSectionAndSpinCount", function(proc)
    local section, spin = proc:get_arg(0), proc:get_arg32(1) & 0x00FFFFFF
    local message = string.format("InitializeCriticalSectionAndSpinCount(lpCriticalSection: 0x%X, dwSpinCount: %d)", section, spin)
    -- DebugInfo, LockCount, RecursionCount, OwningThread, LockSemaphore, SpinCount
    local layout = proc:is_64() and "<i8i4i4i8i8i8" or "<i4i4i4i4i4i4"
    if section == 0 or not proc:write_bytes(section, string.pack(layout, -1, -1, 0, 0, 0, spin)) then
        return fail(proc, message .. " -> Success: 0", 87)
    end
    proc:log_hook(torito.CAT.SYNC, message .. " -> Success: 1")
    return 1
end)

both("LCMapStringW", 6, "hook_lCMapStringW", function(proc)
    local flags, source, count = proc:get_arg32(1), proc:get_arg(2), proc:get_arg32(3)
    local destination, capacity = proc:get_arg(4), proc:get_arg32(5)
    local message = string.format("LCMapStringW(dwMapFlags: 0x%X, lpSrcStr: 0x%X, cchSrc: %d, lpDestStr: 0x%X, cchDest: %d)",
        flags, source, count, destination, capacity)
    local function reject(error) return fail(proc, message .. " -> Characters written: 0", error) end
    -- Only case mapping (with or without linguistic casing) is modelled
    local upper, lower = flags & 0x200 ~= 0, flags & 0x100 ~= 0
    if flags & ~0x01000300 ~= 0 or upper == lower then return reject(1004) end
    local limit = 0x10000
    local text
    if count >= 0x80000000 then -- negative: null-terminated, terminator included
        local parts = {}
        repeat
            local unit = proc:read_bytes(source + 2 * #parts, 2)
            if #unit ~= 2 or #parts >= limit then return reject(87) end
            parts[#parts + 1] = unit
        until unit == "\0\0"
        text = table.concat(parts)
    else
        if count == 0 or count > limit then return reject(87) end
        text = proc:read_bytes(source, 2 * count)
        if #text ~= 2 * count then return reject(87) end
    end
    local length = #text // 2
    if capacity ~= 0 then
        if capacity < length then return reject(122) end
        if destination == 0 or not proc:write_bytes(destination, torito.map_case(text, upper)) then return reject(87) end
    end
    proc:log_hook(torito.CAT.NONE, string.format("%s -> Characters written: %d", message, length))
    return length
end)
