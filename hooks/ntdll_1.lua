-- Stateless native API stubs. The override names match the legacy hooks.
local fixed = {
    {"DbgUiWaitStateChange", 2, "dbgUiWaitStateChange", torito.CAT.ANTI_ANALYSIS, "DbgUiWaitStateChange(...) -> STATUS_UNSUCCESSFUL (no debug object attached)", 0xC0000001},
    {"NtContinue", 2, "ntContinue", torito.CAT.THREAD, "NtContinue(...) -> NT Status: 0x0", 0},
    {"NtContinueEx", 2, "ntContinueEx", torito.CAT.THREAD, "NtContinueEx(...) -> NT Status: 0x0", 0},
    {"NtCreateThread", 8, "ntCreateThread", torito.CAT.THREAD, "NtCreateThread() -> NT Status: 0xC00000BB (not emulated, use NtCreateThreadEx)", 0xC00000BB},
    {"NtOpenTransaction", 3, "ntOpenTransaction", torito.CAT.PROCESS, "NtOpenTransaction(...) -> STATUS_OBJECT_NAME_NOT_FOUND", 0xC0000034},
    {"NtQueryLicenseValue", 5, "ntQueryLicenseValue", torito.CAT.ANTI_ANALYSIS, "NtQueryLicenseValue(...) -> STATUS_OBJECT_NAME_NOT_FOUND", 0xC0000034},
}
for _, c in ipairs(fixed) do
    torito.hook("ntdll!" .. c[1], {argc=c[2], override="hook_" .. c[3]}, function(proc)
        proc:log_hook(c[4], c[5])
        return c[6]
    end)
end
for _, c in ipairs({{"NtLoadKey", 2}, {"NtLoadKey2", 3}, {"NtLoadKeyEx", 8}}) do
    local name = c[1]
    torito.hook("ntdll!" .. name, {argc=c[2], override="hook_" .. name:gsub("^N", "n")}, function(proc)
        proc:log_hook(torito.CAT.REGISTRY, name .. "(...) -> STATUS_ACCESS_DENIED (hive persistence unsupported)")
        return 0xC0000022
    end)
end
for _, name in ipairs({"NtQueryDefaultUILanguage", "NtQueryInstallUILanguage"}) do
    torito.hook("ntdll!" .. name, {argc=1, override="hook_" .. name:gsub("^N", "n")}, function(proc)
        local p = proc:get_arg(0)
        if p ~= 0 then proc:write_bytes(p, "\x09\x04") end
        proc:log_hook(torito.CAT.ANTI_ANALYSIS, name .. "() -> LangId: 0x409")
        return 0
    end)
end
for _, c in ipairs({{"NtPowerInformation", 0, 3, 4}, {"NtQueryInformationThread", 1, 2, 3}}) do
    local name = c[1]
    torito.hook("ntdll!" .. name, {argc=5, override="hook_" .. name:gsub("^N", "n")}, function(proc)
        local level = proc:get_arg(c[2]) & 0xffffffff
        local p, length = proc:get_arg(c[3]), proc:get_arg(c[4]) & 0xffffffff
        if p ~= 0 and length > 0 and length <= 64 * 1024 * 1024 then proc:write_bytes(p, string.rep("\0", length)) end
        local label = name == "NtPowerInformation" and "InformationLevel" or "ThreadInformationClass"
        proc:log_hook(torito.CAT.ANTI_ANALYSIS, string.format("%s(%s: %d) -> NT Status: 0x0", name, label, level))
        return 0
    end)
end
torito.hook("ntdll!NtQueryDirectoryObject", {argc=7, override="hook_ntQueryDirectoryObject"}, function(proc)
    proc:log_hook(torito.CAT.HANDLE, string.format("NtQueryDirectoryObject(DirectoryHandle: 0x%X) -> NT Status: 0x8000001A (STATUS_NO_MORE_ENTRIES)", proc:get_arg(0)))
    return 0x8000001A
end)
for _, c in ipairs({{"EtwEventSetInformation", 4, "etwEventSetInformation"}, {"EtwEventUnregister", 1, "etwEventUnregister"}}) do
    torito.hook("ntdll!" .. c[1], {argc=c[2], override="hook_" .. c[3]}, function(proc)
        local handle = proc:get_arg(0)
        local status = handle == 0 and 87 or 0
        local message
        if c[2] == 4 then
            message = string.format("EtwEventSetInformation(RegHandle: 0x%X, InformationClass: %d, EventInformation: 0x%X, InformationLength: %d) -> Error code: %d", handle, proc:get_arg(1) & 0xffffffff, proc:get_arg(2), proc:get_arg(3) & 0xffffffff, status)
        else
            message = string.format("EtwEventUnregister(RegHandle: 0x%X) -> Error code: %d", handle, status)
        end
        proc:log_hook(torito.CAT.NONE, message)
        return status
    end)
end

-- These implementations use process or system state that is not exposed to Lua.
for _, name in ipairs({
    "EtwEventRegister", -- process registration-handle counter
    "NtAddAtomEx", -- process atom table
    "NtOpenEvent", "NtOpenMutant", -- named synchronization objects
    "NtOpenSection", -- process named sections
    "NtQueryInformationProcess", -- guest architecture determines buffer layout
}) do
    torito.wrap("ntdll!" .. name, function(proc) return proc:original() end)
end

for _, c in ipairs({{"NtCreateProcess", 8}, {"NtCreateProcessEx", 9}, {"NtCreateUserProcess", 11}}) do
    torito.hook("ntdll!" .. c[1], {argc=c[2], override="hook_ntCreateProcess"}, function(proc)
        proc:log_hook(torito.CAT.PROCESS, "NtCreateProcess/NtCreateProcessEx/NtCreateUserProcess/RtlCreateUserProcess() -> NT Status: 0xC00000BB (unsupported; child process creation is not emulated)")
        proc:telemetry(torito.CAT.PROCESS, "NtCreateProcess (unsupported)", {api="NtCreateProcess", emulated=false, supported=false})
        return 0xC00000BB
    end)
end
torito.hook("ntdll!NtDelayExecution", {argc=2, override="hook_ntDelayExecution"}, function(proc)
    local alertable, delay = proc:get_arg(0) ~= 0, proc:get_arg(1)
    proc:log_hook(torito.CAT.ANTI_ANALYSIS, string.format("NtDelayExecution(Alertable: %s, DelayInterval: %d) -> 0x0 (no-op)", tostring(alertable), delay))
    proc:telemetry(torito.CAT.ANTI_ANALYSIS, string.format("NtDelayExecution(%d)", delay), {api="NtDelayExecution", technique="sleep_evasion", delay=delay})
    return 0
end)
