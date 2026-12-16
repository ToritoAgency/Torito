-- Editable trace and event access stubs.
local function hook(api, argc, fn)
    torito.hook('sechost!' .. api, {argc=argc, override='hook_' .. api:sub(1,1):lower() .. api:sub(2)}, fn)
end
for _, c in ipairs({
    {'CloseTrace',1}, {'ControlTraceA',4}, {'ControlTraceW',4}, {'EnableTraceEx2',8},
    {'OpenTraceA',1}, {'OpenTraceW',1}, {'QueryAllTracesA',3}, {'QueryAllTracesW',3},
    {'StartTraceA',3}, {'StartTraceW',3}, {'StopTraceA',3}, {'StopTraceW',3},
}) do
    hook(c[1], c[2], function(p)
        p:log_hook(torito.CAT.ANTI_ANALYSIS, c[1] .. '(...) -> ERROR_ACCESS_DENIED')
        return 5
    end)
end
hook('EventAccessControl', 5, function(p)
    local guid, operation, sid, rights, allow = p:get_arg(0), p:get_arg(1) & 0xFFFFFFFF, p:get_arg(2), p:get_arg(3) & 0xFFFFFFFF, p:get_arg(4) ~= 0
    local status = guid == 0 and 87 or 0
    p:log_hook(torito.CAT.NONE, string.format('EventAccessControl(Guid: 0x%X, Operation: %d, Sid: 0x%X, Rights: 0x%X, AllowOrDeny: %s) -> Error code: %d', guid, operation, sid, rights, tostring(allow), status))
    return status
end)
hook('EventAccessRemove', 1, function(p)
    local guid = p:get_arg(0)
    local status = guid == 0 and 87 or 0
    p:log_hook(torito.CAT.NONE, string.format('EventAccessRemove(Guid: 0x%X) -> Error code: %d', guid, status))
    return status
end)
