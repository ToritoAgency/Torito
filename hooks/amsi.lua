-- Stateless built-in AMSI hook. Guest state remains in the emulator.
torito.hook("amsi!AmsiScanBuffer", { argc = 6, override = "hook_amsiScanBuffer" }, function(proc)
    local ctx, buffer, length = proc:get_arg(0), proc:get_arg(1), proc:get_arg(2)
    local name_addr, session, result = proc:get_arg(3), proc:get_arg(4), proc:get_arg(5)
    local name = name_addr ~= 0 and proc:read_wstring(name_addr, 1024) or ""
    proc:log_hook(torito.CAT.MODULE, string.format(
        'AmsiScanBuffer(amsiContext: 0x%X, buffer: 0x%X, length: %d, contentName: 0x%X ("%s"), amsiSession: 0x%X, result: 0x%X) -> HRESULT: 0x0 (AMSI_RESULT_CLEAN)',
        ctx, buffer, length, name_addr, name, session, result))
    proc:telemetry(torito.CAT.MODULE, string.format('AmsiScanBuffer "%s" (%d bytes)', name, length),
        {api = "AmsiScanBuffer", contentName = name, size = length}, buffer)
    if buffer ~= 0 and length > 0 then proc:dump_memory(buffer, length, "AmsiScanBuffer content") end
    if result ~= 0 then proc:write_u32(result, 0) end
    return 0
end)
