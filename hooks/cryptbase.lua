-- The generator keeps state in C++; its wrapper is editable without changing that state.
torito.wrap("cryptbase!SystemFunction036", function(proc) return proc:original() end)

-- Encryption and decryption are matching no-ops without a process crypto key model.
for _, suffix in ipairs({"040", "041"}) do
    local api = "SystemFunction" .. suffix
    torito.hook("cryptbase!" .. api, {argc=3, override="hook_systemFunction" .. suffix}, function(proc)
        local memory = proc:get_arg(0)
        local length = proc:get_arg(1) & 0xffffffff
        local flags = proc:get_arg(2) & 0xffffffff
        proc:log_hook(torito.CAT.ANTI_ANALYSIS, string.format("%s(Memory: 0x%X, MemoryLength: %d, OptionFlags: 0x%X) -> NT Status: 0x0 (STATUS_SUCCESS, no-op)", api, memory, length, flags))
        return 0
    end)
end
