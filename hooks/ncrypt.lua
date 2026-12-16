-- Editable, stateless ncrypt base hooks. Handle allocation remains in C++.
local function u32(n) return n & 0xFFFFFFFF end

-- These hooks copy input bytes without checking the supplied output capacity.
for _, api in ipairs({"NCryptDecrypt", "NCryptEncrypt"}) do
    torito.hook("ncrypt!" .. api, { argc = 8, override = "hook_n" .. api:sub(2) }, function(proc)
        local key, input, size = proc:get_arg(0), proc:get_arg(1), u32(proc:get_arg(2))
        local output, result = proc:get_arg(4), proc:get_arg(6)
        if output ~= 0 and input ~= 0 and size > 0 and size <= 64 * 1024 * 1024 then
            local chunks = {}
            for offset = 0, size - 1, 16 * 1024 * 1024 do
                local count = math.min(size - offset, 16 * 1024 * 1024)
                local bytes = proc:read_bytes(input + offset, count)
                if #bytes ~= count then chunks = nil; break end
                chunks[#chunks + 1] = bytes
            end
            if chunks and proc:try_write_bytes(output, table.concat(chunks)) and result ~= 0 then
                proc:try_write_u32(result, size)
            end
        end
        proc:log_hook(torito.CAT.MEMORY, string.format("%s(hKey: 0x%X, cbInput: %d) -> Status: 0x0", api, key, size))
        proc:telemetry(torito.CAT.MEMORY, string.format("%s %d bytes", api, size), {api = api, key = key, size = size}, input)
        return 0
    end)
end

torito.hook("ncrypt!NCryptFinalizeKey", { argc = 2, override = "hook_nCryptFinalizeKey" }, function(proc)
    local key = proc:get_arg(0)
    proc:log_hook(torito.CAT.NONE, string.format("NCryptFinalizeKey(hKey: 0x%X) -> Status: 0x0", key))
    return 0
end)

for _, spec in ipairs({
    { api = "SslDecryptPacket", argc = 10, override = "hook_sslDecryptPacket" },
    { api = "SslEncryptPacket", argc = 11, override = "hook_sslEncryptPacket" },
}) do
    torito.hook("ncrypt!" .. spec.api, { argc = spec.argc, override = spec.override }, function(proc)
        local prov, input, size = proc:get_arg(0), proc:get_arg(2), u32(proc:get_arg(3))
        proc:log_hook(torito.CAT.MEMORY, string.format("%s(hSslProvider: 0x%X, cbInput: %d) -> Status: 0x0 (stub)", spec.api, prov, size))
        proc:telemetry(torito.CAT.MEMORY, string.format("%s %d bytes", spec.api, size), {api = spec.api, size = size}, input)
        return 0
    end)
end

for _, spec in ipairs({
    { api = "SslExpandExporterMasterKey", argc = 7, override = "hook_sslExpandExporterMasterKey" },
    { api = "SslExpandTrafficKeys", argc = 6, override = "hook_sslExpandTrafficKeys" },
    { api = "SslGenerateSessionKeys", argc = 6, override = "hook_sslGenerateSessionKeys" },
}) do
    torito.hook("ncrypt!" .. spec.api, { argc = spec.argc, override = spec.override }, function(proc)
        local prov = proc:get_arg(0)
        proc:log_hook(torito.CAT.NONE, string.format("%s(hSslProvider: 0x%X) -> Status: 0x0 (stub)", spec.api, prov))
        return 0
    end)
end

torito.hook("ncrypt!SslHashHandshake", { argc = 5, override = "hook_sslHashHandshake" }, function(proc)
    local prov, size = proc:get_arg(0), u32(proc:get_arg(3))
    proc:log_hook(torito.CAT.NONE, string.format("SslHashHandshake(hSslProvider: 0x%X, cbInput: %d) -> Status: 0x0", prov, size))
    return 0
end)
