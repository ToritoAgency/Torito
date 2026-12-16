-- Editable, stateless bcrypt base hooks.
local function u32(n) return n & 0xFFFFFFFF end
local function hook(name, argc, fn)
    torito.hook(name, {argc = argc, override = 'hook_b' .. name:sub(9)}, fn)
end
hook('bcrypt!BCryptCloseAlgorithmProvider', 2, function(p)
    p:log_hook(torito.CAT.NONE, string.format('BCryptCloseAlgorithmProvider(hAlgorithm: 0x%X) -> Status: 0x0', p:get_arg(0)))
    return 0
end)
hook('bcrypt!BCryptDestroyHash', 1, function(p)
    p:log_hook(torito.CAT.NONE, string.format('BCryptDestroyHash(hHash: 0x%X) -> Status: 0x0', p:get_arg(0)))
    return 0
end)
hook('bcrypt!BCryptHashData', 4, function(p)
    local h, input, size = p:get_arg(0), p:get_arg(1), u32(p:get_arg(2))
    p:log_hook(torito.CAT.MODULE, string.format('BCryptHashData(hHash: 0x%X, pbInput: 0x%X, cbInput: %d) -> Status: 0x0', h, input, size))
    p:telemetry(torito.CAT.MODULE, string.format('BCryptHashData %d bytes', size), {api='BCryptHashData', size=size}, input)
    return 0
end)
-- Both operations copy the input unchanged when the output buffer is large enough.
for _, name in ipairs({'bcrypt!BCryptEncrypt', 'bcrypt!BCryptDecrypt'}) do
    local api = name:sub(8)
    hook(name, 10, function(p)
        local key, input, size = p:get_arg(0), p:get_arg(1), u32(p:get_arg(2))
        local output, capacity, result = p:get_arg(4), u32(p:get_arg(5)), p:get_arg(6)
        if output ~= 0 and input ~= 0 and size > 0 and size <= 64 * 1024 * 1024 and capacity >= size then
            local chunks = {}
            for offset = 0, size - 1, 16 * 1024 * 1024 do
                local count = math.min(size - offset, 16 * 1024 * 1024)
                local bytes = p:read_bytes(input + offset, count)
                if #bytes ~= count then chunks = nil; break end
                chunks[#chunks + 1] = bytes
            end
            if chunks and p:try_write_bytes(output, table.concat(chunks)) and result ~= 0 then p:try_write_u32(result, size) end
        end
        p:log_hook(torito.CAT.MEMORY, string.format('%s(hKey: 0x%X, cbInput: %d) -> Status: 0x0', api, key, size))
        p:telemetry(torito.CAT.MEMORY, string.format('%s %d bytes', api, size), {api=api, key=key, size=size}, input)
        return 0
    end)
end
hook('bcrypt!BCryptDeriveKey', 7, function(p)
    local secret, kdfptr, output = p:get_arg(0), p:get_arg(1), p:get_arg(3)
    local size, result = u32(p:get_arg(4)), p:get_arg(5)
    local kdf = kdfptr ~= 0 and p:read_wstring(kdfptr, 1024) or ''
    if output ~= 0 and size > 0 and size <= 64 * 1024 * 1024 then p:try_write_bytes(output, string.rep('\xAA', size)) end
    if result ~= 0 then p:write_u32(result, size) end
    p:log_hook(torito.CAT.MODULE, string.format('BCryptDeriveKey(hSharedSecret: 0x%X, pszKdf: "%s", cbDerivedKey: %d) -> Status: 0x0', secret, kdf, size))
    p:telemetry(torito.CAT.MODULE, 'BCryptDeriveKey kdf=' .. kdf, {api='BCryptDeriveKey', kdf=kdf, size=size}, 0)
    return 0
end)
hook('bcrypt!BCryptKeyDerivation', 6, function(p)
    local key, output, size, result = p:get_arg(0), p:get_arg(2), u32(p:get_arg(3)), p:get_arg(4)
    if output ~= 0 and size > 0 and size <= 64 * 1024 * 1024 then p:try_write_bytes(output, string.rep('\xAA', size)) end
    if result ~= 0 then p:write_u32(result, size) end
    p:log_hook(torito.CAT.MODULE, string.format('BCryptKeyDerivation(hKey: 0x%X, cbDerivedKey: %d) -> Status: 0x0', key, size))
    p:telemetry(torito.CAT.MODULE, string.format('BCryptKeyDerivation %d bytes', size), {api='BCryptKeyDerivation', key=key, size=size}, 0)
    return 0
end)
hook('bcrypt!BCryptGenRandom', 4, function(p)
    local alg, buffer, size = p:get_arg(0), p:get_arg(1), u32(p:get_arg(2))
    if buffer ~= 0 and size > 0 and size <= 64 * 1024 * 1024 then
        local bytes = {}
        for i = 0, 255 do bytes[#bytes + 1] = string.char(0x42 ~ i) end
        local block = table.concat(bytes)
        p:try_write_bytes(buffer, string.rep(block, size // 256) .. block:sub(1, size % 256))
    end
    p:log_hook(torito.CAT.MODULE, string.format('BCryptGenRandom(hAlgorithm: 0x%X, cbBuffer: %d) -> Status: 0x0', alg, size))
    p:telemetry(torito.CAT.MODULE, string.format('BCryptGenRandom %d bytes', size), {api='BCryptGenRandom', size=size}, 0)
    return 0
end)
