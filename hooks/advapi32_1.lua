-- Editable, stateless advapi32 crypto base hooks (chunk 1).
-- Hooks that allocate handles or access process-owned cryptKeys state remain in C++.
local function u32(n) return n & 0xFFFFFFFF end
local function hook(api, argc, fn, override)
    torito.hook('advapi32!' .. api, {argc = argc, override = override or ('hook_' .. api:sub(1, 1):lower() .. api:sub(2))}, fn)
end

-- CryptGenRandom repeats this deterministic 256-byte pattern; it is not random.
local random_pattern = {}
for i = 0, 255 do random_pattern[i + 1] = string.char(0x42 ~ i) end
local random_block = table.concat(random_pattern)

for _, suffix in ipairs({'A', 'W'}) do
    hook('CryptBinaryToString' .. suffix, 5, function(p)
        local input, size, flags, output, length = p:get_arg(0), u32(p:get_arg(1)), u32(p:get_arg(2)), p:get_arg(3), p:get_arg(4)
        if input ~= 0 and size > 0 and size <= 64 * 1024 * 1024 then
            local chunks = {}
            for offset = 0, size - 1, 12 * 1024 * 1024 do
                local count = math.min(size - offset, 12 * 1024 * 1024)
                local bytes = p:read_bytes(input + offset, count)
                if #bytes ~= count then chunks = nil; break end
                chunks[#chunks + 1] = torito.base64_encode(bytes)
            end
            if chunks then
                local encoded = table.concat(chunks)
                if length == 0 or p:try_write_u32(length, #encoded + 1) then
                    if output ~= 0 then p:try_write_bytes(output, encoded .. '\0') end
                end
            end
        end
        p:log_hook(torito.CAT.MEMORY, string.format('CryptBinaryToString(pbBinary: 0x%X, cbBinary: %d, dwFlags: 0x%X) -> Success: 1', input, size, flags))
        p:telemetry(torito.CAT.MEMORY, string.format('CryptBinaryToString %d bytes', size), {api = 'CryptBinaryToString', size = size, flags = flags}, input)
        return 1
    end, 'hook_cryptBinaryToString')

    hook('CryptStringToBinary' .. suffix, 7, function(p)
        local input, count, flags, length = p:get_arg(0), u32(p:get_arg(1)), u32(p:get_arg(2)), p:get_arg(4)
        local str = input ~= 0 and p:read_string(input, 1024) or ''
        if length ~= 0 then p:write_u32(length, (#str * 3) // 4) end
        p:log_hook(torito.CAT.MEMORY, string.format('CryptStringToBinary(pszString: 0x%X, cchString: %d, dwFlags: 0x%X) -> Success: 1', input, count, flags))
        p:telemetry(torito.CAT.MEMORY, string.format('CryptStringToBinary %d chars', #str), {api = 'CryptStringToBinary', input = #str, flags = flags}, 0)
        return 1
    end, 'hook_cryptStringToBinary')
end

hook('CryptDecodeMessage', 13, function(p)
    p:log_hook(torito.CAT.MEMORY, string.format('CryptDecodeMessage(dwMsgTypeFlags: 0x%X) -> Success: 1 (stub)', u32(p:get_arg(0))))
    return 1
end)

for _, c in ipairs({
    {'CryptDecryptMessage', 6, 'pDecryptPara', torito.CAT.MEMORY},
    {'CryptEncryptMessage', 7, 'pEncryptPara', torito.CAT.MEMORY},
    {'CryptHashMessage', 9, 'pHashPara', torito.CAT.NONE},
    {'CryptUnprotectData', 7, 'pDataIn', torito.CAT.MEMORY},
}) do
    hook(c[1], c[2], function(p)
        p:log_hook(c[4], string.format('%s(%s: 0x%X) -> Success: 1 (stub)', c[1], c[3], p:get_arg(0)))
        return 1
    end)
end

hook('CryptDestroyHash', 1, function(p)
    p:log_hook(torito.CAT.NONE, string.format('CryptDestroyHash(hHash: 0x%X) -> Success: 1', p:get_arg(0)))
    return 1
end)

hook('CryptEncrypt', 7, function(p)
    local key, data, len_ptr = p:get_arg(0), p:get_arg(4), p:get_arg(5)
    local data_len = len_ptr ~= 0 and p:read_u32(len_ptr) or 0
    p:log_hook(torito.CAT.MEMORY, string.format('CryptEncrypt(hKey: 0x%X, pbData: 0x%X, dwDataLen: %d) -> Success: 1 (data unmodified)', key, data, data_len))
    p:telemetry(torito.CAT.MEMORY, string.format('CryptEncrypt %d bytes', data_len), {api = 'CryptEncrypt', key = key, size = data_len}, data)
    return 1
end)

hook('CryptGenRandom', 3, function(p)
    local prov, len, buf = p:get_arg(0), u32(p:get_arg(1)), p:get_arg(2)
    if buf ~= 0 and len > 0 and len <= 64 * 1024 * 1024 then
        local out = string.rep(random_block, len // 256) .. random_block:sub(1, len % 256)
        p:try_write_bytes(buf, out)
    end
    p:log_hook(torito.CAT.MODULE, string.format('CryptGenRandom(hProv: 0x%X, dwLen: %d) -> Success: 1', prov, len))
    p:telemetry(torito.CAT.MODULE, string.format('CryptGenRandom %d bytes', len), {api = 'CryptGenRandom', size = len}, 0)
    return 1
end)

hook('CryptGetHashParam', 5, function(p)
    local hash, param, data, len_ptr = p:get_arg(0), u32(p:get_arg(1)), p:get_arg(2), p:get_arg(3)
    if param == 2 then -- HP_HASHVAL
        if len_ptr ~= 0 then p:write_u32(len_ptr, 32) end
        if data ~= 0 then p:write_bytes(data, string.rep('\0', 32)) end
    elseif len_ptr ~= 0 then
        p:write_u32(len_ptr, 0)
    end
    p:log_hook(torito.CAT.MODULE, string.format('CryptGetHashParam(hHash: 0x%X, dwParam: %d) -> Success: 1', hash, param))
    return 1
end)

hook('CryptHashData', 4, function(p)
    local hash, data, len = p:get_arg(0), p:get_arg(1), u32(p:get_arg(2))
    p:log_hook(torito.CAT.MODULE, string.format('CryptHashData(hHash: 0x%X, pbData: 0x%X, dwDataLen: %d) -> Success: 1', hash, data, len))
    p:telemetry(torito.CAT.MODULE, string.format('CryptHashData %d bytes', len), {api = 'CryptHashData', size = len}, data)
    return 1
end)

hook('CryptHashSessionKey', 3, function(p)
    p:log_hook(torito.CAT.NONE, string.format('CryptHashSessionKey(hHash: 0x%X, hKey: 0x%X) -> Success: 1', p:get_arg(0), p:get_arg(1)))
    return 1
end)

hook('CryptProtectData', 7, function(p)
    local input, output = p:get_arg(0), p:get_arg(4)
    p:log_hook(torito.CAT.MEMORY, string.format('CryptProtectData(pDataIn: 0x%X, ppDataOut: 0x%X) -> Success: 1 (stub)', input, output))
    p:telemetry(torito.CAT.MEMORY, 'CryptProtectData', {api = 'CryptProtectData', dataIn = input}, 0)
    return 1
end)

hook('CryptReleaseContext', 2, function(p)
    p:log_hook(torito.CAT.NONE, string.format('CryptReleaseContext(hProv: 0x%X) -> Success: 1', p:get_arg(0)))
    return 1
end)
