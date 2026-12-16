-- Editable crypt32 bases; handle allocation remains in the snapshot-aware C++ hook.
local function u32(n) return n & 0xFFFFFFFF end
local function hook(api, argc, fn, override)
    torito.hook('crypt32!' .. api, {argc=argc, override=override or ('hook_' .. api:sub(1,1):lower() .. api:sub(2))}, fn)
end
hook('CryptDecodeObjectEx', 8, function(p)
    p:log_hook(torito.CAT.NONE, string.format('CryptDecodeObjectEx(dwCertEncodingType: 0x%X, pbEncoded: 0x%X, cbEncoded: %d) -> Success: 1 (stub)', u32(p:get_arg(0)), p:get_arg(2), u32(p:get_arg(3))))
    return 1
end)
for _, c in ipairs({
    {'CryptDecryptMessage', 5, 'pDecryptPara', torito.CAT.MEMORY},
    {'CryptEncryptMessage', 6, 'pEncryptPara', torito.CAT.MEMORY},
    {'CryptHashMessage', 9, 'pHashPara', torito.CAT.NONE},
    {'CryptSignMessage', 6, 'pSignPara', torito.CAT.NONE},
    {'CryptUnprotectData', 7, 'pDataIn', torito.CAT.MEMORY},
    {'CryptVerifyMessageSignature', 7, 'pVerifyPara', torito.CAT.NONE},
}) do
    hook(c[1], c[2], function(p)
        p:log_hook(c[4], string.format('%s(%s: 0x%X) -> Success: 1 (stub)', c[1], c[3], p:get_arg(0)))
        return 1
    end)
end
for _, api in ipairs({'CryptProtectMemory', 'CryptUnprotectMemory'}) do
    hook(api, 3, function(p)
        p:log_hook(torito.CAT.MEMORY, string.format('%s(pData: 0x%X, cbData: %d) -> Success: 1 (data unmodified)', api, p:get_arg(0), u32(p:get_arg(1))))
        return 1
    end)
end
hook('CryptProtectData', 7, function(p)
    local input = p:get_arg(0)
    p:log_hook(torito.CAT.MEMORY, string.format('CryptProtectData(pDataIn: 0x%X, ppDataOut: 0x%X) -> Success: 1 (stub)', input, p:get_arg(4)))
    p:telemetry(torito.CAT.MEMORY, 'CryptProtectData', {api='CryptProtectData', dataIn=input}, 0)
    return 1
end)
-- Both variants use byte strings, and StringToBinary only estimates the decoded length.
for _, suffix in ipairs({'A', 'W'}) do
    hook('CryptBinaryToString' .. suffix, 5, function(p)
        local input, size, flags, output, length = p:get_arg(0), u32(p:get_arg(1)), u32(p:get_arg(2)), p:get_arg(3), p:get_arg(4)
        if input ~= 0 and size > 0 and size <= 64 * 1024 * 1024 then
            local chunks = {}
            for offset = 0, size - 1, 12 * 1024 * 1024 do
                local count = math.min(size - offset, 12 * 1024 * 1024)
                local bytes = p:read_bytes(input + offset, count)
                if #bytes ~= count then chunks = nil; break end
                chunks[#chunks+1] = torito.base64_encode(bytes)
            end
            if chunks then
                local encoded = table.concat(chunks)
                if length == 0 or p:try_write_u32(length, #encoded + 1) then
                    if output ~= 0 then p:try_write_bytes(output, encoded .. '\0') end
                end
            end
        end
        p:log_hook(torito.CAT.MEMORY, string.format('CryptBinaryToString(pbBinary: 0x%X, cbBinary: %d, dwFlags: 0x%X) -> Success: 1', input, size, flags))
        p:telemetry(torito.CAT.MEMORY, string.format('CryptBinaryToString %d bytes', size), {api='CryptBinaryToString', size=size, flags=flags}, input)
        return 1
    end, 'hook_cryptBinaryToString')
    hook('CryptStringToBinary' .. suffix, 7, function(p)
        local input, count, flags, length = p:get_arg(0), u32(p:get_arg(1)), u32(p:get_arg(2)), p:get_arg(4)
        local str = input ~= 0 and p:read_string(input, 1024) or ''
        if length ~= 0 then p:write_u32(length, (#str * 3) // 4) end
        p:log_hook(torito.CAT.MEMORY, string.format('CryptStringToBinary(pszString: 0x%X, cchString: %d, dwFlags: 0x%X) -> Success: 1', input, count, flags))
        p:telemetry(torito.CAT.MEMORY, string.format('CryptStringToBinary %d chars', #str), {api='CryptStringToBinary', input=#str, flags=flags}, 0)
        return 1
    end, 'hook_cryptStringToBinary')
end
