-- Stateless user32 hooks; GetForegroundWindow and PostQuitMessage remain in C++
-- because they access snapshot-aware foreground window and thread queue state.

local function u32(n) return n & 0xFFFFFFFF end
local function i32(n)
    n = n & 0xFFFFFFFF
    return n >= 0x80000000 and n - 0x100000000 or n
end
local function hex_i32(n)
    local v = i32(n)
    return v < 0 and string.format('0x-%X', -v) or string.format('0x%X', v)
end

local sanitize_map = {
    ['\n'] = '\\n', ['\r'] = '\\r', ['\t'] = '\\t',
    ['"'] = '\\"', ["'"] = "\\'", ['\\'] = '\\\\',
}
local function sanitize(s)
    return (s:gsub('[\n\r\t"\'\\]', sanitize_map))
end

local function pad_ascii(s, len)
    return s .. string.rep('\0', len - #s)
end
local function pad_utf16(s, chars)
    local out = {}
    for i = 1, #s do
        out[#out + 1] = s:sub(i, i) .. '\0'
    end
    out[#out + 1] = string.rep('\0', (chars - #s) * 2)
    return table.concat(out)
end

-- Packed DISPLAY_DEVICE structures describe one active primary virtual adapter.
local DISPLAY_DEVICE_A = string.pack('<I4', 424)
    .. pad_ascii('\\\\.\\DISPLAY1', 32)
    .. pad_ascii('Virtual Display Adapter', 128)
    .. string.pack('<I4', 5)
    .. string.rep('\0', 256)

local DISPLAY_DEVICE_W = string.pack('<I4', 840)
    .. pad_utf16('\\\\.\\DISPLAY1', 32)
    .. pad_utf16('Virtual Display Adapter', 128)
    .. string.pack('<I4', 5)
    .. string.rep('\0', 512)

local ZERO_256 = string.rep('\0', 256)

-- The low four bits of the message box type select the automatic response.
local MB_RESULTS = {
    [1] = {2, 'IDCANCEL'},
    [2] = {5, 'IDIGNORE'},
    [3] = {2, 'IDCANCEL'},
    [4] = {7, 'IDNO'},
    [5] = {2, 'IDCANCEL'},
    [6] = {11, 'IDCONTINUE'},
}
local MB_DEFAULT = {1, 'IDOK'}

local METRICS = {
    [0] = 1920,    -- SM_CXSCREEN
    [1] = 1080,    -- SM_CYSCREEN
    [80] = 1,      -- SM_CMONITORS
    [0x1000] = 0,  -- SM_REMOTESESSION
}

local function hook(api, argc, fn, override)
    torito.hook('user32!' .. api, {
        argc = argc,
        override = override or ('hook_' .. api:sub(1, 1):lower() .. api:sub(2)),
    }, fn)
end

hook('AttachThreadInput', 3, function(p)
    local idAttach, idAttachTo = u32(p:get_arg(0)), u32(p:get_arg(1))
    local fAttach = p:get_arg(2) ~= 0 and 1 or 0
    p:log_hook(torito.CAT.WINDOW, string.format('AttachThreadInput(idAttach: %d, idAttachTo: %d, fAttach: %d) -> Success: 1', idAttach, idAttachTo, fAttach))
    return 1
end)

hook('CountClipboardFormats', 0, function(p)
    p:log_hook(torito.CAT.WINDOW, 'CountClipboardFormats() -> 0 (no clipboard data)')
    return 0
end)

for _, api in ipairs({'DefWindowProcA', 'DefWindowProcW'}) do
    hook(api, 4, function(p)
        local hWnd, msg, wParam, lParam = p:get_arg(0), u32(p:get_arg(1)), p:get_arg(2), p:get_arg(3)
        p:log_hook(torito.CAT.WINDOW, string.format('%s(hWnd: 0x%X, Msg: 0x%X, wParam: 0x%X, lParam: 0x%X) -> Result: 0', api, hWnd, msg, wParam, lParam))
        return 0
    end)
end

hook('DrawTextExA', 6, function(p)
    local hdc, lpchText, cchText, lprc, dwDTFormat = p:get_arg(0), p:get_arg(1), i32(p:get_arg(2)), p:get_arg(3), u32(p:get_arg(4))
    local text = ''
    if lpchText ~= 0 then
        if cchText < 0 then
            text = p:read_string(lpchText, 1024)
        elseif cchText > 0 then
            text = p:read_string(lpchText, cchText)
        end
    end
    text = sanitize(text)
    local lineCount = (dwDTFormat & 0x20) ~= 0 and 1 or (select(2, text:gsub('\n', '\n')) + 1)
    local result = lineCount * 16
    p:log_hook(torito.CAT.WINDOW, string.format('DrawTextExA(hdc: 0x%X, lpchText: "%s", cchText: %d, lprc: 0x%X, dwDTFormat: 0x%X) -> Result: %d', hdc, text, cchText, lprc, dwDTFormat, result))
    return result
end)

for _, cfg in ipairs({
    {'EnumDisplayDevicesA', DISPLAY_DEVICE_A},
    {'EnumDisplayDevicesW', DISPLAY_DEVICE_W},
}) do
    hook(cfg[1], 4, function(p)
        local lpDevice, iDevNum, lpDisplayDevice, dwFlags = p:get_arg(0), u32(p:get_arg(1)), p:get_arg(2), u32(p:get_arg(3))
        local success = lpDevice == 0 and iDevNum == 0 and lpDisplayDevice ~= 0
        if success then
            p:write_bytes(lpDisplayDevice, cfg[2])
        end
        p:log_hook(torito.CAT.WINDOW, string.format('%s(lpDevice: 0x%X, iDevNum: %d, lpDisplayDevice: 0x%X, dwFlags: 0x%X) -> Success: %d', cfg[1], lpDevice, iDevNum, lpDisplayDevice, dwFlags, success and 1 or 0))
        return success and 1 or 0
    end)
end

for _, cfg in ipairs({
    {'FindWindowA', 2, false, false},
    {'FindWindowW', 2, false, true},
    {'FindWindowExA', 4, true, false},
    {'FindWindowExW', 4, true, true},
}) do
    local api, argc, isEx, isWide = cfg[1], cfg[2], cfg[3], cfg[4]
    hook(api, argc, function(p)
        local clsArg = p:get_arg(isEx and 2 or 0)
        local winArg = p:get_arg(isEx and 3 or 1)
        local cls = clsArg ~= 0 and (isWide and p:read_wstring(clsArg, 1024) or p:read_string(clsArg, 1024)) or ''
        local win = winArg ~= 0 and (isWide and p:read_wstring(winArg, 1024) or p:read_string(winArg, 1024)) or ''
        p:log_hook(torito.CAT.ANTI_ANALYSIS, string.format('%s(class: "%s", window: "%s") -> NULL', api, cls, win))
        p:telemetry(torito.CAT.ANTI_ANALYSIS, string.format('%s("%s")', api, win ~= '' and win or cls), {
            api = api, technique = 'window_detection', class = cls, window = win,
        }, 0)
        return 0
    end)
end

hook('GetAsyncKeyState', 1, function(p)
    p:log_hook(torito.CAT.WINDOW, string.format('GetAsyncKeyState(vKey: %s) -> 0 (not pressed)', hex_i32(p:get_arg(0))))
    return 0
end)

hook('GetClipboardData', 1, function(p)
    local uFormat = u32(p:get_arg(0))
    p:log_hook(torito.CAT.WINDOW, string.format('GetClipboardData(uFormat: 0x%X) -> NULL (no clipboard data)', uFormat))
    p:telemetry(torito.CAT.WINDOW, string.format('GetClipboardData(format: 0x%X)', uFormat), {
        api = 'GetClipboardData', technique = 'clipboard_theft', format = uFormat,
    }, 0)
    return 0
end)

hook('GetKeyState', 1, function(p)
    p:log_hook(torito.CAT.WINDOW, string.format('GetKeyState(nVirtKey: %s) -> 0 (not pressed)', hex_i32(p:get_arg(0))))
    return 0
end)

hook('GetKeyboardLayout', 1, function(p)
    local idThread = u32(p:get_arg(0))
    p:log_hook(torito.CAT.WINDOW, string.format('GetKeyboardLayout(idThread: %d) -> HKL: 0x4090409', idThread))
    return 0x04090409
end)

hook('GetKeyboardState', 1, function(p)
    local lpKeyState = p:get_arg(0)
    local success = lpKeyState ~= 0
    if success then
        p:write_bytes(lpKeyState, ZERO_256)
    end
    p:log_hook(torito.CAT.WINDOW, string.format('GetKeyboardState(lpKeyState: 0x%X) -> Success: %d', lpKeyState, success and 1 or 0))
    return success and 1 or 0
end)

hook('GetKeynameTextA', 3, function(p)
    local lParam, lpString, cchSize = p:get_arg(0), p:get_arg(1), i32(p:get_arg(2))
    if lpString ~= 0 and cchSize > 0 then
        p:write_bytes(lpString, '\0')
    end
    p:log_hook(torito.CAT.WINDOW, string.format('GetKeynameTextA(lParam: %s, lpString: 0x%X, cchSize: %d) -> 0', hex_i32(lParam), lpString, cchSize))
    return 0
end)

hook('GetRawInputData', 5, function(p)
    local hRawInput, uiCommand = p:get_arg(0), u32(p:get_arg(1))
    p:log_hook(torito.CAT.WINDOW, string.format('GetRawInputData(hRawInput: 0x%X, uiCommand: 0x%X) -> (UINT)-1 (no raw input)', hRawInput, uiCommand))
    return 0xFFFFFFFF
end)

hook('GetSystemMetrics', 1, function(p)
    local nIndex = i32(p:get_arg(0))
    local value = METRICS[nIndex] or 0
    p:log_hook(torito.CAT.WINDOW, string.format('GetSystemMetrics(nIndex: %d) -> %d', nIndex, value))
    return value
end)

for _, cfg in ipairs({
    {'MapVirtualKeyA', 2},
    {'MapVirtualKeyExA', 3},
}) do
    hook(cfg[1], cfg[2], function(p)
        local uCode, uMapType = u32(p:get_arg(0)), u32(p:get_arg(1))
        local result = uMapType <= 4 and uCode or 0
        p:log_hook(torito.CAT.WINDOW, string.format('%s(uCode: 0x%X, uMapType: %d) -> Result: 0x%X', cfg[1], uCode, uMapType, result))
        return result
    end)
end

hook('MessageBoxW', 4, function(p)
    local hWnd, lpText, lpCaption, uType = p:get_arg(0), p:get_arg(1), p:get_arg(2), u32(p:get_arg(3))
    local text = lpText ~= 0 and sanitize(p:read_wstring(lpText, 1024)) or ''
    local caption = lpCaption ~= 0 and sanitize(p:read_wstring(lpCaption, 1024)) or ''
    local res = MB_RESULTS[uType & 0xF] or MB_DEFAULT
    p:log_hook(torito.CAT.WINDOW, string.format('MessageBoxW(hWnd: 0x%X, lpText: 0x%X ("%s"), lpCaption: 0x%X ("%s"), uType: 0x%X) -> Result: %s (%d)', hWnd, lpText, text, lpCaption, caption, uType, res[2], res[1]))
    return res[1]
end)

hook('MessageBoxTimeoutW', 6, function(p)
    local hWnd, lpText, lpCaption, uType = p:get_arg(0), p:get_arg(1), p:get_arg(2), u32(p:get_arg(3))
    local wLanguageId, dwMilliseconds = u32(p:get_arg(4)), u32(p:get_arg(5))
    local text = lpText ~= 0 and sanitize(p:read_wstring(lpText, 1024)) or ''
    local caption = lpCaption ~= 0 and sanitize(p:read_wstring(lpCaption, 1024)) or ''
    local res = MB_RESULTS[uType & 0xF] or MB_DEFAULT
    p:log_hook(torito.CAT.WINDOW, string.format('MessageBoxTimeoutW(hWnd: 0x%X, lpText: "%s", lpCaption: "%s", uType: 0x%X, wLanguageId: %d, dwMilliseconds: %d) -> Result: %d (%s)', hWnd, text, caption, uType, wLanguageId, dwMilliseconds, res[1], res[2]))
    return res[1]
end)

hook('OpenClipboard', 1, function(p)
    local hWndNewOwner = u32(p:get_arg(0))
    p:log_hook(torito.CAT.WINDOW, string.format('OpenClipboard(hWndNewOwner: 0x%X) -> Success: 1', hWndNewOwner))
    return 1
end)
