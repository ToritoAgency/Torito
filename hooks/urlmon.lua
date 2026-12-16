-- Editable, stateless urlmon base hooks. Last-error cache hooks remain in C++.
local function u32(n) return n & 0xFFFFFFFF end

local function download_to_file_a(proc)
    local url_ptr, file_ptr = proc:get_arg(1), proc:get_arg(2)
    local url = url_ptr ~= 0 and proc:read_string(url_ptr, 1024) or ""
    local file = file_ptr ~= 0 and proc:read_string(file_ptr, 1024) or ""
    proc:log_hook(torito.CAT.NETWORK, string.format('URLDownloadToFile(url: "%s", file: "%s") -> E_ACCESSDENIED (stub)', url, file))
    proc:telemetry(torito.CAT.NETWORK, string.format('URLDownloadToFile "%s"', url), {api = "URLDownloadToFile", url = url, dest = file}, 0)
    return 0x80070005 -- E_ACCESSDENIED
end

local function download_to_file_w(proc)
    local url_ptr, file_ptr = proc:get_arg(1), proc:get_arg(2)
    local url = url_ptr ~= 0 and proc:read_wstring(url_ptr, 1024) or ""
    local file = file_ptr ~= 0 and proc:read_wstring(file_ptr, 1024) or ""
    proc:log_hook(torito.CAT.NETWORK, string.format('URLDownloadToFileW(url: "%s", file: "%s") -> E_ACCESSDENIED (stub)', url, file))
    proc:telemetry(torito.CAT.NETWORK, string.format('URLDownloadToFileW "%s"', url), {api = "URLDownloadToFileW", url = url, dest = file}, 0)
    return 0x80070005 -- E_ACCESSDENIED
end

local function open_stream(proc)
    local url_ptr = proc:get_arg(1)
    local url = url_ptr ~= 0 and proc:read_string(url_ptr, 1024) or ""
    proc:log_hook(torito.CAT.NETWORK, string.format('URLOpenStream(url: "%s") -> E_ACCESSDENIED (stub)', url))
    proc:telemetry(torito.CAT.NETWORK, string.format('URLOpenStream "%s"', url), {api = "URLOpenStream", url = url}, 0)
    return 0x80070005 -- E_ACCESSDENIED
end

local function urlmon_stub(proc)
    proc:log_hook(torito.CAT.NONE, "urlmon stub -> E_NOTIMPL")
    return 0x80004001 -- E_NOTIMPL
end

torito.hook("urlmon!URLDownloadToFile", { argc = 5, override = "hook_URLDownloadToFile" }, download_to_file_a)
torito.hook("urlmon!URLDownloadToFileA", { argc = 5, override = "hook_URLDownloadToFile" }, download_to_file_a)
torito.hook("urlmon!URLDownloadToCacheFile", { argc = 6, override = "hook_URLDownloadToFile" }, download_to_file_a)
torito.hook("urlmon!URLDownloadToFileW", { argc = 5, override = "hook_URLDownloadToFileW" }, download_to_file_w)
torito.hook("urlmon!URLDownloadToCacheFileW", { argc = 6, override = "hook_URLDownloadToFileW" }, download_to_file_w)
torito.hook("urlmon!URLOpenBlockingStream", { argc = 5, override = "hook_URLOpenStream" }, open_stream)
torito.hook("urlmon!URLOpenStream", { argc = 4, override = "hook_URLOpenStream" }, open_stream)
torito.hook("urlmon!URLOpenStreamA", { argc = 4, override = "hook_URLOpenStream" }, open_stream)

torito.hook("urlmon!CoInternetSetFeatureEnabled", { argc = 3, override = "hook_CoInternetSetFeatureEnabled" }, function(proc)
    local feature = u32(proc:get_arg(0))
    local flags = u32(proc:get_arg(1))
    proc:log_hook(torito.CAT.NONE, string.format("CoInternetSetFeatureEnabled(feature: %d, dwFlags: 0x%X) -> S_OK (stub)", feature, flags))
    return 0
end)

torito.hook("urlmon!ObtainUserAgentString", { argc = 3, override = "hook_ObtainUserAgentString" }, function(proc)
    local out = proc:get_arg(1)
    local cb_size = proc:get_arg(2)
    local ua = "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)"
    if out ~= 0 and cb_size ~= 0 then
        local copy_len = math.ult(cb_size - 1, #ua) and (cb_size - 1) or #ua
        proc:try_write_bytes(out, ua:sub(1, copy_len) .. "\0")
    end
    proc:log_hook(torito.CAT.NONE, string.format('ObtainUserAgentString(pszUAOut: 0x%X) -> S_OK, ua="%s"', out, ua))
    return 0
end)

torito.hook("urlmon!IsValidURL", { argc = 3, override = "hook_urlmonStub" }, urlmon_stub)
torito.hook("urlmon!MkParseDisplayNameEx", { argc = 4, override = "hook_urlmonStub" }, urlmon_stub)
