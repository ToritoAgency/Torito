-- Editable WinHTTP stubs. Handle allocation and last-error state remain in C++.
torito.hook("winhttp!WinHttpSendRequest", { argc = 7, override = "hook_WinHttpSendRequest" }, function(proc)
    local request = proc:get_arg(0)
    local ptr = proc:get_arg(1)
    local headers = ptr ~= 0 and proc:read_wstring(ptr, 1024) or ""
    proc:log_hook(torito.CAT.NETWORK, string.format("WinHttpSendRequest(hRequest: 0x%X) -> TRUE (stub)", request))
    proc:telemetry(torito.CAT.NETWORK, string.format("WinHttpSendRequest hRequest=0x%X", request), {api = "WinHttpSendRequest", headers = headers}, 0)
    return 1
end)

torito.hook("winhttp!WinHttpReceiveResponse", { argc = 2, override = "hook_WinHttpReceiveResponse" }, function(proc)
    proc:log_hook(torito.CAT.NETWORK, string.format("WinHttpReceiveResponse(hRequest: 0x%X) -> TRUE (stub)", proc:get_arg(0)))
    return 1
end)

local function stub(proc)
    proc:log_hook(torito.CAT.NONE, "WinHttp stub -> TRUE")
    return 1
end

torito.hook("winhttp!WinHttpSetOption", { argc = 4, override = "hook_winHttpStub" }, stub)
torito.hook("winhttp!WinHttpSetTimeouts", { argc = 5, override = "hook_winHttpStub" }, stub)
torito.hook("winhttp!WinHttpGetIEProxyConfigForCurrentUser", { argc = 1, override = "hook_winHttpStub" }, stub)
torito.hook("winhttp!WinHttpGetProxyForUrl", { argc = 4, override = "hook_winHttpStub" }, stub)
