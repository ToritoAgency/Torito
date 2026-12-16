-- Base implementations preserve the legacy network stubs and their override names.
torito.hook("iphlpapi!GetAdaptersAddresses", { argc = 5, override = "hook_GetAdaptersAddresses" }, function(proc)
    local family = proc:get_arg(0) & 0xFFFFFFFF
    proc:log_hook(torito.CAT.NETWORK, string.format("GetAdaptersAddresses(Family: %d) -> ERROR_NO_DATA", family))
    return 232
end)

torito.hook("iphlpapi!GetAdaptersInfo", { argc = 2, override = "hook_GetAdaptersInfo" }, function(proc)
    proc:log_hook(torito.CAT.NETWORK, "GetAdaptersInfo() -> ERROR_NO_DATA")
    return 232
end)

torito.hook("iphlpapi!GetIpNetTable", { argc = 3, override = "hook_GetIpNetTable" }, function(proc)
    proc:log_hook(torito.CAT.NETWORK, "GetIpNetTable() -> ERROR_NO_DATA")
    return 232
end)

local function icmp_send_echo(proc)
    local handle, dest = proc:get_arg(0), proc:get_arg(1)
    proc:log_hook(torito.CAT.NETWORK, string.format("IcmpSendEcho(hIcmpFile: 0x%X, DestinationAddress: 0x%X) -> 0 (timeout)", handle, dest))
    proc:telemetry(torito.CAT.NETWORK, "IcmpSendEcho", { api = "IcmpSendEcho", dest = dest }, 0)
    return 0
end

torito.hook("iphlpapi!IcmpSendEcho", { argc = 8, override = "hook_IcmpSendEcho" }, icmp_send_echo)
torito.hook("iphlpapi!IcmpSendEcho2", { argc = 11, override = "hook_IcmpSendEcho" }, icmp_send_echo)
torito.hook("kernel32!IcmpSendEcho", { argc = 8, override = "hook_IcmpSendEcho" }, icmp_send_echo)
