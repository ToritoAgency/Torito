-- Base implementations (editable). DNS lookups return name-not-found.
local function query(api, wide)
    return function(proc)
        local ptr = proc:get_arg(0)
        local kind = proc:get_arg(1) & 0xffff
        local name = ""
        if ptr ~= 0 then
            name = wide and proc:read_wstring(ptr, 1024) or proc:read_string(ptr, 1024)
        end
        proc:log_hook(torito.CAT.NETWORK, string.format('%s(pszName: "%s", wType: %d) -> DNS_ERROR_RCODE_NAME_ERROR', api, name, kind))
        proc:telemetry(torito.CAT.NETWORK, string.format('%s "%s" type=%d', api, name, kind), {api=api, name=name, type=kind}, 0)
        return 9003
    end
end
for _, export in ipairs({"DnsQuery_A", "DnsQuery_UTF8"}) do
    torito.hook("dnsapi!" .. export, {argc=6, override="hook_DnsQuery"}, query("DnsQuery", false))
end
torito.hook("dnsapi!DnsQueryEx", {argc=3, override="hook_DnsQuery"}, query("DnsQuery", false))
torito.hook("dnsapi!DnsQuery_W", {argc=6, override="hook_DnsQuery_W"}, query("DnsQuery_W", true))
