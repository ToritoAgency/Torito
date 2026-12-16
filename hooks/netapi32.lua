-- Editable base hooks for the unmodeled share and user databases.
local cat = torito.CAT.ANTI_ANALYSIS
local function arg(p, i) return p:get_arg(i) end
local function zero32(p, a) if a ~= 0 then p:write_u32(a, 0) end end
local function zero64(p, a) if a ~= 0 then p:write_u64(a, 0) end end
local function wide(p, a) return a ~= 0 and p:read_wstring(a, 1024) or "" end

torito.hook("netapi32!NetShareAdd", {argc=4, override="hook_netShareAdd"}, function(p)
    local server, level, buf, err = arg(p,0), arg(p,1) & 0xffffffff, arg(p,2), arg(p,3)
    zero32(p, err)
    p:log_hook(cat, string.format("NetShareAdd(servername: 0x%X, level: %d, buf: 0x%X, parm_err: 0x%X) -> NET_API_STATUS: 5", server, level, buf, err))
    p:telemetry(cat, "NetShareAdd() share creation attempt", {api="NetShareAdd", technique="share_enum", level=level})
    return 5
end)
torito.hook("netapi32!NetShareCheck", {argc=3, override="hook_netShareCheck"}, function(p)
    local server, device, typ = arg(p,0), arg(p,1), arg(p,2)
    p:log_hook(cat, string.format('NetShareCheck(servername: 0x%X, device: "%s", type: 0x%X) -> NET_API_STATUS: 2306 (not shared)', server, wide(p,device), typ))
    return 2306
end)
torito.hook("netapi32!NetShareSetInfo", {argc=5, override="hook_netShareSetInfo"}, function(p)
    local server, name, level, buf, err = arg(p,0), arg(p,1), arg(p,2) & 0xffffffff, arg(p,3), arg(p,4)
    local share = wide(p,name); zero32(p,err)
    p:log_hook(cat, string.format('NetShareSetInfo(servername: 0x%X, netname: "%s", level: %d, buf: 0x%X) -> NET_API_STATUS: 2310 (not found)', server, share, level, buf))
    return 2310
end)
torito.hook("netapi32!DsEnumerateDomainTrustsW", {argc=5, override="hook_dsEnumerateDomainTrustsW"}, function(p)
    zero32(p,arg(p,3)); zero64(p,arg(p,4))
    p:log_hook(cat, "DsEnumerateDomainTrustsW(...) -> ERROR_SUCCESS (0 trusts)")
    return 0
end)
torito.hook("netapi32!NetUserGetInfo", {argc=4, override="hook_netUserGetInfo"}, function(p)
    p:log_hook(cat, "NetUserGetInfo(...) -> NERR_UserNotFound")
    return 0x8ad1
end)
torito.hook("netapi32!NetUserGetLocalGroups", {argc=8, override="hook_netUserGetLocalGroups"}, function(p)
    zero64(p,arg(p,5)); zero32(p,arg(p,6)); zero32(p,arg(p,7))
    p:log_hook(cat, "NetUserGetLocalGroups(...) -> NERR_Success (0 groups)")
    return 0
end)
