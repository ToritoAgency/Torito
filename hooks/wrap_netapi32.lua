-- These implementations use engine allocation or guest pointer width.
for _, name in ipairs({"NetGetJoinInformation", "NetShareEnum", "NetShareGetInfo"}) do
    torito.wrap("netapi32!" .. name, function(proc) return proc:original() end)
end
