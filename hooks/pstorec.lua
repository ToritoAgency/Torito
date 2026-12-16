-- Base implementation (editable). Protected Storage is a deprecated COM service with no backing here.
torito.hook("pstorec!PStoreCreateInstance", { argc = 4, override = "hook_pStoreCreateInstance" }, function(proc)
    proc:log_hook(torito.CAT.ANTI_ANALYSIS, "PStoreCreateInstance(...) -> E_NOTIMPL")
    return 0x80004001 -- E_NOTIMPL
end)
