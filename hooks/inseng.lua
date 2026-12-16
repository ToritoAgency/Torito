-- Base implementation (editable). Undocumented legacy IE-setup export, left as a logged no-op.
torito.hook("inseng!DownloadFile", { argc = 0, override = "hook_downloadFile" }, function(proc)
    proc:log_hook(torito.CAT.FILE, "DownloadFile() -> HRESULT: 0x0 (S_OK, no-op — undocumented API, not modeled)")
    return 0
end)
