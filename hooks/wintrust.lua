-- Base implementations (editable). Trust is simulated; files are reported unsigned.
torito.hook("wintrust!HTTPSCertificateTrust", {argc=1, override="hook_hTTPSCertificateTrust"}, function(proc)
    proc:log_hook(torito.CAT.ANTI_ANALYSIS, "HTTPSCertificateTrust(...) -> NT Status: 0x0 (trusted)")
    return 0
end)
torito.hook("wintrust!HTTPSFinalProv", {argc=1, override="hook_hTTPSFinalProv"}, function(proc)
    proc:log_hook(torito.CAT.ANTI_ANALYSIS, "HTTPSFinalProv(...) -> NT Status: 0x0 (trusted)")
    return 0
end)
torito.hook("wintrust!WTGetSignatureInfo", {argc=5, override="hook_wTGetSignatureInfo"}, function(proc)
    proc:log_hook(torito.CAT.ANTI_ANALYSIS, "WTGetSignatureInfo(...) -> TRUST_E_NOSIGNATURE")
    return 0x800B0100
end)
