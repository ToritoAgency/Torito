-- Base implementation (editable). The fixed en-US locale never has complex-script text.
torito.hook("usp10!ScriptIsComplex", { argc = 3, override = "hook_scriptIsComplex" }, function(proc)
    proc:log_hook(torito.CAT.ANTI_ANALYSIS, "ScriptIsComplex(...) -> S_FALSE (not complex)")
    return 1 -- S_FALSE
end)
