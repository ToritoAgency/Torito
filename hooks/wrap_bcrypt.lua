-- Handle allocation uses snapshot-aware process state owned by the C++ hooks.
for _, name in ipairs({
    'bcrypt!BCryptCreateHash',
    'bcrypt!BCryptImportKey',
    'bcrypt!BCryptImportKeyPair',
    'bcrypt!BCryptOpenAlgorithmProvider',
}) do
    torito.wrap(name, function(proc) return proc:original() end)
end
