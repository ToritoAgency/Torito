-- Cryptographic handles are allocated from snapshot-aware process state.
torito.wrap('crypt32!CryptImportPublicKeyInfo', function(proc) return proc:original() end)
