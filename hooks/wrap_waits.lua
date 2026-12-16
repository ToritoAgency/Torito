-- Wrap over the C++ wait hooks. Delete this file to restore the unwrapped C++ behaviour.
-- A wait that parks its thread re-enters the hook on wake, so this callback runs again.
for _, name in ipairs({
    "kernel32!WaitForSingleObject",
    "kernel32!WaitForSingleObjectEx",
    "kernel32!WaitForMultipleObjects",
    "kernel32!WaitForMultipleObjectsEx",
}) do
    torito.wrap(name, function(proc)
        return proc:original()
    end)
end
