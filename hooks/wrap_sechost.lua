-- Service hooks use snapshot-aware process state.
for _, api in ipairs({
    'ControlService', 'CreateServiceA', 'CreateServiceW', 'DeleteService',
    'OpenSCManagerA', 'OpenSCManagerW', 'OpenServiceA', 'OpenServiceW',
    'StartServiceA', 'StartServiceW',
}) do
    torito.wrap('sechost!' .. api, function(proc) return proc:original() end)
end
