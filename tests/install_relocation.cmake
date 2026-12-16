# Installs to a prefix chosen after configure time and checks the library finds its own hooks.
set(prefix "${BUILD_DIR}/relocation-prefix")
file(REMOVE_RECURSE "${prefix}")
execute_process(COMMAND "${CMAKE_COMMAND}" --install "${BUILD_DIR}" --prefix "${prefix}"
    OUTPUT_QUIET COMMAND_ERROR_IS_FATAL ANY)

# The installed library comes first; dependencies outside the system paths stay reachable
set(ENV{LD_LIBRARY_PATH} "${prefix}/${LIBDIR}:$ENV{LD_LIBRARY_PATH}")
execute_process(COMMAND "${TOOL}" OUTPUT_VARIABLE registry COMMAND_ERROR_IS_FATAL ANY)
string(FIND "${registry}" "${prefix}/${DATADIR}/torito/hooks/" installed)
if(installed EQUAL -1)
    message(FATAL_ERROR "installed library did not load hooks from ${prefix}")
endif()

# An explicit hooks directory still wins
execute_process(COMMAND "${TOOL}" "${SOURCE_HOOKS}" OUTPUT_VARIABLE registry COMMAND_ERROR_IS_FATAL ANY)
string(FIND "${registry}" "${SOURCE_HOOKS}/" explicit)
if(explicit EQUAL -1)
    message(FATAL_ERROR "explicit hooks directory was ignored")
endif()
file(REMOVE_RECURSE "${prefix}")
