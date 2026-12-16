include(GoogleTest)

function(torito_configure_test_target TARGET_NAME)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${TARGET_NAME} PRIVATE -Wall -Wextra -Wno-unused-parameter)
        if(TORITO_ENABLE_ASAN)
            target_compile_options(${TARGET_NAME} PRIVATE -fsanitize=address -fno-omit-frame-pointer)
            target_link_options(${TARGET_NAME} PRIVATE -fsanitize=address)
        endif()
        if(TORITO_ENABLE_UBSAN)
            target_compile_options(${TARGET_NAME} PRIVATE -fsanitize=undefined -fno-omit-frame-pointer)
            target_link_options(${TARGET_NAME} PRIVATE -fsanitize=undefined)
        endif()
    endif()
endfunction()

function(torito_register_ctest TARGET_NAME)
    add_test(NAME ${TARGET_NAME} COMMAND ${TARGET_NAME})
    if(TORITO_ENABLE_ASAN OR TORITO_ENABLE_UBSAN)
        set_tests_properties(${TARGET_NAME} PROPERTIES
            ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0;UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1"
        )
    endif()
endfunction()

# 1. Internal subsystem unit tests (PEFile, MemoryAllocator, HeapManager, VFS, Registry)
add_executable(torito_unit_tests
    unit/test_config_and_presets.cpp
    unit/test_cpu_features.cpp
    unit/test_startup_hooks.cpp
    unit/test_lua_budget.cpp
    unit/test_amsi_lua.cpp
    unit/test_hooks_winhttp.cpp
    unit/test_hooks_wininet.cpp
    unit/test_hooks_iphlpapi.cpp
    unit/test_hooks_netapi32.cpp
    unit/test_lua_layers.cpp
    unit/test_hooks_ntdll.cpp
    unit/test_hooks_dnsapi_wintrust_cryptbase.cpp
    unit/test_hooks_kernel32.cpp
    unit/test_hooks_crypt32_sechost.cpp
    unit/test_hooks_user32.cpp
    unit/test_hooks_ws2_32.cpp
    unit/test_hooks_bcrypt.cpp
    unit/test_hooks_advapi32_crypto.cpp
    unit/test_hooks_urlmon_ncrypt.cpp
    unit/test_memory_and_heap.cpp
    unit/test_vfs_and_registry.cpp
    unit/test_pe_parser.cpp
)
target_include_directories(torito_unit_tests PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_SOURCE_DIR}/src/include"
    "${CMAKE_SOURCE_DIR}/src/include/torito"
)
target_link_libraries(torito_unit_tests PRIVATE
    Torito::Engine
    GTest::gtest_main
    ${TORITO_CAPSTONE_TARGET}
    ${TORITO_UNICORN_TARGET}
    ${TORITO_JSON_TARGET}
)
torito_configure_test_target(torito_unit_tests)
torito_register_ctest(torito_unit_tests)

# 2. Public-SDK-only integration tests (execution, snapshots, Lua runtime)
add_executable(torito_integration_tests
    integration/test_execution_and_lifecycle.cpp
    integration/test_drop_file.cpp
    integration/test_snapshots.cpp
    integration/test_lua_runtime.cpp
)
target_include_directories(torito_integration_tests PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
)
target_link_libraries(torito_integration_tests PRIVATE
    Torito::Engine
    GTest::gtest_main
)
torito_configure_test_target(torito_integration_tests)
torito_register_ctest(torito_integration_tests)

# 3. Public-SDK-only regression tests
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/regression/test_regressions.cpp")
    add_executable(torito_regression_tests
        regression/test_regressions.cpp
        regression/test_security_isolation.cpp
    )
    target_include_directories(torito_regression_tests PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
    )
    target_link_libraries(torito_regression_tests PRIVATE
        Torito::Engine
        GTest::gtest_main
    )
    torito_configure_test_target(torito_regression_tests)
    torito_register_ctest(torito_regression_tests)
endif()

add_executable(torito_dump_hook_registry ../tools/dump_hook_registry.cpp)
target_include_directories(torito_dump_hook_registry PRIVATE "${CMAKE_SOURCE_DIR}/src/include" "${CMAKE_SOURCE_DIR}/src/include/torito")
target_link_libraries(torito_dump_hook_registry PRIVATE Torito::Engine ${TORITO_CAPSTONE_TARGET} ${TORITO_UNICORN_TARGET} ${TORITO_JSON_TARGET})
torito_configure_test_target(torito_dump_hook_registry)

# 4. hooks/manifest.json must match the registration table and Lua files
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
    add_test(NAME torito_hook_manifest
        COMMAND ${Python3_EXECUTABLE} -I "${CMAKE_SOURCE_DIR}/tools/gen_hook_manifest.py" --check --registry-tool $<TARGET_FILE:torito_dump_hook_registry>)
endif()

# 5. A relocated install finds its hooks next to the library
if(UNIX AND NOT APPLE AND NOT IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}" AND NOT IS_ABSOLUTE "${CMAKE_INSTALL_DATADIR}")
    add_test(NAME torito_install_relocation
        COMMAND ${CMAKE_COMMAND}
            -DBUILD_DIR=${CMAKE_BINARY_DIR}
            -DLIBDIR=${CMAKE_INSTALL_LIBDIR}
            -DDATADIR=${CMAKE_INSTALL_DATADIR}
            -DSOURCE_HOOKS=${CMAKE_SOURCE_DIR}/hooks
            -DTOOL=$<TARGET_FILE:torito_dump_hook_registry>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/install_relocation.cmake)
endif()
