cmake_minimum_required(VERSION 3.15)

if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

project(Torito LANGUAGES C CXX VERSION 0.1.1)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(TORITO_ALLOW_FETCHCONTENT "Allow fetching missing Lua/sol2 dependencies from the network when system packages are unavailable" ON)
option(TORITO_ENABLE_ASAN "Enable AddressSanitizer" OFF)
option(TORITO_ENABLE_UBSAN "Enable UndefinedBehaviorSanitizer" OFF)
option(TORITO_BUILD_TESTS "Build Torito GoogleTest suite" OFF)
option(TORITO_BUILD_EXAMPLES "Build Torito SDK examples" OFF)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

# Source files
file(GLOB_RECURSE SRC_FILES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/include/torito/*.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/include/torito/*.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/include/torito/*.ipp"
)

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/Version.hpp.in"
    "${CMAKE_CURRENT_BINARY_DIR}/generated/torito/Version.hpp"
    @ONLY
)

add_library(ToritoEngine SHARED ${SRC_FILES})
add_library(Torito::Engine ALIAS ToritoEngine)
# Relative to the library, so `cmake --install --prefix` keeps finding the hooks
file(RELATIVE_PATH TORITO_HOOKS_FROM_LIBDIR
    "${CMAKE_INSTALL_FULL_LIBDIR}" "${CMAKE_INSTALL_FULL_DATADIR}/torito/hooks")
target_compile_definitions(ToritoEngine PRIVATE
    TORITO_HOOKS_FROM_LIBDIR="${TORITO_HOOKS_FROM_LIBDIR}"
    TORITO_SOURCE_HOOKS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/hooks"
    TORITO_BUILD_DIR="${CMAKE_CURRENT_BINARY_DIR}"
    TORITO_INSTALLED_HOOKS_DIR="${CMAKE_INSTALL_FULL_DATADIR}/torito/hooks")
target_link_libraries(ToritoEngine PRIVATE ${CMAKE_DL_LIBS})

target_include_directories(ToritoEngine
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/generated>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src/include/torito
)

# ---------------------------------------------------------------------------
# External dependencies (system-first discovery with pinned offline/network fallback)
# ---------------------------------------------------------------------------
find_package(PkgConfig QUIET)

# 1. nlohmann/json (>= 3.9, tested 3.11.3) — transitive in <torito/Core/Common.hpp>
set(TORITO_JSON_INCLUDE_DIRS "")
find_package(nlohmann_json 3.9 CONFIG QUIET)
if(TARGET nlohmann_json::nlohmann_json)
    set(TORITO_JSON_TARGET nlohmann_json::nlohmann_json)
    message(STATUS "Found nlohmann_json: ${nlohmann_json_VERSION} (CMake package)")
else()
    find_path(NLOHMANN_JSON_INCLUDE_DIR NAMES nlohmann/json.hpp PATHS "/usr/include" "/usr/local/include")
    if(NOT NLOHMANN_JSON_INCLUDE_DIR)
        message(FATAL_ERROR "Could not find nlohmann_json (>= 3.9). Install nlohmann-json3-dev or set CMAKE_PREFIX_PATH.")
    endif()
    add_library(Torito_nlohmann_json INTERFACE)
    add_library(Torito::nlohmann_json ALIAS Torito_nlohmann_json)
    target_include_directories(Torito_nlohmann_json INTERFACE "${NLOHMANN_JSON_INCLUDE_DIR}")
    set(TORITO_JSON_TARGET Torito::nlohmann_json)
    set(TORITO_JSON_INCLUDE_DIRS "${NLOHMANN_JSON_INCLUDE_DIR}")
    message(STATUS "Found nlohmann_json header: ${NLOHMANN_JSON_INCLUDE_DIR}")
endif()

# 2. Capstone (>= 5.0, tested 5.0.7) — transitive in <torito/Core/Common.hpp>
set(TORITO_CAPSTONE_INCLUDE_DIRS "")
find_package(capstone CONFIG QUIET)
if(TARGET capstone::capstone)
    set(TORITO_CAPSTONE_TARGET capstone::capstone)
    message(STATUS "Found Capstone: ${capstone_VERSION} (CMake package)")
elseif(TARGET capstone)
    set(TORITO_CAPSTONE_TARGET capstone)
    message(STATUS "Found Capstone (CMake target)")
else()
    if(PKG_CONFIG_FOUND)
        pkg_check_modules(CAPSTONE QUIET IMPORTED_TARGET "capstone>=5.0")
    endif()
    if(TARGET PkgConfig::CAPSTONE)
        set(TORITO_CAPSTONE_TARGET PkgConfig::CAPSTONE)
        set(TORITO_CAPSTONE_INCLUDE_DIRS "${CAPSTONE_INCLUDE_DIRS}")
        message(STATUS "Found Capstone: ${CAPSTONE_VERSION} (pkg-config)")
    else()
        find_path(CAPSTONE_INCLUDE_DIR NAMES capstone/capstone.h PATHS "/usr/include" "/usr/local/include")
        find_library(CAPSTONE_LIBRARY NAMES capstone capstone-static PATHS "/usr/lib" "/usr/lib/x86_64-linux-gnu" "/usr/local/lib")
        if(NOT CAPSTONE_INCLUDE_DIR OR NOT CAPSTONE_LIBRARY)
            message(FATAL_ERROR "Could not find Capstone (>= 5.0). Install libcapstone-dev or set PKG_CONFIG_PATH / CMAKE_PREFIX_PATH.")
        endif()
        add_library(Torito::capstone UNKNOWN IMPORTED)
        set_target_properties(Torito::capstone PROPERTIES
            IMPORTED_LOCATION "${CAPSTONE_LIBRARY}"
            INTERFACE_INCLUDE_DIRECTORIES "${CAPSTONE_INCLUDE_DIR}"
        )
        set(TORITO_CAPSTONE_TARGET Torito::capstone)
        set(TORITO_CAPSTONE_INCLUDE_DIRS "${CAPSTONE_INCLUDE_DIR}")
        message(STATUS "Found Capstone: ${CAPSTONE_LIBRARY} (include: ${CAPSTONE_INCLUDE_DIR})")
    endif()
endif()

# 3. Unicorn (>= 2.0, tested 2.1.4) — transitive in <torito/Core/Common.hpp>
set(TORITO_UNICORN_INCLUDE_DIRS "")
if(PKG_CONFIG_FOUND)
    pkg_check_modules(UNICORN QUIET IMPORTED_TARGET "unicorn>=2.0")
endif()
if(TARGET PkgConfig::UNICORN)
    set(TORITO_UNICORN_TARGET PkgConfig::UNICORN)
    set(TORITO_UNICORN_INCLUDE_DIRS "${UNICORN_INCLUDE_DIRS}")
    message(STATUS "Found Unicorn: ${UNICORN_VERSION} (pkg-config)")
else()
    find_path(UNICORN_INCLUDE_DIR NAMES unicorn/unicorn.h PATHS "/usr/include" "/usr/local/include")
    find_library(UNICORN_LIBRARY NAMES unicorn PATHS "/usr/lib" "/usr/lib/x86_64-linux-gnu" "/usr/local/lib")
    if(NOT UNICORN_INCLUDE_DIR OR NOT UNICORN_LIBRARY)
        message(FATAL_ERROR "Could not find Unicorn (>= 2.0). Install libunicorn-dev or set PKG_CONFIG_PATH / CMAKE_PREFIX_PATH.")
    endif()
    add_library(Torito::unicorn UNKNOWN IMPORTED)
    set_target_properties(Torito::unicorn PROPERTIES
        IMPORTED_LOCATION "${UNICORN_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${UNICORN_INCLUDE_DIR}"
    )
    set(TORITO_UNICORN_TARGET Torito::unicorn)
    set(TORITO_UNICORN_INCLUDE_DIRS "${UNICORN_INCLUDE_DIR}")
    message(STATUS "Found Unicorn: ${UNICORN_LIBRARY} (include: ${UNICORN_INCLUDE_DIR})")
endif()

# 4. Lua (5.4, tested 5.4.6) — private implementation dependency
set(TORITO_LUA_FOUND FALSE)
find_package(Lua 5.4 QUIET)
if(LUA_FOUND AND LUA_VERSION_STRING VERSION_GREATER_EQUAL "5.4" AND LUA_VERSION_STRING VERSION_LESS "5.5")
    set(TORITO_LUA_FOUND TRUE)
    if(TARGET Lua::Lua)
        set(TORITO_LUA_TARGET Lua::Lua)
    else()
        add_library(Torito::lua INTERFACE IMPORTED)
        set_target_properties(Torito::lua PROPERTIES
            INTERFACE_INCLUDE_DIRECTORIES "${LUA_INCLUDE_DIR}"
            INTERFACE_LINK_LIBRARIES "${LUA_LIBRARIES}"
        )
        set(TORITO_LUA_TARGET Torito::lua)
    endif()
    message(STATUS "Found system Lua: ${LUA_VERSION_STRING} (FindLua)")
elseif(PKG_CONFIG_FOUND)
    foreach(_torito_lua_pc IN ITEMS lua5.4 lua-5.4 lua)
        pkg_check_modules(LUA QUIET IMPORTED_TARGET "${_torito_lua_pc}")
        if(LUA_FOUND AND LUA_VERSION VERSION_GREATER_EQUAL "5.4" AND LUA_VERSION VERSION_LESS "5.5" AND TARGET PkgConfig::LUA)
            set(TORITO_LUA_FOUND TRUE)
            set(TORITO_LUA_TARGET PkgConfig::LUA)
            message(STATUS "Found system Lua: ${LUA_VERSION} (pkg-config: ${_torito_lua_pc})")
            break()
        endif()
    endforeach()
endif()

if(NOT TORITO_LUA_FOUND)
    if((NOT TORITO_ALLOW_FETCHCONTENT OR FETCHCONTENT_FULLY_DISCONNECTED) AND NOT FETCHCONTENT_SOURCE_DIR_LUA)
        message(FATAL_ERROR
            "Could not find system Lua 5.4 and network FetchContent is disabled "
            "(TORITO_ALLOW_FETCHCONTENT=${TORITO_ALLOW_FETCHCONTENT}, FETCHCONTENT_FULLY_DISCONNECTED=${FETCHCONTENT_FULLY_DISCONNECTED}). "
            "Install system Lua 5.4 development files (e.g. liblua5.4-dev) or pass -DFETCHCONTENT_SOURCE_DIR_LUA=/path/to/lua-5.4.6."
        )
    endif()

    include(FetchContent)
    FetchContent_Declare(
        lua
        URL https://www.lua.org/ftp/lua-5.4.6.tar.gz
        URL_HASH SHA256=7d5ea1b9cb6aa0b59ca3dde1c6adcb57ef83a1ba8e5432c0ecd06bf439b3ad88
    )
    FetchContent_MakeAvailable(lua)

    file(GLOB LUA_SRC CONFIGURE_DEPENDS "${lua_SOURCE_DIR}/src/*.c")
    list(REMOVE_ITEM LUA_SRC "${lua_SOURCE_DIR}/src/lua.c" "${lua_SOURCE_DIR}/src/luac.c")
    add_library(torito_lua_objs OBJECT ${LUA_SRC})
    set_target_properties(torito_lua_objs PROPERTIES POSITION_INDEPENDENT_CODE ON)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(torito_lua_objs PRIVATE -w)
        if(TORITO_ENABLE_ASAN)
            target_compile_options(torito_lua_objs PRIVATE -fsanitize=address -fno-omit-frame-pointer)
        endif()
    endif()
    target_include_directories(torito_lua_objs PUBLIC "${lua_SOURCE_DIR}/src")
    target_sources(ToritoEngine PRIVATE $<TARGET_OBJECTS:torito_lua_objs>)
    target_include_directories(ToritoEngine SYSTEM PRIVATE "${lua_SOURCE_DIR}/src")
    message(STATUS "Using pinned FetchContent Lua 5.4.6 (${lua_SOURCE_DIR})")
endif()

# 5. sol2 (>= 3.3, tested 3.5.0) — private implementation dependency
set(TORITO_SOL2_FOUND FALSE)
find_package(sol2 3.3 CONFIG QUIET)
if(TARGET sol2::sol2)
    set(TORITO_SOL2_FOUND TRUE)
    set(TORITO_SOL2_TARGET sol2::sol2)
    message(STATUS "Found system sol2: ${sol2_VERSION} (CMake package)")
else()
    find_path(SOL2_INCLUDE_DIR NAMES sol/sol.hpp PATHS "/usr/include" "/usr/local/include")
    if(SOL2_INCLUDE_DIR)
        set(TORITO_SOL2_FOUND TRUE)
        add_library(Torito::sol2 INTERFACE IMPORTED)
        set_target_properties(Torito::sol2 PROPERTIES
            INTERFACE_INCLUDE_DIRECTORIES "${SOL2_INCLUDE_DIR}"
        )
        set(TORITO_SOL2_TARGET Torito::sol2)
        message(STATUS "Found system sol2 header: ${SOL2_INCLUDE_DIR}")
    endif()
endif()

if(NOT TORITO_SOL2_FOUND)
    if((NOT TORITO_ALLOW_FETCHCONTENT OR FETCHCONTENT_FULLY_DISCONNECTED) AND NOT FETCHCONTENT_SOURCE_DIR_SOL2)
        message(FATAL_ERROR
            "Could not find system sol2 (>= 3.3) and network FetchContent is disabled "
            "(TORITO_ALLOW_FETCHCONTENT=${TORITO_ALLOW_FETCHCONTENT}, FETCHCONTENT_FULLY_DISCONNECTED=${FETCHCONTENT_FULLY_DISCONNECTED}). "
            "Install sol2 development headers or pass -DFETCHCONTENT_SOURCE_DIR_SOL2=/path/to/sol2-3.5.0."
        )
    endif()

    include(FetchContent)
    FetchContent_Declare(
        sol2
        URL https://github.com/ThePhD/sol2/archive/refs/tags/v3.5.0.tar.gz
        URL_HASH SHA256=86c0f6d2836b184a250fc2907091c076bf53c9603dd291eaebade36cc342e13c
        SOURCE_SUBDIR include
    )
    FetchContent_MakeAvailable(sol2)
    target_include_directories(ToritoEngine SYSTEM PRIVATE "${sol2_SOURCE_DIR}/include")
    message(STATUS "Using pinned FetchContent sol2 v3.5.0 (${sol2_SOURCE_DIR})")
endif()

# 6. Optional llvm-pdbutil for runtime ntoskrnl.pdb type extraction
find_program(TORITO_LLVM_PDBUTIL NAMES llvm-pdbutil llvm-pdbutil-21 llvm-pdbutil-20 llvm-pdbutil-19 llvm-pdbutil-18)
if(TORITO_LLVM_PDBUTIL)
    set(TORITO_HAS_LLVM_PDBUTIL 1)
    message(STATUS "Found optional llvm-pdbutil: ${TORITO_LLVM_PDBUTIL} (runtime PDB offset extraction enabled)")
else()
    set(TORITO_HAS_LLVM_PDBUTIL 0)
    message(STATUS "llvm-pdbutil: not found (optional: runtime PDB offset extraction disabled; using JSON/built-in offsets)")
endif()

# All third-party dependencies (Capstone, Unicorn, nlohmann/json, Lua, sol2) are
# strictly internal implementation details hidden behind the public SDK Pimpl boundary.
target_link_libraries(ToritoEngine
    PRIVATE
        ${TORITO_CAPSTONE_TARGET}
        ${TORITO_UNICORN_TARGET}
        ${TORITO_JSON_TARGET}
        ${CMAKE_DL_LIBS}
)
if(TORITO_LUA_FOUND)
    target_link_libraries(ToritoEngine PRIVATE ${TORITO_LUA_TARGET})
endif()
if(TORITO_SOL2_FOUND)
    target_link_libraries(ToritoEngine PRIVATE ${TORITO_SOL2_TARGET})
endif()

target_compile_definitions(ToritoEngine
    PRIVATE
        TORITO_HAS_LLVM_PDBUTIL=${TORITO_HAS_LLVM_PDBUTIL}
        TORITO_INSTALL_DATADIR="${CMAKE_INSTALL_FULL_DATADIR}/torito"
        TORITO_SOURCE_DATADIR="${CMAKE_CURRENT_SOURCE_DIR}/data"
)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(ToritoEngine PRIVATE -Wall -Wextra -Wformat=2 -Wno-unused-parameter)
    if(TORITO_ENABLE_ASAN)
        target_compile_options(ToritoEngine PRIVATE -fsanitize=address -fno-omit-frame-pointer)
        target_link_options(ToritoEngine PRIVATE -fsanitize=address)
    endif()
    if(TORITO_ENABLE_UBSAN)
        target_compile_options(ToritoEngine PRIVATE -fsanitize=undefined -fno-omit-frame-pointer)
        target_link_options(ToritoEngine PRIVATE -fsanitize=undefined)
    endif()
endif()

set_target_properties(ToritoEngine PROPERTIES
    OUTPUT_NAME "torito"
    EXPORT_NAME Engine
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
)

# ---------------------------------------------------------------------------
# Installation & CMake package export
# ---------------------------------------------------------------------------
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/generated/torito/Version.hpp"
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/torito
)
install(DIRECTORY hooks/ DESTINATION ${CMAKE_INSTALL_DATADIR}/torito/hooks
    FILES_MATCHING PATTERN "*.lua" PATTERN "manifest.json")

install(DIRECTORY include/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/data/kernel_offsets.json"
    DESTINATION ${CMAKE_INSTALL_DATADIR}/torito
)

install(TARGETS ToritoEngine
    EXPORT ToritoTargets
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(EXPORT ToritoTargets
    FILE ToritoTargets.cmake
    NAMESPACE Torito::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Torito
)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ToritoConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/ToritoConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Torito
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/ToritoConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/ToritoConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/ToritoConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Torito
)

install(FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE"
    DESTINATION ${CMAKE_INSTALL_DOCDIR}
)

# ---------------------------------------------------------------------------
# Packaging (CPack)
# ---------------------------------------------------------------------------
set(CPACK_PACKAGE_NAME "Torito")
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Torito standalone Windows PE user-mode emulation SDK")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
set(CPACK_GENERATOR "TGZ")
include(CPack)

# ---------------------------------------------------------------------------
# Optional Tests & Examples
# ---------------------------------------------------------------------------
if(TORITO_BUILD_TESTS)
    enable_testing()
    find_package(GTest REQUIRED)
    add_subdirectory(tests)
endif()

if(TORITO_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()
