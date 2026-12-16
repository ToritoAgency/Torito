cmake_minimum_required(VERSION 3.15)
project(ToritoExamples LANGUAGES CXX)

if(NOT TARGET Torito::Engine)
    find_package(Torito CONFIG REQUIRED)
endif()

add_executable(minimal_runner minimal_runner.cpp)
target_link_libraries(minimal_runner PRIVATE Torito::Engine)
set_target_properties(minimal_runner PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
)

add_executable(run_file run_file.cpp)
target_link_libraries(run_file PRIVATE Torito::Engine)
set_target_properties(run_file PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
)
