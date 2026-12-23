cmake_minimum_required(VERSION 3.16)
project(trajectdb_edge_cpp VERSION 1.13.2 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(TRAJECTDB_BUILD_TESTS "Build the C++20 Edge SDK end-to-end test binary" ON)
set(TRAJECTDB_LIB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../target/edge"
    CACHE PATH "Directory containing compiled libtrajectdb (.so/.dylib/.a)")

find_library(TRAJECTDB_LIBRARY
    NAMES trajectdb
    PATHS "${TRAJECTDB_LIB_DIR}"
          "${CMAKE_CURRENT_SOURCE_DIR}/../../target/release"
          "${CMAKE_CURRENT_SOURCE_DIR}/../../target/debug"
    NO_DEFAULT_PATH
)

if(NOT TRAJECTDB_LIBRARY)
    find_library(TRAJECTDB_LIBRARY NAMES trajectdb)
endif()

add_library(trajectdb_edge_cpp INTERFACE)
add_library(trajectdb::edge_cpp ALIAS trajectdb_edge_cpp)

target_compile_features(trajectdb_edge_cpp INTERFACE cxx_std_20)
target_include_directories(trajectdb_edge_cpp INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../c>
    $<INSTALL_INTERFACE:include>
)

if(TRAJECTDB_LIBRARY)
    target_link_libraries(trajectdb_edge_cpp INTERFACE "${TRAJECTDB_LIBRARY}")
endif()

if(TRAJECTDB_BUILD_TESTS AND TRAJECTDB_LIBRARY)
    enable_testing()
    add_executable(test_cpp_edge test_cpp_edge.cpp)
    target_link_libraries(test_cpp_edge PRIVATE trajectdb::edge_cpp)
    if(MSVC)
        target_compile_options(test_cpp_edge PRIVATE /W4 /WX)
    else()
        target_compile_options(test_cpp_edge PRIVATE -Wall -Wextra -Werror)
    endif()
    add_test(NAME trajectdb_cpp20_edge_e2e COMMAND test_cpp_edge)
endif()
