cmake_minimum_required(VERSION 3.16)
project(trajectdb_ros2 VERSION 1.13.2 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(TRAJECTDB_ROS2_STANDALONE "Build standalone test binary without ROS 2 / ament_cmake" OFF)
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
    find_library(TRAJECTDB_LIBRARY NAMES trajectdb REQUIRED)
endif()

set(TRAJECTDB_INCLUDE_DIRS
    "${CMAKE_CURRENT_SOURCE_DIR}/../cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/../c"
)

if(NOT TRAJECTDB_ROS2_STANDALONE)
    find_package(ament_cmake REQUIRED)
    find_package(rclcpp REQUIRED)
    find_package(std_msgs REQUIRED)
    find_package(sensor_msgs REQUIRED)
    find_package(nav_msgs REQUIRED)

    add_executable(trajectdb_recorder_node src/trajectdb_recorder_node.cpp)
    target_compile_definitions(trajectdb_recorder_node PRIVATE TRAJECTDB_HAS_RCLCPP=1)
    target_include_directories(trajectdb_recorder_node PRIVATE ${TRAJECTDB_INCLUDE_DIRS})
    target_link_libraries(trajectdb_recorder_node "${TRAJECTDB_LIBRARY}")
    ament_target_dependencies(trajectdb_recorder_node
        rclcpp
        std_msgs
        sensor_msgs
        nav_msgs
    )

    if(NOT MSVC)
        target_compile_options(trajectdb_recorder_node PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    install(TARGETS trajectdb_recorder_node
        DESTINATION lib/${PROJECT_NAME}
    )

    ament_package()
else()
    add_executable(trajectdb_recorder_node_test src/trajectdb_recorder_node.cpp)
    target_compile_definitions(trajectdb_recorder_node_test PRIVATE TRAJECTDB_ROS2_STANDALONE_TEST=1)
    target_include_directories(trajectdb_recorder_node_test PRIVATE ${TRAJECTDB_INCLUDE_DIRS})
    target_link_libraries(trajectdb_recorder_node_test "${TRAJECTDB_LIBRARY}")
    if(NOT MSVC)
        target_compile_options(trajectdb_recorder_node_test PRIVATE -Wall -Wextra -Werror)
    endif()
endif()
