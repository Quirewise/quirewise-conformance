cmake_minimum_required(VERSION 3.21)
project(QuirewiseConformance VERSION 0.8.0 NONE)

include(CTest)

find_package(Python3 COMPONENTS Interpreter REQUIRED)

set(QUIREWISE_CLI_EXECUTABLE "" CACHE FILEPATH
    "Path to the built quirewise CLI used by the conformance run")

add_custom_target(quirewise_conformance
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/runner.py"
            --quirewise "${QUIREWISE_CLI_EXECUTABLE}"
            --corpus "${CMAKE_CURRENT_SOURCE_DIR}/corpus/manifest.json"
            --report "${CMAKE_CURRENT_BINARY_DIR}/conformance.json"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    VERBATIM)

if(BUILD_TESTING AND QUIREWISE_CLI_EXECUTABLE)
    add_test(NAME quirewise_conformance
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/runner.py"
                --quirewise "${QUIREWISE_CLI_EXECUTABLE}"
                --corpus "${CMAKE_CURRENT_SOURCE_DIR}/corpus/manifest.json"
                --report "${CMAKE_CURRENT_BINARY_DIR}/conformance.json")
endif()
