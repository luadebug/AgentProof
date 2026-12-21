cmake_minimum_required(VERSION 3.24)
project(AgentProof VERSION 0.1.0 LANGUAGES C CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "Protected sessions require Linux. Windows and macOS adapters are not available.")
endif()
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# AUI expects every executable in bin/; the desktop finds agentproof-endpoint beside itself.
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
find_package(OpenSSL REQUIRED)
find_package(nlohmann_json 3.10 REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SECCOMP REQUIRED IMPORTED_TARGET libseccomp)
pkg_check_modules(FUSE3 REQUIRED IMPORTED_TARGET fuse3>=3.12)
find_program(BWRAP NAMES bwrap REQUIRED NO_CMAKE_ENVIRONMENT_PATH)
# Decompresses the host kernel's modules for the disposable virtual machine.
find_program(ZSTD NAMES zstd REQUIRED NO_CMAKE_ENVIRONMENT_PATH)

add_executable(agentproof-guard endpoint/platform/linux/guard.cpp)
target_link_libraries(agentproof-guard PRIVATE PkgConfig::SECCOMP)
# Portable core, then the services each operating system provides behind platform.hpp and isolation.hpp.
add_executable(agentproof-endpoint endpoint/session.cpp endpoint/state.cpp endpoint/tree.cpp endpoint/agent.cpp
    endpoint/supervisor.cpp endpoint/workspace.cpp endpoint/tools.cpp endpoint/configs.cpp
    endpoint/platform/posix/platform.cpp endpoint/platform/posix/fuse.cpp endpoint/platform/posix/tree.cpp
    endpoint/platform/linux/platform.cpp endpoint/platform/linux/isolation.cpp endpoint/platform/linux/resources.cpp)
target_include_directories(agentproof-endpoint PRIVATE endpoint endpoint/platform/linux)
target_link_libraries(agentproof-endpoint PRIVATE OpenSSL::Crypto nlohmann_json::nlohmann_json PkgConfig::FUSE3)
target_compile_definitions(agentproof-endpoint PRIVATE BWRAP="${BWRAP}" ZSTD="${ZSTD}")
# The guest's first process: it needs nothing from the guest until /usr is mounted.
add_executable(agentproof-vm-init endpoint/platform/linux/vm/init.c)
target_link_options(agentproof-vm-init PRIVATE -static)
set_target_properties(agentproof-vm-init PROPERTIES OUTPUT_NAME init RUNTIME_OUTPUT_DIRECTORY
    "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/vm")
add_dependencies(agentproof-endpoint agentproof-guard agentproof-vm-init)
# Helpers the endpoint runs or binds into the sandbox; they live beside the binaries.
foreach(helper endpoint/broker.py endpoint/bridge.py endpoint/inventory.py integrations/omp/launch.py
        integrations/omp/system.md endpoint/configs.py endpoint/control_scan.py endpoint/quarantine.py)
    get_filename_component(name ${helper} NAME)
    configure_file(${helper} ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/${name} COPYONLY)
endforeach()
foreach(helper endpoint/platform/linux/vm/run.py endpoint/platform/linux/vm/guest.py)
    get_filename_component(name ${helper} NAME)
    configure_file(${helper} ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/vm/${name} COPYONLY)
endforeach()
foreach(target agentproof-endpoint agentproof-guard agentproof-vm-init)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Werror=return-type)
endforeach()

option(AGENTPROOF_DESKTOP "Build the AUI desktop" ON)
if(AGENTPROOF_DESKTOP)
    add_subdirectory(endpoint/gui)
endif()
include(CTest)
if(BUILD_TESTING)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    foreach(suite control_scan configs)
        add_test(NAME ${suite} COMMAND /usr/bin/python3 -I ${CMAKE_CURRENT_SOURCE_DIR}/endpoint/tests/${suite}.py -v)
        set_tests_properties(${suite} PROPERTIES TIMEOUT 60)
    endforeach()
    add_test(NAME protected-sessions COMMAND Python3::Interpreter
        ${CMAKE_CURRENT_SOURCE_DIR}/endpoint/tests/sessions.py $<TARGET_FILE:agentproof-endpoint> -v)
    add_test(NAME evidence COMMAND Python3::Interpreter
        ${CMAKE_CURRENT_SOURCE_DIR}/endpoint/tests/evidence.py $<TARGET_FILE:agentproof-endpoint> -v)
    add_test(NAME agent-sessions COMMAND Python3::Interpreter
        ${CMAKE_CURRENT_SOURCE_DIR}/endpoint/tests/agent.py $<TARGET_FILE:agentproof-endpoint> -v)
    # The endpoint runs the broker with the system interpreter, so test it with the same one.
    add_test(NAME inference-broker COMMAND /usr/bin/python3 -I
        ${CMAKE_CURRENT_SOURCE_DIR}/endpoint/tests/broker.py -v)
    add_test(NAME resource-limits COMMAND Python3::Interpreter
        ${CMAKE_CURRENT_SOURCE_DIR}/endpoint/tests/resources.py $<TARGET_FILE:agentproof-endpoint> -v)
    add_test(NAME disposable-vm COMMAND /usr/bin/python3 -I ${CMAKE_CURRENT_SOURCE_DIR}/endpoint/platform/linux/vm/test_vm.py
        ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/vm/run.py ${BWRAP} ${ZSTD} -v)
    set_tests_properties(protected-sessions evidence agent-sessions inference-broker resource-limits disposable-vm
        PROPERTIES TIMEOUT 180)
    if(AGENTPROOF_DESKTOP)
        # AUI UI tests: headless stub windows and the software renderer; screenshots go to reports/.
        add_test(NAME desktop-ui COMMAND Tests WORKING_DIRECTORY "${CMAKE_BINARY_DIR}")
        set_tests_properties(desktop-ui PROPERTIES TIMEOUT 120)
    endif()
endif()
