if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
    message(FATAL_ERROR "The AgentProof desktop requires Linux x86_64")
endif()

# AUI master, pinned to a commit. Update both values together.
set(AUI_VERSION 819723c79022f4783bc7436f214f1db5e9e5b857)
set(AUI_BOOT_SHA256 b30de3a962c706c3f9845986dafe882c8f350c36a7ff9c8d64007912a5f5f615)
file(DOWNLOAD "https://raw.githubusercontent.com/aui-framework/aui/${AUI_VERSION}/aui.boot.cmake"
    "${CMAKE_BINARY_DIR}/aui.boot.cmake" EXPECTED_HASH "SHA256=${AUI_BOOT_SHA256}" TLS_VERIFY ON)
include("${CMAKE_BINARY_DIR}/aui.boot.cmake")
set(aui_components core views image uitests)
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    # The remote agent for aui-remote, never in release builds. With curl, json and network AUI also builds
    # the aui-remote client itself.
    list(APPEND aui_components dev_extras curl json network)
endif()
auib_import(aui https://github.com/aui-framework/aui VERSION ${AUI_VERSION} COMPONENTS ${aui_components})

find_package(Threads REQUIRED)
find_package(Fontconfig REQUIRED)
aui_executable(agentproof-desktop)
add_dependencies(agentproof-desktop agentproof-endpoint)
aui_link(agentproof-desktop PRIVATE aui::core aui::views aui::image
    nlohmann_json::nlohmann_json Threads::Threads Fontconfig::Fontconfig)
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    aui_link(agentproof-desktop PRIVATE aui::dev_extras)
    file(CREATE_LINK "${aui_ROOT}/bin/aui-remote" "${CMAKE_BINARY_DIR}/bin/aui-remote" SYMBOLIC)
endif()
aui_compile_assets(agentproof-desktop)
aui_enable_tests(agentproof-desktop)
# Generated asset sources do not exist at configure time, so aui_enable_tests does not copy them.
aui_compile_assets(Tests)
