set(AUI_SOURCE "${PROJECT_SOURCE_DIR}/third_party/aui")
if(EXISTS "${AUI_SOURCE}/.git")
    # AUI.Boot keys its build cache by VERSION, including for local sources.
    find_package(Git REQUIRED)
    execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${AUI_SOURCE}" rev-parse HEAD
        OUTPUT_VARIABLE AUI_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
    include("${AUI_SOURCE}/aui.boot.cmake")
else()
    # Keep source archives and non-recursive clones buildable without the submodule.
    set(AUI_REPOSITORY luadebug/aui)
    set(AUI_SOURCE "https://github.com/${AUI_REPOSITORY}")
    set(AUI_VERSION 82bbe3e58f2ea6093eb2f4cc085425bbc08067fd)
    set(AUI_BOOT_SHA256 b30de3a962c706c3f9845986dafe882c8f350c36a7ff9c8d64007912a5f5f615)
    file(DOWNLOAD "https://raw.githubusercontent.com/${AUI_REPOSITORY}/${AUI_VERSION}/aui.boot.cmake"
        "${CMAKE_BINARY_DIR}/aui.boot.cmake" EXPECTED_HASH "SHA256=${AUI_BOOT_SHA256}" TLS_VERIFY ON)
    include("${CMAKE_BINARY_DIR}/aui.boot.cmake")
endif()
set(aui_components core views image uitests)
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    # The remote agent for aui-remote, never in release builds. With curl, json and network AUI also builds
    # the aui-remote client itself.
    list(APPEND aui_components dev_extras curl json network)
endif()
auib_import(aui "${AUI_SOURCE}" VERSION ${AUI_VERSION} COMPONENTS ${aui_components})

find_package(Threads REQUIRED)
aui_executable(agentproof-desktop)
add_dependencies(agentproof-desktop agentproof-endpoint)
aui_link(agentproof-desktop PRIVATE aui::core aui::views aui::image nlohmann_json::nlohmann_json Threads::Threads)
# Fonts come from fontconfig on Linux and from fixed system font files elsewhere; FSEvents watches macOS configs.
if(AGENTPROOF_OS STREQUAL "linux")
    find_package(Fontconfig REQUIRED)
    aui_link(agentproof-desktop PRIVATE Fontconfig::Fontconfig)
elseif(AGENTPROOF_OS STREQUAL "macos")
    find_library(CORE_SERVICES CoreServices REQUIRED)
    aui_link(agentproof-desktop PRIVATE ${CORE_SERVICES})
endif()
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    aui_link(agentproof-desktop PRIVATE aui::dev_extras)
    file(CREATE_LINK "${aui_ROOT}/bin/aui-remote${CMAKE_EXECUTABLE_SUFFIX}"
        "${CMAKE_BINARY_DIR}/bin/aui-remote${CMAKE_EXECUTABLE_SUFFIX}" SYMBOLIC COPY_ON_ERROR)
endif()
aui_compile_assets(agentproof-desktop)
aui_enable_tests(agentproof-desktop)
# Generated asset sources do not exist at configure time, so aui_enable_tests does not copy them.
aui_compile_assets(Tests)
