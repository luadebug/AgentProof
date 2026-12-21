-- AUI (third_party/aui, fork luadebug/aui, branch agentproof) built from source as shared libraries, with what its
-- CMake helpers aui_module/aui_executable (cmake/aui.build.cmake) and module CMakeLists.txt set up. The libraries AUI
-- uses come from xmake/modules/agentproof/binaries.lua, never from AUI.Boot.

local aui_root = path.normalize(path.join(os.scriptdir(), "..", "third_party", "aui"))

-- AUI keeps platform code under [Pp]latform/<name>/ and compiles only the current platform's directories.
local aui_platform_dirs = {"android", "linux", "macos", "win32", "ios", "apple", "unix", "emscripten"}
local aui_current_dirs = {}
if is_plat("linux") then
    aui_current_dirs = {linux = true, unix = true}
elseif is_plat("macosx") then
    aui_current_dirs = {macos = true, apple = true, unix = true}
elseif is_plat("windows") then
    aui_current_dirs = {win32 = true}
end

-- aui_common/aui_add_properties: what every AUI target and every program using AUI gets, and the sources
-- aui.toolbox generates for it (packed assets, AUISL shaders, dlsym stubs).
rule("agentproof.aui")
    on_load(function (target)
        target:add("defines", "AUI_MODULE_NAME=" .. (target:values("aui.module_name") or target:name()))
        if target:is_plat("windows") then
            target:add("cxflags", "/utf-8")
            target:add("ldflags", "/force:MULTIPLE", {force = true})
            target:add("shflags", "/force:MULTIPLE", {force = true})
        end
        import("agentproof.aui").add_generated(target)
    end)
    before_build(function (target)
        import("agentproof.aui").generate(target)
    end)
rule_end()

-- aui_module: a shared library of src/**; API_AUI_<NAME> exports its symbols and imports them in its users.
local function aui_module(name)
    local dir = path.join(aui_root, name)
    target(name)
        set_kind("shared")
        set_group("aui")
        add_rules("agentproof.aui", "agentproof.binaries")
        set_languages("gnuxx20")
        add_files(path.join(dir, "src", "**.cpp"))
        local extensions = is_plat("macosx") and {"c", "mm", "m"} or {"c"}
        for _, extension in ipairs(extensions) do
            if #os.files(path.join(dir, "src", "**." .. extension)) > 0 then
                add_files(path.join(dir, "src", "**." .. extension))
            end
        end
        for _, platform in ipairs(aui_platform_dirs) do
            if not aui_current_dirs[platform] then
                remove_files(path.join(dir, "src", "**", "Platform", platform, "**"))
                remove_files(path.join(dir, "src", "**", "platform", platform, "**"))
            end
        end
        add_includedirs(path.join(dir, "src"), {public = true})
        local api = "API_" .. name:upper():gsub("%.", "_")
        add_defines(api .. "=AUI_EXPORT")
        add_defines(api .. "=AUI_IMPORT", {interface = true})
        add_defines("GLM_FORCE_INLINE=1", {public = true})
        if os.isdir(path.join(dir, "assets")) then
            set_values("aui.assets", path.join(dir, "assets"))
        end
end

-- aui_executable: a program of src/** linked with AUI modules.
local function aui_program(name, opt)
    local dir = path.join(aui_root, name)
    target(name)
        set_kind("binary")
        set_group("aui")
        add_rules("agentproof.aui", "agentproof.binaries")
        set_languages("gnuxx20")
        add_files(path.join(dir, "src", "**.cpp"))
        add_includedirs(path.join(dir, "src"))
        if os.isdir(path.join(dir, "assets")) then
            set_values("aui.assets", path.join(dir, "assets"))
        end
        if opt and opt.gui and is_plat("windows") then
            add_ldflags("/SUBSYSTEM:WINDOWS", {force = true})
        end
end

aui_module("aui.core")
    local core = path.join(aui_root, "aui.core")
    add_files(path.join(core, "3rdparty", "minizip", "minizip", "ioapi.c"),
              path.join(core, "3rdparty", "minizip", "minizip", "unzip.c"),
              path.join(core, "3rdparty", "minizip", "minizip", "zip.c"))
    add_includedirs(path.join(core, "3rdparty", "minizip"))
    -- AUI's own glm 0.9.9.9; conda-forge only has glm 1.x.
    add_includedirs(path.join(core, "3rdparty", "glm"), {public = true})
    add_defines("GLM_ENABLE_EXPERIMENTAL=1", "NOMINMAX=1", "AUI_CATCH_UNHANDLED=1", "AUI_ENABLE_DEATH_TESTS=1",
                "USE_FILE32API=1", {public = true})
    add_defines("AUI_DEBUG=" .. (is_mode("debug") and 1 or 0), {public = true})
    add_defines("AUI_PLATFORM_WIN=" .. (is_plat("windows") and 1 or 0),
                "AUI_PLATFORM_LINUX=" .. (is_plat("linux") and 1 or 0),
                "AUI_PLATFORM_APPLE=" .. (is_plat("macosx") and 1 or 0),
                "AUI_PLATFORM_MACOS=" .. (is_plat("macosx") and 1 or 0),
                "AUI_PLATFORM_IOS=0", "AUI_PLATFORM_ANDROID=0", "AUI_PLATFORM_EMSCRIPTEN=0",
                "AUI_PLATFORM_UNIX=" .. ((is_plat("linux") or is_plat("macosx")) and 1 or 0), {public = true})
    add_defines("AUI_ARCH_X86=" .. (is_arch("i386", "x86") and 1 or 0),
                "AUI_ARCH_X86_64=" .. (is_arch("x86_64", "x64") and 1 or 0),
                "AUI_ARCH_ARM_64=" .. (is_arch("arm64", "arm64-v8a") and 1 or 0),
                "AUI_ARCH_ARM_V7=" .. (is_arch("armv7", "armeabi-v7a") and 1 or 0), {public = true})
    add_defines("UNICODE=1")
    set_values("binaries", "zlib", "simdutf")
    set_values("binaries.public", "fmt", "range-v3")
    if is_plat("windows") then
        add_defines("_CRT_SECURE_NO_WARNINGS")
        add_cxflags("/bigobj", {public = true})
        add_syslinks("dbghelp", "shell32", "shlwapi", "kernel32", "psapi")
    elseif is_plat("linux") then
        add_defines("AUI_USE_BACKTRACE=1")
        add_values("binaries", "libbacktrace")
        add_syslinks("pthread", "dl")
    elseif is_plat("macosx") then
        add_defines("AUI_USE_UNWIND=1")
    end
    on_config(function (target)
        local defines, gcc = import("agentproof.aui").compiler_defines(target)
        target:add("defines", defines, {public = true})
        if gcc then
            target:add("cxflags", "-fexceptions", "-fnon-call-exceptions", {public = true})
        end
    end)

aui_module("aui.crypt")
    add_deps("aui.core", {public = true})
    set_values("binaries", "mbedtls")
    if is_plat("windows") then
        -- mbedtls' entropy_poll.c calls BCryptGenRandom.
        add_syslinks("bcrypt")
    end

aui_module("aui.image")
    add_files(path.join(aui_root, "aui.image", "3rdparty", "**.c"))
    add_includedirs(path.join(aui_root, "aui.image", "3rdparty"))
    add_defines("HAVE_SNPRINTF=1", {public = true})
    add_deps("aui.core")
    set_values("binaries", "libpng", "lunasvg", "libwebp")

aui_module("aui.xml")
    add_deps("aui.core")

aui_module("aui.views")
    local views = path.join(aui_root, "aui.views")
    add_deps("aui.core", "aui.image", {public = true})
    add_deps("aui.xml", "aui.toolbox")
    set_values("binaries", "freetype")
    -- glad's entry points are exported: aui.dev_extras swaps them for frame capture.
    add_defines("GLAD_GLAPI_EXPORT=1", {public = true})
    add_defines("GLAD_GLAPI_EXPORT_BUILD=1")
    set_values("aui.shaders_dir", path.join(views, "shaders"))
    set_values("aui.shaders", "basic.vsh", "basic_uv.vsh", "shadow.fsh", "shadow_inner.fsh", "rect_solid.fsh",
               "rect_solid_rounded.fsh", "rect_textured.fsh", "rect_unblend.fsh", "rect_gradient.fsh",
               "rect_gradient_rounded.fsh", "border_rounded.fsh", "symbol.vsh", "symbol.fsh", "symbol_sub.fsh",
               "square_sector.fsh", "line_solid_dashed.fsh")
    if is_plat("linux") then
        add_values("binaries", "x11", "fontconfig", "dbus", "glib", "epoxy", "opengl")
        set_values("aui.sigs", path.join(views, "src", "AUI", "Platform", "linux", "adw"),
                   path.join(views, "src", "AUI", "Platform", "linux", "gtk"))
    elseif is_plat("windows") then
        add_defines("UNICODE=1")
        add_syslinks("dwmapi", "winmm", "shlwapi", "shell32", "ole32", "opengl32")
        set_values("aui.assets_exclude", "uni/font/Roboto.ttf")
    elseif is_plat("macosx") then
        add_frameworks("AppKit", "Cocoa", "CoreData", "Foundation", "QuartzCore", "UniformTypeIdentifiers",
                       {public = true})
        add_frameworks("OpenGL")
        add_defines("GL_SILENCE_DEPRECATION=1")
    end
    -- The generated shader and stub sources need aui.toolbox finished first.
    set_policy("build.across_targets_in_parallel", false)

aui_module("aui.uitests")
    add_deps("aui.core", "aui.views", {public = true})
    set_values("binaries.public", "gtest", "gmock")

aui_program("aui.toolbox")
    add_deps("aui.core", "aui.crypt", "aui.image")
    -- Everything that runs the toolbox waits for it.
    set_policy("build.fence", true)

if is_mode("debug") then
    aui_module("aui.json")
        add_deps("aui.core")

    aui_module("aui.network")
        add_deps("aui.core")
        if is_plat("windows") then
            add_defines("PIO_APC_ROUTINE_DEFINED=1")
            add_syslinks("wsock32", "ws2_32", "iphlpapi")
        end

    aui_module("aui.curl")
        add_deps("aui.core", "aui.json", "aui.crypt", {public = true})
        add_deps("aui.network")
        set_values("binaries", "libcurl")

    aui_module("aui.dev_extras")
        add_deps("aui.core", "aui.json", {public = true})
        add_deps("aui.views", "aui.curl", "aui.toolbox")
        set_policy("build.across_targets_in_parallel", false)

    aui_program("aui.remote", {gui = true})
        set_basename("aui-remote")
        add_deps("aui.core", "aui.views", "aui.curl", "aui.json", "aui.image", "aui.crypt", "aui.network",
                 "aui.toolbox")
        set_policy("build.across_targets_in_parallel", false)
end
