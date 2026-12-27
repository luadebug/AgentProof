-- AgentProof: the endpoint (agentproof-endpoint and its helpers), the desktop app (agentproof-desktop) on AUI, and the
-- test suites. Run through pixi: `pixi run build`, `pixi run test`, `pixi run desktop` (see pixi.toml).
-- Third-party libraries are prebuilt binaries only (xmake/modules/agentproof/binaries.lua); AUI is built from
-- third_party/aui (xmake/aui.lua).

set_project("AgentProof")
set_version("0.1.0")
set_xmakever("3.1.3")

add_moduledirs("xmake/modules")

option("desktop")
    set_default(true)
    set_showmenu(true)
    set_description("Build the AUI desktop app and its Tests")
option_end()

option("helper_python")
    set_showmenu(true)
    set_description("Interpreter the endpoint runs its helpers with (default /usr/bin/python3, /usr/local/bin/python3,",
                    "C:/Program Files/Python314/python.exe)")
option_end()

option("bwrap")
    set_showmenu(true)
    set_description("bubblewrap the Linux endpoint isolates sessions with")
option_end()

option("zstd")
    set_showmenu(true)
    set_description("zstd the Linux disposable VM tier unpacks its image with")
option_end()

option("alacritty")
    set_showmenu(true)
    set_description("alacritty the macOS endpoint opens sessions in")
option_end()

set_languages("cxx20")
-- One directory for every program, library and helper: the endpoint finds its helpers and the desktop the
-- endpoint beside itself.
set_targetdir(is_mode("debug") and "$(builddir)/dev/bin" or "$(builddir)/bin")
if is_mode("debug") then
    set_symbols("debug")
    set_optimize("none")
else
    set_optimize("fastest")
    add_defines("NDEBUG")
end
if is_plat("windows") then
    -- conda-forge and Conan Center binaries use the release DLL runtime, so debug builds use it too.
    set_runtimes("MD")
    -- What CMake links into every Windows program and library by default.
    add_syslinks("kernel32", "user32", "gdi32", "winspool", "shell32", "ole32", "oleaut32", "uuid", "comdlg32",
                 "advapi32")
elseif is_plat("linux") then
    add_rpathdirs("$ORIGIN")
elseif is_plat("macosx") then
    add_rpathdirs("@loader_path")
end

rule("agentproof.binaries")
    on_load(function (target)
        import("agentproof.binaries").apply(target)
    end)
rule_end()

-- The endpoint's programs: strict warnings.
rule("agentproof.native")
    on_load(function (target)
        target:set("group", "agentproof")
        if target:is_plat("windows") then
            target:add("cxflags", "/W4", "/permissive-", "/utf-8")
        else
            target:add("cxflags", "-Wall", "-Wextra", "-Wpedantic", "-Werror=return-type")
        end
    end)
rule_end()

local endpoint_platform = is_plat("windows") and "windows" or (is_plat("macosx") and "macos" or "linux")

if is_plat("linux") then
    target("agentproof-guard")
        set_kind("binary")
        add_rules("agentproof.native", "agentproof.binaries")
        add_files("endpoint/platform/linux/guard.cpp")
        set_values("binaries", "libseccomp")

    -- The window a session opens in.
    target("agentproof-terminal")
        set_kind("binary")
        add_rules("agentproof.native", "agentproof.binaries")
        add_files("endpoint/platform/linux/terminal.cpp")
        set_values("binaries", "vte")

    -- PID 1 of the disposable VM: a static binary the VM image gets as /init.
    target("agentproof-vm-init")
        set_kind("binary")
        add_rules("agentproof.native")
        add_files("endpoint/platform/linux/vm/init.c")
        set_basename("init")
        set_targetdir(is_mode("debug") and "$(builddir)/dev/bin/vm" or "$(builddir)/bin/vm")
        add_ldflags("-static", {force = true})
elseif is_plat("macosx") then
    -- Boots one disposable Linux guest with Apple Virtualization.framework for a protected session.
    target("agentproof-vz")
        set_kind("binary")
        add_rules("agentproof.native")
        add_files("endpoint/platform/macos/vm/vz.m")
        add_frameworks("Virtualization", "Foundation", "Security")
        after_build(function (target)
            -- Virtualization.framework refuses a guest unless the helper carries this entitlement.
            local entitlements = path.join(os.projectdir(), "endpoint/platform/macos/vm/vz.entitlements")
            -- Under Rosetta the framework has no virtual machines, so Apple silicon gets a native helper of its own.
            local arm = target:targetfile() .. "-arm64"
            os.vrunv("/usr/bin/xcrun", {"clang", "-arch", "arm64", "-mmacosx-version-min=12.0", "-Os", "-fobjc-arc",
                                        "-Wall", "-Wextra", "-framework", "Virtualization", "-framework", "Foundation",
                                        "-framework", "Security", "-o", arm,
                                        path.join(os.projectdir(), "endpoint/platform/macos/vm/vz.m")})
            for _, file in ipairs({target:targetfile(), arm}) do
                os.execv("codesign", {"--force", "--sign", "-", "--entitlements", entitlements, file})
            end
        end)

    -- The Alpine guest images the vm tier boots: kernel, initramfs and the Linux guard for the guest, for Intel in vm
    -- and for Apple silicon in vm/arm64.
    target("agentproof-vm-image")
        set_kind("phony")
        on_build(function (target)
            local out = path.join(target:targetdir(), "vm")
            local cache = path.join(target:targetdir(), "..", "vm-image-cache")
            local python = import("agentproof.suite").helper_python()
            for arch, folder in pairs({x86_64 = out, arm64 = path.join(out, "arm64")}) do
                os.mkdir(folder)
                os.vrunv(python, {path.join(os.projectdir(), "endpoint/platform/macos/vm/image.py"),
                                  "--arch", arch, "--output", folder, "--cache", cache})
            end
        end)
elseif is_plat("windows") then
    target("agentproof-prepare")
        set_kind("binary")
        add_rules("agentproof.native")
        add_files("endpoint/platform/windows/prepare.cpp", "endpoint/platform/windows/utf8.manifest")
        add_defines("UNICODE", "_UNICODE", "_WIN32_WINNT=0x0A00")
        add_syslinks("advapi32", "shell32", "ole32")
end

target("agentproof-endpoint")
    set_kind("binary")
    add_rules("agentproof.native", "agentproof.binaries")
    add_files("endpoint/session.cpp", "endpoint/state.cpp", "endpoint/tree.cpp", "endpoint/agent.cpp",
              "endpoint/supervisor.cpp", "endpoint/workspace.cpp", "endpoint/tools.cpp", "endpoint/configs.cpp",
              "endpoint/explorer.cpp", "endpoint/disk.cpp", "endpoint/store.cpp")
    add_includedirs("endpoint", "endpoint/platform/" .. endpoint_platform)
    set_values("binaries", "libcrypto", "nlohmann_json")
    -- Copied beside the endpoint, which runs them from its own directory.
    set_values("agentproof.helpers", "endpoint/broker.py", "endpoint/outgoing.py", "endpoint/mcp_scan.py",
               "endpoint/mcp_worker.py", "endpoint/bridge.py", "endpoint/inventory.py",
               "endpoint/configs.py", "endpoint/arrival.py", "endpoint/disk.py", "endpoint/control_scan.py", "endpoint/skill_scan.py",
               "endpoint/document_scan.py", "endpoint/pdf_worker.py", "endpoint/judge.py", "endpoint/analyzer.py",
               "endpoint/skill_reasons.py", "endpoint/skill_worker.py", "endpoint/quarantine.py", "endpoint/locations.py",
               "endpoint/samples.py", "endpoint/samples.zip",
               "endpoint/winipc.py", "endpoint/winfiles.py", "endpoint/winprocess.py", "endpoint/winquarantine.py",
               "integrations/omp/launch.py", "integrations/omp/system.md")
    if is_plat("linux") then
        add_files("endpoint/platform/posix/platform.cpp", "endpoint/platform/posix/fuse.cpp",
                  "endpoint/platform/posix/tree.cpp", "endpoint/platform/linux/platform.cpp",
                  "endpoint/platform/linux/isolation.cpp", "endpoint/platform/linux/resources.cpp")
        -- The settings of the programs that open files of a session.
        add_values("agentproof.helpers", "endpoint/platform/linux/editor.json", "endpoint/platform/linux/office.xcu",
                   "endpoint/platform/linux/browser.js")
        add_values("binaries", "fuse3")
        add_deps("agentproof-guard", "agentproof-terminal", "agentproof-vm-init")
        set_values("agentproof.vm", "endpoint/platform/linux/vm/run.py", "endpoint/platform/linux/vm/guest.py")
        on_load(function (target)
            for _, name in ipairs({"bwrap", "zstd"}) do
                local program = get_config(name)
                if not program or not os.isfile(program) then
                    raise("configure with --%s=<path of %s> (`pixi run configure` passes the pixi one)", name, name)
                end
                target:add("defines", string.format('%s="%s"', name:upper(), program))
            end
        end)
    elseif is_plat("macosx") then
        add_files("endpoint/platform/posix/platform.cpp", "endpoint/platform/posix/fuse.cpp",
                  "endpoint/platform/posix/tree.cpp", "endpoint/platform/macos/platform.cpp",
                  "endpoint/platform/macos/isolation.cpp")
        -- FUSE-T installs its libfuse3 API under /usr/local.
        add_values("binaries", "fuse-t")
        add_sysincludedirs("/usr/local/include")
        add_rpathdirs("/usr/local/lib")
        add_frameworks("CoreFoundation")
        add_deps("agentproof-vz")
        set_values("agentproof.vm", "endpoint/platform/macos/vm/vz.entitlements",
                   "endpoint/platform/macos/vm/run.py", "endpoint/platform/linux/vm/guest.py")
        on_load(function (target)
            local alacritty = get_config("alacritty")
            if not alacritty or not os.isfile(alacritty) then
                raise("configure with --alacritty=<path of alacritty> (`pixi run configure` passes the pixi one)")
            end
            target:add("defines", string.format('ALACRITTY="%s"', alacritty))
        end)
    elseif is_plat("windows") then
        add_files("endpoint/platform/windows/platform.cpp", "endpoint/platform/windows/isolation.cpp",
                  "endpoint/platform/windows/terminal.cpp", "endpoint/platform/windows/tree.cpp",
                  "endpoint/platform/windows/winfsp.cpp",
                  "endpoint/platform/windows/utf8.manifest")
        add_defines("UNICODE", "_UNICODE", "_WIN32_WINNT=0x0A00")
        add_syslinks("bcrypt", "userenv", "advapi32", "shell32", "ole32", "ntdll")
        add_deps("agentproof-prepare")
        on_load(function (target)
            -- WinFsp is a host install: its driver cannot come from a package manager.
            local winfsp = "C:/Program Files (x86)/WinFsp"
            if not os.isfile(path.join(winfsp, "lib", "winfsp-x64.lib")) then
                raise("WinFsp not found in %s: install WinFsp 2.x with its Developer feature", winfsp)
            end
            target:add("sysincludedirs", path.join(winfsp, "inc"))
            target:add("linkdirs", path.join(winfsp, "lib"))
            target:add("links", "winfsp-x64", "delayimp")
            target:add("ldflags", "/DELAYLOAD:winfsp-x64.dll", {force = true})
            local python = import("agentproof.suite").helper_python()
            if not os.isfile(python) then
                raise("helper Python %s not found: install it or configure with --helper_python=<path>", python)
            end
            target:add("defines", string.format('AGENTPROOF_HELPER_PYTHON="%s"', python))
        end)
    end
    after_build(function (target)
        local bindir = target:targetdir()
        for _, file in ipairs(table.wrap(target:values("agentproof.helpers"))) do
            os.cp(path.join(os.projectdir(), file), bindir .. "/")
        end
        -- Where the interpreter of the skill scanner is (the skill-scanner task of pixi.toml).
        os.cp(path.join(import("core.project.config").builddir(), "skill-scanner.json"), bindir .. "/")
        local vm = table.wrap(target:values("agentproof.vm"))
        if #vm > 0 then
            os.mkdir(path.join(bindir, "vm"))
            for _, file in ipairs(vm) do
                os.cp(path.join(os.projectdir(), file), path.join(bindir, "vm") .. "/")
            end
        end
        if target:is_plat("windows") then
            -- A copy of its own: in portable mode the settings beside the program apply, not the employee's.
            local source = path.join(os.getenv("CONDA_PREFIX"), "windows-terminal")
            local settings = path.join(os.projectdir(), "endpoint/platform/windows/terminal.json")
            local terminal = path.join(bindir, "terminal")
            import("core.project.depend").on_changed(function ()
                -- Fails while a session window is open: copying over a folder that stayed would mix two versions.
                if os.isdir(terminal) then
                    os.rm(terminal)
                end
                os.cp(source, terminal)
                io.writefile(path.join(terminal, ".portable"), "")
                os.cp(settings, path.join(terminal, "settings", "settings.json"))
            end, {files = {path.join(source, "WindowsTerminal.exe"), settings}, dependfile = target:dependfile("terminal")})
        end
        -- WinFsp's DLL is not copied beside the endpoint: loaded from its own install directory it resolves
        -- the side-by-side driver, and a copy does not (FspLoad in endpoint/platform/windows/winfsp.cpp).
    end)

local desktop_targets = {"agentproof-endpoint"}
if is_plat("macosx") then
    table.insert(desktop_targets, "agentproof-vm-image")
end

if has_config("desktop") then
    includes("xmake/aui.lua")

    table.insert(desktop_targets, "agentproof-desktop")
    table.insert(desktop_targets, "Tests")

    target("agentproof-desktop")
        set_kind("binary")
        set_group("agentproof")
        add_rules("agentproof.aui", "agentproof.binaries")
        add_files("endpoint/gui/src/*.cpp")
        add_includedirs("endpoint/gui/src")
        add_defines("AUI_CMAKE_PROJECT_VERSION=0.1.0")
        add_deps("aui.core", "aui.views", "aui.image", "aui.toolbox")
        -- The desktop starts the endpoint from its own directory.
        add_deps("agentproof-endpoint")
        set_values("aui.assets", "endpoint/gui/assets")
        set_values("binaries", "nlohmann_json")
        if is_plat("linux") then
            add_values("binaries", "fontconfig")
            add_syslinks("pthread")
        elseif is_plat("macosx") then
            add_frameworks("CoreServices")
        elseif is_plat("windows") then
            add_ldflags("/SUBSYSTEM:WINDOWS", {force = true})
        end
        if is_mode("debug") then
            -- The remote agent aui-remote drives the window with, and the aui-remote client beside the desktop.
            add_deps("aui.dev_extras", "aui.remote")
        end
        set_policy("build.fence", true)

    -- AUI UI tests of the desktop (aui_enable_tests): the desktop sources with AUI_TESTS_MODULE and GoogleTest.
    target("Tests")
        set_kind("binary")
        set_group("agentproof")
        add_rules("agentproof.aui", "agentproof.binaries")
        add_files("endpoint/gui/tests/*.cpp", "endpoint/gui/src/*.cpp", "xmake/test_main.cpp")
        add_includedirs("endpoint/gui/tests", "endpoint/gui/src")
        add_defines("AUI_TESTS_MODULE=1", "AUI_CMAKE_PROJECT_VERSION=0.1.0")
        set_values("aui.module_name", "agentproof-desktop")
        add_deps("aui.core", "aui.views", "aui.image", "aui.uitests", "aui.toolbox")
        set_values("aui.assets", "endpoint/gui/assets")
        set_values("binaries", "gmock", "nlohmann_json")
        if is_plat("linux") then
            add_values("binaries", "fontconfig", "dbus")
            add_syslinks("pthread")
            -- The tests above draw into a stub window; this one uses the renderer of a native window.
            add_files("third_party/aui/aui.views/tests/linux/SoftwareRenderingContextTest.cpp")
        elseif is_plat("macosx") then
            add_frameworks("CoreServices")
            -- The tests above draw into a stub window; this one draws into a native window.
            add_files("third_party/aui/aui.views/tests/macos/SoftwareRenderingContextTest.mm")
        elseif is_plat("windows") then
            add_files("third_party/aui/aui.views/tests/win32/WindowPositionTest.cpp")
        end
        if is_mode("debug") then
            add_deps("aui.dev_extras")
        end
        set_policy("build.fence", true)
end

-- Everything `pixi run build` delivers, and every test suite `pixi run test` runs (`xmake test 'agentproof/*'`).
target("agentproof")
    set_kind("phony")
    add_deps(desktop_targets)
    on_test(function (target, opt)
        return import("agentproof.suite").run(target, opt)
    end)
    -- The Windows guest is a virtual machine: a thousand-file session takes about a minute there.
    local scale = is_plat("windows") and 4 or is_plat("macosx") and 10 or 1
    add_tests("control_scan", {program = "helper_python", runargs = {"-I", "endpoint/tests/control_scan.py", "-v"},
        run_timeout = 60000 * scale})
    add_tests("skill_scan", {program = "helper_python", runargs = {"-I", "endpoint/tests/skill_scan.py", "-v"},
        run_timeout = 60000 * scale})
    add_tests("document_scan", {program = "helper_python", runargs = {"-I", "endpoint/tests/document_scan.py", "-v"},
        run_timeout = 60000 * scale})
    add_tests("outgoing-text", {program = "helper_python", runargs = {"-I", "endpoint/tests/outgoing_text.py", "-v"},
        run_timeout = 60000 * scale})
    add_tests("analyzer-server", {program = "helper_python", runargs = {"-I", "analyzer-server/test_server.py", "-v"},
        run_timeout = 60000 * scale})
    add_tests("configs", {program = "helper_python", runargs = {"-I", "endpoint/tests/configs.py", "{bin}", "-v"},
        run_timeout = 480000 * scale})
    add_tests("protected-sessions", {program = "python",
        runargs = {"endpoint/tests/sessions.py", "{endpoint}", "-v"}, run_timeout = 180000 * scale})
    add_tests("evidence", {program = "python", runargs = {"endpoint/tests/evidence.py", "{endpoint}", "-v"},
        run_timeout = 180000 * scale})
    add_tests("agent-sessions", {program = "python", runargs = {"endpoint/tests/agent.py", "{endpoint}", "-v"},
        run_timeout = 480000 * scale})
    add_tests("inference-broker", {program = "helper_python", runargs = {"-I", "endpoint/tests/broker.py", "-v"},
        run_timeout = 180000 * scale})
    add_tests("resource-limits", {program = "python", runargs = {"endpoint/tests/resources.py", "{endpoint}", "-v"},
        run_timeout = 180000 * scale})
    if is_plat("linux") then
        add_tests("disposable-vm", {program = "helper_python", runargs = {"-I",
            "endpoint/platform/linux/vm/test_vm.py", "{bin}/vm/run.py", get_config("bwrap") or "bwrap",
            get_config("zstd") or "zstd", "-v"}, run_timeout = 180000})
    end
    if is_plat("macosx") then
        add_tests("omp", {program = "python", runargs = {"endpoint/tests/omp_e2e.py", "{endpoint}", "-v"},
            run_timeout = 600000})
    end
    if has_config("desktop") then
        add_tests("desktop-ui", {program = "Tests", in_builddir = true, run_timeout = 120000 * scale})
    end
