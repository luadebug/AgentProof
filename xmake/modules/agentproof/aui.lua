-- What AUI's CMake helpers (cmake/aui.build.cmake) do at build time, for xmake.lua: the platform and compiler
-- definitions of aui.core, and the sources aui.toolbox generates (packed assets, AUISL shaders, dlsym stubs).

import("core.project.project")
import("lib.detect.find_programver")

-- AUI_COMPILER_* and AUI_COROUTINES, from the C++ compiler the target is built with.
function compiler_defines(target)
    local clang = target:has_tool("cxx", "clang", "clangxx", "clang_cl")
    local gcc = not clang and target:has_tool("cxx", "gcc", "gxx")
    local msvc = target:has_tool("cxx", "cl", "clang_cl")
    local defines = {
        "AUI_COMPILER_CLANG=" .. (clang and 1 or 0),
        "AUI_COMPILER_GCC=" .. (gcc and 1 or 0),
        "AUI_COMPILER_MSVC=" .. (msvc and 1 or 0),
    }
    -- aui.core/CMakeLists.txt: clang before 21 crashes on AUI's coroutines.
    local coroutines = true
    if clang then
        local version = find_programver(target:tool("cxx"), {parse = "version (%d+%.%d+%.%d+)"})
        coroutines = version and tonumber(version:split("%.")[1]) >= 21
    end
    if coroutines then
        table.insert(defines, "AUI_COROUTINES=1")
    end
    return defines, gcc
end

function _toolbox()
    local toolbox = project.target("aui.toolbox")
    local file = toolbox and toolbox:targetfile()
    if not file or not os.isfile(file) then
        raise("aui.toolbox is not built yet: %s", file or "no aui.toolbox target")
    end
    return path.absolute(file)
end

-- `output` is stale when it is missing or older than any of `inputs`.
function _stale(output, inputs)
    if not os.isfile(output) then
        return true
    end
    local mtime = os.mtime(output)
    for _, input in ipairs(inputs) do
        if os.mtime(input) > mtime then
            return true
        end
    end
    return false
end

-- aui_compile_assets: every file under each `aui.assets` directory becomes autogen/assets/<hash>.cpp, registered
-- with ABuiltinFiles under its path relative to the directory.
function asset_sources(target)
    local exclude = {}
    for _, rel in ipairs(table.wrap(target:values("aui.assets_exclude"))) do
        exclude[rel] = true
    end
    local items = {}
    for _, dir in ipairs(table.wrap(target:values("aui.assets"))) do
        dir = path.absolute(dir, os.projectdir())
        for _, file in ipairs(os.files(path.join(dir, "**"))) do
            local rel = path.relative(file, dir):gsub("\\", "/")
            if not exclude[rel] then
                -- The file name is also the C++ identifier suffix of the packed data, so it must be hex only.
                local out = path.join(target:autogendir(), "assets", hash.strhash128(rel) .. ".cpp")
                table.insert(items, {dir = dir, input = file, output = out})
            end
        end
    end
    return items
end

-- auisl_shader: each `aui.shaders` file becomes shaders/AUISL/Generated/<name>.<backend>.{cpp,h}.
function shader_sources(target)
    local items = {}
    local shaders = target:values("aui.shaders_dir")
    if not shaders then
        return items, nil
    end
    shaders = path.absolute(shaders, os.projectdir())
    local includedir = path.join(target:autogendir(), "shaders")
    for _, name in ipairs(table.wrap(target:values("aui.shaders"))) do
        for _, backend in ipairs({"software", "glsl120"}) do
            local out = path.join(includedir, "AUISL", "Generated", name .. "." .. backend .. ".cpp")
            table.insert(items, {input = path.join(shaders, name), backend = backend, output = out, dir = shaders})
        end
    end
    return items, includedir
end

-- aui.views on Linux: each *.sigs file becomes <name>.sigs.cpp with dlsym-resolved functions.
function sigs_sources(target)
    local items = {}
    for _, dir in ipairs(table.wrap(target:values("aui.sigs"))) do
        for _, sig in ipairs(os.files(path.join(path.absolute(dir, os.projectdir()), "**.sigs"))) do
            table.insert(items, {input = sig, output = path.join(target:autogendir(), "sigs", path.filename(sig) .. ".cpp")})
        end
    end
    return items
end

-- Adds the generated sources to the target; they are written by generate() before the target compiles.
function add_generated(target)
    for _, item in ipairs(asset_sources(target)) do
        target:add("files", item.output, {always_added = true})
    end
    local shaders, includedir = shader_sources(target)
    for _, item in ipairs(shaders) do
        target:add("files", item.output, {always_added = true})
    end
    if includedir then
        target:add("includedirs", includedir)
    end
    for _, item in ipairs(sigs_sources(target)) do
        target:add("files", item.output, {always_added = true})
    end
end

-- Runs aui.toolbox for every generated source older than its input or the toolbox itself.
function generate(target)
    local toolbox
    local function run(argv, output)
        toolbox = toolbox or _toolbox()
        os.mkdir(path.directory(output))
        os.vrunv(toolbox, argv)
    end
    local function stale(output, inputs)
        toolbox = toolbox or _toolbox()
        return _stale(output, table.join(inputs, {toolbox}))
    end
    for _, item in ipairs(asset_sources(target)) do
        if stale(item.output, {item.input}) then
            run({"pack", item.dir, item.input, item.output}, item.output)
        end
    end
    local shaders = shader_sources(target)
    for _, item in ipairs(shaders) do
        -- Shaders include the shared *.sl snippets of their directory.
        if stale(item.output, table.join({item.input}, os.files(path.join(item.dir, "*.sl")))) then
            run({"auisl", item.backend, item.input, item.output}, item.output)
        end
    end
    for _, item in ipairs(sigs_sources(target)) do
        if stale(item.output, {item.input}) then
            run({"generate_dl_stubs", item.input, item.output}, item.output)
        end
    end
end
