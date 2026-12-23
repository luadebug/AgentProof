-- Third-party libraries come only as prebuilt binaries: conda-forge packages of the pixi environment and Conan
-- Center packages that `pixi run deps` downloads with --build=never into build/xmake/conan. This module finds them
-- through their pkg-config files (or headers, for header-only libraries) and never builds anything: a missing
-- library stops the build with the command that installs its binary.

import("core.base.semver")
import("core.cache.memcache")
import("core.project.config")
import("lib.detect.pkgconfig")

-- name -> how to find it. `pc` are pkg-config modules, `header` a header of a header-only library, `conan` marks
-- the Conan Center packages, `pcdirs` adds host directories (FUSE-T installs its .pc under /usr/local).
local catalog = {
    zlib          = {pc = {"zlib"}},
    simdutf       = {pc = {"simdutf"}},
    -- fmt::fmt-header-only, as AUI links it: headers and FMT_HEADER_ONLY, no library.
    fmt           = {pc = {"fmt"}, headers_only = true, defines = {"FMT_HEADER_ONLY=1"}},
    ["range-v3"]  = {header = "range/v3/all.hpp"},
    gtest         = {pc = {"gtest"}},
    gmock         = {pc = {"gmock", "gtest"}},
    libpng        = {pc = {"libpng16"}},
    libwebp       = {pc = {"libwebp", "libwebpdemux"}},
    freetype      = {pc = {"freetype2"}},
    mbedtls       = {pc = {"mbedtls", "mbedx509", "mbedcrypto"}},
    libcurl       = {pc = {"libcurl"}},
    libcrypto     = {pc = {"libcrypto"}},
    nlohmann_json = {pc = {"nlohmann_json"}, min_version = "3.10"},
    lunasvg       = {pc = {"lunasvg"}, conan = true},
    libbacktrace  = {pc = {"libbacktrace"}, conan = true},
    -- Linux desktop and sandbox
    x11           = {pc = {"x11", "xrandr", "xcursor", "xi"}},
    fontconfig    = {pc = {"fontconfig"}},
    dbus          = {pc = {"dbus-1"}},
    glib          = {pc = {"glib-2.0", "gio-2.0"}},
    epoxy         = {pc = {"epoxy"}},
    opengl        = {pc = {"gl"}},
    vte           = {pc = {"vte-2.91-gtk4"}},
    libseccomp    = {pc = {"libseccomp"}},
    fuse3         = {pc = {"fuse3"}, min_version = "3.12"},
    -- FUSE-T reports its own release as the version, not libfuse's.
    ["fuse-t"]    = {pc = {"fuse3"}, pcdirs = {"/usr/local/lib/pkgconfig"}},
}

-- The conda-forge prefix of the pixi environment.
function conda_prefix()
    local prefix = os.getenv("CONDA_PREFIX")
    if not prefix or not os.isdir(prefix) then
        raise("CONDA_PREFIX is not set: run xmake through pixi (`pixi run configure`, `pixi run build`)")
    end
    return prefix
end

-- The directories the libraries of `info` may come from, in lookup order.
function _pcdirs(info)
    local prefix = conda_prefix()
    local dirs = {}
    if info.conan then
        table.insert(dirs, path.join(config.builddir(), "conan"))
    elseif is_host("windows") then
        table.insert(dirs, path.join(prefix, "Library", "lib", "pkgconfig"))
        table.insert(dirs, path.join(prefix, "Library", "share", "pkgconfig"))
    else
        table.insert(dirs, path.join(prefix, "lib", "pkgconfig"))
        table.insert(dirs, path.join(prefix, "share", "pkgconfig"))
    end
    table.join2(dirs, info.pcdirs or {})
    return dirs
end

function _missing(name, info, what)
    local fix
    if info.conan then
        fix = "run `pixi run deps` (conan install --build=never with conan/conan.lock)"
    elseif info.pcdirs then
        fix = "install its binary on this host (see README requirements)"
    else
        fix = "run `pixi install --locked`; if conda-forge has no binary of it for this platform, it is unsupported here"
    end
    raise("binary dependency %s not found (%s). Third-party libraries are never built from source: %s.",
        name, what, fix)
end

-- pkg-config sees only these directories, so nothing comes from the host by accident.
function _libinfo(module, dirs)
    local envs = {PKG_CONFIG_PATH = path.joinenv(dirs), PKG_CONFIG_LIBDIR = path.joinenv(dirs)}
    local saved = {}
    for k, v in pairs(envs) do
        saved[k] = os.getenv(k)
        os.setenv(k, v)
    end
    local info = pkgconfig.libinfo(module, {configdirs = dirs, version = true})
    for k, v in pairs(saved) do
        if v then os.setenv(k, v) else os.setenv(k, nil) end
    end
    return info
end

-- Finds a binary dependency once per xmake run; returns {includedirs, linkdirs, links, defines, cxflags, ldflags}.
function fetch(name)
    local cache = memcache.cache("agentproof.binaries")
    local found = cache:get(name)
    if found then
        return found
    end
    local info = catalog[name]
    if not info then
        raise("binaries: unknown dependency %s", name)
    end
    local result = {includedirs = {}, linkdirs = {}, links = {}, defines = table.copy(info.defines or {}),
        cxflags = {}, ldflags = {}, versions = {}}
    if info.header then
        local prefix = conda_prefix()
        local incdir = is_host("windows") and path.join(prefix, "Library", "include") or path.join(prefix, "include")
        if not os.isfile(path.join(incdir, info.header)) then
            _missing(name, info, path.join(incdir, info.header))
        end
        table.insert(result.includedirs, incdir)
    else
        local dirs = _pcdirs(info)
        for _, module in ipairs(info.pc) do
            local libinfo = _libinfo(module, dirs)
            if not libinfo then
                _missing(name, info, "pkg-config module " .. module .. " in " .. table.concat(dirs, path.envsep()))
            end
            if info.min_version and libinfo.version and semver.compare(libinfo.version, info.min_version) < 0 then
                raise("binary dependency %s is %s, need >= %s: run `pixi install --locked`", name, libinfo.version,
                    info.min_version)
            end
            result.versions[module] = libinfo.version
            table.join2(result.includedirs, libinfo.includedirs or {})
            table.join2(result.defines, libinfo.defines or {})
            table.join2(result.cxflags, libinfo.cxflags or {})
            if not info.headers_only then
                table.join2(result.linkdirs, libinfo.linkdirs or {})
                table.join2(result.links, libinfo.links or {})
                table.join2(result.ldflags, libinfo.ldflags or {})
            end
        end
    end
    if name == "gtest" or name == "gmock" then
        -- conda-forge ships GoogleTest as DLLs on Windows; its CMake package adds this define, its .pc does not.
        if is_plat("windows") then
            table.insert(result.defines, "GTEST_LINKED_AS_SHARED_LIBRARY=1")
        end
    end
    for _, key in ipairs({"includedirs", "linkdirs", "links", "defines", "cxflags", "ldflags"}) do
        result[key] = table.unique(result[key])
    end
    cache:set(name, result)
    return result
end

-- Adds the dependencies named by the target's `binaries` and `binaries.public` values to the target.
function apply(target)
    for _, visibility in ipairs({"private", "public"}) do
        local names = target:values(visibility == "public" and "binaries.public" or "binaries")
        local opt = visibility == "public" and {public = true} or nil
        for _, name in ipairs(table.wrap(names)) do
            local dep = fetch(name)
            target:add("sysincludedirs", dep.includedirs, opt)
            target:add("defines", dep.defines, opt)
            target:add("cxflags", dep.cxflags, opt)
            target:add("linkdirs", dep.linkdirs, opt)
            target:add("links", dep.links, opt)
            target:add("ldflags", dep.ldflags, opt)
            target:add("shflags", dep.ldflags, opt)
            -- System headers are not in the dependency files: only a changed flag makes an update rebuild its users.
            for module, version in table.orderpairs(dep.versions) do
                target:add("defines", ("BINARY_%s_%s"):format(module, version):upper():gsub("[^%w]", "_"), opt)
            end
        end
    end
end

-- `xmake l agentproof.binaries.report`: where every binary of this platform comes from.
function report(...)
    for _, name in ipairs({...}) do
        local dep = fetch(name)
        local versions = {}
        for module, version in table.orderpairs(dep.versions) do
            table.insert(versions, module .. " " .. (version or "?"))
        end
        print("%s: %s", name, #versions > 0 and table.concat(versions, ", ") or "headers")
        print("  include %s", table.concat(dep.includedirs, " "))
        if #dep.links > 0 then
            print("  link %s from %s", table.concat(dep.links, " "), table.concat(dep.linkdirs, " "))
        end
    end
end
