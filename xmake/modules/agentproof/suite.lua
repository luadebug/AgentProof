-- Runs one AgentProof test suite for `xmake test`: a Python script under the pixi or the helper interpreter, or the
-- AUI `Tests` executable. The suite's add_tests() entry gives `program` and `runargs`; in an argument, `{bin}` is the
-- directory of the built binaries and `{endpoint}` the endpoint program.

import("core.project.config")
import("core.project.project")
import("agentproof.binaries")

-- The interpreter the endpoint runs its helpers with (/usr/bin/python3 on Linux, ...): tests of those helpers use it.
function helper_python()
    local python = config.get("helper_python")
    if not python then
        if is_plat("linux") then
            python = "/usr/bin/python3"
        elseif is_plat("macosx") then
            python = "/usr/local/bin/python3"
        else
            python = "C:/Program Files/Python314/python.exe"
        end
    end
    return python
end

-- The interpreter of the pixi environment.
function env_python()
    local prefix = binaries.conda_prefix()
    return is_host("windows") and path.join(prefix, "python.exe") or path.join(prefix, "bin", "python")
end

function run(target, opt)
    local endpoint = project.target("agentproof-endpoint")
    local bindir = path.absolute(endpoint:targetdir())
    local replacements = {["{bin}"] = bindir, ["{endpoint}"] = path.absolute(endpoint:targetfile())}
    local program = opt.program
    if program == "helper_python" then
        program = helper_python()
    elseif program == "python" then
        program = env_python()
    else
        program = path.join(bindir, program .. (is_plat("windows") and ".exe" or ""))
    end
    local argv = {}
    for _, arg in ipairs(table.wrap(opt.runargs)) do
        for key, value in pairs(replacements) do
            arg = arg:replace(key, value, {plain = true})
        end
        table.insert(argv, arg)
    end
    local rundir = opt.in_builddir and path.absolute(config.builddir()) or os.projectdir()
    local logdir = path.join(target:autogendir(), "tests")
    local logname = opt.name:gsub("[/\\>=<|%*]", "_")
    local outfile = path.join(logdir, logname .. ".out")
    local errfile = path.join(logdir, logname .. ".err")
    os.mkdir(logdir)
    os.tryrm(outfile)
    os.tryrm(errfile)
    local ok, syserrors = os.execv(program, argv, {try = true, timeout = opt.run_timeout, curdir = rundir,
        stdout = outfile, stderr = errfile})
    opt.stdout = os.isfile(outfile) and io.readfile(outfile) or nil
    opt.stderr = os.isfile(errfile) and io.readfile(errfile) or nil
    if ok ~= 0 then
        opt.errors = string.format("%s %s: %s", program, table.concat(argv, " "),
            ok and ("exit code " .. ok) or (syserrors or "timed out"))
        return false
    end
    return true
end
