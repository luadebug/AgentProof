#include "isolation.hpp"
#include "platform.hpp"
#include "state.hpp"
#include "tree.hpp"
#include "workspace.hpp"
#include "files.hpp"
#include <userenv.h>
#include <chrono>
#include <thread>

namespace isolation {
namespace fs = std::filesystem;
using json = nlohmann::json;
using namespace std::chrono_literals;
const char* const setup_failed = "Sandbox, resource limit or Landlock setup failed before execution";
std::chrono::seconds setup_timeout() { return std::chrono::seconds(30); }
namespace {
std::uint64_t limit(const json& rules, const char* key) { return rules.at(key).get<std::uint64_t>(); }
std::wstring package(const fs::path& dir) {
    PSID sid = nullptr; const auto status = DeriveAppContainerSidFromAppContainerName(win::profile(dir).c_str(), &sid);
    if (FAILED(status)) throw std::runtime_error("Cannot derive AppContainer SID");
    const auto out = win::sid(sid); FreeSid(sid); return out;
}
fs::path bin() { return platform::program().parent_path(); }
void grant(const fs::path& path, const std::wstring& sid, DWORD access, bool inherit) {
    const auto program_files = win::known(FOLDERID_ProgramFiles).native();
    const auto program_files_x86 = win::known(FOLDERID_ProgramFilesX86).native();
    if (path.native().starts_with(program_files) || path.native().starts_with(program_files_x86)) return;
    PSECURITY_DESCRIPTOR descriptor = nullptr; PACL old = nullptr, acl = nullptr;
    const auto error = GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &old, nullptr, &descriptor);
    if (error != ERROR_SUCCESS) throw std::system_error(error, std::system_category(), "Read sandbox grant");
    PSID principal = nullptr; win::check(ConvertStringSidToSidW(sid.c_str(), &principal), "Create sandbox grant");
    EXPLICIT_ACCESSW entry{}; entry.grfAccessPermissions = access; entry.grfAccessMode = GRANT_ACCESS;
    entry.grfInheritance = inherit ? SUB_CONTAINERS_AND_OBJECTS_INHERIT : NO_INHERITANCE;
    entry.Trustee.TrusteeForm = TRUSTEE_IS_SID; entry.Trustee.ptstrName = static_cast<LPWSTR>(principal);
    const auto composed = SetEntriesInAclW(1, &entry, old, &acl);
    const auto applied = composed == ERROR_SUCCESS ? SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION, nullptr, nullptr, acl, nullptr) : composed;
    LocalFree(acl); LocalFree(principal); LocalFree(descriptor);
    if (applied != ERROR_SUCCESS) throw std::system_error(applied, std::system_category(), "Grant sandbox tool access");
}
// user32's initialisation needs the AppContainer to reach the window station and desktop it inherits,
// otherwise loading user32 (and through it ole32, which python's _ctypes links) fails with 1114.
void allow_desktop(PSID sid) {
    auto add = [&](HANDLE object) {
        if (!object) return;
        PSECURITY_DESCRIPTOR descriptor = nullptr; PACL old = nullptr;
        const auto error = GetSecurityInfo(object, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &old, nullptr, &descriptor);
        if (error != ERROR_SUCCESS) return;
        EXPLICIT_ACCESSW entry{}; entry.grfAccessPermissions = GENERIC_ALL; entry.grfAccessMode = GRANT_ACCESS;
        entry.grfInheritance = NO_INHERITANCE;
        entry.Trustee.TrusteeForm = TRUSTEE_IS_SID; entry.Trustee.ptstrName = static_cast<LPWSTR>(sid);
        PACL acl = nullptr;
        const auto composed = SetEntriesInAclW(1, &entry, old, &acl);
        if (composed == ERROR_SUCCESS) SetSecurityInfo(object, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, acl, nullptr);
        LocalFree(acl); LocalFree(descriptor);
    };
    add(GetProcessWindowStation());
    add(GetThreadDesktop(GetCurrentThreadId()));
}
void readonly_profile(PSID sid) {
    PWSTR raw = nullptr; const auto name = win::sid(sid);
    const auto status = GetAppContainerFolderPath(name.c_str(), &raw);
    if (FAILED(status)) throw std::runtime_error("Cannot find AppContainer private storage");
    const fs::path folder(raw); CoTaskMemFree(raw); const auto user = win::account();
    win::Security security(L"O:" + user + L"G:" + user + L"D:P(A;OICI;FA;;;" + user + L")(A;OICI;GRGX;;;" + name + L")");
    // All writable session data must pass the quota filesystem, including AppContainer storage.
    for (const auto& entry : fs::recursive_directory_iterator(folder)) {
        if (entry.is_symlink()) throw std::runtime_error("AppContainer storage contains a reparse point");
        win::check(SetFileSecurityW(entry.path().c_str(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                    security.descriptor), "Restrict AppContainer storage");
    }
    win::check(SetFileSecurityW(folder.c_str(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                               security.descriptor), "Restrict AppContainer storage");
}
DWORD rate(const json& rules) {
    const auto processors = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    // Policy percentages have Linux CPUQuota semantics: 100% is one full logical CPU.
    const auto value = limit(rules, "cpu_percent") * 100 / std::max<DWORD>(processors, 1);
    return static_cast<DWORD>(std::clamp<std::uint64_t>(value, 1, 10000));
}
struct Sandbox {
    fs::path directory;
    PSID sid = nullptr;
    win::Handle job, process, thread;
    json rules;
    bool released = false;
    Sandbox(const fs::path& dir, const json& rules) : directory(dir), rules(rules) {
        const auto status = CreateAppContainerProfile(win::profile(dir).c_str(), L"AgentProof", L"Protected coding session", nullptr, 0, &sid);
        if (FAILED(status)) throw Unavailable("Sandbox unavailable: Windows refused to create the AppContainer profile (error " +
                                             std::to_string(static_cast<unsigned long>(status)) + ")", "");
        try {
            readonly_profile(sid);
            allow_desktop(sid);
            job.reset(CreateJobObjectW(nullptr, nullptr)); win::check(job.valid(), "Create protected process tree");
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_JOB_MEMORY |
                JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
            limits.BasicLimitInformation.ActiveProcessLimit = static_cast<DWORD>(limit(rules, "tasks"));
            limits.JobMemoryLimit = static_cast<SIZE_T>(limit(rules, "memory_mib") << 20);
            win::check(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof limits), "Set protected resource limits");
            JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cpu{}; cpu.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
            cpu.CpuRate = rate(rules);
            win::check(SetInformationJobObject(job, JobObjectCpuRateControlInformation, &cpu, sizeof cpu), "Set protected CPU limit");
            JOBOBJECT_BASIC_UI_RESTRICTIONS ui{};
            ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | JOB_OBJECT_UILIMIT_EXITWINDOWS |
                JOB_OBJECT_UILIMIT_GLOBALATOMS | JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_READCLIPBOARD |
                JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
            win::check(SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof ui), "Restrict protected desktop access");
        } catch (...) { FreeSid(sid); sid = nullptr; DeleteAppContainerProfile(win::profile(dir).c_str()); throw; }
    }
    ~Sandbox() {
        if (job) { TerminateJobObject(job, 125); job.reset(); }
        // A suspended process the job never received (assignment failed) is outside the job's reach.
        if (process && !released) TerminateProcess(process, 125);
        if (process) WaitForSingleObject(process, INFINITE);
        if (sid) { FreeSid(sid); DeleteAppContainerProfile(win::profile(directory).c_str()); }
    }
    void spawn(const std::vector<std::string>& args, const fs::path& cwd, const fs::path& home,
               const std::string& search, bool resumed, const std::vector<fs::path>& tools) {
        const auto principal = win::sid(sid);
        const auto runtime = directory / "runtime"; fs::create_directory(runtime);
        const auto user = win::account();
        win::Security acl(L"O:" + user + L"G:" + user + L"D:P(A;OICI;FA;;;" + user + L")(A;OICI;GRGX;;;" + principal + L")");
        win::check(SetFileSecurityW(runtime.c_str(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, acl.descriptor), "Protect sandbox launch files");
        for (const auto& file : {"launch.py", "bridge.py", "winipc.py", "system.md"})
            fs::copy_file(bin() / file, runtime / file, fs::copy_options::overwrite_existing);
        fs::copy_file(directory / "launch.json", runtime / "launch.json", fs::copy_options::overwrite_existing);
        if (fs::exists(directory / "api")) fs::copy_file(directory / "api", runtime / "api", fs::copy_options::overwrite_existing);
        for (const auto& entry : fs::recursive_directory_iterator(runtime))
            win::check(SetFileSecurityW(entry.path().c_str(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                       acl.descriptor), "Protect sandbox launch files");
        // Program Files is already readable to AppContainers. Explicit tool grants never add write access.
        for (const auto& path : tools) grant(path, principal, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, true);
        const auto executable = win::path(args.at(0));
        if (!executable.native().starts_with(win::known(FOLDERID_ProgramFiles).native()) &&
            !executable.native().starts_with(win::known(FOLDERID_Windows).native()))
            grant(executable, principal, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, false);
        win::Handle nil(CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr));
        win::check(nil.valid(), "Open sandbox standard handles");
        auto standard = [&](DWORD id) {
            const auto h = GetStdHandle(id);
            return win::duplicate(h && h != INVALID_HANDLE_VALUE ? h : nil.value, true);
        };
        auto input = standard(STD_INPUT_HANDLE), output = standard(STD_OUTPUT_HANDLE), error = standard(STD_ERROR_HANDLE);
        std::array<HANDLE, 3> handles{input.value, output.value, error.value};
        SECURITY_CAPABILITIES capabilities{}; capabilities.AppContainerSid = sid;
        win::Attributes attributes(2);
        attributes.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities, sizeof capabilities);
        attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles.data(), sizeof handles);
        STARTUPINFOEXW info{}; info.StartupInfo.cb = sizeof info; info.lpAttributeList = attributes.list;
        info.StartupInfo.dwFlags = STARTF_USESTDHANDLES; info.StartupInfo.hStdInput = input;
        info.StartupInfo.hStdOutput = output; info.StartupInfo.hStdError = error;
        auto env = std::map<std::wstring, std::wstring>{
            {L"PATH", win::wide(search)}, {L"SystemRoot", win::known(FOLDERID_Windows).native()},
            {L"WINDIR", win::known(FOLDERID_Windows).native()}, {L"ComSpec", (win::known(FOLDERID_System) / L"cmd.exe").native()},
            {L"ProgramFiles", win::known(FOLDERID_ProgramFiles).native()},
            {L"HOME", home.native()}, {L"USERPROFILE", home.native()}, {L"APPDATA", (home / L"AppData/Roaming").native()},
            {L"LOCALAPPDATA", (home / L"AppData/Local").native()}, {L"TEMP", (home / L"tmp").native()}, {L"TMP", (home / L"tmp").native()},
            {L"LANG", L"C.UTF-8"}, {L"TERM", L"xterm-256color"}, {L"COLORTERM", L"truecolor"},
            {L"GIT_ALLOW_PROTOCOL", L""}, {L"GIT_TERMINAL_PROMPT", L"0"}, {L"GIT_OPTIONAL_LOCKS", L"0"},
            {L"GIT_CONFIG_NOSYSTEM", L"1"}, {L"GIT_CONFIG_COUNT", L"1"}, {L"GIT_CONFIG_KEY_0", L"safe.directory"},
            {L"GIT_CONFIG_VALUE_0", cwd.generic_wstring()}, {L"AGENTPROOF_RESUME", resumed ? L"1" : L"0"}};
        auto block = win::environment(env); auto command = win::command(args); PROCESS_INFORMATION pi{};
        // CREATE_NO_WINDOW: the worker is DETACHED_PROCESS (no console), and an AppContainer child
        // started without a console fails to initialise with STATUS_DLL_INIT_FAILED (0xC0000142).
        win::check(CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE,
            CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            block.data(), cwd.c_str(), &info.StartupInfo, &pi), "Create AppContainer process");
        process.reset(pi.hProcess); thread.reset(pi.hThread);
        win::check(AssignProcessToJobObject(job, process), "Contain protected process tree");
    }
    bool started() {
        if (released) return true;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION actual{}; JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cpu{}; BOOL contained = FALSE;
        win::check(QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &actual, sizeof actual, nullptr) &&
            QueryInformationJobObject(job, JobObjectCpuRateControlInformation, &cpu, sizeof cpu, nullptr) &&
            IsProcessInJob(process, job, &contained), "Confirm protected resource limits");
        const auto flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        if (!contained || (actual.BasicLimitInformation.LimitFlags & flags) != flags ||
            actual.BasicLimitInformation.ActiveProcessLimit != limit(rules, "tasks") ||
            actual.JobMemoryLimit != (limit(rules, "memory_mib") << 20) || cpu.CpuRate != rate(rules) ||
            cpu.ControlFlags != (JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP))
            throw std::runtime_error(setup_failed);
        win::check(ResumeThread(thread) != static_cast<DWORD>(-1), "Release protected process");
        released = true; return true;
    }
    bool exited() {
        if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0) TerminateJobObject(job, 0);
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};
        win::check(QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &accounting, sizeof accounting, nullptr), "Inspect protected process tree");
        return accounting.ActiveProcesses == 0;
    }
};
std::string session_path(const fs::path& dir, const tools::Mounts& kit) {
    return win::text(dir / "runtime/tools") + ';' + win::text(platform::python().parent_path()) + ';' + kit.search_path();
}
void python_aliases(const fs::path& directory) {
    // CPython's small venv launcher preserves the machine installation's stdlib and DLL lookup.
    const auto tools = directory / "runtime/tools"; fs::create_directories(tools);
    const auto launcher = platform::python().parent_path() / "Lib/venv/scripts/nt/venvlauncher.exe";
    for (const auto name : {"python.exe", "python3.exe"}) fs::copy_file(launcher, tools / name, fs::copy_options::overwrite_existing);
    platform::save_file(directory / "runtime/pyvenv.cfg", "home = " + win::text(platform::python().parent_path()) + "\ninclude-system-site-packages = false\n");
}
}
void preflight(const json& rules) {
    if (rules.at("backend") == "vm") throw Unavailable("Disposable VM unavailable: disposable VMs require Linux with KVM", "");
    // AccessCheck against a restricted token is not a faithful AppContainer check. Inspect the exact prerequisite ACE.
    win::Handle file(CreateFileW(L"NUL", READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr));
    PSECURITY_DESCRIPTOR descriptor = nullptr; PACL acl = nullptr;
    bool allowed = false; BYTE sid[SECURITY_MAX_SID_SIZE]; DWORD size = sizeof sid;
    CreateWellKnownSid(WinBuiltinAnyPackageSid, nullptr, sid, &size);
    if (file && GetSecurityInfo(file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &acl, nullptr, &descriptor) == ERROR_SUCCESS && acl) {
        for (DWORD i = 0; i < acl->AceCount; ++i) {
            void* raw; if (!GetAce(acl, i, &raw)) break;
            const auto ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
            if (ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && !(ace->Header.AceFlags & INHERIT_ONLY_ACE) &&
                EqualSid(&ace->SidStart, sid) && (ace->Mask & 0x1201bf) == 0x1201bf) allowed = true;
        }
    }
    LocalFree(descriptor);
    if (!allowed) throw Unavailable("Sandbox unavailable: AppContainer sandboxes may not open the NUL device",
                                    "\"" + win::text(bin() / "agentproof-prepare.exe") + "\" install");
    if (!fs::exists(win::known(FOLDERID_ProgramFilesX86) / "WinFsp/bin/winfsp-x64.dll"))
        throw Unavailable("Sandbox unavailable: WinFsp is not installed", "winget install -e --id WinFsp.WinFsp");
}
bool reserved(const fs::path& path) {
    auto inside = [&](const fs::path& base) {
        auto candidate = path.native(), parent = base.native();
        std::transform(candidate.begin(), candidate.end(), candidate.begin(), towlower);
        std::transform(parent.begin(), parent.end(), parent.begin(), towlower);
        return candidate == parent || (candidate.starts_with(parent) && candidate.size() > parent.size() && candidate[parent.size()] == L'\\');
    };
    return path == path.root_path() || inside(win::known(FOLDERID_Windows)) || inside(win::known(FOLDERID_ProgramData));
}
std::string system_path() {
    return win::text(win::known(FOLDERID_System)) + ';' + win::text(win::known(FOLDERID_Windows)) + ';' +
           win::text(win::known(FOLDERID_ProgramFiles) / "Git/cmd");
}
// AppContainer processes get LOCALAPPDATA and TEMP redirected under %LOCALAPPDATA%\Packages\<profile>\AC;
// without the directory git and other tools cannot create their temporary files.
void sandbox_home(const fs::path& home, const fs::path& directory) {
    fs::create_directories(home / "tmp");
    fs::create_directories(home / "AppData/Local/Packages" / win::profile(directory) / "AC/Temp");
    fs::create_directories(home / "AppData/Roaming");
}
void private_mounts() {}
struct Agent::Impl { std::unique_ptr<Sandbox> sandbox; };
Agent::Agent(const Launch& launch) : impl(std::make_unique<Impl>()) {
    impl->sandbox = std::make_unique<Sandbox>(launch.dir, launch.rules);
    const auto home = win::volume(launch.dir / "home-mnt");
    sandbox_home(home, launch.dir);
    // The launch helper and its read-only inputs live outside either writable filesystem.
    fs::create_directories(launch.dir / "runtime"); python_aliases(launch.dir);
    const auto executable = launch.doc.at("executable").get<std::string>();
    grant(win::path(executable), package(launch.dir), FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, false);
    impl->sandbox->spawn({win::text(platform::python()), "-I", win::text(launch.dir / "runtime/launch.py"),
                         win::text(launch.dir / "runtime"), executable}, win::volume(launch.dir / "mnt"), home,
                        session_path(launch.dir, launch.kit), launch.resumed, launch.kit.mounts);
}
bool Agent::started() { return impl->sandbox->started(); }
bool Agent::exited() { return impl->sandbox->exited(); }
Agent::~Agent() = default;
json run(const Job& job, const std::function<void()>& ready) {
    const auto kit = tools::resolve(job.rules, job.original, job.directory.parent_path());
    fs::create_directories(job.directory / "memory/work"); fs::create_directory(job.directory / "staged");
    const auto work = job.directory / "memory/work"; tree::snapshot(job.directory / "lower", work);
    fs::create_directory(job.directory / "mnt"); fs::create_directory(job.directory / "home"); fs::create_directory(job.directory / "home-mnt");
    auto quota = std::make_shared<workspace::Quota>(limit(job.rules, "workspace_mib") << 20);
    {
        // The mounted workspace keeps the work tree open with DELETE access; release it before re-reading work.
        workspace::Filesystem workspace(work, job.directory / "mnt", job.rules, quota);
        workspace::Filesystem private_home(job.directory / "home", job.directory / "home-mnt", quota);
        Sandbox sandbox(job.directory, job.rules);
        const auto home = win::volume(job.directory / "home-mnt"); sandbox_home(home, job.directory);
        state::save(job.directory / "launch.json", {{"model", ""}, {"inference", false}, {"command", nullptr}});
        fs::create_directory(job.directory / "runtime"); python_aliases(job.directory);
        auto args = job.command;
        if (!job.demo.empty()) {
            const std::string script = "from pathlib import Path; import shutil,sys; p=Path('part-0' if sys.argv[2]=='all' else sys.argv[2]); (p/'file-0.txt').write_text('changed\\n'); "
                "exec(\"if sys.argv[1]=='edit':\\n (p/'file-1.txt').write_text('changed\\\\n')\\nelse:\\n Path('scratch').mkdir(); Path('scratch/new.txt').write_text('new');\\n for q in ([Path('part-'+str(i)) for i in range(10)] if sys.argv[2]=='all' else [p]): shutil.rmtree(q)\\n shutil.rmtree('scratch')\")";
            args = {win::text(platform::python()), "-c", script, job.demo, job.folder};
        }
        sandbox.spawn(args, win::volume(job.directory / "mnt"), home, session_path(job.directory, kit), false, kit.mounts);
        sandbox.started(); ready();
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(limit(job.rules, "runtime_seconds"));
        while (!sandbox.exited()) {
            if (fs::exists(job.directory / "cancel")) throw std::runtime_error("Session stopped");
            if (std::chrono::steady_clock::now() >= deadline) throw std::runtime_error("Session time limit");
            std::this_thread::sleep_for(20ms);
        }
        DWORD code; win::check(GetExitCodeProcess(sandbox.process, &code), "Read protected process status");
        if (code) throw std::runtime_error("Protected process exited with status " + std::to_string(code));
    }
    tree::snapshot(work, job.directory / "staged"); return tree::snapshot(job.directory / "staged", {});
}
}
