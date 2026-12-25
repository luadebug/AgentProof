#include "isolation.hpp"
#include "platform.hpp"
#include "state.hpp"
#include "terminal.hpp"
#include "tree.hpp"
#include "workspace.hpp"
#include "files.hpp"
#include <userenv.h>
#include <chrono>
#include <optional>
#include <thread>

namespace isolation {
namespace fs = std::filesystem;
using json = nlohmann::json;
using namespace std::chrono_literals;
const char* const setup_failed = "Sandbox, resource limit or Landlock setup failed before execution";
std::chrono::seconds setup_timeout() { return std::chrono::seconds(30); }
namespace {
std::uint64_t limit(const json& rules, const char* key) { return rules.at(key).get<std::uint64_t>(); }
fs::path bin() { return platform::program().parent_path(); }
// A grant reads, changes and writes back an ACL other sessions of the account may be changing too.
class GrantLock {
    win::Handle mutex;
public:
    GrantLock() : mutex(CreateMutexW(nullptr, FALSE, (L"Global\\AgentProof-grants-" + win::account()).c_str())) {
        win::check(mutex.valid(), "Lock sandbox grants");
        const auto result = WaitForSingleObject(mutex, INFINITE);
        win::check(result == WAIT_OBJECT_0 || result == WAIT_ABANDONED, "Lock sandbox grants");
    }
    GrantLock(const GrantLock&) = delete;
    ~GrantLock() { ReleaseMutex(mutex); }
};
// The access one session's AppContainer has to objects outside the session. It ends with the session.
class Grants {
    struct Entry { fs::path path; HANDLE object; };
    PSID sid;
    std::vector<Entry> entries;
    static DWORD edit(const Entry& entry, PSID sid, ACCESS_MODE mode, DWORD access, DWORD inheritance) {
        PSECURITY_DESCRIPTOR descriptor = nullptr; PACL old = nullptr, acl = nullptr;
        auto name = const_cast<LPWSTR>(entry.path.c_str());
        auto error = entry.object
            ? GetSecurityInfo(entry.object, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &old, nullptr, &descriptor)
            : GetNamedSecurityInfoW(name, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &old, nullptr, &descriptor);
        if (error == ERROR_SUCCESS) {
            EXPLICIT_ACCESSW change{}; change.grfAccessPermissions = access; change.grfAccessMode = mode;
            change.grfInheritance = inheritance;
            change.Trustee.TrusteeForm = TRUSTEE_IS_SID; change.Trustee.ptstrName = static_cast<LPWSTR>(sid);
            error = SetEntriesInAclW(1, &change, old, &acl);
        }
        if (error == ERROR_SUCCESS)
            error = entry.object
                ? SetSecurityInfo(entry.object, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, acl, nullptr)
                : SetNamedSecurityInfoW(name, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, acl, nullptr);
        LocalFree(acl); LocalFree(descriptor);
        return error;
    }
    void add(Entry entry, DWORD access, DWORD inheritance) {
        const GrantLock lock;
        // Recorded first: a grant that fails halfway through a directory tree is withdrawn too.
        entries.push_back(std::move(entry));
        check(edit(entries.back(), sid, GRANT_ACCESS, access, inheritance));
    }
    static void check(DWORD error) {
        if (error != ERROR_SUCCESS)
            throw std::system_error(static_cast<int>(error), std::system_category(), "Grant sandbox access");
    }
public:
    explicit Grants(PSID sid) : sid(sid) {}
    Grants(const Grants&) = delete;
    ~Grants() {
        try {
            const GrantLock lock;
            for (const auto& entry : entries) edit(entry, sid, REVOKE_ACCESS, 0, NO_INHERITANCE);
        } catch (const std::system_error&) {
            // The SID belongs to this session alone; without its profile no process can use the grant.
        }
    }
    void file(const fs::path& path, bool inherit) {
        // Program Files and Windows are already readable to AppContainers.
        for (const auto& id : {FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_Windows})
            if (path.native().starts_with(win::known(id).native() + L"\\")) return;
        add({path, nullptr}, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, inherit ? SUB_CONTAINERS_AND_OBJECTS_INHERIT : NO_INHERITANCE);
    }
    void window_station(HWINSTA station) {
        // What user32 initialises with, and the name. No clipboard, screen or new desktops; the job keeps atoms private.
        const DWORD access = READ_CONTROL | WINSTA_ACCESSGLOBALATOMS | WINSTA_READATTRIBUTES;
        add({{}, station}, access, NO_INHERITANCE);
        // The sandbox token lacks the logon session, through which the user has this access. The entry adds
        // nothing to the user's own programs and stays until sign-out: revoking it would remove Windows' own.
        PSID user = nullptr;
        win::check(ConvertStringSidToSidW(win::account().c_str(), &user), "Grant sandbox access");
        const std::unique_ptr<void, decltype(&LocalFree)> owned(user, LocalFree);
        const GrantLock lock;
        check(edit({{}, station}, user, GRANT_ACCESS, access, NO_INHERITANCE));
    }
};
// user32 cannot initialise (error 1114) without a window station and a desktop, and ole32 and python's
// _ctypes load it. The session gets a desktop of its own: on the user's desktop it could read the screen.
class Desktop {
    HDESK desktop;
public:
    std::wstring name;
    Desktop(const fs::path& session, const std::wstring& principal) {
        const auto station = GetProcessWindowStation(); DWORD size = 0;
        GetUserObjectInformationW(station, UOI_NAME, nullptr, 0, &size);
        std::wstring prefix(size / sizeof(wchar_t), 0);
        win::check(GetUserObjectInformationW(station, UOI_NAME, prefix.data(), size, &size), "Inspect window station");
        prefix.resize(wcslen(prefix.c_str()));
        const auto own = win::profile(session);
        win::Security security(L"D:P(A;;GA;;;" + win::account() + L")(A;;GA;;;" + principal + L")S:(ML;;NW;;;LW)");
        SECURITY_ATTRIBUTES attributes{sizeof attributes, security.descriptor, FALSE};
        desktop = CreateDesktopW(own.c_str(), nullptr, nullptr, 0, GENERIC_ALL, &attributes);
        win::check(desktop != nullptr, "Create private desktop");
        name = prefix + L"\\" + own;
    }
    Desktop(const Desktop&) = delete;
    ~Desktop() { CloseDesktop(desktop); }
};
// cmd.exe refuses a network path as its current directory and moves to C:\Windows, and with it every batch
// file and .cmd shim. The project's network volume gets a letter in the user's logon session while it runs.
class Drive {
    std::wstring target;
    win::Handle owner;
    static std::wstring claim(const std::wstring& target) {
        return L"Local\\AgentProof-drive-" + target.substr(target.rfind(L'\\') + 1);
    }
    static void remove(const std::wstring& letter, const std::wstring& target) {
        DefineDosDeviceW(DDD_RAW_TARGET_PATH | DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE | DDD_NO_BROADCAST_SYSTEM,
                         letter.c_str(), target.c_str());
    }
public:
    std::wstring name;
    explicit Drive(const fs::path& mountpoint) : target(L"\\Device\\Mup\\" + win::share(mountpoint)) {
        const GrantLock lock;
        for (wchar_t letter = L'Z'; letter >= L'D'; --letter) {
            const std::wstring candidate{letter, L':'};
            std::array<wchar_t, 1024> current{};
            if (QueryDosDeviceW(candidate.c_str(), current.data(), static_cast<DWORD>(current.size()))) {
                // A letter outlives a controller that was killed. Its claim does not.
                const std::wstring other(current.data());
                if (!other.starts_with(L"\\Device\\Mup\\agentproof\\")) continue;
                if (win::Handle alive(OpenMutexW(SYNCHRONIZE, FALSE, claim(other).c_str())); alive) continue;
                remove(candidate, other);
            } else if (GetLastError() != ERROR_FILE_NOT_FOUND) continue;
            if (name.empty()) name = candidate;
        }
        if (name.empty()) throw Unavailable("Sandbox unavailable: no drive letter is free for the project copy", "");
        owner.reset(CreateMutexW(nullptr, FALSE, claim(target).c_str())); win::check(owner.valid(), "Claim project drive");
        win::check(DefineDosDeviceW(DDD_RAW_TARGET_PATH | DDD_NO_BROADCAST_SYSTEM, name.c_str(), target.c_str()), "Create project drive");
    }
    Drive(const Drive&) = delete;
    ~Drive() { remove(name, target); }
};
// Windows opens the user's desktop to every AppContainer and ignores entries that deny it to one. The other
// half of the access check is the user's: that desktop names only the logon session, so this token lacks it.
win::Handle own_desktop_only() {
    win::Handle token, limited; DWORD size = 0;
    win::check(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &token.value), "Inspect logon session");
    GetTokenInformation(token, TokenLogonSid, nullptr, 0, &size);
    std::vector<unsigned char> buffer(size);
    win::check(size && GetTokenInformation(token, TokenLogonSid, buffer.data(), size, &size), "Inspect logon session");
    const auto groups = reinterpret_cast<TOKEN_GROUPS*>(buffer.data());
    win::check(CreateRestrictedToken(token, 0, groups->GroupCount, groups->Groups, 0, nullptr, 0, nullptr, &limited.value), "Leave the logon session");
    return limited;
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
    std::optional<Grants> grants;
    std::optional<Desktop> desktop;
    std::optional<Drive> drive;
    std::optional<win::Terminal> terminal;
    win::Handle job, process, thread;
    json rules;
    bool released = false;
    Sandbox(const fs::path& dir, const json& rules) : directory(dir), rules(rules) {
        const auto status = CreateAppContainerProfile(win::profile(dir).c_str(), L"AgentProof", L"Protected coding session", nullptr, 0, &sid);
        if (FAILED(status)) throw Unavailable("Sandbox unavailable: Windows refused to create the AppContainer profile (error " +
                                             std::to_string(static_cast<unsigned long>(status)) + ")", "");
        try {
            readonly_profile(sid);
            grants.emplace(sid);
            grants->window_station(GetProcessWindowStation());
            desktop.emplace(dir, win::sid(sid));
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
        } catch (...) { grants.reset(); FreeSid(sid); sid = nullptr; DeleteAppContainerProfile(win::profile(dir).c_str()); throw; }
    }
    ~Sandbox() {
        if (job) { TerminateJobObject(job, 125); job.reset(); }
        // A suspended process the job never received (assignment failed) is outside the job's reach.
        if (process && !released) TerminateProcess(process, 125);
        if (process) WaitForSingleObject(process, INFINITE);
        grants.reset();
        if (sid) { FreeSid(sid); DeleteAppContainerProfile(win::profile(directory).c_str()); }
    }
    void spawn(const std::vector<std::string>& args, const fs::path& mountpoint, const fs::path& home,
               const std::string& search, bool resumed, const std::vector<fs::path>& tools) {
        drive.emplace(mountpoint);
        const auto cwd = fs::path(drive->name + L"\\");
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
        // Tool grants never add write access.
        for (const auto& path : tools) grants->file(path, true);
        const auto executable = win::path(args.at(0));
        grants->file(executable, false);
        SECURITY_CAPABILITIES capabilities{}; capabilities.AppContainerSid = sid;
        win::Attributes attributes(2);
        attributes.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities, sizeof capabilities);
        STARTUPINFOEXW info{}; info.StartupInfo.cb = sizeof info; info.lpAttributeList = attributes.list;
        info.StartupInfo.lpDesktop = desktop->name.data(); info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        win::Handle nil(CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr));
        win::check(nil.valid(), "Open sandbox standard handles");
        auto standard = [&](DWORD id) {
            const auto h = GetStdHandle(id);
            return win::duplicate(h && h != INVALID_HANDLE_VALUE ? h : nil.value, true);
        };
        std::array<win::Handle, 3> streams; std::array<HANDLE, 3> handles;
        // CREATE_NO_WINDOW: the worker is DETACHED_PROCESS (no console), and an AppContainer child
        // started without a console fails to initialise with STATUS_DLL_INIT_FAILED (0xC0000142).
        DWORD window = CREATE_NO_WINDOW;
        if (win::Terminal::available()) {
            // The child opens the standard handles of its terminal itself.
            terminal.emplace(); window = 0;
            attributes.set(PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, terminal->console(), sizeof(HPCON));
        } else {
            streams = {standard(STD_INPUT_HANDLE), standard(STD_OUTPUT_HANDLE), standard(STD_ERROR_HANDLE)};
            std::transform(streams.begin(), streams.end(), handles.begin(), [](const win::Handle& h) { return h.value; });
            attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles.data(), sizeof handles);
            info.StartupInfo.hStdInput = handles[0]; info.StartupInfo.hStdOutput = handles[1]; info.StartupInfo.hStdError = handles[2];
        }
        auto env = std::map<std::wstring, std::wstring>{
            {L"PATH", win::wide(search)}, {L"SystemRoot", win::known(FOLDERID_Windows).native()},
            {L"WINDIR", win::known(FOLDERID_Windows).native()}, {L"ComSpec", (win::known(FOLDERID_System) / L"cmd.exe").native()},
            {L"ProgramFiles", win::known(FOLDERID_ProgramFiles).native()},
            {L"HOME", home.native()}, {L"USERPROFILE", home.native()}, {L"APPDATA", (home / L"AppData/Roaming").native()},
            {L"LOCALAPPDATA", (home / L"AppData/Local").native()}, {L"TEMP", (home / L"tmp").native()}, {L"TMP", (home / L"tmp").native()},
            {L"LANG", L"C.UTF-8"}, {L"TERM", L"xterm-256color"}, {L"COLORTERM", L"truecolor"},
            {L"GIT_ALLOW_PROTOCOL", L""}, {L"GIT_TERMINAL_PROMPT", L"0"}, {L"GIT_OPTIONAL_LOCKS", L"0"},
            {L"GIT_CONFIG_NOSYSTEM", L"1"}, {L"GIT_CONFIG_COUNT", L"1"}, {L"GIT_CONFIG_KEY_0", L"safe.directory"},
            // git resolves the drive to the network volume before it compares.
            {L"GIT_CONFIG_VALUE_0", win::volume(mountpoint).generic_wstring()}, {L"AGENTPROOF_RESUME", resumed ? L"1" : L"0"}};
        auto block = win::environment(env); auto command = win::command(args); PROCESS_INFORMATION pi{};
        const auto token = own_desktop_only();
        win::check(CreateProcessAsUserW(token, executable.c_str(), command.data(), nullptr, nullptr, !terminal,
            CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | window,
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
fs::path omp() {
    // A ready-made package carries its own.
    const auto own = bin() / "omp.exe";
    return platform::executable_file(own) ? own : platform::find_executable("omp");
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

std::vector<std::string> viewer(const nlohmann::json&, const fs::path&) {
    throw Unavailable("Opening files in a program is available on Linux only", "");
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
    impl->sandbox->grants->file(win::path(executable), false);
    impl->sandbox->spawn({win::text(platform::python()), "-I", win::text(launch.dir / "runtime/launch.py"),
                         win::text(launch.dir / "runtime"), executable}, launch.dir / "mnt", home,
                        session_path(launch.dir, launch.kit), launch.resumed, launch.kit.mounts);
}
bool Agent::started() { return impl->sandbox->started(); }
bool Agent::exited() { return impl->sandbox->exited(); }
Agent::~Agent() = default;
json run(const Job& job, const std::function<void()>& ready) {
    const auto kit = tools::resolve(job.rules, job.original);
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
        sandbox.spawn(args, job.directory / "mnt", home, session_path(job.directory, kit), false, kit.mounts);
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
