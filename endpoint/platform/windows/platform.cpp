#include "platform.hpp"
#include "terminal.hpp"
#include "win32.hpp"
#include <bcrypt.h>
#include <shellapi.h>
#include <array>
#include <cstdlib>
#include <limits>
#include <sstream>

namespace platform {
namespace {
void require(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
fs::path self() {
    std::vector<wchar_t> buffer(32768);
    const auto n = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    win::check(n && n < buffer.size(), "Find endpoint executable");
    return fs::path(std::wstring(buffer.data(), n));
}
const fs::path started = self();
win::Handle null() {
    win::Handle file(CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                nullptr, OPEN_EXISTING, 0, nullptr));
    win::check(file.valid(), "Open null device"); return file;
}
win::Handle standard(DWORD id, HANDLE fallback) {
    const auto h = GetStdHandle(id);
    return win::duplicate(h && h != INVALID_HANDLE_VALUE ? h : fallback, true);
}
struct Process {
    win::Handle process, thread;
};
Process spawn(const Args& args, HANDLE input, HANDLE output, HANDLE error, DWORD flags = 0,
              HANDLE keep = INVALID_HANDLE_VALUE, std::map<std::wstring, std::wstring>* custom = nullptr) {
    std::vector<HANDLE> handles{input, output, error};
    if (keep && keep != INVALID_HANDLE_VALUE) handles.push_back(keep);
    std::sort(handles.begin(), handles.end()); handles.erase(std::unique(handles.begin(), handles.end()), handles.end());
    win::Attributes attributes(1);
    attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles.data(), handles.size() * sizeof(HANDLE));
    STARTUPINFOEXW info{}; info.StartupInfo.cb = sizeof info; info.lpAttributeList = attributes.list;
    info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    info.StartupInfo.hStdInput = input; info.StartupInfo.hStdOutput = output; info.StartupInfo.hStdError = error;
    auto env = custom ? *custom : win::inherited_environment();
    env.erase(L"LD_LIBRARY_PATH"); env.erase(L"DYLD_LIBRARY_PATH");
    if (keep && keep != INVALID_HANDLE_VALUE)
        env[L"AGENTPROOF_INHERITED"] = std::to_wstring(reinterpret_cast<std::uintptr_t>(keep));
    auto block = win::environment(env); auto command = win::command(args); PROCESS_INFORMATION pi{};
    win::check(CreateProcessW(win::wide(args.at(0)).c_str(), command.data(), nullptr, nullptr, TRUE,
                             flags | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                             block.data(), nullptr, &info.StartupInfo, &pi), "Cannot start helper");
    return {win::Handle(pi.hProcess), win::Handle(pi.hThread)};
}
win::Handle kill_job() {
    win::Handle job(CreateJobObjectW(nullptr, nullptr)); win::check(job.valid(), "Create helper process tree");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    win::check(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof limits), "Set helper process lifetime");
    return job;
}
BOOL WINAPI ignore(DWORD event) { return event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT; }
}

bool same_name(std::string_view a, std::string_view b) {
    const auto left = win::wide(std::string(a)), right = win::wide(std::string(b));
    return CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(),
                                static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

Args arguments(int, char**) {
    int n = 0; auto rows = CommandLineToArgvW(GetCommandLineW(), &n);
    win::check(rows != nullptr, "Read command arguments"); Args result;
    for (int i = 0; i < n; ++i) result.push_back(win::utf8(rows[i]));
    LocalFree(rows); return result;
}
const fs::path& program() { return started; }
nlohmann::json account() { return win::utf8(win::account()); }
std::string host() {
    wchar_t name[MAX_COMPUTERNAME_LENGTH + 1]; DWORD n = static_cast<DWORD>(std::size(name));
    win::check(GetComputerNameW(name, &n), "Read host name"); return win::utf8(std::wstring(name, n));
}
bool privileged() {
    HANDLE raw; win::check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw), "Read process privileges");
    win::Handle token(raw); TOKEN_ELEVATION elevation{}; DWORD n;
    win::check(GetTokenInformation(token, TokenElevation, &elevation, sizeof elevation, &n), "Read process privileges");
    return elevation.TokenIsElevated != 0;
}
fs::path home() {
    // Like HOME on POSIX: an absolute USERPROFILE wins, the account's profile folder is the fallback.
    const auto value = _wgetenv(L"USERPROFILE");
    const fs::path path = value && *value ? fs::path(value) : fs::path();
    return path.is_absolute() ? path : win::known(FOLDERID_Profile);
}
// Not ProgramData: every user may create folders and files there, so an employee could supply the policy.
fs::path system_config() { return win::known(FOLDERID_ProgramFiles) / L"AgentProof"; }
fs::path python() { fs::path p = win::path(AGENTPROOF_HELPER_PYTHON); p.make_preferred(); return p; }
fs::path state_root() {
    const auto base = _wgetenv(L"LOCALAPPDATA");
    fs::path root = base && *base ? fs::path(base) : win::known(FOLDERID_LocalAppData);
    require(root.is_absolute(), "State directory must be absolute"); root /= L"AgentProof";
    fs::create_directories(root.parent_path());
    create_private(root);
    require(private_directory(root), "State directory must be private and owned by the current user");
    return root;
}
void create_private(const fs::path& dir) {
    const auto user = win::account();
    win::Security sd(L"O:" + user + L"G:" + user + L"D:P(A;OICI;FA;;;" + user + L")");
    SECURITY_ATTRIBUTES sa{sizeof sa, sd.descriptor, FALSE};
    if (!CreateDirectoryW(dir.c_str(), &sa)) win::check(GetLastError() == ERROR_ALREADY_EXISTS, "Create private directory");
}
bool private_directory(const fs::path& path) {
    const auto user = win::account();
    win::Handle dir(CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    BY_HANDLE_FILE_INFORMATION info{};
    if (!dir.valid() || !GetFileInformationByHandle(dir, &info) || !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
    PSECURITY_DESCRIPTOR actual = nullptr; PSID owner = nullptr; PACL acl = nullptr;
    const auto status = GetSecurityInfo(dir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                       &owner, nullptr, &acl, nullptr, &actual);
    bool private_dir = status == ERROR_SUCCESS && owner && win::sid(owner) == user && acl;
    if (private_dir) for (DWORD i = 0; i < acl->AceCount; ++i) {
        void* ace = nullptr;
        if (!GetAce(acl, i, &ace)) { private_dir = false; break; }
        const auto header = static_cast<ACE_HEADER*>(ace);
        if (header->AceFlags & INHERIT_ONLY_ACE) continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) { private_dir = false; break; }
        const auto allowed = static_cast<ACCESS_ALLOWED_ACE*>(ace);
        if (win::sid(reinterpret_cast<PSID>(const_cast<DWORD*>(&allowed->SidStart))) != user) { private_dir = false; break; }
    }
    LocalFree(actual);
    return private_dir;
}
// Another user cannot own the replacement, so private_directory refuses it. Windows has no sticky bit to look for.
bool replaceable(const fs::path&) { return false; }
void random_bytes(void* data, std::size_t size) {
    auto bytes = static_cast<PUCHAR>(data);
    while (size) {
        const auto count = static_cast<ULONG>(std::min<std::size_t>(size, std::numeric_limits<ULONG>::max()));
        require(BCryptGenRandom(nullptr, bytes, count, BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0, "Random source unavailable");
        bytes += count; size -= count;
    }
}
void prepare() {}
void save_file(const fs::path& file, const std::string& bytes) {
    const auto temp = fs::path(file.native() + L".new");
    win::Handle out(CreateFileW(temp.c_str(), GENERIC_WRITE | FILE_READ_ATTRIBUTES, 0, nullptr,
                               OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    require(out.valid(), "Cannot create session record");
    BY_HANDLE_FILE_INFORMATION info{};
    require(GetFileInformationByHandle(out, &info) && !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
            info.nNumberOfLinks == 1, "Cannot create session record");
    require(SetEndOfFile(out), "Cannot create session record");
    std::size_t done = 0;
    while (done < bytes.size()) {
        DWORD n = 0;
        require(WriteFile(out, bytes.data() + done, static_cast<DWORD>(std::min<std::size_t>(bytes.size() - done, 1u << 20)), &n, nullptr) && n,
                "Cannot persist session record"); done += n;
    }
    require(FlushFileBuffers(out), "Cannot persist session record"); out.reset();
    // A concurrent reader may hold the target without FILE_SHARE_DELETE for a moment; retry the replace.
    for (int attempt = 0; ; ++attempt) {
        if (MoveFileExW(temp.c_str(), file.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) break;
        require((GetLastError() == ERROR_SHARING_VIOLATION || GetLastError() == ERROR_ACCESS_DENIED) && attempt < 100,
                "Cannot persist session record");
        Sleep(10);
    }
}
Lock::Lock(const fs::path& file, bool wait) : handle(no_handle), held(false) {
    // Exclusive sharing survives handle inheritance, unlike process-owned byte-range locks.
    do {
        handle = CreateFileW(file.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
                             FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (handle != no_handle) break;
        const auto error = GetLastError();
        require(error == ERROR_SHARING_VIOLATION, "Cannot open session lock");
        if (!wait) return;
        Sleep(20);
    } while (true);
    BY_HANDLE_FILE_INFORMATION info{};
    require(GetFileInformationByHandle(handle, &info) && !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
            info.nNumberOfLinks == 1, "Cannot open session lock");
    OVERLAPPED at{};
    require(LockFileEx(handle, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &at), "Cannot lock session");
    held = true;
}
Lock::Lock(Handle inherited) : handle(inherited), held(inherited && inherited != no_handle) {
    DWORD flags = 0; require(held && GetHandleInformation(handle, &flags), "Session lock was not inherited");
    SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
}
Lock::~Lock() { if (handle != no_handle) CloseHandle(handle); }
bool executable_file(const fs::path& file) {
    const auto attrs = GetFileAttributesW(file.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) return false;
    auto extension = file.extension().native();
    std::transform(extension.begin(), extension.end(), extension.begin(), towlower);
    return extension == L".exe" || extension == L".com";
}
fs::path find_executable(const std::string& name) {
    const auto wanted = win::path(name);
    if (wanted.is_absolute() && executable_file(wanted)) return fs::canonical(wanted);
    const auto value = _wgetenv(L"PATH"); std::wistringstream paths(value ? value : L"");
    const auto extensions = _wgetenv(L"PATHEXT");
    for (std::wstring dir; std::getline(paths, dir, L';');) {
        if (dir.size() >= 2 && dir.front() == L'\"' && dir.back() == L'\"') dir = dir.substr(1, dir.size() - 2);
        if (!fs::path(dir).is_absolute()) continue;
        std::wistringstream ext(extensions ? extensions : L".EXE;.COM");
        if (wanted.has_extension()) { const auto file = fs::path(dir) / wanted; if (executable_file(file)) return fs::canonical(file); }
        else for (std::wstring suffix; std::getline(ext, suffix, L';');) {
            const auto file = fs::path(dir) / (wanted.native() + suffix);
            if (executable_file(file)) return fs::canonical(file);
        }
    }
    throw std::runtime_error(name + " is not installed on PATH");
}
Output run(const Args& args, Handle input, bool merge, std::size_t limit) {
    auto fallback = null(); auto in = input != no_handle ? win::duplicate(input, true) : standard(STD_INPUT_HANDLE, fallback);
    auto error = standard(STD_ERROR_HANDLE, fallback); HANDLE r, w;
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    win::check(CreatePipe(&r, &w, &sa, 0), "Cannot open helper channel"); win::Handle reader(r), writer(w);
    win::check(SetHandleInformation(reader, HANDLE_FLAG_INHERIT, 0), "Private helper channel");
    auto process = spawn(args, in, writer, merge ? writer.value : error.value); writer.reset();
    Output out{-1, {}}; std::array<char, 65536> buffer; DWORD count;
    while (ReadFile(reader, buffer.data(), static_cast<DWORD>(buffer.size()), &count, nullptr) && count) {
        const auto keep = std::min<std::size_t>(count, limit - out.text.size()); out.text.append(buffer.data(), keep);
    }
    win::check(WaitForSingleObject(process.process, INFINITE) == WAIT_OBJECT_0, "Wait for helper");
    DWORD code; win::check(GetExitCodeProcess(process.process, &code), "Read helper status"); out.status = static_cast<int>(code); return out;
}
void detach(const Args& args, Handle keep) {
    auto nil = null(); auto in = win::duplicate(nil, true); win::Handle inherited;
    if (keep != no_handle) inherited = win::duplicate(keep, true);
    spawn(args, in, in, in, DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP, inherited.value);
}
Handle inherited() {
    const auto value = _wgetenv(L"AGENTPROOF_INHERITED");
    return value ? reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(_wcstoui64(value, nullptr, 10))) : no_handle;
}
struct Child::Impl { win::Handle process, job; };
Child::Child(const Args& args) : impl(std::make_unique<Impl>()) {
    impl->job = kill_job(); auto nil = null(); auto io = win::duplicate(nil, true);
    auto process = spawn(args, io, io, io, CREATE_SUSPENDED | CREATE_NO_WINDOW);
    win::check(AssignProcessToJobObject(impl->job, process.process), "Contain helper process tree");
    win::check(ResumeThread(process.thread) != static_cast<DWORD>(-1), "Release helper process");
    impl->process = std::move(process.process);
}
bool Child::exited() { return WaitForSingleObject(impl->process, 0) == WAIT_OBJECT_0; }
Child::~Child() {
    if (impl->job) { TerminateJobObject(impl->job, 125); impl->job.reset(); }
    if (impl->process) WaitForSingleObject(impl->process, INFINITE);
}
void open_terminal(const Args& args) {
    const auto terminal = program().parent_path() / "terminal/WindowsTerminal.exe";
    Args command{win::text(terminal), "--window", "new", "new-tab", "--title", "AgentProof | omp",
                 "--suppressApplicationTitle", "--"};
    // Windows Terminal starts its next command at a semicolon.
    auto literal = [&](const std::string& arg) {
        std::string text;
        for (const char c : arg) { if (c == ';') text += '\\'; text += c; }
        command.push_back(std::move(text));
    };
    literal(win::text(program())); for (const auto& arg : args) literal(arg);
    auto line = win::command(command); STARTUPINFOW si{sizeof si}; PROCESS_INFORMATION pi{};
    win::check(CreateProcessW(terminal.c_str(), line.data(), nullptr, nullptr, FALSE, 0,
                             nullptr, nullptr, &si, &pi), "Cannot start terminal");
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}
struct Console::Impl { DWORD input = 0, output = 0; bool in = false, out = false; };
Console::Console() : impl(std::make_unique<Impl>()) {
    impl->in = GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &impl->input);
    impl->out = GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &impl->output);
    SetConsoleCtrlHandler(ignore, TRUE);
}
Console::~Console() {
    if (impl->in) SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), impl->input);
    if (impl->out) SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), impl->output);
    SetConsoleCtrlHandler(ignore, FALSE);
}
std::optional<double> Console::idle() const { return win::Terminal::idle(); }
}
