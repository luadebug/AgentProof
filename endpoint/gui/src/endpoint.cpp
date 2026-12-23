#include "endpoint.hpp"

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#ifdef _WIN32
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <cerrno>
#include <signal.h>
#include <fcntl.h>
#include <pthread.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
extern char** environ;
#endif

namespace desktop {
namespace {
// The exit status the endpoint reported; a signal or crash is never a success.
struct Exit {
    bool normal;
    int code;
};

// Writes the input on its own thread, so neither side blocks on a full pipe. Joined before invoke returns.
class Feeder {
    std::thread thread;

public:
    template <class Write> Feeder(Write write) : thread(std::move(write)) {}
    Feeder(const Feeder&) = delete;
    Feeder& operator=(const Feeder&) = delete;
    ~Feeder() { thread.join(); }
};

#ifdef _WIN32
[[noreturn]] void fail() { throw std::system_error(static_cast<int>(GetLastError()), std::system_category()); }

struct Handle {
    HANDLE value = nullptr;
    Handle() = default;
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { reset(); }
    void reset() {
        if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
        value = nullptr;
    }
};

} // namespace

std::wstring wide(const std::string& text) {
    if (text.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                                         nullptr, 0);
    if (size <= 0) throw std::invalid_argument("Argument is not UTF-8");
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(), size);
    return result;
}

namespace {
// Quotes one argument the way CommandLineToArgvW and the MSVC runtime split it.
void quote(std::wstring& line, const std::wstring& arg) {
    line += L'"';
    std::size_t slashes = 0;
    for (const wchar_t c : arg) {
        if (c == L'\\') {
            ++slashes;
            continue;
        }
        line.append(c == L'"' ? slashes * 2 + 1 : slashes, L'\\');
        slashes = 0;
        line += c;
    }
    line.append(slashes * 2, L'\\');
    line += L'"';
}

std::filesystem::path program() {
    std::wstring path(MAX_PATH, L'\0');
    for (;;) {
        const DWORD size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (size == 0) fail();
        if (size < path.size()) {
            path.resize(size);
            break;
        }
        path.resize(path.size() * 2);
    }
    return std::filesystem::path(path).parent_path() / L"agentproof-endpoint.exe";
}

std::pair<std::string, Exit> run(const Command& args, const std::string& input) {
    const auto path = program();
    std::wstring line;
    quote(line, path.native());
    for (const auto& arg : args) {
        if (arg.find('\0') != std::string::npos) throw std::invalid_argument("NUL in argument");
        line += L' ';
        quote(line, wide(arg));
    }

    SECURITY_ATTRIBUTES inherit{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    Handle readOut, writeOut, readIn, writeIn, null;
    if (!CreatePipe(&readOut.value, &writeOut.value, &inherit, 0)) fail();
    if (!SetHandleInformation(readOut.value, HANDLE_FLAG_INHERIT, 0)) fail();
    null.value = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &inherit,
                             OPEN_EXISTING, 0, nullptr);
    if (null.value == INVALID_HANDLE_VALUE) fail();
    if (!input.empty()) {
        if (!CreatePipe(&readIn.value, &writeIn.value, &inherit, 0)) fail();
        if (!SetHandleInformation(writeIn.value, HANDLE_FLAG_INHERIT, 0)) fail();
    }

    // The child inherits exactly its three standard handles. Credentials travel only on stdin, and stderr goes
    // nowhere, so parser diagnostics that quote input never leave the endpoint.
    HANDLE handles[] = {input.empty() ? null.value : readIn.value, writeOut.value, null.value};
    const DWORD count = input.empty() ? 2 : 3;
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<std::byte> storage(size);
    auto attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!InitializeProcThreadAttributeList(attributes, 1, 0, &size)) fail();
    struct Attributes {
        LPPROC_THREAD_ATTRIBUTE_LIST list;
        ~Attributes() { DeleteProcThreadAttributeList(list); }
    } guard{attributes};
    if (!UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles,
                                   count * sizeof(HANDLE), nullptr, nullptr))
        fail();

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = handles[0];
    startup.StartupInfo.hStdOutput = writeOut.value;
    startup.StartupInfo.hStdError = null.value;
    startup.lpAttributeList = attributes;
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(path.c_str(), line.data(), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT, nullptr,
                        nullptr, &startup.StartupInfo, &process))
        fail();
    Handle child, thread;
    child.value = process.hProcess;
    thread.value = process.hThread;
    writeOut.reset();
    readIn.reset();

    std::string output;
    {
        std::optional<Feeder> feeder;
        if (!input.empty()) feeder.emplace([&] {
            const char* data = input.data();
            std::size_t left = input.size();
            DWORD written = 0;
            while (left > 0 && WriteFile(writeIn.value, data, static_cast<DWORD>(std::min<std::size_t>(left, 1 << 16)),
                                         &written, nullptr)) {
                data += written;
                left -= written;
            }
            writeIn.reset();
        });
        char buffer[16384];
        DWORD got = 0;
        while (ReadFile(readOut.value, buffer, sizeof(buffer), &got, nullptr) && got > 0) output.append(buffer, got);
    }
    if (WaitForSingleObject(child.value, INFINITE) != WAIT_OBJECT_0) fail();
    DWORD code = 0;
    if (!GetExitCodeProcess(child.value, &code)) fail();
    return {std::move(output), {true, static_cast<int>(code)}};
}
#else
void check(int error) {
    if (error != 0) throw std::system_error(error, std::generic_category());
}

struct Fd {
    int value = -1;
    Fd() = default;
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() { reset(); }
    void reset() {
        if (value >= 0) close(value);
        value = -1;
    }
};

void makePipe(Fd& read, Fd& write) {
    int ends[2];
#ifdef __APPLE__
    if (::pipe(ends) < 0) check(errno);
    read.value = ends[0];
    write.value = ends[1];
    if (fcntl(ends[0], F_SETFD, FD_CLOEXEC) < 0 || fcntl(ends[1], F_SETFD, FD_CLOEXEC) < 0) check(errno);
#else
    if (pipe2(ends, O_CLOEXEC) < 0) check(errno);
    read.value = ends[0];
    write.value = ends[1];
#endif
}

std::filesystem::path program() {
#ifdef __APPLE__
    uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    std::string path(size, '\0');
    if (_NSGetExecutablePath(path.data(), &size) != 0) throw std::runtime_error("Cannot locate the desktop");
    path.resize(path.find('\0'));
    return std::filesystem::canonical(path).parent_path() / "agentproof-endpoint";
#else
    return std::filesystem::read_symlink("/proc/self/exe").parent_path() / "agentproof-endpoint";
#endif
}

struct Actions {
    posix_spawn_file_actions_t value;
    posix_spawnattr_t attributes;
    Actions() {
        check(posix_spawn_file_actions_init(&value));
        check(posix_spawnattr_init(&attributes));
    }
    ~Actions() {
        posix_spawnattr_destroy(&attributes);
        posix_spawn_file_actions_destroy(&value);
    }
};

std::pair<std::string, Exit> run(const Command& args, const std::string& input) {
    const auto path = program();
    std::vector<char*> argv;
    argv.reserve(args.size() + 2);
    argv.push_back(const_cast<char*>(path.c_str()));
    for (const auto& arg : args) {
        if (arg.find('\0') != std::string::npos) throw std::invalid_argument("NUL in argument");
        argv.push_back(const_cast<char*>(arg.c_str()));
    }
    argv.push_back(nullptr);

    Fd readOut, writeOut, readIn, writeIn;
    makePipe(readOut, writeOut);
    Actions actions;
    check(posix_spawn_file_actions_adddup2(&actions.value, writeOut.value, STDOUT_FILENO));
    if (input.empty()) {
        check(posix_spawn_file_actions_addopen(&actions.value, STDIN_FILENO, "/dev/null", O_RDONLY, 0));
    } else {
        // Credentials travel only on stdin. Never forward parser diagnostics containing input.
        makePipe(readIn, writeIn);
        check(posix_spawn_file_actions_adddup2(&actions.value, readIn.value, STDIN_FILENO));
        check(posix_spawn_file_actions_addopen(&actions.value, STDERR_FILENO, "/dev/null", O_WRONLY, 0));
    }
#ifdef __APPLE__
    check(posix_spawnattr_setflags(&actions.attributes, POSIX_SPAWN_CLOEXEC_DEFAULT));
    if (input.empty() && fcntl(STDERR_FILENO, F_GETFD) >= 0)
        check(posix_spawn_file_actions_addinherit_np(&actions.value, STDERR_FILENO));
#else
    check(posix_spawn_file_actions_addclosefrom_np(&actions.value, 3));
#endif
    pid_t child;
    check(posix_spawn(&child, path.c_str(), &actions.value, &actions.attributes, argv.data(), environ));
    writeOut.reset();
    readIn.reset();

    std::string output;
    {
        std::optional<Feeder> feeder;
        if (!input.empty()) feeder.emplace([&] {
            // An endpoint that exits before reading its input must not kill the desktop with SIGPIPE: the write fails
            // with EPIPE instead.
#ifdef __APPLE__
            // macOS sends the signal to the process, not to the writing thread.
            fcntl(writeIn.value, F_SETNOSIGPIPE, 1);
#else
            sigset_t pipeSignal;
            sigemptyset(&pipeSignal);
            sigaddset(&pipeSignal, SIGPIPE);
            pthread_sigmask(SIG_BLOCK, &pipeSignal, nullptr);
#endif
            const char* data = input.data();
            std::size_t left = input.size();
            while (left > 0) {
                const auto written = write(writeIn.value, data, left);
                if (written < 0 && errno == EINTR) continue;
                if (written <= 0) break;
                data += written;
                left -= static_cast<std::size_t>(written);
            }
            writeIn.reset();
        });
        char buffer[16384];
        for (;;) {
            const auto got = read(readOut.value, buffer, sizeof(buffer));
            if (got < 0 && errno == EINTR) continue;
            if (got <= 0) break;
            output.append(buffer, static_cast<std::size_t>(got));
        }
    }
    int status;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) check(errno);
    }
    return {std::move(output), {WIFEXITED(status), WIFEXITED(status) ? WEXITSTATUS(status) : -1}};
}
#endif
} // namespace

bool absolutePath(const std::string& path) {
    if (path.find('\0') != std::string::npos) return false;
#ifdef _WIN32
    return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(path.data()), path.size()))
        .is_absolute();
#else
    return path.starts_with('/');
#endif
}

Command configDemoCommand(std::string project) {
#ifdef _WIN32
    std::wstring directory(MAX_PATH, L'\0');
    const UINT size = GetSystemDirectoryW(directory.data(), static_cast<UINT>(directory.size()));
    if (size == 0) fail();
    if (size >= directory.size()) {
        directory.resize(size);
        const UINT actual = GetSystemDirectoryW(directory.data(), static_cast<UINT>(directory.size()));
        if (actual == 0 || actual >= directory.size()) fail();
        directory.resize(actual);
    } else {
        directory.resize(size);
    }
    const auto path = (std::filesystem::path(directory) / L"cmd.exe").u8string();
    return {"start", std::move(project), std::string(path.begin(), path.end()), "/d", "/c", "exit", "0"};
#else
    return {"start", std::move(project), "/usr/bin/true"};
#endif
}

Json invoke(Command args, std::string input) {
    const auto [output, exit] = run(args, input);
    auto reply = Json::parse(output, nullptr, false);
    if (reply.is_discarded()) throw std::runtime_error("Invalid JSON: agentproof-endpoint");
    if (reply.contains("error")) throw Refusal(reply.at("error").get<std::string>(), reply.value("fix", ""));
    if (!exit.normal || (exit.code != 0 && !reply.contains("state") && !(exit.code == 3 && reply.value("blocked", false))))
        throw std::runtime_error("agentproof-endpoint: exit failure");
    return reply;
}
} // namespace desktop
