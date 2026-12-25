// Process, identity and file services shared by Linux and macOS.
#include "platform.hpp"

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <pwd.h>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#endif

extern char** environ;

namespace platform {
namespace {
void require(bool ok, const std::string& message) {
    if (!ok) throw std::runtime_error(message);
}

// A pipe whose ends no other child inherits.
void cloexec_pipe(int fds[2]) {
#ifdef __linux__
    require(pipe2(fds, O_CLOEXEC) == 0, "Cannot open helper channel");
#else
    require(pipe(fds) == 0, "Cannot open helper channel");
    fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    fcntl(fds[1], F_SETFD, FD_CLOEXEC);
#endif
}

// Async-signal-safe: closes every descriptor from FIRST on, in a forked child.
bool close_from(int first) {
#ifdef __linux__
    return close_range(static_cast<unsigned>(first), ~0U, 0) == 0;
#else
    for (int fd = first, end = static_cast<int>(sysconf(_SC_OPEN_MAX)); fd < end; ++fd) close(fd);
    return true;
#endif
}

// Everything an exec needs, prepared before fork so that the child only makes async-signal-safe calls.
struct Exec {
    std::vector<std::string> strings;
    std::vector<char*> argv, env;
    explicit Exec(const Args& args, bool scrub) : strings(args) {
        for (auto& arg : strings) argv.push_back(arg.data());
        argv.push_back(nullptr);
        for (char** e = environ; *e; ++e) {
            const std::string_view entry(*e);
            if (scrub && (entry.starts_with("LD_LIBRARY_PATH=") || entry.starts_with("DYLD_LIBRARY_PATH="))) continue;
            env.push_back(*e);
        }
        env.push_back(nullptr);
    }
    [[noreturn]] void operator()() {
#ifdef __APPLE__
        // The endpoint ignores the disconnected FUSE-T transport, not the programs it launches.
        signal(SIGPIPE, SIG_DFL);
#endif
        execve(argv.front(), argv.data(), env.data());
        _exit(126);
    }
};

int exit_status(int status) { return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status); }

void reap(pid_t pid) {
    kill(pid, SIGKILL);
    while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
}

void ignore(int) {}
} // namespace

Args arguments(int argc, char** argv) { return Args(argv, argv + argc); }

nlohmann::json account() { return getuid(); }

bool same_name(std::string_view a, std::string_view b) {
#ifdef __APPLE__
    if (a == b) return true;
    const auto ascii = [](unsigned char c) { return c < 128; };
    if (std::all_of(a.begin(), a.end(), ascii) && std::all_of(b.begin(), b.end(), ascii)) {
        const auto lower = [](unsigned char c) { return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c; };
        return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(),
            [&](unsigned char x, unsigned char y) { return lower(x) == lower(y); });
    }
    // CoreFoundation handles Unicode case folding and canonical equivalence. This deliberately
    // protects names on case-sensitive volumes too; it does not query a volume's collation rules.
    const auto left = CFStringCreateWithBytes(kCFAllocatorDefault, reinterpret_cast<const UInt8*>(a.data()),
                                              static_cast<CFIndex>(a.size()), kCFStringEncodingUTF8, false);
    const auto right = CFStringCreateWithBytes(kCFAllocatorDefault, reinterpret_cast<const UInt8*>(b.data()),
                                               static_cast<CFIndex>(b.size()), kCFStringEncodingUTF8, false);
    if (!left || !right) {
        if (left) CFRelease(left);
        if (right) CFRelease(right);
        throw std::runtime_error("Cannot compare UTF-8 path names");
    }
    const bool equal = CFStringCompare(left, right, kCFCompareCaseInsensitive | kCFCompareNonliteral) == kCFCompareEqualTo;
    CFRelease(left);
    CFRelease(right);
    return equal;
#else
    return a == b;
#endif
}

std::string host() {
    char name[256]{};
    gethostname(name, sizeof name - 1);
    return name;
}

bool privileged() { return getuid() == 0 || getuid() != geteuid(); }

fs::path home() {
    const char* value = getenv("HOME");
    fs::path path = value && *value ? value : "";
    if (!path.is_absolute()) {
        const auto* entry = getpwuid(getuid());
        require(entry && fs::path(entry->pw_dir).is_absolute(), "No home directory");
        path = entry->pw_dir;
    }
    return path;
}

fs::path state_root() {
    const char* base = getenv("XDG_STATE_HOME");
    const char* home = getenv("HOME");
    require((base && *base) || home, "No user state directory");
    fs::path root = base && *base ? fs::path(base) : fs::path(home) / ".local/state";
    require(root.is_absolute(), "State directory must be absolute");
    root /= "agentproof";
    fs::create_directories(root.parent_path());
    create_private(root);
    require(private_directory(root), "State directory must be private and owned by the current user");
    return fs::canonical(root);
}

void create_private(const fs::path& dir) {
    require(mkdir(dir.c_str(), 0700) == 0 || errno == EEXIST, "Cannot create " + dir.string());
}

bool private_directory(const fs::path& dir) {
    struct stat st{};
    return lstat(dir.c_str(), &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == getuid() && !(st.st_mode & 0077);
}

bool replaceable(const fs::path& dir) {
    for (auto at = dir;; at = at.parent_path()) {
        struct stat st{};
        if (stat(at.c_str(), &st) != 0 || ((st.st_mode & S_IWOTH) && !(st.st_mode & S_ISVTX))) return true;
        if (at == at.root_path()) return false;
    }
}

void random_bytes(void* data, std::size_t size) {
#ifdef __APPLE__
    arc4random_buf(data, size);
#else
    auto* bytes = static_cast<unsigned char*>(data);
    for (std::size_t done = 0; done < size;) {
        const auto chunk = std::min<std::size_t>(size - done, 256);
        require(getentropy(bytes + done, chunk) == 0, "Random source unavailable");
        done += chunk;
    }
#endif
}

void prepare() {
    umask(0077);
    for (int fd = 0; fd < 3; ++fd)
        if (fcntl(fd, F_GETFD) < 0) require(open("/dev/null", O_RDWR) == fd, "Cannot open the null device");
}

void save_file(const fs::path& file, const std::string& bytes) {
    const auto temp = file.string() + ".new";
    const int fd = open(temp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    require(fd >= 0, "Cannot create session record");
    bool ok = write(fd, bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size()) && fsync(fd) == 0;
    require(close(fd) == 0 && ok, "Cannot persist session record");
    fs::rename(temp, file);
    int parent = open(file.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    require(parent >= 0, "Cannot open state directory");
    ok = fsync(parent) == 0;
    close(parent);
    require(ok, "Cannot persist session record");
}

Lock::Lock(const fs::path& file, bool wait) {
    handle = open(file.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    require(handle >= 0, "Cannot open session lock");
    held = flock(handle, LOCK_EX | (wait ? 0 : LOCK_NB)) == 0;
    require(held || (!wait && errno == EWOULDBLOCK), "Cannot lock session");
}

Lock::Lock(Handle inherited) : handle(inherited), held(true) {
    // The lock belongs to the open file, which the starting process shared with this one.
    require(handle >= 0 && flock(handle, LOCK_EX | LOCK_NB) == 0, "Session lock was not inherited");
    fcntl(handle, F_SETFD, FD_CLOEXEC);
}

Lock::~Lock() { close(handle); }

std::string shipped(const char* name, const char* built) {
    const auto path = program().parent_path() / name;
    return fs::exists(path) ? path.string() : built;
}

fs::path find_executable(const std::string& name) {
    std::istringstream path(getenv("PATH") ? getenv("PATH") : "");
    for (std::string dir; std::getline(path, dir, path_list_separator);) {
        const auto file = fs::path(dir) / name;
        if (file.is_absolute() && executable_file(file)) return fs::canonical(file);
    }
    throw std::runtime_error(name + " is not installed on PATH");
}

bool executable_file(const fs::path& file) { return access(file.c_str(), X_OK) == 0 && fs::is_regular_file(file); }

Output run(const Args& argv, Handle input, bool merge, std::size_t limit) {
    Exec exec(argv, true);
    int pipefd[2];
    cloexec_pipe(pipefd);
    const pid_t pid = fork();
    if (pid == 0) {
        if ((input >= 0 && dup2(input, STDIN_FILENO) < 0) || dup2(pipefd[1], STDOUT_FILENO) < 0 ||
            (merge && dup2(pipefd[1], STDERR_FILENO) < 0) || !close_from(3)) _exit(125);
        exec();
    }
    close(pipefd[1]);
    Output out{-1, {}};
    char buffer[4096];
    while (pid > 0 && out.text.size() < limit) {
        const auto n = read(pipefd[0], buffer, sizeof buffer);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        out.text.append(buffer, static_cast<std::size_t>(n));
    }
    close(pipefd[0]);
    require(pid > 0, "Cannot start helper");
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    out.status = exit_status(status);
    return out;
}

void detach(const Args& argv, Handle keep) {
    Exec exec(argv, false);
    const pid_t pid = fork();
    require(pid >= 0, "Cannot start session worker");
    if (pid > 0) return;
    if (setsid() == -1) _exit(1);
    const int null = open("/dev/null", O_RDWR);
    if (null < 0) _exit(1);
    for (int fd = 0; fd < 3; ++fd)
        if (dup2(null, fd) < 0) _exit(1);
    if (keep != no_handle && (keep != 3 ? dup2(keep, 3) < 0 : fcntl(3, F_SETFD, 0) < 0)) _exit(1);
    if (!close_from(keep != no_handle ? 4 : 3)) _exit(1);
    exec();
}

Handle inherited() { return 3; }

struct Child::Impl {
    pid_t pid = -1;
};

Child::Child(const Args& argv) : impl(std::make_unique<Impl>()) {
    Exec exec(argv, true);
    [[maybe_unused]] const auto parent = getpid();
    impl->pid = fork();
    if (impl->pid == 0) {
#ifdef __linux__
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent) _exit(125);
#endif
        const int null = open("/dev/null", O_RDWR);
        if (null < 0 || dup2(null, 0) < 0 || dup2(null, 1) < 0 || !close_from(3)) _exit(125);
        exec();
    }
    require(impl->pid > 0, "Cannot start helper process");
}

bool Child::exited() {
    if (impl->pid > 0 && waitpid(impl->pid, nullptr, WNOHANG) == impl->pid) impl->pid = -1;
    return impl->pid <= 0;
}

Child::~Child() {
    if (impl->pid > 0) reap(impl->pid);
}

struct Console::Impl {
    termios saved{};
    bool restore = false;
};

Console::Console() : impl(std::make_unique<Impl>()) {
    // Ctrl+C and Ctrl+Z belong to the agent's TUI, never to the controller.
    for (int s : {SIGINT, SIGQUIT, SIGTSTP}) signal(s, ignore);
    // A killed sandbox must not leave the employee's terminal in raw mode.
    impl->restore = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &impl->saved) == 0;
}

Console::~Console() {
    if (impl->restore) tcsetattr(STDIN_FILENO, TCSANOW, &impl->saved);
}

// Reads and writes stamp the tty.
std::optional<double> Console::idle() const {
    struct stat st{};
    if (!isatty(STDIN_FILENO) || fstat(STDIN_FILENO, &st)) return std::nullopt;
    return std::difftime(std::time(nullptr), std::max(st.st_atime, st.st_mtime));
}
} // namespace platform
