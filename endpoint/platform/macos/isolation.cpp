// Seatbelt filesystem/network confinement, FUSE-T workspaces and sampled process-tree limits.
#include "isolation.hpp"
#include "platform.hpp"
#include "tree.hpp"
#include "workspace.hpp"
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>

namespace isolation {
namespace fs = std::filesystem;
using json = nlohmann::json;
using platform::Args;
const char* const setup_failed = "Sandbox, resource limit or Landlock setup failed before execution";
namespace {
void check(bool ok, const char* what) { if (!ok) throw std::system_error(errno, std::generic_category(), what); }
fs::path bin() { return platform::program().parent_path(); }
std::string literal(const fs::path& name) {
    std::string result = "\"";
    for (char c : name.string()) {
        if (c == '\\' || c == '"') result += '\\';
        if (c == '\n') result += "\\n";
        else if (c == '\r') result += "\\r";
        else result += c;
    }
    return result + "\"";
}
std::string terminal() {
    const char* term = getenv("TERM");
    const std::string value = term ? term : "";
    return !value.empty() && value.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == std::string::npos
        ? value : "xterm-256color";
}
struct Listener {
    int fd = -1;
    unsigned port = 0;
    explicit Listener(bool needed) {
        if (!needed) return;
        fd = socket(AF_INET, SOCK_STREAM, 0);
        check(fd >= 0, "Private inference listener");
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t size = sizeof address;
        if (bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof address) || listen(fd, 16) ||
            getsockname(fd, reinterpret_cast<sockaddr*>(&address), &size)) {
            close(fd); fd = -1; check(false, "Private inference listener");
        }
        port = ntohs(address.sin_port);
        fcntl(fd, F_SETFD, FD_CLOEXEC);
    }
    ~Listener() { if (fd >= 0) close(fd); }
};

std::string profile(const fs::path& dir, const fs::path& work, const fs::path& home,
                    const fs::path& original, const Args& reads, const tools::Mounts& kit, unsigned port) {
    // No global host-home, /tmp or /dev grant. Programs must use the private HOME/TMPDIR.
    std::string text = "(version 1)\n(deny default)\n"
        "(allow process-fork process-exec)\n(allow signal (target same-sandbox))\n(allow sysctl-read)\n"
        "(deny file-write-create (vnode-type SYMLINK))\n"
        "(allow file-read* (subpath \"/usr\") (subpath \"/bin\") (subpath \"/sbin\") (subpath \"/System\")"
        " (subpath \"/Library/Developer\") (subpath \"/Library/Frameworks/Python.framework\")"
        " (subpath \"/private/var/db/timezone\") (subpath \"/private/var/select\")"
        " (literal \"/private/etc/localtime\") (literal \"/private/etc/passwd\")"
        " (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\")"
        " (literal \"/dev/dtracehelper\") (subpath \"/dev/fd\"))\n"
        "(allow file-write-data (literal \"/dev/null\") (literal \"/dev/dtracehelper\"))\n"
        "(allow mach-lookup (global-name \"com.apple.system.logger\"))\n"
        "(allow ipc-posix-shm-read-data (ipc-posix-name \"apple.shm.notification_center\"))\n";
    for (const auto& path : {work, home, dir / "tmp"}) {
        text += "(allow file-read* file-write* (subpath " + literal(path) + "))\n";
        for (auto parent = path.parent_path(); !parent.empty(); parent = parent.parent_path()) {
            text += "(allow file-read-metadata (literal " + literal(parent) + "))\n";
            if (parent == parent.root_path()) break;
        }
    }
    for (const auto& read : reads) text += "(allow file-read* (literal " + literal(read) + "))\n";
    if (!original.empty()) text += "(allow file-read* (subpath " + literal(original) + "))\n";
    for (const auto& tool : kit.mounts) text += "(allow file-read* (subpath " + literal(tool) + "))\n";
    // Set-ID executables cannot be used to change identity or consume a host sudo credential.
    for (const auto& directory : {"/usr/bin", "/usr/sbin", "/bin", "/sbin"}) {
        for (const auto& entry : fs::directory_iterator(directory)) {
            struct stat info{};
            if (stat(entry.path().c_str(), &info) == 0 && (info.st_mode & (S_ISUID | S_ISGID)))
                text += "(deny process-exec (literal " + literal(entry.path()) + "))\n";
        }
    }
    // TIOCSTI must never enqueue commands in the employee's terminal. Other terminal ioctls
    // (window size, termios) are needed by the agent TUI.
    for (int fd = 0; fd < 3; ++fd) {
        const char* tty = ttyname(fd);
        if (!tty) continue;
        text += "(allow file-read* file-write-data (literal " + literal(tty) + "))\n";
        text += "(allow file-ioctl (require-all (literal " + literal(tty) + ") (require-not (ioctl-command #x80017472))))\n";
    }
    text += "(allow file-read* file-write-data (literal \"/dev/tty\"))\n"
            "(allow file-ioctl (require-all (literal \"/dev/tty\") (require-not (ioctl-command #x80017472))))\n";
    if (port) {
        const auto endpoint = "\"localhost:" + std::to_string(port) + "\"";
        text += "(allow network-inbound network-bind (local ip " + endpoint + "))\n";
        text += "(allow network-outbound (remote ip " + endpoint + "))\n";
        text += "(allow network-outbound (remote unix-socket (path-literal " + literal(dir / "api") + ")))\n";
        text += "(allow file-read-metadata (literal " + literal(dir / "api") + "))\n";
    }
    return text;
}
Args environment(const fs::path& home, const fs::path& tmp, const tools::Mounts& kit, bool resumed) {
    Args result{"PATH=" + kit.search_path(), "HOME=" + home.string(), "TMPDIR=" + tmp.string(), "USER=agent", "LANG=en_US.UTF-8",
                "TERM=" + terminal(), "COLORTERM=truecolor", "GIT_ALLOW_PROTOCOL=", "GIT_TERMINAL_PROMPT=0",
                "GIT_OPTIONAL_LOCKS=0", "GIT_CONFIG_NOSYSTEM=1"};
    if (resumed) result.emplace_back("AGENTPROOF_RESUME=1");
    return result;
}
struct Process {
    pid_t pid = -1;
    int channel = -1;
    bool started = false;
    int status = 0;
    Process(const fs::path& dir, const fs::path& work, const fs::path& home, const fs::path& original,
            const Args& command, const Args& reads, const json& rules, const tools::Mounts& kit,
            bool agent, bool resumed, const Listener& listener) {
        fs::create_directory(dir / "tmp");
        const auto policy = dir / "sandbox.sb";
        platform::save_file(policy, profile(dir, work, home, original, reads, kit, listener.port));
        Args args{(bin() / "agentproof-guard").string(), agent ? "--agent" : "--job", policy.string(), work.string(),
                  std::to_string(rules.at("memory_mib").get<std::uint64_t>()), std::to_string(rules.at("tasks").get<std::uint64_t>()),
                  std::to_string(rules.at("cpu_percent").get<std::uint64_t>()), listener.fd >= 0 ? "4" : "-1", original.string(), "--"};
        args.insert(args.end(), command.begin(), command.end());
        auto env = environment(home, dir / "tmp", kit, resumed);
        std::vector<char*> argv, environ;
        for (auto& arg : args) argv.push_back(arg.data());
        for (auto& entry : env) environ.push_back(entry.data());
        argv.push_back(nullptr); environ.push_back(nullptr);
        int pair[2]; check(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "Guard handshake");
        fcntl(pair[0], F_SETFD, FD_CLOEXEC); fcntl(pair[1], F_SETFD, FD_CLOEXEC);
        // File actions must use source descriptors above the fixed handshake and listener slots.
        const int source = fcntl(pair[1], F_DUPFD_CLOEXEC, 10);
        const int socket_source = listener.fd < 0 ? -1 : fcntl(listener.fd, F_DUPFD_CLOEXEC, 10);
        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        for (int fd = 0; fd < 3; ++fd) posix_spawn_file_actions_addinherit_np(&actions, fd);
        posix_spawn_file_actions_adddup2(&actions, source, 3);
        if (socket_source >= 0) posix_spawn_file_actions_adddup2(&actions, socket_source, 4);
        posix_spawnattr_t attributes;
        posix_spawnattr_init(&attributes);
        posix_spawnattr_setflags(&attributes, POSIX_SPAWN_CLOEXEC_DEFAULT);
        const int error = posix_spawn(&pid, argv[0], &actions, &attributes, argv.data(), environ.data());
        posix_spawn_file_actions_destroy(&actions); posix_spawnattr_destroy(&attributes);
        close(pair[1]); close(source); if (socket_source >= 0) close(socket_source);
        if (error) { close(pair[0]); errno = error; check(false, "Sandbox launcher"); }
        channel = pair[0];
    }
    bool release() {
        if (started) return true;
        pollfd in{channel, POLLIN, 0};
        if (poll(&in, 1, 0) <= 0 || !(in.revents & POLLIN)) return false;
        char marker;
        if (read(channel, &marker, 1) != 1 || marker != 'R') throw std::runtime_error("Guard handshake failed");
        check(write(channel, "G", 1) == 1, "Guard handshake");
        started = true;
        return true;
    }
    bool exited() {
        if (pid > 0 && waitpid(pid, &status, WNOHANG) == pid) pid = -1;
        if (pid > 0) return false;
        if (started && WIFEXITED(status) && WEXITSTATUS(status) == 125)
            throw std::runtime_error("macOS process tracker or resource limit stopped the session");
        return true;
    }
    ~Process() {
        // Closing the owner socket wakes the guard even if the controller is killed outright.
        if (channel >= 0) close(channel);
        if (pid > 0) while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
    }
};
}

void preflight(const json& rules) {
    if (rules.at("backend") == "vm")
        throw Unavailable("Disposable VM unavailable: this tier is supported only on Linux", "");
    if (!platform::executable_file(bin() / "agentproof-guard"))
        throw Unavailable("Sandbox unavailable: the macOS guard is not installed", "");
    const auto result = platform::run({(bin() / "agentproof-guard").string(), "--check"}, platform::no_handle, true, 4096);
    if (result.status)
        throw Unavailable("Sandbox unavailable: macOS Seatbelt or kernel descendant tracking is unavailable", "");
    if (!platform::executable_file(platform::python()))
        throw Unavailable("Sandbox unavailable: Python 3.12 or later is required at /usr/local/bin/python3", "");
    if (!fs::exists("/usr/local/lib/libfuse3.dylib"))
        throw Unavailable("Sandbox unavailable: FUSE-T is not installed", "");
}
bool reserved(const fs::path& path) {
    for (const auto& base : {"/System", "/Library", "/usr", "/bin", "/sbin", "/dev", "/private", "/etc", "/var", "/tmp"}) {
        const auto rel = path.lexically_relative(base);
        if (!rel.empty() && *rel.begin() != "..") return true;
    }
    return path == "/" || path == "/Users";
}
std::string system_path() { return "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"; }
void private_mounts() {}
struct Agent::Impl {
    std::unique_ptr<Process> process;
};
Agent::Agent(const Launch& launch) : impl(std::make_unique<Impl>()) {
    const auto& dir = launch.dir;
    Listener listener(!launch.doc.at("profile").get<std::string>().empty());
    const auto executable = launch.doc.at("executable").get<std::string>();
    Args command{platform::python().string(), "-I", (bin() / "launch.py").string(), dir.string(), executable};
    if (listener.fd >= 0) command.emplace_back("4");
    const Args reads{(bin() / "launch.py").string(), (bin() / "bridge.py").string(), (bin() / "system.md").string(),
                     (dir / "launch.json").string(), executable};
    impl->process = std::make_unique<Process>(dir, dir / "mnt", dir / "home-mnt", fs::path{}, command, reads,
                                              launch.rules, launch.kit, true, launch.resumed, listener);
}
bool Agent::started() { return impl->process->release(); }
bool Agent::exited() { return impl->process->exited(); }
Agent::~Agent() = default;
json run(const Job& job, const std::function<void()>& ready) {
    const auto kit = tools::resolve(job.rules, job.original, job.directory.parent_path());
    const auto work = job.directory / "memory/work", mount = job.directory / "mnt", staged = job.directory / "staged";
    fs::create_directories(work); fs::create_directory(mount); fs::create_directory(staged);
    fs::create_directory(job.directory / "job-home");
    tree::snapshot(job.directory / "lower", work);
    auto quota = std::make_shared<workspace::Quota>(job.rules.at("workspace_mib").get<std::uint64_t>() << 20);
    {
        workspace::Filesystem filtered(work, mount, job.rules, quota);
        Args command = job.command;
        if (!job.demo.empty()) command = {"--demo", job.demo, job.folder};
        Args reads;
        if (job.demo.empty()) reads.push_back(command.front());
        Listener listener(false);
        Process process(job.directory, mount, job.directory / "job-home", job.demo.empty() ? fs::path{} : job.original,
                        command, reads, job.rules, kit, false, false, listener);
        bool started = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(job.rules.at("runtime_seconds").get<std::uint64_t>());
        while (true) {
            if (fs::exists(job.directory / "cancel")) throw std::runtime_error("Session stopped");
            if (std::chrono::steady_clock::now() >= deadline) throw std::runtime_error("Session time limit");
            if (!started && process.release()) { started = true; ready(); }
            if (process.exited()) break;
            poll(nullptr, 0, 20);
        }
        if (!started) throw std::runtime_error(setup_failed);
        if (!WIFEXITED(process.status)) throw std::runtime_error("Protected process terminated by signal");
        if (WEXITSTATUS(process.status)) throw std::runtime_error("Protected process exited with status " + std::to_string(WEXITSTATUS(process.status)));
    }
    tree::snapshot(work, staged);
    return tree::snapshot(staged, {});
}
}
