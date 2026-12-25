// macOS isolation: every protected session runs in a disposable Alpine Linux guest under Apple's
// Virtualization.framework (vm/run.py + agentproof-vz). The private workspace stays a FUSE-T mount
// on the host, shared into the guest over virtiofs, so interception and review match Linux.
#include "isolation.hpp"
#include "platform.hpp"
#include "../posix/darwin.hpp"
#include "tree.hpp"
#include "workspace.hpp"
#include <algorithm>
#include <cerrno>
#include <fstream>
#include <chrono>
#include <csignal>
#include <fcntl.h>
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
std::chrono::seconds setup_timeout() { return std::chrono::seconds(180); }
namespace {
void check(bool ok, const char* what) { if (!ok) throw std::system_error(errno, std::generic_category(), what); }
fs::path bin() { return platform::program().parent_path(); }
std::string terminal() {
    const char* term = getenv("TERM");
    const std::string value = term ? term : "";
    return !value.empty() && value.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == std::string::npos
        ? value : "xterm-256color";
}
std::string trim(std::string text) {
    const auto end = text.find_last_not_of(" \t\r\n");
    text.erase(end == std::string::npos ? 0 : end + 1);
    return text.substr(std::min(text.size(), text.find_first_not_of(" \t\r\n")));
}

// The disposable virtual machine: private copy, private home and tools over virtiofs, no network.
Args machine(const Launch& launch) {
    const auto& rules = launch.rules;
    auto number = [&](const char* key) { return std::to_string(rules.at(key).get<std::uint64_t>()); };
    return {platform::python().string(), "-I", (bin() / "vm/run.py").string(), launch.dir.string(),
            launch.doc.at("executable").get<std::string>(), launch.resumed ? "1" : "0", number("tasks"),
            number("memory_mib"), number("cpu_percent"), number("workspace_mib"), "", "", terminal(),
            launch.kit.describe().dump()};
}
Args job_machine(const Job& job, const tools::Mounts& kit) {
    const auto& rules = job.rules;
    auto number = [&](const char* key) { return std::to_string(rules.at(key).get<std::uint64_t>()); };
    Args args{platform::python().string(), "-I", (bin() / "vm/run.py").string(), "--job", job.directory.string(),
              job.demo.empty() ? "" : job.original.string(), number("tasks"), number("memory_mib"),
              number("cpu_percent"), number("workspace_mib"), terminal(), kit.describe().dump(), "--"};
    if (!job.demo.empty()) {
        args.insert(args.end(), {"--demo", job.demo, job.folder});
    } else {
        args.insert(args.end(), job.command.begin(), job.command.end());
    }
    return args;
}
Args base_env() { return {"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/tmp", "LANG=en_US.UTF-8"}; }

void pointers(Args& args, Args& env, std::vector<char*>& argv, std::vector<char*>& environ) {
    for (auto& arg : args) argv.push_back(arg.data());
    for (auto& entry : env) environ.push_back(entry.data());
    argv.push_back(nullptr);
    environ.push_back(nullptr);
}

// Starts ARGV the way posix_spawn needs: CLOEXEC default, only the listed descriptors survive.
void spawn_process(pid_t& pid, Args args, const Args& env, const std::function<void(posix_spawn_file_actions_t&)>& files) {
    Args environ = env;
    std::vector<char*> argv, envp;
    pointers(args, environ, argv, envp);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    files(actions);
    posix_spawnattr_t attributes;
    posix_spawnattr_init(&attributes);
    posix_spawnattr_setflags(&attributes, POSIX_SPAWN_CLOEXEC_DEFAULT);
    const int error = posix_spawn(&pid, argv[0], &actions, &attributes, argv.data(), envp.data());
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attributes);
    if (error) { errno = error; check(false, "Sandbox launcher"); }
}
}

fs::path omp() {
    const auto file = bin() / (apple_silicon() ? "vm/arm64/omp" : "vm/omp");
    if (!platform::executable_file(file))
        throw Unavailable("Disposable VM unavailable: omp for the guest is missing",
                          "Rebuild AgentProof: xmake build agentproof-vm-image");
    return file;
}

void preflight(const json& rules) {
    (void)rules;
    // Every protected session on macOS is the Virtualization.framework guest; there is no fallback
    // to a weaker host confinement.
    if (!fs::exists(bin() / "vm/run.py"))
        throw Unavailable("Disposable VM unavailable: the macOS guest runner is not installed",
                          "Rebuild AgentProof: xmake build agentproof");
    const auto result = platform::run(
        {platform::python().string(), "-I", (bin() / "vm/run.py").string(), "--check"},
        platform::no_handle, true, 65536);
    if (result.status) {
        const auto answer = json::parse(result.text, nullptr, false);
        if (result.status == 125 && answer.is_object() && answer.contains("message"))
            throw Unavailable("Disposable VM unavailable: " + answer.at("message").get<std::string>(),
                              answer.value("fix", std::string()));
        throw Unavailable("Disposable VM unavailable: the host check failed (" + trim(result.text) + ")", "");
    }
    if (!fs::exists("/usr/local/lib/libfuse3.dylib"))
        throw Unavailable("Sandbox unavailable: FUSE-T is not installed", "");
}

std::vector<std::string> viewer(const nlohmann::json&, const fs::path&) {
    throw Unavailable("Opening files in a program is available on Linux only", "");
}

bool reserved(const fs::path& path) {
    auto inside = [&](const char* base) {
        const auto rel = path.lexically_relative(base);
        return !rel.empty() && *rel.begin() != "..";
    };
    // Host system trees, the guest's own paths and shared scratch roots; user temp dirs below
    // /private/tmp or /private/var/folders remain lendable, as on Linux.
    for (const char* base : {"/System", "/Library", "/usr", "/bin", "/sbin", "/dev", "/etc", "/var/root",
                             "/var/db", "/var/log", "/Volumes", "/private/etc", "/private/var/root",
                             "/private/var/db", "/private/var/log", "/work", "/home/agent", "/original",
                             "/guard", "/agent", "/launch.py", "/bridge.py", "/system.md", "/launch.json",
                             "/init", "/modules", "/share", "/sockets", "/vm"}) {
        if (inside(base)) return true;
    }
    for (const char* exact : {"/", "/Users", "/private", "/private/tmp", "/private/var", "/private/var/folders",
                              "/tmp", "/var"}) {
        if (path == exact) return true;
    }
    return false;
}
std::string system_path() { return "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"; }
void private_mounts() {}

struct Agent::Impl {
    pid_t pid = -1;
    int channel = -1;
    bool started = false;
};

Agent::Agent(const Launch& launch) : impl(std::make_unique<Impl>()) {
    {
        std::ofstream out(launch.dir / "passwd");
        out.exceptions(std::ios::failbit | std::ios::badbit);
        out << "agent:x:" << getuid() << ':' << getgid() << ":agent:/home/agent:/bin/bash\n";
    }
    int pair[2];
    check(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "Guard handshake");
    fcntl(pair[0], F_SETFD, FD_CLOEXEC);
    fcntl(pair[1], F_SETFD, FD_CLOEXEC);
    const int source = fcntl(pair[1], F_DUPFD_CLOEXEC, 10);
    try {
        // The terminal stays on 0-2; descriptor 3 carries only the guard handshake.
        spawn_process(impl->pid, machine(launch), base_env(), [&](posix_spawn_file_actions_t& actions) {
            for (int fd = 0; fd < 3; ++fd) posix_spawn_file_actions_addinherit_np(&actions, fd);
            posix_spawn_file_actions_adddup2(&actions, source, 3);
        });
    } catch (...) {
        close(pair[0]); close(pair[1]); close(source);
        throw;
    }
    close(pair[1]);
    close(source);
    impl->channel = pair[0];
}
bool Agent::started() {
    if (impl->started) return true;
    pollfd in{impl->channel, POLLIN, 0};
    if (poll(&in, 1, 0) <= 0 || !(in.revents & POLLIN)) return false;
    char marker;
    if (read(impl->channel, &marker, 1) != 1 || marker != 'R') throw std::runtime_error("Guard handshake failed");
    check(write(impl->channel, "G", 1) == 1, "Guard handshake");
    impl->started = true;
    return true;
}
bool Agent::exited() {
    if (impl->pid > 0 && waitpid(impl->pid, nullptr, WNOHANG) == impl->pid) impl->pid = -1;
    return impl->pid <= 0;
}
Agent::~Agent() {
    if (impl->channel >= 0) close(impl->channel);
    if (impl->pid > 0) {
        kill(impl->pid, SIGKILL);
        while (waitpid(impl->pid, nullptr, 0) < 0 && errno == EINTR) {}
    }
}

json run(const Job& job, const std::function<void()>& ready) {
    const auto kit = tools::resolve(job.rules, job.original);
    const auto work = job.directory / "job-work", staged = job.directory / "staged";
    fs::create_directory(job.directory / "job-home");
    fs::create_directory(staged);
    fs::create_directories(work);
    tree::snapshot(job.directory / "lower", work);
    if (fs::exists(job.directory / "cancel")) throw std::runtime_error("Session stopped");
    // The guest sees the interception view (quota, exclusions and withholding), shared over virtiofs.
    const auto mountpoint = job.directory / "mnt";
    fs::create_directory(mountpoint);
    auto quota = std::make_shared<workspace::Quota>(job.rules.at("workspace_mib").get<std::uint64_t>() << 20);
    workspace::Filesystem filtered(work, mountpoint, job.rules, quota);
    int pair[2];
    check(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "Guard handshake");
    fcntl(pair[0], F_SETFD, FD_CLOEXEC);
    fcntl(pair[1], F_SETFD, FD_CLOEXEC);
    const int source = fcntl(pair[1], F_DUPFD_CLOEXEC, 10);
    const int nullfd = open("/dev/null", O_RDWR | O_CLOEXEC);
    check(nullfd >= 0, "Null device");
    pid_t pid = -1;
    try {
        // The job handshake rides on the run.py process's standard output, as on Linux.
        spawn_process(pid, job_machine(job, kit), base_env(), [&](posix_spawn_file_actions_t& actions) {
            posix_spawn_file_actions_adddup2(&actions, nullfd, STDIN_FILENO);
            posix_spawn_file_actions_adddup2(&actions, source, STDOUT_FILENO);
            posix_spawn_file_actions_adddup2(&actions, nullfd, STDERR_FILENO);
        });
    } catch (...) {
        close(pair[0]); close(pair[1]); close(source); close(nullfd);
        throw;
    }
    close(pair[1]);
    close(source);
    close(nullfd);
    bool started = false;
    int status = 0;
    std::chrono::steady_clock::time_point deadline;
    auto stop_child = [&]() {
        kill(pid, SIGKILL);
        while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
    };
    try {
        while (true) {
            if (fs::exists(job.directory / "cancel")) throw std::runtime_error("Session stopped");
            if (started && std::chrono::steady_clock::now() >= deadline) throw std::runtime_error("Session time limit");
            if (!started) {
                pollfd in{pair[0], POLLIN, 0};
                const int n = poll(&in, 1, 20);
                if (n < 0 && errno == EINTR) continue;
                check(n >= 0, "Sandbox monitor");
                if (n > 0 && (in.revents & POLLIN)) {
                    char marker;
                    if (read(pair[0], &marker, 1) != 1 || marker != 'R') throw std::runtime_error("Guard handshake failed");
                    check(write(pair[0], "G", 1) == 1, "Guard handshake");
                    started = true;
                    deadline = std::chrono::steady_clock::now() +
                               std::chrono::seconds(job.rules.at("runtime_seconds").get<std::uint64_t>());
                    ready();
                }
            } else {
                poll(nullptr, 0, 20);
            }
            const pid_t done = waitpid(pid, &status, WNOHANG);
            if (done == 0) continue;
            if (done < 0 && errno == EINTR) continue;
            check(done >= 0, "Sandbox wait");
            break;
        }
    } catch (...) {
        close(pair[0]);
        stop_child();
        throw;
    }
    close(pair[0]);
    if (!started) throw std::runtime_error(setup_failed);
    if (!WIFEXITED(status)) throw std::runtime_error("Protected process terminated by signal");
    if (WEXITSTATUS(status)) throw std::runtime_error("Protected process exited with status " + std::to_string(WEXITSTATUS(status)));
    tree::snapshot(work, staged);
    return tree::snapshot(staged, {});
}
}
