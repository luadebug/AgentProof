#include "linux.hpp"
#include "resources.hpp"
#include "tree.hpp"
#include <cerrno>
#include <chrono>
#include <signal.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <poll.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace isolation {
namespace fs = std::filesystem;
namespace {
void check(bool ok, const char* operation) {
    if (!ok) throw std::system_error(errno, std::generic_category(), operation);
}

void mapping(const char* name, const std::string& value) {
    int fd = open(name, O_WRONLY | O_CLOEXEC);
    check(fd >= 0, name);
    bool ok = write(fd, value.data(), value.size()) == static_cast<ssize_t>(value.size());
    close(fd);
    check(ok, name);
}

// Only the detached worker enters this namespace. Its memory-backed workspace
// disappears on exit, including when the process is killed during a run.
void private_mounts(const nlohmann::json& rules) {
    auto uid = std::to_string(getuid()), gid = std::to_string(getgid());
    check(unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0, "Private user and mount namespaces unavailable");
    mapping("/proc/self/setgroups", "deny");
    mapping("/proc/self/uid_map", uid + " " + uid + " 1");
    mapping("/proc/self/gid_map", gid + " " + gid + " 1");
    check(mount(nullptr, "/", nullptr, MS_PRIVATE | MS_REC, nullptr) == 0, "Private mounts");
    const auto mib = rules.at("workspace_mib").get<std::uint64_t>();
    const auto options = "size=" + std::to_string(mib) + "m,nr_inodes=" + std::to_string(mib * 64) + ",mode=0700";
    check(mount("tmpfs", "memory", "tmpfs", MS_NOSUID | MS_NODEV, options.c_str()) == 0, "Bounded workspace");
}

std::vector<std::string> command(const Job& job, const fs::path& guard, const fs::path& work) {
    std::vector<std::string> args{BWRAP, "--unshare-all", "--unshare-user", "--disable-userns",
        "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
        "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/tmp", "--setenv", "LANG", "C.UTF-8",
        // Deny even file transports. External effects are independently confined by
        // the network namespace and seccomp. The original project is not mounted at all.
        "--setenv", "GIT_ALLOW_PROTOCOL", "", "--setenv", "GIT_TERMINAL_PROMPT", "0",
        "--setenv", "GIT_OPTIONAL_LOCKS", "0",
        "--ro-bind", "/usr/bin", "/usr/bin", "--ro-bind", "/usr/lib", "/usr/lib",
        "--symlink", "usr/bin", "bin", "--symlink", "usr/lib", "lib",
        "--proc", "/proc", "--dev", "/dev", "--size", "33554432", "--tmpfs", "/tmp",
        "--ro-bind", guard, "/guard", "--bind", work, "/work", "--chdir", "/work"};
    if (fs::exists("/lib64")) args.insert(args.end(), {"--ro-bind", "/lib64", "/lib64"});
    if (job.demo.empty()) {
        args.insert(args.end(), {"--ro-bind", job.command.front(), "/agent", "--", "/guard", "/agent"});
        args.insert(args.end(), job.command.begin()+1, job.command.end());
    } else {
        // The demonstration proves the kernel refuses to delete a read-only original.
        args.insert(args.end(), {"--ro-bind", job.original, "/original", "--", "/guard", "--demo", job.demo, job.folder});
    }
    return args;
}

void execute(const std::vector<std::string>& args, const nlohmann::json& rules, const std::function<void()>& ready) {
    int channel[2];
    check(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, channel) == 0, "Guard handshake");
    pid_t child;
    try {
        child = resources::spawn(args, channel[1], STDOUT_FILENO, rules);
    } catch (...) {
        close(channel[0]);
        close(channel[1]);
        throw;
    }
    close(channel[1]);
    bool started = false;
    int status = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(rules.at("runtime_seconds"));
    try {
        while (true) {
            if (fs::exists("cancel")) throw std::runtime_error("Session stopped");
            if (std::chrono::steady_clock::now() >= deadline) throw std::runtime_error("Session time limit");
            pollfd in{channel[0], POLLIN, 0};
            int n = poll(&in, started ? 0 : 1, 40);
            if (n < 0 && errno == EINTR) continue;
            check(n >= 0, "Sandbox monitor");
            if (!started && n > 0 && (in.revents & POLLIN)) {
                char marker;
                if (read(channel[0], &marker, 1) != 1 || marker != 'R') throw std::runtime_error("Guard handshake failed");
                resources::release(child, channel[0], rules);
                started = true;
                ready();
            }
            pid_t done = waitpid(child, &status, WNOHANG);
            if (done < 0 && errno == EINTR) continue;
            check(done >= 0, "Sandbox wait");
            if (done == child) break;
        }
    } catch (...) {
        kill(child, SIGKILL);
        while (waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
        close(channel[0]);
        throw;
    }
    close(channel[0]);
    if (!started) throw std::runtime_error("Sandbox, resource limit or Landlock setup failed before execution");
    if (!WIFEXITED(status)) throw std::runtime_error("Protected process terminated by signal");
    if (WEXITSTATUS(status)) throw std::runtime_error("Protected process exited with status " + std::to_string(WEXITSTATUS(status)));
}
}

Snapshot run(const Job& job, const std::function<void()>& ready) {
    if (syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION) < 5)
        throw std::runtime_error("Landlock ABI 5 or later required");
    const auto guard = fs::read_symlink("/proc/self/exe").parent_path() / "agentproof-guard";
    fs::current_path(job.directory);
    fs::create_directory("lower");
    fs::create_directory("memory");
    fs::create_directory("staged");
    const auto lower = job.directory / "lower";
    const auto work = job.directory / "memory/work";
    const auto staged = job.directory / "staged";
    // Credentials and administrator exclusions are fingerprinted but never copied.
    auto baseline = tree::snapshot(job.original, lower, false, &job.rules);
    const auto& entries = baseline.at("entries");
    for (const auto& [name, entry] : entries.items()) {
        if (!name.ends_with("/HEAD")) continue;
        auto folder = fs::path(name).parent_path();
        if (folder.filename() != ".git" && entries.contains((folder / "refs").native()) &&
            entries.contains((folder / "objects").native()))
            throw std::runtime_error("Nested bare Git repository is not a project");
    }
    private_mounts(job.rules);
    fs::create_directory("memory/upper");
    fs::create_directory("memory/scratch");
    fs::create_directory("memory/work");
    // The only permitted overlay is our own local snapshot plus a capped tmpfs.
    bool overlay = mount("overlay", "memory/work", "overlay", MS_NODEV | MS_NOSUID,
                         "lowerdir=lower,upperdir=memory/upper,workdir=memory/scratch,userxattr") == 0;
    if (!overlay) tree::snapshot(lower, work);
    if (fs::exists("cancel")) throw std::runtime_error("Session stopped");
    execute(command(job, guard, work), job.rules, ready);
    // bwrap reaps the PID namespace before returning. No agent holds a writable
    // handle to the staged files reviewed by the host.
    tree::snapshot(work, staged, overlay);
    return {std::move(baseline), tree::snapshot(staged, {})};
}
}
