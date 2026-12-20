#include "linux.hpp"
#include "tree.hpp"
#include <cerrno>
#include <chrono>
#include <signal.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <poll.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/prctl.h>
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
void private_mounts() {
    auto uid = std::to_string(getuid()), gid = std::to_string(getgid());
    check(unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0, "Private user and mount namespaces unavailable");
    mapping("/proc/self/setgroups", "deny");
    mapping("/proc/self/uid_map", uid + " " + uid + " 1");
    mapping("/proc/self/gid_map", gid + " " + gid + " 1");
    check(mount(nullptr, "/", nullptr, MS_PRIVATE | MS_REC, nullptr) == 0, "Private mounts");
    check(mount("tmpfs", "memory", "tmpfs", MS_NOSUID | MS_NODEV,
                "size=192m,nr_inodes=25000,mode=0700") == 0, "Bounded workspace");
}

std::vector<std::string> command(const Job& job, const fs::path& guard, const fs::path& work) {
    std::vector<std::string> args{BWRAP, "--unshare-all", "--unshare-user", "--disable-userns",
        "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
        "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/tmp", "--setenv", "LANG", "C.UTF-8",
        // Deny even file transports. External effects are independently confined by
        // the network namespace, seccomp, and the read-only original mount.
        "--setenv", "GIT_ALLOW_PROTOCOL", "", "--setenv", "GIT_TERMINAL_PROMPT", "0",
        "--setenv", "GIT_OPTIONAL_LOCKS", "0",
        "--ro-bind", "/usr/bin", "/usr/bin", "--ro-bind", "/usr/lib", "/usr/lib",
        "--symlink", "usr/bin", "bin", "--symlink", "usr/lib", "lib",
        "--proc", "/proc", "--dev", "/dev", "--size", "33554432", "--tmpfs", "/tmp",
        "--ro-bind", guard, "/guard", "--ro-bind", job.original, "/original",
        "--bind", work, "/work", "--chdir", "/work"};
    if (fs::exists("/lib64")) args.insert(args.end(), {"--ro-bind", "/lib64", "/lib64"});
    if (job.demo.empty()) {
        args.insert(args.end(), {"--ro-bind", job.command.front(), "/agent", "--", "/guard", "/agent"});
        args.insert(args.end(), job.command.begin()+1, job.command.end());
    } else {
        args.insert(args.end(), {"--", "/guard", "--demo", job.demo, job.folder});
    }
    return args;
}

void execute(std::vector<std::string> args, const std::function<void()>& ready) {
    std::vector<char*> argv;
    for (auto& arg : args) argv.push_back(arg.data());
    argv.push_back(nullptr);
    int channel[2];
    check(pipe2(channel, O_CLOEXEC) == 0, "Guard handshake");
    const pid_t parent = getpid();
    const pid_t child = fork();
    check(child >= 0, "Sandbox launcher");
    if (!child) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent ||
            dup2(channel[1], STDOUT_FILENO) < 0 || close_range(3, ~0U, 0)) _exit(125);
        char path[] = "PATH=/usr/bin:/bin";
        char* env[] = {path, nullptr};
        execve(BWRAP, argv.data(), env);
        _exit(125);
    }
    close(channel[1]);
    bool started = false;
    int status = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::minutes(30);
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
    if (!started) throw std::runtime_error("Sandbox or Landlock setup failed before execution");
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
    auto baseline = tree::snapshot(job.original, lower);
    const auto& entries = baseline.at("entries");
    for (const auto& [name, entry] : entries.items()) {
        if (!name.ends_with("/HEAD")) continue;
        auto folder = fs::path(name).parent_path();
        if (folder.filename() != ".git" && entries.contains((folder / "refs").native()) &&
            entries.contains((folder / "objects").native()))
            throw std::runtime_error("Nested bare Git repository is not a project");
    }
    private_mounts();
    fs::create_directory("memory/upper");
    fs::create_directory("memory/scratch");
    fs::create_directory("memory/work");
    // The only permitted overlay is our own local snapshot plus a capped tmpfs.
    bool overlay = mount("overlay", "memory/work", "overlay", MS_NODEV | MS_NOSUID,
                         "lowerdir=lower,upperdir=memory/upper,workdir=memory/scratch,userxattr") == 0;
    if (!overlay) tree::snapshot(lower, work);
    if (fs::exists("cancel")) throw std::runtime_error("Session stopped");
    execute(command(job, guard, work), ready);
    // bwrap reaps the PID namespace before returning. No agent holds a writable
    // handle to the staged files reviewed by the host.
    tree::snapshot(work, staged, overlay);
    return {std::move(baseline), tree::snapshot(staged, {})};
}
}
