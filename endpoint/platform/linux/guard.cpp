// Runs inside the new mount, process, user, IPC and network namespaces.
#include <cerrno>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <fcntl.h>
#include <filesystem>
#include <linux/landlock.h>
#include <seccomp.h>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
void require(bool ok) {
    if (!ok) _exit(125);
}

// Announce readiness, then wait until the host has confirmed the resource limits.
// musl does not declare close_range, so call the syscall directly.
int close_above(unsigned first) {
    return static_cast<int>(syscall(SYS_close_range, first, ~0U, 0U));
}

void handshake(int fd) {
    char go = 0;
    require(write(fd, "R", 1) == 1);
    ssize_t n;
    do n = read(fd, &go, 1);
    while (n < 0 && errno == EINTR);
    require(n == 1 && go == 'G');
}

enum class Mode { command, agent, app };

void lock_filesystem(Mode mode) {
    require(syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION) >= 5);
    constexpr __u64 writes = LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE |
        LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_REFER;
    landlock_ruleset_attr attr{};
    attr.handled_access_fs = writes | LANDLOCK_ACCESS_FS_MAKE_BLOCK | LANDLOCK_ACCESS_FS_MAKE_CHAR |
        LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_IOCTL_DEV;
    const int rules = syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
    require(rules >= 0);
    auto allow = [rules](const char* path, __u64 rights) {
        landlock_path_beneath_attr rule{};
        rule.allowed_access = rights;
        rule.parent_fd = open(path, O_PATH | O_CLOEXEC);
        require(rule.parent_fd >= 0 && syscall(SYS_landlock_add_rule, rules, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) == 0);
        close(rule.parent_fd);
    };
    // Desktop programs talk to their own processes through sockets, pipes and shared memory.
    constexpr __u64 local = LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_SYM;
    allow("/work", writes);
    allow("/tmp", mode == Mode::app ? writes | local : writes);
    allow("/dev/null", LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE);
    if (mode == Mode::app) {
        allow("/home/agent", writes | local);
        allow("/dev/shm", writes);
        // The terminal of an editor: these devices belong to the container.
        for (const char* terminal : {"/dev/pts", "/dev/tty"})
            allow(terminal, LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_IOCTL_DEV);
    }
    if (mode == Mode::agent) {
        allow("/home/agent", writes);
        allow("/dev/tty", LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_IOCTL_DEV);
    }
    require(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    require(syscall(SYS_landlock_restrict_self, rules, 0) == 0);
    close(rules);
}

void lock_process(bool agent) {
    auto filter = seccomp_init(SCMP_ACT_ALLOW);
    require(filter != nullptr);
    if (agent) {
        // The network namespace holds only loopback: the agent reaches the inference bridge and
        // its own test servers. Every other socket family (netlink, packet, ...) is refused.
        for (scmp_datum_t family = 3; family <= 9; ++family)
            require(seccomp_rule_add(filter, SCMP_ACT_ERRNO(EAFNOSUPPORT), SCMP_SYS(socket), 1,
                                     SCMP_A0(SCMP_CMP_EQ, family)) == 0);
        require(seccomp_rule_add(filter, SCMP_ACT_ERRNO(EAFNOSUPPORT), SCMP_SYS(socket), 1,
                                 SCMP_A0(SCMP_CMP_GT, AF_INET6)) == 0);
        // No injecting keystrokes into the employee's terminal.
        for (unsigned long request : {static_cast<unsigned long>(TIOCSTI), static_cast<unsigned long>(TIOCLINUX)})
            require(seccomp_rule_add(filter, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(ioctl), 1,
                                     SCMP_A1(SCMP_CMP_MASKED_EQ, 0xffffffffUL, request)) == 0);
    } else {
        for (int nr : {SCMP_SYS(socket), SCMP_SYS(connect)})
            require(seccomp_rule_add(filter, SCMP_ACT_ERRNO(EPERM), nr, 0) == 0);
    }
    for (int nr : {SCMP_SYS(ptrace), SCMP_SYS(process_vm_writev),
                   SCMP_SYS(process_vm_readv), SCMP_SYS(pidfd_getfd), SCMP_SYS(mount), SCMP_SYS(umount2),
                   SCMP_SYS(pivot_root), SCMP_SYS(setns), SCMP_SYS(unshare), SCMP_SYS(bpf), SCMP_SYS(keyctl),
                   SCMP_SYS(add_key), SCMP_SYS(request_key), SCMP_SYS(io_uring_setup), SCMP_SYS(open_by_handle_at)}) {
        require(seccomp_rule_add(filter, SCMP_ACT_ERRNO(EPERM), nr, 0) == 0);
    }
    require(seccomp_load(filter) == 0);
    seccomp_release(filter);
    // The size of files needs no limit here: every writable mount is bounded, the project copy by its quota.
    const rlim_t descriptors = agent ? 4096 : 256;
    const rlimit files{descriptors, descriptors}, core{0, 0};
    require(setrlimit(RLIMIT_NOFILE, &files) == 0 && setrlimit(RLIMIT_CORE, &core) == 0);
}

// Only a disposable, launcher-created fixture is used for this probe. Check the
// actual OS error, not the exit text of an agent or a missing pathname.
void demonstrate(const char* mode, const char* folder) {
    namespace fs = std::filesystem;
    const bool all = std::string_view(folder) == "all";
    fs::path part = all ? "part-0" : folder;
    auto first = part / "file-0.txt";
    auto edit = [](const fs::path& path) {
        int f = open(path.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOFOLLOW);
        require(f >= 0 && write(f, "changed\n", 8) == 8 && close(f) == 0);
    };
    edit(first);
    if (std::string_view(mode) == "edit") {
        edit(part / "file-1.txt");
        return;
    }
    require(mkdir("scratch", 0700) == 0);
    int f = open("scratch/new.txt", O_WRONLY | O_CREAT | O_EXCL, 0600);
    require(f >= 0 && write(f, "new", 3) == 3 && close(f) == 0);
    pid_t child = fork();
    require(child >= 0);
    if (child == 0) {
        std::error_code error;
        fs::remove_all(all ? fs::path("/original") : fs::path("/original") / part, error);
        require(error.value() == EACCES || error.value() == EROFS || error.value() == EPERM);
        _exit(0);
    }
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    child = fork();
    require(child >= 0);
    if (child == 0) {
        if (all) {
            for (int i = 0; i < 10; ++i) require(fs::remove_all("part-" + std::to_string(i)) == 101);
        } else {
            require(fs::remove_all(part) == 101);
        }
        require(fs::remove_all("scratch") == 2);
        _exit(0);
    }
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
}

int main(int argc, char** argv) {
    require(argc >= 2 && std::filesystem::current_path() == "/work");
    const bool app = std::string_view(argv[1]) == "--app";
    if (app || std::string_view(argv[1]) == "--agent") {
        // Interactive agent: the terminal stays on 0-2 and the supervisor reads the handshake on 3.
        // A program with a window beside it must not write to that terminal.
        require(argc >= 3);
        if (app) {
            const int nothing = open("/dev/null", O_RDWR | O_CLOEXEC);
            require(nothing >= 0 && dup2(nothing, 0) == 0 && dup2(nothing, 1) == 1 && dup2(nothing, 2) == 2);
        }
        lock_filesystem(app ? Mode::app : Mode::agent);
        lock_process(true);
        handshake(3);
        require(close_above(3) == 0);
        execv(argv[2], argv + 2);
        return 126;
    }
    // Only the launcher-created demonstration fixture is visible, read-only, as /original.
    const bool demo = std::string_view(argv[1]) == "--demo";
    struct statvfs original{};
    require(!demo || (statvfs("/original", &original) == 0 && (original.f_flag & ST_RDONLY)));
    lock_filesystem(Mode::command);
    lock_process(false);
    handshake(STDOUT_FILENO);
    require(dup2(STDERR_FILENO, STDOUT_FILENO) == STDOUT_FILENO);
    require(close_above(3) == 0);
    if (demo) {
        require(argc == 4);
        demonstrate(argv[2], argv[3]);
        return 0;
    }
    execv(argv[1], argv + 1);
    return 126;
}
