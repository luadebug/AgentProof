// The unsandboxed parent tracks forks in the kernel before releasing the sandboxed child.
// Limits are sampled, unlike Linux cgroups; tracking failures are fatal, not normal completion.
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <libproc.h>
#include <map>
#include <sandbox.h>
#include <string>
#include <sys/event.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
using Clock = std::chrono::steady_clock;
void require(bool ok) { if (!ok) _exit(125); }
struct Member { std::uint64_t seconds, micros, cpu = 0; };
bool inspect(pid_t pid, proc_bsdinfo& info) {
    return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof info) == sizeof info;
}
bool same(pid_t pid, const Member& known) {
    proc_bsdinfo now{};
    return inspect(pid, now) && now.pbi_start_tvsec == known.seconds && now.pbi_start_tvusec == known.micros;
}
void send(const std::map<pid_t, Member>& members, int signal) {
    for (const auto& [pid, member] : members) if (same(pid, member)) ::kill(pid, signal);
}
std::string read_file(const char* name) {
    std::ifstream in(name);
    require(in.good());
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}
void close_from(int first) {
    const auto end = sysconf(_SC_OPEN_MAX);
    for (int fd = first; fd < end; ++fd) close(fd);
}
void handshake(int fd) {
    require(write(fd, "R", 1) == 1);
    char go = 0;
    ssize_t count;
    do count = read(fd, &go, 1); while (count < 0 && errno == EINTR);
    require(count == 1 && go == 'G');
}
void demonstrate(const std::string& mode, const std::string& folder, const char* original) {
    namespace fs = std::filesystem;
    const bool all = folder == "all";
    const fs::path part = all ? "part-0" : folder;
    auto edit = [](const fs::path& name) {
        std::ofstream out(name);
        out << "changed\n";
        require(out.good());
    };
    edit(part / "file-0.txt");
    if (mode == "edit") { edit(part / "file-1.txt"); return; }
    fs::create_directory("scratch");
    std::ofstream("scratch/new.txt") << "new";
    std::error_code error;
    fs::remove_all(all ? fs::path(original) : fs::path(original) / part, error);
    require(error.value() == EACCES || error.value() == EPERM || error.value() == EROFS);
    if (all) for (int i = 0; i < 10; ++i) require(fs::remove_all("part-" + std::to_string(i)) == 101);
    else require(fs::remove_all(part) == 101);
    require(fs::remove_all("scratch") == 2);
}

// Run until the tracked tree ends. NOTE_TRACK follows descendants across reparenting and exec.
// Process birth time is checked immediately before a signal; Darwin has no pidfd, so a final
// identity-check-to-kill race remains. A vanished PID is never signalled without revalidation.
int monitor(pid_t root, int queue, std::uint64_t memory, std::uint64_t tasks, double quota) {
    std::map<pid_t, Member> members;
    proc_bsdinfo info{};
    require(inspect(root, info));
    members.emplace(root, Member{info.pbi_start_tvsec, info.pbi_start_tvusec});
    auto previous = Clock::now();
    double credit = 0.05 * quota;
    bool stopped = false, terminating = false, failure = false, root_exited = false;
    int status = 0;
    Clock::time_point stop_deadline{};
    while (!members.empty()) {
        std::array<struct kevent, 128> events{};
        timespec interval{0, 10000000};
        const int n = kevent(queue, nullptr, 0, events.data(), events.size(), &interval);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) failure = true;
        for (int i = 0; i < n; ++i) {
            const auto& event = events[i];
            if (event.filter == EVFILT_READ) {
                if (event.flags & EV_EOF) terminating = true;
                continue;
            }
            if ((event.flags & EV_ERROR) || (event.fflags & NOTE_TRACKERR)) failure = true;
            const auto pid = static_cast<pid_t>(event.ident);
            if (event.fflags & NOTE_CHILD) {
                proc_bsdinfo child{};
                if (inspect(pid, child))
                    members.emplace(pid, Member{child.pbi_start_tvsec, child.pbi_start_tvusec});
                // A short-lived child can exit before proc_pidinfo; NOTE_TRACK still follows its forks.
            }
            if (event.fflags & NOTE_EXIT) members.erase(pid);
        }
        if (!root_exited && waitpid(root, &status, WNOHANG) == root) {
            root_exited = true;
            terminating = true;
        }
        const auto now = Clock::now();
        double used = 0;
        std::uint64_t footprint = 0;
        for (auto& [pid, member] : members) {
            rusage_info_v4 usage{};
            if (!same(pid, member)) continue;
            if (proc_pid_rusage(pid, RUSAGE_INFO_V4, reinterpret_cast<rusage_info_t*>(&usage))) {
                if (same(pid, member)) failure = true;
                continue;
            }
            const auto cpu = usage.ri_user_time + usage.ri_system_time;
            if (cpu >= member.cpu) used += static_cast<double>(cpu - member.cpu) / 1e9;
            member.cpu = cpu;
            footprint += usage.ri_phys_footprint;
        }
        credit = std::min(0.05 * quota, credit + std::chrono::duration<double>(now - previous).count() * quota - used);
        previous = now;
        if (footprint > memory || members.size() > tasks) { failure = true; terminating = true; }
        if (failure) terminating = true;
        if (terminating) {
            if (stop_deadline == Clock::time_point{}) stop_deadline = now + std::chrono::seconds(3);
            send(members, SIGKILL);
            if (now >= stop_deadline) { failure = true; break; }
        } else if ((credit < 0) != stopped) {
            stopped = credit < 0;
            send(members, stopped ? SIGSTOP : SIGCONT);
        } else if (stopped) {
            // A fork reported while throttled must not escape the stop window.
            send(members, SIGSTOP);
        }
    }
    if (!root_exited) while (waitpid(root, &status, 0) < 0 && errno == EINTR) {}
    if (failure) return 125;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}
}

int main(int argc, char** argv) {
    // --check verifies both Seatbelt and kernel descendant tracking, before any project is copied.
    if (argc == 2 && std::string(argv[1]) == "--check") {
        const int queue = kqueue();
        require(queue >= 0);
        int gate[2]; require(pipe(gate) == 0);
        const auto child = fork(); require(child >= 0);
        if (!child) {
            close(gate[1]); char ready; require(read(gate[0], &ready, 1) == 1);
            char* error = nullptr;
            if (sandbox_init("(version 1)(deny default)", 0, &error)) {
                fprintf(stderr, "Seatbelt: %s\n", error ? error : "sandbox_init failed");
                _exit(125);
            }
            _exit(0);
        }
        struct kevent event;
        EV_SET(&event, child, EVFILT_PROC, EV_ADD | EV_ENABLE, NOTE_EXIT | NOTE_FORK | NOTE_TRACK, 0, nullptr);
        const bool tracked = kevent(queue, &event, 1, nullptr, 0, nullptr) == 0;
        if (!tracked) { perror("Kernel descendant tracking"); kill(child, SIGKILL); }
        else require(write(gate[1], "G", 1) == 1);
        int status; require(waitpid(child, &status, 0) == child);
        return tracked && WIFEXITED(status) ? WEXITSTATUS(status) : 125;
    }
    // --agent|--job PROFILE WORK MEMORY_MIB TASKS CPU_PERCENT LISTENER_FD ORIGINAL -- COMMAND...
    require(argc >= 11 && std::string(argv[9]) == "--");
    const bool agent = std::string(argv[1]) == "--agent";
    const auto profile = read_file(argv[2]);
    const auto memory = std::stoull(argv[4]) << 20, tasks = std::stoull(argv[5]);
    const double quota = std::stod(argv[6]) / 100.0;
    const int listener = std::stoi(argv[7]);
    const int handshake_fd = 3;
    int gate[2]; require(pipe(gate) == 0);
    const int queue = kqueue(); require(queue >= 0);
    const auto child = fork(); require(child >= 0);
    if (!child) {
        close(gate[1]); close(queue);
        char release; require(read(gate[0], &release, 1) == 1); close(gate[0]);
        require(chdir(argv[3]) == 0);
        const rlim_t descriptors = agent ? 4096 : 256;
        const rlimit files{descriptors, descriptors}, bytes{(agent ? 512u : 128u) << 20, (agent ? 512u : 128u) << 20}, core{0, 0};
        require(setrlimit(RLIMIT_NOFILE, &files) == 0 && setrlimit(RLIMIT_FSIZE, &bytes) == 0 &&
                setrlimit(RLIMIT_CORE, &core) == 0);
        char* error = nullptr;
        require(sandbox_init(profile.c_str(), 0, &error) == 0);
        handshake(handshake_fd);
        close(handshake_fd);
        if (listener != 4) close(4);
        close_from(5);
        for (int sig : {SIGINT, SIGQUIT, SIGTSTP, SIGPIPE}) signal(sig, SIG_DFL);
        if (std::string(argv[10]) == "--demo") {
            require(argc == 13);
            demonstrate(argv[11], argv[12], argv[8]);
            return 0;
        }
        execv(argv[10], argv + 10);
        return 126;
    }
    close(gate[0]);
    if (listener == 4) close(4);
    struct kevent changes[2];
    EV_SET(&changes[0], child, EVFILT_PROC, EV_ADD | EV_ENABLE, NOTE_EXIT | NOTE_FORK | NOTE_TRACK, 0, nullptr);
    EV_SET(&changes[1], handshake_fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, nullptr);
    if (kevent(queue, changes, 2, nullptr, 0, nullptr)) {
        kill(child, SIGKILL); waitpid(child, nullptr, 0); return 125;
    }
    require(write(gate[1], "G", 1) == 1); close(gate[1]);
    return monitor(child, queue, memory, tasks, quota);
}
