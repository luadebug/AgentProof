#include "resources.hpp"
#include "platform.hpp"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <sys/prctl.h>
#include <system_error>
#include <unistd.h>

namespace resources {
namespace {
using json = nlohmann::json;
constexpr char manager[] = "/usr/bin/systemd-run";
constexpr char cgroups[] = "/sys/fs/cgroup";

[[noreturn]] void unavailable(const std::string& reason) {
    throw std::runtime_error("cgroup v2 resource limits unavailable: " + reason);
}

std::string runtime_dir() { return "/run/user/" + std::to_string(getuid()); }

std::string read_line(const std::string& file) {
    std::ifstream in(file);
    std::string line;
    if (!std::getline(in, line)) unavailable("cannot read " + file);
    return line;
}

// Since version 254 systemd-run replaces ${...} in the command it starts, unless told not to.
bool expands() {
    static const bool result = [] {
        const auto [status, text] = platform::run({manager, "--version"});
        int version = 0;
        return status == 0 && std::sscanf(text.c_str(), "systemd %d", &version) == 1 && version >= 254;
    }();
    return result;
}

std::uint64_t limit(const json& rules, const char* key) { return rules.at(key).get<std::uint64_t>(); }
} // namespace

void require_available() {
    if (access(manager, X_OK)) unavailable("systemd-run is not installed");
    const auto runtime = runtime_dir();
    if (access((runtime + "/systemd/private").c_str(), F_OK) && access((runtime + "/bus").c_str(), F_OK))
        unavailable("the user service manager is not running");
    std::istringstream controllers(read_line(std::string(cgroups) + "/cgroup.controllers"));
    bool cpu = false, memory = false, pids = false;
    for (std::string name; controllers >> name;) {
        cpu |= name == "cpu";
        memory |= name == "memory";
        pids |= name == "pids";
    }
    if (!cpu || !memory || !pids) unavailable("cpu, memory and pids controllers are required");
}

pid_t spawn(const std::vector<std::string>& args, int handshake, int target, const json& rules) {
    require_available();
    std::vector<std::string> command{manager, "--user", "--scope", "--quiet", "--collect",
        "-p", "CPUQuota=" + std::to_string(limit(rules, "cpu_percent")) + "%",
        "-p", "MemoryMax=" + std::to_string(limit(rules, "memory_mib")) + "M",
        "-p", "MemorySwapMax=0",
        "-p", "TasksMax=" + std::to_string(limit(rules, "tasks"))};
    if (expands()) command.emplace_back("--expand-environment=no");
    command.emplace_back("--");
    command.insert(command.end(), args.begin(), args.end());
    std::vector<char*> argv;
    for (auto& arg : command) argv.push_back(arg.data());
    argv.push_back(nullptr);
    // Only the runtime directory: the scope request never depends on the caller's environment.
    std::string path = "PATH=/usr/bin:/bin", runtime = "XDG_RUNTIME_DIR=" + runtime_dir(),
                bus = "DBUS_SESSION_BUS_ADDRESS=unix:path=" + runtime_dir() + "/bus";
    char* env[] = {path.data(), runtime.data(), bus.data(), nullptr};
    const pid_t parent = getpid();
    const pid_t child = fork();
    if (child < 0) throw std::system_error(errno, std::generic_category(), "Sandbox launcher");
    if (!child) {
        const bool moved = handshake == target ? fcntl(target, F_SETFD, 0) == 0 : dup2(handshake, target) == target;
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent || !moved ||
            close_range(target < 3 ? 3 : target + 1, ~0U, 0))
            _exit(125);
        for (int s : {SIGINT, SIGQUIT, SIGTSTP}) signal(s, SIG_DFL);
        execve(manager, argv.data(), env);
        _exit(125);
    }
    return child;
}

void release(pid_t pid, int handshake, const json& rules) {
    const auto membership = read_line("/proc/" + std::to_string(pid) + "/cgroup");
    if (!membership.starts_with("0::/") || !membership.ends_with(".scope"))
        unavailable("the sandbox is not in its own scope");
    const auto scope = std::string(cgroups) + membership.substr(3);
    std::istringstream cpu(read_line(scope + "/cpu.max"));
    std::uint64_t quota = 0, period = 0;
    const bool limited = static_cast<bool>(cpu >> quota >> period) && period &&
                         quota * 100 == limit(rules, "cpu_percent") * period;
    if (!limited || read_line(scope + "/memory.max") != std::to_string(limit(rules, "memory_mib") << 20) ||
        read_line(scope + "/memory.swap.max") != "0" ||
        read_line(scope + "/pids.max") != std::to_string(limit(rules, "tasks")))
        unavailable("the scope does not enforce the policy limits");
    if (write(handshake, "G", 1) != 1) throw std::system_error(errno, std::generic_category(), "Guard handshake");
}
} // namespace resources
