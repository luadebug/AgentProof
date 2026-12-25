// Linux isolation: bubblewrap namespaces, Landlock and seccomp in the guard, cgroup v2 limits
// through systemd scopes, and the optional disposable VM tier.
#include "isolation.hpp"
#include "platform.hpp"
#include "resources.hpp"
#include "state.hpp"
#include "tools.hpp"
#include "tree.hpp"
#include "workspace.hpp"
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <fstream>
#include <signal.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <poll.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>

namespace isolation {
namespace fs = std::filesystem;
using std::string;

const char* const setup_failed = "Sandbox, resource limit or Landlock setup failed before execution";
std::chrono::seconds setup_timeout() { return std::chrono::seconds(30); }

namespace {
void check(bool ok, const char* operation) {
    if (!ok) throw std::system_error(errno, std::generic_category(), operation);
}

string trim(string text) {
    const auto end = text.find_last_not_of(" \t\r\n");
    text.erase(end == string::npos ? 0 : end + 1);
    return text.substr(std::min(text.size(), text.find_first_not_of(" \t\r\n")));
}

string read_setting(const char* file) {
    std::ifstream in(file);
    string value;
    std::getline(in, value);
    return trim(value);
}

string quote(const string& text) {
    string result = "'";
    for (char c : text) result += c == '\'' ? string("'\\''") : string(1, c);
    return result + "'";
}

// Runs ARGS with no input and returns its exit status and trimmed combined output.
std::pair<int, string> capture(const std::vector<string>& args) {
    auto [status, text] = platform::run(args, platform::no_handle, true, 65536);
    return {status, trim(std::move(text))};
}

fs::path bin() { return platform::program().parent_path(); }

string bwrap() { return platform::shipped("bwrap", BWRAP); }

// The setting that blocks unprivileged user namespaces, and the command that lifts it.
std::string userns_fix() {
    if (read_setting("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") == "1") {
        // Ubuntu 24.04 and later: allow user namespaces for bubblewrap and this endpoint only.
        std::string command = "printf '%s\\n' 'abi <abi/4.0>,' 'include <tunables/global>'";
        for (const auto& [name, path] : {std::pair<std::string, std::string>{"agentproof-bwrap", bwrap()},
                                         {"agentproof-endpoint", platform::program().string()}})
            command += " " + quote("profile " + name + " \"" + path + "\" flags=(unconfined) {") + " '  userns,' '}'";
        return command + " | sudo tee /etc/apparmor.d/agentproof >/dev/null"
                         " && sudo apparmor_parser -r /etc/apparmor.d/agentproof";
    }
    if (read_setting("/proc/sys/kernel/unprivileged_userns_clone") == "0")
        return "sudo sysctl -w kernel.unprivileged_userns_clone=1";
    if (read_setting("/proc/sys/user/max_user_namespaces") == "0")
        return "sudo sysctl -w user.max_user_namespaces=65536";
    return "";
}

void mapping(const char* name, const std::string& value) {
    int fd = open(name, O_WRONLY | O_CLOEXEC);
    check(fd >= 0, name);
    bool ok = write(fd, value.data(), value.size()) == static_cast<ssize_t>(value.size());
    close(fd);
    check(ok, name);
}

// A private user and mount namespace, so this process can mount its own views.
void enter_namespace() {
    auto uid = std::to_string(getuid()), gid = std::to_string(getgid());
    check(unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0, "Private user and mount namespaces unavailable");
    mapping("/proc/self/setgroups", "deny");
    mapping("/proc/self/uid_map", uid + " " + uid + " 1");
    mapping("/proc/self/gid_map", gid + " " + gid + " 1");
    check(mount(nullptr, "/", nullptr, MS_PRIVATE | MS_REC, nullptr) == 0, "Private mounts");
}

string terminal() {
    const char* term = getenv("TERM");
    return term && *term && string(term).find_first_not_of(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == string::npos ? term : "xterm-256color";
}

std::vector<string> sandbox(const Launch& launch) {
    const auto& [dir, doc, rules, resumed, kit, app] = launch;
    std::vector<string> args{bwrap(), "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent",
        "--cap-drop", "ALL", "--clearenv",
        "--setenv", "PATH", kit.search_path(), "--setenv", "HOME", "/home/agent", "--setenv", "USER", "agent",
        "--setenv", "LANG", "C.UTF-8", "--setenv", "TERM", terminal(), "--setenv", "COLORTERM", "truecolor",
        // No Git transport, not even file://; the network namespace holds only loopback.
        "--setenv", "GIT_ALLOW_PROTOCOL", "", "--setenv", "GIT_TERMINAL_PROMPT", "0",
        "--setenv", "GIT_OPTIONAL_LOCKS", "0", "--setenv", "GIT_CONFIG_NOSYSTEM", "1",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
        "--ro-bind", dir / "passwd", "/etc/passwd",
        "--proc", "/proc", "--dev", "/dev", "--size", "268435456", "--tmpfs", "/tmp",
        "--bind", dir / "home-mnt", "/home/agent",
        "--bind", dir / "mnt", "/work", "--chdir", "/work",
        "--ro-bind", bin() / "agentproof-guard", "/guard",
        "--ro-bind", bin() / "launch.py", "/launch.py", "--ro-bind", bin() / "bridge.py", "/bridge.py",
        "--ro-bind", bin() / "system.md", "/system.md", "--ro-bind", dir / "launch.json", "/launch.json",
        "--ro-bind", doc.at("executable").get<string>(), "/agent"};
    if (fs::exists("/lib64")) args.insert(args.end(), {"--ro-bind", "/lib64", "/lib64"});
    for (const auto& tool : kit.mounts) args.insert(args.end(), {"--ro-bind", tool, tool});
    if (!doc.at("profile").get<string>().empty())
        args.insert(args.end(), {"--bind", dir / "api", "/run/inference.sock"});
    if (resumed) args.insert(args.end(), {"--setenv", "AGENTPROOF_RESUME", "1"});
    args.insert(args.end(), {"--", "/guard", "--agent", "/usr/bin/python3", "-I", "/launch.py"});
    return args;
}

// The socket of the employee's desktop. X11 is not offered: programs on one X server can watch each other.
fs::path desktop() {
    const char* name = getenv("WAYLAND_DISPLAY");
    const char* runtime = getenv("XDG_RUNTIME_DIR");
    if (!name || !*name) return {};
    const fs::path socket = fs::path(name).is_absolute() || !runtime ? fs::path(name) : fs::path(runtime) / name;
    return fs::is_socket(socket) ? socket : fs::path();
}

// A desktop program on the same private copy: no network, no files of the employee, a home that is forgotten. It
// shares nothing with the agent but the copy.
std::vector<string> window(const Launch& launch) {
    std::vector<string> args{bwrap(), "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent",
        "--new-session", "--cap-drop", "ALL", "--clearenv", "--setenv", "PATH", "/usr/bin", "--setenv", "HOME", "/home/agent",
        "--setenv", "USER", "agent", "--setenv", "XDG_RUNTIME_DIR", "/tmp",
        "--setenv", "WAYLAND_DISPLAY", "/run/desktop", "--setenv", "XDG_SESSION_TYPE", "wayland",
        "--setenv", "GDK_BACKEND", "wayland", "--setenv", "SAL_USE_VCLPLUGIN", "gtk3", "--setenv", "MOZ_ENABLE_WAYLAND", "1",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
        "--ro-bind", launch.dir / "passwd", "/etc/passwd", "--proc", "/proc", "--dev", "/dev",
        "--size", "268435456", "--tmpfs", "/tmp", "--size", "536870912", "--tmpfs", "/home/agent",
        "--ro-bind", desktop(), "/run/desktop", "--bind", launch.dir / "mnt", "/work", "--chdir", "/work",
        "--ro-bind", bin() / "agentproof-guard", "/guard"};
    // Without the font cache every start spends seconds on building one.
    for (const char* shared : {"/lib64", "/etc/fonts", "/etc/libreoffice", "/etc/ld.so.cache", "/var/cache/fontconfig"})
        if (fs::exists(shared)) args.insert(args.end(), {"--ro-bind", shared, shared});
    // The language and number formats of the employee.
    for (const char* name : {"LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "LC_NUMERIC", "LC_TIME", "LC_MONETARY",
                             "LC_PAPER", "LC_MEASUREMENT", "LC_MESSAGES", "LC_COLLATE"})
        if (const char* value = getenv(name)) args.insert(args.end(), {"--setenv", name, value});
    // The programs ask no questions that make sense only on the employee's own desktop.
    for (const auto& [settings, place] : {std::pair{"editor.json", ".config/Code/User/settings.json"},
                                          std::pair{"office.xcu", ".config/libreoffice/4/user/registrymodifications.xcu"},
                                          std::pair{"browser.js", "browser/user.js"}})
        args.insert(args.end(), {"--ro-bind", bin() / settings, fs::path("/home/agent") / place});
    args.insert(args.end(), {"--", "/guard", "--app"});
    args.insert(args.end(), launch.app.begin(), launch.app.end());
    return args;
}

// The disposable virtual machine: the same private copy, home and guard, behind a separate kernel.
std::vector<string> machine(const Launch& launch) {
    const auto& rules = launch.rules;
    auto number = [&](const char* key) { return std::to_string(rules.at(key).get<std::uint64_t>()); };
    return {platform::python(), "-I", bin() / "vm/run.py", launch.dir, launch.doc.at("executable").get<string>(),
            launch.resumed ? "1" : "0", number("tasks"), number("memory_mib"), number("cpu_percent"),
            number("workspace_mib"), bwrap(), platform::shipped("zstd", ZSTD), terminal(), launch.kit.describe().dump()};
}

std::vector<std::string> command(const Job& job, const fs::path& guard, const fs::path& work,
                                 const tools::Mounts& kit) {
    std::vector<std::string> args{bwrap(), "--unshare-all", "--unshare-user", "--disable-userns",
        "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
        "--setenv", "PATH", kit.search_path(), "--setenv", "HOME", "/tmp", "--setenv", "LANG", "C.UTF-8",
        // Deny even file transports. External effects are independently confined by
        // the network namespace and seccomp. The original project is not mounted at all.
        "--setenv", "GIT_ALLOW_PROTOCOL", "", "--setenv", "GIT_TERMINAL_PROMPT", "0",
        "--setenv", "GIT_OPTIONAL_LOCKS", "0",
        "--ro-bind", "/usr/bin", "/usr/bin", "--ro-bind", "/usr/lib", "/usr/lib",
        "--symlink", "usr/bin", "bin", "--symlink", "usr/lib", "lib",
        "--proc", "/proc", "--dev", "/dev", "--size", "33554432", "--tmpfs", "/tmp",
        "--ro-bind", guard, "/guard", "--bind", work, "/work", "--chdir", "/work"};
    if (fs::exists("/lib64")) args.insert(args.end(), {"--ro-bind", "/lib64", "/lib64"});
    for (const auto& dir : kit.mounts) args.insert(args.end(), {"--ro-bind", dir, dir});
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
    if (!started) throw std::runtime_error(setup_failed);
    if (!WIFEXITED(status)) throw std::runtime_error("Protected process terminated by signal");
    if (WEXITSTATUS(status)) throw std::runtime_error("Protected process exited with status " + std::to_string(WEXITSTATUS(status)));
}
}

std::filesystem::path omp() {
    // A ready-made package carries its own.
    const auto own = bin() / "omp";
    return platform::executable_file(own) ? own : platform::find_executable("omp");
}

void preflight(const nlohmann::json& rules) {
    if (syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION) < 5)
        throw Unavailable("Landlock ABI 5 or later required", "");
    // The same namespaces every sandbox needs, without any of its mounts.
    const auto [status, said] = capture({bwrap(), "--unshare-all", "--unshare-user", "--disable-userns",
                                         "--die-with-parent", "--ro-bind", "/", "/", "/usr/bin/true"});
    if (status != 0) {
        auto lower = said;
        std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return std::tolower(c); });
        if (lower.find("namespace") != std::string::npos || lower.find("uid map") != std::string::npos)
            throw Unavailable("Sandbox unavailable: this system blocks unprivileged user namespaces (bubblewrap: " +
                              said + ")", userns_fix());
        throw Unavailable("Sandbox unavailable: bubblewrap failed (" + said + ")", "");
    }
    if (rules.at("backend") != "vm") return;
    const auto [code, reply] = capture({platform::python().string(), "-I", (bin() / "vm/run.py").string(), "--check"});
    if (code == 0) return;
    const auto answer = nlohmann::json::parse(reply, nullptr, false);
    if (code == 125 && answer.is_object())
        throw Unavailable("Disposable VM unavailable: " + answer.at("message").get<std::string>(),
                          answer.at("fix").get<std::string>());
    throw Unavailable("Disposable VM unavailable: the host check failed (" + reply + ")", "");
}

nlohmann::json run(const Job& job, const std::function<void()>& ready) {
    const auto kit = tools::resolve(job.rules, job.original);
    const auto guard = bin() / "agentproof-guard";
    fs::current_path(job.directory);
    // The program works on the private copy itself, on the disk of the session folder. The mount bounds its size.
    const auto work = job.directory / "lower";
    const auto staged = job.directory / "staged";
    const auto mountpoint = job.directory / "mnt";
    fs::create_directory(staged);
    fs::create_directory(mountpoint);
    enter_namespace();
    if (fs::exists("cancel")) throw std::runtime_error("Session stopped");
    {
        auto quota = std::make_shared<workspace::Quota>(job.rules.at("workspace_mib").get<std::uint64_t>() << 20);
        workspace::Filesystem bounded(work, mountpoint, job.rules, quota);
        execute(command(job, guard, mountpoint, kit), job.rules, ready);
    }
    // bwrap reaps the PID namespace before returning. No agent holds a writable
    // handle to the staged files reviewed by the host.
    tree::snapshot(work, staged);
    return tree::snapshot(staged, {});
}

std::vector<string> viewer(const nlohmann::json& rules, const fs::path& file) {
    if (rules.at("backend") != "native")
        throw Unavailable("Programs with a window are not available in a virtual machine session", "");
    if (desktop().empty()) throw Unavailable("Opening files in a program needs a Wayland desktop", "");
    auto end = file.extension().string();
    std::transform(end.begin(), end.end(), end.begin(), [](unsigned char c) { return std::tolower(c); });
    const auto path = (fs::path("/work") / file).string();
    static constexpr const char* office[] = {".doc", ".docx", ".docm", ".odt", ".rtf", ".xls", ".xlsx", ".xlsm", ".ods",
                                             ".csv", ".ppt", ".pptx", ".pptm", ".odp"};
    std::vector<string> command;
    if (std::any_of(std::begin(office), std::end(office), [&](const char* known) { return end == known; }))
        // Not soffice.bin: on a new profile it exits and expects its launcher to start it again.
        command = {"/usr/lib/libreoffice/program/soffice", "--norestore", "--nologo", "--nofirststartwizard", path};
    else if (end == ".pdf")
        command = {"/usr/lib/firefox/firefox", "--no-remote", "--new-instance", "--profile", "/home/agent/browser", path};
    else
        command = {"/usr/share/code/code", "--no-sandbox", "--ozone-platform=wayland", "--disable-gpu",
                   "--password-store=basic", "--skip-welcome", "--skip-release-notes", "/work", path};
    if (!platform::executable_file(command.front()))
        throw Unavailable("No program for this file: " + command.front() + " is not installed", "");
    return command;
}

bool reserved(const fs::path& path) {
    // Paths the sandboxes and the VM guest build for themselves, and shared scratch space.
    static constexpr const char* trees[] = {"/proc", "/sys", "/dev", "/run", "/usr", "/bin", "/sbin", "/lib",
        "/lib64", "/etc", "/boot", "/work", "/home/agent", "/original", "/guard", "/agent", "/launch.py", "/bridge.py",
        "/system.md", "/launch.json", "/init", "/modules", "/share", "/sockets", "/vm"};
    static constexpr const char* exact[] = {"/tmp", "/var/tmp", "/home"};
    auto within = [&](const char* base) {
        const auto relative = path.lexically_relative(base);
        return !relative.empty() && *relative.begin() != "..";
    };
    return path == "/" || std::any_of(std::begin(trees), std::end(trees), within) ||
           std::any_of(std::begin(exact), std::end(exact), [&](const char* name) { return path == name; });
}

string system_path() { return "/usr/bin:/bin"; }

void private_mounts() { enter_namespace(); }

struct Agent::Impl {
    pid_t child = -1;
    int channel = -1;
    bool started = false;
    nlohmann::json rules;
};

Agent::Agent(const Launch& launch) : impl(std::make_unique<Impl>()) {
    impl->rules = launch.rules;
    if (!launch.app.empty()) {
        // Browsers and editors start threads for every processor in each of their processes, and crash without them.
        auto& tasks = impl->rules["tasks"];
        tasks = std::max<std::uint64_t>(tasks.get<std::uint64_t>(), 1024);
    }
    {
        std::ofstream out(launch.dir / "passwd");
        out.exceptions(std::ios::failbit | std::ios::badbit);
        out << "agent:x:" << getuid() << ':' << getgid() << ":agent:/home/agent:/usr/bin/bash\n";
    }
    int channel[2];
    check(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, channel) == 0, "Guard handshake");
    try {
        // The terminal stays on 0-2; descriptor 3 carries only the guard's handshake.
        impl->child = resources::spawn(!launch.app.empty() ? window(launch) :
                                       launch.rules.at("backend") == "vm" ? machine(launch) : sandbox(launch),
                                       channel[1], 3, impl->rules);
    } catch (...) {
        close(channel[0]);
        close(channel[1]);
        throw;
    }
    close(channel[1]);
    impl->channel = channel[0];
}

bool Agent::started() {
    if (impl->started) return true;
    pollfd in{impl->channel, POLLIN, 0};
    char marker = 0;
    if (poll(&in, 1, 0) > 0 && (in.revents & (POLLIN | POLLHUP)) && read(impl->channel, &marker, 1) == 1 &&
        marker == 'R') {
        // The agent runs only after its scope is confirmed to enforce the limits.
        resources::release(impl->child, impl->channel, impl->rules);
        impl->started = true;
    }
    return impl->started;
}

bool Agent::exited() {
    if (impl->child > 0 && waitpid(impl->child, nullptr, WNOHANG) == impl->child) impl->child = -1;
    return impl->child <= 0;
}

Agent::~Agent() {
    if (impl->child > 0) {
        kill(impl->child, SIGKILL);
        while (waitpid(impl->child, nullptr, 0) < 0 && errno == EINTR) {}
    }
    if (impl->channel >= 0) close(impl->channel);
}
} // namespace isolation
