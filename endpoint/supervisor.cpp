#include "supervisor.hpp"
#include "agent.hpp"
#include "configs.hpp"
#include "linux.hpp"
#include "resources.hpp"
#include "tools.hpp"
#include "tree.hpp"
#include "workspace.hpp"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <ctime>
#include <fcntl.h>
#include <fstream>
#include <optional>
#include <poll.h>
#include <sched.h>
#include <stdexcept>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <system_error>
#include <termios.h>
#include <thread>
#include <unistd.h>

namespace supervisor {
namespace {
using namespace state;
using std::string;
using namespace std::chrono_literals;

fs::path bin() { return program().parent_path(); }

void check(bool ok, const char* operation) {
    if (!ok) throw std::system_error(errno, std::generic_category(), operation);
}

void write_text(const fs::path& file, const string& text) {
    std::ofstream out(file);
    out.exceptions(std::ios::failbit | std::ios::badbit);
    out << text;
    out.close();
}

void mapping(const char* name, const string& value) {
    int fd = open(name, O_WRONLY | O_CLOEXEC);
    check(fd >= 0, name);
    bool ok = write(fd, value.data(), value.size()) == static_cast<ssize_t>(value.size());
    close(fd);
    check(ok, name);
}

// Mounting the interception file system needs a private user and mount namespace.
void private_namespace() {
    auto uid = std::to_string(getuid()), gid = std::to_string(getgid());
    check(unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0, "Private user and mount namespaces unavailable");
    mapping("/proc/self/setgroups", "deny");
    mapping("/proc/self/uid_map", uid + " " + uid + " 1");
    mapping("/proc/self/gid_map", gid + " " + gid + " 1");
    check(mount(nullptr, "/", nullptr, MS_PRIVATE | MS_REC, nullptr) == 0, "Private mounts");
}

bool active(const fs::path& dir) {
    Lock probe(dir / "lock");
    return !probe.held;
}

string terminal() {
    const char* term = getenv("TERM");
    return term && *term && string(term).find_first_not_of(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == string::npos ? term : "xterm-256color";
}

std::vector<string> sandbox(const fs::path& dir, const json& doc, bool resumed, const tools::Mounts& kit) {
    std::vector<string> args{BWRAP, "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent",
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

// The disposable virtual machine: the same private copy, home and guard, behind a separate kernel.
std::vector<string> machine(const fs::path& dir, const json& doc, const json& rules, bool resumed,
                            const tools::Mounts& kit) {
    auto number = [&](const char* key) { return std::to_string(rules.at(key).get<std::uint64_t>()); };
    return {"/usr/bin/python3", "-I", bin() / "vm/run.py", dir, doc.at("executable").get<string>(),
            resumed ? "1" : "0", number("tasks"), number("memory_mib"), number("cpu_percent"),
            number("workspace_mib"), BWRAP, ZSTD, terminal(), kit.describe().dump()};
}

// Seconds since the employee or the agent last used the terminal: reads and writes stamp the tty.
std::optional<double> terminal_idle() {
    struct stat st{};
    if (!isatty(STDIN_FILENO) || fstat(STDIN_FILENO, &st)) return std::nullopt;
    const auto latest = std::max(st.st_atim.tv_sec, st.st_mtim.tv_sec);
    return std::difftime(std::time(nullptr), latest);
}

void ignore(int) {}

void record(json& doc, const json& events) {
    for (const auto& e : events) {
        const bool decided = e.at("action") == "intervention" && !e.value("automatic", true);
        event(doc, e.at("action"), e.at("outcome"), e.at("path"), decided);
        auto& last = doc["history"].back();
        for (const char* key : {"count", "kind", "automatic", "scope", "root", "entry", "family", "sha256", "rules"})
            if (e.contains(key)) last[key] = e.at(key);
    }
}

// Seal the private workspace as an ordinary review proposal.
void seal(const fs::path& dir, json& doc, json rules) {
    if (doc.contains("excluded")) configs::include_exclusions(rules, doc.at("excluded"));
    fs::remove_all(dir / "staged");
    fs::create_directory(dir / "staged");
    tree::snapshot(dir / "workspace", dir / "staged");
    auto proposal = tree::snapshot(dir / "staged", {});
    auto baseline = load(dir / "baseline.json");
    propose(dir, doc, std::move(baseline), std::move(proposal), rules);
    doc["connection"] = "disconnected";
    for (const char* name : {"workspace", "home", "home-mnt", "mnt"}) fs::remove_all(dir / name);
}

json wait_for(const fs::path& dir, const char* signal_file) {
    save(dir / signal_file, true);
    Lock controller(dir / "lock", true);
    fs::remove(dir / signal_file);
    return load(dir / "session.json");
}
} // namespace

json create(const fs::path& home, const Args& args) {
    require(args.size() >= 3, "Expected ABSOLUTE_PROJECT PROFILE_ID|- [ABSOLUTE_EXECUTABLE ARGUMENTS]");
    auto rules = policy(home);
    const auto root = project(home, args[1]);
    configs::preflight(home, root, rules);
    const bool custom = args.size() > 3;
    const string profile = args[2] == "-" ? "" : args[2];
    require(!profile.empty() || custom, "Choose an approved inference connection");
    require(profile.empty() || rules.at("inference") == "employee", "Inference is restricted by policy");
    fs::path executable;
    if (custom) {
        require(fs::path(args[3]).is_absolute() && fs::is_regular_file(args[3]) && access(args[3].c_str(), X_OK) == 0,
                "Executable unavailable");
        executable = fs::canonical(args[3]);
    } else {
        executable = agent::executable("omp");
    }
    // Refuse before anything is copied: the host must run the tier, and the tools must be safe to lend.
    isolation::preflight(rules);
    tools::resolve(rules, root, home);
    const auto id = random_id();
    const auto dir = home / id;
    require(fs::create_directory(dir), "Failed to create private session");
    fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace);
    Lock lock(dir / "lock");
    try {
        string model;
        if (!profile.empty()) {
            agent::validate_profile(profile, dir / "profile.json");
            model = load(dir / "profile.json").at("model");
        }
        auto baseline = configs::snapshot(home, root, dir / "workspace", rules);
        save(dir / "baseline.json", baseline);
        for (const char* name : {"home", "home-mnt", "mnt"}) fs::create_directory(dir / name);
        write_text(dir / "passwd", "agent:x:" + std::to_string(getuid()) + ":" + std::to_string(getgid()) +
                                       ":agent:/home/agent:/usr/bin/bash\n");
        save(dir / "launch.json", {{"model", model}, {"inference", !profile.empty()},
                                   {"command", custom ? json(Args(args.begin() + 4, args.end())) : json(nullptr)}});
        json doc{{"id", id}, {"agent", custom ? executable.filename().string() : "omp"},
                 {"executable", executable}, {"interactive", true}, {"demo", ""}, {"project", root.string()},
                 {"profile", profile}, {"model", model}, {"connection", "disconnected"},
                 {"backend", rules.at("backend")}, {"excluded", rules.at("exclude")},
                 {"created", now()}, {"owner", getuid()}, {"policy", rules["version"]}, {"state", "starting"},
                 {"committed", json::array()}, {"pending", json::array()}, {"uncertain", ""}, {"denied", false},
                 {"message", ""}, {"revision", ""}, {"changes", json::array()}, {"history", json::array()}};
        event(doc, "session", "starting");
        withheld(doc, baseline, rules);
        save(dir / "session.json", doc);
        return doc;
    } catch (...) {
        fs::remove_all(dir);
        throw;
    }
}

json attach(const fs::path& home, const fs::path& dir) {
    // Status readers probe the lock for an instant; only a controller holds it for longer.
    std::optional<Lock> lock;
    for (int attempt = 0; attempt < 40 && !(lock && lock->held); ++attempt) {
        if (attempt) std::this_thread::sleep_for(25ms);
        lock.emplace(dir / "lock");
    }
    require(lock->held, "This session is already open in another terminal");
    const auto file = dir / "session.json";
    json doc = load(file);
    require(doc.value("interactive", false) && (doc["state"] == "starting" || doc["state"] == "paused"),
            "Session cannot be resumed");
    const bool resumed = doc["state"] == "paused";
    auto rules = policy(home);
    configs::resume(dir, doc, rules);
    doc["excluded"] = rules.at("exclude");
    doc["policy"] = rules["version"];
    doc["backend"] = rules["backend"];
    for (const char* name : {"finish", "cancel", "decision"}) fs::remove(dir / name);
    // Ctrl+C and Ctrl+Z belong to the agent's TUI, never to the controller.
    for (int s : {SIGINT, SIGQUIT, SIGTSTP}) signal(s, ignore);
    // A killed sandbox must not leave the employee's terminal in raw mode.
    termios saved{};
    const bool terminal_saved = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &saved) == 0;
    const auto idle_limit = static_cast<double>(rules.at("idle_seconds").get<std::uint64_t>());
    const auto runtime_limit = std::chrono::duration<double>(rules.at("runtime_seconds").get<std::uint64_t>());
    const auto spent = std::chrono::duration<double>(doc.value("runtime", 0.0));

    string outcome, message, fix;
    if (spent >= runtime_limit) {
        outcome = "review";
        message = "Session time limit reached";
    }
    json pending_events = json::array();
    {
        std::optional<agent::Connection> connection;
        std::optional<workspace::Filesystem> filesystem, private_home;
        pid_t child = -1;
        int channel[2] = {-1, -1};
        if (outcome.empty()) try {
            isolation::preflight(rules);
            const auto kit = tools::resolve(rules, doc.at("project").get<string>(), home);
            resources::require_available();
            if (!doc.at("profile").get<string>().empty()) connection.emplace(doc.at("profile").get<string>(), dir);
            private_namespace();
            const auto baseline = load(dir / "baseline.json");
            auto quota = std::make_shared<workspace::Quota>(rules.at("workspace_mib").get<std::uint64_t>() << 20);
            filesystem.emplace(dir / "workspace", doc.at("project").get<string>(), baseline.at("entries"), dir / "mnt",
                               rules.at("delete") == "employee", rules, quota);
            fs::create_directory(dir / "home-mnt");
            private_home.emplace(dir / "home", dir / "home-mnt", quota);
            check(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, channel) == 0, "Guard handshake");
            const auto args = rules.at("backend") == "vm" ? machine(dir, doc, rules, resumed, kit)
                                                          : sandbox(dir, doc, resumed, kit);
            // The terminal stays on 0-2; descriptor 3 carries only the guard's handshake.
            child = resources::spawn(args, channel[1], 3, rules);
            close(channel[1]);
            channel[1] = -1;
        } catch (const std::exception& error) {
            if (channel[0] >= 0) close(channel[0]);
            if (channel[1] >= 0) close(channel[1]);
            channel[0] = -1;
            outcome = "paused";
            message = error.what();
            if (const auto* unavailable = dynamic_cast<const isolation::Unavailable*>(&error)) fix = unavailable->fix;
        }
        bool started = false;
        const auto launched = std::chrono::steady_clock::now();
        auto began = launched;
        std::optional<string> shown;
        std::size_t shown_count = 0;
        while (outcome.empty()) {
            pollfd in{channel[0], POLLIN, 0};
            const int n = poll(&in, started ? 0 : 1, 50);
            if (started) std::this_thread::sleep_for(50ms);
            if (!started && n > 0 && (in.revents & (POLLIN | POLLHUP))) {
                char marker = 0;
                if (read(channel[0], &marker, 1) == 1 && marker == 'R') {
                    try {
                        // The agent runs only after its scope is confirmed to enforce the limits.
                        resources::release(child, channel[0], rules);
                    } catch (const std::exception& error) {
                        outcome = "paused";
                        message = error.what();
                        break;
                    }
                    started = true;
                    began = std::chrono::steady_clock::now();
                    doc["state"] = "running";
                    doc["message"] = "";
                    doc.erase("fix");
                    doc["connection"] = connection ? "connected" : "disconnected";
                    event(doc, "launch", "protected");
                    if (resumed) event(doc, "session", "resumed");
                    if (connection) event(doc, "inference", "connected");
                    save(file, doc);
                }
            }
            int status = 0;
            const pid_t done = waitpid(child, &status, WNOHANG);
            if (done == child) {
                child = -1;
                if (started) {
                    outcome = "review";
                } else {
                    outcome = "paused";
                    message = "Sandbox, resource limit or Landlock setup failed before execution";
                }
                break;
            }
            const auto now = std::chrono::steady_clock::now();
            if (!started && now - launched > 30s) {
                outcome = "paused";
                message = "Sandbox, resource limit or Landlock setup failed before execution";
                break;
            }
            if (started) {
                const auto touched = std::max(filesystem->active(), private_home->active());
                auto idle = std::chrono::duration<double>(now - touched).count();
                if (const auto tty = terminal_idle()) idle = std::min(idle, *tty);
                if (spent + (now - began) >= runtime_limit) {
                    outcome = "review";
                    message = "Session time limit reached";
                } else if (idle >= idle_limit) {
                    outcome = "paused";
                    message = "Idle time limit reached";
                }
            }
            if (!outcome.empty()) break;
            if (fs::exists(dir / "cancel")) outcome = "stopped";
            else if (fs::exists(dir / "finish")) outcome = "review";
            else if (connection && fs::exists(dir / "api.offline")) {
                outcome = "paused";
                message = "Inference connection lost";
            }
            if (!outcome.empty()) break;
            if (fs::exists(dir / "decision")) {
                try {
                    const auto decision = load(dir / "decision");
                    const auto& revision = decision.at("revision").get_ref<const string&>();
                    const bool allow = decision.at("allow").get<bool>();
                    if (!filesystem->decide(revision, allow)) private_home->decide(revision, allow);
                } catch (const std::exception&) {
                }
                fs::remove(dir / "decision");
            }
            bool dirty = false;
            auto prompt = filesystem->prompt();
            auto home_prompt = private_home->prompt();
            if (!prompt || (home_prompt && shown == home_prompt->revision)) prompt = std::move(home_prompt);
            if (prompt) {
                if (shown != prompt->revision || shown_count != prompt->count) {
                    shown = prompt->revision;
                    shown_count = prompt->count;
                    doc["state"] = "intervention";
                    doc["intervention"] = {{"kind", prompt->kind}, {"paths", prompt->paths},
                                           {"count", prompt->count}, {"revision", prompt->revision},
                                           {"findings", std::move(prompt->findings)}};
                    dirty = true;
                }
            } else if (doc["state"] == "intervention") {
                shown.reset();
                doc["state"] = "running";
                doc.erase("intervention");
                dirty = true;
            }
            for (auto* source : {&*filesystem, &*private_home}) {
                auto events = source->drain();
                if (!events.empty()) {
                    record(doc, events);
                    dirty = true;
                }
            }
            if (dirty) save(file, doc);
        }
        if (child > 0) {
            filesystem->close();
            private_home->close();
            kill(child, SIGKILL);
            while (waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
        }
        if (terminal_saved) tcsetattr(STDIN_FILENO, TCSANOW, &saved);
        if (started)
            doc["runtime"] = std::chrono::duration<double>(spent + (std::chrono::steady_clock::now() - began)).count();
        if (channel[0] >= 0) close(channel[0]);
        for (auto* source : {&filesystem, &private_home}) {
            if (!*source) continue;
            (*source)->close();
            for (auto& e : (*source)->drain()) pending_events.push_back(std::move(e));
        }
    }
    record(doc, pending_events);
    doc.erase("intervention");
    try {
        if (outcome == "review") {
            seal(dir, doc, rules);
            if (!message.empty()) doc["message"] = message;
        } else if (outcome == "stopped") {
            doc["state"] = "stopped";
            doc["connection"] = "disconnected";
            event(doc, "session", "stopped");
            discard_data(dir);
        } else {
            doc["state"] = "paused";
            doc["message"] = message;
            if (fix.empty()) doc.erase("fix");
            else doc["fix"] = fix;
            if (doc["connection"] == "connected") event(doc, "inference", "disconnected");
            doc["connection"] = "disconnected";
            event(doc, "session", "paused");
        }
    } catch (const std::exception& error) {
        doc["state"] = "failed";
        doc["message"] = error.what();
        event(doc, "session", "failed");
    }
    save(file, doc);
    return doc;
}

json finish(const fs::path& home, const fs::path& dir) {
    {
        Lock lock(dir / "lock");
        if (lock.held) {
            json doc = load(dir / "session.json");
            require(doc.value("interactive", false) && (doc["state"] == "paused" || doc["state"] == "starting"),
                    "No agent session to finish");
            try {
                seal(dir, doc, policy(home));
            } catch (const std::exception& error) {
                doc["state"] = "failed";
                doc["message"] = error.what();
                event(doc, "session", "failed");
            }
            save(dir / "session.json", doc);
            return doc;
        }
    }
    const auto doc = load(dir / "session.json");
    require(doc["state"] == "running" || doc["state"] == "intervention", "No agent session to finish");
    return wait_for(dir, "finish");
}

json stop(const fs::path& dir) {
    {
        Lock lock(dir / "lock");
        if (lock.held) {
            json doc = load(dir / "session.json");
            require(doc["state"] == "paused" || doc["state"] == "starting", "No active workload");
            doc["state"] = "stopped";
            event(doc, "session", "stopped");
            discard_data(dir);
            save(dir / "session.json", doc);
            return doc;
        }
    }
    return wait_for(dir, "cancel");
}

json intervene(const fs::path& dir, const Args& args) {
    require(args.size() == 4 && (args[3] == "allow" || args[3] == "deny"), "Expected intervene ID REVISION allow|deny");
    const auto file = dir / "session.json";
    json doc = load(file);
    require(doc["state"] == "intervention" && doc.at("intervention").at("revision") == args[2],
            "Stale intervention revision");
    require(active(dir), "Agent session is not running");
    save(dir / "decision", {{"revision", args[2]}, {"allow", args[3] == "allow"}});
    for (int i = 0; i < 200; ++i) {
        std::this_thread::sleep_for(25ms);
        doc = load(file);
        if (doc["state"] != "intervention" || doc.at("intervention").at("revision") != args[2]) return doc;
        if (!active(dir)) break;
    }
    return doc;
}
} // namespace supervisor
