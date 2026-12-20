#include "supervisor.hpp"
#include "agent.hpp"
#include "tree.hpp"
#include "workspace.hpp"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <fcntl.h>
#include <fstream>
#include <linux/landlock.h>
#include <optional>
#include <poll.h>
#include <sched.h>
#include <stdexcept>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>
#include <unistd.h>

namespace supervisor {
namespace {
using namespace state;
using std::string;
using namespace std::chrono_literals;

fs::path bin() { return fs::read_symlink("/proc/self/exe").parent_path(); }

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

std::vector<string> sandbox(const fs::path& dir, const json& doc, bool resumed) {
    const char* term = getenv("TERM");
    string terminal = term && *term && string(term).find_first_not_of(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == string::npos ? term : "xterm-256color";
    std::vector<string> args{BWRAP, "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent",
        "--cap-drop", "ALL", "--clearenv",
        "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/home/agent", "--setenv", "USER", "agent",
        "--setenv", "LANG", "C.UTF-8", "--setenv", "TERM", terminal, "--setenv", "COLORTERM", "truecolor",
        // No Git transport, not even file://; the network namespace holds only loopback.
        "--setenv", "GIT_ALLOW_PROTOCOL", "", "--setenv", "GIT_TERMINAL_PROMPT", "0",
        "--setenv", "GIT_OPTIONAL_LOCKS", "0", "--setenv", "GIT_CONFIG_NOSYSTEM", "1",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
        "--ro-bind", dir / "passwd", "/etc/passwd",
        "--proc", "/proc", "--dev", "/dev", "--size", "268435456", "--tmpfs", "/tmp",
        "--bind", dir / "home", "/home/agent",
        "--bind", dir / "mnt", "/work", "--chdir", "/work",
        "--ro-bind", bin() / "agentproof-guard", "/guard",
        "--ro-bind", bin() / "launch.py", "/launch.py", "--ro-bind", bin() / "bridge.py", "/bridge.py",
        "--ro-bind", bin() / "system.md", "/system.md", "--ro-bind", dir / "launch.json", "/launch.json",
        "--ro-bind", doc.at("executable").get<string>(), "/agent"};
    if (fs::exists("/lib64")) args.insert(args.end(), {"--ro-bind", "/lib64", "/lib64"});
    if (!doc.at("profile").get<string>().empty())
        args.insert(args.end(), {"--bind", dir / "api", "/run/inference.sock"});
    if (resumed) args.insert(args.end(), {"--setenv", "AGENTPROOF_RESUME", "1"});
    args.insert(args.end(), {"--", "/guard", "--agent", "/usr/bin/python3", "-I", "/launch.py"});
    return args;
}

pid_t spawn(std::vector<string> args, int handshake) {
    std::vector<char*> argv;
    for (auto& arg : args) argv.push_back(arg.data());
    argv.push_back(nullptr);
    const pid_t parent = getpid();
    const pid_t child = fork();
    check(child >= 0, "Sandbox launcher");
    if (!child) {
        // The terminal stays on 0-2; descriptor 3 carries only the guard's handshake.
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent || dup2(handshake, 3) != 3 ||
            close_range(4, ~0U, 0))
            _exit(125);
        for (int s : {SIGINT, SIGQUIT, SIGTSTP}) signal(s, SIG_DFL);
        char path[] = "PATH=/usr/bin:/bin";
        char* env[] = {path, nullptr};
        execve(BWRAP, argv.data(), env);
        _exit(125);
    }
    return child;
}

void ignore(int) {}

void record(json& doc, const json& events) {
    for (const auto& e : events) {
        const bool decided = e.at("action") == "intervention" && !e.value("automatic", true);
        event(doc, e.at("action"), e.at("outcome"), e.at("path"), decided);
        auto& last = doc["history"].back();
        for (const char* key : {"count", "kind", "automatic"})
            if (e.contains(key)) last[key] = e.at(key);
    }
}

// Seal the private workspace as an ordinary review proposal.
void seal(const fs::path& dir, json& doc, const json& rules) {
    fs::remove_all(dir / "staged");
    fs::create_directory(dir / "staged");
    tree::snapshot(dir / "workspace", dir / "staged");
    auto proposal = tree::snapshot(dir / "staged", {});
    auto baseline = load(dir / "baseline.json");
    propose(dir, doc, std::move(baseline), std::move(proposal), rules);
    doc["connection"] = "disconnected";
    fs::remove_all(dir / "workspace");
    fs::remove_all(dir / "home");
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
    const auto rules = policy(home);
    const auto root = project(home, args[1]);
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
        fs::create_directory(dir / "workspace");
        auto baseline = tree::snapshot(root, dir / "workspace");
        const auto& entries = baseline.at("entries");
        for (const auto& [name, entry] : entries.items()) {
            if (!name.ends_with("/HEAD")) continue;
            auto folder = fs::path(name).parent_path();
            require(folder.filename() == ".git" || !entries.contains((folder / "refs").native()) ||
                    !entries.contains((folder / "objects").native()), "Nested bare Git repository is not a project");
        }
        save(dir / "baseline.json", baseline);
        fs::create_directory(dir / "home");
        fs::create_directory(dir / "mnt");
        write_text(dir / "passwd", "agent:x:" + std::to_string(getuid()) + ":" + std::to_string(getgid()) +
                                       ":agent:/home/agent:/usr/bin/bash\n");
        save(dir / "launch.json", {{"model", model}, {"inference", !profile.empty()},
                                   {"command", custom ? json(Args(args.begin() + 4, args.end())) : json(nullptr)}});
        json doc{{"id", id}, {"agent", custom ? executable.filename().string() : "omp"},
                 {"executable", executable}, {"interactive", true}, {"demo", ""}, {"project", root.string()},
                 {"profile", profile}, {"model", model}, {"connection", "disconnected"},
                 {"created", now()}, {"owner", getuid()}, {"policy", rules["version"]}, {"state", "starting"},
                 {"committed", json::array()}, {"pending", json::array()}, {"uncertain", ""}, {"denied", false},
                 {"message", ""}, {"revision", ""}, {"changes", json::array()}, {"history", json::array()}};
        event(doc, "session", "starting");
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
    const auto rules = policy(home);
    doc["policy"] = rules["version"];
    for (const char* name : {"finish", "cancel", "decision"}) fs::remove(dir / name);
    // Ctrl+C and Ctrl+Z belong to the agent's TUI, never to the controller.
    for (int s : {SIGINT, SIGQUIT, SIGTSTP}) signal(s, ignore);

    string outcome, message;
    json pending_events = json::array();
    {
        std::optional<agent::Connection> connection;
        std::optional<workspace::Filesystem> filesystem;
        pid_t child = -1;
        int channel[2] = {-1, -1};
        try {
            if (syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION) < 5)
                throw std::runtime_error("Landlock ABI 5 or later required");
            if (!doc.at("profile").get<string>().empty()) connection.emplace(doc.at("profile").get<string>(), dir);
            private_namespace();
            const auto baseline = load(dir / "baseline.json");
            filesystem.emplace(dir / "workspace", doc.at("project").get<string>(), baseline.at("entries"), dir / "mnt",
                               rules.at("delete") == "employee");
            check(pipe2(channel, O_CLOEXEC) == 0, "Guard handshake");
            child = spawn(sandbox(dir, doc, resumed), channel[1]);
            close(channel[1]);
            channel[1] = -1;
        } catch (const std::exception& error) {
            if (channel[0] >= 0) close(channel[0]);
            if (channel[1] >= 0) close(channel[1]);
            outcome = "paused";
            message = error.what();
        }
        bool started = false;
        const auto launched = std::chrono::steady_clock::now();
        std::optional<string> shown;
        std::size_t shown_count = 0;
        while (outcome.empty()) {
            pollfd in{channel[0], POLLIN, 0};
            const int n = poll(&in, started ? 0 : 1, 50);
            if (started) std::this_thread::sleep_for(50ms);
            if (!started && n > 0 && (in.revents & (POLLIN | POLLHUP))) {
                char marker = 0;
                if (read(channel[0], &marker, 1) == 1 && marker == 'R') {
                    started = true;
                    doc["state"] = "running";
                    doc["message"] = "";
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
                    message = "Sandbox or Landlock setup failed before execution";
                }
                break;
            }
            if (!started && std::chrono::steady_clock::now() - launched > 30s) {
                outcome = "paused";
                message = "Sandbox or Landlock setup failed before execution";
                break;
            }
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
                    filesystem->decide(decision.at("revision").get<string>(), decision.at("allow").get<bool>());
                } catch (const std::exception&) {
                }
                fs::remove(dir / "decision");
            }
            bool dirty = false;
            if (auto prompt = filesystem->prompt()) {
                if (shown != prompt->revision || shown_count != prompt->count) {
                    shown = prompt->revision;
                    shown_count = prompt->count;
                    doc["state"] = "intervention";
                    doc["intervention"] = {{"kind", prompt->kind}, {"paths", prompt->paths},
                                           {"count", prompt->count}, {"revision", prompt->revision}};
                    dirty = true;
                }
            } else if (doc["state"] == "intervention") {
                shown.reset();
                doc["state"] = "running";
                doc.erase("intervention");
                dirty = true;
            }
            auto events = filesystem->drain();
            if (!events.empty()) {
                record(doc, events);
                dirty = true;
            }
            if (dirty) save(file, doc);
        }
        if (child > 0) {
            kill(child, SIGKILL);
            while (waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
        }
        if (channel[0] >= 0) close(channel[0]);
        if (filesystem) {
            filesystem->close();
            pending_events = filesystem->drain();
        }
    }
    record(doc, pending_events);
    doc.erase("intervention");
    try {
        if (outcome == "review") {
            seal(dir, doc, rules);
        } else if (outcome == "stopped") {
            doc["state"] = "stopped";
            doc["connection"] = "disconnected";
            event(doc, "session", "stopped");
            discard_data(dir);
        } else {
            doc["state"] = "paused";
            doc["message"] = message;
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
