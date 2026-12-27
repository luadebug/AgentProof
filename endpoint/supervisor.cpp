#include "supervisor.hpp"
#include "agent.hpp"
#include "configs.hpp"
#include "explorer.hpp"
#include "disk.hpp"
#include "isolation.hpp"
#include "store.hpp"
#include "tools.hpp"
#include "tree.hpp"
#include "workspace.hpp"

#include <chrono>
#include <optional>
#include <stdexcept>
#include <thread>

namespace supervisor {
namespace {
using namespace state;
using std::string;
using namespace std::chrono_literals;

bool active(const fs::path& dir) {
    Lock probe(dir / "lock");
    return !probe.held;
}

void record(json& doc, const json& events) {
    for (const auto& e : events) {
        const bool decided = e.at("action") == "intervention" && !e.value("automatic", true);
        event(doc, e.at("action"), e.at("outcome"), e.value("path", ""), decided);
        auto& last = doc["history"].back();
        for (const char* key : {"count", "kind", "automatic", "scope", "root", "entry", "family", "sha256", "rules", "tool"})
            if (e.contains(key)) last[key] = e.at(key);
        // The desktop tells the employee why the agent does not have it.
        if (e.at("action") == "mcp_tool")
            doc["hidden_tools"].push_back({{"tool", e.at("tool")}, {"reasons", e.at("reasons")}});
    }
}

// What the broker logged. DOC keeps how far that was read, so a resumed session does not repeat it.
bool record_broker(const fs::path& dir, json& doc) {
    auto offset = doc.value("broker_events", std::uint64_t{0});
    const auto events = agent::logged(dir, offset);
    if (events.empty()) return false;
    record(doc, events);
    doc["broker_events"] = offset;
    return true;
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
    disk::remove_folder(dir);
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
        require(fs::path(args[3]).is_absolute() && platform::executable_file(args[3]), "Executable unavailable");
        executable = fs::canonical(args[3]);
    } else {
        executable = isolation::omp();
    }
    // Refuse before anything is copied: the host must run the tier, and the tools must be safe to lend.
    isolation::preflight(rules);
    tools::resolve(rules, root);
    const auto id = random_id();
    const auto dir = store::current(home) / id;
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
        // Empty, so that a look for a key arrives as the name of that key and not only of the folder.
        for (const char* name : agent::key_folders) fs::create_directory(dir / "home" / name);
        save(dir / "launch.json", {{"model", model}, {"inference", !profile.empty()},
                                   {"command", custom ? json(Args(args.begin() + 4, args.end())) : json(nullptr)}});
        json doc{{"id", id}, {"agent", custom ? executable.filename().string() : "omp"},
                 {"executable", executable}, {"interactive", true}, {"demo", ""}, {"project", root.string()},
                 {"profile", profile}, {"model", model}, {"connection", "disconnected"},
                 {"backend", rules.at("backend")}, {"excluded", rules.at("exclude")},
                 {"created", now()}, {"owner", platform::account()}, {"policy", rules["version"]}, {"state", "starting"},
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
    std::optional<std::uint64_t> largest;
    auto rules = policy(home, &largest);
    configs::resume(dir, doc, rules);
    doc["excluded"] = rules.at("exclude");
    doc["policy"] = rules["version"];
    doc["backend"] = rules["backend"];
    for (const char* name : {"finish", "cancel", "decision", "request"}) fs::remove(dir / name);
    std::optional<platform::Console> console(std::in_place);
    const auto idle_limit = static_cast<double>(rules.at("idle_seconds").get<std::uint64_t>());
    const auto runtime_limit = std::chrono::duration<double>(rules.at("runtime_seconds").get<std::uint64_t>());
    const auto spent = std::chrono::duration<double>(doc.value("runtime", 0.0));

    string outcome, message, fix;
    if (spent >= runtime_limit) {
        outcome = "review";
        message = "Session time limit reached";
    }
    // A session that was given more space keeps it, within what the administrator allows now.
    auto size = std::max(rules.at("workspace_mib").get<std::uint64_t>(), doc.value("workspace_mib", std::uint64_t{0}));
    if (largest) size = std::min(size, *largest);
    const auto quota = std::make_shared<workspace::Quota>(size << 20, largest ? *largest << 20 : UINT64_MAX);
    json pending_events = json::array();
    {
        std::optional<agent::Connection> connection;
        std::optional<workspace::Filesystem> filesystem, private_home;
        std::optional<isolation::Agent> sandbox;
        std::optional<disk::Mirror> disk_view;
        fs::remove(dir / "disk-status");
        std::vector<std::unique_ptr<isolation::Agent>> windows; // programs the employee opened files with
        tools::Mounts kit;
        // Without time left the agent does not start, but the employee's edits on the session disk still have to arrive.
        const bool runs = outcome.empty();
        if (runs || fs::exists(dir / "disk.json")) try {
            if (runs) {
                isolation::preflight(rules);
                kit = tools::resolve(rules, doc.at("project").get<string>());
                if (!doc.at("profile").get<string>().empty()) connection.emplace(doc.at("profile").get<string>(), dir);
            }
            isolation::private_mounts();
            const auto baseline = load(dir / "baseline.json");
            filesystem.emplace(dir / "workspace", doc.at("project").get<string>(), baseline.at("entries"), dir / "mnt",
                               rules.at("delete") == "employee", rules, quota);
            fs::create_directory(dir / "home-mnt");
            private_home.emplace(dir / "home", dir / "home-mnt", quota);
            if (runs) sandbox.emplace(isolation::Launch{dir, doc, rules, resumed, kit});
        } catch (const std::exception& error) {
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
            std::this_thread::sleep_for(50ms);
            if (!started) {
                try {
                    started = sandbox->started();
                } catch (const std::exception& error) {
                    outcome = "paused";
                    message = error.what();
                    break;
                }
                if (started) {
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
            if (sandbox->exited()) {
                outcome = started ? "review" : "paused";
                if (!started) message = isolation::setup_failed;
                break;
            }
            const auto now = std::chrono::steady_clock::now();
            if (!started && now - launched > isolation::setup_timeout()) {
                outcome = "paused";
                message = isolation::setup_failed;
                break;
            }
            if (started) {
                // Activity before the sandbox reported readiness (a guest boot) is not idleness.
                // An open window may hold work that is not saved yet.
                const auto touched = windows.empty() ? std::max({filesystem->active(), private_home->active(), began}) : now;
                auto idle = std::chrono::duration<double>(now - touched).count();
                if (const auto tty = console->idle()) idle = std::min(idle, *tty);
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
                    if (!filesystem->decide(revision, allow) && !private_home->decide(revision, allow) && connection)
                        connection->answer(revision, allow, decision.at("always").get<bool>());
                } catch (const std::exception&) {
                }
                fs::remove(dir / "decision");
            }
            explorer::serve(dir, doc, *quota, [&](const string& path) {
                require(started, "Wait until the session has started");
                windows.push_back(std::make_unique<isolation::Agent>(
                    isolation::Launch{dir, doc, rules, resumed, kit, isolation::viewer(rules, path)}));
            });
            if (started && !disk_view && fs::exists(dir / "disk.json"))
                disk_view.emplace(dir, doc, rules, *filesystem);
            if (disk_view) disk_view->poll();
            std::erase_if(windows, [](const auto& window) {
                try {
                    window->started();
                    return window->exited();
                } catch (const std::exception&) {
                    return true; // Its limits are not confirmed, so it never ran.
                }
            });
            bool dirty = false;
            auto prompt = filesystem->prompt();
            auto home_prompt = private_home->prompt();
            if (!prompt || (home_prompt && shown == home_prompt->revision)) prompt = std::move(home_prompt);
            const auto question = connection && !prompt ? connection->question() : json();
            if (!question.is_null()) {
                if (shown != question.at("revision").get<string>()) {
                    shown = question.at("revision").get<string>();
                    doc["state"] = "intervention";
                    doc["intervention"] = {{"kind", "phrase"}, {"paths", json::array()}, {"count", 1},
                                           {"findings", json::array()}};
                    doc["intervention"].update(question);
                    dirty = true;
                }
            } else if (prompt) {
                if (shown != prompt->revision || shown_count != prompt->count) {
                    shown = prompt->revision;
                    shown_count = prompt->count;
                    doc["state"] = "intervention";
                    doc["intervention"] = {{"kind", prompt->kind}, {"paths", prompt->paths},
                                           {"count", prompt->count}, {"revision", prompt->revision},
                                           {"findings", std::move(prompt->findings)}};
                    doc["intervention"].update(prompt->detail);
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
            if (connection && record_broker(dir, doc)) dirty = true;
            if (std::lock_guard accounting(quota->mutex); quota->limit >> 20 != size) {
                size = quota->limit >> 20;
                doc["workspace_mib"] = size;
                dirty = true;
            }
            if (dirty) save(file, doc);
        }
        if (sandbox) {
            // Unblock any operation waiting for a decision, then end the whole sandbox.
            filesystem->close();
            private_home->close();
            windows.clear();
            sandbox.reset();
        }
        if (!disk_view && outcome == "review" && fs::exists(dir / "disk.json"))
            disk_view.emplace(dir, doc, rules, *filesystem);
        if (disk_view && outcome == "review" && !disk_view->finish()) {
            outcome = "paused";
            message = "Session disk has pending changes";
        }
        disk_view.reset();
        console.reset();
        if (started)
            doc["runtime"] = std::chrono::duration<double>(spent + (std::chrono::steady_clock::now() - began)).count();
        for (auto* source : {&filesystem, &private_home}) {
            if (!*source) continue;
            (*source)->close();
            for (auto& e : (*source)->drain()) pending_events.push_back(std::move(e));
        }
    }
    record(doc, pending_events);
    record_broker(dir, doc);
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
            require(!fs::exists(dir / "disk.json"), "Resume the session to synchronize the disk");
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
    // `always` allows this text and everything like it until the session ends.
    require(args.size() == 4 && (args[3] == "allow" || args[3] == "deny" || args[3] == "always"),
            "Expected intervene ID REVISION allow|deny|always");
    const auto file = dir / "session.json";
    json doc = load(file);
    require(doc["state"] == "intervention" && doc.at("intervention").at("revision") == args[2],
            "Stale intervention revision");
    require(args[3] != "always" || doc.at("intervention").at("kind") == "phrase", "This decision is made every time");
    require(active(dir), "Agent session is not running");
    save(dir / "decision", {{"revision", args[2]}, {"allow", args[3] != "deny"}, {"always", args[3] == "always"}});
    for (int i = 0; i < 200; ++i) {
        std::this_thread::sleep_for(25ms);
        doc = load(file);
        if (doc["state"] != "intervention" || doc.at("intervention").at("revision") != args[2]) return doc;
        if (!active(dir)) break;
    }
    return doc;
}
} // namespace supervisor
