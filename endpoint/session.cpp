#include "agent.hpp"
#include "configs.hpp"
#include "explorer.hpp"
#include "isolation.hpp"
#include "store.hpp"
#include "supervisor.hpp"
#include "tree.hpp"
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <set>
#include <stdexcept>
#include <thread>

namespace {
using namespace state;
using std::string;

// A session whose controller vanished is never left looking active. Interactive
// agent sessions keep their private workspace and wait for an explicit resume.
json observed(const fs::path& dir) {
    Lock lock(dir / "lock");
    json doc = load(dir / "session.json");
    if (!lock.held) return doc;
    const auto& now = doc["state"];
    if (doc.value("interactive", false) && (now == "running" || now == "intervention")) {
        doc["state"] = "paused";
        doc["message"] = "Controller closed";
        doc["connection"] = "disconnected";
        doc.erase("intervention");
        event(doc, "session", "paused");
        save(dir / "session.json", doc);
    } else if (const bool now_running = now == "running" || now == "starting";
               !doc.value("interactive", false) && (now_running || now == "applying")) {
        doc["state"] = "interrupted";
        doc["message"] = "Controller unavailable. Check unfinished operations before starting again.";
        event(doc, "session", "interrupted");
        // Nothing can continue an unfinished run, and its copy may be large.
        if (now_running) discard_data(dir);
        save(dir / "session.json", doc);
    } else if (now == "applying") {
        doc["state"] = "interrupted";
        doc["message"] = "Controller unavailable. Check unfinished operations before starting again.";
        event(doc, "session", "interrupted");
        save(dir / "session.json", doc);
    }
    return doc;
}

// Abandoned private data does not outlive the retention period. The audit record stays.
void expire(const fs::path& dir, const json& rules) {
    static const Args holding{"starting", "paused", "review", "failed", "interrupted", "conflict"};
    Lock lock(dir / "lock");
    if (!lock.held) return;
    const auto file = dir / "session.json";
    json doc = load(file);
    if (std::find(holding.begin(), holding.end(), doc.at("state").get<string>()) == holding.end()) return;
    const auto age = fs::file_time_type::clock::now() - fs::last_write_time(file);
    if (age < std::chrono::seconds(rules.at("retention_seconds").get<std::uint64_t>())) return;
    discard_data(dir);
    doc["state"] = "expired";
    doc["message"] = "Retention period ended";
    doc["connection"] = "disconnected";
    doc["changes"] = json::array();
    doc.erase("intervention");
    event(doc, "session", "expired");
    save(file, doc);
}

void sweep(const fs::path& home, const json& rules) {
    for (const auto& dir : store::sessions(home)) expire(dir, rules);
}

void populate(const fs::path& project) {
    fs::create_directory(project);
    for (int i = 0; i < 10; ++i) {
        auto dir = project / ("part-" + std::to_string(i));
        fs::create_directory(dir);
        for (int j = 0; j < 100; ++j) {
            std::ofstream out(dir / ("file-" + std::to_string(j) + ".txt"));
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out << "original " << i << ':' << j << '\n';
            out.close();
        }
    }
}

bool git_push(const Args& command) {
    if (command.empty()) return false;
    // Windows tool paths carry a drive, a .exe suffix, and any casing.
    auto name = fs::path(command.front()).stem().string();
    std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return std::tolower(c); });
    if (name == "git-push" || name == "git-send-pack") return true;
    if (name != "git") return false;
    for (size_t i = 1; i < command.size(); ++i) {
        const auto& token = command[i];
        if (token == "-C" || token == "-c" || token == "--git-dir" || token == "--work-tree" ||
            token == "--namespace" || token == "--config-env") {
            ++i;
        } else if (!token.starts_with('-')) {
            return token == "push" || token == "send-pack";
        }
    }
    return false;
}

void worker(const isolation::Job& job, json doc, json baseline) {
    const fs::path file = job.directory / "session.json";
    try {
        if (git_push(job.command)) {
            doc["gitPushDenied"] = true;
            event(doc, "git_push", "denied");
            throw std::runtime_error("Git push is prohibited in protected sessions");
        }
        auto result = isolation::run(job, [&] {
            doc["state"] = "running";
            event(doc, "launch", "protected");
            save(file, doc);
        });
        withheld(doc, baseline, job.rules);
        if (job.demo == "delete") {
            doc["denied"] = true;
            event(doc, "original_delete", "denied", job.folder == "all" ? "." : job.folder);
        }
        require(!fs::exists(job.directory / "cancel"), "Session stopped");
        propose(job.directory, doc, std::move(baseline), std::move(result), job.rules);
    } catch (const std::exception& error) {
        doc["state"] = fs::exists(job.directory / "cancel") ? "stopped" : "failed";
        doc["message"] = error.what();
        if (const auto* unavailable = dynamic_cast<const isolation::Unavailable*>(&error);
            unavailable && !unavailable->fix.empty())
            doc["fix"] = unavailable->fix;
        event(doc, "session", doc["state"].get<string>());
    }
    save(file, doc);
}

json start(const fs::path& home, const Args& args) {
    const bool demo = args.front() == "demo";
    isolation::Job job;
    auto rules = policy(home);
    sweep(home, rules);
    job.rules = rules;
    string id = random_id();
    job.directory = store::current(home) / id;
    if (demo) {
        require((args.size() == 2 || args.size() == 3) && (args[1] == "delete" || args[1] == "edit"), "Expected demo delete|edit [all|part-0..part-9]");
        job.demo = args[1];
        job.folder = args.size() == 3 ? args[2] : "all";
        require(job.folder == "all" || (job.folder.size() == 6 && job.folder.starts_with("part-") &&
                job.folder[5] >= '0' && job.folder[5] <= '9'), "Invalid demonstration folder");
        job.original = job.directory / "fixture";
    } else {
        require(args.size() >= 3 && fs::path(args[1]).is_absolute() && fs::path(args[2]).is_absolute(),
                "Expected start ABSOLUTE_PROJECT ABSOLUTE_EXECUTABLE [arguments]");
        job.original = project(home, args[1]);
        configs::preflight(home, job.original, job.rules);
        require(platform::executable_file(args[2]), "Executable unavailable");
        job.command.assign(args.begin() + 2, args.end());
        job.command[0] = fs::canonical(args[2]).string();
    }
    require(fs::create_directory(job.directory), "Failed to create private session");
    Lock lock(job.directory / "lock");
    require(lock.held, "Busy session");
    // A harness that wraps commands (see integrations/) may name itself; the executable is usually just a shell.
    string agent = demo ? "AgentProof Demo" : fs::path(args[2]).filename().string();
    if (const char* name = std::getenv("AGENTPROOF_AGENT"); !demo && name) {
        const string label = name;
        require(!label.empty() && label.size() <= 40 &&
                std::none_of(label.begin(), label.end(), [](unsigned char c) { return c < 0x20 || c == 0x7f; }),
                "AGENTPROOF_AGENT must be 1 to 40 printable bytes");
        agent = label;
    }
    json doc{{"id", id}, {"agent", agent},
             {"executable", demo ? "internal" : job.command[0]}, {"demo", job.demo}, {"project", job.original.string()},
             {"created", now()}, {"owner", platform::account()}, {"policy", rules["version"]}, {"state", "starting"},
             {"committed", json::array()}, {"pending", json::array()}, {"uncertain", ""}, {"denied", false},
             {"message", ""}, {"revision", ""}, {"changes", json::array()}, {"history", json::array()}};
    doc["backend"] = rules.at("backend");
    event(doc, "session", "starting");
    json baseline;
    try {
        isolation::preflight(job.rules);
        require(job.rules.at("backend") == "native", "Virtual machine policy requires an interactive session");
        if (demo) populate(job.original);
        baseline = configs::snapshot(home, job.original, job.directory / "lower", job.rules);
        doc["excluded"] = job.rules.at("exclude");
    } catch (const configs::Blocked&) {
        fs::remove_all(job.directory);
        throw;
    } catch (const std::exception& error) {
        discard_data(job.directory);
        doc["state"] = "failed";
        doc["message"] = error.what();
        if (const auto* unavailable = dynamic_cast<const isolation::Unavailable*>(&error);
            unavailable && !unavailable->fix.empty()) doc["fix"] = unavailable->fix;
        event(doc, "session", "failed");
        save(job.directory / "session.json", doc);
        return visible(std::move(doc));
    }
    save(job.directory / "baseline.json", baseline);
    save(job.directory / "job.json", {{"original", job.original.string()}, {"command", job.command},
                                      {"demo", job.demo}, {"folder", job.folder}, {"rules", job.rules}});
    save(job.directory / "session.json", doc);
    // The worker outlives this command and holds the session lock until it finishes.
    platform::detach({platform::program().string(), "__worker", job.directory.string()}, lock.handle);
    return visible(doc);
}

// The detached half of `start`, in the process `platform::detach` started.
int detached(const fs::path& home, const fs::path& dir) {
    try {
        require(dir == store::session(home, dir.filename().string()), "Invalid session worker");
        Lock lock(platform::inherited());
        isolation::Job job;
        job.directory = dir;
        const auto spec = load(dir / "job.json");
        job.original = spec.at("original").get<string>();
        job.command = spec.at("command").get<Args>();
        job.demo = spec.at("demo");
        job.folder = spec.at("folder");
        job.rules = spec.at("rules");
        auto baseline = load(dir / "baseline.json");
        fs::remove(dir / "job.json");
        fs::remove(dir / "baseline.json");
        worker(job, load(dir / "session.json"), std::move(baseline));
        fs::remove_all(dir / "lower");
        if (load(dir / "session.json")["state"] != "review") discard_data(dir);
        return 0;
    } catch (...) {
        return 1; // The next reader detects an abandoned, nonterminal session.
    }
}

void note_applied(json& doc, const std::set<string>& paths) {
    auto& applied = doc["applied"];
    for (const auto& item : doc["changes"])
        if (paths.contains(item.at("path").get_ref<const string&>()))
            applied.push_back({{"path", item.at("path")}, {"kind", item.at("kind")}, {"type", item.at("type")}});
}

// Documents whose text document_scan.py reads.
bool office(std::string_view path) {
    constexpr std::string_view suffixes[] = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".odt", ".ods", ".odp"};
    return std::any_of(std::begin(suffixes), std::end(suffixes), [path](std::string_view suffix) {
        return path.size() > suffix.size() && std::equal(suffix.rbegin(), suffix.rend(), path.rbegin(),
            [](char a, unsigned char b) { return a == std::tolower(b); });
    });
}

json review(const fs::path& dir, const Args& args) {
    require(load(dir / "session.json").at("state") == "review", "No review available");
    Lock session(dir / "lock", true);
    const fs::path file = dir / "session.json";
    json doc = load(file);
    require(doc["state"] == "review" && doc["owner"] == platform::account(), "Session is not awaiting your review");
    require(args.size() >= 3, "Missing review revision or path");
    const fs::path root = doc.at("project").get<string>();
    auto& changes = doc.at("changes");
    auto find_item = [&](const string& path) -> const json& {
        for (const auto& c : changes) if (c.at("path") == path) return c;
        throw std::runtime_error("Unknown change");
    };
    auto sealed = [&] {
        auto seal = load(dir / "seal.json");
        require(doc.at("revision") == digest(seal.dump()) && seal.at("session") == args[1] &&
                seal.at("owner") == platform::account() && seal.at("project") == root.string() &&
                seal.at("changes") == changes && seal.at("policy") == doc.at("policy"),
                "Review no longer matches the sealed proposal");
        return seal;
    };
    if (args[0] == "preview") {
        require(args.size() == 3, "Expected one change path");
        const auto& change = find_item(args[2]);
        auto result = tree::preview(root, dir / "staged", args[2]);
        if (change.at("type") == "file" && office(args[2])) {
            // Nobody can compare the bytes of a document, so its words are compared.
            const auto words = agent::helper("document_scan.py", {root.string(), (dir / "staged").string(), args[2]});
            for (const char* side : {"before", "after"}) {
                if (words.at(side).is_null()) continue;
                result[side] = words.at(side);
                result["document"] = true;
            }
        }
        // Where "Plan.txt" is also found as "plan.txt", a rename must not show the new file as the old one.
        if (change.at("kind") == "add") result["before"] = "";
        if (change.at("kind") == "delete") result["after"] = "";
        if (change.value("control", false)) {
            const auto seal = sealed();
            tree::unchanged(seal.at("original"), tree::snapshot(root, {}), {args[2]});
            require(tree::snapshot(dir / "staged", {}) == seal.at("staged"), "Stale configuration preview");
            doc["previews"][args[2]] = doc.at("revision");
            save(file, doc);
        }
        return result;
    }
    require(doc.at("revision") == args[2], "Stale approval revision");
    if (args[0] == "accept") {
        require(args.size() == 4, "Expected one change path");
        const auto& change = find_item(args[3]);
        require(change.at("rule") == "risk" && policy(platform::state_root()).at("danger") == "employee",
                "Operation requires a stronger policy decision");
        require(doc.contains("previews") && doc.at("previews").value(args[3], "") == args[2],
                "Preview this configuration revision before applying it");
        doc["accepted"][args[3]] = args[2];
        event(doc, "accept", "accept", args[3], true);
        save(file, doc);
        return visible(std::move(doc));
    }
    const Args selected(args.begin() + 3, args.end());
    if (selected.empty()) {
        doc["state"] = doc["committed"].empty() ? "rejected" : "applied";
        event(doc, "review", "rejected", ".", true);
        doc["history"].back()["rejected"] = changes.size();
    } else {
        Lock transaction(platform::state_root() / "apply.lock", true);
        const auto seal = sealed();
        auto rules = policy(platform::state_root());
        if (doc.contains("excluded")) configs::include_exclusions(rules, doc.at("excluded"));
        if (doc.at("demo") == "" && std::any_of(selected.begin(), selected.end(), configs::candidate)) {
            const auto project = configs::command(platform::state_root(), {"project", root.string()});
            configs::include_exclusions(rules, project.at("excluded"));
        }
        for (const auto& path : selected) {
            require(!git_metadata(path) && !git_metadata(root), "Git metadata is protected");
            const auto& item = find_item(path);
            const bool accepted = item.at("rule") == "risk" && doc.contains("accepted") &&
                                  doc.at("accepted").value(path, "") == args[2];
            require(!agent::protected_path(path, rules) && (item.at("rule") == "employee" || accepted),
                    "Operation requires a stronger policy decision");
            auto inspected = configs::inspect_change(dir, root, item);
            require(item.value("control", false) == !inspected.is_null(), "Changed configuration classification");
            if (!inspected.is_null()) {
                require(doc.contains("previews") && doc.at("previews").value(path, "") == args[2],
                        "Preview this configuration revision before applying it");
                require(accepted || !configs::dangerous(inspected.at("findings")), "Administrator approval required");
                require(inspected.at("findings") == item.at("findings"), "Configuration review is stale");
            }
        }
        const auto earlier = doc["committed"].size();
        doc["pending"] = selected;
        doc["state"] = "applying";
        event(doc, "review", "selected", ".", true);
        doc["history"].back()["selected"] = selected.size();
        doc["history"].back()["rejected"] = changes.size() - selected.size();
        save(file, doc);
        try {
            require(policy(platform::state_root())["version"] == doc["policy"], "Policy changed. Start a fresh review.");
            tree::apply(root, dir / "staged", seal.at("original"), seal.at("staged"), selected,
                [&](const string& path, bool applied) {
                    if (!applied) {
                        auto& pending = doc["pending"];
                        auto next = std::find(pending.begin(), pending.end(), json(path));
                        require(next != pending.end(), "Operation is outside this selection");
                        pending.erase(next);
                        doc["uncertain"] = path;
                    } else {
                        doc["committed"].push_back(path);
                        doc["uncertain"] = "";
                        event(doc, "apply", "committed", path, true);
                    }
                    save(file, doc);
                });
            doc["state"] = "applied";
        } catch (const std::exception& error) {
            // Every original is either as it was or replaced in full: what is left waits for another selection or a refusal.
            auto left = doc;
            try {
                auto original = seal.at("original");
                const auto current = tree::snapshot(root, {});
                const auto& staged = seal.at("staged").at("entries");
                std::set<string> done;
                for (auto i = earlier; i < doc["committed"].size(); ++i) {
                    const auto path = doc["committed"][i].get<string>();
                    const auto now = current.at("entries").find(path);
                    const auto wanted = staged.find(path);
                    const bool gone = now == current.at("entries").end();
                    require(gone == (wanted == staged.end()) &&
                            (gone || now->value("sha256", "") == wanted->value("sha256", "")), "Original changed: " + path);
                    if (gone) original["entries"].erase(path);
                    else original["entries"][path] = *now;
                    done.insert(path);
                }
                if (const auto path = doc["uncertain"].get<string>(); !path.empty()) tree::unchanged(original, current, {path});
                left["pending"] = json::array();
                left["uncertain"] = "";
                left["state"] = "review";
                event(left, "session", "conflict", "", true);
                if (!done.empty()) {
                    note_applied(left, done);
                    propose(dir, left, std::move(original), seal.at("staged"), rules);
                }
            } catch (const std::exception&) {
                doc["message"] = error.what();
                doc["state"] = "interrupted";
            }
            if (doc["state"] != "interrupted") {
                save(file, left);
                throw;
            }
        }
    }
    // Retain the outcome and affected paths, not a second full tree of discarded changes.
    if (const auto& committed = doc["committed"]; !committed.empty()) {
        note_applied(doc, {committed.begin(), committed.end()});
        doc["declined"] = changes.size() - selected.size();
    }
    changes.clear();
    doc.erase("previews");
    event(doc, "session", doc["state"].get<string>(), "", true);
    save(file, doc);
    discard_data(dir);
    return visible(doc);
}

json run(const fs::path& home, const Args& args) {
    // For agent harnesses: one protected command, answered only after the employee has decided.
    Args launch = args;
    launch.front() = "start";
    const auto dir = store::session(home, start(home, launch).at("id").get<string>());
    for (;;) {
        auto doc = observed(dir);
        const auto& state = doc.at("state");
        if (state == "review" && doc.at("changes").empty()) {
            return review(dir, {"decide", doc.at("id").get<string>(), doc.at("revision").get<string>()});
        }
        if (state != "starting" && state != "running" && state != "review" && state != "applying") {
            // A decision clears the change list; the agent still learns what the employee saw.
            json proposed = json::object();
            for (const auto& e : doc.at("history"))
                if (e.at("action") == "workspace" && e.at("outcome") == "proposed") proposed = e.at("files");
            auto result = visible(std::move(doc));
            result["proposed"] = std::move(proposed);
            return result;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
}

json dispatch(const Args& args) {
    require(!platform::privileged(), "Run as an ordinary user");
    require(!args.empty(), "Commands: start, run, demo, launch, create, attach, resume, finish, intervene, show, list, "
                           "preview, decide, stop, files, add, admit, discard, read, open, events, policy, connections, "
                           "configure, probe, analyzer, inventory, configs, storage");
    const auto& cmd = args.front();
    // Inference profiles and secrets belong to the broker; this process never sees credentials.
    if (cmd == "connections" || cmd == "configure" || cmd == "probe") return agent::broker(args);
    const auto home = platform::state_root();
    if (cmd == "policy") return policy(home);
    // The analysis model: the keys it gets are copied there from a connection and never come back.
    if (cmd == "analyzer") {
        Args rest{home.string()};
        rest.insert(rest.end(), args.begin() + 1, args.end());
        return agent::helper("analyzer.py", rest);
    }
    if (cmd == "storage") return store::command(home, args);
    if (cmd == "configs") return configs::command(home, Args(args.begin() + 1, args.end()));
    if (cmd == "inventory") return agent::inventory(home);
    if (cmd == "demo" || cmd == "start") return start(home, args);
    if (cmd == "run") return run(home, args);
    if (cmd == "create") {
        sweep(home, policy(home));
        return visible(supervisor::create(home, args));
    }
    if (cmd == "launch") {
        require(args.size() == 3, "Expected launch ABSOLUTE_PROJECT PROFILE_ID");
        sweep(home, policy(home));
        const auto id = supervisor::create(home, args).at("id").get<string>();
        platform::open_terminal({"attach", id});
        return {{"id", id}, {"launched", true}};
    }
    if (cmd == "list" || cmd == "events") {
        sweep(home, policy(home));
        json out = json::array();
        for (const auto& dir : store::sessions(home)) {
            auto d = observed(dir);
            if (cmd == "events") {
                for (auto& e : d.at("history")) out.push_back(std::move(e));
            } else out.push_back(visible(std::move(d)));
        }
        if (cmd == "events") {
            auto configs_log = configs::command(home, {"events"});
            for (auto& e : configs_log.at("events")) out.push_back(std::move(e));
        }
        const char* key = cmd == "events" ? "time" : "created";
        std::sort(out.begin(), out.end(), [key](const json& a, const json& b) { return a.at(key) > b.at(key); });
        return out;
    }
    require(args.size() >= 2, "Invalid session identifier");
    const auto dir = store::session(home, args[1]);
    if (cmd == "preview" || cmd == "accept" || cmd == "decide") return review(dir, args);
    if (cmd == "show") return visible(observed(dir));
    if (cmd == "disk" || cmd == "files" || cmd == "add" || cmd == "admit" || cmd == "discard" || cmd == "read" || cmd == "open") {
        observed(dir);
        return explorer::command(home, dir, args);
    }
    if (cmd == "attach") return visible(supervisor::attach(home, dir));
    if (cmd == "resume") {
        const auto doc = observed(dir);
        require(doc.value("interactive", false) && (doc["state"] == "paused" || doc["state"] == "starting"),
                "Session cannot be resumed");
        {
            Lock lock(dir / "lock");
            require(lock.held, "This session is already open in another terminal");
            auto rules = policy(home);
            configs::resume(dir, load(dir / "session.json"), rules);
        }
        platform::open_terminal({"attach", args[1]});
        return {{"id", args[1]}, {"launched", true}};
    }
    if (cmd == "finish") return visible(supervisor::finish(home, dir));
    if (cmd == "intervene") return visible(supervisor::intervene(dir, args));
    if (cmd == "stop") {
        auto doc = observed(dir);
        if (doc.value("interactive", false)) return visible(supervisor::stop(dir));
        require(doc["state"] == "starting" || doc["state"] == "running", "No active workload");
        save(dir / "cancel", true);
        Lock session(dir / "lock", true);
        return visible(load(dir / "session.json"));
    }
    throw std::runtime_error("Unknown command");
}
} // namespace

int main(int argc, char** argv) {
    try {
        platform::prepare();
        const auto all = platform::arguments(argc, argv);
        const Args args(all.begin() + 1, all.end());
        if (args.size() == 2 && args[0] == "__worker" && !platform::privileged())
            return detached(platform::state_root(), args[1]);
        auto result = dispatch(args);
        std::cout << result.dump() << '\n';
        return result.is_object() && result.value("state", "") == "interrupted" &&
               !args.empty() && args[0] == "decide" ? 1 : 0;
    } catch (const configs::Blocked& blocked) {
        std::cout << blocked.report.dump() << '\n';
        return 3;
    } catch (const std::exception& error) {
        json reply{{"error", error.what()}};
        if (const auto* unavailable = dynamic_cast<const isolation::Unavailable*>(&error);
            unavailable && !unavailable->fix.empty())
            reply["fix"] = unavailable->fix;
        std::cout << reply.dump(-1, ' ', false, json::error_handler_t::replace) << '\n';
        return 1;
    }
}
