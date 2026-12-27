#include "disk.hpp"
#include "agent.hpp"
#include "configs.hpp"
#include "explorer.hpp"
#include "tree.hpp"
#include <algorithm>
#include <thread>

namespace disk {
namespace {
using namespace std::chrono_literals;
using std::string;

fs::path path_for(const fs::path& dir) {
    return fs::canonical(platform::home()) / ("AgentProof-" + dir.filename().string());
}

json identity(const fs::path& folder) {
    require(platform::private_directory(folder), "Session disk is unavailable");
    return tree::version(folder.parent_path(), folder.filename().string()).at("id");
}

const json* lookup(const auto& entries, const string& name) {
    const auto it = entries.find(name);
    return it == entries.end() ? nullptr : &it->second;
}

string hash(const json* file) {
    return file ? file->value("sha256", "directory") : "absent";
}

bool locked(const fs::path& file) {
    const auto name = file.filename().string();
    return fs::exists(file.parent_path() / (".~lock." + name + "#")) || fs::exists(file.parent_path() / ("~$" + name));
}

// The path is private, but the content of a file being checked may already have changed in its editor.
void stage_file(const fs::path& root, const string& name, const json& expected, const fs::path& stage) {
    fs::create_directories((stage / name).parent_path());
    if (expected.at("type") == "directory") fs::create_directory(stage / name);
    else require(tree::version(root, name, nullptr, stage) == expected, "File changed while copying");
}
} // namespace

json enable(const fs::path& dir, const json& doc) {
    require(doc.at("state") == "running" || doc.at("state") == "intervention", "Start or resume the session to open files");
    const auto folder = path_for(dir);
    if (!fs::exists(dir / "disk.json")) {
        require(!within(folder, doc.at("project").get<string>()) && !fs::exists(fs::symlink_status(folder)),
                "Choose a project outside the session disk");
        platform::create_private(folder);
        fs::create_directory(dir / "disk-base");
        save(dir / "disk.json", identity(folder));
    }
    require(identity(folder) == load(dir / "disk.json"), "Session disk was replaced");
    return json::object();
}

json location(const fs::path& dir, bool show) {
    for (int i = 0; i < 8000; ++i) {
        if (fs::exists(dir / "disk-status")) {
            const auto status = load(dir / "disk-status");
            require(!status.contains("error"), status.value("error", ""));
            const auto folder = path_for(dir);
            require(identity(folder) == load(dir / "disk.json"), "Session disk was replaced");
            if (show) agent::helper("disk.py", {"show", folder.string()});
            return {{"folder", folder.string()}};
        }
        require(fs::exists(dir / "disk.json"), "Session disk is unavailable");
        std::this_thread::sleep_for(25ms);
    }
    throw std::runtime_error("The session does not answer");
}

void remove_folder(const fs::path& dir) {
    if (!fs::exists(dir / "disk.json")) return;
    const auto folder = path_for(dir);
    if (fs::exists(fs::symlink_status(folder))) {
        require(identity(folder) == load(dir / "disk.json"), "Session disk was replaced");
        fs::remove_all(folder);
    }
    fs::remove(dir / "disk.json");
    fs::remove(dir / "disk-status");
    fs::remove_all(dir / "disk-base");
    fs::remove_all(dir / "disk-check");
}

Mirror::Mirror(const fs::path& dir, const json& doc, const json& rules, workspace::Filesystem& workspace)
    : dir(dir), folder(path_for(dir)), copy(dir / "workspace"), base(dir / "disk-base"), stage(dir / "disk-check"),
      home(platform::state_root()), project(doc.at("project")), rules(rules), workspace(workspace) {
    this->rules["git_history"] = false;
}

Mirror::~Mirror() {
    if (task.valid()) task.wait();
}

void Mirror::poll() {
    if (task.valid()) {
        if (task.wait_for(0ms) != std::future_status::ready) return;
        task.get();
        next = std::chrono::steady_clock::now() + 500ms;
    }
    if (std::chrono::steady_clock::now() >= next)
        task = std::async(std::launch::async, [this] { return sync(false); });
}

bool Mirror::finish() {
    if (task.valid()) task.get();
    return sync(true);
}

void Mirror::scan(const fs::path& root, Entries& entries, std::set<string>& busy) {
    Entries fresh;
    tree::Limits limits(rules);
    std::uint64_t bytes = 0;
    for (fs::recursive_directory_iterator it(root), end; it != end; ++it) {
        const auto rel = it->path().lexically_relative(root);
        const auto name = rel.generic_string(), leaf = rel.filename().string();
        const auto status = it->symlink_status();
        if (!fs::is_directory(status) && !fs::is_regular_file(status)) {
            busy.insert(name);
            it.disable_recursion_pending();
            continue;
        }
        if (agent::protected_path(rel, rules) || git_metadata(rel) || leaf.starts_with(".fuse_hidden") ||
            leaf == ".DS_Store" || leaf == "Thumbs.db" || leaf.starts_with(".~lock.") || leaf.starts_with("~$")) {
            it.disable_recursion_pending();
            continue;
        }
        require(it.depth() < 128, "Project directory nesting exceeds 128 levels");
        limits.entry(fresh.size());
        if (fs::is_regular_file(status)) limits.file(bytes, it->file_size());
        fresh.emplace(name, tree::version(root, name, lookup(entries, name)));
    }
    entries.swap(fresh);
}

bool Mirror::sync(bool final) {
    try {
        require(identity(folder) == load(dir / "disk.json"), "Session disk was replaced");
        std::set<string> busy, paths;
        scan(folder, employee, busy);
        scan(copy, agent, busy);
        if (initial) scan(base, common, busy);
        for (const auto* entries : {&agent, &employee, &common})
            for (const auto& [name, _] : *entries) paths.insert(name);

        struct Change {
            string name, signature;
            bool to_agent, to_employee;
            string conflict;
        };
        std::vector<Change> changes;
        std::map<string, fs::path> held;
        bool complete = busy.empty();
        if (fs::is_directory(dir / "arrivals")) for (const auto& place : fs::directory_iterator(dir / "arrivals")) {
            if (!fs::exists(place.path() / "item.json")) continue;
            const auto item = load(place.path() / "item.json");
            if (item.contains("disk")) {
                const auto& name = item.at("path").get_ref<const string&>();
                held[name] = place.path();
                paths.insert(name);
            }
        }
        fs::remove_all(stage);
        const auto check = stage / "tree";
        fs::create_directories(check);
        bool inspect = false;
        for (const auto& name : paths) {
            const auto* mine = lookup(employee, name);
            const auto* theirs = lookup(agent, name);
            const auto* old = lookup(common, name);
            const auto a = hash(mine), b = hash(theirs), c = hash(old);
            const auto signature = a + ":" + b;
            if (held.contains(name)) {
                const auto place = held.at(name);
                const auto item = load(place / "item.json");
                if (item.value("isolated", false)) {
                    // The unapproved version exists only in arrivals. Do not overwrite a newer edit on either side.
                    if (!fs::exists(place / "decision")) { complete = false; continue; }
                    if (load(place / "decision") == "discard") {
                        fs::remove_all(place);
                        continue;
                    }
                    if (busy.contains(name) || locked(folder / name) || a != c || b != c) {
                        fs::remove(place / "decision");
                        complete = false;
                        continue;
                    }
                    const auto version = tree::version(place / "tree", name);
                    require(item.at("checked") == hash(&version), "File changed while copying");
                    stage_file(place / "tree", name, version, check);
                    changes.push_back({name, signature, true, true, {}});
                    inspect = true;
                    continue;
                }
                if (item.at("disk") != signature) {
                    fs::remove_all(place);
                    held.erase(name);
                }
            }
            if (final && (locked(folder / name) || locked(copy / name))) complete = false;
            if (a == c && b == c) {
                pending.erase(name);
                continue;
            }
            if (busy.contains(name) || locked(folder / name) || locked(copy / name)) {
                complete = false;
                continue;
            }
            if (!initial && !final && pending[name] != signature) {
                pending[name] = signature;
                complete = false;
                continue;
            }
            if (held.contains(name) && !fs::exists(held.at(name) / "decision")) {
                const auto item = load(held.at(name) / "item.json");
                const auto due = retry.find(name);
                // The model may be back. Its answer lets the file through without the employee.
                if (item.at("level") != "doubt" || !explorer::unanswered(item.at("findings")) ||
                    (!final && due != retry.end() && std::chrono::steady_clock::now() < due->second)) {
                    complete = false;
                    continue;
                }
            }
            const bool concurrent = a != b && a != c && b != c;
            // A deletion concurrent with an edit never wins over saved work.
            const bool use_mine = concurrent ? mine != nullptr : a != c;
            const auto* source = use_mine ? mine : theirs;
            Change change{name, signature, use_mine && a != b, !use_mine && a != b, {}};
            if (source) {
                stage_file(use_mine ? folder : copy, name, *source, check);
                inspect |= source->contains("sha256");
            }
            if (concurrent && mine && theirs) {
                require(mine->contains("sha256") && theirs->contains("sha256"), "File and folder conflict");
                stage_file(copy, name, *theirs, stage / "agent");
                if (old && old->contains("sha256") && agent::helper("disk.py", {"merge", (base / name).string(),
                        (check / name).string(), (stage / "agent" / name).string()}).at("merged").get<bool>()) {
                    change.to_employee = true;
                } else {
                    const fs::path file(name);
                    const auto sibling = file.parent_path() / (file.stem().string() + " (AgentProof " + b.substr(0, 8) + ")" + file.extension().string());
                    change.conflict = sibling.generic_string();
                    require(!paths.contains(change.conflict) || (hash(lookup(agent, change.conflict)) == b &&
                            hash(lookup(employee, change.conflict)) == b), "This name is already taken");
                    fs::rename(stage / "agent" / name, check / sibling);
                }
            }
            changes.push_back(std::move(change));
        }
        std::map<string, json> findings;
        if (inspect) {
            const auto result = configs::command(home, {"arrive", check.string(), project});
            for (const auto& hit : result.at("findings")) findings[hit.at("relative").get<string>()].push_back(hit);
        }
        // The paths are already sorted. Remove children before directories, then create parents first.
        const auto additions = std::stable_partition(changes.begin(), changes.end(),
            [&](const auto& change) { return !fs::exists(check / change.name); });
        std::reverse(changes.begin(), additions);
        for (const auto& change : changes) {
            const auto& name = change.name;
            if (locked(folder / name) || locked(copy / name)) { complete = false; continue; }
            auto hits = findings.contains(name) ? std::move(findings.at(name)) : json::array();
            if (findings.contains(change.conflict)) for (auto hit : findings.at(change.conflict)) {
                hit["relative"] = name;
                hits.push_back(std::move(hit));
            }
            const auto level = explorer::level(hits);
            const auto* mine = lookup(employee, name);
            const auto* theirs = lookup(agent, name);
            const auto* old = lookup(common, name);
            // A long model request must not publish a version an editor has already replaced.
            auto current = [&](const fs::path& root, const json* entry) {
                if (!entry) return !fs::exists(fs::symlink_status(root / name));
                const auto latest = tree::version(root, name, entry);
                return hash(&latest) == hash(entry);
            };
            if (!current(folder, mine) || !current(copy, theirs)) { complete = false; continue; }
            const bool exists = fs::exists(check / name);
            const auto candidate = exists ? tree::version(check, name) : json();
            const auto* after = exists ? &candidate : nullptr;
            const bool withheld = level == "danger" || level == "doubt";
            if (withheld) retry[name] = std::chrono::steady_clock::now() + 20s;
            else retry.erase(name);
            if (held.contains(name) && !fs::exists(held.at(name) / "decision")) {
                if (withheld) {
                    const auto file = held.at(name) / "item.json";
                    auto item = load(file);
                    if (item.at("findings") != hits) {
                        item["findings"] = hits;
                        item["level"] = level;
                        save(file, item);
                    }
                    complete = false;
                    continue;
                }
            } else if (held.contains(name)) {
                const auto place = held.at(name);
                if (load(place / "decision") == "discard") {
                    // Rejecting a transfer restores the last common version on the side that changed.
                    if (change.to_agent) tree::publish(folder, name, mine, base, old);
                    else workspace.publish(copy, name, theirs, base, old);
                    fs::remove_all(place);
                    continue;
                }
                const auto item = load(place / "item.json");
                require(policy(home).at("danger") == "employee" && item.at("checked") == hash(after),
                        "Operation requires a stronger policy decision");
                if (item.at("findings") != hits && withheld) {
                    auto updated = item;
                    updated["findings"] = hits;
                    updated["level"] = level;
                    save(place / "item.json", updated);
                    fs::remove(place / "decision");
                    complete = false;
                    continue;
                }
                configs::command(home, {"admit", (place / "item.json").string()});
            } else if (withheld) {
                const auto key = random_id();
                const auto place = dir / "arrivals" / key;
                stage_file(check, name, candidate, place / "tree");
                // A file that only waits for the model stays with the employee.
                const bool isolate = (level == "danger" || !explorer::unanswered(hits)) &&
                                     change.to_agent && !change.to_employee && change.conflict.empty() &&
                                     hash(theirs) == hash(old) && mine && hash(mine) == hash(after);
                if (isolate) {
                    // Restore the checked revision, or remove a new drop, only if the source still matches.
                    tree::publish(folder, name, mine, base, old, true);
                }
                save(place / "item.json", {{"path", name}, {"key", key}, {"level", level}, {"findings", hits},
                    {"disk", change.signature}, {"checked", hash(after)}, {"outgoing", !change.to_agent},
                    {"isolated", isolate}, {"time", now()}});
                complete = false;
                continue;
            }
            if (!change.conflict.empty() && !paths.contains(change.conflict)) {
                const auto saved = tree::version(check, change.conflict);
                workspace.publish(copy, change.conflict, nullptr, check, &saved);
                tree::publish(folder, change.conflict, nullptr, check, &saved, true);
                tree::publish(base, change.conflict, nullptr, check, &saved);
                common[change.conflict] = tree::version(base, change.conflict);
            }
            if (change.to_agent) workspace.publish(copy, name, theirs, check, after);
            if (change.to_employee) tree::publish(folder, name, mine, check, after, true);
            if (hash(after) != hash(old)) {
                tree::publish(base, name, old, check, after);
                if (after) common[name] = tree::version(base, name);
                else common.erase(name);
            }
            if (held.contains(name)) fs::remove_all(held.at(name));
            pending.erase(name);
        }
        fs::remove_all(stage);
        if (final && complete) {
            scan(folder, employee, busy);
            scan(copy, agent, busy);
            complete = busy.empty() && common.size() == employee.size() && common.size() == agent.size();
            for (const auto& [name, entry] : common) {
                if (hash(&entry) != hash(lookup(employee, name)) || hash(&entry) != hash(lookup(agent, name)) ||
                    locked(folder / name) || locked(copy / name)) complete = false;
            }
        }
        if (initial || fs::exists(dir / "disk-error")) {
            fs::remove(dir / "disk-error");
            save(dir / "disk-status", json::object());
        }
        initial = false;
        return complete;
    } catch (const std::exception& error) {
        save(dir / "disk-error", {{"error", error.what()}});
        if (initial) save(dir / "disk-status", {{"error", error.what()}});
        return false;
    }
}
} // namespace disk
