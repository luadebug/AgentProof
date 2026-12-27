#include "state.hpp"
#include "agent.hpp"
#include "configs.hpp"
#include "disk.hpp"
#include "store.hpp"
#include "tools.hpp"
#include "tree.hpp"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <ctime>
#include <fstream>
#include <thread>
#include <openssl/sha.h>
#include <stdexcept>

namespace state {
namespace {
std::string hex(const unsigned char* data, size_t size) {
    constexpr char digits[] = "0123456789abcdef";
    std::string text;
    for (size_t i = 0; i < size; ++i) {
        text += digits[data[i] >> 4];
        text += digits[data[i] & 15];
    }
    return text;
}
} // namespace

bool within(const fs::path& path, const fs::path& base) {
    const auto relative = path.lexically_relative(base);
    return !relative.empty() && *relative.begin() != "..";
}

void require(bool ok, const std::string& message) {
    if (!ok) throw std::runtime_error(message);
}

std::string random_id() {
    unsigned char bytes[16];
    platform::random_bytes(bytes, sizeof bytes);
    return hex(bytes, sizeof bytes);
}

std::string digest(const std::string& bytes) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), hash);
    return hex(hash, sizeof hash);
}

std::string now() {
    using namespace std::chrono;
    auto t = system_clock::now();
    auto seconds = system_clock::to_time_t(t);
    char stamp[32];
    std::strftime(stamp, sizeof stamp, "%Y-%m-%dT%H:%M:%S", std::gmtime(&seconds));
    auto fraction = duration_cast<microseconds>(t.time_since_epoch()).count() % 1000000;
    return std::string(stamp) + "." + std::to_string(1000000 + fraction).substr(1) + "Z";
}

json load(const fs::path& file) {
    // On Windows a concurrent atomic replace of session.json can briefly hold the name; retry before giving up.
    std::ifstream in;
    for (int attempt = 0; ; ++attempt) {
        in.open(file);
        if (in.good() || attempt == 100) break;
        in.clear();
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    require(in.good(), "Session data unavailable");
    return json::parse(in);
}

void save(const fs::path& file, const json& value) { platform::save_file(file, value.dump()); }

json policy(const fs::path& home, std::optional<std::uint64_t>* largest) {
    bool sized = false;
    json result{{"edit", "employee"}, {"delete", "employee"}, {"danger", "employee"}, {"device", "deny"},
                {"git", "deny"}, {"inference", "employee"}, {"backend", "native"},
                {"git_history", true}, {"exclude", json::array()}, {"tools", json::array()},
                {"cpu_percent", 200u}, {"memory_mib", 4096u}, {"tasks", 256u},
                {"project_files", 100000u}, {"project_mib", 2048u},
                {"workspace_mib", 4096u}, {"idle_seconds", 600u}, {"runtime_seconds", 3600u},
                {"retention_seconds", 7u * 24 * 3600}};
    const Args levels{"employee", "admin", "deny"};
    for (const auto& file : {platform::system_config() / "policy.json", home / "policy.json"}) {
        if (!fs::exists(file)) continue;
        auto current = load(file);
        require(current.is_object(), "Invalid protection policy");
        for (auto& [operation, rule] : current.items()) {
            require(result.contains(operation), "Unsupported policy rule: " + operation);
            auto& effective = result.at(operation);
            if (effective.is_number_unsigned()) {
                require(rule.is_number_unsigned() && rule > 0 && rule <= 0x7fffffff,
                        "Invalid positive limit: " + operation);
                if (file != home / "policy.json" || rule < effective) effective = rule;
                sized |= operation == "workspace_mib";
            } else if (operation == "backend") {
                require(rule == "vm" || rule == "native", "Expected vm or native backend");
                if (rule == "vm") effective = rule;
            } else if (operation == "git_history") {
                require(rule.is_boolean(), "Expected a boolean git_history policy");
                if (!rule.get<bool>()) effective = false;
            } else if (operation == "exclude") {
                require(rule.is_array(), "Expected an array of project-relative exclusions");
                for (const auto& value : rule) {
                    const auto& text = value.get_ref<const std::string&>();
                    const fs::path path(text);
                    require(!text.empty() && text.find('\0') == std::string::npos && path.is_relative() &&
                            path.has_filename() && path.lexically_normal().generic_string() == text &&
                            *path.begin() != ".." && path != ".", "Invalid project-relative exclusion");
                    if (std::find(effective.begin(), effective.end(), value) == effective.end())
                        effective.push_back(value);
                }
            } else if (operation == "tools") {
                require(rule.is_array(), "Expected an array of tool directories");
                json kept = json::array();
                for (const auto& value : rule) {
                    require(value.is_string() && tools::valid(value.get<std::string>()),
                            "Invalid tool directory: " + value.dump());
                    // Only the administrator lends tools; the employee's own policy can drop them.
                    const auto& source = file == home / "policy.json" ? effective : rule;
                    if (std::find(source.begin(), source.end(), value) != source.end() &&
                        std::find(kept.begin(), kept.end(), value) == kept.end())
                        kept.push_back(value);
                }
                effective = std::move(kept);
            } else {
                auto level = std::find(levels.begin(), levels.end(), rule.get<std::string>());
                require(level != levels.end(), "Unsupported policy rule");
                if (level > std::find(levels.begin(), levels.end(), effective.get<std::string>())) effective = rule;
            }
        }
    }
    result["version"] = digest(result.dump());
    auto& size = result.at("workspace_mib");
    if (largest && sized) *largest = size.get<std::uint64_t>();
    // The employee's own size is a setting, not a rule: changing it leaves pending reviews valid.
    if (const auto chosen = store::size(home)) size = sized ? std::min(*chosen, size.get<std::uint64_t>()) : *chosen;
    return result;
}

void event(json& doc, const std::string& action, const std::string& outcome, const std::string& path, bool reviewed) {
    const auto employee = platform::account();
    doc["history"].push_back({{"time", now()}, {"endpoint", platform::host()}, {"employee", employee},
        {"agent", doc.at("agent")}, {"session", doc.at("id")}, {"policy", doc.at("policy")},
        {"action", action}, {"outcome", outcome}, {"path", path},
        {"reviewer", reviewed ? employee : json(nullptr)}});
}

json visible(json doc) {
    // Callers see the history through `events` only. The count makes a listed session change when it logs an
    // event, so the desktop knows to reload its events.
    doc["events"] = doc.contains("history") ? doc.at("history").size() : 0;
    if (doc.contains("history")) for (const auto& e : doc.at("history")) {
        if (e.at("action") != "credential" || e.at("outcome") != "absent") continue;
        auto& probes = doc["key_probes"];
        if (std::find(probes.begin(), probes.end(), e.at("path")) == probes.end()) probes.push_back(e.at("path"));
    }
    doc.erase("history");
    for (auto& change : doc.at("changes")) {
        if (!change.value("control", false)) continue;
        const auto& name = change.at("path").get_ref<const std::string&>();
        change["previewed"] = doc.contains("previews") && doc.at("revision") == doc.at("previews").value(name, "");
        change["accepted"] = doc.contains("accepted") && doc.at("revision") == doc.at("accepted").value(name, "");
    }
    doc.erase("previews");
    doc.erase("accepted");
    return doc;
}

bool git_metadata(const fs::path& path) {
    return std::any_of(path.begin(), path.end(), [](const fs::path& part) {
        if constexpr (!platform::case_insensitive_names) return part == ".git";
        auto name = part.string();
        std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return std::tolower(c); });
        return name == ".git";
    });
}

// A bare repository has no .git component. Never treat a ref database as
// an editable project, even if the selected folder is inside that database.
bool bare_repository(const fs::path& dir) {
    return fs::is_regular_file(dir / "HEAD") && fs::is_directory(dir / "objects") && fs::is_directory(dir / "refs");
}

fs::path project(const fs::path& home, const std::string& selected) {
    require(fs::path(selected).is_absolute(), "Expected an absolute project directory");
    auto root = fs::canonical(selected);
    fs::path source = fs::path(selected).lexically_normal();
    if (!source.has_filename()) source = source.parent_path();
    require(fs::is_directory(root) && root == source, "Choose a local, non-linked project");
    for (const auto& folder : store::folders(home))
        require(!within(root, folder) && !within(folder, root), "Choose a project outside the session folder " + folder.string());
    require(!git_metadata(root), "Do not select Git metadata as a project");
    for (auto dir = root; dir != dir.root_path(); dir = dir.parent_path())
        require(!bare_repository(dir), "A bare Git repository cannot be a project");
    return root;
}

void propose(const fs::path& dir, json& doc, json baseline, json proposal, const json& rules) {
    auto changes = tree::changes(baseline, proposal);
    // Withheld originals are absent from the copy, never proposed deletions. Keep their
    // fingerprints in the baseline so a parent cannot be removed or replaced around them.
    // `git status` rewrites the cache of file times in the index. It is never released, so it is not a proposal.
    changes.erase(std::remove_if(changes.begin(), changes.end(), [&](const json& item) {
        const fs::path path = item.at("path").get_ref<const std::string&>();
        return agent::protected_path(path, rules) ||
               (item.at("kind") == "edit" && path.filename() == "index" && path.parent_path().filename() == ".git");
    }), changes.end());
    // Never release ref updates, configuration or hooks, including changes
    // to nested worktrees. Only a human outside the sandbox may publish.
    bool blocked = false;
    const fs::path root = doc.at("project").get_ref<const std::string&>();
    for (auto& item : changes) {
        bool destructive = item.at("kind") == "delete" || item.at("kind") == "replace" || item.at("kind") == "truncate";
        if (git_metadata(item.at("path").get_ref<const std::string&>())) {
            item["rule"] = "deny";
            blocked = true;
        } else {
            item["rule"] = rules.at(destructive ? "delete" : "edit");
            auto inspected = configs::inspect_change(dir, root, item);
            if (!inspected.is_null()) {
                item["control"] = true;
                item["findings"] = std::move(inspected.at("findings"));
                // `risk` is released only after the employee accepts it separately.
                if (item["rule"] == "employee" && configs::dangerous(item.at("findings")))
                    item["rule"] = rules.at("danger") == "employee" ? json("risk") : rules.at("danger");
            }
        }
    }
    if (blocked) {
        doc["gitMetadataDenied"] = true;
        event(doc, "git_metadata", "denied", ".");
    }
    json seal{{"original", std::move(baseline)}, {"staged", std::move(proposal)},
              {"session", doc.at("id")}, {"policy", rules.at("version")}, {"project", doc.at("project")},
              {"changes", changes}, {"owner", platform::account()}};
    save(dir / "seal.json", seal);
    doc["revision"] = digest(seal.dump());
    doc["changes"] = std::move(changes);
    doc["state"] = "review";
    event(doc, "workspace", "proposed", ".");
    doc["history"].back()["count"] = doc["changes"].size();
    auto& totals = doc["history"].back()["files"] = json::object();
    for (const auto& item : doc["changes"]) {
        if (item.at("type") != "file") continue;
        const auto kind = item.at("kind").get<std::string>();
        totals[kind] = totals.value(kind, 0) + 1;
    }
}

void withheld(json& doc, const json& baseline, const json& rules) {
    std::size_t count = 0;
    for (const auto& [name, entry] : baseline.at("entries").items()) count += agent::protected_path(name, rules);
    if (!count) return;
    event(doc, "workspace", "withheld", ".");
    doc["history"].back()["count"] = count;
}

void discard_data(const fs::path& dir) {
    disk::remove_folder(dir);
    for (const char* name : {"staged", "workspace", "home", "mnt", "home-mnt", "lower", "memory", "vm",
                             "runtime", "arrivals"})
        fs::remove_all(dir / name);
    for (const char* name : {"seal.json", "baseline.json", "job.json", "launch.json", "profile.json", "passwd",
                             "decision", "finish", "api", "api.offline", "api.question", "api.answer", "api.events",
                             "api.decisions", "cancel", "request", "reply"}) {
        fs::remove(dir / name);
        fs::remove(dir / (std::string(name) + ".new"));
    }
}
} // namespace state
