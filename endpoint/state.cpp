#include "state.hpp"
#include "agent.hpp"
#include "configs.hpp"
#include "tools.hpp"
#include "tree.hpp"
#include <algorithm>
#include <chrono>
#include <ctime>
#include <fcntl.h>
#include <fstream>
#include <openssl/sha.h>
#include <stdexcept>
#include <sys/file.h>
#include <sys/random.h>
#include <unistd.h>

namespace state {
namespace {
const fs::path started = fs::read_symlink("/proc/self/exe");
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

const fs::path& program() { return started; }

void require(bool ok, const std::string& message) {
    if (!ok) throw std::runtime_error(message);
}

std::string random_id() {
    unsigned char bytes[16];
    require(getrandom(bytes, sizeof bytes, 0) == sizeof bytes, "Session ID unavailable");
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
    std::strftime(stamp, sizeof stamp, "%FT%T", std::gmtime(&seconds));
    auto fraction = duration_cast<microseconds>(t.time_since_epoch()).count() % 1000000;
    return std::string(stamp) + "." + std::to_string(1000000 + fraction).substr(1) + "Z";
}

json load(const fs::path& file) {
    std::ifstream in(file);
    require(in.good(), "Session data unavailable");
    return json::parse(in);
}

void save(const fs::path& file, const json& value) {
    const auto bytes = value.dump();
    const auto temp = file.string() + ".new";
    const int fd = open(temp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    require(fd >= 0, "Cannot create session record");
    bool ok = write(fd, bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size()) && fsync(fd) == 0;
    require(close(fd) == 0 && ok, "Cannot persist session record");
    fs::rename(temp, file);
    int parent = open(file.parent_path().c_str(), O_DIRECTORY | O_CLOEXEC);
    require(parent >= 0, "Cannot open state directory");
    ok = fsync(parent) == 0;
    close(parent);
    require(ok, "Cannot persist session record");
}

Lock::Lock(const fs::path& file, bool wait) {
    fd = open(file.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    require(fd >= 0, "Cannot open session lock");
    held = flock(fd, LOCK_EX | (wait ? 0 : LOCK_NB)) == 0;
    require(held || (!wait && errno == EWOULDBLOCK), "Cannot lock session");
}

Lock::~Lock() { close(fd); }

json policy(const fs::path& home) {
    json result{{"edit", "employee"}, {"delete", "employee"}, {"device", "deny"},
                {"git", "deny"}, {"inference", "employee"}, {"backend", "native"},
                {"git_history", true}, {"exclude", json::array()}, {"tools", json::array()},
                {"cpu_percent", 200u}, {"memory_mib", 4096u}, {"tasks", 256u},
                {"workspace_mib", 2048u}, {"idle_seconds", 600u}, {"runtime_seconds", 3600u},
                {"retention_seconds", 7u * 24 * 3600}};
    const Args levels{"employee", "admin", "deny"};
    for (const auto& file : {fs::path("/etc/agentproof/policy.json"), home / "policy.json"}) {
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
                            path.has_filename() && path.lexically_normal().native() == text &&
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
    return result;
}

void event(json& doc, const std::string& action, const std::string& outcome, const std::string& path, bool reviewed) {
    char hostname[256]{};
    gethostname(hostname, sizeof hostname - 1);
    doc["history"].push_back({{"time", now()}, {"endpoint", hostname}, {"employee", getuid()},
        {"agent", doc.at("agent")}, {"session", doc.at("id")}, {"policy", doc.at("policy")},
        {"action", action}, {"outcome", outcome}, {"path", path},
        {"reviewer", reviewed ? json(getuid()) : json(nullptr)}});
}

json visible(json doc) {
    // Callers see the history through `events` only. The count makes a listed session change when it logs an
    // event, so the desktop knows to reload its events.
    doc["events"] = doc.contains("history") ? doc.at("history").size() : 0;
    doc.erase("history");
    for (auto& change : doc.at("changes")) {
        if (!change.value("control", false)) continue;
        const auto& name = change.at("path").get_ref<const std::string&>();
        change["previewed"] = doc.contains("previews") && doc.at("revision") == doc.at("previews").value(name, "");
    }
    doc.erase("previews");
    return doc;
}

bool git_metadata(const fs::path& path) {
    return std::any_of(path.begin(), path.end(), [](const auto& part) { return part == ".git"; });
}

// A bare repository has no .git component. Never treat a ref database as
// an editable project, even if the selected folder is inside that database.
bool bare_repository(const fs::path& dir) {
    return fs::is_regular_file(dir / "HEAD") && fs::is_directory(dir / "objects") && fs::is_directory(dir / "refs");
}

fs::path project(const fs::path& home, const std::string& selected) {
    require(fs::path(selected).is_absolute(), "Expected an absolute project directory");
    auto root = fs::canonical(selected);
    auto inside = [](const fs::path& path, const fs::path& base) {
        auto relative = path.lexically_relative(base);
        return !relative.empty() && *relative.begin() != "..";
    };
    fs::path source = fs::path(selected).lexically_normal();
    if (!source.has_filename()) source = source.parent_path();
    require(fs::is_directory(root) && root == source && !inside(root, home) && !inside(home, root),
            "Choose a local, non-linked project outside the state directory");
    require(!git_metadata(root), "Do not select Git metadata as a project");
    for (auto dir = root; dir != dir.root_path(); dir = dir.parent_path())
        require(!bare_repository(dir), "A bare Git repository cannot be a project");
    return root;
}

void propose(const fs::path& dir, json& doc, json baseline, json proposal, const json& rules) {
    auto changes = tree::changes(baseline, proposal);
    // Withheld originals are absent from the copy, never proposed deletions. Keep their
    // fingerprints in the baseline so a parent cannot be removed or replaced around them.
    changes.erase(std::remove_if(changes.begin(), changes.end(), [&](const json& item) {
        return agent::protected_path(item.at("path").get_ref<const std::string&>(), rules);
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
                if (item["rule"] == "employee" && configs::dangerous(item.at("findings"))) item["rule"] = "admin";
            }
        }
    }
    if (blocked) {
        doc["gitMetadataDenied"] = true;
        event(doc, "git_metadata", "denied", ".");
    }
    json seal{{"original", std::move(baseline)}, {"staged", std::move(proposal)},
              {"session", doc.at("id")}, {"policy", rules.at("version")}, {"project", doc.at("project")},
              {"changes", changes}, {"owner", getuid()}};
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
    for (const char* name : {"staged", "workspace", "home", "mnt", "home-mnt", "lower", "memory", "vm"})
        fs::remove_all(dir / name);
    for (const char* name : {"seal.json", "baseline.json", "launch.json", "profile.json", "passwd", "decision",
                             "finish", "api", "api.offline", "cancel"}) {
        fs::remove(dir / name);
        fs::remove(dir / (std::string(name) + ".new"));
    }
}
} // namespace state
