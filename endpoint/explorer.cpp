#include "explorer.hpp"
#include "agent.hpp"
#include "configs.hpp"
#include "disk.hpp"
#include "store.hpp"
#include "tree.hpp"
#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <thread>

namespace explorer {
namespace {
using namespace state;
using std::string;
using namespace std::chrono_literals;

constexpr std::size_t shown = 2000;   // entries of one folder
constexpr std::uint64_t entry_cost = 4096; // as in workspace::Quota

// A name inside the copy. Nothing in the copy is a link, and this checks it once more: the agent writes there.
fs::path inside(const fs::path& base, const string& relative) {
    const fs::path name(relative);
    require(relative.find('\0') == string::npos && name.is_relative() && name.lexically_normal() == name &&
            (relative.empty() || (name.has_filename() && name != "." && *name.begin() != "..")), "Invalid file name");
    auto found = base;
    for (const auto& part : name) {
        found /= part;
        require(!fs::is_symlink(fs::symlink_status(found)), "Invalid file name");
    }
    return found;
}

fs::path arrival(const fs::path& dir, const string& key) {
    require(store::valid_id(key), "Unknown added file");
    const auto held = dir / "arrivals" / key;
    require(fs::exists(held / "item.json"), "Unknown added file");
    return held;
}

json held(const fs::path& dir) {
    json items = json::array();
    if (fs::is_directory(dir / "arrivals"))
        for (const auto& entry : fs::directory_iterator(dir / "arrivals"))
            if (fs::exists(entry.path() / "item.json") && !fs::exists(entry.path() / "decision"))
                items.push_back(load(entry.path() / "item.json"));
    for (auto& item : items) item["revision"] = revision(item);
    std::sort(items.begin(), items.end(), [](const json& a, const json& b) { return a.at("time") < b.at("time"); });
    return items;
}

bool open_for_files(const json& doc) {
    const auto& state = doc.at("state");
    return doc.value("interactive", false) &&
           (state == "starting" || state == "running" || state == "intervention" || state == "paused");
}

bool withheld(const json& item) {
    return item.at("level") == "danger" || item.at("level") == "doubt";
}

// One request, by whoever controls the session now. QUOTA is null while nothing runs: a resumed session counts again.
json carry_out(const fs::path& dir, json& doc, const json& request, workspace::Quota* quota,
               const std::function<void(const string&)>& open) {
    const auto& what = request.at("do").get_ref<const string&>();
    if (what == "disk") {
        require(quota != nullptr, "Start or resume the session to open files");
        return disk::enable(dir, doc);
    }
    if (what == "open") {
        require(static_cast<bool>(open), "Start or resume the session to open files");
        open(request.at("path").get<string>());
        event(doc, "open", "opened", request.at("path").get<string>(), true);
        return json::object();
    }
    const auto place = arrival(dir, request.at("key").get<string>());
    const auto item = load(place / "item.json");
    const auto& name = item.at("path").get_ref<const string&>();
    const bool danger = withheld(item);
    require(request.at("revision") == revision(item), "This file was checked again. Decide once more");
    if (item.contains("disk")) {
        require((what == "discard" || what == "admit") && !fs::exists(place / "decision"), "Unknown added file");
        save(place / "decision", {{"do", what}, {"revision", request.at("revision")}});
        event(doc, "disk", what == "discard" ? "discarded" : "accept", name, true);
        return json::object();
    }
    if (what == "held") {
        event(doc, "import", "held", name, true);
    } else if (what == "discard") {
        event(doc, "import", "discarded", name, true);
        fs::remove_all(place);
    } else if (what == "admit") {
        const auto from = place / "tree" / fs::path(name), to = inside(dir / "workspace", name);
        require(fs::is_directory(to.parent_path()), "The folder no longer exists");
        require(!fs::exists(fs::symlink_status(to)), "This name is already taken");
        const auto cost = item.at("bytes").get<std::uint64_t>() + item.at("entries").get<std::uint64_t>() * entry_cost;
        std::unique_lock<std::mutex> accounting;
        if (quota) {
            accounting = std::unique_lock(quota->mutex);
            require(quota->charge(cost), "Not enough space in the session");
        }
        try {
            fs::rename(from, to);
        } catch (...) {
            if (quota) quota->release(cost);
            throw;
        }
        doc["imports"].push_back({{"path", name}, {"level", item.at("level")}});
        event(doc, "import", danger ? "risk" : "added", name, true);
        fs::remove_all(place);
    } else {
        throw std::runtime_error("Unknown request");
    }
    return json::object();
}

// Hands REQUEST to the controller of the session, or carries it out here when the session is not running.
json ask(const fs::path& dir, const json& request) {
    Lock turn(dir / "request.lock", true);
    fs::remove(dir / "reply");
    save(dir / "request", request);
    for (int i = 0; i < 1200; ++i) {
        const bool replied = fs::exists(dir / "reply");
        if (Lock controller(dir / "lock"); replied || controller.held) {
            json reply;
            if (replied) {
                reply = load(dir / "reply");
            } else if (fs::exists(dir / "reply")) {
                continue;
            } else {
                fs::remove(dir / "request");
                json doc = load(dir / "session.json");
                require(open_for_files(doc), "This session has no files");
                reply = carry_out(dir, doc, request, nullptr, {});
                save(dir / "session.json", doc);
            }
            fs::remove(dir / "reply");
            if (reply.contains("error")) throw std::runtime_error(reply.at("error").get<string>());
            return reply;
        }
        std::this_thread::sleep_for(25ms);
    }
    fs::remove(dir / "request");
    throw std::runtime_error("The session does not answer");
}

json list(const fs::path& home, const fs::path& dir, const string& folder) {
    const json doc = load(dir / "session.json");
    const auto base = inside(dir / "workspace", folder);
    require(fs::is_directory(base), "The folder no longer exists");
    const auto baseline = load(dir / "baseline.json");
    const auto& original = baseline.at("entries");
    const auto imports = doc.value("imports", json::array());
    json entries = json::array();
    bool more = false;
    for (const auto& entry : fs::directory_iterator(base)) {
        const auto status = entry.symlink_status();
        if (!fs::is_regular_file(status) && !fs::is_directory(status)) continue;
        const auto name = entry.path().filename().generic_string();
        if (name == ".git" || name.starts_with(".fuse_hidden")) continue;
        if (entries.size() == shown) {
            more = true;
            break;
        }
        const auto relative = folder.empty() ? name : folder + "/" + name;
        json item{{"name", name}, {"path", relative}, {"type", fs::is_directory(status) ? "directory" : "file"}};
        std::error_code gone;
        if (fs::is_regular_file(status)) item["size"] = fs::file_size(entry.path(), gone);
        const auto mine = std::find_if(imports.rbegin(), imports.rend(), [&](const json& added) {
            const auto& path = added.at("path").get_ref<const string&>();
            return relative == path || relative.starts_with(path + "/");
        });
        if (mine != imports.rend()) item["added"] = mine->at("level");
        const auto before = original.find(relative);
        if (before == original.end()) item["new"] = true;
        else if (item.contains("size") && before->value("size", json()) != item["size"]) item["changed"] = true;
        entries.push_back(std::move(item));
    }
    std::sort(entries.begin(), entries.end(), [](const json& a, const json& b) {
        const bool first = a.at("type") == "directory", second = b.at("type") == "directory";
        return first != second ? first : a.at("name") < b.at("name");
    });
    json listing{{"path", folder}, {"entries", entries}, {"more", more}, {"held", held(dir)},
                 {"danger", policy(home).at("danger")}};
    if (fs::exists(dir / "disk.json")) listing["disk"] = true;
    if (fs::exists(dir / "disk-error")) listing["disk_error"] = load(dir / "disk-error").at("error");
    return listing;
}

// A free name beside what is there: "note.txt", "note (2).txt".
fs::path vacant(const fs::path& folder, const fs::path& name, const fs::path& dir) {
    auto waiting = [&](const fs::path& candidate) {
        const auto relative = candidate.lexically_relative(dir / "workspace").generic_string();
        const auto items = held(dir);
        return std::any_of(items.begin(), items.end(), [&](const json& item) { return item.at("path") == relative; });
    };
    for (int number = 1; number < 1000; ++number) {
        auto candidate = folder / name;
        if (number > 1) {
            candidate = folder / name.stem();
            candidate += " (" + std::to_string(number) + ")";
            candidate += name.extension();
        }
        if (!fs::exists(fs::symlink_status(candidate)) && !waiting(candidate)) return candidate;
    }
    throw std::runtime_error("This name is already taken");
}

json add(const fs::path& home, const fs::path& dir, const json& doc, const string& folder, const fs::path& source) {
    require(source.is_absolute(), "Expected an absolute path");
    const auto from = source.lexically_normal();
    const auto name = from.has_filename() ? from.filename() : from.parent_path().filename();
    const auto status = fs::symlink_status(from);
    require(fs::is_regular_file(status) || fs::is_directory(status), "Only files and folders can be added");
    require(!within(from, dir) && !within(dir, from), "Session files cannot be added");
    auto rules = policy(home);
    rules["git_history"] = false; // history of another project is of no use here
    const auto base = inside(dir / "workspace", folder);
    require(fs::is_directory(base), "The folder no longer exists");
    const auto target = vacant(base, name, dir);
    const auto relative = target.lexically_relative(dir / "workspace");
    require(!agent::protected_path(relative, rules) && !git_metadata(relative), "Secret files are not given to the agent");

    const auto key = random_id();
    const auto place = dir / "arrivals" / key;
    fs::create_directories(place / "tree" / relative.parent_path());
    try {
        json entries = json::object();
        const auto copy = place / "tree" / relative;
        if (fs::is_directory(status)) {
            fs::create_directory(copy);
            tree::snapshot(from, copy, &rules);
            entries = tree::snapshot(copy, {}).at("entries");
        } else {
            std::uint64_t total = 0;
            tree::Limits(rules).file(total, fs::file_size(from));
            fs::copy_file(from, copy);
            fs::permissions(copy, fs::perms::owner_read | fs::perms::owner_write |
                                  (fs::status(copy).permissions() & fs::perms::owner_exec));
        }
        std::uint64_t bytes = fs::is_directory(status) ? 0 : fs::file_size(copy);
        for (const auto& entry : entries) if (entry.at("type") == "file") bytes += entry.at("size").get<std::uint64_t>();
        const auto findings = configs::command(home, {"arrive", (place / "tree").string(), doc.at("project").get<string>()})
                                  .at("findings");
        json item{{"key", key}, {"path", relative.generic_string()}, {"name", name.generic_string()},
                  {"type", fs::is_directory(status) ? "directory" : "file"}, {"entries", entries.size() + 1},
                  {"bytes", bytes}, {"findings", findings}, {"level", level(findings)}, {"time", now()}};
        save(place / "item.json", item);
        ask(dir, {{"do", withheld(item) ? "held" : "admit"}, {"key", key}, {"revision", revision(item)}});
        return item;
    } catch (...) {
        fs::remove_all(place);
        throw;
    }
}
} // namespace

string revision(const json& item) {
    return digest(item.dump());
}

bool unanswered(const json& findings) {
    return std::any_of(findings.begin(), findings.end(), [](const json& hit) {
        const auto& issues = hit.at("hits");
        return std::any_of(issues.begin(), issues.end(), [](const json& issue) { return issue.at("rule") == "MODEL:SILENT"; });
    });
}

string level(const json& findings) {
    if (configs::dangerous(findings)) return "danger";
    if (unanswered(findings)) return "doubt";
    for (const auto& hit : findings) {
        const auto& rules = hit.at("rules");
        if (std::find(rules.begin(), rules.end(), "MODEL:DOUBT") != rules.end()) return "doubt";
    }
    return findings.empty() ? "clean" : "unreviewed";
}

json command(const fs::path& home, const fs::path& dir, const Args& args) {
    const auto& cmd = args.front();
    const json doc = load(dir / "session.json");
    require(open_for_files(doc), "This session has no files");
    if (cmd == "disk") {
        require(args.size() == 2 || (args.size() == 3 && args[2] == "show"), "Expected disk ID [show]");
        ask(dir, {{"do", "disk"}});
        return disk::location(dir, args.size() == 3);
    }
    if (cmd == "files") {
        require(args.size() == 2 || args.size() == 3, "Expected files ID [FOLDER]");
        return list(home, dir, args.size() == 3 ? args[2] : "");
    }
    if (cmd == "add") {
        require(args.size() >= 4, "Expected add ID FOLDER ABSOLUTE_PATH...");
        json items = json::array();
        for (auto source = args.begin() + 3; source != args.end(); ++source) {
            try {
                items.push_back(add(home, dir, doc, args[2], *source));
            } catch (const std::exception& error) {
                items.push_back({{"name", fs::path(*source).filename().string()}, {"error", error.what()}});
            }
        }
        auto result = list(home, dir, args[2]);
        result["items"] = std::move(items);
        return result;
    }
    if (cmd == "admit" || cmd == "discard") {
        require(args.size() == 4, "Expected admit|discard ID KEY REVISION");
        const auto item = load(arrival(dir, args[2]) / "item.json");
        require(cmd == "discard" || !withheld(item) || policy(home).at("danger") == "employee",
                "Operation requires a stronger policy decision");
        ask(dir, {{"do", cmd}, {"key", args[2]}, {"revision", args[3]}});
        // Only a file that really got in is remembered. The disk remembers its own files.
        if (cmd == "admit" && !item.contains("disk")) {
            const auto admitted = dir / ("admitted-" + args[2]);
            save(admitted, item);
            configs::command(home, {"admit", admitted.string()});
            fs::remove(admitted);
        }
        return list(home, dir, "");
    }
    if (cmd == "read") {
        require(args.size() == 3 || args.size() == 4, "Expected read ID PATH [KEY]");
        const auto file = inside(args.size() == 4 ? arrival(dir, args[3]) / "tree" : dir / "workspace", args[2]);
        require(fs::is_regular_file(fs::symlink_status(file)), "The file no longer exists");
        return configs::command(home, {"contents", file.string()});
    }
    require(cmd == "open" && args.size() == 3, "Expected open ID PATH");
    require(fs::exists(inside(dir / "workspace", args[2])), "The file no longer exists");
    return ask(dir, {{"do", "open"}, {"path", args[2]}});
}

void serve(const fs::path& dir, json& doc, workspace::Quota& quota, const std::function<void(const string&)>& open) {
    if (!fs::exists(dir / "request")) return;
    const auto events = doc.at("history").size();
    json reply;
    try {
        reply = carry_out(dir, doc, load(dir / "request"), &quota, open);
    } catch (const std::exception& error) {
        reply = {{"error", error.what()}};
    }
    if (doc.at("history").size() != events) save(dir / "session.json", doc);
    fs::remove(dir / "request");
    save(dir / "reply", reply);
}
} // namespace explorer
