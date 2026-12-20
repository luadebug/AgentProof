#include "tools.hpp"
#include "agent.hpp"
#include "state.hpp"

#include <algorithm>
#include <cstdlib>
#include <pwd.h>
#include <unistd.h>

namespace tools {
namespace fs = std::filesystem;
using nlohmann::json;
using state::require;

namespace {
// Paths the sandboxes and the VM guest build for themselves, and shared scratch space.
constexpr const char* reserved_trees[] = {"/proc", "/sys", "/dev", "/run", "/usr", "/bin", "/sbin", "/lib",
    "/lib64", "/etc", "/boot", "/work", "/home/agent", "/original", "/guard", "/agent", "/launch.py", "/bridge.py",
    "/system.md", "/launch.json", "/init", "/modules", "/share", "/sockets", "/vm"};
constexpr const char* reserved_exact[] = {"/tmp", "/var/tmp", "/home"};
constexpr std::size_t scan_limit = 200000;

// PATH lies inside BASE or is BASE.
bool within(const fs::path& path, const fs::path& base) {
    const auto relative = path.lexically_relative(base);
    return !relative.empty() && *relative.begin() != "..";
}

bool reserved(const fs::path& path) {
    return path == "/" ||
        std::any_of(std::begin(reserved_trees), std::end(reserved_trees), [&](const char* tree) { return within(path, tree); }) ||
        std::any_of(std::begin(reserved_exact), std::end(reserved_exact), [&](const char* exact) { return path == exact; });
}

fs::path home() {
    const char* value = getenv("HOME");
    fs::path path = value && *value ? value : "";
    if (!path.is_absolute()) {
        const auto* entry = getpwuid(getuid());
        require(entry && fs::path(entry->pw_dir).is_absolute(), "No home directory for ~/ tool directories");
        path = entry->pw_dir;
    }
    return fs::weakly_canonical(path);
}

// A link into a Node package reaches files beside it, so the whole package is lent.
fs::path install_root(const fs::path& target) {
    fs::path root;
    for (auto part = target.begin(); part != target.end(); ++part) {
        root /= *part;
        if (*part != "node_modules") continue;
        const auto name = std::next(part);
        if (name == target.end() || std::next(name) == target.end()) break;
        root /= *name;
        if (name->native().starts_with('@') && std::next(name, 2) != target.end()) root /= *std::next(name);
        return root;
    }
    return target.parent_path();
}

void admit(const fs::path& dir, const fs::path& project, const fs::path& state) {
    const auto name = "Tool directory " + dir.string();
    require(!reserved(dir), name + " is reserved for the sandbox");
    require(!within(home(), dir), name + " would expose the home directory");
    require(!within(project, dir) && !within(dir, project), name + " overlaps the project");
    require(!within(state, dir) && !within(dir, state), name + " overlaps protected session data");
    // Every name the project copy withholds, plus Git metadata, must be absent.
    const json secrets{{"exclude", json::array()}, {"git_history", false}};
    std::size_t entries = 0;
    for (const auto& entry : fs::recursive_directory_iterator(dir, fs::directory_options::skip_permission_denied)) {
        require(++entries <= scan_limit, name + " is too large to check");
        const auto relative = entry.path().lexically_relative(dir);
        require(!agent::protected_path(relative, secrets),
                name + " holds a credential or Git metadata: " + relative.string());
    }
}
} // namespace

bool valid(const std::string& entry) {
    if (entry.empty() || entry.find_first_of(std::string("\0:\n", 3)) != std::string::npos) return false;
    if (entry.starts_with("~/")) {
        const fs::path relative(entry.substr(2));
        return relative.is_relative() && relative.has_filename() && relative.lexically_normal() == relative &&
               *relative.begin() != "..";
    }
    const fs::path path(entry);
    return path.is_absolute() && path.has_filename() && path.lexically_normal() == path && !reserved(path);
}

std::string Mounts::search_path() const {
    std::string result;
    for (const auto& dir : path) result += dir.string() + ':';
    return result + "/usr/bin:/bin";
}

json Mounts::describe() const {
    json result{{"path", json::array()}, {"mounts", json::array()}};
    for (const auto& dir : path) result["path"].push_back(dir.string());
    for (const auto& dir : mounts) result["mounts"].push_back(dir.string());
    return result;
}

Mounts resolve(const json& rules, const fs::path& project, const fs::path& state) {
    Mounts result;
    const auto project_path = fs::weakly_canonical(project), state_path = fs::weakly_canonical(state);
    auto covered = [&](const fs::path& path) {
        return std::any_of(result.mounts.begin(), result.mounts.end(), [&](const fs::path& m) { return within(path, m); });
    };
    for (const auto& value : rules.at("tools")) {
        const auto& entry = value.get_ref<const std::string&>();
        const fs::path named = entry.starts_with("~/") ? home() / entry.substr(2) : fs::path(entry);
        std::error_code error;
        const auto status = fs::symlink_status(named, error);
        if (error || !fs::exists(status)) continue; // not installed for this employee
        require(fs::is_directory(status), "Tool directory " + named.string() + " must be a directory, not a link");
        const auto dir = fs::canonical(named);
        if (!covered(dir)) {
            admit(dir, project_path, state_path);
            result.mounts.push_back(dir);
        }
        result.path.push_back(dir);
        for (const auto& item : fs::directory_iterator(dir, fs::directory_options::skip_permission_denied)) {
            if (!item.is_symlink()) continue;
            const auto target = fs::canonical(item.path(), error);
            if (error || covered(target)) continue; // dangling, or already lent
            const auto root = install_root(target);
            if (reserved(root)) continue; // for example /usr, which every sandbox has already
            admit(root, project_path, state_path);
            result.mounts.push_back(root);
        }
    }
    return result;
}
} // namespace tools
