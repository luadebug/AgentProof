#include "tree.hpp"

#include <set>
#include <stdexcept>

namespace tree {
namespace {
bool is_dir(const json& entry) { return entry.at("type") == "directory"; }
} // namespace

Limits::Limits(const json& policy)
    : files(policy.at("project_files").get<std::uint64_t>()), bytes(policy.at("project_mib").get<std::uint64_t>() << 20) {}

void Limits::entry(std::uint64_t count) const {
    if (count >= files) throw std::runtime_error("Project exceeds " + std::to_string(files) + " entries");
}

void Limits::file(std::uint64_t& total, std::uint64_t size) const {
    if (size > bytes - total) throw std::runtime_error("Project exceeds " + std::to_string(bytes >> 20) + " MiB");
    total += size;
}

json changes(const json& baseline, const json& proposed) {
    const auto& before = baseline.at("entries");
    const auto& after = proposed.at("entries");
    auto a = before.begin(), b = after.begin();
    json result = json::array();
    while (a != before.end() || b != after.end()) {
        const bool added = a == before.end() || (b != after.end() && b.key() < a.key());
        const bool removed = b == after.end() || (a != before.end() && a.key() < b.key());
        const char* kind = nullptr;
        if (added) kind = "add";
        else if (removed) kind = "delete";
        else if (is_dir(*a) != is_dir(*b)) kind = "replace";
        else if (!is_dir(*a) && a->at("sha256") != b->at("sha256"))
            kind = b->at("size") == 0 ? "truncate" : "edit";
        if (kind) {
            result.push_back({{"path", removed ? a.key() : b.key()}, {"kind", kind},
                              {"type", (removed ? *a : *b).at("type")},
                              {"before", added ? json(nullptr) : a->at("size")},
                              {"after", removed ? json(nullptr) : b->at("size")}});
        }
        if (!added) ++a;
        if (!removed) ++b;
    }
    return result;
}

void unchanged(const json& baseline, const json& current, const std::vector<std::string>& selected) {
    const auto& before = baseline.at("entries").get_ref<const json::object_t&>();
    const auto& now = current.at("entries").get_ref<const json::object_t&>();
    auto same = [](json a, json b) {
        // The times of a directory follow every file in it.
        if (is_dir(a)) for (auto* entry : {&a, &b}) for (const char* time : {"mtime", "ctime"}) entry->erase(time);
        return a == b;
    };
    std::set<std::string> checked;
    auto check = [&](const std::string& name) {
        if (!checked.insert(name).second) return;
        const auto old = before.find(name), here = now.find(name);
        if ((old == before.end()) != (here == now.end()) ||
            (old != before.end() && !same(old->second, here->second)))
            throw std::runtime_error("Original changed: " + name);
    };
    if (!same(baseline.at("root"), current.at("root"))) throw std::runtime_error("Original changed: .");
    for (const auto& name : selected) {
        check(name);
        for (auto parent = path(name).parent_path(); !parent.empty(); parent = parent.parent_path())
            check(parent.generic_string());
        // An existing directory is selected only to go. A new file in it was never reviewed.
        const auto prefix = name + "/";
        for (auto it = now.lower_bound(prefix); it != now.end() && it->first.starts_with(prefix); ++it) check(it->first);
    }
}
} // namespace tree
