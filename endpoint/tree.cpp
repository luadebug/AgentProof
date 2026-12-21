#include "tree.hpp"

namespace tree {
namespace {
bool is_dir(const json& entry) { return entry.at("type") == "directory"; }
} // namespace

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
} // namespace tree
