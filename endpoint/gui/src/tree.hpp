#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

// The changed files under the folders that hold them, as `git status` shows them in an editor.
namespace desktop::tree {
inline constexpr std::size_t none = SIZE_MAX;

struct Change {
    std::string path;    // relative to the project, with '/'
    std::string kind;    // add, edit, truncate, replace or delete
    bool folder = false;
    bool open = true;    // the employee may select it
};

// Rows are in the order they are drawn. The rows under a folder follow it up to `end`; the project is row 0.
struct Row {
    std::string path;
    std::string name;
    std::size_t depth = 0;
    std::size_t end = 0;
    std::size_t change = none; // none for a folder that is there only for its files
    bool folder = false;
};

using Rows = std::vector<Row>;

namespace detail {
struct Node {
    std::map<std::string, Node> children;
    std::size_t change = none;
    bool folder = false;
};

inline void append(Rows& rows, const Node& node, std::string path, std::string name, std::size_t depth) {
    const auto at = rows.size();
    rows.push_back({path, std::move(name), depth, 0, node.change, node.folder || !node.children.empty()});
    for (const bool folders : {true, false}) for (const auto& [child, inner] : node.children)
        if ((inner.folder || !inner.children.empty()) == folders)
            append(rows, inner, path.empty() ? child : path + "/" + child, child, depth + 1);
    rows[at].end = rows.size();
}
} // namespace detail

inline Rows rows(std::string project, const std::vector<Change>& changes) {
    detail::Node root;
    root.folder = true;
    for (std::size_t i = 0; i < changes.size(); ++i) {
        auto* node = &root;
        for (std::string_view rest = changes[i].path; !rest.empty();) {
            const auto slash = rest.find('/');
            node = &node->children[std::string(rest.substr(0, slash))];
            rest.remove_prefix(slash == std::string_view::npos ? rest.size() : slash + 1);
        }
        node->change = i;
        node->folder = changes[i].folder;
    }
    Rows result;
    detail::append(result, root, {}, std::move(project), 0);
    return result;
}

// How many changes under a row can be selected, and how many are.
struct Tally {
    std::size_t open = 0;
    std::size_t selected = 0;
};

inline Tally tally(const Rows& rows, const std::vector<Change>& changes, std::size_t row, const std::set<std::string>& selected) {
    Tally result;
    for (auto i = row; i < rows[row].end; ++i) {
        if (rows[i].change == none || !changes[rows[i].change].open) continue;
        ++result.open;
        result.selected += selected.contains(rows[i].path);
    }
    return result;
}

// Selects a row with everything under it, or clears it, and keeps the selection one the endpoint accepts:
// a file comes with the new folders above it, and a folder goes only together with all of its contents.
// `implied` are the folders that came only for their files: they leave with the last of them.
inline void select(const Rows& rows, const std::vector<Change>& changes, std::size_t row, bool on,
                   std::set<std::string>& selected, std::set<std::string>& implied) {
    for (auto i = row; i < rows[row].end; ++i) {
        if (rows[i].change == none) continue;
        implied.erase(rows[i].path);
        if (!on) selected.erase(rows[i].path);
        else if (changes[rows[i].change].open) selected.insert(rows[i].path);
    }
    for (auto i = rows.size(); i-- > 0;) {
        if (rows[i].change == none || rows[i].end == i + 1) continue;
        const auto& folder = changes[rows[i].change];
        bool stays = false, comes = false;
        for (auto k = i + 1; k < rows[i].end; ++k) {
            if (rows[k].change == none) continue;
            const bool gone = changes[rows[k].change].kind == "delete", chosen = selected.contains(rows[k].path);
            stays |= gone && !chosen;
            comes |= !gone && chosen;
        }
        if (stays && (folder.kind == "delete" || folder.kind == "replace")) selected.erase(rows[i].path);
        if (!comes && implied.erase(rows[i].path)) selected.erase(rows[i].path);
        if (!comes || folder.kind == "delete" || folder.kind == "edit" || selected.contains(rows[i].path)) continue;
        if (folder.open && !stays) {
            selected.insert(rows[i].path);
            implied.insert(rows[i].path);
        } else for (auto k = i + 1; k < rows[i].end; ++k)
            if (rows[k].change != none && changes[rows[k].change].kind != "delete") selected.erase(rows[k].path);
    }
}
} // namespace desktop::tree
