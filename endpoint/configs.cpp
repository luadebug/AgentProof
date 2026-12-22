#include "configs.hpp"
#include "agent.hpp"
#include "tree.hpp"
#include <algorithm>
#include <cctype>
#include <string_view>

namespace configs {
namespace fs = std::filesystem;
using state::require;
using std::string;

json command(const path& home, state::Args args, platform::Handle input) {
    args.insert(args.begin(), home.string());
    auto reply = agent::helper("configs.py", args, input);
    require(reply.is_object(), "Invalid configuration response");
    return reply;
}

void include_exclusions(json& rules, const json& paths) {
    require(paths.is_array(), "Missing configuration exclusions");
    auto& excluded = rules.at("exclude");
    for (const auto& value : paths) {
        const auto& text = value.get_ref<const string&>();
        const path name(text);
        require(name.is_relative() && name.has_filename() && name != "." && *name.begin() != ".." &&
                name.lexically_normal().generic_string() == text && text.find('\0') == string::npos,
                "Invalid configuration exclusion");
        if (std::find(excluded.begin(), excluded.end(), value) == excluded.end()) excluded.push_back(value);
    }
}

void preflight(const path& home, const path& root, json& rules, const path& copy) {
    state::Args args{"project", root.string()};
    if (!copy.empty()) args.push_back(copy.string());
    auto report = command(home, std::move(args));
    include_exclusions(rules, report.at("excluded"));
    require(report.at("findings").is_array(), "Missing configuration findings");
    if (!report.at("findings").empty()) {
        report["blocked"] = true;
        report["project"] = root;
        throw Blocked{std::move(report)};
    }
    if (copy.empty()) return;
    // A decision or administrator policy may have changed since creation. Never
    // leave newly withheld data in the private copy, even under a renamed parent.
    for (fs::recursive_directory_iterator it(copy), end; it != end; ++it) {
        const auto name = it->path().lexically_relative(copy);
        require(!it->is_symlink(), "Linked project copy");
        if (!agent::protected_path(name, rules)) continue;
        it.disable_recursion_pending();
        fs::remove_all(it->path());
    }
}

json snapshot(const path& home, const path& root, const path& copy, json& rules) {
    require(fs::create_directory(copy), "Cannot create project copy");
    auto baseline = tree::snapshot(root, copy, false, &rules);
    const auto& entries = baseline.at("entries");
    for (const auto& [name, entry] : entries.items()) {
        if (!name.ends_with("/HEAD")) continue;
        const auto folder = path(name).parent_path();
        require(folder.filename() == ".git" || !entries.contains((folder / "refs").generic_string()) ||
                !entries.contains((folder / "objects").generic_string()), "Nested bare Git repository is not a project");
    }
    preflight(home, root, rules, copy);
    return baseline;
}

void resume(const path& dir, const json& doc, json& rules) {
    const path root = doc.at("project").get<string>();
    if (doc.contains("excluded")) include_exclusions(rules, doc.at("excluded"));
    preflight(platform::state_root(), root, rules);
    preflight(platform::state_root(), root, rules, dir / "workspace");
}

// A superset of the detector's paths. Only the detector classifies a candidate.
bool candidate(std::string_view name) {
    string lower;
    if (std::any_of(name.begin(), name.end(), [](unsigned char c) { return std::isupper(c); })) {
        lower = name;
        std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return std::tolower(c); });
        name = lower;
    }
    bool harness = false, harness_tree = false;
    for (auto slash = name.find('/'); slash != name.npos; slash = name.find('/')) {
        const auto component = name.substr(0, slash);
        for (const auto directory : {"skills", "memory", "memories", "rules", ".clinerules"})
            if (component == directory) return true;
        for (const auto directory : {"agents", "subagents", "tools", "hooks", "extensions", "plugins"})
            if (component == directory) harness_tree = true;
        for (const auto directory : {".omp", ".pi", ".claude", ".codex", ".cursor", ".agents", ".gemini",
                                     ".github", ".vscode", ".opencode", "opencode", ".windsurf", ".cline", ".roo"})
            if (component == directory) harness = true;
        name.remove_prefix(slash + 1);
    }
    // A directory link must not alias a harness to a non-control tree.
    if (harness && (harness_tree || name.empty())) return true;
    for (const auto file : {"agents.md", "agents.override.md", "claude.md", "claude.local.md", "gemini.md",
                            ".cursorrules", ".windsurfrules", ".clinerules", "skill.md", "memory.md", ".mcp.json",
                            "mcp.json", "mcp_config.json", ".claude.json", "config.toml", "hooks.json", "opencode.json",
                            "opencode.jsonc", "copilot-instructions.md", "tools.json"})
        if (name == file) return true;
    return name.ends_with(".instructions.md") || (name.starts_with("settings") && name.ends_with(".json")) ||
           (name.starts_with("memories_") && name.ends_with(".sqlite"));
}

bool dangerous(const json& findings) {
    return std::any_of(findings.begin(), findings.end(), [](const json& item) { return item.at("level") == "danger"; });
}

json inspect(const path& home, const path& root, const string& relative, const path& file, platform::Handle input, bool private_home) {
    state::Args args{"inspect", root.string(), relative, file.string()};
    if (private_home) args.emplace_back("home");
    auto result = command(home, std::move(args), input);
    require(result.at("control").is_boolean() && result.at("findings").is_array(), "Invalid configuration inspection");
    return result;
}

json inspect_change(const path& dir, const path& root, const json& item) {
    const auto& name = item.at("path").get_ref<const string&>();
    if (!candidate(name) || (item.at("type") != "file" && item.at("kind") != "replace")) return {};
    const bool removed = item.at("kind") == "delete" || item.at("type") != "file";
    auto result = inspect(platform::state_root(), root, name, removed ? path{} : dir / "staged" / name);
    if (!result.at("control").get<bool>()) return {};
    return result;
}
} // namespace configs
