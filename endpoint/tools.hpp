#pragma once
// Host tool directories the administrator lends to every sandbox: read-only, at their host
// paths, first on the agent's PATH. Only /etc/agentproof/policy.json can name them.
#include <filesystem>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace tools {
// True for an absolute normal path or ~/RELATIVE that no sandbox uses for itself.
bool valid(const std::string& entry);

struct Mounts {
    std::vector<std::filesystem::path> path;   // the tool directories, in policy order
    std::vector<std::filesystem::path> mounts; // those plus the install roots their links point into
    std::string search_path() const;           // the agent's PATH
    nlohmann::json describe() const;           // {"path": [...], "mounts": [...]} for the VM helper
};

// The policy's tool directories for this user. A directory that does not exist is skipped.
// Throws when one would expose the home directory, the project, session data, Git metadata
// or a credential.
Mounts resolve(const nlohmann::json& rules, const std::filesystem::path& project, const std::filesystem::path& state);
} // namespace tools
