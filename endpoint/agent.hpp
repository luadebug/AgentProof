#pragma once
#include "platform.hpp"
#include <array>
#include <filesystem>
#include <memory>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace agent {
using Args = std::vector<std::string>;
// Runs an endpoint helper script beside this executable with the system interpreter.
nlohmann::json helper(const std::string& script, const Args& args, platform::Handle input = platform::no_handle);
nlohmann::json broker(const Args& args);
nlohmann::json inventory(const std::filesystem::path& storage);
void validate_profile(const std::string& id, const std::filesystem::path& output = {});
// A folder of omp's own settings. It is withheld like a credential, but omp looks into it at every start.
bool harness_path(const std::filesystem::path& path);
// Folders of the home directory in which people keep keys.
inline constexpr std::array key_folders{".ssh", ".aws", ".gnupg", ".kube"};
bool key_folder(const std::filesystem::path& path);
bool protected_path(const std::filesystem::path& path, const nlohmann::json& rules);

// The inference broker for one session. DIRECTORY/api is where the sandbox reaches it.
class Connection {
    std::filesystem::path directory;
    std::unique_ptr<platform::Child> broker;
public:
    Connection(const std::string& profile, const std::filesystem::path& directory);
    // What the broker asks the employee before it sends some text to the model (outgoing.py), or null.
    nlohmann::json question() const;
    // False if the broker does not wait for REVISION.
    bool answer(const std::string& revision, bool allow, bool always) const;
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
};
// Events the broker of this session logged since OFFSET, which moves on past them.
nlohmann::json logged(const std::filesystem::path& directory, std::uint64_t& offset);
} // namespace agent
