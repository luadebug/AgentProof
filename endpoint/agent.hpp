#pragma once
#include "platform.hpp"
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
bool protected_path(const std::filesystem::path& path, const nlohmann::json& rules);

// The inference broker for one session. DIRECTORY/api is where the sandbox reaches it.
class Connection {
    std::unique_ptr<platform::Child> broker;
public:
    Connection(const std::string& profile, const std::filesystem::path& directory);
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
};
} // namespace agent
