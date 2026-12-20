#pragma once
#include <filesystem>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace agent {
using Args = std::vector<std::string>;
std::filesystem::path executable(const std::string& name);
nlohmann::json helper(const std::string& script, const Args& args, int input = -1);
nlohmann::json broker(const Args& args);
nlohmann::json inventory(const std::filesystem::path& storage);
nlohmann::json terminal(const Args& args);
void validate_profile(const std::string& id, const std::filesystem::path& output = {});
bool protected_path(const std::filesystem::path& path, const nlohmann::json& rules);

class Connection {
    int pid = -1;
public:
    Connection(const std::string& profile, const std::filesystem::path& directory);
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    ~Connection();
};
} // namespace agent
