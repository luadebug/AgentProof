#pragma once

#include <functional>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace desktop {
using Json = nlohmann::json;
using Command = std::vector<std::string>;

using Backend = std::function<Json(Command, std::string)>;

// Runs agentproof-endpoint from the directory of this executable.
Json invoke(Command args, std::string input);
} // namespace desktop
