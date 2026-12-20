#pragma once

#include <functional>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <string>
#include <vector>

namespace desktop {
using Json = nlohmann::json;
using Command = std::vector<std::string>;

using Backend = std::function<Json(Command, std::string)>;

// A request agentproof-endpoint refused. FIX is a command that fixes the host, when it named one.
struct Refusal : std::runtime_error {
    std::string fix;
    Refusal(const std::string& message, std::string fix) : std::runtime_error(message), fix(std::move(fix)) {}
};

// Runs agentproof-endpoint from the directory of this executable.
Json invoke(Command args, std::string input);
} // namespace desktop
