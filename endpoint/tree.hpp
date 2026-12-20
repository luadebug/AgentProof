#pragma once

#include <filesystem>
#include <functional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace tree {
using json = nlohmann::json;
using path = std::filesystem::path;

// The overlay exception is only for the launcher's own isolated workspace.
json snapshot(const path& root, const path& destination, bool internal_overlay = false,
              const json* copy_policy = nullptr);
json changes(const json& baseline, const json& proposed);
json preview(const path& original, const path& proposed, const std::string& relative);
void apply(const path& root, const path& staged, const json& baseline, const json& proposed,
           const std::vector<std::string>& selected,
           const std::function<void(const std::string&, bool)>& progress);
} // namespace tree
