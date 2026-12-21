#pragma once
#include "state.hpp"
#include <string_view>

namespace configs {
using state::json;
using std::filesystem::path;

struct Blocked { json report; };
json command(const path& home, state::Args args, platform::Handle input = platform::no_handle);
// Extend the copy policy before snapshotting. A second check uses the actual copy,
// not whatever happens to be at the original path when the agent starts.
void preflight(const path& home, const path& root, json& rules, const path& copy = {});
json snapshot(const path& home, const path& root, const path& copy, json& rules);
void include_exclusions(json& rules, const json& paths);
void resume(const path& dir, const json& doc, json& rules);
bool candidate(std::string_view relative);
bool dangerous(const json& findings);
json inspect(const path& home, const path& root, const std::string& relative, const path& file,
             platform::Handle input = platform::no_handle, bool private_home = false);
json inspect_change(const path& dir, const path& root, const json& item);
} // namespace configs
