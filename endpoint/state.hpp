#pragma once
// Session records shared by the CLI and the interactive agent supervisor.
#include "platform.hpp"
#include <filesystem>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <vector>

namespace state {
namespace fs = std::filesystem;
using json = nlohmann::json;
using Args = std::vector<std::string>;
using platform::Lock;

void require(bool ok, const std::string& message);
std::string random_id();
std::string digest(const std::string& bytes);
std::string now();
json load(const fs::path& file);
void save(const fs::path& file, const json& value);
// The effective rules. LARGEST receives the size limit that a policy file sets for a session, if any does.
json policy(const fs::path& home, std::optional<std::uint64_t>* largest = nullptr);
void event(json& doc, const std::string& action, const std::string& outcome, const std::string& path = "",
           bool reviewed = false);
json visible(json doc);
// PATH is BASE or lies inside it. Compares names, not files.
bool within(const fs::path& path, const fs::path& base);
bool git_metadata(const fs::path& path);
bool bare_repository(const fs::path& dir);
// Validates an employee-selected project directory and returns its canonical path.
fs::path project(const fs::path& home, const std::string& selected);
// Seals a proposal for review: classifies every change by policy and moves the session to `review`.
void propose(const fs::path& dir, json& doc, json baseline, json proposal, const json& rules);
void discard_data(const fs::path& dir);
// Audits how many project entries were kept from the agent and its model.
void withheld(json& doc, const json& baseline, const json& rules);
} // namespace state
