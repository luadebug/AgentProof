#pragma once
// Session records shared by the CLI and the interactive agent supervisor.
#include <filesystem>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace state {
namespace fs = std::filesystem;
using json = nlohmann::json;
using Args = std::vector<std::string>;

void require(bool ok, const std::string& message);
// This executable, resolved at startup. Read later, /proc/self/exe can name a path relative to an
// unreachable mount once the process has entered a private mount namespace.
const fs::path& program();
std::string random_id();
std::string digest(const std::string& bytes);
std::string now();
json load(const fs::path& file);
void save(const fs::path& file, const json& value);
json policy(const fs::path& home);
void event(json& doc, const std::string& action, const std::string& outcome, const std::string& path = "",
           bool reviewed = false);
json visible(json doc);
bool git_metadata(const fs::path& path);
bool bare_repository(const fs::path& dir);
// Validates an employee-selected project directory and returns its canonical path.
fs::path project(const fs::path& home, const std::string& selected);
// Seals a proposal for review: classifies every change by policy and moves the session to `review`.
void propose(const fs::path& dir, json& doc, json baseline, json proposal, const json& rules);
void discard_data(const fs::path& dir);
// Audits how many project entries were kept from the agent and its model.
void withheld(json& doc, const json& baseline, const json& rules);

struct Lock {
    int fd;
    bool held;
    explicit Lock(const fs::path& file, bool wait = false);
    Lock(const Lock&) = delete;
    Lock& operator=(const Lock&) = delete;
    ~Lock();
};
} // namespace state
