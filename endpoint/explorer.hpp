#pragma once
// The files of an interactive session as the employee sees them: looking around the private copy, adding files to it
// and opening them. An added file waits outside the copy until it is checked, so the agent never sees a dangerous one
// that nobody let in.
#include "state.hpp"
#include "workspace.hpp"
#include <functional>

namespace explorer {
// Only danger and model doubt require a decision; ordinary scanner notes do not.
std::string level(const state::json& findings);
// Whether the analysis model did not answer about these files.
bool unanswered(const state::json& findings);

// What the employee decides about: a decision made for an earlier verdict of ITEM does not count.
std::string revision(const state::json& item);

// files ID [FOLDER], add ID FOLDER ABSOLUTE_PATH..., admit ID KEY REVISION, discard ID KEY REVISION,
// read ID PATH [KEY], open ID PATH
state::json command(const state::fs::path& home, const state::fs::path& dir, const state::Args& args);

// Carries out the request another process left for the controller of the session, if there is one. QUOTA counts what
// enters the copy; OPEN starts a program inside the sandbox. What happened is saved with DOC.
void serve(const state::fs::path& dir, state::json& doc, workspace::Quota& quota,
           const std::function<void(const std::string&)>& open);
} // namespace explorer
