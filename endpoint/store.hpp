#pragma once
// Where session folders live. The employee may choose the place. HOME, the state directory, always keeps the
// employee's policy, the decisions about agent settings and the choice itself (storage.json).
#include "state.hpp"

namespace store {
// Every directory that may hold sessions: the current choice first, then earlier ones, always with HOME.
std::vector<state::fs::path> folders(const state::fs::path& home);
// How many MiB one session may take, when the employee chose it.
std::optional<std::uint64_t> size(const state::fs::path& home);
// The directory for new sessions. Throws when it is not reachable, for example on a disconnected disk.
state::fs::path current(const state::fs::path& home);
// The directory of every recorded session in every reachable folder.
std::vector<state::fs::path> sessions(const state::fs::path& home);
// The session with this ID. Throws when it does not exist.
state::fs::path session(const state::fs::path& home, const std::string& id);
bool valid_id(const std::string& id);
// `storage`, `storage DIRECTORY`, `storage default` and `storage size MIB`.
state::json command(const state::fs::path& home, const state::Args& args);
} // namespace store
