#pragma once
// Interactive protected agent sessions: a persistent private workspace, an
// OS sandbox with no network except the inference broker, real-time
// interception of destructive operations, pause on disconnect and explicit resume.
#include "state.hpp"

namespace supervisor {
// create ABSOLUTE_PROJECT PROFILE_ID|- [ABSOLUTE_EXECUTABLE ARGS...]; without an executable, omp.
state::json create(const state::fs::path& home, const state::Args& args);
// Runs the session in the calling terminal until it pauses, stops or reaches review.
state::json attach(const state::fs::path& home, const state::fs::path& dir);
state::json finish(const state::fs::path& home, const state::fs::path& dir);
state::json stop(const state::fs::path& dir);
// intervene ID REVISION allow|deny
state::json intervene(const state::fs::path& dir, const state::Args& args);
} // namespace supervisor
