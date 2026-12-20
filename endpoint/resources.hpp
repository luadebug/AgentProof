#pragma once
// Aggregate CPU, memory and task limits for every protected process tree. Each
// sandbox starts inside its own transient systemd scope, and the host reads the
// limits back from cgroup v2 before the guard lets the agent run.
#include <nlohmann/json.hpp>
#include <string>
#include <sys/types.h>
#include <vector>

namespace resources {
// Fails unless the user's service manager and the cgroup v2 controllers are reachable.
void require_available();

// Starts ARGS in a new scope with the policy limits. The child keeps the terminal on
// 0-2 unless TARGET is one of them; HANDSHAKE becomes TARGET and every other
// descriptor is closed. The guard on the far side writes 'R' and waits for `release`.
pid_t spawn(const std::vector<std::string>& args, int handshake, int target, const nlohmann::json& rules);

// Confirms that PID runs in a scope enforcing exactly the policy limits, then lets the
// guard continue. Throws, without releasing the guard, on any mismatch.
void release(pid_t pid, int handshake, const nlohmann::json& rules);
} // namespace resources
