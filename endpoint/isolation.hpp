#pragma once
// The OS sandbox around an agent. Each OS implements this header under platform/<os>/.
#include "tools.hpp"
#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

namespace isolation {
// Isolation this host cannot provide. The session does not start; nothing falls back to a
// weaker tier.
struct Unavailable : std::runtime_error {
    std::string fix; // a command that fixes the host, or empty when none is known
    Unavailable(const std::string& message, std::string fix) : std::runtime_error(message), fix(std::move(fix)) {}
};

// Why an agent never ran: it died or timed out while its sandbox was being set up.
extern const char* const setup_failed;
// How long the sandbox may take to report readiness (macOS boots a whole guest).
std::chrono::seconds setup_timeout();

// Checks, before anything is copied or started, that this host can run the policy's tier.
// Linux: Landlock, unprivileged user namespaces for bubblewrap and, for the VM tier, KVM, QEMU,
// virtiofsd and a readable kernel image. Elsewhere the VM tier is unavailable.
void preflight(const nlohmann::json& rules);

// The omp that sessions run. Linux and Windows: the employee's own, from PATH. macOS: the Linux build that
// comes with the guest, because the employee's cannot run there.
std::filesystem::path omp();

// Paths every sandbox builds for itself; an administrator cannot lend them as tool directories.
bool reserved(const std::filesystem::path& path);
// The search path every sandbox ends with, after the lent tool directories.
std::string system_path();

// A one-command session started by `start` or `run`, in a detached worker.
struct Job {
    std::filesystem::path directory;
    std::filesystem::path original;
    std::vector<std::string> command;
    std::string demo;
    std::string folder;
    nlohmann::json rules; // The effective protection policy.
};
// Runs the job against a private copy of DIRECTORY/lower and returns the snapshot of the staged
// result. READY runs once the command is confirmed to run under the policy limits.
nlohmann::json run(const Job& job, const std::function<void()>& ready);

// The command that shows FILE, a path inside the project, to the employee in a desktop program within the sandbox.
// Throws Unavailable when this system or the policy's tier cannot do that.
std::vector<std::string> viewer(const nlohmann::json& rules, const std::filesystem::path& file);

// Interactive sessions call this once, before they mount the workspace views
// (Linux: a private user and mount namespace).
void private_mounts();

// What an interactive agent is launched with.
struct Launch {
    std::filesystem::path dir; // the session: dir/"mnt" is the project view, dir/"home-mnt" the private home
    nlohmann::json doc;        // the session record
    nlohmann::json rules;      // the effective policy
    bool resumed;
    tools::Mounts kit;         // the administrator's lent tool directories
    std::vector<std::string> app{}; // from viewer(): run this on the desktop, beside the agent, instead of the agent
};

// The sandboxed agent process tree on the employee's terminal, held until its limits are confirmed.
class Agent {
public:
    explicit Agent(const Launch& launch);
    Agent(const Agent&) = delete;
    Agent& operator=(const Agent&) = delete;
    // Non-blocking. True once the agent runs under confirmed limits. Throws when the limits
    // cannot be confirmed; the agent is then never released.
    bool started();
    // Non-blocking. The whole tree is gone.
    bool exited();
    ~Agent(); // kills the whole tree
    struct Impl;

private:
    std::unique_ptr<Impl> impl;
};
} // namespace isolation
