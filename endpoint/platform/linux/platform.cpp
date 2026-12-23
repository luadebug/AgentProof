// Linux locations and the session terminal.
#include "platform.hpp"

namespace platform {
namespace {
const fs::path started = fs::read_symlink("/proc/self/exe");
} // namespace

const fs::path& program() { return started; }

fs::path system_config() { return "/etc/agentproof"; }

fs::path python() { return "/usr/bin/python3"; }

void open_terminal(const Args& args) {
    Args command{(program().parent_path() / "agentproof-terminal").string(), "AgentProof | omp", program().string()};
    command.insert(command.end(), args.begin(), args.end());
    detach(command, no_handle);
}
} // namespace platform
