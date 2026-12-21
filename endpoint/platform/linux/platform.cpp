// Linux locations and the desktop terminal.
#include "platform.hpp"

#include <stdexcept>

namespace platform {
namespace {
const fs::path started = fs::read_symlink("/proc/self/exe");
} // namespace

const fs::path& program() { return started; }

fs::path system_config() { return "/etc/agentproof"; }

fs::path python() { return "/usr/bin/python3"; }

void open_terminal(const Args& args) {
    Args command{find_executable("alacritty").string(), "--config-file", "/dev/null", "--title", "AgentProof | omp",
                 "-o", "terminal.osc52='Disabled'", "-e", program().string()};
    command.insert(command.end(), args.begin(), args.end());
    detach(command, no_handle);
}
} // namespace platform
