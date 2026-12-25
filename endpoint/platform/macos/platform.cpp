// macOS locations and the session terminal.
#include "platform.hpp"
#include <mach-o/dyld.h>
#include <stdexcept>

namespace platform {
namespace {
const fs::path started = [] {
    std::uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    std::string name(size, '\0');
    if (_NSGetExecutablePath(name.data(), &size)) throw std::runtime_error("Cannot locate endpoint executable");
    return fs::canonical(name.c_str());
}();
}
const fs::path& program() { return started; }
fs::path system_config() { return "/Library/Application Support/AgentProof"; }
fs::path python() { return "/usr/local/bin/python3"; }
void open_terminal(const Args& args) {
    // The employee's own settings do not apply. The agent cannot rename the window or reach the clipboard.
    Args command{shipped("alacritty", ALACRITTY), "--config-file", "/dev/null", "--title", "AgentProof | omp",
                 "-o", "terminal.osc52='Disabled'", "-e", program().string()};
    command.insert(command.end(), args.begin(), args.end());
    detach(command, no_handle);
}
}
