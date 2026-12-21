// macOS locations and Terminal.app launch.
#include "platform.hpp"
#include <mach-o/dyld.h>
#include <sys/stat.h>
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
std::string quote(const std::string& text) {
    std::string result = "'";
    for (char c : text) result += c == '\'' ? "'\\''" : std::string(1, c);
    return result + "'";
}
}
const fs::path& program() { return started; }
fs::path system_config() { return "/Library/Application Support/AgentProof"; }
fs::path python() { return "/usr/local/bin/python3"; }
void open_terminal(const Args& args) {
    unsigned char nonce[16]; random_bytes(nonce, sizeof nonce);
    std::string name = "terminal-";
    constexpr char hex[] = "0123456789abcdef";
    for (auto byte : nonce) { name += hex[byte >> 4]; name += hex[byte & 15]; }
    const auto script = state_root() / (name + ".command");
    std::string text = "#!/bin/sh\nrm -f " + quote(script.string()) + "\nexec " + quote(program().string());
    for (const auto& arg : args) text += " " + quote(arg);
    save_file(script, text + "\n");
    if (chmod(script.c_str(), 0700)) throw std::runtime_error("Cannot prepare session terminal");
    detach({"/usr/bin/open", "-a", "Terminal", script.string()}, no_handle);
}
}
