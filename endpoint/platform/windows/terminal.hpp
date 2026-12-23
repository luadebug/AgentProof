#pragma once
#include "win32.hpp"
#include <optional>
#include <thread>

namespace win {
// The agent's own terminal (a pseudoconsole), shown in the console the employee opened. The agent never holds
// a handle to that console: there it could type for the shell behind it, rename the window or fill the clipboard.
class Terminal {
    Handle keys, screen, stop;
    HPCON pseudo = nullptr;
    COORD size{};
    std::thread typing, drawing;
    void type();
    void draw();
public:
    Terminal();
    Terminal(const Terminal&) = delete;
    // Shows what the agent wrote last. The agent must have ended.
    ~Terminal();
    HPCON console() const { return pseudo; }
    // Whether this process reads and writes a console, not files or pipes.
    static bool available();
    // Seconds since the terminal last read or wrote, once there has been one.
    static std::optional<double> idle();
};
}
