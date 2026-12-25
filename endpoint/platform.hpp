#pragma once
// Operating system services for the portable endpoint core. Every supported OS implements
// this header under platform/<os>/ (POSIX parts shared under platform/posix/). Portable
// files call the OS only through this header and isolation.hpp.
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace platform {
namespace fs = std::filesystem;
using Args = std::vector<std::string>;

#ifdef _WIN32
using Handle = void*; // HANDLE
inline const Handle no_handle = reinterpret_cast<Handle>(static_cast<std::intptr_t>(-1));
inline constexpr char path_list_separator = ';';
#else
using Handle = int; // file descriptor
inline const Handle no_handle = -1;
inline constexpr char path_list_separator = ':';
#endif
// The default file systems of macOS and Windows fold case: a protected name matches in any case there.
#if defined(_WIN32) || defined(__APPLE__)
inline constexpr bool case_insensitive_names = true;
#else
inline constexpr bool case_insensitive_names = false;
#endif

// One UTF-8 filename component: exact bytes on Linux, native case/canonical comparison elsewhere.
bool same_name(std::string_view a, std::string_view b);

// This program's command line as UTF-8.
Args arguments(int argc, char** argv);
// This executable, resolved at startup. Read later, /proc/self/exe can name a path relative to an
// unreachable mount once the process has entered a private mount namespace.
const fs::path& program();
// The employee recorded in sessions and events: the uid (POSIX) or the user SID string (Windows).
nlohmann::json account();
std::string host();
// root or an elevated administrator, who could bypass the sandbox: protected sessions refuse to run.
bool privileged();
// The employee's home directory.
fs::path home();
// The private per-user state directory, created owner-only and verified.
fs::path state_root();
// Creates DIR, unless it exists, for the employee only. Its parent must exist.
void create_private(const fs::path& dir);
// Whether DIR is a real directory that belongs to the employee and that no other user may open.
bool private_directory(const fs::path& dir);
// Whether another user could put a different directory in the place of something inside DIR.
bool replaceable(const fs::path& dir);
// The administrator's configuration directory, which holds policy.json.
fs::path system_config();
// The interpreter for endpoint helpers. It never comes from the employee's PATH.
fs::path python();
#ifndef _WIN32
// A tool of the build. A copy of the program made for another computer carries the tool beside it.
std::string shipped(const char* name, const char* built);
#endif
void random_bytes(void* data, std::size_t size);
// Prepares this process: new files and directories are private to the employee, and no file it opens can take
// the place of a standard stream its caller closed.
void prepare();

// Replaces FILE with BYTES atomically and durably: temporary file, flush, rename, directory sync.
void save_file(const fs::path& file, const std::string& bytes);

// An exclusive lock held by this process (and a detached worker that inherited it) until destruction.
struct Lock {
    Handle handle;
    bool held;
    explicit Lock(const fs::path& file, bool wait = false);
    // Takes over a lock handle inherited from the process that started this one.
    explicit Lock(Handle inherited);
    Lock(const Lock&) = delete;
    Lock& operator=(const Lock&) = delete;
    ~Lock();
};

// NAME on PATH (with PATHEXT on Windows), canonical. Throws when absent.
fs::path find_executable(const std::string& name);
bool executable_file(const fs::path& file);

struct Output {
    int status;
    std::string text;
};
// Runs ARGV with INPUT (without it, this process's own) as standard input and returns its exit status and standard
// output, plus standard error when MERGE, up to LIMIT bytes. Never inherits other handles and
// never passes the loader's library path. Safe to call from several threads at once.
Output run(const Args& argv, Handle input = no_handle, bool merge = false, std::size_t limit = 32u << 20);
// Starts ARGV in a new session without a terminal. KEEP stays open in the new process, where
// `inherited()` returns it.
void detach(const Args& argv, Handle keep);
// The handle passed to `detach`, in the process it started.
Handle inherited();

// A helper process that never outlives this one, with no standard input or output.
class Child {
public:
    explicit Child(const Args& argv);
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;
    // The process has ended.
    bool exited();
    ~Child(); // kills it
    struct Impl;

private:
    std::unique_ptr<Impl> impl;
};

// Opens a new terminal window that runs this program with ARGS.
void open_terminal(const Args& args);

// The controlling terminal of an interactive session. Construction stops Ctrl+C, Ctrl+Z and quit
// from reaching the controller for the rest of its life; destruction restores the terminal mode a
// killed agent may have left.
class Console {
public:
    Console();
    Console(const Console&) = delete;
    Console& operator=(const Console&) = delete;
    ~Console();
    // Seconds since the employee or the agent last used the terminal, if the OS records it.
    std::optional<double> idle() const;
    struct Impl;

private:
    std::unique_ptr<Impl> impl;
};
} // namespace platform
