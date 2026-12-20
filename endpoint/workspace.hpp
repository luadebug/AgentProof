#pragma once
// The interactive agent's view of its private project copy. A FUSE file system
// served from outside the sandbox sees every operation as it happens, so the
// first destructive operation on an original file blocks until the employee decides.
#include <filesystem>
#include <memory>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <vector>

namespace workspace {
struct Prompt {
    std::string kind; // "delete" or "rewrite"
    std::vector<std::string> paths;
    std::size_t count;
    std::string revision;
};

class Filesystem {
public:
    // `entries` are the baseline tree entries of the original project; `ask`
    // false denies every destructive operation on originals without a prompt.
    Filesystem(const std::filesystem::path& backing, const std::filesystem::path& original,
               const nlohmann::json& entries, const std::filesystem::path& mountpoint, bool ask);
    Filesystem(const Filesystem&) = delete;
    Filesystem& operator=(const Filesystem&) = delete;
    ~Filesystem();

    std::optional<Prompt> prompt();
    bool decide(const std::string& revision, bool allow);
    // Audit events accumulated since the previous call.
    nlohmann::json drain();
    // Denies every waiting and later destructive operation.
    void close();

    struct Impl;

private:
    std::unique_ptr<Impl> impl;
};
} // namespace workspace
