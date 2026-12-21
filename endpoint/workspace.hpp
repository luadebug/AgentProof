#pragma once
// The interactive agent's view of its private project copy. A user-space file system
// (FUSE, FUSE-T or WinFsp) served from outside the sandbox sees every operation as it happens,
// so the first destructive operation on an original file blocks until the employee decides.
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <vector>

namespace workspace {
struct Policy;

struct Prompt {
    std::string kind; // "delete", "rewrite" or "instructions"
    std::vector<std::string> paths;
    std::size_t count;
    std::string revision;
    nlohmann::json findings;
};

// Bytes the agent may keep across its private copy and private home. Each file
// counts its apparent size and every entry 4 KiB, so neither large nor many files escape.
struct Quota {
    explicit Quota(std::uint64_t limit) : limit(limit) {}
    const std::uint64_t limit;
    std::uint64_t used = 0;
    std::mutex mutex; // Held by the caller of `charge` and `release`.
    bool charge(std::uint64_t bytes);
    void release(std::uint64_t bytes);
};

class Filesystem {
public:
    // The project copy. `entries` are the baseline tree entries of the original project;
    // `ask` false denies every destructive operation on originals without a prompt.
    // `rules` withhold credentials and administrator exclusions.
    Filesystem(const std::filesystem::path& backing, const std::filesystem::path& original,
               const nlohmann::json& entries, const std::filesystem::path& mountpoint, bool ask,
               const nlohmann::json& rules, std::shared_ptr<Quota> quota);
    // A detached command has no live reviewer. Only enforce withholding here;
    // the same sealed proposal and control review still gate publication.
    Filesystem(const std::filesystem::path& backing, const std::filesystem::path& mountpoint,
               const nlohmann::json& rules, std::shared_ptr<Quota> quota);
    // The private home shares the quota and instruction gate, but has no project originals.
    Filesystem(const std::filesystem::path& backing, const std::filesystem::path& mountpoint,
               std::shared_ptr<Quota> quota);
    Filesystem(const Filesystem&) = delete;
    Filesystem& operator=(const Filesystem&) = delete;
    ~Filesystem();

    std::optional<Prompt> prompt();
    bool decide(const std::string& revision, bool allow);
    // Audit events accumulated since the previous call.
    nlohmann::json drain();
    // Denies every waiting and later destructive operation.
    void close();
    // When the agent last touched this file system.
    std::chrono::steady_clock::time_point active() const;

private:
    // The OS backend, which derives from Policy.
    std::unique_ptr<Policy> impl;
};
} // namespace workspace
