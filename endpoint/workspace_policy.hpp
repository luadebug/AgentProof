#pragma once
// The interception decisions every workspace backend shares: withheld names, read-only Git
// metadata, delete and mass-rewrite bursts held for one decision, instruction review and the
// quota. A backend (FUSE, WinFsp) derives from Policy and asks it before each operation.
// Methods return 0 to proceed or an errno value the backend translates for its OS.
#include "platform.hpp"
#include "workspace.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace workspace {
using Clock = std::chrono::steady_clock;

// What an entry holds against the quota besides its bytes.
inline constexpr std::uint64_t entry_cost = 4096;

struct Policy {
    struct Pending {
        std::string kind;
        std::vector<std::string> paths;
        std::size_t count = 0;
        std::string revision;
        std::optional<bool> decision;
        nlohmann::json findings = nlohmann::json::array();
        nlohmann::json detail = nlohmann::json::object();
    };
    struct Burst {
        std::string kind;
        bool allow;
        std::size_t count;
        std::string path;
        Clock::time_point last;
        bool automatic;
    };

    std::filesystem::path project, storage;
    // No write, truncation or rename can change the candidate between inspection
    // and publication. Never hold the quota lock while waiting for a decision.
    std::mutex mutation;
    bool interactive = true;
    bool ask = false;
    // The private home has no originals and no project rules.
    bool plain = false;
    nlohmann::json rules;
    std::shared_ptr<Quota> quota;

    std::mutex mutex;
    std::condition_variable changed;
    bool closed = false;
    std::set<std::string> originals, modified;
    std::shared_ptr<Pending> pending;
    std::optional<Burst> burst;
    std::deque<std::pair<Clock::time_point, std::string>> recent;
    std::map<std::array<std::string, 3>, std::size_t> denials; // Action, outcome and path.
    nlohmann::json events = nlohmann::json::array();
    std::atomic<Clock::rep> touched{Clock::now().time_since_epoch().count()};

    Policy() = default;
    Policy(const Policy&) = delete;
    Policy& operator=(const Policy&) = delete;
    virtual ~Policy() = default;

    // Relative paths are generic ('/'-separated) and never start with '/'.
    bool secret(const std::string& rel) const;
    bool git(const std::string& rel) const;
    void touch();
    // Project rules for one path: an error number, or 0 when the operation may proceed.
    int guarded(const std::string& rel);
    bool live(const std::string& rel);
    void deny(const char* action, const std::string& rel, const char* outcome = "denied");
    // Whether REL is an original that must be refused by name. omp's own folders just look absent:
    // omp retries and then exits when they are refused.
    bool refused(const std::string& rel);
    // Records a look for keys in the private home, which never has any. PROGRAM is the caller's executable
    // where the system tells it. omp itself reads a few of these files at every start, and that is no news.
    void missing(const std::string& rel, const std::string& program = {});
    void forget(const std::string& rel);
    // A destructive operation on an original: deletion or replacement.
    int destroy(const std::string& rel);
    // The first change to an original; past the burst threshold it waits for a decision.
    int modify(const std::string& rel);
    // Reviews the resulting bytes of a control file, read from INPUT positioned at its start,
    // and waits for the employee when the scanner finds something dangerous.
    int instructions(const std::string& rel, platform::Handle input);

    // Charges BYTES of growth in REL. A full quota waits for the employee to raise it when it can be raised.
    // ACCOUNTING is the quota's lock; it is released during the wait.
    bool reserve(std::unique_lock<std::mutex>& accounting, std::uint64_t bytes, const std::string& rel);
    // The quota to propose when BYTES more do not fit, or 0 when it cannot grow that far. Quota lock held.
    std::uint64_t larger(std::uint64_t bytes) const;

    // Copies the original bytes of REL back over the private copy and corrects the quota.
    // Called with `mutex` held; takes the quota mutex itself.
    virtual bool restore_file(const std::string& rel) = 0;

    void settle(Clock::time_point now);
    void flush();
    int intercept(std::unique_lock<std::mutex>& lock, const std::string& kind, const std::string& rel);
    std::size_t restore();
};
} // namespace workspace
