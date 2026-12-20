#pragma once
#include <filesystem>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

namespace isolation {
struct Job {
    std::filesystem::path directory;
    std::filesystem::path original;
    std::vector<std::string> command;
    std::string demo;
    std::string folder;
    nlohmann::json rules; // The effective protection policy.
};
struct Snapshot {
    nlohmann::json baseline;
    nlohmann::json proposal;
};
Snapshot run(const Job& job, const std::function<void()>& ready);

// Isolation this host cannot provide. The session does not start; nothing falls back to a
// weaker tier.
struct Unavailable : std::runtime_error {
    std::string fix; // a command that fixes the host, or empty when none is known
    Unavailable(const std::string& message, std::string fix) : std::runtime_error(message), fix(std::move(fix)) {}
};

// Checks, before anything is copied or started, that this host can run the policy's tier:
// Landlock, unprivileged user namespaces for bubblewrap and, for the VM tier, KVM, QEMU,
// virtiofsd and a readable kernel image.
void preflight(const nlohmann::json& rules);
}
