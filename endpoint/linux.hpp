#pragma once
#include <filesystem>
#include <functional>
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
}
