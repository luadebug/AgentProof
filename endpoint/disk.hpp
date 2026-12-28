#pragma once
#include "state.hpp"
#include "workspace.hpp"
#include <future>
#include <map>
#include <set>

namespace disk {
using namespace state;

// The desktop opens a separate directory. Only a checked, immutable version may cross in either direction.
json enable(const fs::path& dir, const json& doc);
json location(const fs::path& dir, bool show);
void remove_folder(const fs::path& dir);

class Mirror {
public:
    Mirror(const fs::path& dir, const json& doc, const json& rules, workspace::Filesystem& workspace);
    void poll();
    bool finish();
    ~Mirror();

private:
    using Entries = std::map<std::string, json>;
    fs::path dir, folder, copy, base, stage, home;
    std::string project;
    json rules, original; // ORIGINAL: the entries of the project the session began with
    workspace::Filesystem& workspace;
    Entries employee, agent, common;
    std::map<std::string, std::string> pending;
    std::map<std::string, std::chrono::steady_clock::time_point> retry; // files the analysis model did not answer about
    std::future<bool> task;
    std::chrono::steady_clock::time_point next{};
    bool initial = true;
    bool sync(bool final);
    void scan(const fs::path& root, Entries& entries, std::set<std::string>& locked);
};
} // namespace disk
