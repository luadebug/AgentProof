#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace tree {
using json = nlohmann::json;
using path = std::filesystem::path;

// How large a project may be. Only its first copy is held to this: later the workspace quota bounds the private
// copy, and an original that grew no longer matches its baseline.
struct Limits {
    std::uint64_t files = UINT64_MAX, bytes = UINT64_MAX;
    Limits() = default;
    explicit Limits(const json& policy);
    // The next entry of a tree that already has COUNT of them.
    void entry(std::uint64_t count) const;
    // Adds a file of SIZE bytes to TOTAL.
    void file(std::uint64_t& total, std::uint64_t size) const;
};

// Fingerprints ROOT and, unless DESTINATION is empty, copies it there. COPY_POLICY withholds files and bounds the size.
json snapshot(const path& root, const path& destination, const json* copy_policy = nullptr);
json changes(const json& baseline, const json& proposed);
// Fails with the first of SELECTED that is no longer in the original as it was in the baseline. Other files may
// have changed: an office program writes its lock beside a document that is only being read.
void unchanged(const json& baseline, const json& current, const std::vector<std::string>& selected);
// Pin one existing entry without following links. Reuse a hash only while identity and timestamps match.
// With a staging directory, copy the same bytes we hash into a new private file of the same name.
json version(const path& root, const std::string& name, const json* cached = nullptr, const path& stage = {});
// Compare and replace one entry on the session disk or in the private workspace, never the original.
void publish(const path& root, const std::string& name, const json* before, const path& stage, const json* after,
             bool from_agent = false);
json preview(const path& original, const path& proposed, const std::string& relative);
void apply(const path& root, const path& staged, const json& baseline, const json& proposed,
           const std::vector<std::string>& selected,
           const std::function<void(const std::string&, bool)>& progress);
} // namespace tree
