#include "store.hpp"
#include <algorithm>

namespace store {
using namespace state;

namespace {
json report(const fs::path& home) {
    const auto known = folders(home);
    json earlier = json::array();
    for (auto folder = known.begin() + 1; folder != known.end(); ++folder)
        earlier.push_back({{"folder", folder->string()}, {"available", platform::private_directory(*folder)}});
    return {{"folder", known.front().string()}, {"available", platform::private_directory(known.front())},
            {"default", home.string()}, {"earlier", std::move(earlier)}};
}

// The private directory inside the one the employee selected.
fs::path prepare(const fs::path& home, const std::vector<fs::path>& known, const std::string& selected) {
    if (selected == "default") return home;
    std::error_code error;
    const auto chosen = fs::canonical(selected, error);
    require(fs::path(selected).is_absolute() && !error && fs::is_directory(chosen),
            "Choose an existing folder with an absolute path");
    if (std::find(known.begin(), known.end(), chosen) != known.end()) return chosen;
    const auto folder = chosen / home.filename();
    if (std::find(known.begin(), known.end(), folder) != known.end()) return folder;
    require(std::none_of(known.begin(), known.end(), [&](const fs::path& other) { return within(folder, other); }),
            "Choose a folder outside the existing session folders");
    require(!platform::replaceable(chosen), "Other users can replace this folder. Choose one that only you can change");
    const bool existed = fs::exists(fs::symlink_status(folder));
    if (!existed) platform::create_private(folder);
    if (platform::private_directory(folder)) return folder;
    if (!existed) fs::remove(folder, error);
    throw std::runtime_error("The session folder must be private to you: " + folder.string());
}
} // namespace

bool valid_id(const std::string& id) {
    return id.size() == 32 && id.find_first_not_of("0123456789abcdef") == std::string::npos;
}

std::vector<fs::path> folders(const fs::path& home) {
    std::vector<fs::path> known;
    if (const auto file = home / "storage.json"; fs::exists(file)) {
        const auto choice = load(file);
        for (const auto& folder : choice.at("folders")) known.emplace_back(folder.get<std::string>());
    }
    if (std::find(known.begin(), known.end(), home) == known.end()) known.push_back(home);
    return known;
}

fs::path current(const fs::path& home) {
    auto folder = folders(home).front();
    require(platform::private_directory(folder), "Session folder unavailable: " + folder.string());
    return folder;
}

std::vector<fs::path> sessions(const fs::path& home) {
    std::vector<fs::path> found;
    for (const auto& folder : folders(home)) {
        if (!platform::private_directory(folder)) continue;
        for (const auto& entry : fs::directory_iterator(folder))
            if (valid_id(entry.path().filename().string()) && fs::is_regular_file(entry.path() / "session.json"))
                found.push_back(entry.path());
    }
    return found;
}

fs::path session(const fs::path& home, const std::string& id) {
    require(valid_id(id), "Invalid session identifier");
    for (const auto& folder : folders(home))
        if (platform::private_directory(folder) && fs::is_directory(fs::symlink_status(folder / id))) return folder / id;
    throw std::runtime_error("Session not found");
}

json command(const fs::path& home, const Args& args) {
    require(args.size() <= 2, "Expected storage [ABSOLUTE_FOLDER|default]");
    if (args.size() == 2) {
        Lock lock(home / "storage.lock", true);
        auto known = folders(home);
        const auto folder = prepare(home, known, args[1]);
        // Earlier folders stay on the list, so changing the place never hides a session or its events.
        std::erase(known, folder);
        known.insert(known.begin(), folder);
        json paths = json::array();
        for (const auto& path : known) paths.push_back(path.string());
        save(home / "storage.json", {{"folders", std::move(paths)}});
    }
    return report(home);
}
} // namespace store
