#include "store.hpp"
#include <algorithm>
#include <charconv>

namespace store {
using namespace state;

namespace {
json report(const fs::path& home) {
    const auto known = folders(home);
    json earlier = json::array();
    for (auto folder = known.begin() + 1; folder != known.end(); ++folder)
        earlier.push_back({{"folder", folder->string()}, {"available", platform::private_directory(*folder)}});
    const bool available = platform::private_directory(known.front());
    std::optional<std::uint64_t> largest;
    const auto size = policy(home, &largest).at("workspace_mib");
    return {{"folder", known.front().string()}, {"available", available},
            {"default", home.string()}, {"earlier", std::move(earlier)},
            {"space", {{"size_mib", size}, {"largest_mib", largest ? json(*largest) : json(nullptr)},
                       {"free_mib", available ? json(fs::space(known.front()).available >> 20) : json(nullptr)}}}};
}

json choice(const fs::path& home) {
    const auto file = home / "storage.json";
    return fs::exists(file) ? load(file) : json::object();
}

void resize(const fs::path& home, const std::string& text) {
    std::uint64_t mib = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), mib);
    require(error == std::errc{} && end == text.data() + text.size() && mib && mib <= 0x7fffffff,
            "Expected a session size in MiB");
    std::optional<std::uint64_t> largest;
    policy(home, &largest);
    require(!largest || mib <= *largest,
            "The administrator allows at most " + std::to_string(largest.value_or(0)) + " MiB per session");
    const auto free = fs::space(current(home)).available >> 20;
    require(mib <= free, "Only " + std::to_string(free) + " MiB are free on the disk of the session folder");
    auto value = choice(home);
    if (!value.contains("folders")) value["folders"] = json::array({home.string()});
    value["size_mib"] = mib;
    save(home / "storage.json", value);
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
    const auto saved = choice(home);
    if (saved.contains("folders"))
        for (const auto& folder : saved.at("folders")) known.emplace_back(folder.get<std::string>());
    if (std::find(known.begin(), known.end(), home) == known.end()) known.push_back(home);
    return known;
}

std::optional<std::uint64_t> size(const fs::path& home) {
    const auto saved = choice(home);
    return saved.contains("size_mib") ? std::optional(saved.at("size_mib").get<std::uint64_t>()) : std::nullopt;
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
    require(args.size() <= 2 || (args.size() == 3 && args[1] == "size"),
            "Expected storage [ABSOLUTE_FOLDER|default|size MIB]");
    if (args.size() == 1) return report(home);
    Lock lock(home / "storage.lock", true);
    if (args.size() == 3) {
        resize(home, args[2]);
    } else {
        auto known = folders(home);
        const auto folder = prepare(home, known, args[1]);
        // Earlier folders stay on the list, so changing the place never hides a session or its events.
        std::erase(known, folder);
        known.insert(known.begin(), folder);
        json paths = json::array();
        for (const auto& path : known) paths.push_back(path.string());
        auto value = choice(home);
        value["folders"] = std::move(paths);
        save(home / "storage.json", value);
    }
    return report(home);
}
} // namespace store
