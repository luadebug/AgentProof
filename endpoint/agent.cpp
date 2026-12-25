#include "agent.hpp"
#include "state.hpp"
#include <algorithm>
#include <chrono>
#include <cctype>
#include <fstream>
#include <stdexcept>
#include <thread>

namespace agent {
namespace fs = std::filesystem;
using json = nlohmann::json;
using namespace std::chrono_literals;
namespace {
fs::path bin() { return platform::program().parent_path(); }

template<typename Names>
bool within(const fs::path& path, const Names& names) {
    return std::any_of(path.begin(), path.end(), [&](const fs::path& part) {
        auto name = part.string();
        std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return std::tolower(c); });
        return std::find(names.begin(), names.end(), name) != names.end();
    });
}
} // namespace

json helper(const std::string& script, const Args& args, platform::Handle input) {
    // FUSE workers invoke this while other threads are running; platform::run is thread-safe.
    Args command{platform::python().string(), "-I", (bin() / script).string()};
    command.insert(command.end(), args.begin(), args.end());
    const auto [status, reply] = platform::run(command, input);
    auto value = json::parse(reply, nullptr, false);
    if (value.is_object() && value.contains("error")) throw std::runtime_error(value.at("error").get<std::string>());
    if (status != 0 || value.is_discarded()) throw std::runtime_error("Endpoint helper failed");
    return value;
}

json broker(const Args& args) { return helper("broker.py", args); }
json inventory(const fs::path& storage) { return helper("inventory.py", {storage.string()}); }

void validate_profile(const std::string& id, const fs::path& output) {
    auto config = broker({"connections"});
    for (const auto& profile : config.at("profiles")) {
        if (profile.at("id") != id) continue;
        if (!output.empty()) {
            std::ofstream out(output);
            out.exceptions(std::ios::failbit | std::ios::badbit);
            out << json{{"model", profile.at("model")}};
            out.close();
        }
        return;
    }
    throw std::runtime_error("Unknown or unauthorized inference profile");
}

bool harness_path(const fs::path& path) { return within(path, std::array{".omp", ".pi"}); }
bool key_folder(const fs::path& path) { return within(path, key_folders); }

bool protected_path(const fs::path& path, const json& rules) {
    const auto relative = path.generic_string();
    for (const auto& value : rules.at("exclude")) {
        const auto& prefix = value.get_ref<const std::string&>();
        if constexpr (!platform::case_insensitive_names) {
            if (relative == prefix || (relative.starts_with(prefix) && relative[prefix.size()] == '/')) return true;
        } else {
            const fs::path excluded(prefix);
            auto name = path.begin(), part = excluded.begin();
            while (name != path.end() && part != excluded.end() &&
                   platform::same_name(name->generic_string(), part->generic_string())) {
                ++name;
                ++part;
            }
            if (part == excluded.end()) return true;
        }
    }
    for (const auto& part : path) {
        auto s = part.string();
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::tolower(c); });
        if ((s == ".git" && !rules.at("git_history").get<bool>()) ||
            s == ".ssh" || s == ".aws" || s == ".gnupg" || s == ".kube" || s == ".docker" ||
            s == ".omp" || s == ".pi" || s == ".netrc" || s == ".npmrc" || s == ".git-credentials" ||
            s == ".env" || s.starts_with(".env.") || s == "id_rsa" || s == "id_ed25519" || s == "id_ecdsa" ||
            s.ends_with(".key") || s.ends_with(".pem") || s.ends_with(".p12") || s.ends_with(".pfx") ||
            s.ends_with(".credentials.json") || s == "credentials.json" || s == "auth.json" ||
            s == "secrets" || s == "secrets.json" || s.ends_with(".tfstate") ||
            s.find(".tfstate.") != std::string::npos || s.ends_with(".tfplan")) return true;
    }
    return false;
}

Connection::Connection(const std::string& profile, const fs::path& directory) : directory(directory) {
    if (profile.empty()) return;
    validate_profile(profile, directory / "profile.json");
    // The broker creates DIRECTORY/api once it accepts connections: a socket on POSIX, the
    // pipe or port it serves elsewhere.
    const auto endpoint = directory / "api";
    fs::remove(endpoint);
    fs::remove(directory / "api.offline");
    broker = std::make_unique<platform::Child>(
        Args{platform::python().string(), "-I", (bin() / "broker.py").string(), "serve", profile, endpoint.string()});
    for (int n = 0; n < 250; ++n) {
        if (broker->exited()) throw std::runtime_error("Broker refused profile or credential settings");
        if (fs::exists(fs::symlink_status(endpoint))) return;
        std::this_thread::sleep_for(20ms);
    }
    throw std::runtime_error("Inference broker did not become ready");
}

json Connection::question() const {
    std::ifstream input(directory / "api.question");
    if (!input) return nullptr;
    auto asked = json::parse(input, nullptr, false);
    return asked.is_discarded() ? json() : asked;
}

bool Connection::answer(const std::string& revision, bool allow, bool always) const {
    const auto asked = question();
    if (asked.is_null() || asked.at("revision") != revision) return false;
    state::save(directory / "api.answer", {{"revision", revision}, {"allow", allow}, {"always", always}});
    return true;
}

json logged(const fs::path& directory, std::uint64_t& offset) {
    json events = json::array();
    std::ifstream input(directory / "api.events", std::ios::binary);
    if (!input || !input.seekg(static_cast<std::streamoff>(offset))) return events;
    // The last line may still be on its way.
    for (std::string line; std::getline(input, line) && !input.eof(); offset += line.size() + 1)
        events.push_back(json::parse(line));
    return events;
}
} // namespace agent
