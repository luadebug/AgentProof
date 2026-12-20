#include "agent.hpp"
#include "state.hpp"
#include <algorithm>
#include <chrono>
#include <cctype>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace agent {
namespace fs = std::filesystem;
using json = nlohmann::json;
using namespace std::chrono_literals;
namespace {
fs::path bin() { return state::program().parent_path(); }

[[noreturn]] void exec(Args args) {
    if (close_range(3, ~0U, 0)) _exit(125);
    std::vector<char*> argv;
    for (auto& arg : args) argv.push_back(arg.data());
    argv.push_back(nullptr);
    unsetenv("LD_LIBRARY_PATH");
    execv(argv.front(), argv.data());
    _exit(126);
}

} // namespace

json helper(const std::string& script, const Args& args, int input) {
    // FUSE workers invoke this while other threads are running. Prepare everything
    // before fork so that the child only needs async-signal-safe operations.
    Args command{"/usr/bin/python3", "-I", bin()/script};
    command.insert(command.end(), args.begin(), args.end());
    std::vector<char*> argv, env;
    for (auto& arg : command) argv.push_back(arg.data());
    argv.push_back(nullptr);
    for (char** e = environ; *e; ++e)
        if (!std::string_view(*e).starts_with("LD_LIBRARY_PATH=")) env.push_back(*e);
    env.push_back(nullptr);
    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC)) throw std::runtime_error("Cannot open helper channel");
    pid_t pid = fork();
    if (pid == 0) {
        if ((input >= 0 && dup2(input, STDIN_FILENO) < 0) ||
            dup2(pipefd[1], STDOUT_FILENO) < 0 || close_range(3, ~0U, 0)) _exit(125);
        execve(argv.front(), argv.data(), env.data());
        _exit(126);
    }
    close(pipefd[1]);
    std::string reply;
    char buf[4096];
    if (pid > 0) {
        while (reply.size() < 32*1024*1024) {
            auto n = read(pipefd[0], buf, sizeof buf);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            reply.append(buf, n);
        }
    }
    close(pipefd[0]);
    int status = -1;
    if (pid > 0) while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    auto value = json::parse(reply, nullptr, false);
    if (value.is_object() && value.contains("error")) throw std::runtime_error(value.at("error").get<std::string>());
    if (status != 0 || value.is_discarded()) throw std::runtime_error("Endpoint helper failed");
    return value;
}

namespace {
void terminate(int pid) {
    if (pid <= 0) return;
    kill(pid, SIGKILL);
    while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
}
} // namespace

fs::path executable(const std::string& name) {
    std::istringstream path(getenv("PATH") ? getenv("PATH") : "");
    for (std::string dir; std::getline(path, dir, ':');) {
        const auto file = fs::path(dir)/name;
        if (file.is_absolute() && !access(file.c_str(), X_OK) && fs::is_regular_file(file)) return fs::canonical(file);
    }
    throw std::runtime_error(name + " is not installed on PATH");
}

json broker(const Args& args) { return helper("broker.py", args); }
json inventory(const fs::path& storage) { return helper("inventory.py", {storage}); }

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

json terminal(const Args& args) {
    auto program = executable("alacritty");
    auto pid = fork();
    if (pid < 0) throw std::runtime_error("Cannot start terminal");
    if (!pid) {
        if (setsid() == -1) _exit(125);
        int null = open("/dev/null", O_RDWR);
        if (null < 0) _exit(125);
        for (int fd = 0; fd < 3; ++fd) if (dup2(null, fd) < 0) _exit(125);
        Args cmd{program, "--config-file", "/dev/null", "--title", "AgentProof | omp", "-o", "terminal.osc52='Disabled'",
                 "-e", state::program()};
        cmd.insert(cmd.end(), args.begin(), args.end());
        exec(std::move(cmd));
    }
    return {{"launched", true}};
}

bool protected_path(const fs::path& path, const json& rules) {
    const auto& relative = path.native();
    for (const auto& value : rules.at("exclude")) {
        const auto& prefix = value.get_ref<const std::string&>();
        if (relative == prefix || (relative.starts_with(prefix) && relative[prefix.size()] == '/')) return true;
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

Connection::Connection(const std::string& profile, const fs::path& directory) {
    if (profile.empty()) return;
    validate_profile(profile, directory/"profile.json");
    const auto socket = directory/"api";
    fs::remove(socket);
    fs::remove(directory/"api.offline");
    const auto parent = getpid();
    pid = fork();
    if (!pid) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent) _exit(125);
        int null = open("/dev/null", O_RDWR);
        if (null < 0 || dup2(null, 0) < 0 || dup2(null, 1) < 0) _exit(125);
        exec({"/usr/bin/python3", "-I", bin()/"broker.py", "serve", profile, socket});
    }
    if (pid < 0) throw std::runtime_error("Cannot start inference broker");
    for (int n = 0; n < 250; ++n) {
        if (waitpid(pid, nullptr, WNOHANG) == pid) throw std::runtime_error("Broker refused profile or credential settings");
        if (fs::is_socket(socket)) return;
        std::this_thread::sleep_for(20ms);
    }
    terminate(pid);
    throw std::runtime_error("Inference broker did not become ready");
}
Connection::~Connection() { terminate(pid); }
} // namespace agent
