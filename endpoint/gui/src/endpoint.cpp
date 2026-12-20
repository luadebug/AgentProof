#include "endpoint.hpp"

#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <filesystem>
#include <memory>
#include <spawn.h>
#include <stdexcept>
#include <system_error>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

namespace desktop {
namespace {
void check(int error) {
    if (error != 0) throw std::system_error(error, std::generic_category());
}

struct Channel {
    posix_spawn_file_actions_t actions;
    int input = -1;
    int output = -1;
    int payload = -1;

    Channel() { check(posix_spawn_file_actions_init(&actions)); }
    ~Channel() {
        posix_spawn_file_actions_destroy(&actions);
        if (input >= 0) close(input);
        if (output >= 0) close(output);
        if (payload >= 0) close(payload);
    }
};
} // namespace

Json invoke(Command args, std::string input) {
    const auto program = std::filesystem::read_symlink("/proc/self/exe").parent_path() / "agentproof-endpoint";
    std::vector<char*> argv;
    argv.reserve(args.size() + 2);
    argv.push_back(const_cast<char*>(program.c_str()));
    for (auto& arg : args) {
        if (arg.find('\0') != std::string::npos) throw std::invalid_argument("NUL in argument");
        argv.push_back(arg.data());
    }
    argv.push_back(nullptr);

    Channel channel;
    int pipeEnds[2];
    if (pipe2(pipeEnds, O_CLOEXEC) < 0) check(errno);
    channel.input = pipeEnds[0];
    channel.output = pipeEnds[1];
    check(posix_spawn_file_actions_adddup2(&channel.actions, channel.output, STDOUT_FILENO));
    if (input.empty()) {
        check(posix_spawn_file_actions_addopen(&channel.actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0));
    } else {
        // Credentials travel only on stdin. Never forward parser diagnostics containing input.
        channel.payload = memfd_create("agentproof-input", MFD_CLOEXEC);
        if (channel.payload < 0) check(errno);
        if (write(channel.payload, input.data(), input.size()) != static_cast<ssize_t>(input.size()) ||
            lseek(channel.payload, 0, SEEK_SET) != 0) throw std::runtime_error("Cannot prepare connection input");
        check(posix_spawn_file_actions_adddup2(&channel.actions, channel.payload, STDIN_FILENO));
        check(posix_spawn_file_actions_addopen(&channel.actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0));
    }
    check(posix_spawn_file_actions_addclosefrom_np(&channel.actions, 3));
    auto release = [](FILE* file) { fclose(file); };
    std::unique_ptr<FILE, decltype(release)> stream(fdopen(channel.input, "r"));
    if (!stream) check(errno);
    channel.input = -1;

    pid_t child;
    check(posix_spawn(&child, program.c_str(), &channel.actions, nullptr, argv.data(), environ));
    close(channel.output);
    channel.output = -1;
    auto reply = Json::parse(stream.get(), nullptr, false);
    stream.reset();
    int status;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) check(errno);
    }
    if (reply.is_discarded()) throw std::runtime_error("Invalid JSON: agentproof-endpoint");
    if (reply.contains("error")) throw Refusal(reply.at("error").get<std::string>(), reply.value("fix", ""));
    if (!WIFEXITED(status) || (WEXITSTATUS(status) != 0 && !reply.contains("state") &&
                              !(WEXITSTATUS(status) == 3 && reply.value("blocked", false)))) {
        throw std::runtime_error("agentproof-endpoint: exit failure");
    }
    return reply;
}
} // namespace desktop
