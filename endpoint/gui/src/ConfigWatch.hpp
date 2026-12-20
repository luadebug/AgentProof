#pragma once

#include "endpoint.hpp"
#include <array>
#include <sys/inotify.h>
#include <unistd.h>

namespace desktop {
// The scanner enumerates the existing directories, including the parents of missing roots.
// Keep the old inotify queue alive until the replacement watches are installed.
class ConfigWatch {
    int fd = -1;

public:
    ConfigWatch() = default;
    ConfigWatch(const ConfigWatch&) = delete;
    ConfigWatch& operator=(const ConfigWatch&) = delete;
    ~ConfigWatch() { if (fd >= 0) close(fd); }

    bool changed() const {
        if (fd < 0) return false;
        std::array<char, 16384> buffer;
        bool result = false;
        while (read(fd, buffer.data(), buffer.size()) > 0) result = true;
        return result;
    }

    bool install(const Json& directories) {
        const int fresh = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
        if (fresh < 0) return false;
        bool complete = true;
        constexpr auto mask = IN_ONLYDIR | IN_DONT_FOLLOW | IN_CLOSE_WRITE | IN_ATTRIB | IN_CREATE |
                              IN_DELETE | IN_MOVED_TO | IN_MOVED_FROM | IN_MOVE_SELF | IN_DELETE_SELF;
        for (const auto& path : directories) {
            if (inotify_add_watch(fresh, path.get_ref<const std::string&>().c_str(), mask) < 0) complete = false;
        }
        if (fd >= 0) close(fd);
        fd = fresh;
        return complete;
    }
};
} // namespace desktop
