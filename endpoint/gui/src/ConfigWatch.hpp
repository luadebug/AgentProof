#pragma once

#include "endpoint.hpp"
#include <array>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <memory>
#include <vector>
#include <windows.h>
#elif defined(__APPLE__)
#include <CoreServices/CoreServices.h>
#include <atomic>
#include <climits>
#include <cstdlib>
#include <dispatch/dispatch.h>
#include <memory>
#include <set>
#include <string>
#include <sys/stat.h>
#else
#include <sys/inotify.h>
#include <unistd.h>
#endif

namespace desktop {
// The scanner enumerates the existing directories, including the parents of missing roots. Each directory is
// watched without its subdirectories, for entries created, deleted, renamed or written and for its own removal.
// install() replaces the watches; the old ones stay alive until the replacements are in place.
#if defined(_WIN32)
class ConfigWatch {
    struct Directory {
        HANDLE handle = INVALID_HANDLE_VALUE;
        OVERLAPPED overlapped{};
        bool armed = false;
        alignas(DWORD) std::array<std::byte, 4096> buffer;

        Directory() = default;
        Directory(const Directory&) = delete;
        Directory& operator=(const Directory&) = delete;
        ~Directory() {
            if (armed) {
                DWORD ignored;
                CancelIoEx(handle, &overlapped);
                GetOverlappedResult(handle, &overlapped, &ignored, TRUE);
            }
            if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
        }

        void arm() {
            constexpr DWORD filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
                                     FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_SIZE |
                                     FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SECURITY;
            overlapped = {};
            armed = ReadDirectoryChangesW(handle, buffer.data(), static_cast<DWORD>(buffer.size()), FALSE, filter,
                                          nullptr, &overlapped, nullptr);
        }
    };
    std::vector<std::unique_ptr<Directory>> directories;

public:
    ConfigWatch() = default;
    ConfigWatch(const ConfigWatch&) = delete;
    ConfigWatch& operator=(const ConfigWatch&) = delete;

    bool changed() {
        bool result = false;
        for (auto& directory : directories) {
            if (!directory->armed) continue;
            DWORD size;
            if (GetOverlappedResult(directory->handle, &directory->overlapped, &size, FALSE)) {
                // Zero bytes means the change list overflowed: something changed all the same.
                result = true;
                directory->arm();
            } else if (GetLastError() != ERROR_IO_INCOMPLETE) {
                // The directory itself went away; the rescan this causes installs fresh watches.
                result = true;
                directory->armed = false;
            }
        }
        return result;
    }

    bool install(const Json& paths) {
        std::vector<std::unique_ptr<Directory>> fresh;
        fresh.reserve(paths.size());
        bool complete = true;
        for (const auto& path : paths) {
            auto directory = std::make_unique<Directory>();
            directory->handle = CreateFileW(wide(path.get_ref<const std::string&>()).c_str(), FILE_LIST_DIRECTORY,
                                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                            OPEN_EXISTING,
                                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED |
                                                FILE_FLAG_OPEN_REPARSE_POINT,
                                            nullptr);
            BY_HANDLE_FILE_INFORMATION info;
            if (directory->handle == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(directory->handle, &info) ||
                !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                complete = false;
                continue;
            }
            directory->arm();
            if (!directory->armed) complete = false;
            else fresh.push_back(std::move(directory));
        }
        directories = std::move(fresh);
        return complete;
    }
};
#elif defined(__APPLE__)
class ConfigWatch {
    // FSEvents reports files below the watched trees too; only the watched directories and their entries count.
    struct State {
        std::set<std::string> directories;
        std::atomic<bool> changed{false};
    };
    struct Stream {
        FSEventStreamRef stream = nullptr;
        dispatch_queue_t queue;
        std::unique_ptr<State> state = std::make_unique<State>();

        explicit Stream(dispatch_queue_t queue) : queue(queue) {}
        Stream(const Stream&) = delete;
        Stream& operator=(const Stream&) = delete;
        ~Stream() {
            if (!stream) return;
            FSEventStreamStop(stream);
            FSEventStreamInvalidate(stream);
            FSEventStreamRelease(stream);
            // A callback already running on the queue finishes before its state goes away.
            dispatch_sync_f(queue, nullptr, [](void*) {});
        }
    };

    dispatch_queue_t queue = dispatch_queue_create("agentproof.config-watch", DISPATCH_QUEUE_SERIAL);
    std::unique_ptr<Stream> current;

    static void event(ConstFSEventStreamRef, void* info, std::size_t count, void* paths,
                      const FSEventStreamEventFlags flags[], const FSEventStreamEventId[]) {
        auto& state = *static_cast<State*>(info);
        const auto names = static_cast<char**>(paths);
        constexpr FSEventStreamEventFlags lost = kFSEventStreamEventFlagMustScanSubDirs |
                                                 kFSEventStreamEventFlagUserDropped |
                                                 kFSEventStreamEventFlagKernelDropped |
                                                 kFSEventStreamEventFlagRootChanged;
        for (std::size_t i = 0; i < count; ++i) {
            std::string path = names[i];
            while (path.size() > 1 && path.back() == '/') path.pop_back();
            const auto slash = path.rfind('/');
            const std::string parent = slash == 0 ? "/" : path.substr(0, slash);
            if ((flags[i] & lost) || state.directories.contains(path) || state.directories.contains(parent)) {
                state.changed = true;
                return;
            }
        }
    }

public:
    ConfigWatch() = default;
    ConfigWatch(const ConfigWatch&) = delete;
    ConfigWatch& operator=(const ConfigWatch&) = delete;
    ~ConfigWatch() {
        current.reset();
        dispatch_release(queue);
    }

    bool changed() { return current && current->state->changed.exchange(false); }

    bool install(const Json& paths) {
        auto fresh = std::make_unique<Stream>(queue);
        bool complete = true;
        CFMutableArrayRef roots = CFArrayCreateMutable(nullptr, 0, &kCFTypeArrayCallBacks);
        for (const auto& path : paths) {
            const auto& name = path.get_ref<const std::string&>();
            struct stat info;
            char real[PATH_MAX];
            if (lstat(name.c_str(), &info) != 0 || !S_ISDIR(info.st_mode) || !realpath(name.c_str(), real)) {
                complete = false;
                continue;
            }
            // FSEvents reports resolved paths, such as /private/var for /var.
            fresh->state->directories.insert(name);
            fresh->state->directories.insert(real);
            CFStringRef root = CFStringCreateWithFileSystemRepresentation(nullptr, real);
            CFArrayAppendValue(roots, root);
            CFRelease(root);
        }
        if (CFArrayGetCount(roots) > 0) {
            FSEventStreamContext context{0, fresh->state.get(), nullptr, nullptr, nullptr};
            fresh->stream = FSEventStreamCreate(nullptr, event, &context, roots, kFSEventStreamEventIdSinceNow, 0.1,
                                                kFSEventStreamCreateFlagFileEvents |
                                                    kFSEventStreamCreateFlagNoDefer |
                                                    kFSEventStreamCreateFlagWatchRoot);
            if (fresh->stream) {
                FSEventStreamSetDispatchQueue(fresh->stream, queue);
                if (!FSEventStreamStart(fresh->stream)) complete = false;
            } else {
                complete = false;
            }
        }
        CFRelease(roots);
        current = std::move(fresh);
        return complete;
    }
};
#else
class ConfigWatch {
    int fd = -1;

public:
    ConfigWatch() = default;
    ConfigWatch(const ConfigWatch&) = delete;
    ConfigWatch& operator=(const ConfigWatch&) = delete;
    ~ConfigWatch() { if (fd >= 0) close(fd); }

    bool changed() {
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
#endif
} // namespace desktop
