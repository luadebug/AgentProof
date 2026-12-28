// The workspace served through libfuse3: the Linux kernel FUSE driver.
#define FUSE_USE_VERSION 312
#include "workspace_policy.hpp"
#include "configs.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <poll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <map>
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <fuse3/fuse.h>
#include <fuse3/fuse_log.h>
#include <set>
#include <vector>
#include <stdexcept>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#ifdef __APPLE__
#include "darwin.hpp"
#include <csignal>
#include <fuse3/fuse_lowlevel.h>
// FUSE-T exports the 3.12 loop but its header leaves it undeclared.
extern "C" int fuse_loop_mt_312(struct fuse* f, struct fuse_loop_config* config);
#else
#include <linux/openat2.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#endif

namespace workspace {
namespace fs = std::filesystem;
using json = nlohmann::json;

namespace {
// Never follow links, never leave the pinned directory, never cross mounts.
int beneath(int dir, const std::string& rel, int flags, mode_t mode = 0) {
#ifdef __APPLE__
    const int fd = open_beneath(dir, rel.empty() ? "." : rel, flags, mode);
    return fd < 0 ? -errno : fd;
#else
    open_how how{};
    how.flags = static_cast<__u64>(flags | O_CLOEXEC);
    how.mode = mode;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
    const int fd = static_cast<int>(syscall(SYS_openat2, dir, rel.empty() ? "." : rel.c_str(), &how, sizeof how));
    return fd < 0 ? -errno : fd;
#endif
}

struct Fd {
    int fd = -1;
    Fd() = default;
    explicit Fd(int value) : fd(value) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() { if (fd >= 0) ::close(fd); }
};

std::string relative(const char* path) { return path[0] == '/' ? path + 1 : path; }

// What an existing entry holds against the quota.
std::uint64_t cost(const struct stat& st) {
    return entry_cost + (S_ISREG(st.st_mode) || S_ISLNK(st.st_mode) ? static_cast<std::uint64_t>(st.st_size) : 0);
}

#ifdef __APPLE__
// The guest's kernel speaks FUSE to its own /dev/fuse; a relay in the guest forwards each message
// over a virtio console to this session. Framing: little-endian uint32 length then the FUSE message.
bool read_exact(int fd, void* data, std::size_t size) {
    auto* bytes = static_cast<unsigned char*>(data);
    while (size) {
        const auto n = ::read(fd, bytes, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes += n;
        size -= static_cast<std::size_t>(n);
    }
    return true;
}
bool write_exact(int fd, std::vector<iovec>& parts) {
    for (std::size_t i = 0; i < parts.size();) {
        auto n = ::writev(fd, &parts[i], static_cast<int>(parts.size() - i));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        for (; i < parts.size() && static_cast<std::size_t>(n) >= parts[i].iov_len; ++i) n -= static_cast<ssize_t>(parts[i].iov_len);
        if (n) {
            parts[i].iov_base = static_cast<unsigned char*>(parts[i].iov_base) + n;
            parts[i].iov_len -= static_cast<std::size_t>(n);
        }
    }
    return true;
}
// The FUSE protocol carries errno values; the host is Darwin while the mounted client is the Linux
// guest kernel, whose errno numbers differ above the first few values.
// The guest kernel speaks Linux open(2) flags; libfuse passes them through untouched. O_DIRECTORY and
// O_NOFOLLOW have other numbers on arm64, where 0x10000 is O_DIRECT and 0x20000 is O_LARGEFILE.
int host_flags(int flags) {
    static const int directory = apple_silicon() ? 0x4000 : 0x10000, nofollow = apple_silicon() ? 0x8000 : 0x20000;
    int result = flags & O_ACCMODE;
    if (flags & 0x40) result |= O_CREAT;
    if (flags & 0x80) result |= O_EXCL;
    if (flags & 0x100) result |= O_NOCTTY;
    if (flags & 0x200) result |= O_TRUNC;
    if (flags & 0x400) result |= O_APPEND;
    if (flags & 0x800) result |= O_NONBLOCK;
    if (flags & 0x1000) result |= O_DSYNC;
    if (flags & 0x100000) result |= O_SYNC;
    if (flags & directory) result |= O_DIRECTORY;
    if (flags & nofollow) result |= O_NOFOLLOW;
    if (flags & 0x80000) result |= O_CLOEXEC;
    return result;
}
int linux_errno(int value) {
    switch (value) {
        case EDEADLK: return 35;
        case EAGAIN: return 11;
        case EINPROGRESS: return 115;
        case EALREADY: return 114;
        case ENOTSOCK: return 88;
        case EDESTADDRREQ: return 89;
        case EMSGSIZE: return 90;
        case EPROTOTYPE: return 91;
        case ENOPROTOOPT: return 92;
        case EPROTONOSUPPORT: return 93;
        case ESOCKTNOSUPPORT: return 94;
        case ENOTSUP: return 95;
#if defined(EOPNOTSUPP) && EOPNOTSUPP != ENOTSUP
        case EOPNOTSUPP: return 95;
#endif
        case EPFNOSUPPORT: return 96;
        case EAFNOSUPPORT: return 97;
        case EADDRINUSE: return 98;
        case EADDRNOTAVAIL: return 99;
        case ENETDOWN: return 100;
        case ENETUNREACH: return 101;
        case ENETRESET: return 102;
        case ECONNABORTED: return 103;
        case ECONNRESET: return 104;
        case ENOBUFS: return 105;
        case EISCONN: return 106;
        case ENOTCONN: return 107;
        case ESHUTDOWN: return 108;
        case ETOOMANYREFS: return 109;
        case ETIMEDOUT: return 110;
        case ECONNREFUSED: return 111;
        case ELOOP: return 40;
        case ENAMETOOLONG: return 36;
        case EHOSTDOWN: return 112;
        case EHOSTUNREACH: return 113;
        case ENOTEMPTY: return 39;
        case EUSERS: return 87;
        case EDQUOT: return 122;
        case ESTALE: return 116;
        case EREMOTE: return 66;
        case ENOLCK: return 37;
        case ENOSYS: return 38;
        case EOVERFLOW: return 75;
        case ECANCELED: return 125;
        case EIDRM: return 43;
        case ENOMSG: return 42;
        case EILSEQ: return 84;
        case EBADMSG: return 74;
        case EMULTIHOP: return 72;
        case ENODATA: return 61;
        case ENOLINK: return 67;
        case ENOSR: return 63;
        case ENOSTR: return 60;
        case EPROTO: return 71;
        case ETIME: return 62;
#ifdef ENOATTR
        case ENOATTR: return 61;
#endif
        default: return value;
    }
}
std::mutex channel_lock;
ssize_t channel_read(int fd, void* buf, std::size_t size, void*) {
    std::uint32_t length = 0;
    if (!read_exact(fd, &length, sizeof length)) return 0;
    if (!length || length > size) return -EIO;
    if (!read_exact(fd, buf, length)) return 0;
    return static_cast<ssize_t>(length);
}
// libfuse puts the header (length, error, request) into the first part, alone. The whole reply leaves in one
// write: every write becomes a packet of its own on the way, and each packet interrupts the guest.
ssize_t channel_writev(int fd, struct iovec* iov, int count, void*) {
    std::array<std::int32_t, 4> header{};
    if (count < 1 || iov[0].iov_len != sizeof header) return -EINVAL;
    std::memcpy(header.data(), iov[0].iov_base, sizeof header);
    if (header[1]) header[1] = -linux_errno(-header[1]);
    std::uint32_t length = 0;
    std::vector<iovec> parts{{&length, sizeof length}, {header.data(), sizeof header}};
    parts.insert(parts.end(), iov + 1, iov + count);
    for (int i = 0; i < count; ++i) length += static_cast<std::uint32_t>(iov[i].iov_len);
    const auto total = static_cast<ssize_t>(length);
    std::lock_guard lock(channel_lock);
    return write_exact(fd, parts) ? total : -EPIPE;
}
#endif

struct Fuse final : Policy {
    int root = -1, original = -1;
    fs::path mountpoint;
#ifdef __APPLE__
    int listener = -1;
    fs::path socket_path;
    std::atomic<int> connection{-1};
    std::atomic<bool> stopping{false};
#endif
    std::set<int> truncating, creating;
    // Stable per-entry directory cursors for resumable readdir (see Fuse::readdir).
    std::map<std::string, std::map<std::string, std::uint64_t>> cursors;
    std::uint64_t next_cursor = 1;
    fuse* session = nullptr;
    std::thread loop;

    ~Fuse() override {
#ifdef __APPLE__
        stopping = true;
        if (session) fuse_session_exit(fuse_get_session(session));
        const int client = connection.exchange(-1);
        if (client >= 0) ::shutdown(client, SHUT_RDWR);
        if (loop.joinable()) loop.join();
        if (session) fuse_destroy(session);
        if (listener >= 0) ::close(listener);
        if (!socket_path.empty()) ::unlink(socket_path.c_str());
#else
        // The sandbox is gone; dropping the last mount reference aborts the connection and ends the loop.
        if (session) ::umount2(mountpoint.c_str(), MNT_DETACH);
        if (loop.joinable()) loop.join();
        if (session) fuse_destroy(session);
#endif
        if (root >= 0) ::close(root);
        if (original >= 0) ::close(original);
    }

    static Fuse& self() { return *static_cast<Fuse*>(fuse_get_context()->private_data); }

    // The file name of the calling program, or nothing where the system does not tell it.
    static std::string caller() {
#ifdef __linux__
        std::error_code failed;
        return std::filesystem::read_symlink("/proc/" + std::to_string(fuse_get_context()->pid) + "/exe", failed)
            .filename().string();
#else
        return {};
#endif
    }

    // Parent directory descriptor plus final component.
    int parent(const std::string& rel, Fd& dir, std::string& name) const {
        const auto slash = rel.rfind('/');
        name = slash == std::string::npos ? rel : rel.substr(slash + 1);
        const int fd = beneath(root, slash == std::string::npos ? "" : rel.substr(0, slash), O_PATH | O_DIRECTORY);
        if (fd < 0) return fd;
        dir.fd = fd;
        return 0;
    }

    // Reviews FD's bytes from the start.
    int inspect(const std::string& rel, int fd) {
        if (::lseek(fd, 0, SEEK_SET) < 0) return errno;
        return instructions(rel, fd);
    }

    // Reassemble the resulting file, including earlier chunks, sparse holes,
    // preserved tails and append offsets. The helper never reads a live mount.
    int inspect_write(const std::string& rel, int fd, off_t before, off_t after,
                      const char* bytes, size_t count, off_t offset) {
        Fd image(::memfd_create("agentproof-inspect", MFD_CLOEXEC));
        if (image.fd < 0) return errno;
        // The scanner classifies anything over 1 MiB as SIZE. Do not copy an
        // arbitrarily large existing file or sparse range into supervisor memory.
        after = std::min<off_t>(after, 1024 * 1024 + 1);
        count = offset < after ? std::min(count, static_cast<size_t>(after - offset)) : 0;
        if (before && (offset != 0 || static_cast<off_t>(count) < after)) {
#ifdef __APPLE__
            Fd input(reopen(fd, O_RDONLY));
#else
            Fd input(::open(("/proc/self/fd/" + std::to_string(fd)).c_str(), O_RDONLY | O_CLOEXEC));
#endif
            if (input.fd < 0) return errno;
            auto remaining = std::min(before, after);
            while (remaining > 0) {
                auto n = ::sendfile(image.fd, input.fd, nullptr, static_cast<size_t>(remaining));
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) return n < 0 ? errno : EIO;
                remaining -= n;
            }
        }
        if (::ftruncate(image.fd, after)) return errno;
        if (count && ::pwrite(image.fd, bytes, count, offset) != static_cast<ssize_t>(count)) return EIO;
        return inspect(rel, image.fd);
    }

    // Check descendants using their destination names, including directory
    // swaps into a harness's rules, skills or hooks tree.
    int inspect_move(const std::string& from, const std::string& to) {
        if (int e = guarded(to)) return e;
#ifdef __APPLE__
        Fd path(beneath(root, from, O_PATH | O_SYMLINK)); // the link itself, as O_PATH | O_NOFOLLOW on Linux
#else
        Fd path(beneath(root, from, O_PATH | O_NOFOLLOW));
#endif
        if (path.fd < 0) return -path.fd;
        struct stat info{};
        if (::fstat(path.fd, &info)) return errno;
        if (S_ISDIR(info.st_mode)) {
            Fd directory(beneath(root, from, O_RDONLY | O_DIRECTORY));
            if (directory.fd < 0) return -directory.fd;
            auto close = [](DIR* d) { ::closedir(d); };
            std::unique_ptr<DIR, decltype(close)> stream(::fdopendir(directory.fd), close);
            if (!stream) return errno;
            directory.fd = -1;
            for (;;) {
                errno = 0;
                const auto* child = ::readdir(stream.get());
                if (!child) return errno;
                const std::string name(child->d_name);
                if (name == "." || name == "..") continue;
                if (int e = inspect_move(from + "/" + name, to + "/" + name)) return e;
            }
        }
        if (!interactive) return 0;
        if (S_ISLNK(info.st_mode)) return configs::candidate(to) || configs::candidate(to + "/") ? EACCES : 0;
        if (!configs::candidate(to)) return 0;
        Fd in(beneath(root, from, O_RDONLY | O_NOCTTY));
        if (in.fd < 0) return -in.fd;
        return inspect(to, in.fd);
    }

    bool restore_file(const std::string& rel) override {
        Fd in(beneath(original, rel, O_RDONLY | O_NOCTTY));
        Fd out(beneath(root, rel, O_WRONLY | O_NOCTTY));
        if (in.fd < 0 || out.fd < 0) return false;
        // Lock order: the workspace mutex, then the quota mutex.
        std::lock_guard accounting(quota->mutex);
        struct stat before{}, after{};
        if (::fstat(out.fd, &before) || ::ftruncate(out.fd, 0)) return false;
        quota->release(static_cast<std::uint64_t>(before.st_size));
        std::array<char, 65536> buffer;
        bool ok = true;
        for (;;) {
            const auto n = ::read(in.fd, buffer.data(), buffer.size());
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                ok = n == 0;
                break;
            }
            if (::write(out.fd, buffer.data(), n) != n) {
                ok = false;
                break;
            }
        }
        if (!::fstat(out.fd, &after)) quota->used += static_cast<std::uint64_t>(after.st_size);
        return ok;
    }

    // --- FUSE operations. Paths are absolute within the mount. ---

    static void* init(fuse_conn_info* conn, fuse_config* cfg) {
        conn->want |= conn->capable & FUSE_CAP_ATOMIC_O_TRUNC;
        // Keep the per-request bound (and the guest's FUSE read buffer) small on every host.
        conn->max_write = 128u << 10;
        cfg->hard_remove = 1; // Never rename open files to .fuse_hidden*.
        cfg->use_ino = 1;
#ifdef __APPLE__
        // Every request crosses into the virtual machine, whose kernel is the only one to change this view. Names
        // may stay cached; attributes only where no denied modification puts originals back behind its back.
        cfg->entry_timeout = 1;
        cfg->attr_timeout = self().originals.empty() ? 1 : 0;
#else
        cfg->entry_timeout = 0;
        cfg->attr_timeout = 0;
#endif
        return fuse_get_context()->private_data;
    }

    static int getattr(const char* path, struct stat* st, fuse_file_info* fi) {
        auto& s = self();
        s.touch();
        if (fi && fi->fh) return ::fstat(static_cast<int>(fi->fh), st) ? -errno : 0;
        const auto rel = relative(path);
        if (rel.empty()) return ::fstat(s.root, st) ? -errno : 0;
        // A withheld original is absent from the copy; the agent is told it is denied, and the attempt is
        // recorded. A protected name that never existed stays ENOENT, as programs probing optional files expect.
        if (s.refused(rel)) return -s.guarded(rel);
        Fd dir;
        std::string name;
        if (int e = s.parent(rel, dir, name)) return e;
        if (!::fstatat(dir.fd, name.c_str(), st, AT_SYMLINK_NOFOLLOW)) return 0;
        const int error = errno;
        if (error == ENOENT && s.plain) s.missing(rel, caller());
        return -error;
    }

    static int readlink(const char* path, char* buf, size_t size) {
        auto& s = self();
        const auto rel = relative(path);
        if (int e = s.guarded(rel)) return -e;
        Fd dir;
        std::string name;
        if (int e = s.parent(rel, dir, name)) return e;
        const auto n = ::readlinkat(dir.fd, name.c_str(), buf, size - 1);
        if (n < 0) return -errno;
        buf[n] = '\0';
        return 0;
    }

    // A directory is resumed by the stable cursor of its last entry, never by its position:
    // every chunk lists the directory again, so entries removed between chunks must not shift the rest.
    static std::vector<std::string> list(const char* path, int& error) {
        const int fd = beneath(self().root, relative(path), O_RDONLY | O_DIRECTORY);
        if (fd < 0) {
            error = -fd;
            return {};
        }
        DIR* stream = ::fdopendir(fd);
        if (!stream) {
            error = errno;
            ::close(fd);
            return {};
        }
        std::vector<std::string> names;
        while (const auto* item = ::readdir(stream)) names.emplace_back(item->d_name);
        ::closedir(stream);
        return names;
    }
    static int readdir(const char* path, void* buf, fuse_fill_dir_t fill, off_t offset, fuse_file_info*,
                       [[maybe_unused]] fuse_readdir_flags flags) {
        auto& s = self();
        s.touch();
        int error = 0;
        auto names = list(path, error);
        if (error) return -error;
        if (s.plain && offset == 0) s.missing(relative(path), caller());
        std::lock_guard lock(s.mutation);
        auto& cursors = s.cursors[relative(path)];
        for (auto& name : names)
            if (!cursors.contains(name)) cursors.emplace(name, s.next_cursor++);
        std::sort(names.begin(), names.end(), [&](const std::string& a, const std::string& b) {
            return cursors.at(a) < cursors.at(b);
        });
        const auto after = offset > 0 ? static_cast<std::uint64_t>(offset) : 0;
#ifdef __APPLE__
        // Attributes in the listing save the guest a request for each entry. Withheld names go without:
        // asking for them has to reach getattr, which refuses and records it.
        const auto base = relative(path);
        Fd folder;
        if (flags & FUSE_READDIR_PLUS) folder.fd = std::max(beneath(s.root, base, O_RDONLY | O_DIRECTORY), -1);
#endif
        for (auto& name : names) {
            const auto cursor = cursors.at(name);
            if (cursor <= after) continue;
#ifdef __APPLE__
            struct stat st{};
            if (folder.fd >= 0 && name != "." && name != ".." && !s.secret(base.empty() ? name : base + "/" + name) &&
                !::fstatat(folder.fd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW)) {
                if (fill(buf, name.c_str(), &st, static_cast<off_t>(cursor), FUSE_FILL_DIR_PLUS)) break;
                continue;
            }
#endif
            if (fill(buf, name.c_str(), nullptr, static_cast<off_t>(cursor), FUSE_FILL_DIR_DEFAULTS)) break;
        }
        return 0;
    }

    static constexpr int passed = O_ACCMODE | O_TRUNC | O_APPEND | O_SYNC | O_DSYNC | O_NONBLOCK | O_DIRECTORY;

    static int open(const char* path, fuse_file_info* fi) {
        auto& s = self();
        s.touch();
#ifdef __APPLE__
        fi->flags = host_flags(fi->flags);
#endif
        const auto rel = relative(path);
        const bool writing = (fi->flags & O_ACCMODE) != O_RDONLY || (fi->flags & O_TRUNC);
        if (s.secret(rel)) return -s.guarded(rel);
        if (writing && s.git(rel)) {
            s.deny("git_metadata", rel);
            return -EROFS;
        }
        if (writing) if (int e = s.modify(rel)) return -e;
        const bool control = s.interactive && configs::candidate(rel);
        fi->direct_io = control;
        if (control && (fi->flags & O_TRUNC)) {
            std::lock_guard guard(s.mutation);
            const int fd = beneath(s.root, rel, (fi->flags & passed & ~O_TRUNC) | O_NOCTTY);
            if (fd < 0) return fd;
            s.truncating.insert(fd);
            fi->fh = static_cast<uint64_t>(fd);
            return 0;
        }
        std::unique_lock<std::mutex> accounting;
        struct stat before{};
        if (fi->flags & O_TRUNC) {
            accounting = std::unique_lock(s.quota->mutex);
            Fd dir;
            std::string name;
            if (s.parent(rel, dir, name) || ::fstatat(dir.fd, name.c_str(), &before, AT_SYMLINK_NOFOLLOW)) before = {};
        }
        const int fd = beneath(s.root, rel, (fi->flags & passed) | O_NOCTTY);
        if (fd < 0) return fd;
        if (S_ISREG(before.st_mode)) s.quota->release(static_cast<std::uint64_t>(before.st_size));
        fi->fh = static_cast<uint64_t>(fd);
        return 0;
    }

    static int create(const char* path, mode_t mode, fuse_file_info* fi) {
        auto& s = self();
        s.touch();
#ifdef __APPLE__
        fi->flags = host_flags(fi->flags);
#endif
        const auto rel = relative(path);
        if (int e = s.guarded(rel)) return -e;
        if (s.live(rel)) if (int e = s.modify(rel)) return -e;
        std::lock_guard guard(s.mutation);
        const bool control = s.interactive && configs::candidate(rel);
        fi->direct_io = control;
        Fd dir;
        std::string name;
        if (int e = s.parent(rel, dir, name)) return e;
        std::unique_lock accounting(s.quota->mutex);
        struct stat before{};
        const bool existed = ::fstatat(dir.fd, name.c_str(), &before, AT_SYMLINK_NOFOLLOW) == 0;
        if (!existed && !s.reserve(accounting, entry_cost, rel)) return -EDQUOT;
        const int flags = fi->flags & passed & (control ? ~O_TRUNC : ~0);
        const int fd = ::openat(dir.fd, name.c_str(), flags | O_CREAT | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC,
                                mode & 0777);
        if (fd < 0) {
            const int error = errno;
            if (!existed) s.quota->release(entry_cost);
            return -error;
        }
        if (control && !existed) s.creating.insert(fd);
        if (control && existed && (fi->flags & O_TRUNC)) s.truncating.insert(fd);
        if (existed && (flags & O_TRUNC) && S_ISREG(before.st_mode))
            s.quota->release(static_cast<std::uint64_t>(before.st_size));
        fi->fh = static_cast<uint64_t>(fd);
        return 0;
    }

    static int read(const char*, char* buf, size_t size, off_t offset, fuse_file_info* fi) {
        self().touch();
        const auto n = ::pread(static_cast<int>(fi->fh), buf, size, offset);
        return n < 0 ? -errno : static_cast<int>(n);
    }

    static int write(const char* path, const char* buf, size_t size, off_t offset, fuse_file_info* fi) {
        auto& s = self();
        s.touch();
#ifdef __APPLE__
        fi->flags = host_flags(fi->flags);
#endif
        const int fd = static_cast<int>(fi->fh);
        std::lock_guard guard(s.mutation);
        struct stat before{};
        if (::fstat(fd, &before)) return -errno;
        const bool truncate = s.truncating.erase(fd);
        const bool created = s.creating.erase(fd);
        const auto initial = truncate ? 0 : before.st_size;
        if (fi->flags & O_APPEND) offset = initial;
        if (offset < 0 || size > static_cast<size_t>(INT64_MAX - offset)) return -EFBIG;
        const auto next = std::max(initial, offset + static_cast<off_t>(size));
        const auto end = static_cast<std::uint64_t>(next);
        const auto old = static_cast<std::uint64_t>(before.st_size);
        if (s.interactive && path && configs::candidate(path)) {
            const auto rel = relative(path);
            if (int e = s.inspect_write(rel, fd, initial, next, buf, size, offset)) {
                // Undo a new, still empty placeholder. A denied replacement
                // has not yet truncated the existing file.
                Fd parent;
                std::string name;
                struct stat current{};
                if (created && !before.st_size && !s.parent(rel, parent, name) &&
                    !::fstatat(parent.fd, name.c_str(), &current, AT_SYMLINK_NOFOLLOW) &&
                    before.st_dev == current.st_dev && before.st_ino == current.st_ino &&
                    !::unlinkat(parent.fd, name.c_str(), 0)) {
                    std::lock_guard accounting(s.quota->mutex);
                    s.quota->release(entry_cost);
                }
                return -e;
            }
        }
        // Growth is reserved first and settled against the size the kernel reports afterwards.
        std::unique_lock accounting(s.quota->mutex);
        const auto reserved = end > old ? end - old : 0;
        if (!s.reserve(accounting, reserved, path ? relative(path) : "")) return -EDQUOT;
        if (truncate && ::ftruncate(fd, 0)) {
            s.quota->release(reserved);
            return -errno;
        }
        const auto n = ::pwrite(fd, buf, size, offset);
        const int error = errno;
        struct stat after{};
        if (!::fstat(fd, &after)) {
            const auto actual = static_cast<std::uint64_t>(after.st_size);
            if (actual < old + reserved) s.quota->release(old + reserved - actual);
            else s.quota->used += actual - (old + reserved);
        }
        return n < 0 ? -error : static_cast<int>(n);
    }

    static int release(const char*, fuse_file_info* fi) {
        auto& s = self();
        const int fd = static_cast<int>(fi->fh);
        std::lock_guard guard(s.mutation);
        s.creating.erase(fd);
        if (s.truncating.erase(fd)) {
            std::lock_guard accounting(s.quota->mutex);
            struct stat st{};
            if (!::fstat(fd, &st) && !::ftruncate(fd, 0)) s.quota->release(static_cast<std::uint64_t>(st.st_size));
        }
        ::close(fd);
        return 0;
    }

    static int fsync(const char*, int data, fuse_file_info* fi) {
        const int fd = static_cast<int>(fi->fh);
        return (data ? ::fdatasync(fd) : ::fsync(fd)) ? -errno : 0;
    }

    static int truncate(const char* path, off_t size, fuse_file_info* fi) {
        auto& s = self();
        s.touch();
        const auto rel = relative(path);
        if (int e = s.guarded(rel)) return -e;
        if (int e = s.modify(rel)) return -e;
        std::lock_guard guard(s.mutation);
        Fd own;
        int fd = fi && fi->fh ? static_cast<int>(fi->fh) : -1;
        if (fd < 0) {
            own.fd = beneath(s.root, rel, O_WRONLY | O_NOCTTY);
            if (own.fd < 0) return own.fd;
            fd = own.fd;
        }
        struct stat before{};
        if (::fstat(fd, &before)) return -errno;
        s.truncating.erase(fd);
        if (size > 0 && size != before.st_size && s.interactive && configs::candidate(rel))
            if (int e = s.inspect_write(rel, fd, before.st_size, size, nullptr, 0, 0)) return -e;
        std::unique_lock accounting(s.quota->mutex);
        const auto old = static_cast<std::uint64_t>(before.st_size), next = static_cast<std::uint64_t>(size);
        if (next > old && !s.reserve(accounting, next - old, rel)) return -EDQUOT;
        if (::ftruncate(fd, size)) {
            const int error = errno;
            if (next > old) s.quota->release(next - old);
            return -error;
        }
        if (next < old) s.quota->release(old - next);
        return 0;
    }

    static int remove(const char* path, int flags) {
        auto& s = self();
        s.touch();
        const auto rel = relative(path);
        if (int e = s.guarded(rel)) return -e;
        if (int e = s.destroy(rel)) return -e;
        std::lock_guard guard(s.mutation);
        Fd dir;
        std::string name;
        if (int e = s.parent(rel, dir, name)) return e;
        {
            std::lock_guard accounting(s.quota->mutex);
            struct stat before{};
            if (::fstatat(dir.fd, name.c_str(), &before, AT_SYMLINK_NOFOLLOW)) return -errno;
            if (::unlinkat(dir.fd, name.c_str(), flags)) return -errno;
            s.quota->release(cost(before));
        }
        s.forget(rel);
        return 0;
    }
    static int unlink(const char* path) { return remove(path, 0); }
    static int rmdir(const char* path) { return remove(path, AT_REMOVEDIR); }

    static int rename(const char* from, const char* to, unsigned int flags) {
        auto& s = self();
        s.touch();
        const auto source = relative(from), target = relative(to);
        for (const auto& rel : {source, target})
            if (int e = s.guarded(rel)) return -e;
        if (int e = s.destroy(source)) return -e;
        if (s.live(target)) {
            struct stat st{};
            const bool directory = getattr(to, &st, nullptr) == 0 && S_ISDIR(st.st_mode);
            const bool exchange = flags & RENAME_EXCHANGE;
            if (int e = directory || exchange ? s.destroy(target) : s.modify(target)) return -e;
        }
        std::lock_guard guard(s.mutation);
        if (int e = s.inspect_move(source, target)) return -e;
        if (flags & RENAME_EXCHANGE)
            if (int e = s.inspect_move(target, source)) return -e;
        Fd a, b;
        std::string na, nb;
        if (int e = s.parent(source, a, na)) return e;
        if (int e = s.parent(target, b, nb)) return e;
        {
            std::lock_guard accounting(s.quota->mutex);
            struct stat moved{}, replaced{};
            // A new letter case finds the moved file itself under the target name.
            const bool overwrite = !(flags & RENAME_EXCHANGE) &&
                                   ::fstatat(b.fd, nb.c_str(), &replaced, AT_SYMLINK_NOFOLLOW) == 0 &&
                                   !(::fstatat(a.fd, na.c_str(), &moved, AT_SYMLINK_NOFOLLOW) == 0 &&
                                     moved.st_ino == replaced.st_ino && moved.st_dev == replaced.st_dev);
            if (::renameat2(a.fd, na.c_str(), b.fd, nb.c_str(), flags)) return -errno;
            if (overwrite) s.quota->release(cost(replaced));
        }
        s.forget(source);
        if (!(flags & RENAME_EXCHANGE)) s.forget(target);
        return 0;
    }

    static int mkdir(const char* path, mode_t mode) {
        auto& s = self();
        s.touch();
        const auto rel = relative(path);
        if (int e = s.guarded(rel)) return -e;
        Fd dir;
        std::string name;
        if (int e = s.parent(rel, dir, name)) return e;
        std::unique_lock accounting(s.quota->mutex);
        if (!s.reserve(accounting, entry_cost, rel)) return -EDQUOT;
        if (::mkdirat(dir.fd, name.c_str(), mode & 0777)) {
            const int error = errno;
            s.quota->release(entry_cost);
            return -error;
        }
        return 0;
    }

    // The proposal holds only regular files and directories; the private home may also hold links.
    static int symlink(const char* target, const char* path) {
        auto& s = self();
        if (!s.plain) return -EPERM;
        const auto rel = relative(path);
        if (configs::candidate(rel) || configs::candidate(rel + "/")) return -EACCES;
        s.touch();
        Fd dir;
        std::string name;
        if (int e = s.parent(relative(path), dir, name)) return e;
        const auto bytes = entry_cost + std::char_traits<char>::length(target);
        std::unique_lock accounting(s.quota->mutex);
        if (!s.reserve(accounting, bytes, rel)) return -EDQUOT;
        if (::symlinkat(target, dir.fd, name.c_str())) {
            const int error = errno;
            s.quota->release(bytes);
            return -error;
        }
        return 0;
    }
    static int refuse_link(const char*, const char*) { return -EPERM; }
    static int refuse_node(const char*, mode_t, dev_t) { return -EPERM; }
    static int refuse_owner(const char*, uid_t, gid_t, fuse_file_info*) { return -EPERM; }

    static int chmod(const char* path, mode_t mode, fuse_file_info* fi) {
        auto& s = self();
        const auto rel = relative(path);
        if (rel.empty()) return -EPERM;
        if (int e = s.guarded(rel)) return -e;
        if (fi && fi->fh) return ::fchmod(static_cast<int>(fi->fh), mode & 0777) ? -errno : 0;
        Fd dir;
        std::string name;
        if (int e = s.parent(rel, dir, name)) return e;
        return ::fchmodat(dir.fd, name.c_str(), mode & 0777, 0) ? -errno : 0;
    }

    static int utimens(const char* path, const timespec tv[2], fuse_file_info* fi) {
        auto& s = self();
        const auto rel = relative(path);
        if (rel.empty()) return 0;
        if (int e = s.guarded(rel)) return -e;
        if (fi && fi->fh) return ::futimens(static_cast<int>(fi->fh), tv) ? -errno : 0;
        Fd dir;
        std::string name;
        if (int e = s.parent(rel, dir, name)) return e;
        return ::utimensat(dir.fd, name.c_str(), tv, AT_SYMLINK_NOFOLLOW) ? -errno : 0;
    }

    // Free space is what remains of the quota, so tools see the real limit.
    static int statfs(const char*, struct statvfs* st) {
        auto& s = self();
        if (::fstatvfs(s.root, st)) return -errno;
        std::lock_guard accounting(s.quota->mutex);
        st->f_bsize = st->f_frsize = entry_cost;
        st->f_blocks = s.quota->limit / entry_cost;
        st->f_bfree = st->f_bavail = (s.quota->limit - std::min(s.quota->used, s.quota->limit)) / entry_cost;
        return 0;
    }

    void serve(const fs::path& backing, const fs::path& original, const fs::path& mountpoint);
};

void Fuse::serve(const fs::path& backing, const fs::path& source, const fs::path& at) {
    auto check = [](bool ok, const char* what) {
        if (!ok) throw std::system_error(errno, std::generic_category(), what);
    };
    mountpoint = at;
    storage = at.parent_path().parent_path();
    project = source;
    root = ::open(backing.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    check(root >= 0, "Private workspace");
    original = ::open(source.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    check(original >= 0, "Original project");
    {
        // What the backing tree already holds, e.g. after a pause, counts against the quota.
        std::uint64_t used = 0;
        for (const auto& entry : fs::recursive_directory_iterator(backing)) {
            const auto status = entry.symlink_status();
            used += entry_cost;
            if (fs::is_regular_file(status)) used += entry.file_size();
            else if (fs::is_symlink(status)) used += fs::read_symlink(entry.path()).native().size();
        }
        std::lock_guard accounting(quota->mutex);
        quota->used += used;
    }

    static const fuse_operations ops = [] {
        fuse_operations o{};
        o.init = Fuse::init;
        o.getattr = Fuse::getattr;
        o.readdir = Fuse::readdir;
        o.open = Fuse::open;
        o.create = Fuse::create;
        o.read = Fuse::read;
        o.write = Fuse::write;
        o.release = Fuse::release;
        o.fsync = Fuse::fsync;
        o.truncate = Fuse::truncate;
        o.unlink = Fuse::unlink;
        o.rmdir = Fuse::rmdir;
        o.rename = Fuse::rename;
        o.mkdir = Fuse::mkdir;
        o.readlink = Fuse::readlink;
        o.symlink = Fuse::symlink;
        o.link = Fuse::refuse_link;
        o.mknod = Fuse::refuse_node;
        o.chown = Fuse::refuse_owner;
        o.chmod = Fuse::chmod;
        o.utimens = Fuse::utimens;
        o.statfs = Fuse::statfs;
        return o;
    }();
    // libfuse writes diagnostics to stderr, which is the employee's terminal.
    fuse_set_log_func([](fuse_log_level, const char*, va_list) {});
#ifdef __APPLE__
    // No host mount: the guest kernel mounts FUSE itself and forwards every request here over a
    // virtio console. The listening socket sits beside the mountpoint for the VM runner to join.
    char name[] = "agentproof";
    char* argv[] = {name, nullptr};
    fuse_args args = FUSE_ARGS_INIT(1, argv);
    session = fuse_new(&args, &ops, sizeof ops, this);
    if (!session) throw std::runtime_error("Cannot start interception workspace");
    // AF_UNIX paths are short and session directories can be deep; keep the socket in /tmp.
    socket_path = fs::path("/tmp") /
                  ("agentproof-" + mountpoint.parent_path().filename().string() + "-" +
                   mountpoint.filename().string() + ".sock");
    if (socket_path.string().size() >= sizeof(sockaddr_un{}.sun_path)) {
        fuse_destroy(session);
        session = nullptr;
        throw std::runtime_error("Interception socket path too long");
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::strcpy(address.sun_path, socket_path.c_str());
    ::unlink(socket_path.c_str());
    listener = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener >= 0) ::fcntl(listener, F_SETFD, FD_CLOEXEC);
    const mode_t previous_umask = ::umask(0077);
    const int bound = listener >= 0 ? ::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof address) : -1;
    ::umask(previous_umask);
    if (listener < 0 || bound || ::listen(listener, 1)) {
        const int error = errno;
        if (listener >= 0) ::close(listener);
        listener = -1;
        fuse_destroy(session);
        session = nullptr;
        throw std::system_error(error, std::generic_category(), "Interception socket");
    }
#else
    const int device = ::open("/dev/fuse", O_RDWR | O_CLOEXEC);
    check(device >= 0, "FUSE device");
    const auto options = "fd=" + std::to_string(device) + ",rootmode=40000,user_id=" + std::to_string(getuid()) +
                         ",group_id=" + std::to_string(getgid()) + ",default_permissions";
    if (::mount("agentproof", mountpoint.c_str(), "fuse.agentproof", MS_NOSUID | MS_NODEV, options.c_str())) {
        const int error = errno;
        ::close(device);
        throw std::system_error(error, std::generic_category(), "Mount interception workspace");
    }
    char name[] = "agentproof";
    char* argv[] = {name, nullptr};
    fuse_args args = FUSE_ARGS_INIT(1, argv);
    session = fuse_new(&args, &ops, sizeof ops, this);
    const auto handle = "/dev/fd/" + std::to_string(device);
    if (!session || fuse_mount(session, handle.c_str())) {
        ::umount2(mountpoint.c_str(), MNT_DETACH);
        if (session) fuse_destroy(session);
        session = nullptr;
        throw std::runtime_error("Cannot start interception workspace");
    }
#endif
#ifdef __APPLE__
    loop = std::thread([this] {
        int client = -1;
        while (!stopping) {
            pollfd ready{listener, POLLIN, 0};
            if (::poll(&ready, 1, 100) <= 0) continue;
            client = ::accept(listener, nullptr, nullptr);
            break;
        }
        if (client < 0) return;
        // A guest that ends during a reply must not end this process with SIGPIPE.
        const int quiet = 1;
        ::setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &quiet, sizeof quiet);
        connection = client;
        static const fuse_custom_io io = {channel_writev, channel_read, nullptr, nullptr, nullptr};
        if (fuse_session_custom_io(fuse_get_session(session), &io, client) != 0) {
            ::close(client);
            return;
        }
        fuse_loop(session);
    });
#else
    loop = std::thread([session = session] {
        auto* config = fuse_loop_cfg_create();
        fuse_loop_cfg_set_max_threads(config, 32);
        fuse_loop_mt(session, config);
        fuse_loop_cfg_destroy(config);
    });
#endif
}
} // namespace

Filesystem::Filesystem(const fs::path& backing, const fs::path& original, const json& entries,
                       const fs::path& mountpoint, bool ask, const json& rules, std::shared_ptr<Quota> quota) {
    auto backend = std::make_unique<Fuse>();
    auto& fuse = *backend;
    impl = std::move(backend);
    fuse.ask = ask;
    fuse.rules = rules;
    fuse.quota = std::move(quota);
    for (const auto& [name, entry] : entries.items()) fuse.originals.insert(name);
    fuse.serve(backing, original, mountpoint);
}

Filesystem::Filesystem(const fs::path& backing, const fs::path& mountpoint, const json& rules,
                       std::shared_ptr<Quota> quota) {
    auto backend = std::make_unique<Fuse>();
    auto& fuse = *backend;
    impl = std::move(backend);
    fuse.interactive = false;
    // Without exclusions the mount only bounds the size of the copy; reviewed Git edits are never applied.
    fuse.plain = rules.at("exclude").empty();
    fuse.rules = rules;
    fuse.quota = std::move(quota);
    fuse.serve(backing, backing, mountpoint);
}

Filesystem::Filesystem(const fs::path& backing, const fs::path& mountpoint, std::shared_ptr<Quota> quota) {
    auto backend = std::make_unique<Fuse>();
    auto& fuse = *backend;
    impl = std::move(backend);
    fuse.plain = true;
    fuse.quota = std::move(quota);
    fuse.serve(backing, backing, mountpoint);
}

Filesystem::~Filesystem() {
    close();
    impl.reset();
}
} // namespace workspace
