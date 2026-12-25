#pragma once
// macOS stand-ins for the Linux calls the workspace and tree code make. Each keeps the Linux
// contract: no link is followed, no lookup leaves the pinned directory or crosses onto another
// device, and a reopened descriptor names the very inode that was pinned.
#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <fcntl.h>
#include <stdio.h>
#include <string>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/xattr.h>
#include <unistd.h>

// Pins an entry for fstat without blocking on a FIFO. Unlike Linux O_PATH it needs read access.
inline constexpr int O_PATH = O_RDONLY | O_NONBLOCK;
// Linux renameat2 flags, translated to renameatx_np below.
inline constexpr unsigned RENAME_NOREPLACE = 1u << 0, RENAME_EXCHANGE = 1u << 1;
inline constexpr unsigned MFD_CLOEXEC = 1u;

// The processor of the Mac, not of this program: under Rosetta an x86_64 program sees 1 as well.
// Virtualization.framework runs only guests of the Mac's own processor.
inline bool apple_silicon() {
    static const bool result = [] {
        int value = 0;
        std::size_t size = sizeof value;
        return ::sysctlbyname("hw.optional.arm64", &value, &size, nullptr, 0) == 0 && value;
    }();
    return result;
}

inline int renameat2(int from_dir, const char* from, int to_dir, const char* to, unsigned flags) {
    return ::renameatx_np(from_dir, from, to_dir, to,
                          (flags & RENAME_EXCHANGE ? RENAME_SWAP : 0u) | (flags & RENAME_NOREPLACE ? RENAME_EXCL : 0u));
}

// Extended attributes of the file itself.
inline ssize_t flistxattr(int fd, char* names, size_t size) { return ::flistxattr(fd, names, size, 0); }

inline ssize_t getrandom(void* data, size_t size, unsigned) {
    arc4random_buf(data, size);
    return static_cast<ssize_t>(size);
}

inline int fdatasync(int fd) { return ::fsync(fd); }

// An anonymous file in the per-user private temporary directory, unlinked at once.
inline int memfd_create(const char*, unsigned flags) {
    std::array<char, PATH_MAX> dir{};
    if (!confstr(_CS_DARWIN_USER_TEMP_DIR, dir.data(), dir.size())) return -1;
    std::string name = std::string(dir.data()) + "agentproof-XXXXXXXX";
    const int fd = mkstemp(name.data());
    if (fd < 0) return -1;
    ::unlink(name.c_str());
    if ((flags & MFD_CLOEXEC) && fcntl(fd, F_SETFD, FD_CLOEXEC)) {
        ::close(fd);
        return -1;
    }
    return fd;
}

// Copies COUNT bytes from IN's offset to OUT, as Linux sendfile does between files.
inline ssize_t sendfile(int out, int in, off_t*, size_t count) {
    std::array<char, 65536> buffer;
    ssize_t n;
    do n = ::read(in, buffer.data(), std::min(count, buffer.size()));
    while (n < 0 && errno == EINTR);
    if (n <= 0) return n;
    for (ssize_t done = 0; done < n;) {
        const auto w = ::write(out, buffer.data() + done, static_cast<size_t>(n - done));
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        done += w;
    }
    return n;
}

// FD reopened with FLAGS, as /proc/self/fd/N does on Linux: the same inode or a failure.
inline int reopen(int fd, int flags) {
    std::array<char, PATH_MAX> path{};
    struct stat pinned{}, opened{};
    if (fcntl(fd, F_GETPATH, path.data()) || fstat(fd, &pinned)) return -1;
    const int again = ::open(path.data(), flags | O_NOFOLLOW_ANY | O_CLOEXEC);
    if (again < 0) return -1;
    if (fstat(again, &opened) || opened.st_dev != pinned.st_dev || opened.st_ino != pinned.st_ino) {
        ::close(again);
        errno = ESTALE;
        return -1;
    }
    return again;
}

// openat2 with RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV: one component at a time.
// The final component is opened with FLAGS; O_SYMLINK there opens a link itself, like
// O_PATH | O_NOFOLLOW on Linux. Returns a descriptor, or -1 with errno set.
inline int open_beneath(int dir, const std::string& rel, int flags, mode_t mode = 0) {
    if (rel.empty() || rel.front() == '/') {
        errno = EXDEV;
        return -1;
    }
    struct stat base{};
    if (fstat(dir, &base)) return -1;
    int at = dir;
    auto step = [&](int next) {
        if (at != dir) ::close(at);
        at = next;
    };
    std::size_t start = 0;
    for (;;) {
        const auto slash = rel.find('/', start);
        const auto part = rel.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
        const bool last = slash == std::string::npos;
        if (part.empty() || part == "..") {
            step(-1);
            errno = EXDEV;
            return -1;
        }
        const int fd = last ? ::openat(at, part.c_str(), flags | O_CLOEXEC | (flags & O_SYMLINK ? 0 : O_NOFOLLOW), mode)
                            : ::openat(at, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            const int error = errno;
            step(-1);
            errno = error;
            return -1;
        }
        struct stat st{};
        if (fstat(fd, &st) || st.st_dev != base.st_dev) {
            ::close(fd);
            step(-1);
            errno = EXDEV;
            return -1;
        }
        if (last) {
            step(-1);
            return fd;
        }
        step(fd);
        start = slash + 1;
    }
}
