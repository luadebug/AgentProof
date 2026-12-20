#define FUSE_USE_VERSION 312
#include "workspace.hpp"
#include "agent.hpp"
#include "configs.hpp"
#include "state.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <dirent.h>
#include <fcntl.h>
#include <fuse3/fuse.h>
#include <fuse3/fuse_log.h>
#include <linux/openat2.h>
#include <map>
#include <mutex>
#include <set>
#include <stdexcept>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <system_error>
#include <thread>
#include <unistd.h>

namespace workspace {
namespace fs = std::filesystem;
using json = nlohmann::json;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

namespace {
// One decision covers a burst: `rm -rf` asks once, not once per file.
constexpr auto quiet = 2s;
// More than this many distinct originals rewritten within the window is a mass modification.
constexpr auto window = 10s;
constexpr std::size_t threshold = 20;
constexpr std::size_t sample = 20;

// Never follow links, never leave the pinned directory, never cross mounts.
int beneath(int dir, const std::string& rel, int flags, mode_t mode = 0) {
    open_how how{};
    how.flags = static_cast<__u64>(flags | O_CLOEXEC);
    how.mode = mode;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
    const int fd = static_cast<int>(syscall(SYS_openat2, dir, rel.empty() ? "." : rel.c_str(), &how, sizeof how));
    return fd < 0 ? -errno : fd;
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
constexpr std::uint64_t entry_cost = 4096;

// What an existing entry holds against the quota.
std::uint64_t cost(const struct stat& st) {
    return entry_cost + (S_ISREG(st.st_mode) || S_ISLNK(st.st_mode) ? static_cast<std::uint64_t>(st.st_size) : 0);
}
} // namespace

bool Quota::charge(std::uint64_t bytes) {
    if (bytes > limit - std::min(used, limit)) return false;
    used += bytes;
    return true;
}

void Quota::release(std::uint64_t bytes) { used -= std::min(used, bytes); }

struct Filesystem::Impl {
    struct Pending {
        std::string kind;
        std::vector<std::string> paths;
        std::size_t count = 0;
        std::string revision;
        std::optional<bool> decision;
        json findings = json::array();
    };
    struct Burst {
        std::string kind;
        bool allow;
        std::size_t count;
        std::string path;
        Clock::time_point last;
        bool automatic;
    };

    int root = -1, original = -1;
    fs::path mountpoint, project, storage;
    // No write, truncation or rename can change the candidate between inspection
    // and publication. Never hold the quota lock while waiting for a decision.
    std::mutex mutation;
    std::set<int> truncating, creating;
    bool interactive = true;
    bool ask;
    std::mutex mutex;
    std::condition_variable changed;
    bool closed = false;
    std::set<std::string> originals, modified;
    std::shared_ptr<Pending> pending;
    std::optional<Burst> burst;
    std::deque<std::pair<Clock::time_point, std::string>> recent;
    std::map<std::pair<std::string, std::string>, std::size_t> denials;
    json events = json::array();
    fuse* session = nullptr;
    std::thread loop;
    // The private home has no originals and no project rules.
    bool plain = false;
    json rules;
    std::shared_ptr<Quota> quota;
    std::atomic<Clock::rep> touched{Clock::now().time_since_epoch().count()};

    bool secret(const std::string& rel) const { return !plain && agent::protected_path(rel, rules); }
    bool git(const std::string& rel) const { return !plain && state::git_metadata(rel); }
    void touch() { touched.store(Clock::now().time_since_epoch().count(), std::memory_order_relaxed); }

    // Project rules for one path: an error number, or 0 when the operation may proceed.
    int guarded(const std::string& rel) {
        if (secret(rel)) {
            // Credentials are withheld for everyone; the rest is the administrator's policy.
            static const json defaults{{"exclude", json::array()}, {"git_history", true}};
            return deny(agent::protected_path(rel, defaults) ? "credential" : "withheld", rel), EACCES;
        }
        if (git(rel)) return deny("git_metadata", rel), EROFS;
        return 0;
    }

    static Impl& self() { return *static_cast<Impl*>(fuse_get_context()->private_data); }

    // Parent directory descriptor plus final component.
    int parent(const std::string& rel, Fd& dir, std::string& name) const {
        const auto slash = rel.rfind('/');
        name = slash == std::string::npos ? rel : rel.substr(slash + 1);
        const int fd = beneath(root, slash == std::string::npos ? "" : rel.substr(0, slash), O_PATH | O_DIRECTORY);
        if (fd < 0) return fd;
        dir.fd = fd;
        return 0;
    }

    bool live(const std::string& rel) {
        std::lock_guard lock(mutex);
        return originals.contains(rel);
    }

    void deny(const char* action, const std::string& rel) {
        std::lock_guard lock(mutex);
        ++denials[{action, rel}];
    }

    void forget(const std::string& rel) {
        std::lock_guard lock(mutex);
        for (auto* set : {&originals, &modified}) {
            set->erase(rel);
            for (auto it = set->lower_bound(rel + '/'); it != set->end() && it->starts_with(rel + '/');) it = set->erase(it);
        }
    }

    void settle(Clock::time_point now) {
        if (!burst || now - burst->last < quiet) return;
        events.push_back({{"action", "intervention"}, {"outcome", burst->allow ? "allowed" : "denied"},
                          {"kind", burst->kind}, {"count", burst->count}, {"path", burst->path},
                          {"automatic", burst->automatic}});
        burst.reset();
    }

    void flush() {
        if (burst) {
            burst->last = Clock::time_point{};
            settle(Clock::now());
        }
    }

    int intercept(std::unique_lock<std::mutex>& lock, const std::string& kind, const std::string& rel) {
        for (;;) {
            if (closed) return EACCES;
            const auto now = Clock::now();
            settle(now);
            if (burst && burst->kind == kind) {
                burst->last = now;
                ++burst->count;
                return burst->allow ? 0 : EACCES;
            }
            if (!ask) {
                flush();
                burst = Burst{kind, false, 1, rel, now, true};
                return EACCES;
            }
            if (pending && (pending->kind != kind || pending->decision)) {
                changed.wait(lock);
                continue;
            }
            if (!pending) {
                flush();
                pending = std::make_shared<Pending>();
                pending->kind = kind;
                pending->revision = state::random_id();
            }
            auto mine = pending;
            ++mine->count;
            if (mine->paths.size() < sample) mine->paths.push_back(rel);
            changed.wait(lock, [&] { return mine->decision.has_value() || closed; });
            return mine->decision.value_or(false) ? 0 : EACCES;
        }
    }

    int instructions(const std::string& rel, int input) {
        try {
            if (::lseek(input, 0, SEEK_SET) < 0) return errno;
            auto review = configs::inspect(storage, project, rel, "-", input, plain);
            auto& findings = review.at("findings");
            if (!configs::dangerous(findings)) return 0;
            std::unique_lock lock(mutex);
            changed.wait(lock, [&] { return closed || !pending; });
            if (closed) return EACCES;
            // A decision belongs to these exact bytes, never to a burst of writes.
            auto mine = pending = std::make_shared<Pending>();
            mine->kind = "instructions";
            mine->revision = state::random_id();
            mine->paths.push_back(plain ? "~/" + rel : rel);
            mine->count = 1;
            mine->findings = std::move(findings);
            changed.wait(lock, [&] { return closed || mine->decision.has_value(); });
            return mine->decision.value_or(false) ? 0 : EACCES;
        } catch (const std::exception&) {
            deny("configuration_check", rel);
            return EACCES;
        }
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
            Fd input(::open(("/proc/self/fd/" + std::to_string(fd)).c_str(), O_RDONLY | O_CLOEXEC));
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
        return instructions(rel, image.fd);
    }

    // Check descendants using their destination names, including directory
    // swaps into a harness's rules, skills or hooks tree.
    int inspect_move(const std::string& from, const std::string& to) {
        if (int e = guarded(to)) return e;
        Fd path(beneath(root, from, O_PATH | O_NOFOLLOW));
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
        return instructions(to, in.fd);
    }

    int destroy(const std::string& rel) {
        std::unique_lock lock(mutex);
        if (!originals.contains(rel)) return 0;
        return intercept(lock, "delete", rel);
    }

    int modify(const std::string& rel) {
        std::unique_lock lock(mutex);
        if (!originals.contains(rel) || modified.contains(rel)) return 0;
        const auto now = Clock::now();
        settle(now);
        const bool active = (burst && burst->kind == "rewrite") || (pending && pending->kind == "rewrite");
        while (!recent.empty() && now - recent.front().first > window) recent.pop_front();
        if (!active && recent.size() < threshold) {
            recent.emplace_back(now, rel);
            modified.insert(rel);
            return 0;
        }
        const int error = intercept(lock, "rewrite", rel);
        if (!error) modified.insert(rel);
        return error;
    }

    // Denied mass modification: put the originals back into the private copy.
    std::size_t restore() {
        std::size_t count = 0;
        for (const auto& [time, rel] : recent) {
            // The original is live and may have changed since preflight. It is
            // not a trusted source of instructions for the running session.
            if (configs::candidate(rel)) continue;
            Fd in(beneath(original, rel, O_RDONLY | O_NOCTTY));
            Fd out(beneath(root, rel, O_WRONLY | O_NOCTTY));
            if (in.fd < 0 || out.fd < 0) continue;
            // Lock order: the workspace mutex, then the quota mutex.
            std::lock_guard accounting(quota->mutex);
            struct stat before{}, after{};
            if (::fstat(out.fd, &before) || ::ftruncate(out.fd, 0)) continue;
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
            if (ok) {
                modified.erase(rel);
                ++count;
            }
        }
        recent.clear();
        return count;
    }

    // --- FUSE operations. Paths are absolute within the mount. ---

    static void* init(fuse_conn_info* conn, fuse_config* cfg) {
        conn->want |= conn->capable & FUSE_CAP_ATOMIC_O_TRUNC;
        cfg->hard_remove = 1; // Never rename open files to .fuse_hidden*.
        cfg->use_ino = 1;
        cfg->entry_timeout = 0;
        cfg->attr_timeout = 0;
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
        if (s.secret(rel) && s.live(rel)) return -s.guarded(rel);
        Fd dir;
        std::string name;
        if (int e = s.parent(rel, dir, name)) return e;
        return ::fstatat(dir.fd, name.c_str(), st, AT_SYMLINK_NOFOLLOW) ? -errno : 0;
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

    static int readdir(const char* path, void* buf, fuse_fill_dir_t fill, off_t, fuse_file_info*, fuse_readdir_flags) {
        self().touch();
        const int fd = beneath(self().root, relative(path), O_RDONLY | O_DIRECTORY);
        if (fd < 0) return fd;
        DIR* stream = ::fdopendir(fd);
        if (!stream) {
            ::close(fd);
            return -errno;
        }
        while (const auto* item = ::readdir(stream)) fill(buf, item->d_name, nullptr, 0, FUSE_FILL_DIR_DEFAULTS);
        ::closedir(stream);
        return 0;
    }

    static constexpr int passed = O_ACCMODE | O_TRUNC | O_APPEND | O_SYNC | O_DSYNC | O_NONBLOCK | O_DIRECTORY;

    static int open(const char* path, fuse_file_info* fi) {
        auto& s = self();
        s.touch();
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
        const auto rel = relative(path);
        if (int e = s.guarded(rel)) return -e;
        if (s.live(rel)) if (int e = s.modify(rel)) return -e;
        std::lock_guard guard(s.mutation);
        const bool control = s.interactive && configs::candidate(rel);
        fi->direct_io = control;
        Fd dir;
        std::string name;
        if (int e = s.parent(rel, dir, name)) return e;
        std::lock_guard accounting(s.quota->mutex);
        struct stat before{};
        const bool existed = ::fstatat(dir.fd, name.c_str(), &before, AT_SYMLINK_NOFOLLOW) == 0;
        if (!existed && !s.quota->charge(entry_cost)) return -EDQUOT;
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
        std::lock_guard accounting(s.quota->mutex);
        const auto reserved = end > old ? end - old : 0;
        if (!s.quota->charge(reserved)) return -EDQUOT;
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
        std::lock_guard accounting(s.quota->mutex);
        const auto old = static_cast<std::uint64_t>(before.st_size), next = static_cast<std::uint64_t>(size);
        if (next > old && !s.quota->charge(next - old)) return -EDQUOT;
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
            struct stat replaced{};
            const bool overwrite = !(flags & RENAME_EXCHANGE) &&
                                   ::fstatat(b.fd, nb.c_str(), &replaced, AT_SYMLINK_NOFOLLOW) == 0;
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
        std::lock_guard accounting(s.quota->mutex);
        if (!s.quota->charge(entry_cost)) return -EDQUOT;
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
        std::lock_guard accounting(s.quota->mutex);
        if (!s.quota->charge(bytes)) return -EDQUOT;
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

Filesystem::Filesystem(const fs::path& backing, const fs::path& original, const json& entries,
                       const fs::path& mountpoint, bool ask, const json& rules, std::shared_ptr<Quota> quota)
    : impl(std::make_unique<Impl>()) {
    impl->ask = ask;
    impl->rules = rules;
    impl->quota = std::move(quota);
    for (const auto& [name, entry] : entries.items()) impl->originals.insert(name);
    impl->serve(backing, original, mountpoint);
}

Filesystem::Filesystem(const fs::path& backing, const fs::path& mountpoint, const json& rules,
                       std::shared_ptr<Quota> quota)
    : impl(std::make_unique<Impl>()) {
    impl->ask = false;
    impl->interactive = false;
    impl->rules = rules;
    impl->quota = std::move(quota);
    impl->serve(backing, backing, mountpoint);
}

Filesystem::Filesystem(const fs::path& backing, const fs::path& mountpoint, std::shared_ptr<Quota> quota)
    : impl(std::make_unique<Impl>()) {
    impl->ask = false;
    impl->plain = true;
    impl->quota = std::move(quota);
    impl->serve(backing, backing, mountpoint);
}

std::chrono::steady_clock::time_point Filesystem::active() const {
    return Clock::time_point(Clock::duration(impl->touched.load(std::memory_order_relaxed)));
}

void Filesystem::Impl::serve(const fs::path& backing, const fs::path& source, const fs::path& at) {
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
        o.init = Impl::init;
        o.getattr = Impl::getattr;
        o.readdir = Impl::readdir;
        o.open = Impl::open;
        o.create = Impl::create;
        o.read = Impl::read;
        o.write = Impl::write;
        o.release = Impl::release;
        o.fsync = Impl::fsync;
        o.truncate = Impl::truncate;
        o.unlink = Impl::unlink;
        o.rmdir = Impl::rmdir;
        o.rename = Impl::rename;
        o.mkdir = Impl::mkdir;
        o.readlink = Impl::readlink;
        o.symlink = Impl::symlink;
        o.link = Impl::refuse_link;
        o.mknod = Impl::refuse_node;
        o.chown = Impl::refuse_owner;
        o.chmod = Impl::chmod;
        o.utimens = Impl::utimens;
        o.statfs = Impl::statfs;
        return o;
    }();
    // libfuse writes diagnostics to stderr, which is the employee's terminal.
    fuse_set_log_func([](fuse_log_level, const char*, va_list) {});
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
        throw std::runtime_error("Cannot start interception workspace");
    }
    loop = std::thread([session = session] {
        auto* config = fuse_loop_cfg_create();
        fuse_loop_cfg_set_max_threads(config, 32);
        fuse_loop_mt(session, config);
        fuse_loop_cfg_destroy(config);
    });
}

Filesystem::~Filesystem() {
    close();
    // The sandbox is gone; dropping the last mount reference aborts the connection and ends the loop.
    ::umount2(impl->mountpoint.c_str(), MNT_DETACH);
    if (impl->loop.joinable()) impl->loop.join();
    if (impl->session) fuse_destroy(impl->session);
    ::close(impl->root);
    ::close(impl->original);
}

std::optional<Prompt> Filesystem::prompt() {
    std::lock_guard lock(impl->mutex);
    if (!impl->pending || impl->pending->decision) return std::nullopt;
    const auto& p = *impl->pending;
    return Prompt{p.kind, p.paths, p.count, p.revision, p.findings};
}

bool Filesystem::decide(const std::string& revision, bool allow) {
    std::lock_guard lock(impl->mutex);
    auto& p = impl->pending;
    if (!p || p->decision || p->revision != revision) return false;
    p->decision = allow;
    if (p->kind == "instructions") {
        for (const auto& hit : p->findings) {
            if (hit.at("level") != "danger") continue;
            json event{{"action", "intervention"}, {"outcome", allow ? "allowed" : "denied"},
                       {"kind", p->kind}, {"count", 1}, {"path", p->paths.front()}, {"automatic", false}};
            for (const auto key : {"scope", "root", "entry", "family", "sha256", "rules"})
                event[key] = hit.at(key);
            impl->events.push_back(std::move(event));
        }
    } else {
        impl->burst = Impl::Burst{p->kind, allow, p->count, p->paths.front(), Clock::now(), false};
    }
    if (p->kind == "rewrite") {
        if (!allow) {
            const auto restored = impl->restore();
            impl->events.push_back({{"action", "workspace"}, {"outcome", "restored"}, {"path", "."}, {"count", restored}});
        }
        impl->recent.clear();
    }
    p.reset();
    impl->changed.notify_all();
    return true;
}

json Filesystem::drain() {
    std::lock_guard lock(impl->mutex);
    impl->settle(Clock::now());
    json out = std::move(impl->events);
    impl->events = json::array();
    for (const auto& [key, count] : impl->denials)
        out.push_back({{"action", key.first}, {"outcome", "denied"}, {"path", key.second}, {"count", count}});
    impl->denials.clear();
    return out;
}

void Filesystem::close() {
    std::lock_guard lock(impl->mutex);
    impl->closed = true;
    impl->flush();
    impl->changed.notify_all();
}
} // namespace workspace
