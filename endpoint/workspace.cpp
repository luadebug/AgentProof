#define FUSE_USE_VERSION 312
#include "workspace.hpp"
#include "agent.hpp"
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

bool git(const std::string& rel) { return state::git_metadata(rel); }
bool secret(const std::string& rel) { return agent::protected_path(rel); }
std::string relative(const char* path) { return path[0] == '/' ? path + 1 : path; }
} // namespace

struct Filesystem::Impl {
    struct Pending {
        std::string kind;
        std::vector<std::string> paths;
        std::size_t count = 0;
        std::string revision;
        std::optional<bool> decision;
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
    fs::path mountpoint;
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
            Fd in(beneath(original, rel, O_RDONLY | O_NOCTTY));
            Fd out(beneath(root, rel, O_WRONLY | O_TRUNC | O_NOCTTY));
            if (in.fd < 0 || out.fd < 0) continue;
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
            if (ok) {
                modified.erase(rel);
                ++count;
            }
        }
        recent.clear();
        return count;
    }

    // --- FUSE operations. Paths are absolute within the mount. ---

    static void* init(fuse_conn_info*, fuse_config* cfg) {
        cfg->hard_remove = 1; // Never rename open files to .fuse_hidden*.
        cfg->use_ino = 1;
        return fuse_get_context()->private_data;
    }

    static int getattr(const char* path, struct stat* st, fuse_file_info* fi) {
        auto& s = self();
        if (fi && fi->fh) return ::fstat(static_cast<int>(fi->fh), st) ? -errno : 0;
        const auto rel = relative(path);
        if (rel.empty()) return ::fstat(s.root, st) ? -errno : 0;
        Fd dir;
        std::string name;
        if (int e = s.parent(rel, dir, name)) return e;
        return ::fstatat(dir.fd, name.c_str(), st, AT_SYMLINK_NOFOLLOW) ? -errno : 0;
    }

    static int readdir(const char* path, void* buf, fuse_fill_dir_t fill, off_t, fuse_file_info*, fuse_readdir_flags) {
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
        const auto rel = relative(path);
        const bool writing = (fi->flags & O_ACCMODE) != O_RDONLY || (fi->flags & O_TRUNC);
        if (secret(rel)) {
            s.deny("credential", rel);
            return -EACCES;
        }
        if (writing && git(rel)) {
            s.deny("git_metadata", rel);
            return -EROFS;
        }
        if (writing) if (int e = s.modify(rel)) return -e;
        const int fd = beneath(s.root, rel, (fi->flags & passed) | O_NOCTTY);
        if (fd < 0) return fd;
        fi->fh = static_cast<uint64_t>(fd);
        return 0;
    }

    static int create(const char* path, mode_t mode, fuse_file_info* fi) {
        auto& s = self();
        const auto rel = relative(path);
        if (secret(rel)) {
            s.deny("credential", rel);
            return -EACCES;
        }
        if (git(rel)) {
            s.deny("git_metadata", rel);
            return -EROFS;
        }
        if (s.live(rel)) if (int e = s.modify(rel)) return -e;
        Fd dir;
        std::string name;
        if (int e = s.parent(rel, dir, name)) return e;
        const int fd = ::openat(dir.fd, name.c_str(), (fi->flags & passed) | O_CREAT | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC,
                                mode & 0777);
        if (fd < 0) return -errno;
        fi->fh = static_cast<uint64_t>(fd);
        return 0;
    }

    static int read(const char*, char* buf, size_t size, off_t offset, fuse_file_info* fi) {
        const auto n = ::pread(static_cast<int>(fi->fh), buf, size, offset);
        return n < 0 ? -errno : static_cast<int>(n);
    }

    static int write(const char*, const char* buf, size_t size, off_t offset, fuse_file_info* fi) {
        const auto n = ::pwrite(static_cast<int>(fi->fh), buf, size, offset);
        return n < 0 ? -errno : static_cast<int>(n);
    }

    static int release(const char*, fuse_file_info* fi) {
        ::close(static_cast<int>(fi->fh));
        return 0;
    }

    static int fsync(const char*, int data, fuse_file_info* fi) {
        const int fd = static_cast<int>(fi->fh);
        return (data ? ::fdatasync(fd) : ::fsync(fd)) ? -errno : 0;
    }

    static int truncate(const char* path, off_t size, fuse_file_info* fi) {
        auto& s = self();
        const auto rel = relative(path);
        if (secret(rel)) return s.deny("credential", rel), -EACCES;
        if (git(rel)) return s.deny("git_metadata", rel), -EROFS;
        if (int e = s.modify(rel)) return -e;
        if (fi && fi->fh) return ::ftruncate(static_cast<int>(fi->fh), size) ? -errno : 0;
        Fd fd(beneath(s.root, rel, O_WRONLY | O_NOCTTY));
        if (fd.fd < 0) return fd.fd;
        return ::ftruncate(fd.fd, size) ? -errno : 0;
    }

    static int remove(const char* path, int flags) {
        auto& s = self();
        const auto rel = relative(path);
        if (secret(rel)) return s.deny("credential", rel), -EACCES;
        if (git(rel)) return s.deny("git_metadata", rel), -EROFS;
        if (int e = s.destroy(rel)) return -e;
        Fd dir;
        std::string name;
        if (int e = s.parent(rel, dir, name)) return e;
        if (::unlinkat(dir.fd, name.c_str(), flags)) return -errno;
        s.forget(rel);
        return 0;
    }
    static int unlink(const char* path) { return remove(path, 0); }
    static int rmdir(const char* path) { return remove(path, AT_REMOVEDIR); }

    static int rename(const char* from, const char* to, unsigned int flags) {
        auto& s = self();
        const auto source = relative(from), target = relative(to);
        for (const auto& rel : {source, target}) {
            if (secret(rel)) return s.deny("credential", rel), -EACCES;
            if (git(rel)) return s.deny("git_metadata", rel), -EROFS;
        }
        if (int e = s.destroy(source)) return -e;
        if (s.live(target)) {
            struct stat st{};
            const bool directory = getattr(to, &st, nullptr) == 0 && S_ISDIR(st.st_mode);
            const bool exchange = flags & RENAME_EXCHANGE;
            if (int e = directory || exchange ? s.destroy(target) : s.modify(target)) return -e;
        }
        Fd a, b;
        std::string na, nb;
        if (int e = s.parent(source, a, na)) return e;
        if (int e = s.parent(target, b, nb)) return e;
        if (::renameat2(a.fd, na.c_str(), b.fd, nb.c_str(), flags)) return -errno;
        s.forget(source);
        if (!(flags & RENAME_EXCHANGE)) s.forget(target);
        return 0;
    }

    static int mkdir(const char* path, mode_t mode) {
        auto& s = self();
        const auto rel = relative(path);
        if (secret(rel)) return s.deny("credential", rel), -EACCES;
        if (git(rel)) return s.deny("git_metadata", rel), -EROFS;
        Fd dir;
        std::string name;
        if (int e = s.parent(rel, dir, name)) return e;
        return ::mkdirat(dir.fd, name.c_str(), mode & 0777) ? -errno : 0;
    }

    // The proposal holds only regular files and directories.
    static int refuse_link(const char*, const char*) { return -EPERM; }
    static int refuse_node(const char*, mode_t, dev_t) { return -EPERM; }
    static int refuse_owner(const char*, uid_t, gid_t, fuse_file_info*) { return -EPERM; }

    static int chmod(const char* path, mode_t mode, fuse_file_info* fi) {
        auto& s = self();
        const auto rel = relative(path);
        if (rel.empty()) return -EPERM;
        if (secret(rel)) return s.deny("credential", rel), -EACCES;
        if (git(rel)) return s.deny("git_metadata", rel), -EROFS;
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
        if (secret(rel)) return s.deny("credential", rel), -EACCES;
        if (git(rel)) return s.deny("git_metadata", rel), -EROFS;
        if (fi && fi->fh) return ::futimens(static_cast<int>(fi->fh), tv) ? -errno : 0;
        Fd dir;
        std::string name;
        if (int e = s.parent(rel, dir, name)) return e;
        return ::utimensat(dir.fd, name.c_str(), tv, AT_SYMLINK_NOFOLLOW) ? -errno : 0;
    }

    static int statfs(const char*, struct statvfs* st) { return ::fstatvfs(self().root, st) ? -errno : 0; }
};

Filesystem::Filesystem(const fs::path& backing, const fs::path& original, const json& entries,
                       const fs::path& mountpoint, bool ask) : impl(std::make_unique<Impl>()) {
    auto check = [](bool ok, const char* what) {
        if (!ok) throw std::system_error(errno, std::generic_category(), what);
    };
    impl->ask = ask;
    impl->mountpoint = mountpoint;
    for (const auto& [name, entry] : entries.items()) impl->originals.insert(name);
    impl->root = ::open(backing.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    check(impl->root >= 0, "Private workspace");
    impl->original = ::open(original.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    check(impl->original >= 0, "Original project");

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
        o.symlink = Impl::refuse_link;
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
    impl->session = fuse_new(&args, &ops, sizeof ops, impl.get());
    const auto handle = "/dev/fd/" + std::to_string(device);
    if (!impl->session || fuse_mount(impl->session, handle.c_str())) {
        ::umount2(mountpoint.c_str(), MNT_DETACH);
        throw std::runtime_error("Cannot start interception workspace");
    }
    impl->loop = std::thread([session = impl->session] {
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
    return Prompt{p.kind, p.paths, p.count, p.revision};
}

bool Filesystem::decide(const std::string& revision, bool allow) {
    std::lock_guard lock(impl->mutex);
    auto& p = impl->pending;
    if (!p || p->decision || p->revision != revision) return false;
    p->decision = allow;
    impl->burst = Impl::Burst{p->kind, allow, p->count, p->paths.front(), Clock::now(), false};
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
