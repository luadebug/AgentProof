// Snapshots and applies project trees through POSIX descriptor-relative calls.
#include "tree.hpp"
#include "agent.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <memory>
#include <set>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <dirent.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/xattr.h>
#include <unistd.h>
#ifdef __APPLE__
#include "darwin.hpp"
#include <cstring>
#include <sys/mount.h>
#include <sys/types.h>
#else
#include <linux/fs.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#endif

namespace tree {
namespace {
constexpr std::size_t preview_bytes = 64 * 1024;
constexpr auto directory_flags = O_RDONLY | O_DIRECTORY;

[[noreturn]] void fail(const char* message) { throw std::runtime_error(message); }

[[noreturn]] void io_error(const char* operation) {
    const int error = errno;
    if (error == ENOSPC || error == EDQUOT) fail("Insufficient storage space or quota");
    if (error == EXDEV || error == ELOOP) fail("Links and nested mounts are not supported");
    throw std::system_error(error, std::generic_category(), operation);
}

void require_current(bool condition) {
    if (!condition) fail("Project or proposal changed. A fresh review is required");
}

struct Fd {
    int fd;
    explicit Fd(int value = -1) : fd(value) {}
    Fd(const Fd&) = delete;
    Fd(Fd&& other) noexcept : fd(std::exchange(other.fd, -1)) {}
    Fd& operator=(Fd&& other) noexcept {
        std::swap(fd, other.fd);
        return *this;
    }
    ~Fd() { if (fd >= 0) ::close(fd); }
};

#ifdef __APPLE__
// Anchor all untrusted lookups below a pinned directory, one component at a time, never
// following a link and never crossing onto another device.
Fd open_path(int parent, const std::string& name, int flags, mode_t mode = 0,
             bool missing_ok = false) {
    const int fd = parent == AT_FDCWD ? ::open(name.c_str(), flags | O_CLOEXEC | O_NOFOLLOW_ANY, mode)
                                      : open_beneath(parent, name, flags, mode);
    if (fd < 0 && errno == EOPNOTSUPP) fail("Only regular files and directories are supported");
    if (fd < 0 && !(missing_ok && errno == ENOENT)) io_error("Cannot open project entry safely");
    return Fd(fd);
}

// Local APFS or HFS+ only: network, FUSE and removable FAT volumes lack stable identities.
Fd open_root(const path& root) {
    if (!root.is_absolute() || root.native().find('\0') != std::string::npos ||
        std::find(root.begin(), root.end(), "..") != root.end()) fail("Expected an absolute project directory");
    auto dir = open_path(AT_FDCWD, root.native(), directory_flags);
    struct statfs fs{};
    if (::fstatfs(dir.fd, &fs) < 0) io_error("Cannot identify project storage");
    if (!(fs.f_flags & MNT_LOCAL) || (std::strcmp(fs.f_fstypename, "apfs") && std::strcmp(fs.f_fstypename, "hfs")))
        fail("Unsupported storage. Select a local project directory");
    return dir;
}

// The pinned regular file, reopened for reading from its start.
Fd reader(int pinned) {
    const int fd = reopen(pinned, O_RDONLY);
    if (fd < 0) io_error("Cannot read project file");
    return Fd(fd);
}

json metadata(int fd) {
    struct stat st{};
    if (::fstat(fd, &st) < 0) io_error("Cannot inspect project entry");
    const bool directory = S_ISDIR(st.st_mode);
    if (!directory && !S_ISREG(st.st_mode)) fail("Only regular files and directories are supported");
    if (!directory && st.st_nlink != 1) fail("Hard links are not supported");
    if (st.st_uid != ::geteuid()) fail("Project entries must belong to the current user");
    if (st.st_mode & (S_ISUID | S_ISGID)) fail("Set-ID entries are not supported");
    return {{"type", directory ? "directory" : "file"},
            {"size", directory ? json(nullptr) : json(st.st_size)},
            {"id", {{major(st.st_dev), minor(st.st_dev)}, st.st_ino,
                    st.st_birthtimespec.tv_sec, st.st_birthtimespec.tv_nsec}},
            {"mode", st.st_mode & 0777}, {"group", st.st_gid},
            {"mtime", {st.st_mtimespec.tv_sec, st.st_mtimespec.tv_nsec}},
            {"ctime", {st.st_ctimespec.tv_sec, st.st_ctimespec.tv_nsec}}};
}
#else
// Anchor all untrusted lookups below a pinned directory. NO_XDEV also rejects
// bind mounts whose device number is identical to that of their parent.
Fd open_path(int parent, const std::string& name, int flags, mode_t mode = 0,
             bool missing_ok = false) {
    open_how how{};
    how.flags = flags | O_CLOEXEC;
    how.mode = mode;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    if (parent != AT_FDCWD) how.resolve |= RESOLVE_BENEATH | RESOLVE_NO_XDEV;
    const int fd = static_cast<int>(::syscall(SYS_openat2, parent, name.c_str(), &how, sizeof(how)));
    if (fd < 0 && !(missing_ok && errno == ENOENT)) io_error("Cannot open project entry safely");
    return Fd(fd);
}

Fd open_root(const path& root) {
    if (!root.is_absolute() || root.native().find('\0') != std::string::npos ||
        std::find(root.begin(), root.end(), "..") != root.end()) fail("Expected an absolute project directory");
    auto dir = open_path(AT_FDCWD, root.native(), directory_flags);
    struct statfs fs{};
    if (::fstatfs(dir.fd, &fs) < 0) io_error("Cannot identify project storage");
    switch (fs.f_type) {
        case EXT4_SUPER_MAGIC:
        case BTRFS_SUPER_MAGIC:
        case XFS_SUPER_MAGIC:
        case F2FS_SUPER_MAGIC:
        case TMPFS_MAGIC: break;
        default: fail("Unsupported storage. Select a local project directory");
    }
    return dir;
}

// O_PATH lets us reject devices, FIFOs and sockets without ever opening them
// for I/O. Only reopen an already checked, pinned regular file for reading.
Fd reader(int pinned) {
    const auto proc = "/proc/self/fd/" + std::to_string(pinned);
    const int fd = ::open(proc.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) io_error("Cannot read project file");
    return Fd(fd);
}

json metadata(int fd) {
    struct statx st{};
    // Mount IDs are namespace-local; the sealed copy is reviewed from the
    // host namespace. openat2 enforces the mount boundary during each lookup.
    constexpr unsigned required = STATX_BASIC_STATS;
    if (::statx(fd, "", AT_EMPTY_PATH, required | STATX_BTIME, &st) < 0) io_error("Cannot inspect project entry");
    if ((st.stx_mask & required) != required) fail("Incomplete file identity on this filesystem");
    const bool directory = S_ISDIR(st.stx_mode);
    if (!directory && !S_ISREG(st.stx_mode)) fail("Only regular files and directories are supported");
    if (!directory && st.stx_nlink != 1) fail("Hard links are not supported");
    if (st.stx_uid != ::geteuid()) fail("Project entries must belong to the current user");
    if (st.stx_mode & (S_ISUID | S_ISGID)) fail("Set-ID entries are not supported");
    return {{"type", directory ? "directory" : "file"},
            {"size", directory ? json(nullptr) : json(st.stx_size)},
            {"id", {{st.stx_dev_major, st.stx_dev_minor}, st.stx_ino,
                    st.stx_btime.tv_sec, st.stx_btime.tv_nsec}},
            {"mode", st.stx_mode & 0777}, {"group", st.stx_gid},
            {"mtime", {st.stx_mtime.tv_sec, st.stx_mtime.tv_nsec}},
            {"ctime", {st.stx_ctime.tv_sec, st.stx_ctime.tv_nsec}}};
}
#endif

bool is_dir(const json& entry) { return entry.at("type") == "directory"; }

bool plain_text(const std::string& bytes, bool filename) {
    bool ascii = true;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        const auto c = static_cast<unsigned char>(bytes[i]);
        if (c == 127 || (c < 32 && (filename || (c != '\n' && c != '\r' && c != '\t')))) return false;
        if (c >= 128) ascii = false;
        // Bidi overrides can make a reviewed name or source line display in a
        // different order from the bytes we will apply.
        if (c == 0xe2 && i + 2 < bytes.size()) {
            const auto second = static_cast<unsigned char>(bytes[i + 1]);
            const auto third = static_cast<unsigned char>(bytes[i + 2]);
            if ((second == 0x80 && third >= 0xaa && third <= 0xae) ||
                (second == 0x81 && third >= 0xa6 && third <= 0xa9)) return false;
        }
    }
    if (ascii) return true;
    try {
        // Use the same strict UTF-8 decoder as the manifest and CLI transport.
        (void)json(bytes).dump();
    } catch (const json::type_error&) {
        return false;
    }
    return true;
}

void check_relative(const std::string& name) {
    if (name.empty() || name.size() >= PATH_MAX || name.front() == '/' || !plain_text(name, true))
        fail("Expected a relative UTF-8 project path without control characters");
    for (const auto& component : path(name)) {
        if (component.empty() || component == "." || component == "..") fail("Invalid project path component");
    }
    if (name.find("//") != std::string::npos) fail("Invalid project path component");
}

std::string hex(const unsigned char* data, std::size_t length) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result(length * 2, '0');
    for (std::size_t i = 0; i < length; ++i) {
        result[2 * i] = digits[data[i] >> 4];
        result[2 * i + 1] = digits[data[i] & 15];
    }
    return result;
}

void write_all(int fd, const char* buffer, std::size_t size) {
    while (size) {
        const auto n = ::write(fd, buffer, size);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) io_error("Cannot copy project file");
        if (!n) fail("Incomplete project copy");
        buffer += n;
        size -= n;
    }
}

void sync_fd(int fd) {
    if (::fsync(fd) < 0) io_error("Cannot persist project changes");
}

// Hash exactly the bytes copied. For a reflink the independent destination is
// the stable input; otherwise stream the source once to both sinks.
std::string transfer(int pinned, std::uint64_t size, int destination = -1) {
    auto source = reader(pinned);
    int input = source.fd;
    if (destination >= 0) {
#ifdef __APPLE__
        // APFS clones only into a new name (clonefileat); the destination is already open, so copy.
        {
#else
        if (::ioctl(destination, FICLONE, source.fd) == 0) {
            input = destination;
        } else {
            if (errno != EXDEV && errno != EOPNOTSUPP && errno != EINVAL && errno != ENOTTY && errno != ENOSYS)
                io_error("Cannot clone project file");
#endif
            struct statvfs fs{};
            if (::fstatvfs(destination, &fs) < 0) io_error("Cannot determine available storage");
            if (!fs.f_frsize || (size + fs.f_frsize - 1) / fs.f_frsize > fs.f_bavail)
                fail("Insufficient space for an independent project copy");
        }
    }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> hash(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!hash || EVP_DigestInit_ex(hash.get(), EVP_sha256(), nullptr) != 1) fail("Cannot initialize file hash");
    std::array<char, 65536> buffer;
    for (;;) {
        const auto n = ::read(input, buffer.data(), buffer.size());
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) io_error("Cannot read project data");
        if (!n) break;
        require_current(static_cast<std::uint64_t>(n) <= size);
        size -= n;
        if (EVP_DigestUpdate(hash.get(), buffer.data(), n) != 1) fail("Cannot hash project file");
        if (destination >= 0 && destination != input) write_all(destination, buffer.data(), n);
    }
    require_current(size == 0);
    std::array<unsigned char, 32> digest{};
    if (EVP_DigestFinal_ex(hash.get(), digest.data(), nullptr) != 1) fail("Cannot finish file hash");
    return hex(digest.data(), digest.size());
}

template<class Visitor>
void children(int dir, Visitor visit) {
    auto fd = open_path(dir, ".", directory_flags);
    auto* stream = ::fdopendir(fd.fd);
    if (!stream) io_error("Cannot enumerate project directory");
    fd.fd = -1; // fdopendir owns this descriptor now.
    const auto close = [](DIR* d) { ::closedir(d); };
    std::unique_ptr<DIR, decltype(close)> handle(stream, close);
    for (;;) {
        errno = 0;
        const auto* item = ::readdir(stream);
        if (!item) {
            if (errno) io_error("Incomplete project directory listing");
            break;
        }
        std::string name(item->d_name);
        if (name != "." && name != "..") visit(name);
    }
}

void make_dir(int parent, const std::string& name) {
    if (::mkdirat(parent, name.c_str(), 0700) < 0) io_error("Cannot create project directory");
}

struct Scanner {
    const json* copy_policy;
    Limits limits;
    json entries = json::object();
    std::uint64_t bytes = 0;

    void walk(int dir, const json& parent, const std::string& prefix, int copy, int depth) {
        if (depth > 128) fail("Project directory nesting exceeds 128 levels");
        children(dir, [&](const std::string& name) {
            limits.entry(entries.size());
            const auto relative = prefix + name;
            if (!plain_text(name, true) || relative.size() >= PATH_MAX) fail("Unsupported project filename");
            const bool include = copy >= 0 && (!copy_policy || !agent::protected_path(relative, *copy_policy));
            const auto child = open_path(dir, name, O_PATH);
            auto info = metadata(child.fd);
            if (is_dir(info)) {
                if (info.at("id")[0] != parent.at("id")[0])
                    fail("Nested filesystems are not supported");
                if (include) make_dir(copy, name);
                const auto next = include ? open_path(copy, name, directory_flags) : Fd{};
                const auto& entry = entries[relative] = std::move(info);
                walk(child.fd, entry, relative + '/', next.fd, depth + 1);
            } else {
                const auto size = info.at("size").get<std::uint64_t>();
                limits.file(bytes, size);
                const auto out = !include ? Fd{} : open_path(copy, name, O_RDWR | O_CREAT | O_EXCL,
                                                          0600 | (info.at("mode").get<mode_t>() & S_IXUSR));
                // Not flushed: a copy damaged by a power loss no longer matches its digest and is never applied.
                const auto hash = transfer(child.fd, size, out.fd);
                require_current(metadata(child.fd) == info);
                info["sha256"] = hash;
                entries[relative] = std::move(info);
            }
        });
        require_current(metadata(dir) == parent);
    }
};

const json* lookup(const json& entries, const std::string& name) {
    const auto it = entries.find(name);
    return it == entries.end() ? nullptr : &*it;
}

std::string view(const path& root, const std::string& relative) {
    auto parent = open_root(root);
    // A file replacing an ancestor directory makes the old children absent.
    const path name(relative);
    for (const auto& part : name.parent_path()) {
        parent = open_path(parent.fd, part.native(), O_PATH, 0, true);
        if (parent.fd < 0 || !is_dir(metadata(parent.fd))) return {};
    }
    const auto pinned = open_path(parent.fd, name.filename().native(), O_PATH, 0, true);
    if (pinned.fd < 0) return {};
    const auto info = metadata(pinned.fd);
    if (is_dir(info)) return "[directory]";
    const auto size = info.at("size").get<std::uint64_t>();
    if (size > preview_bytes) return "[large file: " + std::to_string(size) + " bytes]";
    auto input = reader(pinned.fd);
    std::string bytes(size, '\0');
    std::size_t offset = 0;
    while (offset < size) {
        const auto n = ::read(input.fd, bytes.data() + offset, size - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) io_error("Cannot read file preview");
        require_current(n > 0);
        offset += n;
    }
    require_current(metadata(pinned.fd) == info);
    if (!plain_text(bytes, false)) return "[binary file: " + std::to_string(size) + " bytes]";
    return bytes;
}

// Directory additions must be explicit, as must every descendant removed by
// a directory deletion or type change. Never infer approval from a prefix.
std::vector<std::string> plan(const json& baseline, const json& proposed,
                              const std::vector<std::string>& selected) {
    const auto& before = baseline.at("entries");
    const auto& after = proposed.at("entries");
    std::set<std::string> names;
    for (const auto& name : selected) {
        check_relative(name);
        if (!names.insert(name).second) fail("Duplicate selection");
    }
    std::vector<std::string> result(selected.size());
    auto removal = result.begin();
    auto update = result.end();
    for (const auto& change : changes(baseline, proposed)) {
        const auto& name = change.at("path").get_ref<const std::string&>();
        if (!names.contains(name)) continue;
        const auto parent = path(name).parent_path().string();
        if (!parent.empty() && after.contains(name) && !names.contains(parent) &&
            (!before.contains(parent) || !is_dir(before.at(parent)))) fail("Select the new parent directory first");
        if (after.contains(name)) *--update = name;
        else *removal++ = name;
    }
    if (result.empty() || removal != update) fail("Select only reviewed changes");
    for (const auto& [name, entry] : before.items()) {
        const auto parent = path(name).parent_path().string();
        if (names.contains(parent) && !names.contains(name)) fail("Select all removals under the directory");
    }
    // Removed children first. Then type replacements and additions, parents first.
    std::reverse(result.begin(), removal);
    std::reverse(update, result.end());
    return result;
}

std::string scratch_name() {
    std::array<unsigned char, 16> random{};
    if (::getrandom(random.data(), random.size(), 0) != static_cast<ssize_t>(random.size()))
        fail("Cannot create a private application file");
    return ".agentproof-" + hex(random.data(), random.size());
}

void check_existing(int fd, const json& expected, bool moved) {
    const auto current = metadata(fd);
    require_current(current.at("id") == expected.at("id") && current.at("mode") == expected.at("mode") &&
                    current.at("group") == expected.at("group") && is_dir(current) == is_dir(expected));
    if (is_dir(expected)) {
        children(fd, [](const auto&) { fail("Directory is no longer empty"); });
        return;
    }
    // rename changes ctime. Once displaced, verify the bytes themselves before
    // discarding the previous inode, including edits racing the final lookup.
    require_current(current.at("size") == expected.at("size") && current.at("mtime") == expected.at("mtime"));
    if (moved) {
        require_current(transfer(fd, current.at("size").get<std::uint64_t>()) ==
                        expected.at("sha256").get_ref<const std::string&>());
        require_current(metadata(fd) == current);
    } else {
        require_current(current.at("ctime") == expected.at("ctime"));
    }
}

void prepare_file(int staged, const std::string& relative, const json& proposal,
                  int out, const json* original) {
    const auto in = open_path(staged, relative, O_PATH);
    const auto info = metadata(in.fd);
    require_current(info.at("id") == proposal.at("id") && !is_dir(info));
    require_current(transfer(in.fd, proposal.at("size").get<std::uint64_t>(), out) ==
                    proposal.at("sha256").get_ref<const std::string&>());
    require_current(metadata(in.fd) == info);
    if (original && !is_dir(*original)) {
        const auto group = original->at("group").get<gid_t>();
        if (metadata(out).at("group") != group && ::fchown(out, static_cast<uid_t>(-1), group) < 0)
            io_error("Cannot preserve file group");
        if (::fchmod(out, original->at("mode").get<mode_t>()) < 0) io_error("Cannot preserve file permissions");
    }
    sync_fd(out);
}

// Additions use NOREPLACE. For edits and deletions retain the old inode under
// a private sibling name until it passes a second check. Never recursively
// delete a directory, even when all reviewed descendants were selected.
template<class ResolveParent>
json commit_one(ResolveParent resolve_parent, const std::string& leaf, int staged,
                const std::string& relative, const json* before, const json* after) {
    const auto target = resolve_parent();
    const int parent = target.fd;
    const auto temp = scratch_name();
    const bool directory = after && is_dir(*after);
    bool discard_temp = false;
    json created;
    try {
        if (directory) {
            make_dir(parent, temp);
            discard_temp = true;
            const auto dir = open_path(parent, temp, directory_flags);
            created = metadata(dir.fd);
        } else if (after) {
            const auto file = open_path(parent, temp, O_RDWR | O_CREAT | O_EXCL, 0600);
            discard_temp = true;
            prepare_file(staged, relative, *after, file.fd, before);
            created = metadata(file.fd);
        }
        if (after) {
            // Copying can take time. Recheck both the temporary inode and the
            // entire route from the project root before publishing anything.
            require_current(metadata(open_path(parent, temp, O_PATH).fd) == created);
            resolve_parent();
        }
        if (before) check_existing(open_path(parent, leaf, O_PATH).fd, *before, false);
        const auto& from = after ? temp : leaf;
        const auto& to = after ? leaf : temp;
        if (::renameat2(parent, from.c_str(), parent, to.c_str(), before && after ? RENAME_EXCHANGE : RENAME_NOREPLACE) < 0)
            io_error("Cannot safely publish reviewed change");
        discard_temp = false;
    } catch (...) {
        if (discard_temp) ::unlinkat(parent, temp.c_str(), directory ? AT_REMOVEDIR : 0);
        throw;
    }
    if (before) {
        try {
            const auto displaced = open_path(parent, temp, O_PATH);
            check_existing(displaced.fd, *before, true);
            if (::unlinkat(parent, temp.c_str(), is_dir(*before) ? AT_REMOVEDIR : 0) < 0)
                io_error("Cannot remove previous project entry");
        } catch (...) {
            if (after) {
                const auto now = open_path(parent, leaf, O_PATH);
                if (!directory) created["sha256"] = after->at("sha256");
                check_existing(now.fd, created, true);
            }
            if (::renameat2(parent, temp.c_str(), parent, leaf.c_str(), after ? RENAME_EXCHANGE : RENAME_NOREPLACE) < 0)
                io_error("Concurrent change detected. Previous entry retained under a private sibling name");
            if (after) ::unlinkat(parent, temp.c_str(), directory ? AT_REMOVEDIR : 0);
            throw;
        }
    }
    sync_fd(parent);
    return created;
}
} // namespace

json version(const path& root, const std::string& name, const json* cached, const path& stage) {
    check_relative(name);
    auto dir = open_root(root);
    auto file = open_path(dir.fd, name, O_PATH);
    auto info = metadata(file.fd);
    if (is_dir(info)) return info;
    if (stage.empty() && cached && cached->contains("sha256")) {
        info["sha256"] = cached->at("sha256");
        if (info == *cached) return info;
        info.erase("sha256");
    }
    Fd out;
    if (!stage.empty()) {
        auto target = open_root(stage);
        out = open_path(target.fd, name, O_RDWR | O_CREAT | O_EXCL, 0600);
    }
    auto sha = transfer(file.fd, info.at("size"), out.fd);
    require_current(metadata(file.fd) == info);
    info["sha256"] = std::move(sha);
    return info;
}

void publish(const path& root, const std::string& name, const json* before, const path& stage, const json* after, bool) {
    check_relative(name);
    const auto parent = path(name).parent_path();
    auto resolve = [&] {
        auto dir = open_root(root);
        return parent.empty() ? std::move(dir) : open_path(dir.fd, parent.string(), directory_flags);
    };
    const auto sealed = open_root(stage);
    commit_one(resolve, path(name).filename().string(), sealed.fd, name, before, after);
}

json snapshot(const path& root, const path& destination, const json* copy_policy) {
    const auto source = open_root(root);
    auto root_info = metadata(source.fd);
    const auto copy = destination.empty() ? Fd{} : open_root(destination);
    if (copy.fd >= 0) {
        children(copy.fd, [](const auto&) { fail("Workspace destination is not empty"); });
        const auto relative = destination.lexically_normal().lexically_relative(root.lexically_normal());
        if (relative.empty() || *relative.begin() != ".." || metadata(copy.fd).at("id") == root_info.at("id"))
            fail("Workspace must be outside the project");
    }
    Scanner scan{copy_policy, copy_policy ? Limits(*copy_policy) : Limits{}};
    scan.walk(source.fd, root_info, "", copy.fd, 0);
    require_current(metadata(open_root(root).fd) == root_info);
    json manifest;
    manifest["root"] = std::move(root_info);
    manifest["entries"] = std::move(scan.entries);
    return manifest;
}

json preview(const path& original, const path& proposed, const std::string& relative) {
    check_relative(relative);
    return {{"before", view(original, relative)}, {"after", view(proposed, relative)}};
}

void apply(const path& root, const path& staged, const json& baseline, const json& proposed,
           const std::vector<std::string>& selected,
           const std::function<void(const std::string&, bool)>& progress) {
    const auto order = plan(baseline, proposed, selected);
    unchanged(baseline, snapshot(root, {}), order);
    require_current(snapshot(staged, {}) == proposed);
    const auto sealed = open_root(staged);
    require_current(metadata(sealed.fd) == proposed.at("root"));
    const auto& before = baseline.at("entries");
    const auto& after = proposed.at("entries");
    const auto project = open_root(root);
    require_current(metadata(project.fd).at("id") == baseline.at("root").at("id"));
    for (const auto& relative : order) {
        const auto* old = lookup(before, relative);
        if (!old || is_dir(*old) || !after.contains(relative)) continue;
        const auto file = open_path(project.fd, relative, O_PATH);
        check_existing(file.fd, *old, false);
        if (::flistxattr(reader(file.fd).fd, nullptr, 0) != 0)
            fail("Cannot safely replace a file with extended attributes");
    }
    json new_directories = json::object();
    for (const auto& relative : order) {
        const path name(relative);
        const auto parent_name = name.parent_path().string();
        const auto* next = lookup(after, relative);
        auto resolve_parent = [&] {
            auto dir = open_root(root);
            require_current(metadata(dir.fd).at("id") == baseline.at("root").at("id"));
            if (!parent_name.empty()) {
                dir = open_path(dir.fd, parent_name, directory_flags);
                const auto& dirs = new_directories.contains(parent_name) ? new_directories : before;
                require_current(metadata(dir.fd).at("id") == dirs.at(parent_name).at("id"));
            }
            return dir;
        };
        progress(relative, false);
        auto created = commit_one(resolve_parent, name.filename().string(), sealed.fd, relative,
                                  lookup(before, relative), next);
        if (next && is_dir(*next)) new_directories[relative] = std::move(created);
        progress(relative, true);
    }
}
} // namespace tree
