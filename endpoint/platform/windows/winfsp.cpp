#include "workspace_policy.hpp"
#include "configs.hpp"
#include "files.hpp"
#include <userenv.h>
// winfsp.h names PNTSTATUS, which the lean Windows headers do not declare.
typedef NTSTATUS* PNTSTATUS;
#include <winfsp/winfsp.h>
#include <array>
#include <cerrno>
#include <limits>

namespace workspace {
namespace fs = std::filesystem;
using json = nlohmann::json;
namespace {
NTSTATUS error() { return FspNtStatusFromWin32(GetLastError()); }
NTSTATUS policy(int e) {
    switch (e) {
        case 0: return STATUS_SUCCESS;
        case EROFS: return STATUS_MEDIA_WRITE_PROTECTED;
        case ENOSPC: return STATUS_DISK_FULL;
        case ENOENT: return STATUS_OBJECT_NAME_NOT_FOUND;
        default: return STATUS_ACCESS_DENIED;
    }
}
template<class Function> NTSTATUS safely(Function function) {
    try { return function(); }
    catch (const std::system_error& e) { return FspNtStatusFromWin32(e.code().value()); }
    catch (const std::bad_alloc&) { return STATUS_INSUFFICIENT_RESOURCES; }
    catch (...) { return STATUS_ACCESS_DENIED; }
}
std::string relpath(PWSTR path) {
    std::wstring value(path); if (!value.empty() && value.front() == L'\\') value.erase(0, 1);
    std::replace(value.begin(), value.end(), L'\\', L'/'); return win::utf8(value);
}
std::string folded(const std::string& name) {
    auto text = win::wide(name);
    const auto n = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr, 0);
    if (!n) return name;
    std::wstring result(n, 0); LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, text.data(), static_cast<int>(text.size()), result.data(), n, nullptr, nullptr, 0);
    return win::utf8(result);
}
NTSTATUS info(HANDLE handle, FSP_FSCTL_FILE_INFO* out) {
    BY_HANDLE_FILE_INFORMATION st{}; FILE_BASIC_INFO basic{};
    if (!GetFileInformationByHandle(handle, &st) || !GetFileInformationByHandleEx(handle, FileBasicInfo, &basic, sizeof basic)) return error();
    *out = {}; out->FileAttributes = st.dwFileAttributes & ~FILE_ATTRIBUTE_REPARSE_POINT;
    out->FileSize = (static_cast<UINT64>(st.nFileSizeHigh) << 32) | st.nFileSizeLow;
    out->AllocationSize = (out->FileSize + 4095) / 4096 * 4096;
    out->CreationTime = basic.CreationTime.QuadPart; out->LastAccessTime = basic.LastAccessTime.QuadPart;
    out->LastWriteTime = basic.LastWriteTime.QuadPart; out->ChangeTime = basic.ChangeTime.QuadPart;
    out->IndexNumber = (static_cast<UINT64>(st.nFileIndexHigh) << 32) | st.nFileIndexLow; return STATUS_SUCCESS;
}
std::wstring full_name(HANDLE file) {
    std::wstring name(MAX_PATH, 0);
    auto n = GetFinalPathNameByHandleW(file, name.data(), static_cast<DWORD>(name.size()), VOLUME_NAME_NT);
    if (n >= name.size()) { name.resize(n); n = GetFinalPathNameByHandleW(file, name.data(), n, VOLUME_NAME_NT); }
    win::check(n != 0 && n < name.size(), "Read workspace file name"); name.resize(n); return name;
}
struct OpenFile {
    win::Handle file;
    std::string rel;
    void* directory = nullptr;
    bool truncate = false, created = false, deleting = false;
    ~OpenFile() { FspFileSystemDeleteDirectoryBuffer(&directory); }
};
struct WinFsp final : Policy {
    win::Handle root, original;
    std::wstring base;
    FSP_FILE_SYSTEM* filesystem = nullptr;
    std::unique_ptr<win::Security> security;
    std::map<std::string, std::string> names;
    ~WinFsp() override {
        if (filesystem) { FspFileSystemStopDispatcher(filesystem); FspFileSystemDelete(filesystem); }
    }
    static WinFsp& self(FSP_FILE_SYSTEM* fs) { return *static_cast<WinFsp*>(fs->UserContext); }
    // Without the stored spelling Windows reports the final path of every file in upper case.
    void normalize(HANDLE file, FSP_FSCTL_FILE_INFO* out) const {
        auto& open = *FspFileSystemGetOpenFileInfo(out);
        const auto name = full_name(file).substr(base.size());
        const auto bytes = name.size() * sizeof(wchar_t);
        if (name.empty() || bytes > open.NormalizedNameSize) return;
        memcpy(open.NormalizedName, name.data(), bytes); open.NormalizedNameSize = static_cast<UINT16>(bytes);
    }
    std::string key(const std::string& rel) const {
        const auto found = names.find(folded(rel)); return found == names.end() ? rel : found->second;
    }
    win::Handle open(const std::string& rel, ACCESS_MASK access = GENERIC_READ | GENERIC_WRITE | DELETE | READ_CONTROL,
                     ULONG creation = FILE_OPEN, bool dir = false) {
        auto file = win::beneath(root, rel, access, creation,
            creation == FILE_CREATE ? (dir ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE) : 0,
            dir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL);
        return file;
    }
    NTSTATUS descriptor(PSECURITY_DESCRIPTOR out, SIZE_T* size) {
        const auto n = GetSecurityDescriptorLength(security->descriptor);
        if (*size < n) { *size = n; return STATUS_BUFFER_OVERFLOW; }
        memcpy(out, security->descriptor, n); *size = n; return STATUS_SUCCESS;
    }
    bool restore_file(const std::string& rel) override {
        try {
            auto in = win::beneath(original, rel, GENERIC_READ);
            auto out = open(rel); if (!in || !out) return false;
            std::lock_guard accounting(quota->mutex);
            const auto previous = win::size(out); win::resize(out, 0); quota->release(previous); win::position(in, 0);
            std::array<char, 65536> bytes; DWORD n;
            while (ReadFile(in, bytes.data(), static_cast<DWORD>(bytes.size()), &n, nullptr) && n) win::write(out, bytes.data(), n);
            quota->used += win::size(out); return true;
        } catch (...) { return false; }
    }
    int inspect(OpenFile& file, UINT64 before, UINT64 after, const void* bytes, DWORD length, UINT64 offset) {
        if (!interactive || !configs::candidate(file.rel)) return 0;
        // Scanner input is a bounded private image, never a recursive read from the mounted view.
        after = std::min<UINT64>(after, 1024 * 1024 + 1);
        const auto name = storage / ("inspect-" + std::to_string(GetCurrentThreadId()));
        win::Handle image(CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE,
            nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!image) return EIO;
        const auto copy = std::min(before, after);
        if (copy) {
            win::position(file.file, 0); std::array<char, 65536> data; UINT64 remaining = copy;
            while (remaining) {
                DWORD n; if (!ReadFile(file.file, data.data(), static_cast<DWORD>(std::min<UINT64>(remaining, data.size())), &n, nullptr) || !n) return EIO;
                win::write(image, data.data(), n); remaining -= n;
            }
        }
        win::resize(image, after);
        if (offset < after && length) { win::position(image, offset); win::write(image, bytes, static_cast<std::size_t>(std::min<UINT64>(length, after - offset))); }
        win::position(image, 0); return instructions(key(file.rel), image);
    }
    int inspect_move(const std::string& source, const std::string& target) {
        if (const int e = guarded(key(target))) return e;
        auto file = open(source, GENERIC_READ); if (!file) return EIO;
        FSP_FSCTL_FILE_INFO st{}; if (info(file, &st) < 0) return EIO;
        if (st.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            int result = 0;
            win::children(file, [&](const auto& name) {
                if (!result) result = inspect_move(source + '/' + win::utf8(name), target + '/' + win::utf8(name));
            }); return result;
        }
        if (interactive && configs::candidate(target)) { win::position(file, 0); return instructions(key(target), file); }
        return 0;
    }
    static NTSTATUS volume_info(FSP_FILE_SYSTEM* fs, FSP_FSCTL_VOLUME_INFO* out) {
        auto& s = self(fs); std::lock_guard accounting(s.quota->mutex);
        *out = {}; out->TotalSize = s.quota->limit; out->FreeSize = s.quota->limit - std::min(s.quota->used, s.quota->limit);
        return STATUS_SUCCESS;
    }
    static NTSTATUS security_by_name(FSP_FILE_SYSTEM* fs, PWSTR name, PUINT32 attrs, PSECURITY_DESCRIPTOR sd, SIZE_T* size) {
        return safely([&]() -> NTSTATUS {
            auto& s = self(fs); s.touch(); const auto rel = relpath(name);
            if (s.secret(rel) && s.refused(s.key(rel))) return policy(s.guarded(s.key(rel)));
            auto file = s.open(rel, GENERIC_READ);
            if (!file) {
                const auto status = error();
                if (status == STATUS_OBJECT_NAME_NOT_FOUND) s.missing(s.key(rel));
                return status;
            }
            FSP_FSCTL_FILE_INFO st{}; const auto status = info(file, &st); if (status < 0) return status;
            if (attrs) *attrs = st.FileAttributes;
            return size ? s.descriptor(sd, size) : STATUS_SUCCESS;
        });
    }
    static NTSTATUS create(FSP_FILE_SYSTEM* fs, PWSTR name, UINT32 options, UINT32, UINT32,
                           PSECURITY_DESCRIPTOR, UINT64, PVOID* context, FSP_FSCTL_FILE_INFO* out) {
        return safely([&]() -> NTSTATUS {
            auto& s = self(fs); s.touch(); const auto rel = relpath(name);
            if (int e = s.guarded(s.key(rel))) return policy(e);
            if (int e = s.modify(s.key(rel))) return policy(e);
            std::lock_guard guard(s.mutation); std::unique_lock accounting(s.quota->mutex);
            if (!s.reserve(accounting, entry_cost, s.key(rel))) return STATUS_DISK_FULL;
            auto c = std::make_unique<OpenFile>(); c->rel = rel; c->created = true;
            c->file = s.open(rel, GENERIC_READ | GENERIC_WRITE | DELETE | READ_CONTROL, FILE_CREATE, options & FILE_DIRECTORY_FILE);
            if (!c->file) { s.quota->release(entry_cost); return error(); }
            const auto result = info(c->file, out); if (result < 0) return result;
            s.normalize(c->file, out); *context = c.release(); return result;
        });
    }
    static NTSTATUS open_file(FSP_FILE_SYSTEM* fs, PWSTR name, UINT32 options, UINT32 access,
                              PVOID* context, FSP_FSCTL_FILE_INFO* out) {
        return safely([&]() -> NTSTATUS {
            auto& s = self(fs); s.touch(); const auto rel = relpath(name);
            const bool writing = access & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA | DELETE | WRITE_DAC | WRITE_OWNER);
            if (s.secret(rel) || (writing && s.git(rel))) return policy(s.guarded(s.key(rel)));
            if (writing && (access & (FILE_WRITE_DATA | FILE_APPEND_DATA))) if (const int e = s.modify(s.key(rel))) return policy(e);
            // Deletion is performed only by SetDelete, after Policy::destroy, never by an unchecked open option.
            if (options & FILE_DELETE_ON_CLOSE) if (const int e = s.destroy(s.key(rel))) return policy(e);
            auto c = std::make_unique<OpenFile>(); c->rel = rel;
            c->file = s.open(rel); if (!c->file) return error();
            const auto status = info(c->file, out); if (status < 0) return status;
            s.normalize(c->file, out); *context = c.release(); return status;
        });
    }
    static NTSTATUS overwrite(FSP_FILE_SYSTEM* fs, PVOID context, UINT32, BOOLEAN, UINT64, FSP_FSCTL_FILE_INFO* out) {
        return safely([&]() -> NTSTATUS {
            auto& s = self(fs); auto& c = *static_cast<OpenFile*>(context); s.touch();
            if (const int e = s.guarded(s.key(c.rel))) return policy(e);
            if (const int e = s.modify(s.key(c.rel))) return policy(e);
            std::lock_guard guard(s.mutation);
            if (s.interactive && configs::candidate(c.rel)) c.truncate = true;
            else { std::lock_guard accounting(s.quota->mutex); const auto old = win::size(c.file); win::resize(c.file, 0); s.quota->release(old); }
            return info(c.file, out);
        });
    }
    static VOID cleanup(FSP_FILE_SYSTEM* fs, PVOID context, PWSTR, ULONG flags) {
        safely([&]() -> NTSTATUS {
            auto& s = self(fs); auto& c = *static_cast<OpenFile*>(context); std::lock_guard guard(s.mutation);
            if ((flags & FspCleanupDelete) && c.deleting) {
                FSP_FSCTL_FILE_INFO st{}; if (info(c.file, &st) < 0) return error();
                { std::lock_guard accounting(s.quota->mutex); win::remove(c.file);
                  s.quota->release(entry_cost + ((st.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 0 : st.FileSize)); }
                s.forget(s.key(c.rel)); c.file.reset();
            } else if (c.truncate) {
                std::lock_guard accounting(s.quota->mutex); const auto old = win::size(c.file); win::resize(c.file, 0); s.quota->release(old); c.truncate = false;
            }
            return STATUS_SUCCESS;
        });
    }
    static VOID close_file(FSP_FILE_SYSTEM*, PVOID context) { delete static_cast<OpenFile*>(context); }
    static NTSTATUS read(FSP_FILE_SYSTEM* fs, PVOID context, PVOID buffer, UINT64 offset, ULONG length, PULONG count) {
        return safely([&]() -> NTSTATUS {
            auto& s = self(fs); s.touch(); auto& c = *static_cast<OpenFile*>(context); std::lock_guard guard(s.mutation);
            win::position(c.file, offset); if (!ReadFile(c.file, buffer, length, count, nullptr)) return error();
            return *count ? STATUS_SUCCESS : STATUS_END_OF_FILE;
        });
    }
    static NTSTATUS write(FSP_FILE_SYSTEM* fs, PVOID context, PVOID buffer, UINT64 offset, ULONG length,
                          BOOLEAN append, BOOLEAN constrained, PULONG count, FSP_FSCTL_FILE_INFO* out) {
        return safely([&]() -> NTSTATUS {
            auto& s = self(fs); s.touch(); auto& c = *static_cast<OpenFile*>(context); *count = 0;
            std::lock_guard guard(s.mutation);
            // Like the FUSE backend, consume the deferred truncate before the review: a denied replacement
            // must leave the previous bytes in place, not truncate them at handle close.
            const bool truncate = c.truncate; c.truncate = false;
            const auto old = win::size(c.file), initial = truncate ? 0 : old;
            if (append) offset = initial;
            if (constrained) { if (offset >= initial) return info(c.file, out); length = static_cast<ULONG>(std::min<UINT64>(length, initial - offset)); }
            if (offset > INT64_MAX || length > INT64_MAX - offset) return STATUS_DISK_FULL;
            const auto next = std::max<UINT64>(initial, offset + length);
            if (const int e = s.inspect(c, initial, next, buffer, length, offset)) {
                if (c.created && !old) { win::remove(c.file); std::lock_guard accounting(s.quota->mutex); s.quota->release(entry_cost); c.file.reset(); }
                return policy(e);
            }
            std::unique_lock accounting(s.quota->mutex); const auto reserve = next > old ? next - old : 0;
            if (!s.reserve(accounting, reserve, s.key(c.rel))) return STATUS_DISK_FULL;
            if (truncate) win::resize(c.file, 0);
            win::position(c.file, offset);
            const auto success = WriteFile(c.file, buffer, length, count, nullptr); const auto failure = GetLastError();
            const auto actual = win::size(c.file); if (actual < old + reserve) s.quota->release(old + reserve - actual);
            c.created = false; if (!success) return FspNtStatusFromWin32(failure); return info(c.file, out);
        });
    }
    static NTSTATUS flush(FSP_FILE_SYSTEM*, PVOID context, FSP_FSCTL_FILE_INFO* out) {
        return safely([&]() -> NTSTATUS {
            if (!context) return STATUS_SUCCESS;
            auto& c = *static_cast<OpenFile*>(context); if (!FlushFileBuffers(c.file) && GetLastError() != ERROR_ACCESS_DENIED) return error(); return info(c.file, out);
        });
    }
    static NTSTATUS file_info(FSP_FILE_SYSTEM*, PVOID context, FSP_FSCTL_FILE_INFO* out) { return info(static_cast<OpenFile*>(context)->file, out); }
    static NTSTATUS basic(FSP_FILE_SYSTEM* fs, PVOID context, UINT32 attrs, UINT64 created, UINT64 accessed, UINT64 written, UINT64 changed, FSP_FSCTL_FILE_INFO* out) {
        return safely([&]() -> NTSTATUS {
            auto& s = self(fs); auto& c = *static_cast<OpenFile*>(context);
            if (const int e = s.guarded(s.key(c.rel))) return policy(e);
            FILE_BASIC_INFO update{}; update.FileAttributes = attrs == INVALID_FILE_ATTRIBUTES ? 0 : attrs ? attrs : FILE_ATTRIBUTE_NORMAL;
            update.CreationTime.QuadPart = created; update.LastAccessTime.QuadPart = accessed; update.LastWriteTime.QuadPart = written; update.ChangeTime.QuadPart = changed;
            if (!SetFileInformationByHandle(c.file, FileBasicInfo, &update, sizeof update)) return error(); return info(c.file, out);
        });
    }
    static NTSTATUS file_size(FSP_FILE_SYSTEM* fs, PVOID context, UINT64 length, BOOLEAN allocation, FSP_FSCTL_FILE_INFO* out) {
        return safely([&]() -> NTSTATUS {
            auto& s = self(fs); auto& c = *static_cast<OpenFile*>(context); s.touch();
            if (const int e = s.guarded(s.key(c.rel))) return policy(e);
            if (const int e = s.modify(s.key(c.rel))) return policy(e);
            std::lock_guard guard(s.mutation); const auto old = win::size(c.file);
            if (allocation && length >= old) return info(c.file, out);
            if (!length && s.interactive && configs::candidate(c.rel)) { c.truncate = true; return info(c.file, out); }
            if (length) if (const int e = s.inspect(c, old, length, nullptr, 0, 0)) return policy(e);
            std::unique_lock accounting(s.quota->mutex); const auto reserve = length > old ? length - old : 0;
            if (!s.reserve(accounting, reserve, s.key(c.rel))) return STATUS_DISK_FULL;
            try { win::resize(c.file, length); } catch (...) { s.quota->release(reserve); throw; }
            if (length < old) s.quota->release(old - length); c.truncate = false; return info(c.file, out);
        });
    }
    static NTSTATUS rename(FSP_FILE_SYSTEM* fs, PVOID context, PWSTR from, PWSTR to, BOOLEAN replace) {
        return safely([&]() -> NTSTATUS {
            auto& s = self(fs); s.touch(); auto& c = *static_cast<OpenFile*>(context);
            const auto source = relpath(from), target = relpath(to);
            for (const auto& rel : {source, target}) if (const int e = s.guarded(s.key(rel))) return policy(e);
            if (const int e = s.destroy(s.key(source))) return policy(e);
            if (s.live(s.key(target))) if (const int e = s.modify(s.key(target))) return policy(e);
            std::lock_guard guard(s.mutation); if (const int e = s.inspect_move(source, target)) return policy(e);
            const auto slash = target.rfind('/');
            auto parent = win::beneath(s.root, slash == std::string::npos ? "" : target.substr(0, slash), GENERIC_READ | GENERIC_WRITE);
            if (!parent) return error();
            auto previous = s.open(target, GENERIC_READ); FSP_FSCTL_FILE_INFO old{}; const bool existed = previous && info(previous, &old) >= 0; previous.reset();
            win::rename(c.file, parent, win::wide(slash == std::string::npos ? target : target.substr(slash + 1)), replace);
            // A new letter case finds the moved file itself under the target name.
            if (existed && folded(source) != folded(target)) { std::lock_guard accounting(s.quota->mutex); s.quota->release(entry_cost + ((old.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 0 : old.FileSize)); }
            c.rel = target; s.forget(s.key(source)); s.forget(s.key(target)); return STATUS_SUCCESS;
        });
    }
    static NTSTATUS security_get(FSP_FILE_SYSTEM* fs, PVOID, PSECURITY_DESCRIPTOR out, SIZE_T* size) { return self(fs).descriptor(out, size); }
    static NTSTATUS security_set(FSP_FILE_SYSTEM*, PVOID, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR) { return STATUS_ACCESS_DENIED; }
    static NTSTATUS read_directory(FSP_FILE_SYSTEM* fs, PVOID context, PWSTR, PWSTR marker, PVOID buffer, ULONG length, PULONG transferred) {
        return safely([&]() -> NTSTATUS {
            auto& s = self(fs); s.touch(); auto& c = *static_cast<OpenFile*>(context); NTSTATUS status = STATUS_SUCCESS;
            if (!marker) s.missing(s.key(c.rel));
            if (FspFileSystemAcquireDirectoryBuffer(&c.directory, marker == nullptr, &status)) {
                try {
                    win::children(c.file, [&](const std::wstring& name) {
                        auto file = win::child(c.file, name, GENERIC_READ); if (!file) return;
                        std::vector<unsigned char> bytes(FIELD_OFFSET(FSP_FSCTL_DIR_INFO, FileNameBuf) + name.size() * sizeof(wchar_t));
                        const auto entry = reinterpret_cast<FSP_FSCTL_DIR_INFO*>(bytes.data());
                        entry->Size = static_cast<UINT16>(bytes.size()); if (info(file, &entry->FileInfo) < 0) return;
                        memcpy(entry->FileNameBuf, name.data(), name.size() * sizeof(wchar_t));
                        FspFileSystemFillDirectoryBuffer(&c.directory, entry, &status);
                    });
                } catch (...) { FspFileSystemReleaseDirectoryBuffer(&c.directory); throw; }
                FspFileSystemReleaseDirectoryBuffer(&c.directory);
            }
            if (status < 0) return status;
            FspFileSystemReadDirectoryBuffer(&c.directory, marker, buffer, length, transferred); return STATUS_SUCCESS;
        });
    }
    static NTSTATUS set_delete(FSP_FILE_SYSTEM* fs, PVOID context, PWSTR, BOOLEAN deleting) {
        return safely([&]() -> NTSTATUS {
            auto& s = self(fs); auto& c = *static_cast<OpenFile*>(context); s.touch();
            if (deleting) {
                if (const int e = s.guarded(s.key(c.rel))) return policy(e);
                if (const int e = s.destroy(s.key(c.rel))) return policy(e);
                FSP_FSCTL_FILE_INFO st{}; if (info(c.file, &st) < 0) return error();
                if (st.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    bool empty = true; win::children(c.file, [&](const auto&) { empty = false; }); if (!empty) return STATUS_DIRECTORY_NOT_EMPTY;
                }
            }
            c.deleting = deleting != FALSE; return STATUS_SUCCESS;
        });
    }
    void serve(const fs::path& backing, const fs::path& source, const fs::path& at) {
        // Loaded from where WinFsp is installed: its installer does not put that directory on PATH.
        if (FspLoad(nullptr) != STATUS_SUCCESS) throw std::runtime_error("WinFsp is not installed");
        root = win::root(backing, GENERIC_READ | GENERIC_WRITE | DELETE | READ_CONTROL);
        base = full_name(root);
        // When both are the same directory, the second open is a sharing violation: the first one requests
        // DELETE access and, being pinned, shares no delete.
        original = source == backing ? win::duplicate(root) : win::root(source, GENERIC_READ | READ_CONTROL);
        project = source;
        storage = at.parent_path().parent_path();
        PSID sid = nullptr; const auto result = DeriveAppContainerSidFromAppContainerName(win::profile(at.parent_path()).c_str(), &sid);
        if (FAILED(result)) throw std::runtime_error("Cannot derive AppContainer SID");
        const auto package = win::sid(sid); FreeSid(sid); const auto user = win::account();
        security = std::make_unique<win::Security>(L"O:" + user + L"G:" + user + L"D:P(A;OICI;FA;;;" + user + L")(A;OICI;FA;;;" + package + L")");
        for (const auto& name : originals) names.emplace(folded(name), name);
        std::function<void(HANDLE)> count = [&](HANDLE dir) {
            win::children(dir, [&](const auto& name) {
                auto file = win::child(dir, name, GENERIC_READ); win::check(file.valid(), "Count private workspace");
                FSP_FSCTL_FILE_INFO st{}; win::check(info(file, &st) >= 0, "Count private workspace");
                quota->used += entry_cost;
                if (st.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) count(file); else quota->used += st.FileSize;
            });
        };
        { std::lock_guard accounting(quota->mutex); count(root); }
        static const FSP_FILE_SYSTEM_INTERFACE ops = [] {
            FSP_FILE_SYSTEM_INTERFACE o{}; o.GetVolumeInfo = volume_info; o.GetSecurityByName = security_by_name;
            o.Create = create; o.Open = open_file; o.Overwrite = overwrite; o.Cleanup = cleanup; o.Close = close_file;
            o.Read = read; o.Write = write; o.Flush = flush; o.GetFileInfo = file_info; o.SetBasicInfo = basic;
            o.SetFileSize = file_size; o.Rename = rename; o.GetSecurity = security_get; o.SetSecurity = security_set;
            o.ReadDirectory = read_directory; o.SetDelete = set_delete; return o;
        }();
        FSP_FSCTL_VOLUME_PARAMS params{}; params.Version = sizeof params;
        params.SectorSize = 4096; params.SectorsPerAllocationUnit = 1; params.MaxComponentLength = 255;
        params.CasePreservedNames = 1; params.UnicodeOnDisk = 1; params.PersistentAcls = 1;
        params.UmFileContextIsUserContext2 = 1; params.FlushAndPurgeOnCleanup = 1;
        params.FileInfoTimeout = 0; params.DirectoryMarkerAsNextOffset = 0;
        const auto prefix = L"\\" + win::share(at); wcscpy_s(params.Prefix, prefix.c_str()); wcscpy_s(params.FileSystemName, L"AgentProof");
        wchar_t device[] = L"" FSP_FSCTL_NET_DEVICE_NAME;
        const auto status = FspFileSystemCreate(device, &params, &ops, &filesystem);
        if (status < 0) throw std::runtime_error("Cannot start interception workspace");
        filesystem->UserContext = this;
        if (FspFileSystemStartDispatcher(filesystem, 32) < 0) throw std::runtime_error("Cannot start interception workspace");
    }
};
}
Filesystem::Filesystem(const fs::path& backing, const fs::path& original, const json& entries,
                       const fs::path& mountpoint, bool ask, const json& rules, std::shared_ptr<Quota> quota) {
    auto backend = std::make_unique<WinFsp>(); auto& s = *backend; impl = std::move(backend);
    s.ask = ask; s.rules = rules; s.quota = std::move(quota);
    for (const auto& [name, entry] : entries.items()) s.originals.insert(name);
    s.serve(backing, original, mountpoint);
}
Filesystem::Filesystem(const fs::path& backing, const fs::path& mountpoint, const json& rules, std::shared_ptr<Quota> quota) {
    auto backend = std::make_unique<WinFsp>(); auto& s = *backend; impl = std::move(backend);
    s.interactive = false;
    // Without exclusions the Unix job runs on an unfiltered overlay; the WinFsp mount is still needed for the
    // AppContainer, so keep the unfiltered semantics (reviewed Git edits are never applied).
    s.plain = rules.at("exclude").empty();
    s.rules = rules; s.quota = std::move(quota); s.serve(backing, backing, mountpoint);
}
Filesystem::Filesystem(const fs::path& backing, const fs::path& mountpoint, std::shared_ptr<Quota> quota) {
    auto backend = std::make_unique<WinFsp>(); auto& s = *backend; impl = std::move(backend);
    s.plain = true; s.quota = std::move(quota); s.serve(backing, backing, mountpoint);
}
Filesystem::~Filesystem() { close(); impl.reset(); }
}
