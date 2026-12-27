#pragma once
#include "win32.hpp"
#include <winternl.h>
#include <array>
#include <functional>

namespace win {
inline bool component(const std::wstring& name) {
    return !name.empty() && name != L"." && name != L".." && name.back() != L'.' && name.back() != L' ' &&
           name.find_first_of(L"\\/:*?\"<>|\0", 0, 10) == std::wstring::npos;
}
inline Handle child(HANDLE parent, const std::wstring& name, ACCESS_MASK access,
                    ULONG disposition = FILE_OPEN, ULONG options = 0, ULONG attrs = FILE_ATTRIBUTE_NORMAL,
                    bool pin = false) {
    if (!component(name)) { SetLastError(ERROR_INVALID_NAME); return {}; }
    UNICODE_STRING text{}; text.Buffer = const_cast<PWSTR>(name.data());
    text.Length = static_cast<USHORT>(name.size() * sizeof(wchar_t)); text.MaximumLength = text.Length;
    OBJECT_ATTRIBUTES object{}; InitializeObjectAttributes(&object, &text, OBJ_CASE_INSENSITIVE | 0x1000, parent, nullptr);
    IO_STATUS_BLOCK io{}; HANDLE handle;
    const auto status = NtCreateFile(&handle, access | SYNCHRONIZE | FILE_READ_ATTRIBUTES, &object, &io, nullptr,
        attrs, FILE_SHARE_READ | FILE_SHARE_WRITE | (pin ? 0 : FILE_SHARE_DELETE), disposition,
        options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT, nullptr, 0);
    if (status < 0) { SetLastError(RtlNtStatusToDosError(status)); return {}; }
    Handle result(handle); FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!GetFileInformationByHandleEx(result, FileAttributeTagInfo, &tag, sizeof tag) || tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        result.reset(); SetLastError(ERROR_CANT_ACCESS_FILE);
    }
    return result;
}
inline Handle beneath(HANDLE root, const std::string& relative, ACCESS_MASK access,
                      ULONG disposition = FILE_OPEN, ULONG options = 0, ULONG attrs = FILE_ATTRIBUTE_NORMAL) {
    auto current = duplicate(root);
    if (relative.empty()) return current;
    const auto path = wide(relative); std::size_t begin = 0;
    for (;;) {
        const auto end = path.find(L'/', begin);
        if (end == std::wstring::npos) return child(current, path.substr(begin), access, disposition, options, attrs);
        // Share delete: a directory the client kept open carries DELETE access, and a walk that refuses
        // delete sharing would fail with STATUS_SHARING_VIOLATION on every lookup through it.
        auto next = child(current, path.substr(begin, end - begin), FILE_LIST_DIRECTORY | FILE_TRAVERSE, FILE_OPEN, FILE_DIRECTORY_FILE, 0);
        if (!next) return {};
        current = std::move(next); begin = end + 1;
    }
}
inline Handle root(const fs::path& path, ACCESS_MASK access = FILE_LIST_DIRECTORY | FILE_TRAVERSE, bool local = true,
                   bool pin = true) {
    if (!path.is_absolute() || path.native().find(L'\0') != std::wstring::npos)
        throw std::runtime_error("Expected an absolute project directory");
    if (local && (path.native().starts_with(L"\\\\") || GetDriveTypeW(path.root_path().c_str()) != DRIVE_FIXED))
        throw std::runtime_error("Unsupported storage. Select a local project directory");
    Handle dir(CreateFileW(path.root_path().c_str(), FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    check(dir.valid(), "Open project volume");
    const auto relative = path.relative_path();
    for (auto part = relative.begin(); part != relative.end(); ++part) {
        const auto wanted = std::next(part) == relative.end() ? access : FILE_TRAVERSE;
        // The agent may keep the workspace root open with DELETE access: a pinned open of it is refused.
        auto next = child(dir, part->native(), wanted, FILE_OPEN, FILE_DIRECTORY_FILE, 0,
                          pin || std::next(part) != relative.end());
        check(next.valid(), "Cannot open project entry safely"); dir = std::move(next);
    }
    if (local) {
        wchar_t name[64]; DWORD flags;
        check(GetVolumeInformationByHandleW(dir, nullptr, 0, nullptr, nullptr, &flags, name, 64), "Identify project storage");
        if (_wcsicmp(name, L"NTFS") && _wcsicmp(name, L"ReFS"))
            throw std::runtime_error("Unsupported storage. Select a local project directory");
    }
    return dir;
}
inline void children(HANDLE dir, const std::function<void(const std::wstring&)>& visit) {
    alignas(FILE_ID_BOTH_DIR_INFO) std::array<unsigned char, 65536> buffer;
    bool first = true;
    for (;;) {
        if (!GetFileInformationByHandleEx(dir, first ? FileIdBothDirectoryRestartInfo : FileIdBothDirectoryInfo,
                                         buffer.data(), static_cast<DWORD>(buffer.size()))) {
            if (GetLastError() == ERROR_NO_MORE_FILES) break;
            check(false, "Cannot enumerate project directory");
        }
        first = false;
        auto row = reinterpret_cast<FILE_ID_BOTH_DIR_INFO*>(buffer.data());
        for (;;) {
            const std::wstring name(row->FileName, row->FileNameLength / sizeof(wchar_t));
            if (name != L"." && name != L"..") visit(name);
            if (!row->NextEntryOffset) break;
            row = reinterpret_cast<FILE_ID_BOTH_DIR_INFO*>(reinterpret_cast<unsigned char*>(row) + row->NextEntryOffset);
        }
    }
}
inline std::uint64_t size(HANDLE file) {
    LARGE_INTEGER value; check(GetFileSizeEx(file, &value), "Read file size"); return value.QuadPart;
}
inline void position(HANDLE file, std::uint64_t offset) {
    LARGE_INTEGER at; at.QuadPart = offset; check(SetFilePointerEx(file, at, nullptr, FILE_BEGIN), "Position project file");
}
inline void resize(HANDLE file, std::uint64_t length) { position(file, length); check(SetEndOfFile(file), "Resize project file"); }
inline void write(HANDLE file, const void* data, std::size_t length) {
    auto bytes = static_cast<const char*>(data);
    while (length) {
        DWORD n = 0; check(WriteFile(file, bytes, static_cast<DWORD>(std::min<std::size_t>(length, 1u << 20)), &n, nullptr) && n,
                           "Write project data"); bytes += n; length -= n;
    }
}
inline void remove(HANDLE file) {
    FILE_DISPOSITION_INFO info{TRUE}; check(SetFileInformationByHandle(file, FileDispositionInfo, &info, sizeof info), "Remove project entry");
}
inline void rename(HANDLE file, HANDLE parent, const std::wstring& name, bool replace) {
    // SetFileInformationByHandle(FileRenameInfo) rejects a RootDirectory handle with ERROR_INVALID_PARAMETER
    // on Windows 11, so resolve the directory and pass the full target path instead.
    std::vector<wchar_t> directory(32768);
    const auto n = GetFinalPathNameByHandleW(parent, directory.data(), static_cast<DWORD>(directory.size()), FILE_NAME_NORMALIZED);
    check(n && n < directory.size(), "Resolve rename directory");
    std::wstring target(directory.data(), n);
    if (target.starts_with(L"\\\\?\\")) target.erase(0, 4);
    if (!target.empty() && target.back() != L'\\') target += L'\\';
    target += name;
    const auto length = static_cast<DWORD>(target.size() * sizeof(wchar_t));
    std::vector<unsigned char> bytes(sizeof(FILE_RENAME_INFO) + length + sizeof(wchar_t));
    auto info = reinterpret_cast<FILE_RENAME_INFO*>(bytes.data());
    info->ReplaceIfExists = replace; info->RootDirectory = nullptr;
    info->FileNameLength = length;
    memcpy(info->FileName, target.data(), length);
    check(SetFileInformationByHandle(file, FileRenameInfo, info, static_cast<DWORD>(bytes.size())), "Publish project entry");
}
}
