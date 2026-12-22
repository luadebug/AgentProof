#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <shlobj.h>
#include <algorithm>
#include <filesystem>
#include <map>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace win {
namespace fs = std::filesystem;
inline void check(bool ok, const char* operation) {
    if (ok) return;
    const auto error = GetLastError();
    if (error == ERROR_DISK_FULL || error == ERROR_HANDLE_DISK_FULL || error == ERROR_DISK_QUOTA_EXCEEDED)
        throw std::runtime_error("Insufficient storage space or quota");
    throw std::system_error(static_cast<int>(error), std::system_category(), operation);
}
inline std::wstring wide(const std::string& value) {
    if (value.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0);
    check(n != 0, "Invalid UTF-8 path");
    std::wstring out(n, 0);
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), out.data(), n);
    return out;
}
inline std::string utf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    check(n != 0, "Invalid Windows path");
    std::string out(n, 0);
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), out.data(), n, nullptr, nullptr);
    return out;
}
inline fs::path path(const std::string& text) { return fs::path(wide(text)); }
inline std::string text(const fs::path& value) { return utf8(value.native()); }
struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    Handle() = default;
    explicit Handle(HANDLE h) : value(h) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : value(std::exchange(other.value, INVALID_HANDLE_VALUE)) {}
    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) { reset(); value = std::exchange(other.value, INVALID_HANDLE_VALUE); }
        return *this;
    }
    ~Handle() { reset(); }
    void reset(HANDLE h = INVALID_HANDLE_VALUE) { if (valid()) CloseHandle(value); value = h; }
    bool valid() const { return value && value != INVALID_HANDLE_VALUE; }
    explicit operator bool() const { return valid(); }
    operator HANDLE() const { return value; }
    HANDLE release() { return std::exchange(value, INVALID_HANDLE_VALUE); }
};
inline Handle duplicate(HANDLE source, bool inherit = false) {
    HANDLE h = INVALID_HANDLE_VALUE;
    check(DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(), &h, 0, inherit, DUPLICATE_SAME_ACCESS), "Duplicate process handle");
    return Handle(h);
}
inline std::wstring sid(PSID value) {
    LPWSTR text = nullptr;
    check(ConvertSidToStringSidW(value, &text), "Read account SID");
    std::wstring out(text); LocalFree(text); return out;
}
inline std::wstring account() {
    Handle token; HANDLE h;
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &h), "Read process identity"); token.reset(h);
    DWORD n = 0; GetTokenInformation(token, TokenUser, nullptr, 0, &n);
    std::vector<unsigned char> bytes(n);
    check(GetTokenInformation(token, TokenUser, bytes.data(), n, &n), "Read account SID");
    return sid(reinterpret_cast<TOKEN_USER*>(bytes.data())->User.Sid);
}
inline fs::path known(REFKNOWNFOLDERID id) {
    PWSTR result = nullptr;
    const auto status = SHGetKnownFolderPath(id, 0, nullptr, &result);
    if (FAILED(status)) throw std::runtime_error("User directory unavailable");
    fs::path out(result); CoTaskMemFree(result); return out;
}
struct Security {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    explicit Security(const std::wstring& sddl) {
        check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr), "Create private security descriptor");
    }
    Security(const Security&) = delete;
    ~Security() { LocalFree(descriptor); }
};
inline std::wstring quote(const std::wstring& value) {
    // cmd.exe reads its own switches and does not recognize a quoted one.
    if (!value.empty() && value.find_first_of(L" \t\n\v\"") == std::wstring::npos) return value;
    std::wstring out = L"\""; unsigned slashes = 0;
    for (wchar_t c : value) {
        if (c == L'\\') { ++slashes; continue; }
        out.append(c == L'\"' ? slashes * 2 + 1 : slashes, L'\\'); slashes = 0; out += c;
    }
    out.append(slashes * 2, L'\\'); return out + L'\"';
}
inline std::wstring command(const std::vector<std::string>& args) {
    std::wstring out;
    for (const auto& arg : args) { if (!out.empty()) out += L' '; out += quote(wide(arg)); }
    return out;
}
struct Attributes {
    std::vector<unsigned char> bytes;
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
    explicit Attributes(DWORD count) {
        SIZE_T n = 0; InitializeProcThreadAttributeList(nullptr, count, 0, &n); bytes.resize(n);
        list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(bytes.data());
        check(InitializeProcThreadAttributeList(list, count, 0, &n), "Create process attributes");
    }
    ~Attributes() { DeleteProcThreadAttributeList(list); }
    void set(DWORD_PTR key, void* value, SIZE_T size) {
        check(UpdateProcThreadAttribute(list, 0, key, value, size, nullptr, nullptr), "Set process attributes");
    }
};
inline std::vector<wchar_t> environment(const std::map<std::wstring, std::wstring>& values) {
    std::vector<wchar_t> out;
    for (const auto& [key, value] : values) {
        out.insert(out.end(), key.begin(), key.end()); out.push_back(L'=');
        out.insert(out.end(), value.begin(), value.end()); out.push_back(0);
    }
    out.push_back(0); return out;
}
inline std::map<std::wstring, std::wstring> inherited_environment() {
    auto block = GetEnvironmentStringsW(); check(block != nullptr, "Read process environment");
    std::map<std::wstring, std::wstring> result;
    for (auto p = block; *p; p += wcslen(p) + 1) {
        const std::wstring row(p); const auto eq = row.find(L'=', 1);
        if (eq != std::wstring::npos) result[row.substr(0, eq)] = row.substr(eq + 1);
    }
    FreeEnvironmentStringsW(block); return result;
}
// Both the AppContainer and the server derive these names before either process is launched.
inline std::wstring share(const fs::path& mountpoint) {
    return L"agentproof\\" + mountpoint.parent_path().filename().native() + L"-" + mountpoint.filename().native();
}
inline fs::path volume(const fs::path& mountpoint) { return fs::path(L"\\\\" + share(mountpoint)); }
inline std::wstring profile(const fs::path& session) { return L"AgentProof." + session.filename().native(); }
}
