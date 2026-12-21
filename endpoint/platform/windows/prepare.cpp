// Administrator-installed boot prerequisite. Only NUL gains an AppContainer ACE.
#include "win32.hpp"
#include <cstdio>

namespace {
constexpr DWORD access_mask = 0x1201bf;
void apply() {
    win::Handle device(CreateFileW(L"\\\\.\\NUL", READ_CONTROL | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr));
    win::check(device.valid(), "Open NUL (administrator required)");
    PSECURITY_DESCRIPTOR descriptor = nullptr; PACL old = nullptr;
    const auto status = GetSecurityInfo(device, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                        nullptr, nullptr, &old, nullptr, &descriptor);
    if (status != ERROR_SUCCESS) throw std::system_error(status, std::system_category(), "Read NUL security");
    struct Cleanup { void* value; ~Cleanup() { LocalFree(value); } } release{descriptor};
    if (!old) throw std::runtime_error("NUL has no discretionary ACL");
    BYTE sid[SECURITY_MAX_SID_SIZE]; DWORD size = sizeof sid;
    win::check(CreateWellKnownSid(WinBuiltinAnyPackageSid, nullptr, sid, &size), "Create AppContainer group SID");
    for (DWORD i = 0; i < old->AceCount; ++i) {
        void* raw; win::check(GetAce(old, i, &raw), "Read NUL ACL");
        const auto ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        if (ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && !(ace->Header.AceFlags & INHERIT_ONLY_ACE) &&
            EqualSid(&ace->SidStart, sid) && (ace->Mask & access_mask) == access_mask) return;
    }
    const auto bytes = static_cast<DWORD>(old->AclSize + sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(sid));
    std::vector<BYTE> buffer(bytes); const auto acl = reinterpret_cast<PACL>(buffer.data());
    win::check(InitializeAcl(acl, bytes, ACL_REVISION), "Create NUL ACL");
    bool inserted = false;
    for (DWORD i = 0; i < old->AceCount; ++i) {
        void* raw; win::check(GetAce(old, i, &raw), "Read NUL ACL");
        const auto ace = static_cast<ACE_HEADER*>(raw);
        if (!inserted && (ace->AceFlags & INHERITED_ACE)) {
            win::check(AddAccessAllowedAceEx(acl, ACL_REVISION, 0, access_mask, sid), "Add NUL AppContainer ACE"); inserted = true;
        }
        win::check(AddAce(acl, ACL_REVISION, MAXDWORD, raw, ace->AceSize), "Preserve NUL ACL");
    }
    if (!inserted) win::check(AddAccessAllowedAceEx(acl, ACL_REVISION, 0, access_mask, sid), "Add NUL AppContainer ACE");
    const auto error = SetSecurityInfo(device, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                       nullptr, nullptr, acl, nullptr);
    if (error != ERROR_SUCCESS) throw std::system_error(error, std::system_category(), "Grant NUL access");
}
void install() {
    const auto dir = win::known(FOLDERID_ProgramFiles) / L"AgentProof";
    const auto user = L"O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;GRGX;;;BU)";
    win::Security security(user); SECURITY_ATTRIBUTES sa{sizeof sa, security.descriptor, FALSE};
    if (!CreateDirectoryW(dir.c_str(), &sa)) win::check(GetLastError() == ERROR_ALREADY_EXISTS, "Create administrator install directory");
    const auto attrs = GetFileAttributesW(dir.c_str());
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) throw std::runtime_error("Administrator install directory is a reparse point");
    // Do not register a SYSTEM task pointing into the employee-writable build tree.
    win::check(SetFileSecurityW(dir.c_str(), OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                               DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, security.descriptor),
               "Protect administrator install directory");
    wchar_t current[32768]; win::check(GetModuleFileNameW(nullptr, current, 32768) != 0, "Locate preparation tool");
    const auto target = dir / L"agentproof-prepare.exe";
    if (_wcsicmp(current, target.c_str()) != 0) {
        GUID guid{}; if (FAILED(CoCreateGuid(&guid))) throw std::runtime_error("Cannot create installer temporary name");
        wchar_t id[40]; StringFromGUID2(guid, id, 40);
        const auto temp = dir / (std::wstring(id) + L".exe");
        win::check(CopyFileW(current, temp.c_str(), TRUE), "Install preparation tool");
        if (!MoveFileExW(temp.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            const auto error = GetLastError(); DeleteFileW(temp.c_str()); SetLastError(error);
            win::check(false, "Publish preparation tool");
        }
    }
    if (GetFileAttributesW(target.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT)
        throw std::runtime_error("Preparation tool is a reparse point");
    win::check(SetFileSecurityW(target.c_str(), OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                               DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, security.descriptor),
               "Protect preparation tool");
    const auto scheduler = win::known(FOLDERID_System) / L"schtasks.exe";
    const auto task = win::quote(target.native()) + L" apply";
    auto command = win::quote(scheduler.native()) + L" /Create /F /TN AgentProofPrepare /SC ONSTART /RU SYSTEM /RL HIGHEST /TR " + win::quote(task);
    STARTUPINFOW info{sizeof info}; PROCESS_INFORMATION pi{};
    win::check(CreateProcessW(scheduler.c_str(), command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &info, &pi), "Register NUL boot task");
    win::Handle process(pi.hProcess), thread(pi.hThread); WaitForSingleObject(process, INFINITE);
    DWORD code; win::check(GetExitCodeProcess(process, &code), "Read boot task result");
    if (code) throw std::runtime_error("Cannot register NUL boot task");
    apply();
}
}
int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 2 && wcscmp(argv[1], L"install") == 0) install();
        else if (argc == 2 && wcscmp(argv[1], L"apply") == 0) apply();
        else throw std::runtime_error("Usage: agentproof-prepare install | apply (administrator required)");
        return 0;
    } catch (const std::exception& e) { std::fprintf(stderr, "%s\n", e.what()); return 1; }
}
