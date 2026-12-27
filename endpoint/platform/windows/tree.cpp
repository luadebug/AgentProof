#include "tree.hpp"
#include "agent.hpp"
#include "platform.hpp"
#include "files.hpp"
#include <openssl/evp.h>
#include <array>
#include <set>

namespace tree {
namespace {
constexpr std::size_t preview_bytes = 65536;
[[noreturn]] void fail(const char* message) { throw std::runtime_error(message); }
void current(bool ok) { if (!ok) fail("Project or proposal changed. A fresh review is required"); }
bool directory(const json& info) { return info.at("type") == "directory"; }
std::uint64_t ticks(const FILETIME& time) { return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime; }
json metadata(HANDLE file, bool disk = false) {
    BY_HANDLE_FILE_INFORMATION st{}; FILE_BASIC_INFO basic{};
    win::check(GetFileInformationByHandle(file, &st) && GetFileInformationByHandleEx(file, FileBasicInfo, &basic, sizeof basic), "Inspect project entry");
    if (st.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) fail("Links and nested mounts are not supported");
    const bool dir = (st.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (!dir && st.nNumberOfLinks != 1) fail("Hard links are not supported");
    if (GetFileType(file) != FILE_TYPE_DISK) fail("Only regular files and directories are supported");
    PSECURITY_DESCRIPTOR descriptor = nullptr; PSID owner = nullptr;
    const auto error = GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr, &descriptor);
    const bool owned = error == ERROR_SUCCESS && owner && win::sid(owner) == win::account();
    LocalFree(descriptor);
    if (!owned) fail("Project entries must belong to the current user");
    // Alternate streams are outside the reviewed byte image and must never be silently lost.
    alignas(8) std::array<unsigned char, 4096> streams{};
    if (GetFileInformationByHandleEx(file, FileStreamInfo, streams.data(), static_cast<DWORD>(streams.size()))) {
        auto row = reinterpret_cast<const FILE_STREAM_INFO*>(streams.data());
        for (;;) {
            const std::wstring_view stream(row->StreamName, row->StreamNameLength / sizeof(wchar_t));
            if (stream != L"::$DATA" && !(disk && stream == L":Zone.Identifier:$DATA"))
                fail("Cannot safely replace a file with extended attributes");
            if (!row->NextEntryOffset) break;
            row = reinterpret_cast<const FILE_STREAM_INFO*>(reinterpret_cast<const unsigned char*>(row) + row->NextEntryOffset);
        }
    } else if (GetLastError() != ERROR_HANDLE_EOF) win::check(false, "Inspect project streams");  // EOF: no streams
    return {{"type", dir ? "directory" : "file"}, {"size", dir ? json(nullptr) : json((static_cast<std::uint64_t>(st.nFileSizeHigh) << 32) | st.nFileSizeLow)},
            {"id", {st.dwVolumeSerialNumber, (static_cast<std::uint64_t>(st.nFileIndexHigh) << 32) | st.nFileIndexLow, ticks(st.ftCreationTime)}},
            {"mode", st.dwFileAttributes & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)},
            {"group", win::utf8(win::account())}, {"mtime", ticks(st.ftLastWriteTime)}, {"ctime", basic.ChangeTime.QuadPart}};
}
win::Handle open(HANDLE dir, const std::string& relative, ACCESS_MASK access = GENERIC_READ | READ_CONTROL, bool missing = false) {
    auto file = win::beneath(dir, relative, access);
    if (!file && !(missing && (GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND))) {
        if (GetLastError() == ERROR_CANT_ACCESS_FILE || GetLastError() == ERROR_REPARSE_TAG_INVALID)
            fail("Links and nested mounts are not supported");
        win::check(false, "Cannot open project entry safely");
    }
    return file;
}
bool plain(const std::string& bytes, bool filename) {
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        const auto c = static_cast<unsigned char>(bytes[i]);
        if (c == 127 || (c < 32 && (filename || (c != '\n' && c != '\r' && c != '\t')))) return false;
        if (c == 0xe2 && i + 2 < bytes.size()) {
            const auto b = static_cast<unsigned char>(bytes[i + 1]), d = static_cast<unsigned char>(bytes[i + 2]);
            if ((b == 0x80 && d >= 0xaa && d <= 0xae) || (b == 0x81 && d >= 0xa6 && d <= 0xa9)) return false;
        }
    }
    try { (void)json(bytes).dump(); } catch (const json::type_error&) { return false; }
    return true;
}
void relative(const std::string& name) {
    if (name.empty() || name.size() >= 32768 || name.front() == '/' || !plain(name, true) || name.find('\\') != std::string::npos)
        fail("Expected a relative UTF-8 project path without control characters");
    std::size_t begin = 0;
    for (;;) {
        const auto end = name.find('/', begin);
        if (!win::component(win::wide(name.substr(begin, end == std::string::npos ? end : end - begin)))) fail("Invalid project path component");
        if (end == std::string::npos) break;
        begin = end + 1;
    }
}
std::string hex(const unsigned char* data, std::size_t size) {
    static constexpr char digits[] = "0123456789abcdef"; std::string out(size * 2, '0');
    for (std::size_t i = 0; i < size; ++i) { out[i * 2] = digits[data[i] >> 4]; out[i * 2 + 1] = digits[data[i] & 15]; }
    return out;
}
std::string transfer(HANDLE input, std::uint64_t remaining, HANDLE output = INVALID_HANDLE_VALUE) {
    win::position(input, 0);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> hash(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!hash || EVP_DigestInit_ex(hash.get(), EVP_sha256(), nullptr) != 1) fail("Cannot initialize file hash");
    std::array<char, 65536> buffer; DWORD n;
    for (;;) {
        win::check(ReadFile(input, buffer.data(), static_cast<DWORD>(buffer.size()), &n, nullptr), "Cannot read project data");
        if (!n) break;
        current(n <= remaining); remaining -= n;
        if (EVP_DigestUpdate(hash.get(), buffer.data(), n) != 1) fail("Cannot hash project file");
        if (output != INVALID_HANDLE_VALUE) win::write(output, buffer.data(), n);
    }
    current(remaining == 0); std::array<unsigned char, 32> digest;
    if (EVP_DigestFinal_ex(hash.get(), digest.data(), nullptr) != 1) fail("Cannot finish file hash");
    return hex(digest.data(), digest.size());
}
struct Scanner {
    const json* policy; path destination; Limits limits;
    json entries = json::object(); std::uint64_t total = 0;
    void walk(HANDLE dir, const json& parent, const std::string& prefix, HANDLE copy, int depth) {
        if (depth > 128) fail("Project directory nesting exceeds 128 levels");
        win::children(dir, [&](const std::wstring& name) {
            limits.entry(entries.size());
            const auto rel = prefix + win::utf8(name); relative(rel);
            const bool include = copy != INVALID_HANDLE_VALUE && (!policy || !agent::protected_path(rel, *policy));
            auto source = open(dir, win::utf8(name)); auto info = metadata(source);
            win::Handle destination;
            if (directory(info)) {
                current(info.at("id")[0] == parent.at("id")[0]);
                if (include) {
                    destination = win::child(copy, name, GENERIC_READ | GENERIC_WRITE | READ_CONTROL, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_ATTRIBUTE_DIRECTORY);
                    win::check(destination.valid(), "Create workspace directory");
                }
                entries[rel] = info;
                walk(source, info, rel + '/', destination.value, depth + 1);
            } else {
                const auto bytes = info.at("size").get<std::uint64_t>();
                limits.file(total, bytes);
                if (include) {
                    ULARGE_INTEGER available{};
                    win::check(GetDiskFreeSpaceExW(this->destination.c_str(), &available, nullptr, nullptr), "Cannot determine available storage");
                    if (bytes > available.QuadPart) fail("Insufficient space for an independent project copy");
                    destination = win::child(copy, name, GENERIC_READ | GENERIC_WRITE | READ_CONTROL, FILE_CREATE, FILE_NON_DIRECTORY_FILE);
                    win::check(destination.valid(), "Create workspace file");
                }
                // Not flushed: a copy damaged by a power loss no longer matches its digest and is never applied.
                const auto digest = transfer(source, bytes, destination.value);
                current(metadata(source) == info); info["sha256"] = digest; entries[rel] = std::move(info);
            }
        });
        current(metadata(dir) == parent);
    }
};
const json* lookup(const json& entries, const std::string& key) { const auto i = entries.find(key); return i == entries.end() ? nullptr : &*i; }
std::string parent_name(const std::string& name) { const auto i = name.rfind('/'); return i == std::string::npos ? "" : name.substr(0, i); }
std::string leaf_name(const std::string& name) { return name.substr(name.rfind('/') == std::string::npos ? 0 : name.rfind('/') + 1); }
std::vector<std::string> plan(const json& baseline, const json& proposed, const std::vector<std::string>& selected) {
    const auto& before = baseline.at("entries"); const auto& after = proposed.at("entries"); std::set<std::string> names;
    for (const auto& name : selected) { relative(name); if (!names.insert(name).second) fail("Duplicate selection"); }
    std::vector<std::string> result(selected.size()); auto removal = result.begin(), update = result.end();
    for (const auto& change : changes(baseline, proposed)) {
        const auto name = change.at("path").get<std::string>(); if (!names.contains(name)) continue;
        const auto parent = parent_name(name);
        if (!parent.empty() && after.contains(name) && !names.contains(parent) && (!before.contains(parent) || !directory(before.at(parent)))) fail("Select the new parent directory first");
        if (after.contains(name)) *--update = name; else *removal++ = name;
    }
    if (result.empty() || removal != update) fail("Select only reviewed changes");
    for (const auto& [name, entry] : before.items()) if (names.contains(parent_name(name)) && !names.contains(name)) fail("Select all removals under the directory");
    std::reverse(result.begin(), removal); std::reverse(update, result.end()); return result;
}
std::string view(const path& root, const std::string& name) {
    auto dir = win::root(root, GENERIC_READ | READ_CONTROL);
    const auto p = parent_name(name);
    if (!p.empty()) { auto parent = open(dir, p, GENERIC_READ | READ_CONTROL, true); if (!parent || !directory(metadata(parent))) return {}; dir = std::move(parent); }
    auto file = open(dir, leaf_name(name), GENERIC_READ | READ_CONTROL, true); if (!file) return {};
    const auto info = metadata(file); if (directory(info)) return "[directory]";
    const auto size = info.at("size").get<std::uint64_t>();
    if (size > preview_bytes) return "[large file: " + std::to_string(size) + " bytes]";
    std::string bytes(static_cast<std::size_t>(size), '\0'); DWORD n = 0;
    win::position(file, 0); win::check(ReadFile(file, bytes.data(), static_cast<DWORD>(size), &n, nullptr), "Read preview");
    current(n == size && metadata(file) == info);
    return plain(bytes, false) ? bytes : "[binary file: " + std::to_string(size) + " bytes]";
}
std::wstring full(HANDLE file) {
    std::vector<wchar_t> name(32768); const auto n = GetFinalPathNameByHandleW(file, name.data(), static_cast<DWORD>(name.size()), FILE_NAME_NORMALIZED);
    win::check(n && n < name.size(), "Resolve pinned project directory"); return std::wstring(name.data(), n);
}
std::string scratch() { unsigned char bytes[16]; platform::random_bytes(bytes, sizeof bytes); return ".agentproof-" + hex(bytes, sizeof bytes); }
void check_old(HANDLE file, const json& expected, bool moved, bool disk = false) {
    const auto now = metadata(file, disk);
    current(now.at("id") == expected.at("id") && now.at("mode") == expected.at("mode") && directory(now) == directory(expected));
    if (directory(now)) { win::children(file, [](const auto&) { fail("Directory is no longer empty"); }); return; }
    current(now.at("size") == expected.at("size") && now.at("mtime") == expected.at("mtime"));
    if (!moved) current(now.at("ctime") == expected.at("ctime"));
    current(transfer(file, now.at("size")) == expected.at("sha256").get_ref<const std::string&>());
    const auto after = metadata(file, disk); current(after == now);
}
}
json version(const path& root, const std::string& name, const json* cached, const path& stage) {
    relative(name);
    auto dir = win::root(root, GENERIC_READ | READ_CONTROL, true, false);
    auto file = open(dir, name);
    auto info = metadata(file, true);
    if (directory(info)) return info;
    if (stage.empty() && cached && cached->contains("sha256")) {
        info["sha256"] = cached->at("sha256");
        if (info == *cached) return info;
        info.erase("sha256");
    }
    win::Handle out;
    if (!stage.empty()) {
        auto target = win::root(stage, GENERIC_READ | GENERIC_WRITE | READ_CONTROL);
        out = win::beneath(target, name, GENERIC_READ | GENERIC_WRITE | READ_CONTROL, FILE_CREATE, FILE_NON_DIRECTORY_FILE);
        win::check(out.valid(), "Create staged file");
    }
    auto hash = transfer(file, info.at("size"), out.value);
    current(metadata(file, true) == info);
    info["sha256"] = std::move(hash);
    return info;
}

json snapshot(const path& root, const path& destination, const json* policy) {
    auto source = win::root(root, GENERIC_READ | READ_CONTROL); auto info = metadata(source); win::Handle copy;
    if (!destination.empty()) {
        copy = win::root(destination, GENERIC_READ | GENERIC_WRITE | READ_CONTROL);
        win::children(copy, [](const auto&) { fail("Workspace destination is not empty"); });
        const auto rel = destination.lexically_normal().lexically_relative(root.lexically_normal());
        // An empty relative path here means the paths share no root (another drive), which is outside the project.
        const bool outside = rel.empty() || *rel.begin() == "..";
        if (!outside || metadata(copy).at("id") == info.at("id")) fail("Workspace must be outside the project");
    }
    Scanner scanner{policy, destination, policy ? Limits(*policy) : Limits{}}; scanner.walk(source, info, "", copy.value, 0);
    current(metadata(win::root(root, GENERIC_READ | READ_CONTROL)) == info);
    return {{"root", info}, {"entries", std::move(scanner.entries)}};
}
json preview(const path& original, const path& proposed, const std::string& name) {
    relative(name); return {{"before", view(original, name)}, {"after", view(proposed, name)}};
}
static json commit_one(HANDLE target, HANDLE sealed, const std::string& rel, const json* old, const json* next,
                       bool disk = false, bool from_agent = false);

void publish(const path& root, const std::string& name, const json* before, const path& stage, const json* after,
             bool from_agent) {
    relative(name);
    auto dir = win::root(root, GENERIC_READ | GENERIC_WRITE | READ_CONTROL, true, false);
    auto parent = open(dir, parent_name(name), GENERIC_READ | GENERIC_WRITE | READ_CONTROL);
    auto sealed = win::root(stage, GENERIC_READ | READ_CONTROL);
    commit_one(parent, sealed, name, before, after, true, from_agent);
}

void apply(const path& root, const path& staged, const json& baseline, const json& proposed,
           const std::vector<std::string>& selected, const std::function<void(const std::string&, bool)>& progress) {
    const auto order = plan(baseline, proposed, selected);
    for (const auto& rel : order) {
        const auto old = lookup(baseline.at("entries"), rel), next = lookup(proposed.at("entries"), rel);
        if (old && next && directory(*old) != directory(*next))
            fail("Windows cannot atomically change an entry between a file and a directory. Change its type outside AgentProof");
    }
    unchanged(baseline, snapshot(root, {}), order);
    current(snapshot(staged, {}) == proposed);
    auto project = win::root(root, GENERIC_READ | GENERIC_WRITE | READ_CONTROL);
    auto sealed = win::root(staged, GENERIC_READ | READ_CONTROL);
    const auto& before = baseline.at("entries"); const auto& after = proposed.at("entries"); json directories = json::object();
    for (const auto& rel : order) {
        progress(rel, false); const auto parent = parent_name(rel);
        auto target = parent.empty() ? win::duplicate(project) : open(project, parent, GENERIC_READ | GENERIC_WRITE | READ_CONTROL);
        current(metadata(target).at("id") == (parent.empty() ? baseline.at("root") : directories.contains(parent) ? directories.at(parent) : before.at(parent)).at("id"));
        const auto next = lookup(after, rel);
        auto created = commit_one(target, sealed, rel, lookup(before, rel), next);
        if (next && directory(*next)) directories[rel] = std::move(created);
        progress(rel, true);
    }
}

static json commit_one(HANDLE target, HANDLE sealed, const std::string& rel, const json* old, const json* next,
                       bool disk, bool from_agent) {
        const auto leaf = leaf_name(rel), temp = scratch(), backup = scratch();
        win::Handle prepared, previous; json created; bool published = false, displaced = false;
        try {
            if (next) {
                const bool dir = directory(*next);
                prepared = win::child(target, win::wide(temp), GENERIC_READ | GENERIC_WRITE | DELETE | READ_CONTROL,
                                      FILE_CREATE, dir ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE,
                                      dir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL);
                win::check(prepared.valid(), "Create private application file");
                if (!dir) {
                    auto input = open(sealed, rel); const auto input_info = metadata(input);
                    current(input_info.at("id") == next->at("id")); current(transfer(input, next->at("size"), prepared) == next->at("sha256").get_ref<const std::string&>());
                    const auto input_after = metadata(input); current(input_after == input_info);
                    win::check(FlushFileBuffers(prepared), "Persist reviewed file");
                    if (old && !directory(*old)) {
                        FILE_BASIC_INFO attributes{}; attributes.FileAttributes = old->at("mode").get<DWORD>() | FILE_ATTRIBUTE_NORMAL;
                        win::check(SetFileInformationByHandle(prepared, FileBasicInfo, &attributes, sizeof attributes), "Preserve file attributes");
                    }
                }
                // Attach the Internet zone to the private temporary file, before Explorer can see the final name.
                if (!dir && from_agent) {
                    const auto stream = full(prepared) + L":Zone.Identifier";
                    win::Handle zone(CreateFileW(stream.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE |
                        FILE_SHARE_DELETE, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
                    win::check(zone.valid(), "Mark session file as untrusted");
                    constexpr char mark[] = "[ZoneTransfer]\r\nZoneId=3\r\n";
                    win::write(zone, mark, sizeof(mark) - 1);
                }
                created = metadata(prepared, disk);
            }
            if (old) { previous = open(target, leaf, GENERIC_READ | DELETE | READ_CONTROL); check_old(previous, *old, false, disk); }
            if (old && next && !directory(*old) && !directory(*next)) {
                // ReplaceFile opens the replaced and replacement files itself, so close our handles (which request
                // DELETE access) first, or its opens fail with a sharing violation.
                previous.reset(); prepared.reset();
                const auto base = full(target) + L"\\";
                win::check(ReplaceFileW((base + win::wide(leaf)).c_str(), (base + win::wide(temp)).c_str(),
                                       (base + win::wide(backup)).c_str(), 0, nullptr, nullptr), "Cannot safely publish reviewed change");
                displaced = true; published = true;
            } else {
                if (old) { win::rename(previous, target, win::wide(backup), false); displaced = true; }
                if (next) { win::rename(prepared, target, win::wide(leaf), false); published = true; }
            }
            if (old) { auto saved = open(target, backup, GENERIC_READ | DELETE | READ_CONTROL); check_old(saved, *old, true, disk); win::remove(saved); }
            if (next && directory(*next)) created = metadata(prepared);
        } catch (...) {
            // Keep the old entry until its identity and bytes pass the post-publication check.
            if (displaced) {
                auto saved = open(target, backup, GENERIC_READ | DELETE | READ_CONTROL, true);
                if (saved) {
                    if (published) { auto now = open(target, leaf, GENERIC_READ | DELETE | READ_CONTROL); current(metadata(now, disk).at("id") == created.at("id")); win::remove(now); now.reset(); }
                    win::rename(saved, target, win::wide(leaf), false);
                }
            }
            if (prepared && !published) win::remove(prepared);
            throw;
        }
        return created;
}
}
