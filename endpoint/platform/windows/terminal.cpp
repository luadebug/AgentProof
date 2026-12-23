#include "terminal.hpp"
#include <array>
#include <atomic>
#include <string_view>

namespace win {
namespace {
std::atomic<ULONGLONG> touched{0};
HANDLE input() { return GetStdHandle(STD_INPUT_HANDLE); }
HANDLE output() { return GetStdHandle(STD_OUTPUT_HANDLE); }
COORD window(COORD unknown) {
    CONSOLE_SCREEN_BUFFER_INFO info{};
    if (!GetConsoleScreenBufferInfo(output(), &info)) return unknown;
    return {static_cast<SHORT>(info.srWindow.Right - info.srWindow.Left + 1),
            static_cast<SHORT>(info.srWindow.Bottom - info.srWindow.Top + 1)};
}
void show(std::wstring_view text) {
    while (!text.empty()) {
        DWORD n = 0;
        if (!WriteConsoleW(output(), text.data(), static_cast<DWORD>(std::min<std::size_t>(text.size(), 8192)), &n, nullptr) || !n)
            return;
        text.remove_prefix(n);
    }
}
// Joins UTF-8 characters split between reads.
class Decoder {
    std::string tail;
public:
    std::wstring operator()(std::string_view bytes) {
        tail += bytes;
        std::size_t end = tail.size(), start = end;
        for (int back = 0; back < 3 && start && (static_cast<unsigned char>(tail[start - 1]) & 0xc0) == 0x80; ++back) --start;
        if (start) {
            const auto lead = static_cast<unsigned char>(tail[start - 1]);
            const std::size_t length = lead >= 0xf0 ? 4 : lead >= 0xe0 ? 3 : lead >= 0xc0 ? 2 : 1;
            if (end - start + 1 < length) end = start - 1;
        }
        std::wstring out(end, 0);
        out.resize(end ? MultiByteToWideChar(CP_UTF8, 0, tail.data(), static_cast<int>(end), out.data(), static_cast<int>(end)) : 0);
        tail.erase(0, end);
        return out;
    }
};
// Passes the operating system commands (OSC) that draw: colors, links and prompt marks. The others reach
// outside the terminal: the window title, the clipboard, notifications.
class Filter {
    bool escape = false, command = false;
    std::wstring held;
    static bool draws(std::wstring_view text) {
        unsigned code = 0; std::size_t digits = 0;
        while (digits < text.size() && digits < 4 && text[digits] >= L'0' && text[digits] <= L'9') code = code * 10 + (text[digits++] - L'0');
        if (!digits) return false;
        switch (code) {
            case 4: case 8: case 10: case 11: case 12: case 104: case 110: case 111: case 112: case 133: return true;
            default: return false;
        }
    }
public:
    std::wstring operator()(std::wstring_view text) {
        constexpr std::size_t longest = 1 << 16;
        std::wstring out;
        for (const wchar_t c : text) {
            if (command) {
                const bool finished = c == L'\a' || c == 0x9c || (escape && c == L'\\');
                if (finished) {
                    if (held.size() < longest && draws(held)) (out += L"\x1b]").append(held) += L"\x1b\\";
                } else if (!escape && c != L'\x18' && c != L'\x1a') {
                    if (c == L'\x1b') escape = true;
                    else if (held.size() < longest) held += c;
                    continue;
                }
                // Finished, cancelled, or cut short by the escape sequence this character continues.
                command = false; held.clear();
                if (finished || !escape) { escape = false; continue; }
            }
            if (c == 0x9d || (escape && c == L']')) { command = true; escape = false; continue; }
            if (escape) out += L'\x1b';
            escape = c == L'\x1b';
            if (!escape) out += c;
        }
        return out;
    }
};
}
bool Terminal::available() {
    DWORD mode;
    return GetConsoleMode(input(), &mode) && GetConsoleMode(output(), &mode);
}
std::optional<double> Terminal::idle() {
    const auto last = touched.load();
    if (!last) return std::nullopt;
    return static_cast<double>(GetTickCount64() - last) / 1000;
}
Terminal::Terminal() : stop(CreateEventW(nullptr, TRUE, FALSE, nullptr)), size(window({80, 25})) {
    check(stop.valid(), "Create terminal");
    HANDLE read, write;
    check(CreatePipe(&read, &write, nullptr, 0), "Create terminal"); Handle typed(read); keys.reset(write);
    check(CreatePipe(&read, &write, nullptr, 0), "Create terminal"); screen.reset(read); Handle drawn(write);
    DWORD mode;
    check(GetConsoleMode(input(), &mode) &&
        SetConsoleMode(input(), (mode & ~(ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT)) | ENABLE_VIRTUAL_TERMINAL_INPUT) &&
        SetConsoleMode(output(), ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING |
                                 DISABLE_NEWLINE_AUTO_RETURN), "Set terminal mode");
    const auto status = CreatePseudoConsole(size, typed, drawn, 0, &pseudo);
    if (FAILED(status)) throw std::system_error(status, std::system_category(), "Create terminal");
    touched = GetTickCount64();
    drawing = std::thread(&Terminal::draw, this);
    typing = std::thread(&Terminal::type, this);
}
Terminal::~Terminal() {
    SetEvent(stop);
    ClosePseudoConsole(pseudo);
    drawing.join(); typing.join();
    // Undo what an agent ended by force leaves on: raw key reports, a hidden cursor, colors.
    show(L"\x1b[?9001l\x1b[?25h\x1b[m");
}
void Terminal::type() {
    const HANDLE wait[]{stop, input()};
    std::array<INPUT_RECORD, 128> records;
    std::wstring text; std::string bytes;
    while (true) {
        // The console reports a new buffer size, not a new window size.
        const auto ready = WaitForMultipleObjects(2, wait, FALSE, 200);
        if (ready == WAIT_OBJECT_0 || ready == WAIT_FAILED) return;
        const auto now = window(size);
        if ((now.X != size.X || now.Y != size.Y) && SUCCEEDED(ResizePseudoConsole(pseudo, now))) size = now;
        if (ready == WAIT_TIMEOUT) continue;
        DWORD count = 0;
        if (!ReadConsoleInputW(input(), records.data(), static_cast<DWORD>(records.size()), &count)) return;
        for (DWORD i = 0; i < count; ++i) {
            if (records[i].EventType != KEY_EVENT) continue;
            const auto& key = records[i].Event.KeyEvent;
            // A character composed with Alt and the number pad arrives when Alt is released.
            if (key.uChar.UnicodeChar && (key.bKeyDown || key.wVirtualKeyCode == VK_MENU))
                text.append(key.bKeyDown ? key.wRepeatCount : 1, key.uChar.UnicodeChar);
        }
        const auto length = text.size() - (!text.empty() && IS_HIGH_SURROGATE(text.back()));
        if (!length) continue;
        bytes.resize(length * 3);
        bytes.resize(WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(length), bytes.data(),
                                         static_cast<int>(bytes.size()), nullptr, nullptr));
        text.erase(0, length);
        touched = GetTickCount64();
        for (std::string_view left = bytes; !left.empty();) {
            DWORD n = 0;
            if (!WriteFile(keys, left.data(), static_cast<DWORD>(left.size()), &n, nullptr)) return;
            left.remove_prefix(n);
        }
    }
}
void Terminal::draw() {
    std::array<char, 16384> buffer; Decoder decode; Filter filter; DWORD n = 0;
    while (ReadFile(screen, buffer.data(), static_cast<DWORD>(buffer.size()), &n, nullptr)) {
        touched = GetTickCount64();
        show(filter(decode({buffer.data(), n})));
    }
}
}
