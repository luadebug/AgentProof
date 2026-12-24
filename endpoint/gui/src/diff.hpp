#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

// The line-by-line difference of two texts, as `git diff` shows it.
namespace desktop::diff {
enum class Mark { same, removed, added, skipped };

struct Line {
    Mark mark;
    std::size_t before = 0; // line numbers from 1; 0 where the line does not exist
    std::size_t after = 0;
    std::string text;       // safe to draw: nothing in it is invisible
    std::size_t count = 0;  // unchanged lines left out here, for Mark::skipped
    bool endless = false;   // a changed last line without a line break
};

struct Diff {
    std::vector<Line> lines;
    std::size_t removed = 0;
    std::size_t added = 0;
};

inline constexpr std::size_t context = 3;
// More edits than this are shown as one replaced block: correct, only less compact.
inline constexpr int maxEdits = 1500;

// Characters that take no space, reorder the text or control a terminal.
inline bool invisible(std::uint32_t c) {
    return c < 0x20 || (c >= 0x7f && c <= 0x9f) || c == 0xad || c == 0x34f || c == 0x61c || c == 0x115f || c == 0x1160 ||
           c == 0x180e || (c >= 0x200b && c <= 0x200f) || (c >= 0x2028 && c <= 0x202e) || (c >= 0x2060 && c <= 0x206f) ||
           c == 0x3164 || c == 0xfeff || c == 0xffa0 || (c >= 0xfff9 && c <= 0xfffb) || (c >= 0xe0000 && c <= 0xe0fff);
}

// Tabs become spaces, and invisible characters their codes: a reviewer must see everything a line holds.
inline std::string reveal(std::string_view line) {
    std::string out;
    out.reserve(line.size());
    std::size_t column = 0;
    for (std::size_t i = 0; i < line.size();) {
        const auto lead = static_cast<unsigned char>(line[i]);
        std::size_t size = lead < 0x80 ? 1 : lead >= 0xf0 ? 4 : lead >= 0xe0 ? 3 : 2;
        size = std::min(size, line.size() - i);
        std::uint32_t code = size == 1 ? lead : lead & (0xffu >> (size + 1));
        for (std::size_t k = 1; k < size; ++k) code = code << 6 | (static_cast<unsigned char>(line[i + k]) & 0x3f);
        if (lead == '\t') {
            const auto width = 4 - column % 4;
            out.append(width, ' ');
            column += width;
        } else if (invisible(code)) {
            char shown[16];
            column += std::snprintf(shown, sizeof(shown), "<U+%04X>", static_cast<unsigned>(code));
            out += shown;
        } else {
            out.append(line, i, size);
            ++column;
        }
        i += size;
    }
    return out;
}

inline std::vector<std::string_view> split(std::string_view text) {
    std::vector<std::string_view> lines;
    while (!text.empty()) {
        const auto end = text.find('\n');
        const auto size = end == std::string_view::npos ? text.size() : end + 1;
        lines.push_back(text.substr(0, size));
        text.remove_prefix(size);
    }
    return lines;
}

// Marks the lines both texts share, by Myers' O(ND) algorithm. Lines are compared by their ids.
inline void align(const std::vector<int>& a, const std::vector<int>& b, std::size_t skip,
                  std::vector<std::pair<std::size_t, std::size_t>>& shared) {
    const int n = static_cast<int>(a.size()), m = static_cast<int>(b.size());
    if (!n || !m) return;
    const int limit = std::min(n + m, maxEdits), origin = limit + 1;
    std::vector<int> reach(2 * origin + 1);
    std::vector<std::vector<int>> trace;
    for (int d = 0; d <= limit; ++d) {
        trace.emplace_back(reach.begin() + origin - d, reach.begin() + origin + d + 1);
        for (int k = -d; k <= d; k += 2) {
            const bool down = k == -d || (k != d && reach[origin + k - 1] < reach[origin + k + 1]);
            int x = down ? reach[origin + k + 1] : reach[origin + k - 1] + 1;
            while (x < n && x - k < m && a[x] == b[x - k]) ++x;
            reach[origin + k] = x;
            if (x < n || x - k < m) continue;
            // The end is reached: walk the edits back and keep the runs of shared lines.
            int y = x - k;
            for (int e = d; e > 0; --e) {
                const auto& past = trace[e];
                auto at = [&](int diagonal) { return past[diagonal + e]; };
                const int from = x - y;
                const int previous = from == -e || (from != e && at(from - 1) < at(from + 1)) ? from + 1 : from - 1;
                const int px = at(previous), py = px - previous;
                while (x > px && y > py && x > 0 && y > 0 && a[x - 1] == b[y - 1]) shared.emplace_back(skip + --x, skip + --y);
                x = px;
                y = py;
            }
            while (x > 0 && y > 0) shared.emplace_back(skip + --x, skip + --y);
            std::reverse(shared.begin(), shared.end());
            return;
        }
    }
}

inline Diff compare(std::string_view before, std::string_view after) {
    Diff result;
    if (before == after) return result;
    const auto a = split(before), b = split(after);
    std::size_t head = 0, tail = 0;
    while (head < a.size() && head < b.size() && a[head] == b[head]) ++head;
    while (tail < a.size() - head && tail < b.size() - head && a[a.size() - 1 - tail] == b[b.size() - 1 - tail]) ++tail;

    std::unordered_map<std::string_view, int> ids;
    auto number = [&](const std::vector<std::string_view>& lines) {
        std::vector<int> out;
        for (auto i = head; i < lines.size() - tail; ++i) out.push_back(ids.try_emplace(lines[i], ids.size()).first->second);
        return out;
    };
    std::vector<std::pair<std::size_t, std::size_t>> shared;
    const auto left = number(a), right = number(b);
    align(left, right, head, shared);

    // Line endings are drawn only when the texts mix them; otherwise such a change would look like no change.
    bool unix = false, dos = false;
    for (const auto* lines : {&a, &b}) for (const auto line : *lines) {
        if (!line.ends_with('\n')) continue;
        (line.ends_with("\r\n") ? dos : unix) = true;
    }
    auto shown = [&](std::string_view line) {
        if (line.ends_with('\n')) line.remove_suffix(1);
        if (!(unix && dos) && line.ends_with('\r')) line.remove_suffix(1);
        return reveal(line);
    };
    // Each gap between shared lines is a change: first what goes, then what comes.
    std::vector<Line> all;
    std::size_t i = 0, j = 0;
    auto same = [&] {
        all.push_back({Mark::same, i + 1, j + 1, {}});
        ++i, ++j;
    };
    auto change = [&](std::size_t endA, std::size_t endB) {
        for (; i < endA; ++i, ++result.removed)
            all.push_back({Mark::removed, i + 1, 0, shown(a[i]), 0, !a[i].ends_with('\n')});
        for (; j < endB; ++j, ++result.added)
            all.push_back({Mark::added, 0, j + 1, shown(b[j]), 0, !b[j].ends_with('\n')});
    };
    while (i < head) same();
    for (const auto& [x, y] : shared) {
        change(x, y);
        same();
    }
    change(a.size() - tail, b.size() - tail);
    while (i < a.size()) same();

    // Keep a few unchanged lines around every change and count the others.
    std::vector<char> keep(all.size(), 0);
    for (std::size_t at = 0; at < all.size(); ++at) {
        if (all[at].mark == Mark::same) continue;
        const auto last = std::min(all.size(), at + context + 1);
        std::fill(keep.begin() + (at < context ? 0 : at - context), keep.begin() + last, 1);
    }
    for (std::size_t at = 0; at < all.size(); ++at) {
        if (keep[at]) {
            if (all[at].mark == Mark::same) all[at].text = shown(a[all[at].before - 1]);
            result.lines.push_back(std::move(all[at]));
        } else if (at && !keep[at - 1]) {
            ++result.lines.back().count;
        } else {
            result.lines.push_back({Mark::skipped, 0, 0, {}, 1});
        }
    }
    return result;
}

// Very long lines continue in rows without numbers, so that every row stays cheap to lay out.
inline void wrap(std::vector<Line>& lines, std::size_t width = 512) {
    std::vector<Line> out;
    out.reserve(lines.size());
    for (auto& line : lines) {
        std::size_t from = 0;
        do {
            auto to = std::min(line.text.size(), from + width);
            while (to < line.text.size() && (line.text[to] & 0xc0) == 0x80) ++to;
            const bool last = to == line.text.size();
            out.push_back({line.mark, from ? 0 : line.before, from ? 0 : line.after, line.text.substr(from, to - from),
                           line.count, last && line.endless});
            from = to;
        } while (from < line.text.size());
    }
    lines = std::move(out);
}

// The first row of every page.
inline std::vector<std::size_t> pages(const std::vector<Line>& lines, std::size_t rows = 100, std::size_t bytes = 8192) {
    std::vector<std::size_t> starts{0};
    std::size_t size = 0;
    for (std::size_t i = 0; i < lines.size(); ++i) {
        if (i > starts.back() && (i - starts.back() == rows || size + lines[i].text.size() > bytes)) {
            starts.push_back(i);
            size = 0;
        }
        size += lines[i].text.size();
    }
    return starts;
}
} // namespace desktop::diff
