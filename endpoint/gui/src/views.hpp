#pragma once

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <knownfolders.h>
#include <shlobj.h>
#elif !defined(__APPLE__)
#include <fontconfig/fontconfig.h>
#endif
#include <AUI/ASS/Property/Font.h>
#include <AUI/IO/APath.h>
#include <AUI/Platform/ACursor.h>
#include <AUI/Platform/AWindow.h>
#include <AUI/Util/UIBuildingHelpers.h>
#include <AUI/ASS/AStylesheet.h>
#include <AUI/View/AButton.h>
#include <AUI/View/ACheckBox.h>
#include <AUI/View/ADrawableView.h>
#include <AUI/View/AScrollArea.h>
#include <AUI/View/AScrollbar.h>
#include <AUI/Common/IStringable.h>
#include <AUI/View/AText.h>
#include <AUI/View/ATextArea.h>
#include <AUI/View/ATextField.h>

namespace desktop::ui {
using namespace ass;
using Box = _<AViewContainer>;
using Views = AVector<_<AView>>;

// The console has one, dark, theme. Text colours keep at least 4.5:1 contrast on `surface` and `canvas`.
inline constexpr auto canvas = 0x14161a_rgb;   // window, sidebar, footers, code excerpts
inline constexpr auto surface = 0x1b1e24_rgb;  // pages, cards and dialogs
inline constexpr auto line = 0x2f343d_rgb;     // rules between rows
inline constexpr auto edge = 0x4a515d_rgb;     // outlines of buttons and fields
inline constexpr auto ink = 0xe3e6ea_rgb;
inline constexpr auto muted = 0x99a1ab_rgb;
inline constexpr auto accent = 0x2563eb_rgb;   // primary buttons and dialog rules
inline constexpr auto onAccent = 0xffffff_rgb; // text on accent and on badges
inline constexpr auto link = 0x7eb2ff_rgb;     // links and the selected section
inline constexpr auto blueTint = 0x1d2d4d_rgb;
inline constexpr auto green = 0x56d08f_rgb;
inline constexpr auto greenTint = 0x15301f_rgb;
inline constexpr auto red = 0xff6f7b_rgb;
inline constexpr auto redTint = 0x3d1b21_rgb;
inline constexpr auto amber = 0xf0a84a_rgb;
inline constexpr auto amberTint = 0x3a2a14_rgb;

// AUI's default stylesheet is light; these rules recolour the widgets the console does not style itself.
inline void theme() {
    static const bool applied = [] {
        AStylesheet::global().addRules({
            // Labels inside buttons take their parent's colour, as in AUI's own stylesheet.
            {t<AView>(), TextColor{ink}},
            {t<AAbstractLabel>(), TextColor{ass::inherit}},
            {t<AAbstractLabel>::disabled(), TextColor{ass::inherit}},
            {t<ATextArea>(), TextColor{ink}},
            {t<AWindow>(), BackgroundSolid{canvas}},
            {t<ACheckBox::Box>(), BackgroundSolid{canvas}, Border{1_dp, edge}},
            {t<ACheckBox::Box>::disabled(), BackgroundSolid{surface}, Border{1_dp, line}},
            {t<AScrollbarHandle>(), BackgroundSolid{edge}},
            {t<AScrollbarHandle>::hover(), BackgroundSolid{0x666e7b_rgb}},
            {t<AScrollbarButton>(), BackgroundImage{{}, muted}},
            {t<AScrollbarButton>::hover(), BackgroundSolid{line}},
            {t<AScrollbarButton>::disabled(), BackgroundImage{{}, line}},
        });
        return true;
    }();
    (void)applied;
}

template <typename Layout>
inline Box container(Views views) {
    auto box = _new<AViewContainer>();
    box->setLayout(std::make_unique<Layout>());
    for (auto& view : views) box->addView(std::move(view));
    return box;
}

inline Box row(Views views, AMetric gap = 10_dp) {
    auto box = container<AHorizontalLayout>(std::move(views));
    box->setCustomStyle({LayoutSpacing{gap}, Expanding{1, 0}});
    return box;
}

inline Box column(Views views = {}, AMetric gap = 10_dp) {
    auto box = container<AVerticalLayout>(std::move(views));
    box->setCustomStyle({LayoutSpacing{gap}, Expanding{1, 0}});
    return box;
}

inline Box card(Views views, AColor color = surface) {
    auto box = container<AVerticalLayout>(std::move(views));
    box->setCustomStyle({Expanding{1, 0}, BorderTop{1_dp, line}, BackgroundSolid{color},
                         Padding{10_dp, color == surface ? 0_dp : 12_dp}, LayoutSpacing{9_dp}});
    return box;
}

#if defined(_WIN32)
inline Font systemFont(const wchar_t* name, const char* missing) {
    PWSTR folder = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_Fonts, 0, nullptr, &folder))) {
        CoTaskMemFree(folder);
        throw std::runtime_error("Cannot locate the Windows fonts folder");
    }
    const std::wstring file = std::wstring(folder) + L"\\" + name;
    CoTaskMemFree(folder);
    const AString path(reinterpret_cast<const char16_t*>(file.c_str()));
    if (!APath(path).isRegularFileExists()) throw std::runtime_error(missing);
    return Font{AUrl::file(path)};
}
#elif defined(__APPLE__)
inline Font systemFont(const char* path, const char* missing) {
    if (!APath(path).isRegularFileExists()) throw std::runtime_error(missing);
    return Font{AUrl::file(path)};
}
#else
inline Font systemFont(const char* query) {
    auto pattern = FcNameParse(reinterpret_cast<const FcChar8*>(query));
    FcConfigSubstitute(nullptr, pattern, FcMatchPattern);
    FcDefaultSubstitute(pattern);
    FcResult result;
    auto match = FcFontMatch(nullptr, pattern, &result);
    FcPatternDestroy(pattern);
    FcChar8* file = nullptr;
    if (!match || FcPatternGetString(match, FC_FILE, 0, &file) != FcResultMatch) {
        if (match) FcPatternDestroy(match);
        throw std::runtime_error("Install a Cyrillic font such as Noto Sans");
    }
    auto url = AUrl::file(AString(reinterpret_cast<const char*>(file)));
    FcPatternDestroy(match);
    return Font{url};
}
#endif

// The interface font, with Cyrillic: Segoe UI on Windows, Arial on macOS (Font loads the first face of a file, and
// the system faces with static bold weights ship as collections), the fontconfig match for sans elsewhere.
inline const Font& font(bool bold = false) {
#if defined(_WIN32)
    static const Font regular = systemFont(L"segoeui.ttf", "Install the Segoe UI font");
    static const Font heavy = systemFont(L"segoeuib.ttf", "Install the Segoe UI font");
#elif defined(__APPLE__)
    static const Font regular = systemFont("/System/Library/Fonts/Supplemental/Arial.ttf", "Install the Arial font");
    static const Font heavy = systemFont("/System/Library/Fonts/Supplemental/Arial Bold.ttf", "Install the Arial font");
#else
    static const Font regular = systemFont("sans:lang=ru:weight=regular");
    static const Font heavy = systemFont("sans:lang=ru:weight=bold");
#endif
    return bold ? heavy : regular;
}

// A fixed-width font for lines of files: Consolas, Menlo or the fontconfig match for monospace.
inline const Font& mono() {
#if defined(_WIN32)
    static const Font face = systemFont(L"consola.ttf", "Install the Consolas font");
#elif defined(__APPLE__)
    static const Font face = systemFont("/System/Library/Fonts/Menlo.ttc", "Install the Menlo font");
#else
    static const Font face = systemFont("monospace:lang=ru:weight=regular");
#endif
    return face;
}

// Files of assets/, compiled into the executable by aui_compile_assets.
inline AUrl asset(const char* name) {
    return AUrl(AString(":") + name);
}

inline _<ADrawableView> icon(const char* name, AMetric size) {
    auto view = _new<ADrawableView>(asset(name));
    view->setCustomStyle({FixedSize{size}, Margin{0}, BackgroundImage{{}, {}, {}, Sizing::CONTAIN}});
    return view;
}

// A row leaves a fixed-size view at its top; the wrapper stretches to the row height and centres the dot on the text.
inline Box dot(AColor color) {
    auto circle = container<AStackedLayout>({});
    circle->setCustomStyle({FixedSize{8_dp}, BorderRadius{4_dp}, BackgroundSolid{color}});
    auto box = container<AStackedLayout>({circle});
    box->setCustomStyle({Expanding{0, 1}, MinSize{8_dp}});
    return box;
}

inline _<ALabel> label(const std::string& value, AMetric size = 14_dp, AColor color = ink, bool bold = false) {
    auto view = _new<ALabel>(AString(value));
    view->setCustomStyle({font(bold), TextColor{color}, FontSize{size}, Margin{0}, Padding{0}});
    return view;
}

inline _<ALabel> heading(const std::string& value, AMetric size = 15_dp, AColor color = ink) {
    return label(value, size, color, true);
}

// Wrapped text that reports its string, as labels do, so UI tests and aui-remote can find it by text.
class Prose : public AText, public IStringable {
public:
    explicit Prose(AString value, WordBreak wrap) : mValue(std::move(value)) { setString(mValue, {wrap}); }
    Prose(AString value, const AString& drawn, WordBreak wrap) : mValue(std::move(value)) { setString(drawn, {wrap}); }
    AString toString() const override { return mValue; }

private:
    AString mValue;
};

inline _<AText> text(const std::string& value, AColor color = ink, AMetric size = 13_dp) {
    _<AText> view = _new<Prose>(AString(value), WordBreak::BREAK_WORD);
    view->setCustomStyle({Expanding{1, 0}, font(), TextColor{color}, FontSize{size}, ATextAlign::LEFT, Padding{0}, Margin{0}});
    return view;
}

// A titled table. Its rows draw their own top rules, so the heading keeps clear of the first one.
inline Box section(const std::string& title) {
    auto name = heading(title);
    name->setCustomStyle({font(true), TextColor{ink}, FontSize{15_dp}, Margin{0}, Padding{0, 0, 8_dp}});
    return column({name}, 0);
}

// Text with paths and identifiers: lines break between words, and inside a word only when it is wider than a line.
inline _<AText> detail(const std::string& value, AColor color = ink, bool bold = false, AMetric size = 13_dp) {
    _<AText> view = _new<Prose>(AString(value), WordBreak::BREAK_WORD);
    view->setCustomStyle({Expanding{1, 0}, font(bold), TextColor{color}, FontSize{size}, ATextAlign::LEFT, Padding{0}, Margin{0}});
    return view;
}

// A line of a file. Every space counts, so the view gets no-break spaces and wraps only at its width.
inline _<AText> code(const std::string& value, AColor color = ink) {
    std::string drawn;
    drawn.reserve(value.size());
    for (const char c : value) c == ' ' ? drawn += "\u00A0" : drawn += c;
    _<AText> view = _new<Prose>(AString(value), AString(drawn), WordBreak::BREAK_WORD);
    view->setCustomStyle({Expanding{1, 0}, mono(), TextColor{color}, FontSize{13_dp}, ATextAlign::LEFT, Padding{0}, Margin{0}});
    return view;
}

// A small rounded status badge, as in endpoint security consoles.
inline _<ALabel> pill(const std::string& value, AColor color, AColor tint) {
    auto view = label(value, 12_dp, color, true);
    view->setCustomStyle({font(true), TextColor{color}, FontSize{12_dp}, BackgroundSolid{tint},
                          BorderRadius{3_dp}, Padding{3_dp, 7_dp}, Margin{0}});
    return view;
}

inline _<ATextField> input() {
    auto field = _new<ATextField>();
    // The minimum height keeps a field readable when a long form does not fit the window.
    field->setCustomStyle({Expanding{1, 0}, MinSize{{}, 32_dp}, font(), FontSize{15_dp}, TextColor{ink}, Padding{8_dp}, Margin{0},
                            BorderRadius{3_dp}, Border{1_dp, edge}, BackgroundSolid{canvas},
                            PropertyListConditional{t<ATextField>::focus(), Border{1_dp, link}}});
    return field;
}

enum class Tone { normal, primary, danger, tab, active, link };
inline _<AButton> button(const std::string& value, std::function<void()> action,
                          Tone tone = Tone::normal) {
    const auto bg = tone == Tone::primary ? accent : tone == Tone::active ? blueTint : surface;
    const auto fg = tone == Tone::primary ? onAccent : tone == Tone::danger ? red :
                    tone == Tone::link || tone == Tone::active ? link : ink;
    const auto outline = tone == Tone::normal || tone == Tone::danger ? edge : bg;
    auto view = _new<AButton>(AString(value));
    view->setCustomStyle({font(tone == Tone::active), FontSize{13_dp}, BackgroundImage{nullptr},
                           BackgroundSolid{bg}, TextColor{fg}, BorderRadius{3_dp},
                           Padding{tone == Tone::link ? 3_dp : 8_dp, tone == Tone::link ? 3_dp : 12_dp},
                           MinSize{tone == Tone::link ? 0_dp : 60_dp, {}},
                           Margin{0}, Border{1_dp, outline}, BoxShadow{nullptr}, ATextAlign::CENTER, ACursor::POINTER,
                           PropertyListConditional{t<AButton>::hover(), BackgroundSolid{
                               tone == Tone::primary ? 0x1d4ed8_rgb : tone == Tone::danger ? redTint : blueTint}},
                           PropertyListConditional{t<AButton>::disabled(), Opacity{0.5f}}});
    AObject::connect(view->clicked, view.get(), std::move(action));
    return view;
}

inline auto space() { return _new<ASpacerExpanding>(); }

// A dialog header under a coloured rule. AUI draws one border property per view, so the rule is its own view.
inline Box banner(const std::string& title, AColor color) {
    auto rule = container<AStackedLayout>({});
    rule->setCustomStyle({FixedSize{{}, 3_dp}, Expanding{1, 0}, BackgroundSolid{color}});
    auto head = row({dot(color), heading(title, 17_dp), space()});
    head->setCustomStyle({Expanding{1, 0}, LayoutSpacing{10_dp}, Padding{14_dp, 22_dp}, BorderBottom{1_dp, line}});
    return column({rule, head}, 0);
}

// A row stretches its children to its height; this keeps a view at its own height, at the top.
inline Box top(_<AView> view) {
    return container<AVerticalLayout>({std::move(view), space()});
}

// The same, centred on the row.
inline Box middle(_<AView> view) {
    return container<AVerticalLayout>({space(), std::move(view), space()});
}
} // namespace desktop::ui
