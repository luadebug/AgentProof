#pragma once

#include <fontconfig/fontconfig.h>
#include <AUI/ASS/Property/Font.h>
#include <AUI/Platform/ACursor.h>
#include <AUI/Platform/AWindow.h>
#include <AUI/Util/UIBuildingHelpers.h>
#include <AUI/View/AButton.h>
#include <AUI/View/ADrawableView.h>
#include <AUI/View/AScrollArea.h>
#include <AUI/View/AText.h>
#include <AUI/View/ATextField.h>

namespace desktop::ui {
using namespace ass;
using Box = _<AViewContainer>;
using Views = AVector<_<AView>>;

inline constexpr auto blue = 0x0b68fc_rgb;
inline constexpr auto ink = 0x232627_rgb;
inline constexpr auto muted = 0x60676a_rgb;
inline constexpr auto line = 0xdcdee0_rgb;
inline constexpr auto canvas = 0xeff0f1_rgb;
inline constexpr auto white = 0xfcfcfc_rgb;
inline constexpr auto green = 0x187540_rgb;
inline constexpr auto greenTint = 0xeaf5ee_rgb;
inline constexpr auto blueTint = 0xe1ebfe_rgb;
inline constexpr auto red = 0xb02b37_rgb;
inline constexpr auto redTint = 0xfbe9eb_rgb;
inline constexpr auto amber = 0x995000_rgb;
inline constexpr auto amberTint = 0xfdefe0_rgb;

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

inline Box card(Views views, AColor color = white) {
    auto box = container<AVerticalLayout>(std::move(views));
    box->setCustomStyle({Expanding{1, 0}, BorderTop{1_dp, line}, BackgroundSolid{color},
                         Padding{10_dp, color == white ? 0_dp : 12_dp}, LayoutSpacing{9_dp}});
    return box;
}

inline const Font& font(bool bold = false) {
    auto load = [](const char* query) {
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
    };
    static const Font regular = load("sans:lang=ru:weight=regular");
    static const Font heavy = load("sans:lang=ru:weight=bold");
    return bold ? heavy : regular;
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

inline _<AText> text(const std::string& value, AColor color = ink, AMetric size = 13_dp) {
    auto view = AText::fromString(AString(value), {WordBreak::BREAK_WORD});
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
inline _<AText> detail(const std::string& value, AColor color = ink, bool bold = false) {
    auto view = AText::fromString(AString(value), {WordBreak::BREAK_WORD});
    view->setCustomStyle({Expanding{1, 0}, font(bold), TextColor{color}, FontSize{13_dp}, ATextAlign::LEFT, Padding{0}, Margin{0}});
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
                            BorderRadius{3_dp}, Border{1_dp, 0xbdc3c7_rgb},
                            PropertyListConditional{t<ATextField>::focus(), Border{1_dp, blue}}});
    return field;
}

enum class Tone { normal, primary, danger, tab, active, link };
inline _<AButton> button(const std::string& value, std::function<void()> action,
                          Tone tone = Tone::normal) {
    const auto bg = tone == Tone::primary ? blue : tone == Tone::active ? blueTint : white;
    const auto fg = tone == Tone::primary ? white : tone == Tone::danger ? red :
                    tone == Tone::link || tone == Tone::active ? blue : ink;
    const auto edge = tone == Tone::normal || tone == Tone::danger ? 0xbdc3c7_rgb : bg;
    auto view = _new<AButton>(AString(value));
    view->setCustomStyle({font(tone == Tone::active), FontSize{13_dp}, BackgroundImage{nullptr},
                           BackgroundSolid{bg}, TextColor{fg}, BorderRadius{3_dp},
                           Padding{tone == Tone::link ? 3_dp : 8_dp, tone == Tone::link ? 3_dp : 12_dp},
                           Margin{0}, Border{1_dp, edge}, BoxShadow{nullptr}, ATextAlign::CENTER, ACursor::POINTER,
                           PropertyListConditional{t<AButton>::hover(), BackgroundSolid{
                               tone == Tone::primary ? 0x0957d6_rgb : tone == Tone::danger ? redTint : blueTint}},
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
} // namespace desktop::ui
