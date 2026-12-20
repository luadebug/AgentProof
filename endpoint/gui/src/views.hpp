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

// Palette taken from the AgentProof logo.
inline constexpr auto navy = 0x182640_rgb;
inline constexpr auto navyLight = 0x243a63_rgb;
inline constexpr auto blue = 0x0b68fc_rgb;
inline constexpr auto cyan = 0x00cefb_rgb;
inline constexpr auto ink = 0x16213a_rgb;
inline constexpr auto muted = 0x5b6780_rgb;
inline constexpr auto line = 0xdde3ee_rgb;
inline constexpr auto canvas = 0xeef2f8_rgb;
inline constexpr auto white = 0xffffff_rgb;
inline constexpr auto green = 0x13804a_rgb;
inline constexpr auto greenTint = 0xe5f5ec_rgb;
inline constexpr auto blueTint = 0xe6effe_rgb;
inline constexpr auto red = 0xbe3329_rgb;
inline constexpr auto redTint = 0xfcebea_rgb;
inline constexpr auto amber = 0xa65300_rgb;
inline constexpr auto amberTint = 0xfff2e0_rgb;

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
    box->setCustomStyle({Expanding{1, 0}, BackgroundSolid{color}, BorderRadius{10_dp},
                         Border{1_dp, color == white ? line : color}, Padding{16_dp, 18_dp}, LayoutSpacing{9_dp}});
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

inline Box dot(AColor color) {
    auto view = container<AStackedLayout>({});
    view->setCustomStyle({FixedSize{8_dp}, BorderRadius{4_dp}, BackgroundSolid{color}});
    return view;
}

inline _<ALabel> label(const std::string& value, AMetric size = 14_dp, AColor color = ink, bool bold = false) {
    auto view = _new<ALabel>(AString(value));
    view->setCustomStyle({font(bold), TextColor{color}, FontSize{size}, Margin{0}, Padding{0}});
    return view;
}

inline _<ALabel> heading(const std::string& value, AMetric size = 17_dp, AColor color = ink) {
    return label(value, size, color, true);
}

inline _<AText> text(const std::string& value, AColor color = ink, AMetric size = 14_dp) {
    auto view = AText::fromString(AString(value));
    view->setCustomStyle({Expanding{1, 0}, font(), TextColor{color}, FontSize{size}, Padding{0}, Margin{0}});
    return view;
}

// Paths and identifiers wrap after separators. WordBreak::BREAK_ALL is not used: in this AUI revision it splits
// UTF-8 text into bytes and garbles Cyrillic.
inline _<AText> detail(const std::string& value, AColor color = ink) {
    AVector<std::variant<AString, _<AView>>> parts;
    std::size_t start = 0;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '/' || value[i] == '_' || value[i] == '-' || value[i] == '.') {
            parts << AString(value.substr(start, i + 1 - start));
            start = i + 1;
        }
    }
    if (start < value.size()) parts << AString(value.substr(start));
    auto view = _new<AText>();
    view->setItems(parts);
    view->setCustomStyle({Expanding{1, 0}, font(), TextColor{color}, FontSize{14_dp}, Padding{0}, Margin{0}});
    return view;
}

// A small rounded status badge, as in endpoint security consoles.
inline _<ALabel> pill(const std::string& value, AColor color, AColor tint) {
    auto view = label(value, 12_dp, color, true);
    view->setCustomStyle({font(true), TextColor{color}, FontSize{12_dp}, BackgroundSolid{tint},
                          BorderRadius{11_dp}, Padding{4_dp, 10_dp}, Margin{0}});
    return view;
}

inline _<ATextField> input() {
    auto field = _new<ATextField>();
    // The minimum height keeps a field readable when a long form does not fit the window.
    field->setCustomStyle({Expanding{1, 0}, MinSize{{}, 32_dp}, font(), FontSize{15_dp}, TextColor{ink}, Padding{8_dp}, Margin{0},
                            BorderRadius{6_dp}, Border{1_dp, 0xc6d0df_rgb},
                            PropertyListConditional{t<ATextField>::focus(), Border{1_dp, blue}}});
    return field;
}

enum class Tone { normal, primary, danger, tab, active };
inline _<AButton> button(const std::string& value, std::function<void()> action,
                          Tone tone = Tone::normal) {
    const auto bg = tone == Tone::primary || tone == Tone::active ? blue : tone == Tone::danger ? redTint : white;
    const auto fg = tone == Tone::primary || tone == Tone::active ? white : tone == Tone::danger ? red :
                    tone == Tone::tab ? muted : ink;
    const auto edge = tone == Tone::normal || tone == Tone::tab ? 0xc6d0df_rgb : bg;
    auto view = _new<AButton>(AString(value));
    view->setCustomStyle({font(tone != Tone::normal && tone != Tone::tab), FontSize{14_dp}, BackgroundImage{nullptr},
                           BackgroundSolid{bg}, TextColor{fg}, BorderRadius{7_dp}, Padding{9_dp, 16_dp},
                           Margin{0}, Border{1_dp, edge}, BoxShadow{nullptr}, ATextAlign::CENTER, ACursor::POINTER,
                           PropertyListConditional{t<AButton>::hover(), BackgroundSolid{
                               tone == Tone::primary || tone == Tone::active ? 0x0957d6_rgb :
                               tone == Tone::danger ? 0xf8d9d6_rgb : 0xf1f5fb_rgb}},
                           PropertyListConditional{t<AButton>::disabled(), Opacity{0.5f}}});
    AObject::connect(view->clicked, view.get(), std::move(action));
    return view;
}

inline auto space() { return _new<ASpacerExpanding>(); }

// A row stretches its children to its height; this keeps a view at its own height, at the top.
inline Box top(_<AView> view) {
    return container<AVerticalLayout>({std::move(view), space()});
}
} // namespace desktop::ui
