// The terminal window a session opens in: agentproof-terminal TITLE COMMAND [ARG...]
// The command, which may be an agent, only draws text and reads keys. VTE gives it no clipboard or image access, and
// its requests to rename or resize the window, open links or notify are signals nothing here listens to.
#include <vte/vte.h>
#include <array>
#include <cstdlib>

namespace {
constexpr const char* foreground = "#d8d8d8";
constexpr const char* background = "#181818";
constexpr std::array palette{
    "#181818", "#ac4242", "#90a959", "#f4bf75", "#6a9fb5", "#aa759f", "#75b5aa", "#d8d8d8",
    "#6b6b6b", "#c55555", "#aac474", "#feca88", "#82b8c8", "#c28cb8", "#93d3c3", "#f8f8f8"};

GdkRGBA colour(const char* text) {
    GdkRGBA value{};
    gdk_rgba_parse(&value, text);
    return value;
}

gboolean copy(GtkWidget* terminal, GVariant*, gpointer) {
    vte_terminal_copy_clipboard_format(VTE_TERMINAL(terminal), VTE_FORMAT_TEXT);
    return TRUE;
}

gboolean paste(GtkWidget* terminal, GVariant*, gpointer) {
    vte_terminal_paste_clipboard(VTE_TERMINAL(terminal));
    return TRUE;
}

void shortcut(GtkEventController* keys, const char* trigger, GtkShortcutFunc action) {
    gtk_shortcut_controller_add_shortcut(GTK_SHORTCUT_CONTROLLER(keys),
        gtk_shortcut_new(gtk_shortcut_trigger_parse_string(trigger),
                         gtk_callback_action_new(action, nullptr, nullptr)));
}

void started(VteTerminal*, GPid pid, GError* error, gpointer) {
    if (pid != -1) return;
    g_printerr("Cannot start the command: %s\n", error->message);
    std::exit(1);
}
} // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        g_printerr("Usage: agentproof-terminal TITLE COMMAND [ARG...]\n");
        return 2;
    }
    // Software drawing: the graphics driver belongs to the host and may not load beside these libraries.
    g_setenv("GSK_RENDERER", "cairo", TRUE);
    g_setenv("GDK_DISABLE", "gl,vulkan", TRUE);
    g_set_prgname("agentproof-terminal");
    if (!gtk_init_check()) {
        g_printerr("Cannot open a display\n");
        return 1;
    }

    auto* loop = g_main_loop_new(nullptr, FALSE);
    auto* window = gtk_window_new();
    auto* widget = vte_terminal_new();
    auto* terminal = VTE_TERMINAL(widget);
    gtk_window_set_title(GTK_WINDOW(window), argv[1]);
    gtk_window_set_child(GTK_WINDOW(window), widget);

    std::array<GdkRGBA, palette.size()> colours;
    for (std::size_t i = 0; i < palette.size(); ++i) colours[i] = colour(palette[i]);
    const auto text = colour(foreground), base = colour(background);
    vte_terminal_set_colors(terminal, &text, &base, colours.data(), colours.size());
    auto* font = pango_font_description_from_string("monospace 11");
    vte_terminal_set_font(terminal, font);
    pango_font_description_free(font);
    vte_terminal_set_size(terminal, 100, 30);
    vte_terminal_set_scrollback_lines(terminal, 10000);
    vte_terminal_set_audible_bell(terminal, FALSE);
    vte_terminal_set_allow_hyperlink(terminal, FALSE);
    vte_terminal_set_enable_sixel(terminal, FALSE);

    auto* keys = gtk_shortcut_controller_new();
    gtk_event_controller_set_propagation_phase(keys, GTK_PHASE_CAPTURE);
    shortcut(keys, "<Control><Shift>c", copy);
    shortcut(keys, "<Control><Shift>v", paste);
    gtk_widget_add_controller(widget, keys);

    // Closing the window closes the terminal, which hangs up on the command.
    g_signal_connect_swapped(window, "destroy", G_CALLBACK(g_main_loop_quit), loop);
    g_signal_connect_swapped(widget, "child-exited", G_CALLBACK(g_main_loop_quit), loop);
    vte_terminal_spawn_async(terminal, VTE_PTY_DEFAULT, nullptr, argv + 2, nullptr, G_SPAWN_SEARCH_PATH, nullptr,
                             nullptr, nullptr, -1, nullptr, started, nullptr);
    gtk_window_present(GTK_WINDOW(window));
    g_main_loop_run(loop);
}
