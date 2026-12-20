#include "MainWindow.h"
#include "ru.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <future>
#include <optional>
#include <set>
#include <sstream>
#include <string_view>

#include "views.hpp"
#include <AUI/Common/ATimer.h>
#include <AUI/Thread/AAsyncHolder.h>
#include <AUI/Platform/ADesktop.h>
#include <AUI/View/ACheckBox.h>
#include <AUI/View/ATextArea.h>

#undef async

namespace desktop {
namespace {
using namespace ui;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using std::string;

const string& field(const Json& doc, const char* key) {
    return doc.at(key).get_ref<const string&>();
}

string projectLabel(const Json& doc) {
    if (!field(doc, "demo").empty()) {
        return string(ru::fixture) + "  /  " + field(doc, "id").substr(0, 8);
    }
    return field(doc, "agent") + "   /   " + field(doc, "project");
}

string timestamp(const string& utc) {
    return utc.substr(8, 2) + "." + utc.substr(5, 2) + "." + utc.substr(0, 4) + "   " +
           utc.substr(11, 8) + " UTC";
}

// Review groups, in display order.
constexpr std::array<const char*, 5> changeKinds{"edit", "add", "truncate", "replace", "delete"};

string statusText(const Json& doc) {
    if (doc.value("gitPushDenied", false) || doc.value("inferenceDenied", false)) return ru::policyBlock;
    return ru::state(field(doc, "state"));
}

bool active(const Json& doc) {
    return doc.at("state") == "starting" || doc.at("state") == "running";
}

const char* authName(const string& code) {
    return code == "cloudflare" ? ru::cloudflare : code == "bearer" ? ru::bearer : ru::local;
}

string trimmed(const _<ATextField>& view) {
    auto value = view->getText().toStdString();
    const auto begin = value.find_first_not_of(" \t");
    if (begin == string::npos) return {};
    return value.substr(begin, value.find_last_not_of(" \t") + 1 - begin);
}

_<ATextField> named(_<ATextField> view, const char* name, bool secret = false) {
    view->addAssName(name);
    // Secrets are typed in only: hidden on screen, not copyable and never filled from saved data.
    view->setPasswordMode(secret);
    return view;
}

AColor stateColor(const string& code) {
    if (code == "review" || code == "paused" || code == "starting" || code == "applying" ||
        code == "intervention") return amber;
    if (code == "running" || code == "applied") return green;
    if (code == "stopped" || code == "rejected" || code == "expired") return muted;
    return red;
}

// What an agent stopped on: the operation, the number of files and up to `limit` of the sample paths.
void interventionDetails(const Box& box, const Json& intervention, std::size_t limit) {
    const auto count = intervention.at("count").get<std::size_t>();
    const auto& kind = field(intervention, "kind");
    auto title = row({heading(ru::attempted + ru::intervention(kind), 15_dp, amber), space()});
    // Programs such as `rm -rf` wait on their first file, so a count of one says nothing about the scope.
    if (count > 1) title->addView(label(ru::affected + ru::count(count)));
    box->addView(title);
    // The caption, the paths and the remainder read as one list.
    auto list = column({label(count > 1 ? ru::samples : ru::firstFile, 13_dp, muted, true)}, 4_dp);
    const auto& paths = intervention.at("paths");
    const auto shown = std::min(limit, paths.size());
    for (std::size_t i = 0; i < shown; ++i) list->addView(detail(paths.at(i).get_ref<const string&>()));
    if (count > shown) list->addView(label(ru::more + ru::count(count - shown), 13_dp, muted));
    box->addView(list);
    box->addView(text(ru::series(kind), muted, 13_dp));
}

struct Review {
    string id;
    string revision;
    std::set<string> selected;
    string expanded;
    std::size_t offset = 0;
    bool rejecting = false;
    std::size_t previewIndex = 0;
    std::size_t previewOffset = 0;
    std::size_t committedOffset = 0;
    std::size_t pendingOffset = 0;
    Json preview;
};

// Fields of the connection editor live across renders, so typed values survive a re-render of the page.
struct Editor {
    bool managed = false;
    bool existing = false;
    string id;
    string auth = "cloudflare";
    Json profile;
    Json models;
    _<ATextField> name = named(input(), "#name");
    _<ATextField> host = named(input(), "#host");
    _<ATextField> port = named(input(), "#port");
    _<ATextField> model = named(input(), "#model");
    _<ATextField> token = named(input(), "#token", true);
    _<ATextField> clientId = named(input(), "#client-id", true);
    _<ATextField> clientSecret = named(input(), "#client-secret", true);
};

enum class Page { overview, launch, connection, sessions, events, session, preview, confirm };
enum class Launch { agent, program, test };
struct Section { Page page; const char* name; const char* icon; };
constexpr Section sections[] = {
    {Page::overview, ru::overview, "nav-overview.svg"}, {Page::launch, ru::launch, "nav-launch.svg"},
    {Page::sessions, ru::sessions, "nav-sessions.svg"}, {Page::events, ru::history, "nav-events.svg"},
};
constexpr auto sideText = 0xc4cfe4_rgb;
constexpr auto sideMuted = 0x8fa3c7_rgb;

class Window final : public AWindow {
public:
    explicit Window(Backend backend) : AWindow(ru::title, 1050_dp, 730_dp), backend(std::move(backend)) {
        setSlotsCallsOnlyOnMyThread(true);
        setMinSize({int(960_dp), int(620_dp)});
        setIcon(IDrawable::fromUrl(asset("logo.svg"))->rasterize({64, 64}));
        setCustomStyle({Padding{0}, BackgroundSolid{canvas}});
        auto brand = row({icon("logo.svg", 46_dp), column({heading("AgentProof", 20_dp, white),
                                                         label(ru::product, 12_dp, sideMuted)}, 2_dp)}, 12_dp);
        auto sidebar = column({brand, navigation, space(), status});
        sidebar->setCustomStyle({BackgroundSolid{navy}, FixedSize{236_dp, {}}, Expanding{0, 1},
                                 Padding{22_dp, 14_dp}, LayoutSpacing{28_dp}});
        auto main = column({row({pageTitle, space(), busy, button(ru::refresh, [this] { refresh(); })}),
                            notices, viewport}, 16_dp);
        main->setCustomStyle({Expanding{}, Padding{22_dp, 26_dp}, LayoutSpacing{16_dp}});
        // Pages scroll vertically only, so text wraps to the window width.
        viewport->setCustomStyle({ScrollbarAppearance(ScrollbarAppearance::ON_DEMAND, ScrollbarAppearance::NEVER)});
        setContents(container<AHorizontalLayout>({sidebar, main}));
        connect(timer->fired, this, [this] { tick(); });
        timer->start();
        refresh();
        tick();
    }

private:
    Backend backend;
    _<ATimer> timer = _new<ATimer>(100ms);
    Box navigation = column({}, 4_dp);
    Box status = column({}, 6_dp);
    Box notices = column({}, 5_dp);
    _<ALabel> pageTitle = heading("", 24_dp);
    _<ALabel> busy = label("", 13_dp, muted);
    _<AScrollArea> viewport = AScrollArea::Builder().withExpanding().build();
    Page page = Page::overview;
    Page returnPage = Page::overview;
    Launch launchTab = Launch::agent;
    Json inventory;
    Json connections;
    Json models;
    string profileId;
    Editor editor;
    _<ATextField> agentProject = named(input(), "#project");
    string launchedId;
    bool dirty = true;
    bool navDirty = true;
    bool connected = false;
    std::size_t pageOffset = 0;
    std::size_t pendingCount = 0;
    Review review;
    Json sessions;
    Json events;
    Json policy;
    AAsyncHolder dialogs;
    _<AWindow> alert;
    std::set<string> announced;
    string alertId;
    string alertRevision;
    bool alertIntervention = false;
    bool initialList = true;
    bool checkAlerts = false;
    std::future<Json> poll;
    std::future<Json> operation;
    std::function<void(Json)> onResult;
    const char* failureText = nullptr;
    bool privateInput = false;
    Clock::time_point nextPoll{};
    bool discardPoll = false;
    string failure;
    string offline;

    void notice() {
        notices->removeAllViews();
        if (!offline.empty()) notices->addView(detail(offline, red));
        if (!failure.empty()) {
            auto message = detail(failure, red);
            message->addAssName("#failure");
            notices->addView(row({message, top(button(ru::close, [this] {
                failure.clear();
                notice();
            }))}));
        }
    }

    void fail(const char* message) {
        failure = message;
        notice();
    }

    // `inputText` may carry credentials: its failures show only `failText`, never the backend diagnostics.
    void request(Command command, std::function<void(Json)> receive, string inputText = {},
                 const char* failText = nullptr) {
        if (operation.valid()) return;
        failure.clear();
        notice();
        discardPoll = poll.valid();
        failureText = failText ? failText : ru::error;
        privateInput = !inputText.empty();
        operation = std::async(std::launch::async, backend, std::move(command), std::move(inputText));
        onResult = std::move(receive);
        busy->setText(ru::wait);
        viewport->setEnabled(false);
        navigation->setEnabled(false);
    }

    void refresh() {
        nextPoll = {};
        if (page == Page::events) {
            request({"events"}, [this](Json value) { events = std::move(value); dirty = true; });
        } else if (page == Page::overview) {
            request({"policy"}, [this](Json value) {
                policy = std::move(value);
                dirty = true;
                request({"inventory"}, [this](Json found) { inventory = std::move(found); dirty = true; });
            });
        } else if (page == Page::launch && launchTab == Launch::agent) {
            connections = models = nullptr;
            dirty = true;
            request({"connections"}, [this](Json value) {
                connections = std::move(value);
                const auto& profiles = connections.at("profiles");
                if (std::none_of(profiles.begin(), profiles.end(), [this](const Json& p) { return p.at("id") == profileId; })) {
                    profileId = profiles.empty() ? string{} : field(profiles.front(), "id");
                }
                dirty = true;
            });
        }
    }

    void tick() {
        if (operation.valid() && operation.wait_for(0ms) == std::future_status::ready) {
            viewport->setEnabled(true);
            navigation->setEnabled(true);
            busy->setText("");
            // A receiver may start the next request, which replaces these values.
            auto receive = std::move(onResult);
            const string message = failureText;
            const bool hidden = privateInput;
            try {
                receive(operation.get());
            } catch (const std::exception& e) {
                // A known endpoint message is a complete sentence; the generic hint goes only before unknown ones.
                const auto known = hidden ? std::nullopt : ru::known(e.what());
                failure = hidden ? message : known ? *known : message + e.what();
                if (const auto* refusal = dynamic_cast<const Refusal*>(&e); refusal && !hidden && !refusal->fix.empty())
                    failure += string("\n") + ru::hostFix + refusal->fix;
                notice();
            }
            nextPoll = {};
        }
        if (poll.valid() && poll.wait_for(0ms) == std::future_status::ready) {
            if (discardPoll) {
                poll = {};
                discardPoll = false;
            } else {
                try {
                    auto observed = poll.get();
                    if (!connected || observed != sessions) {
                        sessions = std::move(observed);
                        connected = true;
                        offline.clear();
                        notice();
                        updateSessions();
                    }
                } catch (const std::exception& e) {
                    connected = false;
                    offline = string(ru::disconnected) + e.what();
                    notice();
                    updateSessions();
                }
            }
        }
        if (!poll.valid() && !operation.valid() && Clock::now() >= nextPoll) {
            poll = std::async(std::launch::async, backend, Command{"list"}, string{});
            bool watching = std::any_of(sessions.begin(), sessions.end(), [](const Json& s) {
                return active(s) || s.at("state") == "applying" || s.at("state") == "intervention";
            });
            nextPoll = Clock::now() + (watching ? 1s : 5s);
        }
        if (navDirty) renderNav();
        if (dirty) render();
        if (alert && alert->isClosed()) alert = nullptr;
        if (checkAlerts && connected && !operation.valid() && !(alert && alertIntervention)) announce();
    }

    static string interventionKey(const Json& s) {
        return field(s, "id") + "/intervention/" + field(s.at("intervention"), "revision");
    }

    // An agent waiting on a dangerous operation is announced at once, on any page and over other notices.
    void announce() {
        for (const auto& s : sessions) {
            if (s.at("state") != "intervention" || !announced.insert(interventionKey(s)).second) continue;
            if (alert) alert->close();
            showIntervention(s);
            return;
        }
        if (alert || page == Page::preview || page == Page::confirm) return;
        checkAlerts = false;
        for (const auto& s : sessions) {
            const bool proposal = s.at("state") == "review" && !s.at("changes").empty();
            if (!proposal && s.at("state") != "failed" && s.at("state") != "interrupted") continue;
            if (!announced.insert(field(s, "id") + field(s, "state")).second) continue;
            showAlert(s, proposal);
            checkAlerts = true;
            break;
        }
    }

    const Json* current() const {
        for (const auto& s : sessions) if (s.at("id") == review.id) return &s;
        return nullptr;
    }

    void updateSessions() {
        checkAlerts = true;
        if (initialList && connected) {
            // Reopen pending reviews but don't replay yesterday's error messages.
            for (const auto& s : sessions)
                if (s.at("state") == "failed" || s.at("state") == "interrupted")
                    announced.insert(field(s, "id") + field(s, "state"));
            initialList = false;
        }
        if (alert && !alert->isClosed()) {
            const bool valid = connected && std::any_of(sessions.begin(), sessions.end(), [this](const auto& s) {
                if (s.at("id") != alertId) return false;
                if (alertIntervention) {
                    return s.at("state") == "intervention" && s.at("intervention").at("revision") == alertRevision;
                }
                return s.at("revision") == alertRevision &&
                    (s.at("state") == "review" || s.at("state") == "failed" || s.at("state") == "interrupted");
            });
            if (!valid) alert->close();
        }
        pendingCount = std::count_if(sessions.begin(), sessions.end(), [](const Json& s) {
            return s.at("state") == "review" || s.at("state") == "intervention";
        });
        navDirty = true;
        if (page == Page::launch || page == Page::connection || page == Page::events) return;
        if (page == Page::session || page == Page::preview || page == Page::confirm) {
            const auto* doc = current();
            if (!connected || !doc || doc->at("state") != "review" || doc->at("revision") != review.revision) {
                openSession(review.id);
            }
        }
        dirty = true;
    }

    void go(Page target) {
        page = target;
        returnPage = target == Page::connection ? Page::launch : target;
        pageOffset = 0;
        failure.clear();
        notice();
        dirty = navDirty = true;
        if (page == Page::events || page == Page::launch) refresh();
    }

    void openSession(string id) {
        review = {};
        review.id = std::move(id);
        if (const auto* s = current()) {
            review.revision = field(*s, "revision");
            const auto& changes = s->at("changes");
            // Small proposals open with their first group expanded.
            if (!changes.empty() && changes.size() <= 8) {
                for (const auto* kind : changeKinds) {
                    if (std::any_of(changes.begin(), changes.end(), [kind](const auto& c) { return c.at("kind") == kind; })) {
                        review.expanded = kind;
                        break;
                    }
                }
            }
        }
        page = Page::session;
        dirty = navDirty = true;
    }

    // `launch` and `resume` open omp in an external terminal; the session itself arrives with the next poll.
    void terminalCommand(Command command) {
        request(std::move(command), [this](Json result) {
            if (!result.value("launched", false)) return fail(ru::terminalFailed);
            launchedId = field(result, "id");
            returnPage = Page::sessions;
            openSession(launchedId);
        }, {}, ru::startFailed);
    }

    void sessionCommand(Command command, bool open = true) {
        request(std::move(command), [this, open](Json result) {
            auto id = field(result, "id");
            if (sessions.is_null()) sessions = Json::array();
            auto old = std::find_if(sessions.begin(), sessions.end(), [&](const Json& s) { return s.at("id") == id; });
            if (old == sessions.end()) sessions.insert(sessions.begin(), std::move(result));
            else *old = std::move(result);
            if (open) {
                returnPage = Page::sessions;
                openSession(std::move(id));
            }
            updateSessions();
        });
    }

    void intervene(const Json& s, const char* decision) {
        sessionCommand({"intervene", field(s, "id"), field(s.at("intervention"), "revision"), decision}, false);
    }

    void renderNav() {
        navigation->removeAllViews();
        for (const auto& s : sections) {
            const bool selected = s.page == returnPage;
            auto item = row({icon(s.icon, 20_dp), label(s.name, 15_dp, selected ? white : sideText, selected)});
            if (s.page == Page::sessions && connected && pendingCount) {
                item->addView(space());
                item->addView(pill(ru::count(pendingCount), white, 0xe07b00_rgb));
            }
            item->setCustomStyle({Expanding{1, 0}, LayoutSpacing{12_dp}, Padding{10_dp, 12_dp}, BorderRadius{8_dp},
                                  BackgroundSolid{selected ? navyLight : navy}, ACursor::POINTER,
                                  PropertyListConditional{t<AViewContainer>::hover(), BackgroundSolid{navyLight}}});
            connect(item->clicked, this, [this, target = s.page] { go(target); });
            navigation->addView(item);
        }
        status->removeAllViews();
        status->addView(row({dot(connected ? 0x3ccf7e_rgb : 0xff6b5f_rgb),
                             label(connected ? ru::active : ru::noLink, 13_dp, sideText)}, 8_dp));
        status->addView(label(ru::platform, 12_dp, sideMuted));
        navDirty = false;
    }

    void render() {
        auto body = column({}, 16_dp);
        for (const auto& s : sections) if (s.page == page) pageTitle->setText(s.name);
        if (page == Page::connection) {
            pageTitle->setText(editor.managed ? ru::credentials : editor.existing ? ru::connection : ru::addConnection);
        }
        if (page == Page::session) pageTitle->setText(ru::session);
        if (page == Page::preview) pageTitle->setText(ru::compare);
        if (page == Page::confirm) pageTitle->setText(ru::confirm);
        if (page == Page::overview) overviewPage(body);
        else if (page == Page::connection) connectionPage(body);
        else if (page == Page::launch) launchPage(body);
        else if (page == Page::events) eventPage(body);
        else if (!connected) body->addView(text(offline.empty() ? ru::loading : ru::lost, muted));
        else if (page == Page::sessions) sessionsPage(body);
        else if (const auto* session = current()) {
            if (page == Page::preview) previewPage(body, *session);
            else if (page == Page::confirm) confirmPage(body, *session);
            else sessionPage(body, *session);
        } else if (review.id == launchedId) body->addView(text(ru::loading, muted));
        else body->addView(text(ru::lost, red));
        body->addView(space());
        body->setCustomStyle({Expanding{1, 1}, LayoutSpacing{16_dp}});
        viewport->setContents(body);
        viewport->setScroll({0, 0});
        dirty = false;
    }

    static constexpr std::size_t pageSize = 16;
    void pager(const Box& body, std::size_t& offset, std::size_t count) {
        if (offset >= count) offset = 0;
        if (count <= pageSize) return;
        auto prev = button(ru::previous, [this, &offset] { offset -= pageSize; dirty = true; });
        auto next = button(ru::next, [this, &offset] { offset += pageSize; dirty = true; });
        prev->setEnabled(offset != 0);
        next->setEnabled(offset + pageSize < count);
        body->addView(row({prev, label(ru::count(offset + 1) + " - " + ru::count(std::min(count, offset + pageSize)) +
                                         "  /  " + ru::count(count), 13_dp, muted), next, space()}));
    }

    void launchWith(Launch tab) {
        launchTab = tab;
        go(Page::launch);
    }

    void overviewPage(const Box& body) {
        auto count = [this](auto test) {
            return static_cast<std::size_t>(std::count_if(sessions.begin(), sessions.end(), test));
        };
        const auto running = count([](const Json& s) { return s.at("state") == "running"; });
        const auto blocked = count([](const Json& s) {
            return s.value("gitPushDenied", false) || s.value("inferenceDenied", false);
        });
        const char* shield = "status-ok.svg";
        string title = ru::protectedTitle, help = ru::protectedHelp;
        _<AButton> action;
        if (!connected) {
            shield = "status-error.svg";
            title = ru::offlineTitle;
            help = offline.empty() ? ru::loading : offline;
        } else if (pendingCount) {
            shield = "status-warn.svg";
            title = ru::attentionTitle;
            help = ru::attentionHelp + ru::count(pendingCount);
            action = button(ru::reviewNow, [this] {
                for (const auto& s : sessions) {
                    if (s.at("state") == "review" || s.at("state") == "intervention") {
                        returnPage = Page::sessions;
                        return openSession(field(s, "id"));
                    }
                }
            }, Tone::primary);
        } else if (sessions.empty()) {
            title = ru::welcome;
            help = ru::welcomeIntro;
        } else {
            action = button(ru::newTask, [this] { launchWith(Launch::agent); }, Tone::primary);
        }
        auto hero = row({icon(shield, 78_dp), column({heading(title, 23_dp, white), text(help, 0xc4d0e8_rgb, 15_dp)}, 8_dp)});
        if (action) hero->addView(action);
        hero->setCustomStyle({Expanding{1, 0}, LayoutSpacing{22_dp}, Padding{24_dp, 26_dp}, BorderRadius{12_dp},
                              BackgroundSolid{navy}});
        body->addView(hero);

        if (connected && sessions.empty()) {
            body->addView(row({card({heading(ru::firstTask), text(ru::firstHelp, muted), space(),
                                     row({button(ru::firstRun, [this] { launchWith(Launch::test); }, Tone::primary), space()})}),
                               card({heading(ru::ownTask), text(ru::ownHelp, muted), space(),
                                     row({button(ru::tabAgent, [this] { launchWith(Launch::agent); }), space()})})}, 16_dp));
        } else if (connected) {
            auto stat = [](const char* name, std::size_t n, AColor color) {
                return card({heading(ru::count(n), 26_dp, n ? color : ink), label(name, 13_dp, muted)});
            };
            body->addView(row({stat(ru::statRunning, running, blue), stat(ru::statPending, pendingCount, amber),
                               stat(ru::statTotal, sessions.size(), ink), stat(ru::statBlocked, blocked, red)}, 14_dp));
        }
        inventoryCard(body);

        body->addView(heading(ru::components));
        if (policy.is_null()) {
            body->addView(text(ru::loading, muted));
            return;
        }
        auto tile = [](const char* glyph, const char* name, _<ALabel> state) {
            auto mark = container<AStackedLayout>({icon(glyph, 24_dp)});
            mark->setCustomStyle({FixedSize{44_dp}, BackgroundSolid{blueTint}, BorderRadius{10_dp}});
            auto box = row({mark, column({label(name, 14_dp, ink, true), row({state, space()})}, 6_dp)}, 14_dp);
            box->setCustomStyle({Expanding{1, 0}, LayoutSpacing{14_dp}, Padding{14_dp, 16_dp},
                                 BackgroundSolid{white}, BorderRadius{10_dp}, Border{1_dp, line}});
            return box;
        };
        auto rule = [&](const char* glyph, const char* name, const char* key) {
            const auto& code = field(policy, key);
            return tile(glyph, name, code == "deny" ? pill(ru::rule(code), green, greenTint) :
                                     code == "admin" ? pill(ru::rule(code), amber, amberTint) :
                                                       pill(ru::rule(code), blue, blueTint));
        };
        body->addView(row({tile("isolation.svg", ru::isolation, pill(ru::isolationOn, green, greenTint)),
                           rule("edit.svg", ru::editRule, "edit")}, 14_dp));
        body->addView(row({rule("delete.svg", ru::deleteRule, "delete"), rule("device.svg", ru::deviceRule, "device")}, 14_dp));
        body->addView(row({rule("git.svg", ru::gitRule, "git"), rule("inference.svg", ru::inferenceRule, "inference")}, 14_dp));
        body->addView(column({text(ru::policyHelp, muted, 13_dp), text(ru::scope, muted, 13_dp),
                              detail(ru::version + field(policy, "version"), muted)}, 6_dp));
    }

    // One line per detected agent process. The status describes AgentProof sessions only: nothing here blocks
    // a program that runs outside them.
    void inventoryCard(const Box& body) {
        static constexpr std::pair<const char*, const char*> statuses[] = {
            {"protected", ru::protectedAgent}, {"unprotected", ru::unprotectedAgent}, {"prohibited", ru::prohibitedAgent}};
        auto badge = [](const string& status, const string& caption) {
            return status == "protected" ? pill(caption, green, greenTint) :
                   status == "prohibited" ? pill(caption, red, redTint) : pill(caption, amber, amberTint);
        };
        auto header = row({heading(ru::inventory), space()}, 8_dp);
        auto box = card({header});
        body->addView(box);
        if (inventory.is_null()) {
            box->addView(text(ru::loading, muted, 13_dp));
            return;
        }
        for (auto [code, caption] : statuses) {
            const auto n = std::count_if(inventory.begin(), inventory.end(), [code](const Json& a) {
                return a.at("status") == code;
            });
            if (n) header->addView(badge(code, caption + string("  ") + ru::count(n)));
        }
        if (inventory.empty()) box->addView(label(ru::noAgents, 13_dp, muted));
        pager(box, pageOffset, inventory.size());
        for (auto i = pageOffset; i < std::min(pageOffset + pageSize, inventory.size()); ++i) {
            const auto& agent = inventory.at(i);
            const auto& status = field(agent, "status");
            const auto* caption = status == "protected" ? ru::protectedAgent :
                                  status == "prohibited" ? ru::prohibitedAgent : ru::unprotectedAgent;
            auto entry = row({cell(label(field(agent, "name"), 14_dp, ink, true), 170_dp),
                              cell(label(string(ru::agentPid) + " " + agent.at("pid").dump(), 13_dp, muted), 110_dp),
                              row({badge(status, caption), space()})}, 16_dp);
            entry->setCustomStyle({Expanding{1, 0}, LayoutSpacing{16_dp}, Padding{6_dp, 0}, BorderTop{1_dp, line}});
            box->addView(entry);
        }
        box->addView(text(ru::inventoryHelp, muted, 12_dp));
    }

    void sessionsPage(const Box& body) {
        if (sessions.empty()) body->addView(text(ru::noSessions, muted));
        pager(body, pageOffset, sessions.size());
        for (auto i = pageOffset; i < std::min(sessions.size(), pageOffset + pageSize); ++i) {
            const auto& s = sessions.at(i);
            const auto& state = field(s, "state");
            const bool waiting = state == "review" || state == "intervention";
            auto item = row({column({row({heading(statusText(s), 15_dp, stateColor(state)), space(),
                                          label(timestamp(field(s, "created")), 12_dp, muted)}),
                                     detail(projectLabel(s), muted)}, 5_dp),
                             button(waiting ? ru::check : ru::open, [this, id = field(s, "id")] {
                                 returnPage = Page::sessions;
                                 openSession(id);
                             },
                                    waiting ? Tone::primary : Tone::normal)});
            item->setCustomStyle({Expanding{1, 0}, LayoutSpacing{18_dp}, Padding{14_dp, 18_dp}, BackgroundSolid{white},
                                  BorderRadius{10_dp}, Border{1_dp, waiting ? 0xf0b25e_rgb : line}});
            body->addView(item);
        }
    }

    Box picker(const _<ATextField>& field, bool directory) {
        return row({field, button(ru::choose, [this, field, directory] {
            auto chosen = directory ? ADesktop::browseForDir(this) : ADesktop::browseForFile(this);
            chosen.onValue([field](const APath& path) {
                if (!path.empty()) field->getThread()->enqueue([field, path] { field->setText(path); });
            });
            dialogs << std::move(chosen);
        })});
    }

    void launchPage(const Box& body) {
        constexpr std::pair<Launch, const char*> tabs[] = {
            {Launch::agent, ru::tabAgent}, {Launch::program, ru::tabProgram}, {Launch::test, ru::tabTest}};
        auto bar = row({}, 8_dp);
        for (auto [tab, name] : tabs) {
            bar->addView(button(name, [this, tab] { if (tab != launchTab) launchWith(tab); },
                                tab == launchTab ? Tone::active : Tone::tab));
        }
        bar->addView(space());
        body->addView(bar);
        if (launchTab == Launch::agent) return agentPage(body);
        if (launchTab == Launch::test) {
            auto run = [this](const char* help, const char* caption, const char* operation) {
                return card({text(help), space(), row({button(caption, [this, operation] {
                    sessionCommand({"demo", operation, "all"});
                }, Tone::primary), space()})});
            };
            body->addView(card({heading(ru::fixture), text(ru::fixtureHelp, muted)}, blueTint));
            body->addView(row({run(ru::deleteHelp, ru::testDelete, "delete"), run(ru::editHelp, ru::testEdit, "edit")}, 16_dp));
            return;
        }
        auto project = input();
        auto args = _new<ATextArea>();
        auto editor = AScrollArea::Builder().withContents(args).build();
        editor->setCustomStyle({FixedSize{{}, 110_dp}, Expanding{1, 0}, Padding{7_dp}, BorderRadius{6_dp},
                                Border{1_dp, 0xc6d0df_rgb}, BackgroundSolid{white}});
        auto executable = input();
        auto run = button(ru::run, [this, project, executable, args] {
            Command command{"start", project->getText().toStdString(), executable->getText().toStdString()};
            if (!command[1].starts_with('/') || !command[2].starts_with('/')) {
                failure = ru::invalid;
                notice();
                return;
            }
            std::istringstream lines(args->getText().toStdString());
            for (string line; std::getline(lines, line);) command.push_back(std::move(line));
            sessionCommand(std::move(command));
        }, Tone::primary);
        body->addView(card({text(ru::launchHelp, muted), label(ru::project, 14_dp, ink, true), picker(project, true),
                            label(ru::executable, 14_dp, ink, true), picker(executable, false),
                            label(ru::arguments, 14_dp, ink, true), text(ru::argsHelp, muted, 13_dp), editor,
                            row({run, space()})}));
        body->addView(text(ru::scope, muted, 13_dp));
    }

    // A fixed-width cell that fills the row height and centers its text on the row's status badge.
    static Box cell(_<AView> view, AMetric width) {
        auto box = container<AStackedLayout>({row({std::move(view), space()}, 0)});
        box->setCustomStyle({FixedSize{width, {}}, Expanding{0, 1}});
        return box;
    }

    void eventPage(const Box& body) {
        if (events.is_null()) return;
        if (events.empty()) {
            body->addView(text(ru::noEvents, muted));
            return;
        }
        pager(body, pageOffset, events.size());
        auto table = column({}, 0);
        table->setCustomStyle({Expanding{1, 0}, BackgroundSolid{white}, BorderRadius{10_dp}, Border{1_dp, line}});
        auto header = row({cell(label(ru::colTime, 12_dp, muted, true), 175_dp), label(ru::colEvent, 12_dp, muted, true),
                           space(), cell(label(ru::colOutcome, 12_dp, muted, true), 190_dp)}, 16_dp);
        header->setCustomStyle({Expanding{1, 0}, LayoutSpacing{16_dp}, Padding{12_dp, 18_dp}, BorderBottom{1_dp, line}});
        table->addView(header);
        const auto last = std::min(events.size(), pageOffset + pageSize);
        for (auto i = pageOffset; i < last; ++i) {
            const auto& e = events.at(i);
            const auto& outcome = field(e, "outcome");
            const bool denied = outcome == "denied" || outcome == "refused";
            const bool partial = outcome == "failed" || outcome == "conflict" || outcome == "interrupted" ||
                                 outcome == "paused" || outcome == "disconnected";
            // A session that changed nothing still records its (empty) proposal.
            const bool unchanged = outcome == "proposed" && e.value("count", std::size_t{1}) == 0;
            const bool neutral = outcome == "rejected" || outcome == "stopped" || unchanged;
            const string result = unchanged ? string(ru::noChanges) : ru::event(outcome);
            auto who = field(e, "agent") + "   /   " + field(e, "session").substr(0, 8);
            if (e.contains("employee")) {
                who += string("   /   ") + ru::employee + e.at("employee").dump();
                if (!e.at("reviewer").is_null()) who += string("   /   ") + ru::reviewer + e.at("reviewer").dump();
            }
            auto what = column({label(ru::event(field(e, "action")), 14_dp, ink, true)}, 4_dp);
            const auto path = e.value("path", string{});
            if (!path.empty()) what->addView(detail(path == "." ? string(ru::wholeProject) : path));
            if (e.contains("count")) what->addView(label(ru::affected + ru::count(e.at("count").get<std::size_t>()), 13_dp));
            what->addView(text(who, muted, 12_dp));
            auto state = denied ? pill(result, red, redTint) : partial ? pill(result, amber, amberTint) :
                         neutral ? pill(result, muted, canvas) : pill(result, green, greenTint);
            auto entry = row({cell(label(timestamp(field(e, "time")), 13_dp, muted), 175_dp), what,
                             cell(row({state, space()}), 190_dp)}, 16_dp);
            entry->setCustomStyle({Expanding{1, 0}, LayoutSpacing{16_dp}, Padding{12_dp, 18_dp},
                                  BorderBottom{i + 1 < last ? 1_dp : 0_dp, line}});
            table->addView(entry);
        }
        body->addView(table);
    }

    void agentPage(const Box& body);
    void openEditor(const Json& profile);
    void connectionPage(const Box& body);
    std::optional<Json> editedProfile(bool needModel);
    bool credentialsRequired() const;
    bool addCredentials(Json& profile);
    void present(const char* title, AColor color, const Box& info, const Box& actions);
    void showAlert(const Json& s, bool proposal);
    void showIntervention(const Json& s);
    void sessionPage(const Box& body, const Json& session);
    void previewPage(const Box& body, const Json& session);
    void confirmPage(const Box& body, const Json& session);
    void changeGroup(const Box& body, const Json& changes, const string& kind, const _<AButton>& apply);
    void pathList(const Box& body, const char* title, const Json& paths, std::size_t& offset);
};

void Window::agentPage(const Box& body) {
    auto box = card({heading(ru::agentTitle), text(ru::agentHelp, muted), label(ru::project, 14_dp, ink, true),
                     picker(agentProject, true), label(ru::connection, 14_dp, ink, true)});
    body->addView(box);
    body->addView(text(ru::notChat, muted, 13_dp));
    if (connections.is_null()) {
        box->addView(text(ru::loading, muted));
        return;
    }
    const bool managed = connections.at("managed");
    const auto& profiles = connections.at("profiles");
    if (managed) box->addView(text(ru::managed, muted, 13_dp));
    if (profiles.empty()) box->addView(text(managed ? ru::noManaged : ru::noConnections, amber));
    const Json* chosen = nullptr;
    for (const auto& p : profiles) {
        const auto& id = field(p, "id");
        if (id == profileId) chosen = &p;
        auto select = button(field(p, "name"), [this, id] {
            if (id == profileId) return;
            profileId = id;
            models = nullptr;
            dirty = true;
        }, id == profileId ? Tone::active : Tone::tab);
        auto entry = row({select, column({detail(field(p, "host") + ":" + p.at("port").dump() + "   /   " + field(p, "model")),
                                          label(authName(field(p, "auth")), 12_dp, muted)}, 3_dp)}, 14_dp);
        if (!managed) entry->addView(button(ru::editConnection, [this, p] { openEditor(p); }));
        else if (p.at("auth") != "local") entry->addView(button(ru::credentials, [this, p] { openEditor(p); }));
        box->addView(entry);
    }
    if (!managed) box->addView(row({button(ru::addConnection, [this] { openEditor(nullptr); }), space()}));
    if (chosen) {
        box->addView(row({button(ru::probe, [this] {
            request({"probe", profileId}, [this](Json result) {
                models = std::move(result.at("models"));
                dirty = true;
            }, {}, ru::probeFailed);
        }), space()}));
        if (models.is_array() && models.empty()) box->addView(text(ru::noModels, amber));
        else if (models.is_array()) {
            box->addView(label(ru::available, 14_dp, green, true));
            constexpr std::size_t shown = 8;
            for (std::size_t i = 0; i < std::min(shown, models.size()); ++i) {
                box->addView(label(models.at(i).get<string>(), 13_dp));
            }
            if (models.size() > shown) box->addView(label(ru::more + ru::count(models.size() - shown), 13_dp, muted));
            if (std::find(models.begin(), models.end(), chosen->at("model")) == models.end()) {
                box->addView(text(ru::missingModel, amber));
            }
        }
    }
    box->addView(row({button(ru::terminal, [this] {
        const auto project = trimmed(agentProject);
        if (!project.starts_with('/')) return fail(ru::projectRequired);
        if (profileId.empty()) return fail(ru::profileRequired);
        terminalCommand({"launch", project, profileId});
    }, Tone::primary), space()}));
}

void Window::openEditor(const Json& profile) {
    editor = {};
    editor.managed = connections.at("managed");
    if (profile.is_null()) {
        const auto& profiles = connections.at("profiles");
        for (int n = 1; editor.id.empty(); ++n) {
            auto id = "connection-" + std::to_string(n);
            if (std::none_of(profiles.begin(), profiles.end(), [&](const Json& p) { return p.at("id") == id; })) {
                editor.id = std::move(id);
            }
        }
        editor.port->setText("443");
    } else {
        editor.existing = true;
        editor.profile = profile;
        editor.id = field(profile, "id");
        editor.auth = field(profile, "auth");
        editor.name->setText(field(profile, "name"));
        editor.host->setText(field(profile, "host"));
        editor.port->setText(profile.at("port").dump());
        editor.model->setText(field(profile, "model"));
    }
    go(Page::connection);
}

std::optional<Json> Window::editedProfile(bool needModel) {
    if (editor.managed) return editor.profile;
    const auto name = trimmed(editor.name), host = trimmed(editor.host), digits = trimmed(editor.port);
    const auto model = trimmed(editor.model);
    int port = 0;
    const auto parsed = std::from_chars(digits.data(), digits.data() + digits.size(), port);
    if (name.empty() || host.empty() || parsed.ec != std::errc{} || parsed.ptr != digits.data() + digits.size() ||
        port < 1 || port > 65535 || (needModel && model.empty())) {
        fail(ru::invalidConnection);
        return std::nullopt;
    }
    if (editor.auth == "local" && host != "127.0.0.1") {
        fail(ru::invalidLocal);
        return std::nullopt;
    }
    return Json{{"id", editor.id}, {"name", name}, {"host", host}, {"port", port}, {"model", model},
                {"auth", editor.auth}};
}

bool Window::credentialsRequired() const {
    if (editor.auth == "local") return false;
    if (editor.managed || !editor.existing) return true;
    // Saved keys are bound to the address, port and authorization type of the profile.
    return trimmed(editor.host) != field(editor.profile, "host") || editor.auth != field(editor.profile, "auth") ||
           trimmed(editor.port) != editor.profile.at("port").dump();
}

bool Window::addCredentials(Json& profile) {
    const bool required = credentialsRequired();
    if (editor.auth == "bearer") {
        auto token = trimmed(editor.token);
        if (!token.empty()) profile["token"] = std::move(token);
        else if (required) return fail(ru::missingKeys), false;
    } else if (editor.auth == "cloudflare") {
        auto id = trimmed(editor.clientId), secret = trimmed(editor.clientSecret);
        if (id.empty() != secret.empty()) return fail(ru::invalidKeys), false;
        if (!id.empty()) {
            profile["clientId"] = std::move(id);
            profile["clientSecret"] = std::move(secret);
        } else if (required) return fail(ru::missingKeys), false;
    }
    return true;
}

void Window::connectionPage(const Box& body) {
    auto box = card({row({button(ru::back, [this] {
        editor = {};
        go(Page::launch);
    }), space()})});
    body->addView(box);
    auto labelled = [&](const char* caption, const _<AView>& view) {
        box->addView(label(caption, 14_dp, ink, true));
        box->addView(view);
    };
    if (editor.managed) {
        box->addView(text(ru::readOnly, muted, 13_dp));
        auto value = [&](const char* caption, const string& content) {
            box->addView(row({cell(label(caption, 13_dp, muted), 150_dp), detail(content)}));
        };
        value(ru::profileName, field(editor.profile, "name"));
        value(ru::host, field(editor.profile, "host"));
        value(ru::port, editor.profile.at("port").dump());
        value(ru::model, field(editor.profile, "model"));
        value(ru::auth, authName(editor.auth));
    } else {
        labelled(ru::profileName, editor.name);
        labelled(ru::host, editor.host);
        box->addView(text(ru::hostHelp, muted, 13_dp));
        labelled(ru::port, editor.port);
        labelled(ru::model, editor.model);
        auto kinds = row({}, 8_dp);
        for (const auto* code : {"cloudflare", "bearer", "local"}) {
            kinds->addView(button(authName(code), [this, code] {
                editor.auth = code;
                dirty = true;
            }, editor.auth == code ? Tone::active : Tone::tab));
        }
        kinds->addView(space());
        labelled(ru::auth, kinds);
    }
    if (editor.auth == "bearer") labelled(ru::token, editor.token);
    if (editor.auth == "cloudflare") {
        labelled(ru::clientId, editor.clientId);
        labelled(ru::clientSecret, editor.clientSecret);
    }
    if (editor.auth != "local") {
        box->addView(text(ru::secretHelp, muted, 13_dp));
        if (editor.existing && !editor.managed) box->addView(text(ru::keepKeys, muted, 13_dp));
    }
    if (!editor.models.is_null()) {
        if (editor.models.empty()) box->addView(text(ru::noModels, amber));
        else {
            box->addView(label(ru::available, 14_dp, ink, true));
            for (std::size_t i = 0; i < std::min(pageSize, editor.models.size()); ++i) {
                const auto name = editor.models.at(i).get<string>();
                box->addView(row({button(name, [this, name] { editor.model->setText(name); }), space()}));
            }
            box->addView(text(ru::selectModel, muted, 13_dp));
        }
    }
    auto actions = row({});
    if (!editor.managed) {
        // An unsaved profile is checked through stdin; administrators' profiles are checked by id after saving keys.
        actions->addView(button(ru::probe, [this] {
            auto profile = editedProfile(false);
            if (!profile || !addCredentials(*profile)) return;
            request({"probe"}, [this](Json result) {
                editor.models = std::move(result.at("models"));
                dirty = true;
            }, profile->dump(), ru::probeFailed);
        }));
    }
    actions->addView(space());
    actions->addView(button(ru::saveConnection, [this] {
        auto profile = editedProfile(true);
        if (!profile || !addCredentials(*profile)) return;
        request({"configure"}, [this](Json result) {
            profileId = field(result, "id");
            editor = {};
            go(Page::launch);
        }, profile->dump(), ru::saveFailed);
    }, Tone::primary));
    box->addView(actions);
}

void Window::present(const char* title, AColor color, const Box& info, const Box& actions) {
    info->setCustomStyle({Expanding{1, 0}, LayoutSpacing{10_dp}});
    auto band = row({icon("logo.svg", 34_dp), heading(title, 19_dp, white)});
    band->setCustomStyle({Expanding{1, 0}, LayoutSpacing{14_dp}, Padding{14_dp, 22_dp}, BackgroundSolid{color}});
    auto main = column({info, actions}, 16_dp);
    main->setCustomStyle({Expanding{}, LayoutSpacing{16_dp}, Padding{18_dp, 22_dp}});
    auto content = column({band, main}, 0);
    // A fixed width makes the text wrap; the height follows the contents.
    content->setCustomStyle({FixedSize{610_dp, {}}, LayoutSpacing{0}, Padding{0}, BackgroundSolid{white},
                             Border{1_dp, color}});
    alert = _new<AWindow>(AWindow::Init{
        .title = ru::alertTitle,
        .width = 610_dp,
        .height = 200_dp,
        .parent = AWindow::Init::Parent{.window = *this, .modal = true},
        .decoration = AWindow::Init::DecorationDefault{.buttons = {.minimize = false, .maximize = false}},
        .resizable = false,
    });
    alert->setContents(content);
    alert->show();
    alert->setPosition(getWindowPosition() + (getSize() - alert->getSize()) / 2);
}

void Window::showIntervention(const Json& s) {
    const auto& intervention = s.at("intervention");
    alertId = field(s, "id");
    alertRevision = field(intervention, "revision");
    alertIntervention = true;
    auto info = column({detail(projectLabel(s), muted)}, 9_dp);
    interventionDetails(info, intervention, 8);
    info->addView(text(ru::interventionHelp, muted));
    auto actions = row({space(), button(ru::denyOperation, [this, s] {
        alert->close();
        intervene(s, "deny");
    }, Tone::danger), button(ru::allowCopy, [this, s] {
        alert->close();
        intervene(s, "allow");
    }, Tone::primary)});
    present(ru::interventionTitle, amber, info, actions);
}

void Window::showAlert(const Json& s, bool proposal) {
    alertId = field(s, "id");
    alertRevision = field(s, "revision");
    alertIntervention = false;
    const bool push = s.value("gitPushDenied", false);
    const auto& changes = s.at("changes");
    const auto restricted = static_cast<size_t>(std::count_if(changes.begin(), changes.end(),
        [](const auto& c) { return c.at("rule") != "employee"; }));
    const bool canSelect = proposal && restricted < changes.size();
    const auto title = canSelect ? ru::alertQuestion : proposal ? ru::alertBlocked : push ? ru::gitPush :
                       s.value("inferenceDenied", false) ? ru::policyBlock : ru::launchFailed;
    auto info = column({detail(projectLabel(s), muted)}, 9_dp);
    auto actions = row({button(proposal ? ru::later : ru::close, [this] { alert->close(); }), space()});
    if (proposal) {
        if (s.at("denied")) info->addView(text(ru::denial, green));
        info->addView(heading(ru::detected, 15_dp));
        for (const auto* kind : {"delete", "truncate", "replace", "edit", "add"}) {
            size_t files = 0, dirs = 0;
            string example;
            for (const auto& c : changes) {
                if (c.at("kind") != kind) continue;
                if (example.empty() || (!files && c.at("type") == "file")) example = field(c, "path");
                if (c.at("type") == "file") ++files;
                else ++dirs;
            }
            if (files + dirs == 0) continue;
            string totals;
            if (files) totals += ru::files + ru::count(files);
            if (dirs) totals += (files ? "     " : "") + string(ru::dirs) + ru::count(dirs);
            if (files + dirs > 1) example += "  " + string(ru::more) + ru::count(files + dirs - 1);
            const auto color = std::string_view(kind) == "add" || std::string_view(kind) == "edit" ? green : amber;
            info->addView(column({row({heading(ru::kind(kind), 15_dp, color), space(), label(totals)}),
                                  detail(example, muted)}, 3_dp));
        }
        if (s.value("gitMetadataDenied", false)) info->addView(text(ru::gitLocked, red));
        if (restricted) info->addView(text(ru::restricted + ru::count(restricted), red));
        info->addView(text(canSelect ? ru::allowHelp : ru::prohibited, muted));
        actions->addView(button(ru::disallow, [this, id = alertId, revision = alertRevision] {
            alert->close();
            sessionCommand({"decide", id, revision});
        }, Tone::danger));
        if (canSelect) {
            actions->addView(button(ru::allow, [this, id = alertId] {
                alert->close();
                returnPage = Page::sessions;
                openSession(id);
            }, Tone::primary));
        }
    } else {
        info->addView(detail(push ? string(ru::gitReason) :
                             s.value("inferenceDenied", false) ? string(ru::inferenceDenied) : ru::message(field(s, "message")), red));
        actions->addView(button(ru::open, [this, id = alertId] {
            alert->close();
            returnPage = Page::sessions;
            openSession(id);
        }, Tone::primary));
    }
    // At most five change groups and three notes: the window grows to fit them.
    present(title, canSelect ? navy : red, info, actions);
}

void Window::pathList(const Box& body, const char* title, const Json& paths, std::size_t& offset) {
    auto box = card({heading(title + ru::count(paths.size()), 16_dp)});
    pager(box, offset, paths.size());
    for (auto i = offset; i < std::min(offset + pageSize, paths.size()); ++i) {
        box->addView(detail(paths.at(i).get_ref<const string&>()));
    }
    body->addView(box);
}

void Window::sessionPage(const Box& body, const Json& s) {
    const auto& state = field(s, "state");
    auto back = button(ru::back, [this] { go(returnPage); });
    auto summary = card({row({back, heading(statusText(s), 18_dp, stateColor(state)), space(),
                              label(timestamp(field(s, "created")), 12_dp, muted)}),
                         detail(projectLabel(s)),
                         detail(ru::session + review.id, muted)});
    body->addView(summary);
    if (s.at("denied")) summary->addView(text(ru::denial, green));
    else if (s.at("demo") == "delete" && !active(s)) summary->addView(text(ru::notVerified, amber));
    const bool omp = s.at("agent") == "omp";
    if (omp && s.contains("model")) {
        auto model = row({detail(string(ru::model) + ": " + field(s, "model"), muted)});
        // A live session reports its connection; a starting one has none yet, a finished one none left.
        if (state == "running" || state == "intervention" || state == "paused") {
            const bool online = s.value("connection", "") == "connected";
            model->addView(pill(online ? ru::modelOnline : ru::modelOffline, online ? green : amber,
                                online ? greenTint : amberTint));
        }
        summary->addView(model);
    }
    if (s.value("gitPushDenied", false)) summary->addView(text(ru::gitReason, red));
    else if (s.value("inferenceDenied", false)) summary->addView(text(ru::inferenceDenied, red));
    else if (!field(s, "message").empty()) {
        summary->addView(detail(ru::details + ru::message(field(s, "message")), state == "paused" ? amber : red));
        // Only a session refused for missing isolation carries a fix.
        if (const auto fix = s.value("fix", string()); !fix.empty()) summary->addView(detail(ru::hostFix + fix, muted));
    }
    if (s.value("gitMetadataDenied", false)) summary->addView(text(ru::gitLocked, red));
    if (active(s)) {
        summary->addView(text(omp ? ru::terminalActive : ru::persist, muted));
        auto actions = row({});
        if (omp && state == "running") {
            actions->addView(button(ru::finish, [this] { sessionCommand({"finish", review.id}); }, Tone::primary));
        }
        actions->addView(button(ru::stop, [this] { sessionCommand({"stop", review.id}); }, Tone::danger));
        actions->addView(space());
        summary->addView(actions);
    } else if (state == "intervention") {
        auto box = card({}, amberTint);
        interventionDetails(box, s.at("intervention"), 20);
        box->addView(text(ru::interventionHelp));
        box->addView(row({button(ru::denyOperation, [this, s] { intervene(s, "deny"); }, Tone::danger), space(),
                          button(ru::allowCopy, [this, s] { intervene(s, "allow"); }, Tone::primary)}));
        body->addView(box);
    } else if (state == "paused") {
        summary->addView(text(ru::pausedHelp, muted));
        summary->addView(row({button(ru::resume, [this] { terminalCommand({"resume", review.id}); }, Tone::primary),
                              button(ru::finish, [this] { sessionCommand({"finish", review.id}); }), space()}));
    }
    if (state == "rejected" || state == "stopped") {
        summary->addView(text(ru::untouched, green));
    }
    if (state == "interrupted" || state == "conflict" || state == "applying") {
        summary->addView(text(ru::uncertain, amber));
        if (s.contains("uncertain") && !field(s, "uncertain").empty()) {
            summary->addView(detail(ru::unknownPath + field(s, "uncertain"), red));
        }
        if (s.contains("pending") && !s.at("pending").empty()) {
            pathList(body, ru::pending, s.at("pending"), review.pendingOffset);
        }
    }
    if (state == "applied" || !s.at("committed").empty()) {
        pathList(body, ru::committed, s.at("committed"), review.committedOffset);
    }
    if (state != "review") return;

    const auto& changes = s.at("changes");
    const auto deleted = std::count_if(changes.begin(), changes.end(), [](const auto& c) {
        return c.at("kind") == "delete" && c.at("type") == "file";
    });
    summary->addView(text(deleted ? ru::deletion(deleted) :
                          ru::proposed + ru::count(changes.size()) + ". " + ru::untouched, deleted ? amber : green, 16_dp));
    auto reject = button(ru::reject, [this] {
        review.rejecting = true;
        page = Page::confirm;
        dirty = true;
    }, Tone::danger);
    auto apply = button(ru::apply + string("  ") + ru::count(review.selected.size()), [this] {
        review.rejecting = false;
        review.committedOffset = 0;
        page = Page::confirm;
        dirty = true;
    }, Tone::primary);
    apply->setEnabled(!review.selected.empty());
    summary->addView(row({reject, space(), apply}));
    if (std::any_of(changes.begin(), changes.end(), [](const auto& c) { return c.at("type") == "directory"; })) {
        summary->addView(text(ru::related, muted, 13_dp));
    }
    for (const auto* kind : changeKinds) changeGroup(body, changes, kind, apply);
}

void Window::changeGroup(const Box& body, const Json& changes, const string& kind, const _<AButton>& apply) {
    std::size_t count = 0, files = 0;
    for (const auto& c : changes) {
        if (c.at("kind") != kind) continue;
        ++count;
        if (c.at("type") == "file") ++files;
    }
    if (!count) return;
    const bool expanded = review.expanded == kind;
    const auto color = kind == "edit" || kind == "add" ? green : amber;
    auto toggle = button(expanded ? ru::collapse : ru::expand, [this, kind, expanded] {
        review.expanded = expanded ? "" : kind;
        review.offset = 0;
        dirty = true;
    });
    auto group = card({row({heading(ru::kind(kind), 16_dp, color), space(), label(ru::files + ru::count(files)),
                            label(ru::dirs + ru::count(count - files)), toggle})});
    body->addView(group);
    if (!expanded) return;
    pager(group, review.offset, count);
    std::size_t shown = 0;
    for (std::size_t index = 0; index < changes.size(); ++index) {
        const auto& c = changes[index];
        if (c.at("kind") != kind) continue;
        if (shown++ < review.offset) continue;
        if (shown > review.offset + pageSize) break;
        const auto& path = field(c, "path");
        const auto& rule = field(c, "rule");
        auto check = _new<ACheckBox>();
        check->checked() = review.selected.contains(path);
        check->setEnabled(rule == "employee");
        connect(check->checked().changed, this, [this, path, apply](bool value) {
            if (value) review.selected.insert(path);
            else review.selected.erase(path);
            apply->setEnabled(!review.selected.empty());
            apply->setText(AString(ru::apply + string("  ") + ru::count(review.selected.size())));
        });
        auto compare = button(ru::compare, [this, path, index] {
            request({"preview", review.id, path}, [this, index](Json result) {
                review.previewIndex = index;
                review.previewOffset = 0;
                review.preview = std::move(result);
                page = Page::preview;
                dirty = true;
            });
        });
        auto info = column({detail(path)}, 3_dp);
        string metadata;
        if (c.at("type") == "directory") metadata = ru::directory;
        else {
            auto size = [&c](const char* key) {
                return c.at(key).is_null() ? string(ru::absent) : ru::count(c.at(key).get<std::size_t>()) + ru::bytes;
            };
            metadata = size("before") + "  /  " + size("after");
        }
        if (rule != "employee") metadata += "   /   " + ru::rule(rule);
        info->addView(label(metadata, 12_dp, rule == "employee" ? muted : red));
        group->addView(row({check, info, compare}));
    }
}

void Window::previewPage(const Box& body, const Json& s) {
    const auto& change = s.at("changes").at(review.previewIndex);
    auto back = button(ru::back, [this] { page = Page::session; dirty = true; });
    body->addView(row({back, detail(ru::kind(field(change, "kind")) + "   /   " + field(change, "path"))}));
    const auto& before = field(review.preview, "before");
    const auto& after = field(review.preview, "after");
    if (before != after) {
        const auto mismatch = std::mismatch(before.begin(), before.end(), after.begin(), after.end());
        auto line = 1 + std::count(before.begin(), mismatch.first, '\n');
        body->addView(label(ru::difference + ru::count(line), 15_dp, amber));
    }
    // Render bounded slices of plain text. Never interpret agent-controlled markup.
    constexpr std::size_t chunk = 2048;
    const auto length = std::max(before.size(), after.size());
    if (length > chunk) {
        auto prev = button(ru::previous, [this] { review.previewOffset -= chunk; dirty = true; });
        auto next = button(ru::next, [this] { review.previewOffset += chunk; dirty = true; });
        prev->setEnabled(review.previewOffset != 0);
        next->setEnabled(review.previewOffset + chunk < length);
        body->addView(row({prev, label(ru::count(review.previewOffset / chunk + 1) + " / " + ru::count((length + chunk - 1) / chunk)), next, space()}));
    }
    auto pane = [&](const char* title, const char* key, const string& contents, AColor color) {
        auto boundary = [&](std::size_t pos) {
            while (pos < contents.size() && (contents[pos] & 0xc0) == 0x80) ++pos;
            return std::min(contents.size(), pos);
        };
        auto begin = boundary(review.previewOffset);
        auto value = contents.substr(begin, boundary(review.previewOffset + chunk) - begin);
        if (contents.empty()) value = change.at(key).is_null() ? ru::absent : ru::blank;
        return card({heading(title, 16_dp), detail(value)}, color);
    };
    body->addView(row({pane(ru::before, "before", before, white), pane(ru::after, "after", after, greenTint)}));
    body->addView(text(ru::previewLimit, muted, 13_dp));
}

void Window::confirmPage(const Box& body, const Json& s) {
    auto box = card({detail(projectLabel(s)), detail(ru::session + review.id, muted)});
    body->addView(box);
    if (review.rejecting) {
        box->addView(text(ru::confirmReject));
    } else {
        box->addView(text(ru::confirmApply + string(": ") + ru::count(review.selected.size()), green, 16_dp));
        box->addView(text(ru::rest + ru::count(s.at("changes").size() - review.selected.size()), amber));
        pager(box, review.committedOffset, review.selected.size());
        std::size_t n = 0;
        for (const auto& item : s.at("changes")) {
            const auto& path = field(item, "path");
            if (!review.selected.contains(path)) continue;
            if (n++ < review.committedOffset) continue;
            if (n > review.committedOffset + pageSize) break;
            box->addView(detail(ru::kind(field(item, "kind")) + "   /   " + path));
        }
    }
    auto back = button(ru::back, [this] { page = Page::session; dirty = true; });
    auto confirm = button(review.rejecting ? ru::reject : ru::confirmApply, [this] {
        Command command{"decide", review.id, review.revision};
        if (!review.rejecting) command.insert(command.end(), review.selected.begin(), review.selected.end());
        sessionCommand(std::move(command));
    }, review.rejecting ? Tone::danger : Tone::primary);
    box->addView(row({back, space(), confirm}));
}

} // namespace

_<AWindow> mainWindow(Backend backend) {
    return _new<Window>(std::move(backend));
}
} // namespace desktop
