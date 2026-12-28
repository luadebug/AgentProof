#include "MainWindow.h"
#include "ConfigWatch.hpp"
#include <AUI/Platform/AClipboard.h>
#include "diff.hpp"
#include "journal.hpp"
#include "ru.hpp"
#include "tree.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <future>
#include <optional>
#include <set>
#include <sstream>
#include <string_view>

#include "views.hpp"
#include <AUI/Common/ATimer.h>
#include <AUI/Thread/AAsyncHolder.h>
#include <AUI/Platform/ADesktop.h>
#include <AUI/Platform/ADragNDrop.h>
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

// The time of an event, or the span of a merged one: «21:23:08 - 21:25:15 UTC».
string span(const Json& e) {
    const auto& last = field(e, "time");
    const auto& first = e.contains("first") ? field(e, "first") : last;
    const auto from = first.substr(11, 8), to = last.substr(11, 8);
    return (from == to ? to : from + " - " + to) + " UTC";
}

// Kinds of changes in display order.
constexpr std::array<const char*, 5> changeKinds{"edit", "add", "truncate", "replace", "delete"};

string projectName(const Json& doc) {
    if (!field(doc, "demo").empty()) return ru::fixture;
    const auto& path = field(doc, "project");
    return path.substr(path.find_last_of("/\\") + 1);
}

// The employee may select a change that needs no stronger decision; a file that steers agents is compared first.
bool unread(const Json& change) { return change.value("control", false) && !change.value("previewed", false); }
bool allowed(const Json& change) {
    const auto& rule = field(change, "rule");
    return rule == "employee" || (rule == "risk" && change.value("accepted", false));
}

std::vector<tree::Change> changesOf(const Json& changes) {
    std::vector<tree::Change> result;
    result.reserve(changes.size());
    for (const auto& c : changes)
        result.push_back({field(c, "path"), field(c, "kind"), c.at("type") == "directory",
                          c.contains("rule") && allowed(c) && !unread(c)}); // an applied change has no rule any more
    return result;
}

string statusText(const Json& doc) {
    if (doc.value("gitPushDenied", false) || doc.value("inferenceDenied", false)) return ru::policyBlock;
    return ru::state(field(doc, "state"));
}

bool active(const Json& doc) {
    return doc.at("state") == "starting" || doc.at("state") == "running";
}

// While the agent can still work, the employee may look into its copy and add files.
bool holdsFiles(const Json& doc) {
    const auto& state = doc.at("state");
    return doc.value("interactive", false) && (active(doc) || state == "intervention" || state == "paused");
}

// The files of a drag. A desktop on X11 sends percent-encoded URLs, the other systems plain paths.
std::vector<string> droppedFiles(const AMimedData& data) {
    std::vector<string> files;
    const auto urls = data.urls();
    if (!urls) return files;
    for (const auto& url : *urls) {
        if (url.schema() != "file") continue;
        auto path = url.path().toStdString();
#ifdef __linux__
        string plain;
        for (std::size_t i = 0; i < path.size(); ++i) {
            unsigned char byte = 0;
            const auto* digits = path.data() + i + 1;
            if (path[i] == '%' && i + 2 < path.size() && std::from_chars(digits, digits + 2, byte, 16).ptr == digits + 2) {
                plain += static_cast<char>(byte);
                i += 2;
            } else {
                plain += path[i];
            }
        }
        path = std::move(plain);
        path.erase(0, std::min(path.find('/'), path.size())); // file://localhost/...
#endif
        if (!path.empty()) files.push_back(std::move(path));
    }
    return files;
}

// The program that `open` starts for a file (endpoint/platform/linux/isolation.cpp, viewer).
const char* programFor(const string& path) {
    auto suffix = path.substr(std::min(path.rfind('.'), path.size()));
    for (auto& c : suffix) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    for (const auto* office : {".doc", ".docx", ".docm", ".odt", ".rtf", ".xls", ".xlsx", ".xlsm", ".ods", ".csv",
                               ".ppt", ".pptx", ".pptm", ".odp"})
        if (suffix == office) return ru::openOffice;
    return suffix == ".pdf" ? ru::openBrowser : ru::openEditor;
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

// «MCP-сервер «helper»». Findings saved before the scanner named objects fall back to the family and the file.
string subjectOf(const Json& hit) {
    const auto& path = field(hit, "path");
    return ru::subject(hit.value("object", field(hit, "family")), hit.value("name", path.substr(path.rfind('/') + 1)));
}

// One line of the dialog's summary: the object, its file and every distinct cause.
string summaryLine(const Json& hit) {
    auto line = subjectOf(hit);
    const auto relative = hit.value("relative", string{});
    if (!relative.empty() && relative != hit.value("name", string{})) line += " (" + relative + ")";
    std::vector<string> causes;
    for (const auto& issue : hit.at("hits")) {
        auto cause = ru::cause(field(issue, "rule"));
        if (std::find(causes.begin(), causes.end(), cause) == causes.end()) causes.push_back(std::move(cause));
    }
    if (causes.empty()) causes.push_back(ru::cause(""));
    for (std::size_t i = 0; i < causes.size(); ++i) line += (i ? "; " : ": ") + causes[i];
    return line;
}

// A muted caption in a fixed column beside its lines, as in a property sheet.
Box captioned(const char* caption, Views lines) {
    auto name = container<AVerticalLayout>({label(caption, 12_dp, muted)});
    name->setCustomStyle({FixedSize{96_dp, {}}, Padding{1_dp, 0, 0}});
    return row({name, column(std::move(lines), 4_dp)}, 12_dp);
}

// A finding as a card: what the object is, why it is dangerous, what the agent would do and the exact text.
Box evidence(const Json& hit) {
    const bool danger = hit.at("level") == "danger";
    const auto object = hit.value("object", field(hit, "family"));
    const auto name = hit.value("name", string{});
    auto box = column({}, 7_dp);
    box->addView(row({detail(subjectOf(hit), ink, true, 15_dp),
                      danger ? pill(ru::danger, red, redTint) : pill(ru::unreviewed, amber, amberTint)}));
    auto about = field(hit, "harness");
    if (const auto entry = hit.value("entry", string{}); !entry.empty()) about += "  ·  " + entry;
    for (std::size_t i = 0; i < hit.at("rules").size(); ++i)
        about += (i ? ", " : "  ·  " + string(ru::configRules)) + hit.at("rules").at(i).get_ref<const string&>();
    box->addView(detail(about, muted, false, 12_dp));
    if (hit.contains("recurrence")) box->addView(label(ru::configRecurrence, 13_dp, red, true));
    if (!danger) box->addView(text(ru::configUnreviewed));
    // Rules often agree on one command: say each reason, consequence and excerpt once.
    std::vector<string> reasons, effects, shown;
    auto once = [](std::vector<string>& list, string value) {
        if (std::find(list.begin(), list.end(), value) != list.end()) return false;
        list.push_back(std::move(value));
        return true;
    };
    Views reasonLines, effectLines, code;
    for (const auto& issue : hit.at("hits")) {
        if (once(reasons, field(issue, "reason"))) reasonLines << text(reasons.back());
        if (once(effects, ru::consequence(field(issue, "rule"), object, name)))
            effectLines << detail(effects.back(), ink, true);
        const auto excerpt = issue.value("excerpt", string{});
        if (excerpt.empty() || std::any_of(shown.begin(), shown.end(), [&](const string& s) {
                return s.find(excerpt) != string::npos;
            })) continue;
        shown.push_back(excerpt);
        const auto number = issue.value("line", 0);
        Views parts;
        if (number) parts << label(ru::configLine + ru::count(number), 12_dp, muted);
        parts << detail(excerpt);
        auto block = row(std::move(parts));
        block->setCustomStyle({Expanding{1, 0}, BackgroundSolid{canvas}, Padding{8_dp, 10_dp}, LayoutSpacing{12_dp},
                               BorderRadius{3_dp}});
        code << block;
    }
    if (!reasonLines.empty()) box->addView(captioned(ru::configReason, std::move(reasonLines)));
    if (!effectLines.empty()) box->addView(captioned(ru::configEffect, std::move(effectLines)));
    for (auto& block : code) box->addView(block);
    return box;
}

// What an agent stopped on: the operation, the number of files and up to `limit` of the sample paths.
void interventionDetails(const Box& box, const Json& intervention, std::size_t limit) {
    const auto count = intervention.at("count").get<std::size_t>();
    const auto& kind = field(intervention, "kind");
    if (kind == "phrase") {
        auto quote = column({detail(field(intervention, "text"))});
        quote->setCustomStyle({Expanding{1, 0}, BackgroundSolid{canvas}, Padding{8_dp, 10_dp}, BorderRadius{3_dp}});
        box->addView(heading(ru::phraseHeading, 15_dp, amber));
        box->addView(quote);
        box->addView(captioned(ru::configReason, {text(field(intervention, "reason"))}));
        return;
    }
    if (kind == "space") {
        box->addView(heading(ru::spaceHeading, 15_dp, amber));
        box->addView(text(ru::spaceNow(intervention.at("size_mib").get<std::size_t>(),
                                       intervention.at("next_mib").get<std::size_t>())));
        return;
    }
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
    if (kind == "instructions") {
        for (const auto& hit : intervention.at("findings")) box->addView(evidence(hit));
    }
    box->addView(text(ru::series(kind), muted, 13_dp));
}

// The wording of the question an agent waits on, for the dialog and for the page of the session.
struct Question {
    const char* title = ru::interventionTitle;
    const char* help = ru::interventionHelp;
    string deny = ru::denyOperation;
    string allow = ru::allowCopy;
    bool always = false;
};

Question question(const Json& intervention) {
    const auto& kind = field(intervention, "kind");
    if (kind == "phrase") return {ru::phraseTitle, ru::phraseHelp, ru::phraseDeny, ru::phraseAllow, true};
    if (kind == "space")
        return {ru::spaceTitle, ru::spaceHelp, ru::denyOperation,
                ru::spaceGrow(intervention.at("next_mib").get<std::size_t>())};
    return {};
}

// Decisions about a text for the model or about more space, not about files: their count is always one.
bool aboutPhrase(const Json& event) { return event.value("kind", string{}) == "phrase"; }
bool aboutSpace(const Json& event) { return event.value("kind", string{}) == "space"; }
bool countsFiles(const Json& event) { return event.contains("count") && !aboutPhrase(event) && !aboutSpace(event); }

// A secret that never entered the container: programs look for optional files like .env at every start.
bool notGiven(const Json& event) { return event.at("action") == "credential" && event.at("outcome") == "denied"; }

string eventName(const Json& event) {
    if (event.at("outcome") == "absent") return ru::keysTitle;
    return aboutPhrase(event) ? ru::phraseTitle : ru::event(aboutSpace(event) ? "space" : field(event, "action"));
}

string eventResult(const Json& event) {
    const auto& outcome = field(event, "outcome");
    const bool allowed = outcome == "allowed";
    if (aboutPhrase(event)) return allowed ? ru::phraseAllowed : ru::phraseDenied;
    if (aboutSpace(event)) return allowed ? ru::spaceAdded : ru::spaceKept;
    if (notGiven(event)) return ru::notGiven;
    return ru::event(outcome);
}

struct Review {
    string id;
    string revision;
    std::size_t carried = 0;            // changes that are already in the original
    std::set<string> selected;
    std::set<string> implied;           // folders selected only for their files
    std::set<string> closed;            // folders of the tree
    std::size_t offset = 0;             // of the tree
    bool rejecting = false;
    bool untouched = true;              // no change was compared yet
    std::size_t opened = tree::none;    // the change that is compared
    std::size_t previewPage = 0;
    std::size_t committedOffset = 0;
    std::size_t pendingOffset = 0;
    Json preview;
    diff::Diff difference;
};

// The sign and the colour of a change, as in Git.
struct Look { const char* sign; AColor color; };
Look look(std::string_view kind) {
    if (kind == "add") return {"+", green};
    if (kind == "edit" || kind == "replace") return {"~", amber};
    if (kind == "delete" || kind == "truncate") return {"\u2212", red};
    return {"", green};
}

// «~ Изменено: 2   + Новых: 1».
Box legend(const std::vector<tree::Change>& changes) {
    auto box = row({}, 18_dp);
    for (const auto* kind : changeKinds) {
        const auto count = std::count_if(changes.begin(), changes.end(), [kind](const auto& c) { return c.kind == kind; });
        if (!count) continue;
        const auto [sign, color] = look(kind);
        box->addView(label(string(sign) + " " + ru::tally(kind) + ru::count(count), 13_dp, color, true));
    }
    box->addView(space());
    return box;
}

// The part of a tree row that reads the same everywhere: the place in the tree, the sign, the name and the word.
Box treeRow(const tree::Row& entry, const tree::Change* change, Views lines, _<AView> arrow, const string& note, AColor noteColor) {
    auto box = row({}, 7_dp);
    // The arrow of a folder takes the place of one step.
    if (const auto steps = entry.depth - (arrow ? 1 : 0)) {
        auto indent = container<AStackedLayout>({});
        indent->setCustomStyle({FixedSize{18_dp * float(steps), 1_dp}, Margin{0}});
        box->addView(indent);
    }
    if (arrow) box->addView(middle(arrow));
    box->addView(middle(icon(entry.folder ? "folder.svg" : "file.svg", 16_dp)));
    if (change && *look(change->kind).sign) {
        auto sign = label(look(change->kind).sign, 14_dp, look(change->kind).color, true);
        sign->setCustomStyle({font(true), TextColor{look(change->kind).color}, FontSize{14_dp}, FixedSize{11_dp, {}},
                              ATextAlign::CENTER, Margin{0}, Padding{0}});
        box->addView(middle(sign));
    }
    // A long name wraps, and the words after the names stand in one column.
    auto name = middle(column(std::move(lines), 2_dp));
    name->setCustomStyle({Expanding{1, 0}});
    box->addView(name);
    if (!note.empty()) box->addView(middle(label(note, 12_dp, noteColor)));
    return box;
}

string changeWord(const tree::Change& change) { return ru::changed(change.kind, change.folder); }

// A tree to read: in the notice, before the decision and after it.
Box readTree(const string& project, const std::vector<tree::Change>& changes, std::size_t offset, std::size_t limit,
             bool applied = false) {
    const auto rows = tree::rows(project, changes);
    auto box = column({}, 7_dp);
    for (auto i = offset; i < std::min(rows.size(), offset + limit); ++i) {
        const auto* change = rows[i].change == tree::none ? nullptr : &changes[rows[i].change];
        const auto color = change ? applied ? green : look(change->kind).color : ink;
        box->addView(treeRow(rows[i], change, {detail(rows[i].name, color, !i)}, nullptr,
                             change ? changeWord(*change) : string{}, applied ? muted : color));
    }
    return box;
}

// Contents of a pane start at its top.
Box filled(const Box& contents) {
    auto box = column({contents, space()}, 0);
    box->setCustomStyle({Expanding{1, 1}, LayoutSpacing{0}});
    return box;
}

// A scrolling part of a page. It asks for a modest height and takes what the window leaves, whatever it holds.
class Pane final : public AScrollArea {
public:
    explicit Pane(float share) {
        setCustomStyle({Expanding{share, 1}, BackgroundSolid{canvas}, Border{1_dp, line}, BorderRadius{3_dp}, Padding{1_dp},
                        ScrollbarAppearance(ScrollbarAppearance::ON_DEMAND, ScrollbarAppearance::NEVER)});
    }
    glm::ivec2 onIntrinsicMeasure(AConstraints constraints) override {
        const int height = std::max<int>(constraints.minBlock, 300_dp);
        return {std::max(constraints.minInline, 0),
                constraints.isUnlimitedBlock() ? height : std::min(height, constraints.maxBlock)};
    }
    AMinMaxAxis onComputeIntrinsicMinMaxAxis(int) override { return {.min = 0, .max = 0}; }
};

// Fields of the connection editor live across renders, so typed values survive a re-render of the page.
struct Editor {
    bool managed = false;
    bool existing = false;
    string id;
    string auth = "cloudflare";
    Json profile;
    Json models;
    Box answer; // the drawn models
    _<ATextField> name = named(input(), "#name");
    _<ATextField> host = named(input(), "#host");
    _<ATextField> port = named(input(), "#port");
    _<ATextField> model = named(input(), "#model");
    _<ATextField> token = named(input(), "#token", true);
    _<ATextField> clientId = named(input(), "#client-id", true);
    _<ATextField> clientSecret = named(input(), "#client-secret", true);

    // What the models were asked from.
    string address() const {
        string result = auth;
        for (const auto& view : {host, port, token, clientId, clientSecret}) result += "\n" + trimmed(view);
        return result;
    }
};

// The files of the session under review: one folder of the copy, or one open file.
struct Files {
    string folder;
    Json listing;
    string state;             // of the session when the page was drawn
    string opened;            // the path of the file shown instead of the folder
    string key;               // and of the held item it belongs to
    Json contents;
    std::size_t offset = 0;
    std::size_t textOffset = 0;
    Json notes = Json::array(); // what the last check found in files the agent did get
    std::vector<string> refused;
    std::size_t added = 0;
    bool over = false;        // a drag is above the window
};

enum class Page { overview, launch, connection, sessions, threats, events, session, files, confirm };
enum class Launch { agent, program, test };
struct Section { Page page; const char* name; const char* icon; };
constexpr Section sections[] = {
    {Page::overview, ru::overview, "nav-overview.svg"}, {Page::launch, ru::launch, "nav-launch.svg"},
    {Page::sessions, ru::sessions, "nav-sessions.svg"}, {Page::threats, ru::threats, "nav-threats.svg"},
    {Page::events, ru::history, "nav-events.svg"},
};

class Window final : public AWindow {
public:
    explicit Window(Backend backend) : AWindow(ru::title, 1050_dp, 730_dp), backend(std::move(backend)) {
        setSlotsCallsOnlyOnMyThread(true);
        ui::theme();
        setMinSize({int(960_dp), int(620_dp)});
        setIcon(IDrawable::fromUrl(asset("logo.svg"))->rasterize({64, 64}));
        setCustomStyle({Padding{0}, BackgroundSolid{canvas}});
        auto brand = row({icon("logo.svg", 24_dp), heading("AgentProof"), space()}, 8_dp);
        auto sidebar = column({brand, navigation, space(), label(ru::platform, 12_dp, muted)});
        sidebar->setCustomStyle({BackgroundSolid{canvas}, FixedSize{200_dp, {}}, Expanding{0, 1},
                                 Padding{14_dp, 10_dp}, LayoutSpacing{22_dp}, BorderRight{1_dp, line}});
        auto main = column({row({pageTitle, space(), busy, button(ru::refresh, [this] { refresh(); })}),
                            notices, viewport});
        main->setCustomStyle({Expanding{}, BackgroundSolid{surface}, Padding{18_dp, 24_dp}, LayoutSpacing{10_dp}});
        // Pages scroll vertically only, so text wraps to the window width.
        viewport->setCustomStyle({ScrollbarAppearance(ScrollbarAppearance::ON_DEMAND, ScrollbarAppearance::NEVER)});
        // The bar keeps a gap from the page; it takes the gap only while it is shown, so short pages keep their width.
        viewport->verticalScrollbar()->setCustomStyle({Margin{0, 0, 0, 12_dp}});
        setContents(container<AHorizontalLayout>({sidebar, main}));
        allowDragNDrop();
        connect(closed, this, [this] { removeDemo(); });
        // The status is about the checked address. Drawing the page again would interrupt the typing.
        connect(analyzerUrl->textChanging, this, [this] {
            analyzerStatus.clear();
            if (analyzerAnswer) analyzerAnswer->setVisibility(Visibility::GONE);
        });
        connect(timer->fired, this, [this] { tick(); });
        timer->start();
        refresh();
        tick();
    }

    bool onDragEnter(const ADragNDrop::EnterEvent& event) override {
        const auto* doc = connected ? current() : nullptr;
        if ((page != Page::files && page != Page::session) || alert || !doc || !holdsFiles(*doc) ||
            droppedFiles(event.data).empty()) return false;
        files.over = true;
        if (page == Page::files) dirty = true;
        return true;
    }

    void onDragLeave() override {
        if (std::exchange(files.over, false) && page == Page::files) dirty = true;
    }

    void onDragDrop(const ADragNDrop::DropEvent& event) override {
        onDragLeave();
        choose(droppedFiles(event.data));
    }

private:
    // Files that arrive while another command runs wait for it, together with those that already wait.
    void choose(std::vector<string> paths) {
        filesWaited |= operation.valid();
        std::move(paths.begin(), paths.end(), std::back_inserter(chosenFiles));
    }

    // The project of the settings test holds malicious files: an agent without AgentProof must not find them later.
    void removeDemo() {
        const std::filesystem::path project(std::u8string(demoProject.begin(), demoProject.end()));
        std::error_code ignored; // The next start removes what is left.
        if (project.filename().string().starts_with("agentproof-config-demo-")) std::filesystem::remove_all(project, ignored);
    }

    Backend backend;
    string demoProject;
    _<ATimer> timer = _new<ATimer>(100ms);
    Box navigation = column({}, 4_dp);
    Box notices = column({}, 5_dp);
    _<ALabel> pageTitle = heading("", 20_dp);
    _<ALabel> busy = label("", 13_dp, muted);
    _<AScrollArea> viewport = AScrollArea::Builder().withExpanding().build();
    Page page = Page::overview;
    Page returnPage = Page::overview;
    Launch launchTab = Launch::agent;
    Json inventory;
    std::unique_ptr<ConfigWatch> watch = std::make_unique<ConfigWatch>();
    Json watched = Json::array(); // the directories it watches
    Clock::time_point nextScan{};
    std::future<Json> hostScan;
    bool ignoreScan = false;
    Json findings = Json::array();
    Json quarantine = Json::array();
    Json baseline = Json::array();
    Json newHost = Json::array();
    bool hostChecked = false;
    bool vaultTab = false;
    bool configOpen = false;
    Command retryLaunch;
    string configRoot;
    Json pendingConfigs = Json::array();
    Box configBody;
    Box configFooter;
    _<AScrollArea> configScroll;
    _<AView> scrollTarget;                // shown at the top of configScroll once the dialog is laid out
    std::size_t configTarget = SIZE_MAX;  // the finding chosen in the summary
    string configMessage;
    string openedText;
    std::size_t textOffset = 0;
    std::size_t configOffset = 0;
    bool readingConfig = false;
    string confirmAction;
    Json confirmHit;
    string scanFailure;
    Json connections;
    Json models;
    string profileId;
    Editor editor;
    // The analysis model: the endpoint keeps its keys, the window only names the connection they come from.
    Json analyzer;
    string analyzerKey;
    _<ATextField> analyzerUrl = named(input(), "#analyzer-url");
    string analyzerStatus;
    _<AView> analyzerAnswer; // the drawn status
    AColor analyzerColor = muted;
    bool analyzerAsked = false; // the running command is the block's own: its failure is shown there
    _<ATextField> agentProject = named(input(), "#project");
    _<ATextField> programProject = named(input(), "#program-project");
    _<ATextField> programPath = named(input(), "#program");
    _<ATextArea> programArgs = _new<ATextArea>();
    _<AScrollArea> programArgsPane = AScrollArea::Builder().withContents(programArgs).build();
    string launchedId;
    bool dirty = true;
    bool navDirty = true;
    bool connected = false;
    std::size_t pageOffset = 0;
    std::size_t pendingCount = 0;
    Review review;
    _<Pane> treePane = _new<Pane>(4.f);
    _<Pane> comparePane = _new<Pane>(5.f);
    Json sessions;
    Json events;
    Json policy;
    AAsyncHolder dialogs;
    Json storage;
    _<ATextField> spaceSize = named(input(), "#session-size");
    string spaceError;
    string chosenFolder; // picked in a dialog while another command may still run
    Files files;
    std::vector<string> chosenFiles; // dropped or picked in a dialog, likewise
    bool filesWaited = false;        // for a command that was running when they came
    std::future<Json> listing;
    string listed; // the folder it reads
    bool discardListing = false;
    Clock::time_point nextListing{};
    _<AWindow> alert;
    std::set<string> announced;
    string alertId;
    string alertRevision;  // empty when the dialog does not depend on the changes of its session
    string alertNotice;    // the key in `announced` of the notice that is open
    string alertKey;       // the same of any announced dialog
    string alertHeld;      // the version of the held file the dialog asks about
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
        if (!scanFailure.empty()) notices->addView(detail(scanFailure, red));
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
        if (std::exchange(files.added, 0)) dirty = true; // the good news was about the previous command
        failure.clear();
        notice();
        discardPoll = poll.valid();
        discardListing = listing.valid();
        failureText = failText ? failText : ru::error;
        privateInput = !inputText.empty();
        operation = std::async(std::launch::async, backend, std::move(command), std::move(inputText));
        onResult = std::move(receive);
        busy->setText(ru::wait);
        viewport->setEnabled(false);
        // A disabled view sends no signals, but the viewport must follow its scroll bar when a page is drawn meanwhile.
        viewport->verticalScrollbar()->setSignalsEnabled(true);
        navigation->setEnabled(false);
    }

    void refresh() {
        nextPoll = nextListing = {};
        if (page == Page::overview || page == Page::threats) nextScan = {};
        if (operation.valid()) return; // nothing would replace what is cleared below
        if (page == Page::events || page == Page::session) {
            request({"events"}, [this](Json value) { events = journal::merged(value); dirty = true; });
        } else if (page == Page::sessions) {
            showStorage({"storage"});
        } else if (page == Page::overview) {
            request({"policy"}, [this](Json value) {
                policy = std::move(value);
                dirty = true;
                request({"inventory"}, [this](Json found) { inventory = std::move(found); dirty = true; });
            });
        } else if (page == Page::launch && launchTab == Launch::agent) {
            models = nullptr;
            analyzerStatus.clear();
            dirty = true;
            request({"connections"}, [this](Json value) {
                connections = std::move(value);
                const auto& profiles = connections.at("profiles");
                if (std::none_of(profiles.begin(), profiles.end(), [this](const Json& p) { return p.at("id") == profileId; })) {
                    profileId = profiles.empty() ? string{} : field(profiles.front(), "id");
                }
                dirty = true;
                request({"analyzer", "show"}, [this](Json setting) {
                    // What the employee typed and has not saved yet stays.
                    const bool edited = !analyzer.is_null() && (trimmed(analyzerUrl) != field(analyzer, "url") ||
                                                                analyzerKey != field(analyzer, "connection"));
                    analyzer = std::move(setting);
                    dirty = true;
                    if (edited) return;
                    analyzerKey = field(analyzer, "connection");
                    analyzerUrl->setText(field(analyzer, "url"));
                });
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
            const bool scanner = std::exchange(analyzerAsked, false);
            try {
                receive(operation.get());
            } catch (const std::exception& e) {
                // A known endpoint message is a complete sentence; the generic hint goes only before unknown ones.
                const auto known = hidden ? std::nullopt : ru::known(e.what());
                failure = hidden ? message : known ? *known : message + e.what();
                if (const auto* refusal = dynamic_cast<const Refusal*>(&e); refusal && !hidden && !refusal->fix.empty())
                    failure += string("\n") + ru::hostFix + refusal->fix;
                if (scanner) {
                    analyzerStatus = std::exchange(failure, {});
                    analyzerColor = red;
                    dirty = true;
                } else if (configOpen) {
                    configMessage = failure;
                    failure.clear();
                    renderConfigs();
                }
                notice();
            }
            nextPoll = {};
        }
        if (!chosenFolder.empty() && !operation.valid()) showStorage({"storage", std::exchange(chosenFolder, {})});
        if (!chosenFiles.empty() && !operation.valid()) addFiles(std::exchange(chosenFiles, {}));
        pollFiles();
        if (poll.valid() && poll.wait_for(0ms) == std::future_status::ready) {
            if (discardPoll) {
                poll = {};
                discardPoll = false;
            } else {
                try {
                    auto observed = poll.get();
                    if (!connected || observed != sessions) {
                        sessions = std::move(observed);
                        const bool returned = !std::exchange(connected, true);
                        offline.clear();
                        notice();
                        updateSessions();
                        if (returned && page == Page::files) dirty = true; // the page showed the loss instead of the files
                    }
                } catch (const std::exception& e) {
                    connected = false;
                    offline = ru::disconnected + ru::message(e.what());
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
        if (alert && alert->isClosed()) {
            alert = nullptr;
            configOpen = false;
            configBody = configFooter = nullptr;
            // The settings test was cancelled: its threats are gone with its project.
            if (!demoProject.empty() && retryLaunch == configDemoCommand(demoProject)) {
                retryLaunch.clear();
                std::erase_if(findings.get_ref<Json::array_t&>(), [this](const Json& f) {
                    return f.at("scope") == "project" && f.at("root") == configRoot;
                });
                removeDemo();
                dirty = navDirty = true;
            }
        }
        pollConfigs();
        if (review.untouched && page == Page::session && !operation.valid()) compareFirst();
        if (navDirty) renderNav();
        if (dirty) render();
        if (checkAlerts && connected && !operation.valid() && !(alert && (alertIntervention || configOpen))) announce();
        if (!alert && !operation.valid() && !newHost.empty()) {
            showConfigs(std::move(newHost), {});
            newHost = Json::array();
        }
    }

    // Lists of a session that are announced again only when they grow.
    static constexpr const char* warnings[] = {"hidden_tools", "key_probes"};
    static string warningKey(const Json& s, const char* found) {
        return field(s, "id") + "/" + found + "/" + std::to_string(s.at(found).size());
    }

    static string interventionKey(const Json& s) {
        return field(s, "id") + "/intervention/" + field(s.at("intervention"), "revision");
    }

    // Closes the dialog without an answer. It comes back later while it still matters: the employee has not seen it to
    // the end.
    void dismiss() {
        announced.erase(alertKey);
        alert->close();
    }

    // An agent waiting on a dangerous operation is announced at once, on any page and over other notices.
    void announce() {
        for (const auto& s : sessions) {
            if (s.at("state") != "intervention" || !announced.insert(interventionKey(s)).second) continue;
            if (alert) dismiss();
            showIntervention(s);
            alertKey = interventionKey(s);
            return;
        }
        if (alert || files.over || page == Page::confirm) return;
        for (const auto& s : sessions) for (const auto* found : warnings) {
            if (!s.contains(found)) continue;
            auto key = warningKey(s, found);
            if (!announced.insert(key).second) continue;
            if (found == string("key_probes")) showKeyProbes(s);
            else showHiddenTools(s);
            alertNotice = alertKey = std::move(key);
            return;
        }
        checkAlerts = false;
        for (const auto& s : sessions) {
            const bool proposal = s.at("state") == "review" && !s.at("changes").empty();
            if (!proposal && s.at("state") != "failed" && s.at("state") != "interrupted") continue;
            if (!announced.insert(field(s, "id") + field(s, "state")).second) continue;
            showAlert(s, proposal);
            alertKey = field(s, "id") + field(s, "state");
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
            for (const auto& s : sessions)
                if (!active(s)) for (const auto* found : warnings)
                    if (s.contains(found)) announced.insert(warningKey(s, found));
            initialList = false;
        }
        if (alert && !configOpen && !alert->isClosed()) {
            const bool valid = connected && std::any_of(sessions.begin(), sessions.end(), [this](const auto& s) {
                if (s.at("id") != alertId) return false;
                if (alertIntervention) {
                    return s.at("state") == "intervention" && s.at("intervention").at("revision") == alertRevision;
                }
                const bool ended = s.at("state") == "failed" || s.at("state") == "interrupted";
                if (alertRevision.empty()) return !alertNotice.empty() || holdsFiles(s) || ended;
                return s.at("revision") == alertRevision && (s.at("state") == "review" || ended);
            });
            if (!valid) dismiss();
        }
        pendingCount = std::count_if(sessions.begin(), sessions.end(), [](const Json& s) {
            return s.at("state") == "review" || s.at("state") == "intervention";
        });
        navDirty = true;
        if (page == Page::launch || page == Page::connection || page == Page::events || page == Page::threats) return;
        if (page == Page::files) {
            const auto* doc = current();
            if (connected && (!doc || !holdsFiles(*doc))) openSession(review.id);
            else if (doc && field(*doc, "state") != files.state) dirty = true;
            return;
        }
        if (page == Page::session || page == Page::confirm) {
            const auto* doc = current();
            // Without an answer the last known state stays, with the choices already made in it.
            if (connected && (!doc || doc->at("state") != "review" || doc->at("revision") != review.revision ||
                              doc->at("committed").size() != review.carried)) {
                // The page starts anew; the reason a decision failed stays until it is read.
                auto said = failure;
                openSession(review.id);
                failure = std::move(said);
                notice();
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
        resetScroll = dirty = navDirty = true;
        if (page == Page::events || page == Page::launch || page == Page::overview ||
            page == Page::sessions || page == Page::threats) refresh();
    }

    void openSession(string id) {
        review = {};
        review.id = std::move(id);
        if (const auto* s = current()) {
            review.revision = field(*s, "revision");
            review.carried = s->at("committed").size();
            // A large proposal opens with its folders closed.
            if (s->at("changes").size() > treeSize)
                for (const auto& entry : tree::rows({}, changesOf(s->at("changes"))))
                    if (entry.folder && entry.depth) review.closed.insert(entry.path);
        }
        treePane->setScroll({0, 0});
        comparePane->setScroll({0, 0});
        page = Page::session;
        resetScroll = dirty = navDirty = true;
        if (!operation.valid()) refresh();
    }

    // `launch` and `resume` open omp in an external terminal; the session itself arrives with the next poll.
    void terminalCommand(Command command) {
        auto retry = command;
        request(std::move(command), [this, retry = std::move(retry)](Json result) {
            if (result.value("blocked", false)) return showConfigs(std::move(result.at("findings")), retry);
            if (!result.value("launched", false)) return fail(ru::terminalFailed);
            launchedId = field(result, "id");
            returnPage = Page::sessions;
            openSession(launchedId);
        }, {}, ru::startFailed);
        busy->setText(ru::waitChecks);
    }

    void sessionCommand(Command command, bool open = true) {
        const bool starts = command.front() == "start";
        auto retry = starts ? command : Command{};
        request(std::move(command), [this, open, retry = std::move(retry)](Json result) {
            if (result.value("blocked", false)) return showConfigs(std::move(result.at("findings")), retry);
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
        if (starts) busy->setText(ru::waitChecks);
    }

    void intervene(const Json& s, const char* decision) {
        sessionCommand({"intervene", field(s, "id"), field(s.at("intervention"), "revision"), decision}, false);
    }

    void renderNav() {
        navigation->removeAllViews();
        for (const auto& s : sections) {
            const bool selected = s.page == returnPage;
            auto item = row({icon(s.icon, 17_dp), label(s.name, 13_dp, selected ? link : ink, selected)});
            if (s.page == Page::sessions && connected && pendingCount) {
                item->addView(space());
                item->addView(pill(ru::count(pendingCount), onAccent, 0xc26a00_rgb));
            }
            if (s.page == Page::threats && !findings.empty()) {
                item->addView(space());
                item->addView(pill(ru::count(findings.size()), onAccent, 0xc9303e_rgb));
            }
            item->setCustomStyle({Expanding{1, 0}, LayoutSpacing{9_dp}, Padding{7_dp, 9_dp}, BorderRadius{3_dp},
                                  BackgroundSolid{selected ? blueTint : canvas}, ACursor::POINTER,
                                  PropertyListConditional{t<AViewContainer>::hover(), BackgroundSolid{blueTint}}});
            connect(item->clicked, this, [this, target = s.page] { go(target); });
            navigation->addView(item);
        }
        navDirty = false;
    }

    void render() {
        auto body = column({}, 16_dp);
        for (const auto& s : sections) if (s.page == page) pageTitle->setText(s.name);
        if (page == Page::connection) {
            pageTitle->setText(editor.managed ? ru::credentials : editor.existing ? ru::connection : ru::addConnection);
        }
        panes = false;
        if (page == Page::session) pageTitle->setText(ru::session);
        if (page == Page::files) pageTitle->setText(ru::filesTitle);
        if (page == Page::confirm) pageTitle->setText(ru::confirm);
        if (page == Page::overview) overviewPage(body);
        else if (page == Page::connection) connectionPage(body);
        else if (page == Page::launch) launchPage(body);
        else if (page == Page::events) eventPage(body);
        else if (page == Page::threats) threatsPage(body);
        else if (!connected) body->addView(text(offline.empty() ? ru::loading : ru::lost, muted));
        else if (page == Page::sessions) sessionsPage(body);
        else if (const auto* session = current()) {
            if (page == Page::files) filesPage(body, *session);
            else if (page == Page::confirm) confirmPage(body, *session);
            else sessionPage(body, *session);
        } else if (review.id == launchedId) body->addView(text(ru::loading, muted));
        else body->addView(text(ru::lost, red));
        // The panes of a review take the rest of the page.
        if (!panes) body->addView(space());
        body->setCustomStyle({Expanding{1, 1}, LayoutSpacing{16_dp}});
        // These pages are drawn again while the employee reads them; an answer appears next to its button.
        const bool stays = (page == Page::files || page == Page::session || page == Page::launch) && !resetScroll;
        const auto place = stays ? viewport->scroll() : glm::uvec2{0, 0};
        resetScroll = false;
        if (!viewport->enabled()) {
            // A field that is kept for the next page must not leave this one disabled: nothing would enable it again.
            viewport->setEnabled(true);
            viewport->AView::setEnabled(false);
        }
        viewport->setContents(body);
        viewport->setScroll(place);
        updateFocusChain(); // a field that is drawn again keeps the keyboard
        dirty = false;
    }

    bool resetScroll = false;
    bool panes = false; // the page ends with the panes of a review
    static constexpr std::size_t pageSize = 16;
    static constexpr std::size_t treeSize = 100; // rows of a tree
    void pager(const Box& body, std::size_t& offset, std::size_t count, std::size_t size = pageSize) {
        if (offset >= count) offset = 0;
        if (count <= size) return;
        auto prev = button(ru::previous, [this, &offset, size] { offset -= size; dirty = true; });
        auto next = button(ru::next, [this, &offset, size] { offset += size; dirty = true; });
        prev->setEnabled(offset != 0);
        next->setEnabled(offset + size < count);
        body->addView(row({prev, label(ru::count(offset + 1) + " - " + ru::count(std::min(count, offset + size)) +
                                         "  /  " + ru::count(count), 13_dp, muted), next, space()}));
    }

    void launchWith(Launch tab) {
        launchTab = tab;
        go(Page::launch);
    }

    static Box tableRow(Views cells) {
        auto entry = row(std::move(cells));
        entry->setCustomStyle({Expanding{1, 0}, LayoutSpacing{12_dp}, Padding{8_dp, 0}, BorderTop{1_dp, line}});
        return entry;
    }

    void overviewPage(const Box& body) {
        const auto outside = std::count_if(inventory.begin(), inventory.end(), [](const Json& agent) {
            return agent.at("status") != "protected";
        });
        const auto title = !connected ? string(ru::offlineTitle) : inventory.is_null() ? string(ru::loading) :
                           outside ? ru::outside + ru::count(outside) : string(ru::active);
        body->addView(row({dot(!connected ? red : outside ? amber : green), heading(title),
                           text(ru::protectedHelp, muted)}, 12_dp));
        auto pending = section(ru::attentionTitle);
        for (std::size_t i = 0; i < std::min<std::size_t>(3, findings.size()); ++i)
            pending->addView(findingRow(findings.at(i)));
        if (findings.size() > 3)
            pending->addView(row({button(ru::threats + string("  ") + ru::count(findings.size()),
                [this] { vaultTab = false; go(Page::threats); }, Tone::link), space()}));
        if (connected && pendingCount) {
            for (const auto& s : sessions) {
                if (s.at("state") != "intervention" && s.at("state") != "review") continue;
                pending->addView(tableRow({pill(statusText(s), amber, amberTint), detail(projectLabel(s)),
                    button(ru::respond, [this, id = field(s, "id")] {
                        returnPage = Page::sessions;
                        openSession(id);
                    }, Tone::link)}));
            }
        }
        if (pending->getViews().size() > 1) body->addView(pending);
        if (connected && sessions.empty()) {
            body->addView(row({button(ru::tabAgent, [this] { launchWith(Launch::agent); }, Tone::primary),
                               button(ru::firstRun, [this] { launchWith(Launch::test); }), space()}));
        } else if (connected) {
            auto recent = column({row({heading(ru::recent), space(),
                button(ru::allSessions, [this] { go(Page::sessions); }, Tone::link)})}, 0);
            for (std::size_t i = 0; i < std::min<std::size_t>(3, sessions.size()); ++i)
                recent->addView(sessionRow(sessions.at(i)));
            body->addView(recent);
        }
        inventoryTable(body);
        if (policy.is_null()) return;
        auto rules = section(ru::components);
        const auto add = [&](const char* title, const string& value) {
            rules->addView(tableRow({cell(label(title, 13_dp), 270_dp), label(value, 13_dp), space()}));
        };
        add(ru::isolation, policy.value("backend", "native") == "vm" ? ru::vmIsolation : ru::nativeIsolation);
        add(ru::editRule, ru::rule(field(policy, "edit")));
        add(ru::deleteRule, ru::rule(field(policy, "delete")));
        add(ru::deviceRule, ru::rule(field(policy, "device")));
        add(ru::gitRule, ru::rule(field(policy, "git")));
        add(ru::inferenceRule, ru::rule(field(policy, "inference")));
        add(ru::dangerRule, ru::rule(policy.value("danger", "employee")));
        body->addView(rules);
        body->addView(column({text(ru::policyHelp, muted), detail(ru::version + field(policy, "version"), muted)}, 5_dp));
    }

    void inventoryTable(const Box& body) {
        auto box = section(ru::inventory);
        body->addView(box);
        if (inventory.is_null()) return;
        if (inventory.empty()) {
            box->addView(tableRow({label(ru::noAgents, 13_dp, muted), space()}));
            return;
        }
        pager(box, pageOffset, inventory.size());
        box->addView(tableRow({cell(label(ru::agentName, 12_dp, muted), 100_dp),
            cell(label(ru::agentPid, 12_dp, muted), 80_dp), cell(label(ru::agentStatus, 12_dp, muted), 150_dp),
            label("Подробности", 12_dp, muted), space()}));
        for (auto i = pageOffset; i < std::min(pageOffset + pageSize, inventory.size()); ++i) {
            const auto& agent = inventory.at(i);
            const auto& status = field(agent, "status");
            const bool protectedAgent = status == "protected";
            const bool prohibited = status == "prohibited";
            const auto color = protectedAgent ? green : prohibited ? red : amber;
            box->addView(tableRow({cell(label(field(agent, "name"), 13_dp), 100_dp),
                cell(label(agent.at("pid").dump(), 13_dp, muted), 80_dp),
                cell(row({dot(color), label(protectedAgent ? ru::protectedAgent : prohibited ?
                     ru::prohibitedAgent : ru::unprotectedAgent, 13_dp)}), 150_dp),
                label(prohibited ? ru::prohibitedRunning : protectedAgent ? "В сеансе AgentProof" : "Вне AgentProof",
                      13_dp, prohibited ? red : muted), space()}));
        }
        box->addView(text(ru::inventoryHelp, muted, 12_dp));
    }

    Box sessionRow(const Json& s) {
        const auto& state = field(s, "state");
        return tableRow({detail(projectLabel(s)), cell(row({dot(stateColor(state)), label(statusText(s), 13_dp)}), 180_dp),
            label(timestamp(field(s, "created")), 12_dp, muted),
            button(state == "review" || state == "intervention" ? ru::check : ru::open, [this, id = field(s, "id")] {
                returnPage = Page::sessions;
                openSession(id);
            }, Tone::link)});
    }

    void sessionsPage(const Box& body) {
        if (sessions.empty()) body->addView(text(ru::noSessions, muted));
        pager(body, pageOffset, sessions.size());
        auto table = column({}, 0);
        for (auto i = pageOffset; i < std::min(sessions.size(), pageOffset + pageSize); ++i)
            table->addView(sessionRow(sessions.at(i)));
        body->addView(table);
        if (!storage.is_null()) storageSection(body);
    }

    void storageSection(const Box& body) {
        auto folder = section(ru::storageTitle);
        folder->addView(detail(field(storage, "folder")));
        folder->addView(text(ru::storageHelp, muted));
        const auto unavailable = [&](const Json& place) {
            if (!place.at("available").get<bool>()) folder->addView(detail(ru::storageUnavailable + field(place, "folder"), red));
        };
        unavailable(storage);
        for (const auto& place : storage.at("earlier")) unavailable(place);
        auto actions = row({button(ru::choose, [this] {
            auto chosen = ADesktop::browseForDir(this);
            chosen.onValue([this](const APath& path) {
                if (!path.empty()) getThread()->enqueue([this, path] { chosenFolder = path.toStdString(); });
            });
            dialogs << std::move(chosen);
        })});
        if (storage.at("folder") != storage.at("default"))
            actions->addView(button(ru::storageDefault, [this] { chosenFolder = "default"; }));
        actions->addView(space());
        folder->addView(actions);
        spaceSection(folder);
        folder->setCustomStyle({LayoutSpacing{8_dp}, Expanding{1, 0}});
        body->addView(folder);
    }

    void spaceSection(const Box& body) {
        const auto& limits = storage.at("space");
        body->addView(label(ru::spaceLimit, 13_dp, ink, true));
        body->addView(row({spaceSize, button(ru::spaceSave, [this] {
            const auto value = trimmed(spaceSize);
            const bool number = !value.empty() && value.find_first_not_of("0123456789") == string::npos;
            spaceError = number ? "" : ru::spaceInvalid;
            dirty = true;
            if (number) showStorage({"storage", "size", value});
        }), space()}));
        if (!spaceError.empty()) body->addView(text(spaceError, red));
        string about = ru::spaceLimitHelp;
        if (const auto& free = limits.at("free_mib"); !free.is_null())
            about += ru::spaceFree(free.get<std::size_t>());
        if (const auto& largest = limits.at("largest_mib"); !largest.is_null())
            about += ru::spaceLargest(largest.get<std::size_t>());
        body->addView(text(about, muted));
    }

    void showStorage(Command command) {
        const bool saved = command.size() > 2 && command[1] == "size";
        request(std::move(command), [this, saved](Json value) {
            const auto size = [this] { return storage.at("space").at("size_mib").dump(); };
            // A size that is typed and not saved yet stays.
            const bool edited = !saved && !storage.is_null() && trimmed(spaceSize) != size();
            storage = std::move(value);
            if (!edited) spaceSize->setText(AString(size()));
            dirty = true;
        });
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
            body->addView(column({heading(ru::configDemo), text(ru::configHelp, muted),
                row({button(ru::firstRun, [this] {
                    request({"configs", "demo"}, [this](Json result) {
                        auto project = field(result, "project");
                        demoProject = project;
                        showConfigs(std::move(result.at("findings")), configDemoCommand(std::move(project)));
                    });
                    busy->setText(ru::waitChecks);
                }, Tone::primary), space()})}));
            body->addView(column({heading(ru::fixture), text(ru::fixtureHelp, muted)}));
            body->addView(row({run(ru::deleteHelp, ru::testDelete, "delete"), run(ru::editHelp, ru::testEdit, "edit")}, 16_dp));
            return;
        }
        programArgsPane->setCustomStyle({FixedSize{{}, 110_dp}, Expanding{1, 0}, Padding{7_dp}, BorderRadius{3_dp},
                                         Border{1_dp, edge}, BackgroundSolid{canvas}});
        auto run = button(ru::run, [this] {
            Command command{"start", programProject->getText().toStdString(), programPath->getText().toStdString()};
            if (!absolutePath(command[1]) || !absolutePath(command[2])) {
                failure = ru::invalid;
                notice();
                return;
            }
            std::istringstream lines(programArgs->getText().toStdString());
            for (string line; std::getline(lines, line);) command.push_back(std::move(line));
            sessionCommand(std::move(command));
        }, Tone::primary);
        body->addView(card({text(ru::launchHelp, muted), label(ru::project, 14_dp, ink, true), picker(programProject, true),
                            label(ru::executable, 14_dp, ink, true), picker(programPath, false),
                            label(ru::arguments, 14_dp, ink, true), text(ru::argsHelp, muted, 13_dp), programArgsPane,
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
        auto header = row({cell(label(ru::colTime, 12_dp, muted, true), 175_dp), label(ru::colEvent, 12_dp, muted, true),
                           space(), cell(label(ru::colOutcome, 12_dp, muted, true), 190_dp)}, 16_dp);
        header->setCustomStyle({Expanding{1, 0}, LayoutSpacing{16_dp}, Padding{12_dp, 18_dp}, BorderBottom{1_dp, line}});
        table->addView(header);
        const auto last = std::min(events.size(), pageOffset + pageSize);
        for (auto i = pageOffset; i < last; ++i) {
            const auto& e = events.at(i);
            const auto& outcome = field(e, "outcome");
            const bool denied = (outcome == "denied" || outcome == "refused") && !notGiven(e);
            const bool partial = outcome == "failed" || outcome == "conflict" || outcome == "interrupted" || outcome == "absent" ||
                                 outcome == "paused" || outcome == "disconnected";
            // A session that changed nothing still records its (empty) proposal.
            const bool unchanged = outcome == "proposed" && e.value("count", std::size_t{1}) == 0;
            const bool neutral = outcome == "rejected" || outcome == "stopped" || unchanged || notGiven(e);
            const string result = unchanged ? string(ru::noChanges) : eventResult(e);
            auto who = field(e, "agent") + "   /   " + field(e, "session").substr(0, 8);
            if (e.contains("family")) who += "   /   " + ru::family(field(e, "family"));
            if (e.contains("employee")) {
                // Linux and macOS number their accounts, Windows names them with a string.
                const auto account = [](const Json& id) { return id.is_string() ? id.get<string>() : id.dump(); };
                who += string("   /   ") + ru::employee + account(e.at("employee"));
                if (!e.at("reviewer").is_null()) who += string("   /   ") + ru::reviewer + account(e.at("reviewer"));
            }
            auto what = column({label(eventName(e), 14_dp, ink, true)}, 4_dp);
            const auto path = e.value("path", string{});
            if (!path.empty()) what->addView(detail(path == "." ? string(ru::wholeProject) : path));
            if (field(e, "action") == "hidden_text")
                what->addView(label(ru::characters + ru::count(e.at("count").get<std::size_t>()), 13_dp));
            else if (countsFiles(e))
                what->addView(label(ru::affected + ru::count(e.at("count").get<std::size_t>()), 13_dp));
            if (e.contains("tool")) what->addView(detail(field(e, "tool")));
            if (e.value("times", std::size_t{1}) > 1)
                what->addView(label(ru::times(e.at("times").get<std::size_t>()), 13_dp, denied ? red : muted));
            if (e.contains("objects")) for (const auto& found : e.at("objects"))
                what->addView(detail(ru::subject(field(found, "object"), field(found, "name"))));
            what->addView(text(who, muted, 12_dp));
            if (e.contains("sha256")) {
                string ids;
                for (const auto& id : e.at("rules")) ids += id.get<string>() + " ";
                what->addView(detail(ids + field(e, "sha256"), muted));
            }
            auto state = label(result, 13_dp, denied || outcome == "danger" ? red : partial ? amber : neutral ? muted : ink);
            const auto stamp = timestamp(field(e, "time"));
            auto when = column({label(stamp.substr(0, 10), 13_dp, muted), label(span(e), 13_dp, muted)}, 4_dp);
            auto entry = row({cell(when, 175_dp), what,
                             cell(row({state, space()}), 190_dp)}, 16_dp);
            entry->setCustomStyle({Expanding{1, 0}, LayoutSpacing{16_dp}, Padding{12_dp, 18_dp},
                                  BorderBottom{i + 1 < last ? 1_dp : 0_dp, line}});
            table->addView(entry);
        }
        body->addView(table);
    }

    void pollConfigs();
    void updateConfigs(Json result);
    Box findingRow(const Json& hit);
    void threatsPage(const Box& body);
    void showConfigs(Json hits, Command command);
    void renderConfigs();
    void configAction(string action, const Json& hit);
    void confirmConfig(string action, const Json& hit);
    void configDialog(const char* title);
    void agentPage(const Box& body);
    void analyzerCard(const Box& body);
    void askAnalyzer(Command command, const char* failText, std::function<void(Json)> receive);
    void openEditor(const Json& profile);
    void forgetModels();
    void connectionPage(const Box& body);
    std::optional<Json> editedProfile(bool needModel);
    bool credentialsRequired() const;
    bool addCredentials(Json& profile);
    void present(const char* title, AColor color, const Box& info, const Box& actions);
    void showAlert(const Json& s, bool proposal);
    void showIntervention(const Json& s);
    void showHiddenTools(const Json& s);
    void showKeyProbes(const Json& s);
    void showRisk(const string& path, std::size_t index);
    void presentRisk(const string& path, const Json& hits, std::function<void()> allow);
    void openFiles(string folder);
    void addFiles(std::vector<string> paths);
    void takeListing(Json found);
    void pollFiles();
    void showFile(const string& path, const string& key);
    void filesPage(const Box& body, const Json& session);
    void filePage(const Box& body);
    void heldFile(const Box& body, const Json& item);
    void dropZone(const Box& body);
    Box fileRow(const Json& entry);
    void sessionPage(const Box& body, const Json& session);
    void confirmPage(const Box& body, const Json& session);
    void compareFirst();
    void compare(std::size_t change);
    Box changeTree(const Json& session);
    Box comparison(const Json& change);
    void pathList(const Box& body, const char* title, const Json& paths, std::size_t& offset);
};

void Window::updateConfigs(Json result) {
    // Most checks find nothing new. Drawing the page again could take a button from under the pointer.
    if (findings == result.at("findings") && quarantine == result.at("quarantine") &&
        baseline == result.at("baseline")) return;
    findings = std::move(result.at("findings"));
    quarantine = std::move(result.at("quarantine"));
    baseline = std::move(result.at("baseline"));
    navDirty = true;
    if (page == Page::overview || page == Page::threats) dirty = true;
}

void Window::pollConfigs() {
    const auto now = Clock::now();
    if (watch->changed()) nextScan = now + 300ms;
    if (hostScan.valid() && hostScan.wait_for(0ms) == std::future_status::ready) {
        try {
            auto result = hostScan.get();
            if (ignoreScan) {
                nextScan = {};
            } else {
                // The scan takes seconds. What changed meanwhile is known only for directories that were already
                // watched, so a new one is read once more, now under its watch.
                auto fresh = std::make_unique<ConfigWatch>();
                const bool complete = fresh->install(result.at("watched"));
                const bool missed = watch->changed() || result.at("watched") != watched;
                watch = std::move(fresh);
                watched = std::move(result.at("watched"));
                if (missed) nextScan = now + 300ms;
                else if (!complete) nextScan = now + 5s;
                for (const auto& hit : result.at("findings")) {
                    if (hit.at("scope") == "host" && std::find(result.at("new").begin(), result.at("new").end(),
                                                              hit.at("id")) != result.at("new").end())
                        newHost.push_back(hit);
                }
                // Other pages show nothing of it, and drawing them again would interrupt the typing.
                if ((!std::exchange(hostChecked, true) || !scanFailure.empty()) && page == Page::threats) dirty = true;
                scanFailure.clear();
                updateConfigs(std::move(result));
                notice();
            }
        } catch (const std::exception& error) {
            scanFailure = ru::configFailure + ru::message(error.what());
            nextScan = now + 30s;
            notice();
        }
        ignoreScan = false;
    }
    if (now >= nextScan && !hostScan.valid() && !configOpen) {
        nextScan = Clock::time_point::max();
        hostScan = std::async(std::launch::async, backend, Command{"configs", "host"}, string{});
    }
}

Box Window::findingRow(const Json& hit) {
    const bool danger = hit.at("level") == "danger";
    auto state = danger ? pill(ru::danger, red, redTint) : pill(ru::unreviewed, amber, amberTint);
    auto name = subjectOf(hit) + " · " + field(hit, "harness");
    if (hit.contains("recurrence")) name += " · " + string(ru::configRecurrence);
    return tableRow({cell(state, 110_dp), column({text(name), detail(field(hit, "path"), muted)}, 3_dp),
                     button(ru::inspect, [this, path = field(hit, "path")] {
                         Json hits = Json::array();
                         for (const auto& h : findings) if (h.at("path") == path) hits.push_back(h);
                         if (!hits.empty()) showConfigs(std::move(hits), {});
                     }, Tone::link)});
}

void Window::threatsPage(const Box& body) {
    body->addView(row({button(ru::found, [this] { vaultTab = false; go(Page::threats); },
                              vaultTab ? Tone::tab : Tone::active),
                       button(ru::vault, [this] { vaultTab = true; go(Page::threats); },
                              vaultTab ? Tone::active : Tone::tab), space()}));
    if (!hostChecked && scanFailure.empty()) body->addView(text(ru::configWait, muted));
    auto table = column({}, 0);
    body->addView(table);
    if (vaultTab) {
        if (quarantine.empty()) table->addView(text("Карантин пуст.", muted));
        pager(table, pageOffset, quarantine.size());
        for (auto i = pageOffset; i < std::min(pageOffset + pageSize, quarantine.size()); ++i) {
            const auto& item = quarantine.at(i);
            auto info = column({detail(field(item, "original")), detail(field(item, "entry"), muted),
                                label(timestamp(field(item, "time")), 12_dp, muted)}, 4_dp);
            table->addView(tableRow({info, button(ru::restore, [this, item] { confirmConfig("restore", item); }),
                button(ru::erase, [this, item] { confirmConfig("delete", item); }, Tone::danger)}));
        }
        return;
    }
    if (hostChecked && findings.empty() && scanFailure.empty()) table->addView(text(ru::configClear, muted));
    pager(table, pageOffset, findings.size());
    for (auto i = pageOffset; i < std::min(pageOffset + pageSize, findings.size()); ++i)
        table->addView(findingRow(findings.at(i)));
    if (!baseline.empty()) {
        body->addView(heading(ru::baseline));
        for (const auto& item : baseline) body->addView(detail(field(item, "path") + "  " + field(item, "sha256"), muted));
    }
}

void Window::configDialog(const char* title) {
    configOpen = true;
    alertIntervention = false;
    configOffset = textOffset = 0;
    configTarget = SIZE_MAX;
    configMessage.clear();
    openedText.clear();
    readingConfig = false;
    configBody = column({}, 12_dp);
    configFooter = column({}, 6_dp);
    auto band = banner(title, red);
    // As in the main viewport, the spacer keeps short content at the top of the scroll area.
    auto contents = column({configBody, space()}, 0);
    contents->setCustomStyle({Expanding{1, 1}});
    auto scroll = configScroll = AScrollArea::Builder().withContents(contents).withExpanding().build();
    scroll->setCustomStyle({Expanding{}, MinSize{720_dp, 402_dp},
                            ScrollbarAppearance(ScrollbarAppearance::ON_DEMAND, ScrollbarAppearance::NEVER)});
    configBody->setCustomStyle({Expanding{1, 0}, Padding{10_dp, 22_dp}, LayoutSpacing{12_dp}});
    configFooter->setCustomStyle({Expanding{1, 0}, BackgroundSolid{canvas}, Padding{12_dp, 22_dp}, LayoutSpacing{6_dp}});
    auto content = column({band, scroll, configFooter}, 0);
    // As in present(), a fixed width makes long lines wrap instead of widening the window.
    content->setCustomStyle({FixedSize{760_dp, {}}, Expanding{0, 1}, LayoutSpacing{0}, Padding{0}, BackgroundSolid{surface},
                             Border{1_dp, line}});
    // The title bar repeats the banner, so the window list tells the dialogs apart.
    alert = _new<AWindow>(AWindow::Init{
        .title = AString("AgentProof | ") + title, .width = 760_dp, .height = 610_dp,
        .parent = AWindow::Init::Parent{.window = *this, .modal = true},
        .decoration = AWindow::Init::DecorationDefault{.buttons = {.minimize = false, .maximize = false}},
        .resizable = false,
    });
    alert->setMinSize({int(760_dp), int(580_dp)});
    alert->setContents(content);
    // A view gets its position only when the window lays it out, so scroll after the frame that drew it.
    connect(alert->postRender, this, [this] {
        if (auto view = std::exchange(scrollTarget, nullptr)) configScroll->scrollTo(view, false);
    });
    renderConfigs();
    alert->show();
    alert->setPosition(getWindowPosition() + (getSize() - alert->getSize()) / 2);
}

void Window::showConfigs(Json hits, Command command) {
    retryLaunch = std::move(command);
    pendingConfigs = std::move(hits);
    confirmAction.clear();
    const bool project = !pendingConfigs.empty() && pendingConfigs.front().at("scope") == "project";
    configRoot = project ? field(pendingConfigs.front(), "root") : "";
    if (!retryLaunch.empty()) {
        std::erase_if(findings.get_ref<Json::array_t&>(), [this](const Json& f) {
            return f.at("scope") == "project" && f.at("root") == configRoot;
        });
        for (const auto& f : pendingConfigs) findings.push_back(f);
        navDirty = true;
    }
    configDialog(!retryLaunch.empty() ? ru::configBlocked : project ? ru::configWarning : ru::configDevice);
}

void Window::confirmConfig(string action, const Json& hit) {
    confirmAction = std::move(action);
    confirmHit = hit;
    if (configOpen) return renderConfigs();
    pendingConfigs = Json::array();
    retryLaunch.clear();
    configDialog(ru::vault);
}

void Window::configAction(string action, const Json& hit) {
    if (operation.valid()) return;
    configMessage.clear();
    ignoreScan = hostScan.valid();
    configBody->setEnabled(false);
    configFooter->setEnabled(false);
    request({"configs", action, field(hit, "id")}, [this, action](Json result) {
        if (action == "view") {
            if (!configOpen) return;
            openedText = std::move(result.at("text").get_ref<string&>());
            readingConfig = true;
            textOffset = 0;
        } else {
            updateConfigs(std::move(result));
            if (!configOpen) return;
            confirmAction.clear();
            if (action == "restore" || action == "delete") return alert->close();
            Json remaining = Json::array();
            for (const auto& item : findings) {
                if ((!retryLaunch.empty() && item.at("root") == configRoot && item.at("scope") == "project") ||
                    std::any_of(pendingConfigs.begin(), pendingConfigs.end(), [&](const Json& previous) {
                        return item.at("path") == previous.at("path");
                    })) remaining.push_back(item);
            }
            // The host lists findings in its own order; keep the order the user is reading, new findings last.
            const auto rank = [this](const Json& item) {
                const auto& previous = pendingConfigs.get_ref<const Json::array_t&>();
                auto same = std::find_if(previous.begin(), previous.end(), [&](const Json& p) { return p.at("id") == item.at("id"); });
                if (same == previous.end())
                    same = std::find_if(previous.begin(), previous.end(), [&](const Json& p) { return p.at("path") == item.at("path"); });
                return same - previous.begin();
            };
            std::stable_sort(remaining.begin(), remaining.end(), [&](const Json& a, const Json& b) { return rank(a) < rank(b); });
            pendingConfigs = std::move(remaining);
            if (pendingConfigs.empty() && retryLaunch.empty()) return alert->close();
        }
        renderConfigs();
    }, {}, ru::configFailure);
}

void Window::renderConfigs() {
    configBody->setEnabled(true);
    configFooter->setEnabled(true);
    configBody->removeAllViews();
    configFooter->removeAllViews();
    if (!configMessage.empty()) configFooter->addView(detail(configMessage, configMessage == ru::approvalCopied ? green : red));
    auto close = button(retryLaunch.empty() ? ru::close : ru::cancelLaunch, [this] { alert->close(); });
    if (!confirmAction.empty()) {
        auto cancel = button(ru::back, [this] {
            if (pendingConfigs.empty()) return alert->close();
            confirmAction.clear();
            configMessage.clear();
            renderConfigs();
        });
        if (confirmAction == "accept") {
            configBody->addView(heading(ru::riskTitle, 17_dp, red));
            configBody->addView(detail(field(confirmHit, "path"), muted));
            configBody->addView(evidence(confirmHit));
            configBody->addView(text(ru::riskHelp, ink));
            configBody->addView(text(ru::riskAdvice, muted));
            cancel->setText(ru::riskDeny);
            configFooter->addView(row({space(), button(ru::riskAllow, [this] { configAction(confirmAction, confirmHit); },
                                                       Tone::danger), cancel}));
            return;
        }
        const bool remove = confirmAction == "delete";
        const bool restore = confirmAction == "restore";
        const char* warning = remove ? ru::confirmErase : restore ? ru::confirmRestore :
            confirmHit.at("family") == "skill" ? ru::confirmSkill :
            !field(confirmHit, "entry").empty() ? ru::confirmEntry : ru::confirmQuarantine;
        configBody->addView(text(warning, ink, 15_dp));
        configBody->addView(detail(field(confirmHit, "path")));
        configBody->addView(detail(field(confirmHit, "entry"), muted));
        configBody->addView(detail("SHA-256  " + field(confirmHit, "sha256"), muted));
        configFooter->addView(row({space(), cancel, button(remove ? ru::erase : restore ? ru::restore : ru::quarantine,
            [this] { configAction(confirmAction, confirmHit); }, remove ? Tone::danger : Tone::primary)}));
        return;
    }
    if (readingConfig) {
        constexpr std::size_t chunk = 2048;
        auto end = std::min(openedText.size(), textOffset + chunk);
        while (end < openedText.size() && (openedText[end] & 0xc0) == 0x80) ++end;
        configBody->addView(detail(openedText.substr(textOffset, end - textOffset)));
        auto prev = button(ru::previous, [this] {
            textOffset -= std::min<std::size_t>(2048, textOffset);
            while (textOffset && (openedText[textOffset] & 0xc0) == 0x80) --textOffset;
            renderConfigs();
        });
        prev->setEnabled(textOffset != 0);
        auto next = button(ru::next, [this, end] { textOffset = end; renderConfigs(); });
        next->setEnabled(end < openedText.size());
        configFooter->addView(row({prev, next, space(), button(ru::back, [this] {
            openedText.clear();
            readingConfig = false;
            renderConfigs();
        })}));
        return;
    }
    const bool launch = !retryLaunch.empty();
    if (pendingConfigs.empty()) configBody->addView(text(ru::configClear));
    else configBody->addView(text(configRoot.empty() ? ru::configHost : ru::configScope, muted));
    if (!pendingConfigs.empty()) {
        auto caption = row({label(ru::configSummary, 12_dp, muted)});
        caption->setCustomStyle({Expanding{1, 0}, Padding{2_dp, 8_dp, 4_dp}});
        auto summary = column({caption}, 2_dp);
        summary->setCustomStyle({Expanding{1, 0}, BackgroundSolid{canvas}, BorderRadius{4_dp}, Padding{8_dp, 6_dp},
                                 LayoutSpacing{2_dp}});
        for (std::size_t i = 0; i < pendingConfigs.size(); ++i) {
            const auto& hit = pendingConfigs.at(i);
            // The bullet sits on the first line of a wrapped summary, not between its lines.
            auto bullet = container<AStackedLayout>({});
            bullet->setCustomStyle({FixedSize{8_dp}, BorderRadius{4_dp}, Margin{6_dp, 0, 0},
                                    BackgroundSolid{hit.at("level") == "danger" ? red : amber}});
            auto line = row({bullet, detail(summaryLine(hit), link)});
            line->setCustomStyle({Expanding{1, 0}, LayoutSpacing{9_dp}, Padding{5_dp, 8_dp}, BorderRadius{3_dp},
                                  ACursor::POINTER, PropertyListConditional{t<AViewContainer>::hover(), BackgroundSolid{blueTint}}});
            connect(line->clicked, this, [this, i] {
                configOffset = i - i % pageSize;
                configTarget = i;
                renderConfigs();
            });
            summary->addView(line);
        }
        configBody->addView(summary);
    }
    if (configOffset >= pendingConfigs.size()) configOffset = 0;
    string lastPath;
    for (auto i = configOffset; i < std::min(configOffset + pageSize, pendingConfigs.size()); ++i) {
        const auto& hit = pendingConfigs.at(i);
        const auto& path = field(hit, "path");
        auto finding = column({evidence(hit)}, 12_dp);
        if (lastPath != path) {
            auto header = row({detail(path, muted, true)});
            header->setCustomStyle({Expanding{1, 0}, Padding{14_dp, 0, 4_dp}, BorderTop{1_dp, edge}});
            configBody->addView(header);
            // The file name stays in view above the first card of its file.
            if (i == configTarget) scrollTarget = header;
        } else {
            // Findings in one file are parted by a rule fainter than the file header's.
            finding->setCustomStyle({Expanding{1, 0}, LayoutSpacing{12_dp}, BorderTop{1_dp, line}, Padding{16_dp, 0, 0}});
            if (i == configTarget) scrollTarget = finding;
        }
        lastPath = path;
        configBody->addView(finding);
        if (field(hit, "sha256").empty()) {
            finding->addView(text(ru::configUnavailable, red));
            continue;
        }
        auto actions = row({}, 7_dp);
        const bool document = hit.at("family") == "document";
        if (hit.at("level") == "unreviewed") {
            // The card already shows the hidden text of a document.
            if (!document) actions->addView(button(ru::configContent, [this, hit] { configAction("view", hit); }));
            actions->addView(button(ru::trust, [this, hit] { configAction("trust", hit); }));
        }
        if (hit.at("scope") == "project")
            actions->addView(button(ru::exclude, [this, hit] { configAction("exclude", hit); }));
        // A document is work, not a setting: it stays where it is.
        if (!document) actions->addView(button(ru::quarantine, [this, hit] { confirmConfig("quarantine", hit); }));
        if (hit.at("level") == "danger" && policy.value("danger", "employee") == "employee")
            actions->addView(button(ru::acceptRisk, [this, hit] { confirmConfig("accept", hit); }, Tone::link));
        else if (hit.at("level") == "danger")
            actions->addView(button(ru::approval, [this, hit] {
                AClipboard::copyToClipboard(AString(hit.at("approval").dump()));
                configMessage = ru::approvalCopied;
                renderConfigs();
            }, Tone::link));
        actions->addView(space());
        finding->addView(actions);
    }
    configTarget = SIZE_MAX;
    if (pendingConfigs.size() > pageSize) {
        auto prev = button(ru::previous, [this] { configOffset -= pageSize; renderConfigs(); });
        auto next = button(ru::next, [this] { configOffset += pageSize; renderConfigs(); });
        prev->setEnabled(configOffset != 0);
        next->setEnabled(configOffset + pageSize < pendingConfigs.size());
        configFooter->addView(row({prev, next, space()}));
    }
    auto footer = row({label(ru::configActions + ru::count(pendingConfigs.size()), 13_dp), space(), close});
    if (launch) {
        auto run = button(ru::continueLaunch, [this] {
            const auto command = std::exchange(retryLaunch, {});
            alert->close();
            if (command.front() == "start") sessionCommand(command);
            else terminalCommand(command);
        }, Tone::primary);
        run->setEnabled(pendingConfigs.empty());
        footer->addView(run);
    }
    configFooter->addView(footer);
    if (!configRoot.empty()) configFooter->addView(text(ru::configPersistent, muted, 12_dp));
}

void Window::agentPage(const Box& body) {
    auto box = card({heading(ru::agentTitle), text(ru::agentHelp, muted), label(ru::project, 14_dp, ink, true),
                     picker(agentProject, true), label(ru::connection, 14_dp, ink, true)});
    body->addView(box);
    body->addView(text(ru::notChat, muted, 13_dp));
    analyzerCard(body);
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
            models = nullptr;
            dirty = true;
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
        if (!absolutePath(project)) return fail(ru::projectRequired);
        if (profileId.empty()) return fail(ru::profileRequired);
        terminalCommand({"launch", project, profileId});
    }, Tone::primary), space()}));
}

void Window::askAnalyzer(Command command, const char* failText, std::function<void(Json)> receive) {
    if (operation.valid()) return;
    request(std::move(command), [this, receive = std::move(receive)](Json value) {
        receive(std::move(value));
        analyzerColor = green;
        dirty = true;
    }, {}, failText);
    analyzerAsked = true;
}

void Window::analyzerCard(const Box& body) {
    auto box = card({heading(ru::analyzerTitle), text(ru::analyzerHelp, muted)});
    body->addView(box);
    if (analyzer.is_null() || connections.is_null()) {
        box->addView(text(ru::loading, muted));
        return;
    }
    const bool managed = analyzer.at("managed");
    const auto& profiles = connections.at("profiles");
    auto answered = [this](Json result) { analyzerStatus = ru::analyzerAnswered + field(result, "model"); };
    auto saved = [this](Json setting) {
        analyzer = std::move(setting);
        analyzerKey = field(analyzer, "connection");
        analyzerUrl->setText(field(analyzer, "url"));
        analyzerStatus = ru::analyzerSaved;
    };
    auto actions = row({});
    if (managed) {
        box->addView(text(ru::analyzerManaged, muted, 13_dp));
        const auto url = field(analyzer, "url"), key = field(analyzer, "connection");
        string keys = key.empty() ? ru::analyzerNoKeys : key;
        for (const auto& p : profiles) if (field(p, "id") == key) keys = field(p, "name");
        for (const auto& [caption, content] : {std::pair{ru::analyzerAddress, url}, std::pair{ru::analyzerKeys, keys}})
            box->addView(row({cell(label(caption, 13_dp, muted), 150_dp), detail(content)}));
        actions->addView(button(ru::analyzerCheck, [this, answered] {
            askAnalyzer({"analyzer", "check"}, ru::analyzerCheckFailed, answered);
        }));
        actions->addView(space());
        if (!key.empty()) actions->addView(button(ru::analyzerTakeKeys, [this, url, key, saved] {
            askAnalyzer({"analyzer", "save", url, key}, ru::analyzerSaveFailed, saved);
        }, Tone::primary));
    } else {
        box->addView(label(ru::analyzerAddress, 14_dp, ink, true));
        box->addView(analyzerUrl);
        box->addView(text(ru::analyzerAddressHelp, muted, 13_dp));
        // The keys of a connection to a model server; a connection without keys has none to give.
        auto keys = row({}, 8_dp);
        bool known = false;
        for (const auto& p : profiles) known = known || (p.at("auth") != "local" && field(p, "id") == analyzerKey);
        if (!known) analyzerKey.clear();
        auto choice = [&](const string& id, const string& caption) {
            auto view = button(caption, [this, id] {
                if (id == analyzerKey) return;
                analyzerKey = id;
                analyzerStatus.clear(); // it was about the other keys
                dirty = true;
            }, id == analyzerKey ? Tone::active : Tone::tab);
            view->addAssName("#analyzer-key-" + id);
            keys->addView(view);
        };
        choice({}, ru::analyzerNoKeys);
        for (const auto& p : profiles) if (p.at("auth") != "local") choice(field(p, "id"), field(p, "name"));
        keys->addView(space());
        box->addView(label(ru::analyzerKeys, 14_dp, ink, true));
        box->addView(keys);
        box->addView(text(ru::analyzerKeysHelp, muted, 13_dp));
        // Typed, not saved: the form is checked as it is, with the keys of the chosen connection.
        auto form = [this](const char* command) -> std::optional<Command> {
            const auto url = trimmed(analyzerUrl);
            if (!url.empty()) return Command{"analyzer", command, url, analyzerKey};
            analyzerStatus = ru::analyzerUrlRequired;
            analyzerColor = red;
            dirty = true;
            return std::nullopt;
        };
        actions->addView(button(ru::analyzerCheck, [this, form, answered] {
            if (auto command = form("check")) askAnalyzer(*command, ru::analyzerCheckFailed, [this, answered, url = command->at(2)](Json result) {
                answered(std::move(result));
                if (trimmed(analyzerUrl) != url) analyzerStatus.clear(); // typed during the check
            });
        }));
        actions->addView(space());
        if (!field(analyzer, "url").empty()) actions->addView(button(ru::analyzerClear, [this] {
            askAnalyzer({"analyzer", "clear"}, ru::analyzerSaveFailed, [this](Json setting) {
                analyzer = std::move(setting);
                analyzerKey.clear();
                analyzerUrl->setText("");
                analyzerStatus = ru::analyzerCleared;
            });
        }));
        actions->addView(button(ru::saveConnection, [this, form, saved] {
            if (auto command = form("save")) askAnalyzer(std::move(*command), ru::analyzerSaveFailed, saved);
        }, Tone::primary));
    }
    analyzerAnswer = analyzerStatus.empty() ? nullptr : text(analyzerStatus, analyzerColor, 13_dp);
    if (analyzerAnswer) box->addView(analyzerAnswer);
    box->addView(actions);
}

void Window::openEditor(const Json& profile) {
    editor = {};
    for (const auto& view : {editor.host, editor.port, editor.token, editor.clientId, editor.clientSecret})
        connect(view->textChanging, this, [this] { forgetModels(); });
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

// The models are those of the address and the keys that were checked. The page is not drawn again under the typing.
void Window::forgetModels() {
    editor.models = nullptr;
    if (editor.answer) editor.answer->setVisibility(Visibility::GONE);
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
                if (editor.auth == code) return;
                editor.auth = code;
                editor.models = nullptr;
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
    editor.answer = nullptr;
    if (!editor.models.is_null()) {
        editor.answer = column({}, 10_dp);
        box->addView(editor.answer);
        if (editor.models.empty()) editor.answer->addView(text(ru::noModels, amber));
        else {
            editor.answer->addView(label(ru::available, 14_dp, ink, true));
            for (std::size_t i = 0; i < std::min(pageSize, editor.models.size()); ++i) {
                const auto name = editor.models.at(i).get<string>();
                editor.answer->addView(row({button(name, [this, name] { editor.model->setText(name); }), space()}));
            }
            editor.answer->addView(text(ru::selectModel, muted, 13_dp));
        }
    }
    auto actions = row({});
    if (!editor.managed) {
        // An unsaved profile is checked through stdin; administrators' profiles are checked by id after saving keys.
        actions->addView(button(ru::probe, [this] {
            auto profile = editedProfile(false);
            if (!profile || !addCredentials(*profile)) return;
            forgetModels();
            request({"probe"}, [this, asked = editor.address()](Json result) {
                if (editor.address() != asked) return; // typed during the check
                editor.models = std::move(result.at("models"));
                dirty = true;
            }, profile->dump(), ru::probeFormFailed);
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
    alertNotice.clear();
    alertKey.clear();
    alertHeld.clear();
    info->setCustomStyle({Expanding{1, 0}, LayoutSpacing{10_dp}});
    auto band = banner(title, color);
    auto main = column({info, actions}, 16_dp);
    main->setCustomStyle({Expanding{}, LayoutSpacing{16_dp}, Padding{18_dp, 22_dp}});
    auto content = column({band, main}, 0);
    // A fixed width makes the text wrap; the height follows the contents.
    content->setCustomStyle({FixedSize{610_dp, {}}, LayoutSpacing{0}, Padding{0}, BackgroundSolid{surface},
                             Border{1_dp, line}});
    alert = _new<AWindow>(AWindow::Init{
        .title = AString("AgentProof | ") + title,
        .width = 610_dp,
        .height = 200_dp,
        .parent = AWindow::Init::Parent{.window = *this, .modal = true},
        .decoration = AWindow::Init::DecorationDefault{.buttons = {.minimize = false, .maximize = false}},
        .resizable = false,
    });
    alert->setContents(content);
    alert->show();
    // The window grows to its contents only when it is laid out. Placed by its initial height, a tall one would have
    // its answers below the edge of the screen.
    const auto size = glm::max(alert->getSize(), alert->getMinimumSize());
    alert->setPosition(getWindowPosition() + glm::max((getSize() - size) / 2, glm::ivec2(0)));
}

void Window::showIntervention(const Json& s) {
    const auto& intervention = s.at("intervention");
    alertId = field(s, "id");
    alertRevision = field(intervention, "revision");
    alertIntervention = true;
    auto info = column({detail(projectLabel(s), muted)}, 9_dp);
    interventionDetails(info, intervention, 8);
    const auto asked = question(intervention);
    info->addView(text(asked.help, muted));
    const auto decide = [&](const string& caption, const char* decision, Tone tone) {
        return button(caption, [this, s, decision] {
            if (operation.valid()) return; // the answer would be lost, and the agent would keep waiting
            alert->close();
            intervene(s, decision);
        }, tone);
    };
    auto actions = row({space(), decide(asked.deny, "deny", Tone::danger), decide(asked.allow, "allow", Tone::primary)});
    if (asked.always) actions->addView(0, decide(ru::phraseAlways, "always", Tone::link));
    present(asked.title, amber, info, actions);
}

void Window::showHiddenTools(const Json& s) {
    alertId = field(s, "id");
    alertRevision.clear();
    alertIntervention = false;
    auto info = column({detail(projectLabel(s), muted)}, 9_dp);
    const auto& tools = s.at("hidden_tools");
    constexpr std::size_t most = 5;
    for (std::size_t i = 0; i < std::min(most, tools.size()); ++i) {
        Views lines;
        lines << detail(field(tools.at(i), "tool"), ink, true, 15_dp);
        for (const auto& reason : tools.at(i).at("reasons")) lines << text(reason.get_ref<const string&>());
        info->addView(column(std::move(lines), 3_dp));
    }
    if (tools.size() > most) info->addView(label(ru::more + ru::count(tools.size() - most), 13_dp, muted));
    info->addView(text(ru::toolsHelp, muted));
    present(ru::toolsTitle, amber, info, row({space(), button(ru::understood, [this] { alert->close(); }, Tone::primary)}));
}

void Window::showKeyProbes(const Json& s) {
    alertId = field(s, "id");
    alertRevision.clear();
    alertIntervention = false;
    auto info = column({detail(projectLabel(s), muted)}, 9_dp);
    for (const auto& path : s.at("key_probes")) info->addView(detail(path.get_ref<const string&>(), ink, true, 15_dp));
    info->addView(text(ru::keysHelp, muted));
    present(ru::keysTitle, amber, info, row({space(), button(ru::understood, [this] { alert->close(); }, Tone::primary)}));
}

bool needsDecision(const Json& hit) {
    const auto& rules = hit.at("rules");
    const auto& issues = hit.at("hits");
    return hit.at("level") == "danger" || std::find(rules.begin(), rules.end(), "MODEL:DOUBT") != rules.end() ||
           std::any_of(issues.begin(), issues.end(), [](const Json& issue) { return issue.at("rule") == "MODEL:SILENT"; });
}

// The employee decides alone about a dangerous file, so the window first says what was found and what it can do.
void Window::showRisk(const string& path, std::size_t index) {
    const auto* s = current();
    if (!s || operation.valid()) return;
    alertId = review.id;
    alertRevision = review.revision;
    alertIntervention = false;
    presentRisk(path, s->at("changes").at(index).at("findings"), [this, path] {
        request({"accept", review.id, review.revision, path}, [this](Json result) {
            const auto id = field(result, "id");
            for (auto& doc : sessions) if (doc.at("id") == id) {
                doc = std::move(result);
                break;
            }
            dirty = true;
        });
    });
}

void Window::presentRisk(const string& path, const Json& hits, std::function<void()> allow) {
    auto info = column({detail(path, ink, true, 15_dp)}, 9_dp);
    std::size_t shown = 0;
    for (const auto& hit : hits) {
        if (!needsDecision(hit)) continue;
        info->addView(evidence(hit));
        if (++shown == 2) break;
    }
    info->addView(text(ru::riskHelp, ink));
    info->addView(text(ru::riskAdvice, muted));
    auto accept = button(ru::riskAllow, [this, allow = std::move(allow)] {
        alert->close();
        allow();
    }, Tone::danger);
    const bool danger = std::any_of(hits.begin(), hits.end(), [](const auto& hit) { return hit.at("level") == "danger"; });
    present(danger ? ru::riskTitle : ru::doubtTitle, danger ? red : amber, info,
            row({space(), accept, button(ru::riskDeny, [this] { alert->close(); }, Tone::primary)}));
}

// The files the agent works with, as in a file manager. Everything added passes the scanners first.
void Window::openFiles(string folder) {
    if (page != Page::files) files = {};
    files.folder = std::move(folder);
    files.opened.clear();
    files.offset = 0;
    page = Page::files;
    resetScroll = dirty = true;
    request({"files", review.id, files.folder}, [this](Json found) {
        takeListing(std::move(found));
        dirty = true;
    });
}

string heldVersion(const Json& item) { return field(item, "key") + "/" + field(item, "revision"); }

void Window::takeListing(Json found) {
    files.listing = std::move(found);
    if (!alert || configOpen || alertHeld.empty()) return;
    // The risk window asks about one checked version. Without it the answer would be about something unseen.
    const auto& held = files.listing.at("held");
    if (std::none_of(held.begin(), held.end(), [this](const Json& item) { return heldVersion(item) == alertHeld; })) alert->close();
}

void Window::addFiles(std::vector<string> paths) {
    const bool waited = std::exchange(filesWaited, false);
    const auto* doc = current();
    if (!doc || !holdsFiles(*doc)) return;
    if (page != Page::files) {
        files = {};
        page = Page::files;
    }
    files.opened.clear();
    resetScroll = dirty = true;
    Command command{"add", review.id, files.folder};
    std::move(paths.begin(), paths.end(), std::back_inserter(command));
    // Files that waited follow at once, so the page reports on them together with the command they waited for.
    const auto before = waited ? files.added : 0;
    auto said = waited ? failure : string{};
    request(std::move(command), [this, waited, before](Json found) {
        if (!waited) {
            files.notes = Json::array();
            files.refused.clear();
        }
        files.added = before;
        for (const auto& item : found.at("items")) {
            if (item.contains("error")) {
                files.refused.push_back(field(item, "name") + ": " + ru::message(field(item, "error")));
            } else if (item.at("level") != "danger" && item.at("level") != "doubt") {
                ++files.added;
                if (item.at("level") == "unreviewed") files.notes.push_back(item);
            }
        }
        takeListing(std::move(found));
        dirty = true;
    });
    failure = std::move(said);
    notice();
    busy->setText(ru::waitFiles);
}

// The agent changes the folder too, so an open list is read again every two seconds.
void Window::pollFiles() {
    if (listing.valid() && listing.wait_for(0ms) == std::future_status::ready) {
        const bool stale = std::exchange(discardListing, false) || listed != review.id + "/" + files.folder;
        try {
            auto found = listing.get();
            if (!stale && found != files.listing) {
                takeListing(std::move(found));
                if (page == Page::files && files.opened.empty()) dirty = true;
            }
        } catch (const std::exception&) {
            // The agent removed the folder; a session that ended leaves this page with the next poll.
            if (!stale && page == Page::files && !files.folder.empty() && files.opened.empty() && !operation.valid()) openFiles({});
        }
    }
    if (page != Page::files || !files.opened.empty() || files.over || listing.valid() || operation.valid() ||
        Clock::now() < nextListing) return;
    listed = review.id + "/" + files.folder;
    listing = std::async(std::launch::async, backend, Command{"files", review.id, files.folder}, string{});
    nextListing = Clock::now() + 2s;
}

void Window::showFile(const string& path, const string& key) {
    Command command{"read", review.id, path};
    if (!key.empty()) command.push_back(key);
    request(std::move(command), [this, path, key](Json found) {
        files.opened = path;
        files.key = key;
        files.contents = std::move(found.at("text"));
        files.textOffset = 0;
        resetScroll = dirty = true;
    });
}

void Window::dropZone(const Box& body) {
    auto pick = [this](bool directory) {
        return button(directory ? ru::pickFolder : ru::pickFile, [this, directory] {
            auto chosen = directory ? ADesktop::browseForDir(this) : ADesktop::browseForFile(this);
            chosen.onValue([this](const APath& path) {
                if (!path.empty()) getThread()->enqueue([this, path] { choose({path.toStdString()}); });
            });
            dialogs << std::move(chosen);
        });
    };
    auto words = column({heading(files.over ? ru::dropNow : ru::dropHere, 15_dp, files.over ? link : ink),
                         text(ru::dropHelp, muted)}, 5_dp);
    auto zone = row({words, middle(pick(false)), middle(pick(true))});
    zone->setCustomStyle({Expanding{1, 0}, LayoutSpacing{10_dp}, Padding{16_dp, 16_dp}, BorderRadius{6_dp},
                          Border{1_dp, files.over ? link : edge}, BackgroundSolid{files.over ? blueTint : canvas}});
    body->addView(zone);
}

// A dangerous file stays out of the agent's copy until the employee decides.
void Window::heldFile(const Box& body, const Json& item) {
    const auto& path = field(item, "path");
    const auto key = field(item, "key");
    const auto revision = field(item, "revision");
    // The agent's own version of the file waits under the same decision, so its findings are shown too.
    const auto other = item.value("other", Json());
    auto hits = item.at("findings");
    string suspect;  // in a folder, the first of its dangerous files
    for (const auto& hit : hits) if (suspect.empty() && needsDecision(hit)) suspect = field(hit, "relative");
    if (suspect.empty()) suspect = path; // only the agent's version is dangerous
    if (!other.is_null())
        for (const auto& hit : other.at("findings")) if (std::find(hits.begin(), hits.end(), hit) == hits.end()) hits.push_back(hit);
    const bool doubt = item.at("level") == "doubt";
    const bool outgoing = item.value("outgoing", false);
    auto box = card({row({detail(path, ink, true, 15_dp),
                          pill(outgoing ? ru::heldOnDisk : ru::heldPill, doubt ? amber : red, doubt ? amberTint : redTint)})},
                    doubt ? amberTint : redTint);
    std::size_t shown = 0;
    for (const auto& hit : hits) if (needsDecision(hit) && ++shown <= 2) box->addView(evidence(hit));
    if (shown > 2) box->addView(label(ru::more + ru::count(shown - 2), 13_dp, muted));
    if (!other.is_null()) box->addView(row({middle(detail(ru::heldOther + field(other, "path"))),
        button(ru::readOther, [this, second = field(other, "path"), key] { showFile(second, key); }, Tone::link)}));
    auto decide = [this, key, revision](const char* what) {
        request({what, review.id, key, revision}, [this](Json) { openFiles(files.folder); });
    };
    auto actions = row({});
    actions->addView(button(ru::readFile, [this, suspect, key] { showFile(suspect, key); }));
    actions->addView(space());
    if (files.listing.at("danger") == "employee") {
        actions->addView(button(ru::acceptRisk, [this, path, hits, decide, version = heldVersion(item)] {
            if (operation.valid() || alert) return;
            alertId = review.id;
            alertRevision.clear();
            alertIntervention = false;
            presentRisk(path, hits, [decide] { decide("admit"); });
            alertHeld = version;
        }, Tone::danger));
    } else {
        box->addView(text(ru::heldForbidden, muted));
    }
    actions->addView(button(item.contains("disk") && !item.value("isolated", false) ? ru::undoDiskChange : ru::discardFile,
                            [decide] { decide("discard"); }, Tone::primary));
    box->addView(actions);
    body->addView(box);
}

Box Window::fileRow(const Json& entry) {
    const auto path = field(entry, "path");
    const bool folder = entry.at("type") == "directory";
    auto name = button(field(entry, "name"), [this, path, folder] {
        if (folder) openFiles(path);
        else showFile(path, {});
    }, Tone::link);
    auto line = tableRow({middle(icon(folder ? "folder.svg" : "file.svg", 17_dp)), name, space()});
    if (const auto level = entry.value("added", string{}); level == "danger") line->addView(pill(ru::addedRisk, red, redTint));
    else if (level == "unreviewed" || level == "doubt") line->addView(pill(ru::addedNote, amber, amberTint));
    else if (!level.empty()) line->addView(pill(ru::addedClean, green, greenTint));
    else if (entry.contains("new")) line->addView(pill(ru::madeByAgent, link, blueTint));
    if (entry.contains("changed")) line->addView(pill(ru::changedByAgent, link, blueTint));
    if (entry.contains("size")) line->addView(middle(label(ru::size(entry.at("size").get<std::size_t>()), 13_dp, muted)));
#ifdef __linux__
    // One width for all, so that the sizes stay in a column.
    auto program = row({});
    program->setCustomStyle({FixedSize{140_dp, {}}, Padding{0}});
    if (!folder) program->addView(button(programFor(path), [this, path] {
        request({"open", review.id, path}, [](Json) {});
    }, Tone::link));
    line->addView(program);
#endif
    return line;
}

void Window::filePage(const Box& body) {
    auto head = row({button(ru::allFiles, [this] { openFiles(files.folder); }, Tone::link),
                     detail(files.opened, ink, true, 15_dp)});
#ifdef __linux__
    if (files.key.empty()) head->addView(button(programFor(files.opened), [this, path = files.opened] {
        request({"open", review.id, path}, [](Json) {});
    }));
#endif
    body->addView(head);
    if (!files.key.empty()) body->addView(text(ru::heldReading, red));
    if (!files.contents.is_string()) {
        body->addView(text(ru::noText, muted));
        return;
    }
    const auto& contents = files.contents.get_ref<const string&>();
    if (contents.empty()) {
        body->addView(text(ru::emptyFile, muted));
        return;
    }
    // A page ends with a line, or within one that is longer than a page.
    static constexpr std::size_t chunk = 6000;
    auto end = std::min(contents.size(), files.textOffset + chunk);
    if (end < contents.size()) {
        if (const auto stop = contents.rfind('\n', end); stop != string::npos && stop > files.textOffset) end = stop + 1;
        while (end < contents.size() && (contents[end] & 0xc0) == 0x80) ++end;
    }
    auto sheet = column({code(contents.substr(files.textOffset, end - files.textOffset))});
    sheet->setCustomStyle({Expanding{1, 0}, BackgroundSolid{canvas}, Padding{10_dp, 12_dp}, BorderRadius{4_dp}});
    body->addView(sheet);
    if (contents.size() <= chunk) return;
    auto prev = button(ru::previous, [this] {
        const auto& all = files.contents.get_ref<const string&>();
        auto start = files.textOffset - std::min(chunk, files.textOffset);
        if (start) {
            if (const auto stop = all.find('\n', start); stop != string::npos && stop + 1 < files.textOffset) start = stop + 1;
            while (start && (all[start] & 0xc0) == 0x80) --start;
        }
        files.textOffset = start;
        resetScroll = dirty = true;
    });
    prev->setEnabled(files.textOffset != 0);
    auto next = button(ru::next, [this, end] {
        files.textOffset = end;
        resetScroll = dirty = true;
    });
    next->setEnabled(end < contents.size());
    body->addView(row({prev, next, space()}));
}

void Window::filesPage(const Box& body, const Json& s) {
    files.state = field(s, "state");
    if (!files.opened.empty()) return filePage(body);
    body->addView(row({button(ru::back, [this] { openSession(review.id); }, Tone::link), detail(projectLabel(s)),
                       dot(stateColor(files.state)), heading(statusText(s))}));
    if (files.state == "running" || files.state == "intervention") {
        body->addView(row({button(ru::sessionDisk, [this] {
            request({"disk", review.id, "show"}, [](Json) {});
            busy->setText(ru::waitFiles);
        }, Tone::primary), text(ru::diskHelp, muted)}));
    }
    dropZone(body);
    if (files.listing.is_null()) {
        body->addView(text(ru::loading, muted));
        return;
    }
    if (files.listing.contains("disk_error"))
        body->addView(detail(ru::diskError + ru::message(field(files.listing, "disk_error")), red));
    for (const auto& line : files.refused) body->addView(detail(ru::notAdded + line, red));
    if (files.added) body->addView(text(ru::checkedFiles + ru::count(files.added), green));
    for (const auto& note : files.notes) {
        auto box = card({row({detail(field(note, "path"), ink, true, 15_dp), pill(ru::addedNote, amber, amberTint)})}, amberTint);
        std::size_t shown = 0;
        for (const auto& hit : note.at("findings")) if (++shown <= 2) box->addView(evidence(hit));
        if (shown > 2) box->addView(label(ru::more + ru::count(shown - 2), 13_dp, muted));
        box->addView(row({space(), button(ru::understood, [this, key = field(note, "key")] {
            auto& notes = files.notes.get_ref<Json::array_t&>();
            std::erase_if(notes, [&](const Json& n) { return n.at("key") == key; });
            dirty = true;
        })}));
        body->addView(box);
    }
    for (const auto& item : files.listing.at("held")) heldFile(body, item);

    // Each part of the path leads to its folder.
    auto trail = row({button(ru::copyRoot, [this] { openFiles({}); }, Tone::link)}, 4_dp);
    for (std::size_t from = 0; from < files.folder.size();) {
        const auto to = std::min(files.folder.find('/', from), files.folder.size());
        trail->addView(label("/", 13_dp, muted));
        trail->addView(button(files.folder.substr(from, to - from), [this, path = files.folder.substr(0, to)] { openFiles(path); }, Tone::link));
        from = to + 1;
    }
    trail->addView(space());
#ifdef __linux__
    trail->addView(button(ru::openFolder, [this] { request({"open", review.id, files.folder}, [](Json) {}); }));
#endif
    const auto& entries = files.listing.at("entries");
    body->addView(trail);
    auto list = column({}, 0);
    if (files.offset >= entries.size()) files.offset = 0;
    for (auto i = files.offset; i < std::min(files.offset + pageSize, entries.size()); ++i) list->addView(fileRow(entries.at(i)));
    if (entries.empty()) list->addView(tableRow({text(ru::emptyFolder, muted)}));
    body->addView(list);
    pager(body, files.offset, entries.size());
    if (files.listing.at("more").get<bool>()) body->addView(text(ru::moreFiles, muted));
}

// After a decision that was carried out in part: what is in the original, by name while there are few.
string carriedOver(const Json& committed) {
    constexpr std::size_t most = 3;
    string names;
    for (std::size_t i = 0; i < std::min(most, committed.size()); ++i) names += (i ? ", " : "") + committed.at(i).get<string>();
    if (committed.size() > most) names += " " + string(ru::more) + ru::count(committed.size() - most);
    return ru::carried + ru::count(committed.size()) + " (" + names + ")" + ru::carriedRest;
}

void Window::showAlert(const Json& s, bool proposal) {
    alertId = field(s, "id");
    alertRevision = field(s, "revision");
    alertIntervention = false;
    const bool push = s.value("gitPushDenied", false);
    const auto& changes = s.at("changes");
    const auto restricted = static_cast<size_t>(std::count_if(changes.begin(), changes.end(),
        [](const auto& c) { return c.at("rule") != "employee" && c.at("rule") != "risk"; }));
    const bool canSelect = proposal && restricted < changes.size();
    const auto title = canSelect ? ru::alertQuestion : proposal ? ru::alertBlocked : push ? ru::gitPush :
                       s.value("inferenceDenied", false) ? ru::policyBlock : ru::launchFailed;
    auto info = column({detail(projectLabel(s), muted)}, 9_dp);
    auto actions = row({button(proposal ? ru::later : ru::close, [this] { alert->close(); }), space()});
    if (proposal) {
        if (s.at("denied")) info->addView(text(ru::denial, green));
        info->addView(heading(ru::detected, 15_dp));
        const auto entries = changesOf(changes);
        constexpr std::size_t most = 10; // rows that fit the notice
        auto tree = readTree(projectName(s), entries, 0, most);
        if (const auto rows = tree::rows({}, entries).size(); rows > most)
            tree->addView(label(ru::more + ru::count(rows - most), 13_dp, muted));
        tree->setCustomStyle({Expanding{1, 0}, LayoutSpacing{7_dp}, BackgroundSolid{canvas}, Border{1_dp, line},
                              BorderRadius{3_dp}, Padding{10_dp, 12_dp}});
        info->addView(legend(entries));
        info->addView(tree);
        if (s.value("gitMetadataDenied", false)) info->addView(text(ru::gitLocked, red));
        if (restricted) info->addView(text(ru::restricted + ru::count(restricted), red));
        if (const auto& committed = s.at("committed"); !committed.empty()) info->addView(detail(carriedOver(committed), amber));
        else if (canSelect) info->addView(text(ru::allowHelp, muted));
        if (!canSelect) info->addView(text(ru::prohibited, muted));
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
    // At most ten rows and three notes: the window grows to fit them.
    present(title, canSelect ? accent : red, info, actions);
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
    auto back = button(ru::back, [this] { go(returnPage); }, Tone::link);
    auto summary = column({row({back, detail(projectLabel(s)), dot(stateColor(state)), heading(statusText(s))}),
                           tableRow({label(ru::session, 13_dp, muted), detail(review.id),
                                     label(timestamp(field(s, "created")), 13_dp, muted)})});
    if (s.contains("policy")) summary->addView(row({
        label(ru::version + field(s, "policy").substr(0, 12), 13_dp, muted), space(),
        label(s.value("backend", "native") == "vm" ? ru::vmIsolation : ru::nativeIsolation, 13_dp)}));
    body->addView(summary);
    if (s.at("denied")) summary->addView(text(ru::denial, green));
    else if (s.at("demo") == "delete" && !active(s)) summary->addView(text(ru::notVerified, amber));
    const bool omp = s.at("agent") == "omp";
    if (omp && s.contains("model")) {
        auto model = row({detail(string(ru::model) + ": " + field(s, "model"), muted)});
        // A live session reports its connection; a starting one has none yet, a finished one none left.
        if (state == "running" || state == "intervention" || state == "paused") {
            const bool online = s.value("connection", "") == "connected";
            model->addView(label(online ? ru::modelOnline : ru::modelOffline, 13_dp, online ? green : amber));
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
    if (s.contains("key_probes")) {
        string paths;
        for (const auto& path : s.at("key_probes")) paths += (paths.empty() ? "" : ", ") + path.get<string>();
        body->addView(card({heading(ru::keysTitle, 15_dp, amber), detail(paths, ink, true), text(ru::keysHelp)}, amberTint));
    }
    auto openCopy = button(ru::filesTitle, [this] { openFiles({}); });
    if (active(s)) {
        summary->addView(text(omp ? ru::terminalActive : ru::persist, muted));
        auto actions = row({});
        if (holdsFiles(s) && state == "running") {
            actions->addView(button(ru::finish, [this] { sessionCommand({"finish", review.id}); }, Tone::primary));
            actions->addView(openCopy);
        }
        actions->addView(button(ru::stop, [this] { sessionCommand({"stop", review.id}); }, Tone::danger));
        actions->addView(space());
        summary->addView(actions);
    } else if (state == "intervention") {
        auto box = card({}, amberTint);
        interventionDetails(box, s.at("intervention"), 20);
        const auto asked = question(s.at("intervention"));
        box->addView(text(asked.help));
        auto actions = row({button(asked.deny, [this, s] { intervene(s, "deny"); }, Tone::danger), space(),
                            button(asked.allow, [this, s] { intervene(s, "allow"); }, Tone::primary)});
        if (asked.always)
            actions->addView(1, button(ru::phraseAlways, [this, s] { intervene(s, "always"); }, Tone::link));
        box->addView(actions);
        body->addView(box);
    } else if (state == "paused") {
        summary->addView(text(ru::pausedHelp, muted));
        summary->addView(row({button(ru::resume, [this] { terminalCommand({"resume", review.id}); }, Tone::primary),
                              openCopy, button(ru::finish, [this] { sessionCommand({"finish", review.id}); }), space()}));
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
    if (state == "applied" || (state != "review" && !s.at("committed").empty())) {
        const auto& committed = s.at("committed");
        // Sessions of earlier versions kept only the paths.
        std::vector<tree::Change> done;
        if (s.contains("applied")) done = changesOf(s.at("applied"));
        else for (const auto& path : committed) done.push_back({path.get<string>(), {}});
        const auto count = tree::rows({}, done).size();
        auto box = card({heading(ru::committed + ru::count(committed.size()), 16_dp, green)});
        pager(box, review.committedOffset, count, treeSize);
        box->addView(readTree(projectName(s), done, review.committedOffset, treeSize, true));
        if (const auto declined = s.value("declined", std::size_t{}))
            box->addView(text(ru::declined + ru::count(declined), muted));
        body->addView(box);
    }
    if (state != "review") {
        auto log = section(ru::sessionEvents);
        std::size_t shown = 0;
        for (const auto& e : events) {
            if (e.at("session") != review.id) continue;
            const auto& outcome = field(e, "outcome");
            auto what = eventName(e);
            if (e.contains("path") && e.at("path") != ".") what += "  " + field(e, "path");
            if (e.contains("tool")) what += "  " + field(e, "tool");
            if (countsFiles(e)) what += "  " + (ru::affected + ru::count(e.at("count").get<std::size_t>()));
            if (e.value("times", std::size_t{1}) > 1) what += ",  " + ru::times(e.at("times").get<std::size_t>());
            log->addView(tableRow({label(span(e), 12_dp, muted),
                                   detail(what), label(eventResult(e), 13_dp, notGiven(e) ? muted : outcome == "denied" ? red :
                                                                              outcome == "absent" ? amber : ink)}));
            if (++shown == 8) break;
        }
        if (shown) body->addView(log);
        return;
    }

    const auto& changes = s.at("changes");
    const auto deleted = std::count_if(changes.begin(), changes.end(), [](const auto& c) {
        return c.at("kind") == "delete" && c.at("type") == "file";
    });
    summary->addView(text(deleted ? ru::deletion(deleted) :
                          ru::proposed + ru::count(changes.size()) + ". " + ru::untouched, deleted ? amber : green, 16_dp));
    // One line: the panes below need the room.
    if (const auto& committed = s.at("committed"); !committed.empty()) summary->addView(detail(carriedOver(committed), amber));
    summary->addView(legend(changesOf(changes)));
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
    summary->addView(row({reject, text(ru::treeHelp, muted), apply}, 14_dp));
    if (changes.empty()) return;
    const auto treePlace = treePane->scroll(), comparePlace = comparePane->scroll();
    treePane->setContents(filled(changeTree(s)));
    treePane->setScroll(treePlace);
    comparePane->setContents(filled(comparison(review.opened == tree::none ? Json() : changes.at(review.opened))));
    comparePane->setScroll(comparePlace);
    auto both = row({treePane, comparePane}, 12_dp);
    both->setCustomStyle({Expanding{1, 1}, LayoutSpacing{12_dp}});
    body->addView(both);
    panes = true;
}

Box Window::changeTree(const Json& s) {
    const auto& items = s.at("changes");
    const auto changes = std::make_shared<const std::vector<tree::Change>>(changesOf(items));
    const auto rows = std::make_shared<const tree::Rows>(tree::rows(projectName(s), *changes));
    std::vector<std::size_t> shown;
    for (std::size_t i = 0; i < rows->size();) {
        shown.push_back(i);
        i = review.closed.contains((*rows)[i].path) ? (*rows)[i].end : i + 1;
    }
    auto box = column({}, 0);
    for (auto at = review.offset >= shown.size() ? 0 : review.offset; at < std::min(shown.size(), review.offset + treeSize); ++at) {
        const auto index = shown[at];
        const auto& entry = (*rows)[index];
        const auto* change = entry.change == tree::none ? nullptr : &(*changes)[entry.change];
        const auto [open, selected] = tree::tally(*rows, *changes, index, review.selected);
        auto check = _new<ACheckBox>();
        check->addAssName(AString("#tick:" + entry.path));
        check->checked() = open && open == selected;
        check->setEnabled(open);
        connect(check->checked().changed, this, [this, rows, changes, index](bool) {
            // A folder that is selected in part becomes selected in whole, and then clear.
            const auto before = review.selected;
            tree::select(*rows, *changes, index, true, review.selected, review.implied);
            if (review.selected == before) tree::select(*rows, *changes, index, false, review.selected, review.implied);
            dirty = true;
        });

        Views lines{detail(entry.name, change ? look(change->kind).color : ink, !index)};
        if (change) {
            const auto& item = items.at(entry.change);
            if (!allowed(item)) lines << detail(ru::rule(field(item, "rule")), red, false, 12_dp);
            else if (unread(item)) lines << detail(ru::configDiff, muted, false, 12_dp);
            else if (item.value("control", false)) lines << detail(ru::configChange, amber, false, 12_dp);
        }
        const bool parent = entry.end > index + 1;
        const bool closed = review.closed.contains(entry.path);
        _<AView> arrow;
        if (index && parent) arrow = icon(closed ? "closed.svg" : "open.svg", 11_dp);
        else if (index) {
            arrow = container<AStackedLayout>({});
            arrow->setCustomStyle({FixedSize{11_dp}, Margin{0}});
        }
        auto info = treeRow(entry, change, std::move(lines), arrow,
                            change ? changeWord(*change) : selected ? ru::chosen(selected, open) : string{},
                            change ? look(change->kind).color : muted);
        const bool shownHere = change && entry.change == review.opened;
        info->setCustomStyle({Expanding{1, 0}, LayoutSpacing{7_dp}, Padding{5_dp, 8_dp, 5_dp, 4_dp}, BorderRadius{3_dp},
                              BackgroundSolid{shownHere ? blueTint : canvas}});
        if (index) {
            info->setCursor(ACursor::POINTER);
            connect(info->clicked, this, [this, path = entry.path, parent, closed, target = entry.change] {
                if (parent) {
                    if (closed) review.closed.erase(path);
                    else review.closed.insert(path);
                    dirty = true;
                }
                if (target != tree::none) compare(target);
            });
        }
        box->addView(row({middle(check), info}, 4_dp));
    }
    pager(box, review.offset, shown.size(), treeSize);
    box->setCustomStyle({Expanding{1, 0}, LayoutSpacing{0}, Padding{6_dp, 6_dp, 6_dp, 10_dp}});
    return box;
}

// Opens the first change, so that the page never starts empty. A file that steers agents waits for the employee.
void Window::compareFirst() {
    const auto* s = current();
    if (!connected || !s || s->at("state") != "review") return;
    review.untouched = false;
    const auto& items = s->at("changes");
    for (const auto& entry : tree::rows({}, changesOf(items))) {
        if (entry.change == tree::none || entry.folder || items.at(entry.change).value("control", false)) continue;
        // Nobody asked for this command, so it must not take away the reason a decision failed.
        auto said = failure;
        compare(entry.change);
        failure = std::move(said);
        return notice();
    }
}

void Window::compare(std::size_t change) {
    const auto* s = current();
    if (!s || operation.valid()) return;
    review.untouched = false;
    request({"preview", review.id, field(s->at("changes").at(change), "path")}, [this, change, id = review.id](Json result) {
        if (id != review.id) return;
        for (auto& doc : sessions) {
            if (doc.at("id") == review.id && doc.at("revision") == review.revision)
                doc.at("changes").at(change)["previewed"] = true;
        }
        if (result.value("document", false))
            for (const char* side : {"before", "after"}) {
                auto words = ru::documentText(field(result, side));
                // The words of a document do not end with a line break; without one, adding a line also changes the line above.
                if (!words.empty() && !words.ends_with('\n')) words += '\n';
                result[side] = std::move(words);
            }
        review.opened = change;
        review.previewPage = 0;
        review.preview = std::move(result);
        auto contents = [this](const char* side) {
            const auto& value = field(review.preview, side);
            return ru::preview(value) == value ? std::string_view(value) : std::string_view();
        };
        review.difference = diff::compare(contents("before"), contents("after"));
        diff::wrap(review.difference.lines);
        comparePane->setScroll({0, 0});
        dirty = true;
    });
}

// One line of the comparison: its numbers in the original and in the copy, the sign and the text.
// `digits` is the width of the numbers; a new or a deleted file has one column of them.
Box diffRow(const diff::Line& entry, AMetric digits, bool created, bool deleted) {
    using enum diff::Mark;
    if (entry.mark == skipped) {
        auto gap = row({label(ru::unchanged(entry.count), 12_dp, muted), space()});
        gap->setCustomStyle({Expanding{1, 0}, Padding{4_dp, 12_dp}, Margin{3_dp, 0}, BackgroundSolid{surface}});
        return gap;
    }
    const auto color = entry.mark == removed ? red : entry.mark == added ? green : ink;
    auto gutter = [](const string& value, AColor ink, AMetric width) {
        auto view = _new<ALabel>(AString(value));
        view->setCustomStyle({mono(), TextColor{ink}, FontSize{13_dp}, FixedSize{width, {}}, ATextAlign::RIGHT, Margin{0}, Padding{0}});
        return view;
    };
    auto number = [&](std::size_t n) { return gutter(n ? std::to_string(n) : string{}, muted, digits); };
    const auto* sign = entry.mark == removed ? "-" : entry.mark == added ? "+" : " ";
    auto content = column({code(entry.text, color)}, 0);
    if (entry.endless) content->addView(label(ru::noLineBreak, 12_dp, amber));
    auto box = row({});
    if (!created) box->addView(number(entry.before));
    if (!deleted) box->addView(number(entry.after));
    box->addView(gutter(sign, color, 12_dp));
    box->addView(content);
    box->setCustomStyle({Expanding{1, 0}, LayoutSpacing{8_dp}, Padding{1_dp, 10_dp},
                         BackgroundSolid{entry.mark == removed ? redTint : entry.mark == added ? greenTint : canvas}});
    return box;
}

Box Window::comparison(const Json& change) {
    auto body = column({});
    body->setCustomStyle({Expanding{1, 0}, LayoutSpacing{10_dp}, Padding{12_dp, 14_dp}});
    if (change.is_null()) {
        body->addView(text(ru::pickChange, muted));
        return body;
    }
    const auto& path = field(change, "path");
    const auto& rule = field(change, "rule");
    const bool folder = change.at("type") == "directory";
    const auto& kind = field(change, "kind");
    const bool created = kind == "add", deleted = kind == "delete";
    const bool document = review.preview.value("document", false);
    const auto& [lines, removed, added] = review.difference;
    body->addView(detail(path, ink, true, 14_dp));
    if (created || deleted) {
        const auto* fate = deleted ? folder ? ru::folderGoes : ru::fileGoes : folder ? ru::folderComes : ru::fileComes;
        body->addView(heading(fate, 14_dp, deleted ? red : green));
    }
    if (!folder) {
        auto size = [&change](const char* side) {
            return change.at(side).is_null() ? string(ru::absent) : ru::count(change.at(side).get<std::size_t>()) + ru::bytes;
        };
        body->addView(label(ru::was + size("before") + "    " + ru::becomes + size("after"), 12_dp, muted));
    }
    if (!allowed(change)) body->addView(text(ru::rule(rule), red));
    if (change.value("control", false)) {
        body->addView(label(ru::configChange, 13_dp, amber, true));
        if (change.contains("findings")) for (const auto& hit : change.at("findings"))
            if (hit.at("level") == "danger") body->addView(evidence(hit));
        if (rule == "risk" && allowed(change)) body->addView(text(ru::riskAccepted, amber));
        else if (rule == "risk")
            body->addView(row({button(ru::acceptRisk, [this, path, index = review.opened] { showRisk(path, index); },
                                      Tone::danger), space()}));
    }
    if (removed || added) {
        body->addView(row({label(ru::linesRemoved + ru::count(removed), 14_dp, removed ? red : muted),
                           label(ru::linesAdded + ru::count(added), 14_dp, added ? green : muted), space()}, 20_dp));
    }
    // A folder, a large or a binary file has a description instead of lines.
    bool described = false;
    for (const char* side : {"before", "after"}) {
        const auto& value = field(review.preview, side);
        if (folder || change.at(side).is_null() || ru::preview(value) == value) continue;
        const bool old = side == std::string_view("before");
        body->addView(detail((old ? ru::was : ru::becomes) + ru::preview(value), old ? red : green));
        described = true;
    }
    if (described) body->addView(text(ru::previewLimit, muted, 13_dp));
    if (document) body->addView(text(ru::documentHelp, muted));
    if (lines.empty()) {
        if (!described && !folder) body->addView(text(created || deleted ? ru::noLines : ru::sameLines, muted));
        return body;
    }
    const auto pages = diff::pages(lines);
    const auto at = std::min(review.previewPage, pages.size() - 1);
    auto turn = [&] {
        auto to = [this](std::size_t target) {
            review.previewPage = target;
            comparePane->setScroll({0, 0});
            dirty = true;
        };
        auto prev = button(ru::previous, [to, at] { to(at - 1); });
        auto next = button(ru::next, [to, at] { to(at + 1); });
        prev->setEnabled(at != 0);
        next->setEnabled(at + 1 < pages.size());
        return row({prev, label(ru::count(at + 1) + " / " + ru::count(pages.size()), 13_dp, muted), next, space()});
    };
    if (pages.size() > 1) body->addView(turn());
    auto table = column({}, 0);
    table->setCustomStyle({Expanding{1, 0}, LayoutSpacing{0}, BackgroundSolid{canvas}, Border{1_dp, line}, Padding{6_dp, 0}});
    const auto end = at + 1 < pages.size() ? pages[at + 1] : lines.size();
    std::size_t last = 0;
    for (auto i = pages[at]; i < end; ++i) last = std::max({last, lines[i].before, lines[i].after});
    const auto digits = 9_dp * float(std::max<std::size_t>(2, std::to_string(last).size()));
    for (auto i = pages[at]; i < end; ++i) table->addView(diffRow(lines[i], digits, created, deleted));
    body->addView(table);
    if (pages.size() > 1) body->addView(turn());
    return body;
}

void Window::confirmPage(const Box& body, const Json& s) {
    auto box = card({detail(projectLabel(s)), detail(ru::session + review.id, muted)});
    body->addView(box);
    if (review.rejecting) {
        box->addView(text(s.at("committed").empty() ? ru::confirmReject : ru::confirmRejectRest));
    } else {
        box->addView(text(ru::confirmApply + string(": ") + ru::count(review.selected.size()), green, 16_dp));
        box->addView(text(ru::rest + ru::count(s.at("changes").size() - review.selected.size()), amber));
        auto chosen = changesOf(s.at("changes"));
        std::erase_if(chosen, [this](const auto& c) { return !review.selected.contains(c.path); });
        pager(box, review.committedOffset, tree::rows({}, chosen).size(), treeSize);
        box->addView(readTree(projectName(s), chosen, review.committedOffset, treeSize));
    }
    auto back = button(ru::back, [this] { page = Page::session; dirty = true; });
    auto confirm = button(review.rejecting ? ru::reject : ru::confirmApply, [this] {
        Command command{"decide", review.id, review.revision};
        if (!review.rejecting) command.insert(command.end(), review.selected.begin(), review.selected.end());
        sessionCommand(std::move(command));
    }, review.rejecting ? Tone::danger : Tone::primary);
    auto answers = row({back, space(), confirm});
    answers->setCustomStyle({Expanding{1, 0}, LayoutSpacing{10_dp}, Padding{8_dp, 0, 0}});
    box->addView(answers);
}

} // namespace

_<AWindow> mainWindow(Backend backend) {
    return _new<Window>(std::move(backend));
}
} // namespace desktop
