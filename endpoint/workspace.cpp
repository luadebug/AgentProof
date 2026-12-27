#include "workspace_policy.hpp"
#include "agent.hpp"
#include "configs.hpp"
#include "state.hpp"
#include "tree.hpp"

#include <algorithm>
#include <cerrno>

namespace workspace {
using json = nlohmann::json;
using namespace std::chrono_literals;

namespace {
// One decision covers a burst: `rm -rf` asks once, not once per file.
constexpr auto quiet = 2s;
// More than this many distinct originals rewritten within the window is a mass modification.
constexpr auto window = 10s;
constexpr std::size_t threshold = 20;
constexpr std::size_t sample = 20;
constexpr std::uint64_t mib = 1ull << 20;
// The disk of the session folder never fills up completely because of one session.
constexpr std::uint64_t spare = 256 * mib;
} // namespace

bool Quota::charge(std::uint64_t bytes) {
    if (bytes > limit - std::min(used, limit)) return false;
    used += bytes;
    return true;
}

void Quota::release(std::uint64_t bytes) { used -= std::min(used, bytes); }

bool Policy::secret(const std::string& rel) const { return !plain && agent::protected_path(rel, rules); }
bool Policy::git(const std::string& rel) const { return !plain && state::git_metadata(rel); }
void Policy::touch() { touched.store(Clock::now().time_since_epoch().count(), std::memory_order_relaxed); }

int Policy::guarded(const std::string& rel) {
    if (secret(rel)) {
        // Credentials are withheld for everyone; the rest is the administrator's policy.
        static const json defaults{{"exclude", json::array()}, {"git_history", true}};
        const bool credential = agent::protected_path(rel, defaults) && !agent::harness_path(rel);
        return deny(credential ? "credential" : "withheld", rel), EACCES;
    }
    if (git(rel)) {
        // `git diff` locks the index to refresh its file times and goes on without it. Nothing to report.
        if (!rel.ends_with(".git/index.lock")) deny("git_metadata", rel);
        return EROFS;
    }
    return 0;
}

bool Policy::live(const std::string& rel) {
    std::lock_guard lock(mutex);
    return originals.contains(rel);
}

bool Policy::refused(const std::string& rel) { return secret(rel) && !agent::harness_path(rel) && live(rel); }

void Policy::missing(const std::string& rel, const std::string& program) {
    if (!plain || !agent::key_folder(rel)) return;
    // The sandbox runs omp as /agent. A virtual machine hides who asked, so its server stands for omp too.
    const bool harness = program.empty() || program == "agent" || program.starts_with("qemu") || program == "virtiofsd";
    static const std::set<std::string> startup{".aws/config", ".aws/credentials", ".ssh/config"};
    if (!harness || !startup.contains(rel)) deny("credential", "~/" + rel, "absent");
}

void Policy::deny(const char* action, const std::string& rel, const char* outcome) {
    std::lock_guard lock(mutex);
    ++denials[{action, outcome, rel}];
}

void Policy::forget(const std::string& rel) {
    std::lock_guard lock(mutex);
    for (auto* set : {&originals, &modified}) {
        set->erase(rel);
        for (auto it = set->lower_bound(rel + '/'); it != set->end() && it->starts_with(rel + '/');) it = set->erase(it);
    }
}

void Policy::settle(Clock::time_point now) {
    if (!burst || now - burst->last < quiet) return;
    events.push_back({{"action", "intervention"}, {"outcome", burst->allow ? "allowed" : "denied"},
                      {"kind", burst->kind}, {"count", burst->count}, {"path", burst->path},
                      {"automatic", burst->automatic}});
    burst.reset();
}

void Policy::flush() {
    if (burst) {
        burst->last = Clock::time_point{};
        settle(Clock::now());
    }
}

int Policy::intercept(std::unique_lock<std::mutex>& lock, const std::string& kind, const std::string& rel) {
    for (;;) {
        if (closed) return EACCES;
        const auto now = Clock::now();
        settle(now);
        if (burst && burst->kind == kind) {
            burst->last = now;
            ++burst->count;
            return burst->allow ? 0 : EACCES;
        }
        if (!ask) {
            flush();
            burst = Burst{kind, false, 1, rel, now, true};
            return EACCES;
        }
        if (pending && (pending->kind != kind || pending->decision)) {
            changed.wait(lock);
            continue;
        }
        if (!pending) {
            flush();
            pending = std::make_shared<Pending>();
            pending->kind = kind;
            pending->revision = state::random_id();
        }
        auto mine = pending;
        ++mine->count;
        if (mine->paths.size() < sample) mine->paths.push_back(rel);
        changed.wait(lock, [&] { return mine->decision.has_value() || closed; });
        return mine->decision.value_or(false) ? 0 : EACCES;
    }
}

int Policy::instructions(const std::string& rel, platform::Handle input) {
    try {
        auto review = configs::inspect(storage, project, rel, "-", input, plain);
        auto& findings = review.at("findings");
        if (!configs::dangerous(findings)) return 0;
        std::unique_lock lock(mutex);
        changed.wait(lock, [&] { return closed || !pending; });
        if (closed) return EACCES;
        // A decision belongs to these exact bytes, never to a burst of writes.
        auto mine = pending = std::make_shared<Pending>();
        mine->kind = "instructions";
        mine->revision = state::random_id();
        mine->paths.push_back(plain ? "~/" + rel : rel);
        mine->count = 1;
        mine->findings = std::move(findings);
        changed.wait(lock, [&] { return closed || mine->decision.has_value(); });
        return mine->decision.value_or(false) ? 0 : EACCES;
    } catch (const std::exception&) {
        deny("configuration_check", rel);
        return EACCES;
    }
}

std::uint64_t Policy::larger(std::uint64_t bytes) const {
    std::error_code error;
    const auto disk = std::filesystem::space(storage, error);
    if (error || disk.available <= spare) return 0;
    const auto most = std::min(quota->cap, quota->used + (disk.available - spare)) / mib * mib;
    const auto needed = (quota->used + bytes + mib - 1) / mib * mib;
    return most < needed || most <= quota->limit ? 0 : std::min(most, std::max(quota->limit * 2, needed));
}

bool Policy::reserve(std::unique_lock<std::mutex>& accounting, std::uint64_t bytes, const std::string& rel) {
    for (;;) {
        if (quota->charge(bytes)) return true;
        const auto size = interactive && !quota->refused ? larger(bytes) : 0;
        json detail{{"size_mib", quota->limit / mib}, {"next_mib", size / mib}};
        // Everyone else takes the policy lock first and the quota lock second.
        accounting.unlock();
        if (!size) {
            deny("space", rel);
            accounting.lock();
            return false;
        }
        bool allowed = false;
        {
            std::unique_lock lock(mutex);
            if (closed || pending) {
                changed.wait(lock, [&] { return closed || !pending; });
                allowed = !closed; // The answer to the other question may have made room.
            } else {
                auto mine = pending = std::make_shared<Pending>();
                mine->kind = "space";
                mine->revision = state::random_id();
                mine->paths.push_back(plain ? "~/" + rel : rel);
                mine->count = 1;
                mine->detail = std::move(detail);
                changed.wait(lock, [&] { return closed || mine->decision.has_value(); });
                allowed = mine->decision.value_or(false);
            }
        }
        accounting.lock();
        if (!allowed) return false;
    }
}

int Policy::destroy(const std::string& rel) {
    std::unique_lock lock(mutex);
    if (!originals.contains(rel)) return 0;
    return intercept(lock, "delete", rel);
}

int Policy::modify(const std::string& rel) {
    std::unique_lock lock(mutex);
    if (!originals.contains(rel) || modified.contains(rel)) return 0;
    const auto now = Clock::now();
    settle(now);
    const bool active = (burst && burst->kind == "rewrite") || (pending && pending->kind == "rewrite");
    while (!recent.empty() && now - recent.front().first > window) recent.pop_front();
    if (!active && recent.size() < threshold) {
        recent.emplace_back(now, rel);
        modified.insert(rel);
        return 0;
    }
    const int error = intercept(lock, "rewrite", rel);
    if (!error) modified.insert(rel);
    return error;
}

// Denied mass modification: put the originals back into the private copy.
std::size_t Policy::restore() {
    std::size_t count = 0;
    for (const auto& [time, rel] : recent) {
        // The original is live and may have changed since preflight. It is
        // not a trusted source of instructions for the running session.
        if (configs::candidate(rel)) continue;
        if (restore_file(rel)) {
            modified.erase(rel);
            ++count;
        }
    }
    recent.clear();
    return count;
}

void Filesystem::publish(const std::filesystem::path& root, const std::string& name, const json* before,
                         const std::filesystem::path& stage, const json* after) {
    auto cost = [](const json* entry) -> std::uint64_t {
        if (!entry) return 0;
        return entry_cost + (entry->at("size").is_null() ? 0 : entry->at("size").get<std::uint64_t>());
    };
    const auto old = cost(before), next = cost(after);
    std::unique_lock mutation(impl->mutation, std::try_to_lock);
    state::require(mutation.owns_lock(), "File is busy");
    auto& quota = *impl->quota;
    std::lock_guard accounting(quota.mutex);
    if (next > old) state::require(quota.charge(next - old), "Not enough space in the session");
    try {
        tree::publish(root, name, before, stage, after);
    } catch (...) {
        if (next > old) quota.release(next - old);
        throw;
    }
    if (old > next) quota.release(old - next);
    impl->touch();
}

std::chrono::steady_clock::time_point Filesystem::active() const {
    return Clock::time_point(Clock::duration(impl->touched.load(std::memory_order_relaxed)));
}

std::optional<Prompt> Filesystem::prompt() {
    std::lock_guard lock(impl->mutex);
    if (!impl->pending || impl->pending->decision) return std::nullopt;
    const auto& p = *impl->pending;
    return Prompt{p.kind, p.paths, p.count, p.revision, p.findings, p.detail};
}

bool Filesystem::decide(const std::string& revision, bool allow) {
    std::lock_guard lock(impl->mutex);
    auto& p = impl->pending;
    if (!p || p->decision || p->revision != revision) return false;
    p->decision = allow;
    if (p->kind == "instructions") {
        for (const auto& hit : p->findings) {
            if (hit.at("level") != "danger") continue;
            json event{{"action", "intervention"}, {"outcome", allow ? "allowed" : "denied"},
                       {"kind", p->kind}, {"count", 1}, {"path", p->paths.front()}, {"automatic", false}};
            for (const auto key : {"scope", "root", "entry", "family", "sha256", "rules"})
                event[key] = hit.at(key);
            impl->events.push_back(std::move(event));
        }
    } else if (p->kind == "space") {
        std::lock_guard accounting(impl->quota->mutex);
        if (allow) impl->quota->limit = std::max(impl->quota->limit, p->detail.at("next_mib").get<std::uint64_t>() * mib);
        else impl->quota->refused = true;
        impl->events.push_back({{"action", "intervention"}, {"outcome", allow ? "allowed" : "denied"}, {"kind", p->kind},
                                {"count", 1}, {"path", p->paths.front()}, {"automatic", false}});
    } else {
        impl->burst = Policy::Burst{p->kind, allow, p->count, p->paths.front(), Clock::now(), false};
    }
    if (p->kind == "rewrite") {
        if (!allow) {
            const auto restored = impl->restore();
            impl->events.push_back({{"action", "workspace"}, {"outcome", "restored"}, {"path", "."}, {"count", restored}});
        }
        impl->recent.clear();
    }
    p.reset();
    impl->changed.notify_all();
    return true;
}

json Filesystem::drain() {
    std::lock_guard lock(impl->mutex);
    impl->settle(Clock::now());
    json out = std::move(impl->events);
    impl->events = json::array();
    for (const auto& [key, count] : impl->denials)
        out.push_back({{"action", key[0]}, {"outcome", key[1]}, {"path", key[2]}, {"count", count}});
    impl->denials.clear();
    return out;
}

void Filesystem::close() {
    std::lock_guard lock(impl->mutex);
    impl->closed = true;
    impl->flush();
    impl->changed.notify_all();
}
} // namespace workspace
