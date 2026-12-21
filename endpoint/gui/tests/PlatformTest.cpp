#include "ConfigWatch.hpp"
#include "endpoint.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <random>
#include <thread>

using namespace desktop;
using namespace std::chrono_literals;
namespace fs = std::filesystem;

namespace {
class Scratch {
public:
    fs::path root;
    Scratch() {
        std::random_device random;
        root = fs::temp_directory_path() / ("agentproof-watch-" + std::to_string(random()) + std::to_string(random()));
        fs::create_directory(root);
        root = fs::canonical(root);
    }
    Scratch(const Scratch&) = delete;
    Scratch& operator=(const Scratch&) = delete;
    ~Scratch() {
        std::error_code ignored;
        fs::remove_all(root, ignored);
    }
};

void write(const fs::path& path, const std::string& text) {
    std::ofstream(path, std::ios::binary) << text;
}

// Notifications arrive asynchronously; a change is reported within a few seconds or not at all.
bool reported(ConfigWatch& watch) {
    for (auto deadline = std::chrono::steady_clock::now() + 5s; std::chrono::steady_clock::now() < deadline;) {
        if (watch.changed()) return true;
        std::this_thread::sleep_for(20ms);
    }
    return false;
}

Json paths(std::initializer_list<fs::path> list) {
    Json result = Json::array();
    for (const auto& path : list) result.push_back(path.string());
    return result;
}
} // namespace

TEST(ConfigWatchTest, NewEntryInWatchedDirectoryIsReported) {
    Scratch scratch;
    ConfigWatch watch;
    ASSERT_TRUE(watch.install(paths({scratch.root})));
    EXPECT_FALSE(watch.changed());
    write(scratch.root / "settings.json", "{}");
    EXPECT_TRUE(reported(watch));
}

TEST(ConfigWatchTest, RewrittenConfigFileIsReported) {
    Scratch scratch;
    write(scratch.root / "settings.json", "{}");
    ConfigWatch watch;
    ASSERT_TRUE(watch.install(paths({scratch.root})));
    std::this_thread::sleep_for(200ms);
    watch.changed();
    write(scratch.root / "settings.json", R"({"hooks": {}})");
    EXPECT_TRUE(reported(watch));
}

TEST(ConfigWatchTest, RemovedWatchedDirectoryIsReported) {
    Scratch scratch;
    const auto directory = scratch.root / "skills";
    fs::create_directory(directory);
    ConfigWatch watch;
    ASSERT_TRUE(watch.install(paths({directory})));
    fs::remove(directory);
    EXPECT_TRUE(reported(watch));
}

TEST(ConfigWatchTest, MissingDirectoryLeavesTheWatchIncompleteButActive) {
    Scratch scratch;
    ConfigWatch watch;
    EXPECT_FALSE(watch.install(paths({scratch.root, scratch.root / "missing"})));
    write(scratch.root / "settings.json", "{}");
    EXPECT_TRUE(reported(watch));
}

TEST(ConfigWatchTest, ReplacementWatchesOnlyTheNewDirectories) {
    Scratch scratch;
    const auto before = scratch.root / "before", after = scratch.root / "after";
    fs::create_directory(before);
    fs::create_directory(after);
    ConfigWatch watch;
    ASSERT_TRUE(watch.install(paths({before})));
    ASSERT_TRUE(watch.install(paths({after})));
    write(before / "settings.json", "{}");
    std::this_thread::sleep_for(1s);
    EXPECT_FALSE(watch.changed());
    write(after / "settings.json", "{}");
    EXPECT_TRUE(reported(watch));
}

// The endpoint refuses an unknown command without reading its input. A large input must neither block the desktop
// on a full pipe nor end it with a broken-pipe signal; the refusal arrives as usual.
TEST(EndpointTest, UnreadInputStillYieldsTheRefusal) {
    try {
        invoke({"no-such-command"}, std::string(8 << 20, 'x'));
        FAIL() << "the endpoint accepted an unknown command";
    } catch (const Refusal& refusal) {
        EXPECT_FALSE(std::string(refusal.what()).empty());
    }
}
