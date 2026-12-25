#pragma once

#include <algorithm>
#include <charconv>
#include <chrono>
#include <map>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

// How the window shows the event log. The log itself and its export keep every record.
namespace desktop::journal {
using Json = nlohmann::json;

inline std::chrono::sys_seconds moment(std::string_view utc) {
    auto number = [utc](std::size_t at, std::size_t size) {
        int value = 0;
        if (at + size <= utc.size()) std::from_chars(utc.data() + at, utc.data() + at + size, value);
        return value;
    };
    using namespace std::chrono;
    return sys_days{year{number(0, 4)} / number(5, 2) / number(8, 2)} + hours{number(11, 2)} + minutes{number(14, 2)} +
           seconds{number(17, 2)};
}

// A refusal of the system, not a decision of a person.
inline bool refusal(const Json& e) {
    return (e.at("outcome") == "denied" || e.at("outcome") == "absent") && e.at("action") != "intervention" &&
           (!e.contains("reviewer") || e.at("reviewer").is_null());
}

// Repeated refusals of one file become one event with `times` and `first`, the time of the earliest. Findings of one
// file become one event with all their `objects` and `rules`. Everything else, above all decisions, stays as it is.
// EVENTS are sorted from the newest; an event more than ten minutes older than its group starts a new one.
inline Json merged(const Json& events) {
    using namespace std::chrono_literals;
    Json out = Json::array();
    std::map<std::string, std::size_t> open;
    for (const auto& e : events) {
        const bool finding = e.at("action") == "config_finding", denied = refusal(e);
        const auto path = e.value("path", std::string{});
        const auto file = "finding\n" + e.at("agent").dump() + path;
        if (!finding && !denied) {
            // A decision about the file separates what was found before it from what was found after.
            open.erase(file);
            out.push_back(e);
            continue;
        }
        auto fresh = e;
        fresh["first"] = e.at("time");
        if (denied) fresh["times"] = e.value("count", std::size_t{1});
        fresh.erase(denied ? "count" : "entry");
        fresh["objects"] = Json::array();
        if (finding && e.contains("name")) fresh["objects"].push_back({{"object", e.at("object")}, {"name", e.at("name")}});
        const auto key = finding ? file : "denied\n" + Json{e.at("session"), e.at("agent"), e.at("action"), path}.dump();
        const auto group = open.find(key);
        if (group == open.end() || moment(out[group->second].at("first").get<std::string>()) -
                                   moment(e.at("time").get<std::string>()) > 10min) {
            open[key] = out.size();
            out.push_back(std::move(fresh));
            continue;
        }
        auto& into = out[group->second];
        into["first"] = e.at("time");
        if (denied) {
            into["times"] = into.at("times").get<std::size_t>() + fresh.at("times").get<std::size_t>();
            continue;
        }
        if (e.at("outcome") == "danger") into["outcome"] = "danger";
        for (const char* list : {"objects", "rules"}) {
            if (!fresh.contains(list) || !into.contains(list)) continue;
            auto& known = into[list];
            for (const auto& value : fresh.at(list))
                if (std::find(known.begin(), known.end(), value) == known.end()) known.push_back(value);
        }
    }
    return out;
}
} // namespace desktop::journal
