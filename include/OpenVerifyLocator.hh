#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "OpenVerifySiteMap.hh"

// Refused: the site works, but does not say whether it has the path. Unknown: a timeout or another error.
enum class OpenVerifyStatAnswer { Found, Directory, Absent, Refused, Unknown };

// Sends one stat without waiting. `done` runs once, on any thread, also when the prober is destroyed.
class OpenVerifyStatProber {
   public:
    using Done = std::function<void(OpenVerifyStatAnswer)>;
    virtual ~OpenVerifyStatProber() = default;
    virtual void Stat(const std::string& pfn, bool davs, Done done) = 0;
};

// LRU map with an expiry per entry. Not thread-safe.
template <typename Value>
class OpenVerifyTtlLru {
   public:
    using Clock = std::chrono::steady_clock;
    explicit OpenVerifyTtlLru(size_t max_entries) : m_max(max_entries) {}

    Value* Get(const std::string& key, Clock::time_point now) {
        const auto it = m_map.find(key);
        if (it == m_map.end()) return nullptr;
        if (it->second->expiry <= now) {
            m_list.erase(it->second);
            m_map.erase(it);
            return nullptr;
        }
        m_list.splice(m_list.begin(), m_list, it->second);
        return &it->second->value;
    }

    void Put(const std::string& key, Value value, Clock::time_point expiry) {
        Erase(key);
        m_list.push_front({key, std::move(value), expiry});
        m_map[key] = m_list.begin();
        if (m_map.size() > m_max) {
            m_map.erase(m_list.back().key);
            m_list.pop_back();
        }
    }

    void Erase(const std::string& key) {
        const auto it = m_map.find(key);
        if (it == m_map.end()) return;
        m_list.erase(it->second);
        m_map.erase(it);
    }

    size_t Size() const { return m_map.size(); }

   private:
    struct Entry {
        std::string key;
        Value value;
        Clock::time_point expiry;
    };
    size_t m_max;
    std::list<Entry> m_list;  // front = most recently used
    std::unordered_map<std::string, typename std::list<Entry>::iterator> m_map;
};

struct OpenVerifyLocatorConfig {
    std::chrono::milliseconds head_start{300};  // for the likely sites, before the broadcast
    std::chrono::milliseconds timeout{10000};   // for the answers to one lookup step
    std::chrono::seconds found_ttl{1800};
    std::chrono::seconds missing_ttl{30};
    std::chrono::seconds directory_ttl{24 * 3600};
    std::chrono::seconds missing_directory_ttl{300};
    int max_unknown{5};  // consecutive stats without an answer before a site is left out
    std::chrono::milliseconds retry_site{60000};  // between the stats that test such a site again
    size_t max_files{500000};
    size_t max_directories{50000};
    // Called for every answer, on any thread and without a lock. `changed`: the site is now left out, or no longer.
    std::function<void(const std::string& rse, bool davs, OpenVerifyStatAnswer answer, bool changed)> on_answer{};
};

struct OpenVerifyLocation {
    // Unknown: not found, and a site did not answer. Directory: the path is not a file. HEAD requests cannot tell.
    enum class Status { Found, Absent, Unknown, Directory, Count };
    // The step that settled the lookup.
    enum class Via { FileCache, Directory, Hint, Broadcast, Redirector, Count };

    Status status{Status::Unknown};
    Via via{Via::Broadcast};
    std::string rse;
    std::string pfn;
    std::string host;
    int port{-1};
    bool redirector{false};            // found behind a redirector, so the site is not known
    std::vector<std::string> skipped;  // sites that were left out and could have the file, not cached
    size_t stats{0};
    int file_broadcasts{0};
    int directory_broadcasts{0};
    // Set if the search sent stats, and shared with the cached copies of its result. For the metrics: true once a
    // request was counted for this search.
    std::shared_ptr<std::atomic<bool>> counted{};
};

struct OpenVerifyLocateRequest {
    std::string lfn;
    bool davs{false};
    std::vector<std::string> exclude;  // RSEs that must not be asked, sorted. The result is cached separately
    // False: return nothing instead of waiting for another thread that looks for the same directory.
    bool wait{true};
    // Called at most once, as soon as the result is known, by the thread that called Locate() and before it
    // returns. A search for a missing file goes on after that, to learn which sites have the directory.
    std::function<void(const OpenVerifyLocation&)> settled{};
};

// Finds the site of a file that is not in Rucio, with stats in the protocol of the client.
//
// The files of a directory are normally at one site. So the first file of a directory needs a stat at
// every site, and the others only one. If a file is not found, one stat of its directory at every
// site tells which sites can have it. Later misses in that directory only ask those sites.
//
// No cached answer is trusted for a miss alone: a file that is not at the expected site is still
// looked for elsewhere, unless the directory was checked in the last missing_directory_ttl.
class OpenVerifyLocator {
   public:
    using Clock = std::chrono::steady_clock;

    OpenVerifyLocator(OpenVerifyStatProber& prober, OpenVerifyLocatorConfig config);
    // The prober must have finished every stat before the locator is destroyed.

    void SetSites(std::vector<OpenVerifySite> sites);
    // Endpoints for this protocol that are not left out for lack of answers.
    size_t ActiveSites(bool davs) const;
    struct SiteState {
        std::string rse;
        bool davs;
        bool left_out;  // failed max_unknown times in a row. Also true if it is asked, because most sites failed
    };
    // One entry per site and protocol.
    std::vector<SiteState> SiteStates() const;

    // Blocks until the file is found or the sites have answered.
    OpenVerifyLocation Locate(const std::string& lfn, bool davs) { return *Locate({lfn, davs, {}, true, {}}); }
    // Empty only if the request does not want to wait.
    std::optional<OpenVerifyLocation> Locate(const OpenVerifyLocateRequest& request);
    // The remembered result. Sends nothing.
    std::optional<OpenVerifyLocation> Cached(const OpenVerifyLocateRequest& request);
    // The file is not usable where it was found. The next lookup asks the sites again.
    void Forget(const std::string& lfn, bool davs);
    // The RSEs with such an endpoint, sorted.
    std::vector<std::string> SitesWith(const std::string& lfn, bool davs,
                                       const std::function<bool(const std::string& host, int port)>& match);

    // /store/user/<name>, /store/group/<group>/<area> or an unmerged dataset. These often use one
    // site for all their directories. Empty for other paths.
    static std::string HintKey(const std::string& lfn);

   private:
    struct Wave;
    struct Health {
        int unknown{0};
        Clock::time_point retry_at{};
    };
    using Sites = std::vector<OpenVerifySite>;
    using Names = std::vector<std::string>;  // RSE names, most recent hit first

    // Sends stats for `path` to the sites that `wanted` accepts and that the wave has not asked yet.
    size_t Ask(const std::shared_ptr<Wave>& wave, const Sites& sites, const std::string& path, bool davs,
               const std::function<bool(const OpenVerifySite&)>& wanted);
    // Active and all endpoints for a protocol. The caller holds m_mutex.
    std::pair<size_t, size_t> CountSites(bool davs) const;
    // Retry: the site is left out, but one stat tests it again. The search does not wait for the answer.
    enum class Use { Ask, Retry, Skip };
    Use HowToUse(const std::string& rse, bool davs);
    // The caller holds m_mutex.
    bool LeftOut(const std::string& rse, bool davs) const;
    // Returns whether the site is now left out, or no longer.
    bool NoteAnswer(const std::string& rse, bool davs, OpenVerifyStatAnswer answer);
    // The caller holds m_mutex.
    std::optional<OpenVerifyLocation> CachedLocked(const OpenVerifyLocateRequest& request, Clock::time_point now);
    void Remember(const OpenVerifyLocateRequest& request, const OpenVerifyLocation& result, const OpenVerifySite* site);
    OpenVerifyLocation Search(const OpenVerifyLocateRequest& request);

    OpenVerifyStatProber& m_prober;
    const OpenVerifyLocatorConfig m_config;

    mutable std::mutex m_mutex;
    std::condition_variable m_directory_done;
    std::shared_ptr<const Sites> m_sites;
    OpenVerifyTtlLru<OpenVerifyLocation> m_files;  // by protocol, LFN and excluded RSEs
    OpenVerifyTtlLru<Names> m_directories;         // shared: the site is the same for both protocols
    OpenVerifyTtlLru<Names> m_hints;
    struct CheckedDirectory {
        Names candidates;  // sites that have the directory or did not say. The others do not have it.
        bool only_redirector{false};
    };
    OpenVerifyTtlLru<CheckedDirectory> m_checked_directories;  // by protocol and directory
    // Directories without a known site that a thread is looking for. True when that search has ended.
    std::unordered_map<std::string, std::shared_ptr<bool>> m_searching;
    std::unordered_map<std::string, Health> m_health;
};
