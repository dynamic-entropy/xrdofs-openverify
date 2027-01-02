#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "OpenVerifyLocator.hh"
#include "OpenVerifyMetrics.hh"
#include "OpenVerifyStatProbers.hh"

class OpenVerifyRucio;
class XrdSysError;

// Looks for files at the sites without cmsd.
//
// Shadow mode looks for files that are not in Rucio after open() has its answer, and compares the
// result with what cmsd found. It never changes or delays a client request.
//
// Live mode answers clients: open() asks it after Rucio and before cmsd. A search takes up to 5
// seconds if the file is missing, so a client waits for a short time, is then told to come back, and
// joins the same search again. What cmsd says about files that were not found is still recorded.
//
// XRD_OPENVERIFY_LOCATE              "shadow" or "live". Needs XRD_OPENVERIFY_RUCIO=1 for the list of sites
// XRD_OPENVERIFY_LOCATE_PREFIX       default /store/user,/store/group,/store/unmerged; /store in live mode
// XRD_OPENVERIFY_LOCATE_WORKERS      lookups at once (default 8; 64 in live mode)
// XRD_OPENVERIFY_LOCATE_TIMEOUT      seconds for a search to find the file (default 5)
// XRD_OPENVERIFY_LOCATE_REDIRECTORS  root endpoints in Rucio that are federation redirectors. They are
//                                    asked last, and not at all in live mode (default xrootd-cms.infn.it).
//                                    Copies that Rucio lists there are also tried last
//
// With XRD_OPENVERIFY_AUDIT=1, disagreements go to <XRD_OPENVERIFY_AUDIT_PATH>.locate.jsonl.
class OpenVerifyLocateService {
   public:
    struct Config {
        std::vector<std::string> prefixes;
        std::vector<std::string> redirectors;
        // Keeps the list of sites for a start while Rucio is down. Empty: not saved.
        std::string sites_path;
        size_t workers{8};
        int timeout_seconds{5};
        OpenVerifyHostReliability::Config health{.failsafe_max_sites = 0};  // of the sites, see OpenVerifyLocator
        size_t max_queue{1000};
        bool live{false};
        // Live mode: a search that no worker started in this time is dropped.
        std::chrono::milliseconds max_queue_time{10000};
        // An open waits this long. Then the client is told to come back, so that no server thread is held.
        std::chrono::milliseconds client_wait{2000};
        // When a search is this old, root clients go to cmsd. HTTP clients cannot, so they wait longer.
        std::chrono::milliseconds limit_root{10000};
        std::chrono::milliseconds limit_http{45000};
    };

    // Null when not enabled.
    static std::unique_ptr<OpenVerifyLocateService> FromEnv(XrdSysError& log, OpenVerifyMetrics& metrics,
                                                            OpenVerifyRucio& rucio,
                                                            OpenVerifyStatCredentials credentials);

    // Returns the reply of Rucio to a GET request, or nothing if it failed.
    using RucioGet = std::function<std::optional<std::string>(const std::string& path)>;
    // `rucio` null: the sites come from SetSites (tests).
    OpenVerifyLocateService(XrdSysError& log, OpenVerifyMetrics& metrics, RucioGet rucio,
                            std::unique_ptr<OpenVerifyStatProber> prober, Config config);
    ~OpenVerifyLocateService();

    void SetSites(std::vector<OpenVerifySite> sites);

    // --- Live mode ---
    struct Search;
    struct Answer {
        // Running: come back. Late: the search is over the limit, but goes on for the caches.
        // Busy: the queue is full or the search was dropped.
        enum class State { Done, Running, Late, Busy };
        State state{State::Busy};
        OpenVerifyLocation location;     // if Done
        std::shared_ptr<Search> search;  // if Running or Late
    };

    bool Live() const { return m_config.live; }
    // True if live mode looks for this path.
    bool Covers(const std::string& lfn) const;
    // Joins or starts the search for a file, and waits for the result until `deadline` or the limit. Does not
    // ask the sites whose endpoint is `rejected`.
    Answer Find(const std::string& lfn, bool davs,
                const std::function<bool(const std::string& host, int port)>& rejected,
                std::chrono::steady_clock::time_point deadline);
    std::chrono::steady_clock::time_point ClientDeadline() const {
        return std::chrono::steady_clock::now() + m_config.client_wait;
    }
    // The file could not be read where Find() found it.
    void Forget(const std::string& lfn, bool davs) { m_locator->Forget(lfn, davs); }
    // How the request ended for which Find() gave `answer`. Waits for nothing: if the search still runs,
    // the comparison with cmsd is recorded at its end, for at most 100 requests per search.
    void Compare(const Answer& answer, const std::string& lfn, bool davs, OpenVerifyRucioLookupResult rucio,
                 const std::string& outcome, const std::string& cmsd_host, const std::string& data_server);

    // --- Shadow mode ---
    // `outcome` is OpenVerifyTerminal::outcome. Ignores paths outside the prefixes and drops the request
    // when the queue is full.
    void Submit(const std::string& lfn, bool davs, OpenVerifyRucioLookupResult rucio, const std::string& outcome,
                const std::string& cmsd_host, const std::string& data_server);

    // Waits until the queue is empty (tests).
    void Drain();

   private:
    struct Job {
        std::string lfn;
        bool davs;
        OpenVerifyRucioLookupResult rucio;
        OpenVerifyCmsdAnswer cmsd;
        std::string cmsd_host;
        std::string data_server;
    };
    using Lock = std::unique_lock<std::mutex>;

    void Work();
    void Run(const Job& job);
    // Runs one search of live mode, or parks it. Returns with the lock held.
    void RunSearch(const std::shared_ptr<Search>& search, Lock& lock);
    void Settle(const std::shared_ptr<Search>& search, const OpenVerifyLocation* result);
    void RecordStats(bool davs, const OpenVerifyLocation& result, double seconds);
    void RecordComparison(const Job& job, const OpenVerifyLocation& result, bool dropped = false);
    void RecordAnswer(const std::string& rse, bool davs, OpenVerifyStatAnswer answer);
    void UpdateSites();
    // The caller holds m_mutex.
    void UpdateQueue();
    static std::string DirectoryKey(const Search& search);
    void RefreshLoop();
    // Returns the time until the next refresh.
    std::chrono::seconds Refresh();
    void LoadSites();
    void SaveSites();
    void WriteDisagreement(const Job& job, const OpenVerifyLocation& found, const char* site);

    XrdSysError& m_log;
    OpenVerifyMetrics& m_metrics;
    const RucioGet m_rucio;
    const Config m_config;
    std::atomic<bool> m_closing{false};  // the prober is being destroyed
    std::mutex m_sites_mutex;            // keeps the updates of the site metrics in order
    std::unique_ptr<OpenVerifyStatProber> m_prober;
    std::unique_ptr<OpenVerifyLocator> m_locator;

    std::mutex m_mutex;
    std::condition_variable m_wake;
    std::condition_variable m_idle;
    std::deque<Job> m_queue;
    // Live mode. A search is in m_searches until its result is known, also while it is queued or parked.
    std::deque<std::shared_ptr<Search>> m_search_queue;
    std::unordered_map<std::string, std::shared_ptr<Search>> m_searches;
    std::condition_variable m_settled;
    // Only one search at a time looks for a new directory. The others are parked, so that they do not
    // block workers. They continue when a search in that directory has ended.
    std::unordered_map<std::string, std::vector<std::shared_ptr<Search>>> m_parked;
    size_t m_parked_count{0};
    std::unordered_map<std::string, size_t> m_running_in;
    size_t m_running{0};
    bool m_stop{false};
    // The last good reply of Rucio for each RSE. Only used by the constructor and the refresh thread.
    std::map<std::string, std::string> m_replies;
    std::vector<std::thread> m_threads;
};
