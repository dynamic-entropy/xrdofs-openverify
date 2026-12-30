#pragma once

#include <chrono>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "OpenVerifyLocator.hh"
#include "OpenVerifyMetrics.hh"
#include "OpenVerifyStatProbers.hh"

class OpenVerifyRucio;
class XrdSysError;

// Looks for files that are not in Rucio without cmsd, and compares the result with what cmsd found.
// Runs in the background after open() has its answer. It never changes or delays a client request.
//
// XRD_OPENVERIFY_LOCATE              "shadow" enables it. Needs XRD_OPENVERIFY_RUCIO=1 for the list of sites
// XRD_OPENVERIFY_LOCATE_PREFIX       default /store/user,/store/group,/store/unmerged
// XRD_OPENVERIFY_LOCATE_WORKERS      lookups at once (default 8)
// XRD_OPENVERIFY_LOCATE_TIMEOUT      seconds to wait for a stat (default 10)
// XRD_OPENVERIFY_LOCATE_REDIRECTORS  root endpoints in Rucio that are federation redirectors. They are
//                                    asked last (default xrootd-cms.infn.it)
//
// With XRD_OPENVERIFY_AUDIT=1, disagreements go to <XRD_OPENVERIFY_AUDIT_PATH>.locate.jsonl.
class OpenVerifyLocateService {
   public:
    struct Config {
        std::vector<std::string> prefixes;
        std::vector<std::string> redirectors;
        size_t workers{8};
        int timeout_seconds{10};
        size_t max_queue{1000};
    };

    // Null when not enabled.
    static std::unique_ptr<OpenVerifyLocateService> FromEnv(XrdSysError& log, OpenVerifyMetrics& metrics,
                                                           OpenVerifyRucio& rucio,
                                                           OpenVerifyStatCredentials credentials);

    // `rucio` null: the sites come from SetSites (tests).
    OpenVerifyLocateService(XrdSysError& log, OpenVerifyMetrics& metrics, OpenVerifyRucio* rucio,
                           std::unique_ptr<OpenVerifyStatProber> prober, Config config);
    ~OpenVerifyLocateService();

    void SetSites(std::vector<OpenVerifySite> sites) { m_locator->SetSites(std::move(sites)); }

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
        OpenVerifyCmsdAnswer cmsd;
        std::string cmsd_host;
        std::string data_server;
    };

    void Work();
    void Run(const Job& job);
    void RefreshLoop();
    // Returns the time until the next refresh.
    std::chrono::seconds Refresh();
    void WriteDisagreement(const Job& job, const OpenVerifyLocation& found, const char* site);

    XrdSysError& m_log;
    OpenVerifyMetrics& m_metrics;
    OpenVerifyRucio* m_rucio;
    const Config m_config;
    std::unique_ptr<OpenVerifyStatProber> m_prober;
    std::unique_ptr<OpenVerifyLocator> m_locator;

    std::mutex m_mutex;
    std::condition_variable m_wake;
    std::condition_variable m_idle;
    std::deque<Job> m_queue;
    size_t m_running{0};
    bool m_stop{false};
    std::vector<OpenVerifySite> m_known_sites;  // only used by the refresh thread
    std::vector<std::thread> m_threads;
};
