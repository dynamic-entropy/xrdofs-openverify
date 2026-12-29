#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

#include "OpenVerifyMetrics.hh"
#include "XrdCl/XrdClXRootDResponses.hh"


class OpenVerifySingleFlight {
   public:
    // How the redirect target was located.
    enum class Source { Rucio, Cmsd };

    explicit OpenVerifySingleFlight(OpenVerifyMetrics& metrics);
    OpenVerifySingleFlight(const OpenVerifySingleFlight&) = delete;
    OpenVerifySingleFlight& operator=(const OpenVerifySingleFlight&) = delete;

    // Runs `fn` once per key while in-flight; concurrent callers wait and receive the same result.
    // `host`/`port` identify the redirect target for the per-host inflight cap
    // (50% of XRD_OPENVERIFY_MAX_INFLIGHT by default).
    // Cmsd leaders beyond XRD_OPENVERIFY_MAX_INFLIGHT_CMSD are rejected at once with
    // openverify_cmsd_limit, so slow regional redirectors cannot take every slot from Rucio.
    XrdCl::XRootDStatus Run(const std::string& key, const std::string& host, int port,
                            const std::function<XrdCl::XRootDStatus()>& fn, Source source = Source::Rucio);

   private:
    struct InFlight {
        std::mutex mtx;
        std::condition_variable cv;
        bool done{false};
        XrdCl::XRootDStatus result;
    };

    // Each waiting leader holds one of these on its stack; the per-waiter CV allows
    // targeted wakeup (notify_one on the head) instead of notify_all.
    struct FifoWaitTag {
        std::condition_variable cv;
    };

    static std::string HostPortKey(const std::string& host, int port);
    size_t HostActiveLocked(const std::string& host_key) const;
    void IncHostLocked(const std::string& host_key);
    void DecHostLocked(const std::string& host_key);
    XrdCl::XRootDStatus HostBusyStatus() const;

    // Maximum leaders admitted to run concurrently (XRD_OPENVERIFY_MAX_INFLIGHT).
    const int m_main_limit;
    // Max concurrent admitted leaders per host:port (default 50% of m_main_limit).
    const int m_host_limit;
    // Max cmsd leaders, waiting or running (default 50% of m_main_limit). Counting the
    // waiting ones keeps them from holding up Rucio leaders at the head of the FIFO.
    const int m_cmsd_limit;
    // Maximum leaders allowed to wait in the FIFO backlog (XRD_OPENVERIFY_MAX_WAITERS).
    const int m_wait_limit;

    // Default: 2 * XRD_OPENVERIFY_VERIFY_TIMEOUT seconds (see OpenVerifyTimeout.hh).
    const std::chrono::milliseconds m_queue_timeout;

    std::mutex m_fifo_mutex;
    std::list<FifoWaitTag*> m_fifo;
    size_t m_active{0};
    std::unordered_map<std::string, size_t> m_host_active;
    std::atomic<int> m_cmsd_leaders{0};

    OpenVerifyMetrics& m_metrics;

    mutable std::mutex m_map_mutex;
    std::unordered_map<std::string, std::shared_ptr<InFlight>> m_in_flight_map;
};
