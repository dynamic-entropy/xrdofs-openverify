#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "OpenVerifyGeo.hh"
#include "OpenVerifyRouting.hh"

class OpenVerifyHostReliability;

// How open() finished. Stall is a cmsd SFS_STALL return. LocatorWait asks the client to come back while
// the locator still looks for the file; cmsd was not asked. Redirect is SFS_REDIRECT with no accept.
// HttpRefused is an open by an HTTP client without a usable Rucio copy; cmsd was not asked.
// NoOtherSource is a client that already uses a copy and has tried all others in Rucio; cmsd was not asked.
// Error / Ok / Other are the remaining non-accept returns (SFS_ERROR, SFS_OK, anything else).
enum class OpenVerifyFinish : int {
    Stall,
    LocatorWait,
    Accepted,
    Redirect,
    HttpRefused,
    NoOtherSource,
    Error,
    Ok,
    Other
};

// One open() produces exactly one of these. record_accept is false for unverified
// pass-through (queue congestion, cleartext bearer, unparsed URL): the client still
// receives that redirect, but it is not a verified or positive-cache accept.
struct OpenVerifyTerminal {
    const char* outcome;
    const char* source;
    const char* disposition;
    bool record_accept;
    bool record_location;
    bool record_retry_exhausted;
    bool record_static_fallback;
};

// accept_kind is "verified", "cache", or "unverified" when finish==Accepted on the
// rucio/cmsd path. Null and any other string are unverified. from_xrootd / from_skip
// ignore accept_kind (disposition passthrough).
OpenVerifyTerminal ClassifyOpenTerminal(OpenVerifyFinish finish, bool from_rucio, bool from_xrootd, bool from_skip,
                                        const char* accept_kind, bool observe, int retry_count, int max_retries,
                                        bool from_locator = false);

// What cmsd said about a file that OpenVerifyLocateService looks for. NotAsked is an HTTP client.
enum class OpenVerifyCmsdAnswer : int { Found, Unverified, Stall, Missing, NotAsked, Other, Count };

// Requests other than a read open. The plugin forwards them, mostly to cmsd.
// OpenWrite covers every open that may write or create. Modify is chmod, mkdir, mv, rm, rmdir and truncate.
enum class OpenVerifyRequest : int {
    Stat,
    Locate,
    Dirlist,
    Checksum,
    Statfs,
    Xattr,
    Prepare,
    Plugin,
    Modify,
    OpenWrite,
    Count
};
// Rucio is a redirect to a checked Rucio copy, Locator one to a copy that the locator found. Redirect is
// one that XRootD returned. LocatorWait asks the client to come back, because the locator still searches.
// HttpRefused is an HTTP request that Rucio cannot answer; cmsd was not asked.
// Enoent is separate from Error: XRootD may answer it with a static redirect.
enum class OpenVerifyRequestResult : int {
    Rucio,
    Locator,
    LocatorWait,
    HttpRefused,
    Redirect,
    Stall,
    Ok,
    Enoent,
    Error,
    Count
};

// In-memory counters for OpenVerify cache / verify runs; optional text file mirror (Prometheus text format).
//
// XRD_OPENVERIFY_METRICS_PATH: absolute path of the .prom file to write. For node_exporter, use
// one file per daemon under the textfile directory (distinct basenames per writer). If unset,
// falls back to <getcwd()>/openverify_metrics.prom. Set to an empty string to disable file export.
// On startup the file is rewritten from current counters (zeros) so disk cannot lag after restart.
// Later updates are coalesced: the file is rewritten at most about once a second (and on
// destruction), so a counter increment does not rewrite the exposition on the open path.
// Call FlushNow() to force a write (tests).
//
// XRD_OPENVERIFY_METRICS_INSTANCE: optional xrootd_instance label value (recommended when several
// daemons write into one collector dir). If unset, defaults to the basename of getcwd(); if set
// but empty, the label is omitted.
//
// XRD_OPENVERIFY_OBSERVE: if set to exactly 1, OpenVerify records cache
// miss/hit metrics and runs open_verify only on cache miss (same as enforce), but does not
// query Rucio, inject tried=, or retry; the first SFS_REDIRECT from the wrapped OFS is
// returned unchanged.
//
// XRD_OPENVERIFY_DIRECT_SERVER: if set to exactly 1, after a successful verify
// (or positive-cache hit that recorded a data server), rewrite the client
// SFS_REDIRECT host/port to that final data server instead of the cmsd next hop
// (typically a site / lower redirector). Applies to the cmsd path only — unsafe
// for EOS when pointing at an FST (missing MGM-signed opaque). Rucio-first
// redirects always use the site gateway from the PFN.
//
// XRD_OPENVERIFY_RUCIO=1: try CMS Rucio replica lookup before cmsd (see OpenVerifyRucio.hh).
// XRD_OPENVERIFY_RUCIO_CACHE_TTL / XRD_OPENVERIFY_RUCIO_CACHE_SIZE: list_replicas LRU.
// XRD_OPENVERIFY_RUCIO_POOL_MIN / _MAX: elastic libcurl handle pool (default 1–500; raise MIN via puppet).
// XRD_OPENVERIFY_RUCIO_IGNORE_PREFIX: skip list_replicas only; cmsd locate is still verified.
// XRD_OPENVERIFY_SKIP_PREFIX: skip Rucio *and* verify; one cmsd open, pass the redirect through
// (same idea as transit). Use for SAM AAA `/store/test/xrootd` — ignore-prefix alone still
// verify-opens regional hops from the global host. See docs/sam-aaa.md.
//
// Locate misses that XRootD redirects with a static ENOENT xrootd.redirect
// (cms-xrd-transit.cern.ch, see OpenVerifyStaticRedirect.hh) are accepted without
// verify and counted as location_source=xrootd,disposition=passthrough / static_fallback=transit.
// Queue, cleartext, and unparsed pass-through use disposition=unverified and are not accepted_total.
//
// XRD_OPENVERIFY_VERIFY_TIMEOUT: outbound probe timeout in seconds (default 15).
// FIFO wait defaults to twice that (30s); override with XRD_OPENVERIFY_QUEUE_TIMEOUT_MS.
// XRD_OPENVERIFY_MAX_INFLIGHT / XRD_OPENVERIFY_MAX_INFLIGHT_PER_HOST (default 50% of inflight).
//
// Site EWMA quarantine (see OpenVerifyHostReliability.hh): XRD_OPENVERIFY_EWMA_ALPHA_FAIL
// (default 0.05), XRD_OPENVERIFY_EWMA_ALPHA_SUCCESS (0.10), XRD_OPENVERIFY_MIN_ATTEMPTS (20),
// XRD_OPENVERIFY_QUARANTINE_THRESHOLD (0.6), XRD_OPENVERIFY_RECOVER_THRESHOLD (0.4),
// XRD_OPENVERIFY_PROBE_COOLDOWN seconds (60). Mass-quarantine fail-safe:
// XRD_OPENVERIFY_FAILSAFE_MAX_SITES (default 8; 0 disables), XRD_OPENVERIFY_FAILSAFE_WINDOW
// seconds (300).
//
class OpenVerifyMetrics {
   public:
    // Outcome label for redirect-handling delay histogram (plugin time after OFS returns SFS_REDIRECT).
    enum class DelayOutcome : int {
        CacheHitPositive = 0,
        CacheHitNegative,
        VerifySuccess,
        VerifyFailure,
        Avoided,
        QueueTimeout,  // FIFO wait hit QUEUE_TIMEOUT; open_verify never ran
        QueueFull,     // wait queue full; open_verify never ran
        CmsdLimit,     // cmsd already at MAX_INFLIGHT_CMSD; open_verify never ran
        HostBusy,      // host already at 50% of MAX_INFLIGHT; skipped via tried=
        Passthrough,   // SKIP_PREFIX or unparsed redirect; no verify
        Count
    };

    OpenVerifyMetrics();
    ~OpenVerifyMetrics() noexcept;
    OpenVerifyMetrics(const OpenVerifyMetrics&) = delete;
    OpenVerifyMetrics& operator=(const OpenVerifyMetrics&) = delete;

    // Rewrite the textfile now. Record* only marks the file dirty.
    void FlushNow();

    // Optional: export per-site EWMA gauges from HostReliability on each Flush.
    void SetSiteSource(OpenVerifyHostReliability* sites) {
        m_sites.store(sites, std::memory_order_release);
    }

    void RecordCacheMiss();
    // delay_seconds >= 0 also updates redirect_delay_seconds histogram for this outcome.
    void RecordCacheHitPositive(double delay_seconds = -1);
    void RecordCacheHitNegative(double delay_seconds = -1);
    // After a cache miss, open_verify succeeded against this locate hop.
    // source is the locate path: "rucio" or "cmsd".
    void RecordVerifySuccess(const std::string& source, const std::string& host, int port, bool davs);
    // After a cache miss, open_verify failed; reason is a stable snake_case label (e.g. permission_denied).
    // source is the locate path: "rucio" or "cmsd".
    void RecordVerifyFailure(const std::string& source, const std::string& host, int port, bool davs,
                             const std::string& reason);
    // Queue admission outcomes around main semaphore acquisition.
    void RecordQueueAdmissionAdmitted();
    void RecordQueueAdmissionFull();
    void RecordQueueAdmissionTimeout();
    void RecordQueueAdmissionHostBusy();
    void RecordQueueAdmissionCmsdLimit();
    // Leader rejected because this host:port already held the per-host inflight cap.
    void RecordHostBusy(const std::string& host, int port);
    // FIFO wait before a verify slot (leaders only). timed_out=true when wait hit QUEUE_TIMEOUT.
    void RecordQueueWait(double seconds, bool timed_out);
    // Wall time inside open_verify (leaders that were admitted and ran fn).
    void RecordVerifyRtt(double seconds, bool success);
    // Single-flight request role split.
    void RecordSingleFlightLeader();
    void RecordSingleFlightFollower();

    // One SFS_REDIRECT observed (before avoid/cache/verify decision).
    void RecordRedirectHandled();
    // Bad redirect skipped: reason quarantine | negative_cache | host_busy.
    void RecordRedirectAvoided(const std::string& reason, double delay_seconds = -1);
    // Wall time for a verify miss path after single-flight returns (counters already recorded).
    // Only for paths that reached open_verify (or shared a leader that did).
    void RecordRedirectVerifyFinished(bool success, double delay_seconds);
    // Miss path ended in FIFO reject before open_verify. kind: queue_timeout | queue_full | cmsd_limit.
    void RecordRedirectQueueRejected(const std::string& kind, double delay_seconds);

    // cmsd returned SFS_STALL (rc > 0 seconds). Passed through to the client/bridge.
    // No host label: stall is pre-redirect lookup delay.
    void RecordCmsdStall(int seconds);

    // Open accepted a checked redirect after `attempt` candidate sites within `source`
    // ("rucio", "cmsd", "xrootd", or "skip"). disposition is verified | cache | passthrough.
    // unverified (queue congestion, cleartext bearer, unparsed URL) is not an accept.
    // cmsd: which redirect candidate (1..kMaxCmsdAcceptAttempts) was accepted.
    // rucio: which ordered PFN/replica (1..kMaxRucioReplicaLabel) passed verify or cache;
    // overflow label is "N+" (CMS files do not have dozens of replicas).
    // xrootd / skip: disposition passthrough, attempt always 1.
    // Observe: only replica/attempt 1.
    void RecordOpenAccepted(int attempt, const std::string& source, const std::string& disposition);
    // Locate miss that XRootD redirects without verify (fallback=transit).
    void RecordStaticFallback(const std::string& fallback);
    // LFN matched XRD_OPENVERIFY_SKIP_PREFIX: cmsd locate, no Rucio, no verify.
    // reason is the matched prefix (e.g. /store/test/xrootd).
    void RecordSkipPrefix(const std::string& reason);
    // Enforce mode only: cmsd retry budget fully spent with no accepted verify;
    // last redirect returned best-effort. Never recorded in observe mode.
    void RecordOpenRetryExhausted();

    // Rucio list_replicas outcome: ok | empty | auth_error | timeout | error | skipped.
    // empty = no replicas (soft-fail to cmsd); auth/timeout/error also soft-fail.
    // skipped = LFN matched XRD_OPENVERIFY_RUCIO_IGNORE_PREFIX (no REST call).
    // skip_reason is the matched prefix when result==skipped (e.g. /store/user).
    void RecordRucioLookup(const std::string& result, const std::string& skip_reason = {});
    // list_replicas LRU: hit | miss (not recorded for disabled/skipped).
    void RecordRucioListCache(const std::string& result);
    void SetRucioListCacheEntries(std::size_t n);
    // Number of PFN candidates returned by a successful Rucio lookup.
    void RecordRucioCandidates(size_t count);
    // Distance from the client to the accepted Rucio site (SELECT=geoip only).
    void RecordRucioGeo(OpenVerifyGeoLevel level);
    // After rucio exhaust, cmsd openverify accepted (recovery). Subset of exhausted;
    // excludes soft-fail→cmsd and exhaust where cmsd also fails.
    void RecordRucioExhaustedRecovered();
    void RecordRouting(OpenVerifyRucioLookupResult reason, bool davs, const OpenVerifyTerminal& terminal,
                       const OpenVerifyRucioEvidence& evidence, const std::string& lfn);
    void RecordAuditWrite(bool success);
    void RecordTraceWrite(bool success, bool exhausted_recovery);
    // Lookup was ok (PFNs returned) but none accepted, and the open did not end in a cmsd stall.
    // Distinct from soft-fail (empty/auth/timeout/error) and from cmsd retry_exhausted.
    void RecordExhaustion(size_t candidates, size_t incoming, bool recovered, const char* retry_code);
    // After rucio exhaust, cmsd accepted: is that server at a site Rucio listed?
    // result: see OpenVerifyCompareServer (sum equals recovered).
    void RecordRucioCmsdCompare(const std::string& result);
    // One request other than a read open, forwarded to the wrapped OFS.
    void RecordRequest(OpenVerifyRequest request, OpenVerifyRequestResult result, const std::string& lfn);
    // One plugin open() entered the verify path (not a write/create bypass).
    void RecordOpenStarted();
    // Terminal label for that open. Unknown labels count as other.
    void RecordOpenOutcome(const std::string& outcome);
    // Accepted open locate path: rucio | cmsd | xrootd (static redirect fallback) | skip.
    // disposition: verified | cache | unverified on rucio/cmsd; passthrough on xrootd/skip.
    // unverified is a client redirect that did not pass verify or the positive cache.
    void RecordLocationSource(const std::string& source, const std::string& disposition);
    // Wall time of one Rucio list_replicas (cache miss).
    // One lookup of OpenVerifyLocateService. status and via index OpenVerifyLocation::Status and Via.
    struct LocateSample {
        bool davs{false};
        int status{0};
        int via{0};
        size_t stats{0};
        int file_broadcasts{0};
        int directory_broadcasts{0};
        double seconds{0};
    };
    void RecordLocate(const LocateSample& sample);
    // What cmsd said about a file that the locator looked for, and why Rucio did not settle it.
    void RecordLocateComparison(bool davs, OpenVerifyRucioLookupResult rucio, const std::string& lfn,
                                OpenVerifyCmsdAnswer cmsd, int status, bool cached);
    // `result` is from OpenVerifyCompareServer, if both found the file.
    void RecordLocateSite(const char* result);
    void RecordLocateDropped();
    enum class LocateAnswer : size_t { Found, Absent, Refused, Error, NoReply, Count };
    void RecordLocateAnswer(const std::string& rse, bool davs, LocateAnswer answer);
    struct LocateSiteState {
        std::string rse;
        bool davs;
        double health;
        bool avoided;
    };
    // Replaces the whole list.
    void SetLocateSites(std::vector<LocateSiteState> sites);
    void SetLocateQueue(size_t queued, size_t parked, size_t busy, size_t workers);

    void RecordLocateLatency(const std::string& source, double seconds);
    // After one Rucio HTTP transfer: easy-handle reuse + TCP reuse (CURLINFO_NUM_CONNECTS==0).
    void RecordRucioCurlTransfer(bool handle_reused, bool tcp_reused);
    // Curl pool snapshot (gauges + lifetime grow/shrink counters).
    void SetRucioCurlPool(std::size_t handles, std::size_t idle, std::size_t inflight, std::uint64_t grows,
                          std::uint64_t shrinks);

    // cmsd / wrapped-OFS candidate budget (enforce).
    static constexpr int kMaxCmsdAcceptAttempts = 3;
    // Rucio replica-index label cap; above this → "N+" (e.g. "5+").
    static constexpr int kMaxRucioReplicaLabel = 5;
    // Backward-compatible alias used by cmsd open loop.
    static constexpr int kMaxAcceptAttempts = kMaxCmsdAcceptAttempts;

    // Starts at construction (records redirects_handled). Call exactly one terminal method.
    class RedirectTimer {
       public:
        explicit RedirectTimer(OpenVerifyMetrics& metrics);
        RedirectTimer(const RedirectTimer&) = delete;
        RedirectTimer& operator=(const RedirectTimer&) = delete;

        void CacheHitPositive();
        void CacheHitNegative(bool count_as_avoided);
        void Avoided(const std::string& reason);
        void VerifyFinished(bool success);
        // kind: queue_timeout | queue_full | cmsd_limit (must match SingleFlight error messages without prefix).
        void QueueRejected(const std::string& kind);
        // Static xrootd.redirect fallback or SKIP_PREFIX: return redirect unchanged.
        void Passthrough();

       private:
        double ElapsedSeconds() const;

        OpenVerifyMetrics& m_metrics;
        std::chrono::steady_clock::time_point m_t0;
        bool m_done{false};
    };

    bool FileExportEnabled() const { return !m_path.empty(); }

   private:
    struct PerFailureMetrics {
        std::string source_esc;
        std::string host_esc;
        std::string port_lbl;
        const char* protocol;
        std::string reason_esc;
        std::atomic<uint64_t> count{0};
    };

    struct DelayHistogram {
        // Upper bounds in seconds; final bucket is +Inf.
        // Fine bins for cache hits; coarser above 1s for queue wait / verify RTT / timeouts.
        static constexpr double kBounds[] = {0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 7.5, 10.0, 15.0, 30.0};
        static constexpr size_t kBoundCount = sizeof(kBounds) / sizeof(kBounds[0]);
        static constexpr size_t kBucketCount = kBoundCount + 1;  // +Inf

        std::atomic<uint64_t> buckets[kBucketCount]{};
        std::atomic<uint64_t> count{0};
        std::atomic<uint64_t> sum_micros{0};
    };

    PerFailureMetrics& EnsureFailure(const std::string& source, const std::string& host, int port, bool davs,
                                     const std::string& reason);

    struct PerProbeMetrics {
        std::string source_esc;
        std::string host_esc;
        std::string port_lbl;
        const char* protocol;
        std::string result_esc;
        std::atomic<uint64_t> count{0};
    };
    PerProbeMetrics& EnsureProbe(const std::string& source, const std::string& host, int port, bool davs,
                                 const std::string& result);
    void RecordRedirectDelay(double seconds, DelayOutcome outcome);
    static void ObserveHistogram(DelayHistogram& h, double seconds);
    std::string BuildExpositionBody() const;
    // False when the textfile was not replaced. Callers keep the pending flag.
    bool Flush();
    void NoteUpdate();
    void FlushLoop();

    std::string m_path;
    std::string m_instance_label;  // optional "xrootd_instance" label value (from env)
    std::mutex m_write_mtx;
    std::mutex m_flush_mtx;
    std::condition_variable m_flush_cv;
    bool m_flush_stop{false};
    std::thread m_flush_thread;
    std::atomic<bool> m_flush_started{false};
    std::atomic<bool> m_flush_needed{false};
    std::atomic<OpenVerifyHostReliability*> m_sites{nullptr};

    std::atomic<uint64_t> m_cache_miss{0};
    std::atomic<uint64_t> m_cache_hit_positive{0};
    std::atomic<uint64_t> m_cache_hit_negative{0};
    std::atomic<uint64_t> m_verify_success{0};
    std::atomic<uint64_t> m_verify_failure{0};
    std::atomic<uint64_t> m_queue_admitted{0};
    std::atomic<uint64_t> m_queue_full{0};
    std::atomic<uint64_t> m_queue_timeout{0};
    std::atomic<uint64_t> m_queue_host_busy{0};
    std::atomic<uint64_t> m_queue_cmsd_limit{0};
    std::atomic<uint64_t> m_singleflight_leader{0};
    std::atomic<uint64_t> m_singleflight_follower{0};
    std::atomic<uint64_t> m_redirects_handled{0};
    std::atomic<uint64_t> m_redirects_avoided_quarantine{0};
    std::atomic<uint64_t> m_redirects_avoided_negative_cache{0};
    std::atomic<uint64_t> m_redirects_avoided_host_busy{0};
    std::atomic<uint64_t> m_cmsd_stall_events{0};
    std::atomic<uint64_t> m_cmsd_stall_seconds_sum{0};
    std::atomic<uint64_t> m_accepted_cmsd_verified[kMaxCmsdAcceptAttempts]{};
    std::atomic<uint64_t> m_accepted_cmsd_cache[kMaxCmsdAcceptAttempts]{};
    std::atomic<uint64_t> m_accepted_locator[2][kMaxCmsdAcceptAttempts]{};  // verified, cache
    std::atomic<uint64_t> m_accepted_xrootd{0};
    std::atomic<uint64_t> m_accepted_skip{0};
    std::atomic<uint64_t> m_static_fallback_transit{0};
    std::atomic<uint64_t> m_retry_exhausted{0};

    static constexpr const char* kNamespaces[] = {
        "/store/data",   "/store/mc",   "/store/hidata", "/store/group", "/store/user", "/store/unmerged",
        "/store/relval", "/store/test", "/store/himc",   "/tmp",         "other"};
    static size_t NamespaceIndex(const std::string& lfn);
    std::atomic<uint64_t> m_requests[static_cast<int>(OpenVerifyRequest::Count)]
                                    [static_cast<int>(OpenVerifyRequestResult::Count)][std::size(kNamespaces)]{};
    static constexpr const char* kRoutes[] = {"rucio", "cmsd", "ignored", "locator"};
    std::atomic<uint64_t> m_checked[2][std::size(kRoutes)][std::size(kNamespaces)]{};
    std::atomic<uint64_t> m_unverified[2][std::size(kRoutes)][std::size(kNamespaces)]{};
    // Fixed label sets only. The first two outcomes are verified and cache recoveries.
    static constexpr const char* kFallbackOutcomes[] = {"cmsd_verified", "cmsd_cache", "cmsd_unverified",
                                                        "stall",         "cmsd_error", "retry_exhausted",
                                                        "transit",       "cmsd_ok",    "other"};
    std::atomic<uint64_t> m_fallback[2][std::size(kFallbackReasons)][std::size(kFallbackOutcomes)]{};
    std::atomic<uint64_t> m_empty_causes[2][std::size(kEmptyCauses)]{};
    static constexpr const char* kExclusions[] = {"incoming_only", "mixed", "openverify_only"};
    static constexpr const char* kRetryCodes[] = {"enoent", "ioerr", "fserr", "srverr", "resel", "absent", "other"};
    std::atomic<uint64_t> m_retry_codes[std::size(kRetryCodes)]{};
    std::atomic<uint64_t> m_exclusions[std::size(kExclusions)][2]{};
    std::atomic<uint64_t> m_trace_writes[2]{}, m_exhausted_trace_writes[2]{};
    std::atomic<uint64_t> m_audit_written{0}, m_audit_failed{0};
    std::atomic<uint64_t> m_rucio_lookup_ok{0};
    std::atomic<uint64_t> m_rucio_lookup_empty{0};
    std::atomic<uint64_t> m_rucio_lookup_auth_error{0};
    std::atomic<uint64_t> m_rucio_lookup_timeout{0};
    std::atomic<uint64_t> m_rucio_lookup_error{0};
    std::atomic<uint64_t> m_rucio_lookup_skipped{0};
    std::atomic<uint64_t> m_rucio_list_cache_hit{0};
    std::atomic<uint64_t> m_rucio_list_cache_miss{0};
    std::atomic<uint64_t> m_rucio_list_cache_entries{0};
    std::atomic<uint64_t> m_rucio_candidates{0};
    std::atomic<uint64_t> m_rucio_exhausted{0};
    std::array<std::atomic<uint64_t>, 5> m_rucio_geo{};  // by OpenVerifyGeoLevel
    std::atomic<uint64_t> m_rucio_exhausted_recovered{0};
    static constexpr const char* kCompareResults[] = {"overlap", "same_domain", "catalog_disagree", "unknown"};
    std::atomic<uint64_t> m_rucio_cmsd_compare[std::size(kCompareResults)]{};
    static constexpr const char* kCmsdAnswers[] = {"found", "unverified", "stall", "missing", "not_asked", "other"};
    static_assert(std::size(kCmsdAnswers) == static_cast<size_t>(OpenVerifyCmsdAnswer::Count));
    static constexpr const char* kLocateStatus[] = {"found", "absent", "unknown", "directory"};
    static constexpr const char* kLocateVia[] = {"file_cache", "directory", "hint", "broadcast", "redirector"};
    std::atomic<uint64_t> m_locate_answers[2][std::size(kCmsdAnswers)][std::size(kLocateStatus)]{};
    // Files that cmsd found and the locator did not.
    std::atomic<uint64_t> m_locate_missed[2][std::size(kFallbackReasons)][std::size(kNamespaces)]
                                         [std::size(kLocateStatus)]{};
    std::atomic<uint64_t> m_locate_via[2][std::size(kLocateVia)][std::size(kLocateStatus)]{};
    std::atomic<uint64_t> m_locate_stats[2]{};
    std::atomic<uint64_t> m_locate_broadcasts[2][2]{};
    std::atomic<uint64_t> m_locate_site[std::size(kCompareResults)]{};
    std::atomic<uint64_t> m_locate_dropped{0};
    // The same requests as in m_locate_answers.
    std::atomic<uint64_t> m_locate_requests[2][std::size(kFallbackReasons)][std::size(kNamespaces)][2]
                                           [std::size(kLocateStatus)]{};
    std::atomic<uint64_t> m_locate_queue[4]{};  // queued, parked, busy workers, all workers
    static constexpr const char* kSiteAnswers[] = {"found", "absent", "refused", "error", "no_reply"};
    static_assert(std::size(kSiteAnswers) == static_cast<size_t>(LocateAnswer::Count));
    mutable std::mutex m_locate_mtx;              // for the next two
    std::vector<LocateSiteState> m_locate_sites;  // sorted
    std::map<std::pair<bool, std::string>, std::array<uint64_t, std::size(kSiteAnswers)>> m_locate_site_answers;
    std::atomic<bool> m_locate_on{false};  // has a list of sites. Stays on if no site answers.
    std::atomic<uint64_t> m_opens{0};
    std::atomic<uint64_t> m_loc_rucio_verified{0};
    std::atomic<uint64_t> m_loc_rucio_cache{0};
    std::atomic<uint64_t> m_loc_rucio_unverified{0};
    std::atomic<uint64_t> m_loc_cmsd_verified{0};
    std::atomic<uint64_t> m_loc_cmsd_cache{0};
    std::atomic<uint64_t> m_loc_cmsd_unverified{0};
    std::atomic<uint64_t> m_loc_locator[3]{};  // verified, cache, unverified
    std::atomic<uint64_t> m_loc_xrootd_passthrough{0};
    std::atomic<uint64_t> m_loc_skip_passthrough{0};
    static constexpr int kOpenOutcomeCount = 20;
    std::atomic<uint64_t> m_open_outcome[kOpenOutcomeCount]{};
    std::atomic<uint64_t> m_rucio_curl_tcp_reused{0};
    std::atomic<uint64_t> m_rucio_curl_tcp_new{0};
    std::atomic<uint64_t> m_rucio_curl_handle_reused{0};
    std::atomic<uint64_t> m_rucio_curl_handle_new{0};
    std::atomic<uint64_t> m_rucio_curl_pool_handles{0};
    std::atomic<uint64_t> m_rucio_curl_pool_idle{0};
    std::atomic<uint64_t> m_rucio_curl_pool_inflight{0};
    std::atomic<uint64_t> m_rucio_curl_pool_grows{0};
    std::atomic<uint64_t> m_rucio_curl_pool_shrinks{0};

    DelayHistogram m_delay[static_cast<int>(DelayOutcome::Count)];
    // Leaders that entered the FIFO: wait until admit or timeout.
    DelayHistogram m_queue_wait_admitted;
    DelayHistogram m_queue_wait_timeout;
    // Leaders that ran open_verify after admission.
    DelayHistogram m_verify_rtt_success;
    DelayHistogram m_verify_rtt_failure;
    // Rucio list_replicas RTT (cache miss).
    DelayHistogram m_locate_rtt_rucio;
    // Lookups that sent at least one stat.
    DelayHistogram m_locate_rtt_sites;

    mutable std::mutex m_failure_mtx;
    mutable std::unordered_map<std::string, std::unique_ptr<PerFailureMetrics>> m_failures_by_target_reason;

    mutable std::mutex m_probe_mtx;
    mutable std::unordered_map<std::string, std::unique_ptr<PerProbeMetrics>> m_probes_by_target_result;

    struct PerHostBusyMetrics {
        std::string host_esc;
        std::string port_lbl;
        std::atomic<uint64_t> count{0};
    };
    mutable std::mutex m_host_busy_mtx;
    mutable std::unordered_map<std::string, std::unique_ptr<PerHostBusyMetrics>> m_host_busy;

    struct PerSkipReasonMetrics {
        std::string reason_esc;
        std::atomic<uint64_t> count{0};
    };
    mutable std::mutex m_rucio_skip_mtx;
    mutable std::unordered_map<std::string, std::unique_ptr<PerSkipReasonMetrics>> m_rucio_skipped_by_reason;
    mutable std::mutex m_skip_prefix_mtx;
    mutable std::unordered_map<std::string, std::unique_ptr<PerSkipReasonMetrics>> m_skip_prefix_by_reason;

    // Rucio: replica index in try-order that passed verify → count (N or kMaxRucioReplicaLabel).
    mutable std::mutex m_rucio_accept_mtx;
    struct RucioAcceptCounts {
        uint64_t verified{0};
        uint64_t cache{0};
    };
    std::unordered_map<int, RucioAcceptCounts> m_accepted_rucio_by_replica;
};
