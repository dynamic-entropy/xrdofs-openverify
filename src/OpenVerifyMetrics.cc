#include "OpenVerifyMetrics.hh"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "OpenVerifyHostReliability.hh"

namespace {

const char* kEnvPath = "XRD_OPENVERIFY_METRICS_PATH";
const char* kEnvInstance = "XRD_OPENVERIFY_METRICS_INSTANCE";

std::string PortLabelForMetrics(int port) { return port >= 0 ? std::to_string(port) : "none"; }

const char* ProtocolLabel(bool davs) { return davs ? "davs" : "root"; }

std::string FailureMapKey(const std::string& source, const std::string& host, int port, bool davs,
                          const std::string& reason) {
    return source + '\x1e' + host + '\x1e' + PortLabelForMetrics(port) + '\x1e' + ProtocolLabel(davs) + '\x1e' + reason;
}

std::string ProbeMapKey(const std::string& source, const std::string& host, int port, bool davs,
                        const std::string& result) {
    return source + '\x1e' + host + '\x1e' + PortLabelForMetrics(port) + '\x1e' + ProtocolLabel(davs) + '\x1e' + result;
}

std::string EscapeLabelValue(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (char c : in) {
        if (c == '\\') {
            out += "\\\\";
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '"') {
            out += "\\\"";
        } else {
            out += c;
        }
    }
    return out;
}

const char* DelayOutcomeLabel(OpenVerifyMetrics::DelayOutcome o) {
    switch (o) {
        case OpenVerifyMetrics::DelayOutcome::CacheHitPositive:
            return "cache_hit_positive";
        case OpenVerifyMetrics::DelayOutcome::CacheHitNegative:
            return "cache_hit_negative";
        case OpenVerifyMetrics::DelayOutcome::VerifySuccess:
            return "verify_success";
        case OpenVerifyMetrics::DelayOutcome::VerifyFailure:
            return "verify_failure";
        case OpenVerifyMetrics::DelayOutcome::Avoided:
            return "avoided";
        case OpenVerifyMetrics::DelayOutcome::QueueTimeout:
            return "queue_timeout";
        case OpenVerifyMetrics::DelayOutcome::QueueFull:
            return "queue_full";
        case OpenVerifyMetrics::DelayOutcome::CmsdLimit:
            return "cmsd_limit";
        case OpenVerifyMetrics::DelayOutcome::HostBusy:
            return "host_busy";
        case OpenVerifyMetrics::DelayOutcome::Passthrough:
            return "passthrough";
        default:
            return "unknown";
    }
}

}  // namespace

OpenVerifyMetrics::OpenVerifyMetrics() {
    if (const char* p = std::getenv(kEnvPath)) {
        m_path.assign(p);  // empty string -> no file export (explicit disable)
    } else {
        std::error_code ec;
        const std::filesystem::path cwd = std::filesystem::current_path(ec);
        if (!ec) {
            m_path = (cwd / "openverify_metrics.prom").string();
        }
    }

    if (const char* inst = std::getenv(kEnvInstance)) {
        if (*inst) {
            m_instance_label = EscapeLabelValue(std::string(inst));
        }
        // set but empty: leave m_instance_label blank
    } else {
        std::error_code ec;
        const std::filesystem::path cwd = std::filesystem::current_path(ec);
        if (!ec) {
            const std::string base = cwd.filename().string();
            if (!base.empty() && base != "." && base != "..") {
                m_instance_label = EscapeLabelValue(base);
            }
        }
    }

    // Sync disk to in-memory zeros after restart; otherwise a stale file persists until the first Record*.
    if (!m_path.empty()) {
        Flush();
    }
}

OpenVerifyMetrics::~OpenVerifyMetrics() noexcept {
    try {
        {
            std::lock_guard<std::mutex> lk(m_flush_mtx);
            m_flush_stop = true;
        }
        m_flush_cv.notify_all();
        if (m_flush_thread.joinable()) m_flush_thread.join();
        if (m_flush_needed.exchange(false, std::memory_order_acquire) && !m_path.empty()) {
            Flush();
        }
    } catch (...) {
        // join() and the textfile write must not escape a destructor.
    }
}

void OpenVerifyMetrics::NoteUpdate() {
    if (m_path.empty()) return;
    // Release pairs with the acquire that clears the flag, so the counter
    // increment that called us is visible in that snapshot.
    m_flush_needed.store(true, std::memory_order_release);
    // Start the writer on the first update, after init has published m_sites.
    if (m_flush_started.load(std::memory_order_acquire)) return;
    std::lock_guard<std::mutex> lk(m_flush_mtx);
    if (m_flush_stop || m_flush_started.load(std::memory_order_relaxed)) return;
    m_flush_thread = std::thread(&OpenVerifyMetrics::FlushLoop, this);
    m_flush_started.store(true, std::memory_order_release);
}

void OpenVerifyMetrics::FlushNow() {
    if (m_path.empty()) return;
    (void)m_flush_needed.exchange(false, std::memory_order_acquire);
    // A failed write must stay pending. A NoteUpdate during a successful write
    // sets the flag again and must not be cleared here.
    if (!Flush()) m_flush_needed.store(true, std::memory_order_release);
}

void OpenVerifyMetrics::FlushLoop() {
    std::unique_lock<std::mutex> lk(m_flush_mtx);
    while (!m_flush_stop) {
        m_flush_cv.wait_for(lk, std::chrono::seconds(1), [&] { return m_flush_stop; });
        if (m_flush_stop) break;
        if (!m_flush_needed.exchange(false, std::memory_order_acquire)) continue;
        lk.unlock();
        if (!Flush()) m_flush_needed.store(true, std::memory_order_release);
        lk.lock();
    }
}

OpenVerifyMetrics::PerFailureMetrics& OpenVerifyMetrics::EnsureFailure(const std::string& source,
                                                                       const std::string& host, int port, bool davs,
                                                                       const std::string& reason) {
    const std::string src = source.empty() ? std::string("unknown") : source;
    std::string h = host.empty() ? std::string("unknown") : host;
    const std::string pl = PortLabelForMetrics(port);

    std::lock_guard<std::mutex> lock(m_failure_mtx);
    if (m_failures_by_target_reason.size() >= 4096 &&
        !m_failures_by_target_reason.count(FailureMapKey(src, h, port, davs, reason))) {
        h = "other";
    }
    const std::string key = FailureMapKey(src, h, port, davs, reason);
    std::unique_ptr<PerFailureMetrics>& slot = m_failures_by_target_reason[key];
    if (!slot) {
        slot = std::make_unique<PerFailureMetrics>();
        slot->source_esc = EscapeLabelValue(src);
        slot->host_esc = EscapeLabelValue(h);
        slot->port_lbl = pl;
        slot->protocol = ProtocolLabel(davs);
        slot->reason_esc = EscapeLabelValue(reason);
    }
    return *slot;
}

OpenVerifyMetrics::PerProbeMetrics& OpenVerifyMetrics::EnsureProbe(const std::string& source,
                                                                   const std::string& host, int port, bool davs,
                                                                   const std::string& result) {
    std::string src = source.empty() ? std::string("unknown") : source;
    std::string h = host.empty() ? std::string("unknown") : host;
    const std::string res = result.empty() ? std::string("unknown") : result;
    const std::string pl = PortLabelForMetrics(port);
    {
        std::lock_guard<std::mutex> lock(m_probe_mtx);
        if (m_probes_by_target_result.size() >= 4096 &&
            !m_probes_by_target_result.count(ProbeMapKey(src, h, port, davs, res))) {
            h = "other";
        }
        const std::string key = ProbeMapKey(src, h, port, davs, res);
        std::unique_ptr<PerProbeMetrics>& slot = m_probes_by_target_result[key];
        if (!slot) {
            slot = std::make_unique<PerProbeMetrics>();
            slot->source_esc = EscapeLabelValue(src);
            slot->host_esc = EscapeLabelValue(h);
            slot->port_lbl = pl;
            slot->protocol = ProtocolLabel(davs);
            slot->result_esc = EscapeLabelValue(res);
        }
        return *slot;
    }
}

std::string OpenVerifyMetrics::BuildExpositionBody() const {
    const std::string lbl =
        m_instance_label.empty() ? std::string() : (",xrootd_instance=\"" + m_instance_label + "\"");

    std::ostringstream body;
    body << "# HELP xrootd_openverify_cache_lookups_total OpenVerify cache lookups by outcome.\n"
            "# TYPE xrootd_openverify_cache_lookups_total counter\n"
            "xrootd_openverify_cache_lookups_total{result=\"miss\""
         << lbl << "} " << m_cache_miss.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_cache_lookups_total{result=\"hit_positive\""
         << lbl << "} " << m_cache_hit_positive.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_cache_lookups_total{result=\"hit_negative\""
         << lbl << "} " << m_cache_hit_negative.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_runs_total OpenVerify executions after a cache miss.\n"
            "# TYPE xrootd_openverify_runs_total counter\n"
            "xrootd_openverify_runs_total{result=\"success\""
         << lbl << "} " << m_verify_success.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_runs_total{result=\"failure\""
         << lbl << "} " << m_verify_failure.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_queue_admissions_total Queue admissions around OpenVerify FIFO capacity wait.\n"
            "# TYPE xrootd_openverify_queue_admissions_total counter\n"
            "xrootd_openverify_queue_admissions_total{result=\"admitted\""
         << lbl << "} " << m_queue_admitted.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_queue_admissions_total{result=\"queue_full\""
         << lbl << "} " << m_queue_full.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_queue_admissions_total{result=\"queue_timeout\""
         << lbl << "} " << m_queue_timeout.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_queue_admissions_total{result=\"host_busy\""
         << lbl << "} " << m_queue_host_busy.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_queue_admissions_total{result=\"cmsd_limit\""
         << lbl << "} " << m_queue_cmsd_limit.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_singleflight_requests_total Single-flight requests split by role.\n"
            "# TYPE xrootd_openverify_singleflight_requests_total counter\n"
            "xrootd_openverify_singleflight_requests_total{role=\"leader\""
         << lbl << "} " << m_singleflight_leader.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_singleflight_requests_total{role=\"follower\""
         << lbl << "} " << m_singleflight_follower.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_redirects_handled_total SFS_REDIRECT responses seen by OpenVerify.\n"
            "# TYPE xrootd_openverify_redirects_handled_total counter\n"
            "xrootd_openverify_redirects_handled_total"
         << (m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}")) << " "
         << m_redirects_handled.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_redirects_avoided_total Bad redirects skipped before client follow.\n"
            "# TYPE xrootd_openverify_redirects_avoided_total counter\n"
            "xrootd_openverify_redirects_avoided_total{reason=\"quarantine\""
         << lbl << "} " << m_redirects_avoided_quarantine.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_redirects_avoided_total{reason=\"negative_cache\""
         << lbl << "} " << m_redirects_avoided_negative_cache.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_redirects_avoided_total{reason=\"host_busy\""
         << lbl << "} " << m_redirects_avoided_host_busy.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_cmsd_stalls_total cmsd SFS_STALL responses passed through to the client.\n"
            "# TYPE xrootd_openverify_cmsd_stalls_total counter\n"
            "xrootd_openverify_cmsd_stalls_total"
         << (m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}")) << " "
         << m_cmsd_stall_events.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_cmsd_stall_seconds_total Sum of cmsd stall seconds requested.\n"
            "# TYPE xrootd_openverify_cmsd_stall_seconds_total counter\n"
            "xrootd_openverify_cmsd_stall_seconds_total"
         << (m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}")) << " "
         << m_cmsd_stall_seconds_sum.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_accepted_total Opens that accepted a checked redirect: "
            "disposition=verified (open_verify succeeded) or cache (positive cache) on rucio/cmsd; "
            "passthrough on xrootd (static redirect) and skip (SKIP_PREFIX). "
            "Unverified queue/cleartext pass-through is not counted here.\n"
            "# TYPE xrootd_openverify_accepted_total counter\n";
    {
        std::lock_guard<std::mutex> lock(m_rucio_accept_mtx);
        for (int a = 1; a <= kMaxRucioReplicaLabel; ++a) {
            const auto it = m_accepted_rucio_by_replica.find(a);
            const uint64_t verified = (it != m_accepted_rucio_by_replica.end()) ? it->second.verified : 0;
            const uint64_t cache = (it != m_accepted_rucio_by_replica.end()) ? it->second.cache : 0;
            const bool overflow = (a >= kMaxRucioReplicaLabel);
            // Label still "attempt" for scrape compatibility; means replica index for rucio.
            body << "xrootd_openverify_accepted_total{source=\"rucio\",disposition=\"verified\",attempt=\"" << a
                 << (overflow ? "+" : "") << "\"" << lbl << "} " << verified << "\n"
                 << "xrootd_openverify_accepted_total{source=\"rucio\",disposition=\"cache\",attempt=\"" << a
                 << (overflow ? "+" : "") << "\"" << lbl << "} " << cache << "\n";
        }
    }
    for (int a = 0; a < kMaxCmsdAcceptAttempts; ++a) {
        body << "xrootd_openverify_accepted_total{source=\"cmsd\",disposition=\"verified\",attempt=\"" << (a + 1)
             << "\"" << lbl << "} " << m_accepted_cmsd_verified[a].load(std::memory_order_relaxed) << "\n"
             << "xrootd_openverify_accepted_total{source=\"cmsd\",disposition=\"cache\",attempt=\"" << (a + 1) << "\""
             << lbl << "} " << m_accepted_cmsd_cache[a].load(std::memory_order_relaxed) << "\n";
    }
    for (int a = 0; a < kMaxCmsdAcceptAttempts; ++a) {
        for (int c = 0; c < 2; ++c) {
            body << "xrootd_openverify_accepted_total{source=\"locator\",disposition=\"" << (c ? "cache" : "verified")
                 << "\",attempt=\"" << (a + 1) << "\"" << lbl << "} "
                 << m_accepted_locator[c][a].load(std::memory_order_relaxed) << "\n";
        }
    }
    body << "xrootd_openverify_accepted_total{source=\"xrootd\",disposition=\"passthrough\",attempt=\"1\"" << lbl
         << "} " << m_accepted_xrootd.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_accepted_total{source=\"skip\",disposition=\"passthrough\",attempt=\"1\""
         << lbl << "} " << m_accepted_skip.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_static_fallback_total cmsd locate misses that XRootD answers "
            "with its static ENOENT xrootd.redirect (no verify), e.g. to cms-xrd-transit.\n"
            "# TYPE xrootd_openverify_static_fallback_total counter\n"
            "xrootd_openverify_static_fallback_total{fallback=\"transit\""
         << lbl << "} " << m_static_fallback_transit.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_skip_prefix_total Opens matching XRD_OPENVERIFY_SKIP_PREFIX: "
            "cmsd locate, no Rucio, no verify probe. reason=matched prefix.\n"
            "# TYPE xrootd_openverify_skip_prefix_total counter\n";
    {
        std::lock_guard<std::mutex> lock(m_skip_prefix_mtx);
        for (const auto& kv : m_skip_prefix_by_reason) {
            const PerSkipReasonMetrics* e = kv.second.get();
            if (!e) continue;
            body << "xrootd_openverify_skip_prefix_total{reason=\"" << e->reason_esc << "\"" << lbl << "} "
                 << e->count.load(std::memory_order_relaxed) << "\n";
        }
    }
    body << "# HELP xrootd_openverify_retry_exhausted_total Enforce mode: opens that hit max site attempts without a verify success.\n"
            "# TYPE xrootd_openverify_retry_exhausted_total counter\n"
            "xrootd_openverify_retry_exhausted_total"
         << (m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}")) << " "
         << m_retry_exhausted.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_rucio_lookups_total Rucio list_replicas outcomes (Rucio-first locate).\n"
            "# TYPE xrootd_openverify_rucio_lookups_total counter\n"
            "xrootd_openverify_rucio_lookups_total{result=\"ok\""
         << lbl << "} " << m_rucio_lookup_ok.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_rucio_lookups_total{result=\"empty\""
         << lbl << "} " << m_rucio_lookup_empty.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_rucio_lookups_total{result=\"auth_error\""
         << lbl << "} " << m_rucio_lookup_auth_error.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_rucio_lookups_total{result=\"timeout\""
         << lbl << "} " << m_rucio_lookup_timeout.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_rucio_lookups_total{result=\"error\""
         << lbl << "} " << m_rucio_lookup_error.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_rucio_lookups_total{result=\"skipped\""
         << lbl << "} " << m_rucio_lookup_skipped.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_rucio_skipped_total Rucio ignore-prefix skips by matched prefix (reason).\n"
            "# TYPE xrootd_openverify_rucio_skipped_total counter\n";
    {
        std::lock_guard<std::mutex> lock(m_rucio_skip_mtx);
        for (const auto& kv : m_rucio_skipped_by_reason) {
            const PerSkipReasonMetrics* e = kv.second.get();
            if (!e) continue;
            body << "xrootd_openverify_rucio_skipped_total{reason=\"" << e->reason_esc << "\"" << lbl << "} "
                 << e->count.load(std::memory_order_relaxed) << "\n";
        }
    }
    body << "# HELP xrootd_openverify_rucio_list_cache_total Rucio list_replicas LRU lookups (lfn+scheme).\n"
            "# TYPE xrootd_openverify_rucio_list_cache_total counter\n"
            "xrootd_openverify_rucio_list_cache_total{result=\"hit\""
         << lbl << "} " << m_rucio_list_cache_hit.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_rucio_list_cache_total{result=\"miss\""
         << lbl << "} " << m_rucio_list_cache_miss.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_rucio_list_cache_entries Current Rucio list_replicas LRU occupancy.\n"
            "# TYPE xrootd_openverify_rucio_list_cache_entries gauge\n"
            "xrootd_openverify_rucio_list_cache_entries"
         << (m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}")) << " "
         << m_rucio_list_cache_entries.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_rucio_candidates_total PFN candidates returned by successful Rucio lookups.\n"
            "# TYPE xrootd_openverify_rucio_candidates_total counter\n"
            "xrootd_openverify_rucio_candidates_total"
         << (m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}")) << " "
         << m_rucio_candidates.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_rucio_exhausted_total Rucio returned PFNs but none accepted. Excludes cmsd stalls.\n"
            "# TYPE xrootd_openverify_rucio_exhausted_total counter\n"
            "xrootd_openverify_rucio_exhausted_total"
         << (m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}")) << " "
         << m_rucio_exhausted.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_rucio_geo_total Distance from the client to the accepted Rucio site (SELECT=geoip).\n"
            "# TYPE xrootd_openverify_rucio_geo_total counter\n";
    for (const auto level : {OpenVerifyGeoLevel::Country, OpenVerifyGeoLevel::Continent, OpenVerifyGeoLevel::World,
                             OpenVerifyGeoLevel::Unknown}) {
        body << "xrootd_openverify_rucio_geo_total{level=\"" << OpenVerifyGeoLevelLabel(level) << "\"" << lbl << "} "
             << m_rucio_geo[static_cast<size_t>(level)].load(std::memory_order_relaxed) << "\n";
    }
    body << "# HELP xrootd_openverify_rucio_exhausted_recovered_total Rucio PFN list exhausted then cmsd openverify "
            "accepted.\n"
            "# TYPE xrootd_openverify_rucio_exhausted_recovered_total counter\n"
            "xrootd_openverify_rucio_exhausted_recovered_total"
         << (m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}")) << " "
         << m_rucio_exhausted_recovered.load(std::memory_order_relaxed)
         << "\n"
            "# HELP xrootd_openverify_rucio_cmsd_compare_total After Rucio exhaust, data server behind the cmsd accept "
            "vs "
            "Rucio PFN hosts.\n"
            "# TYPE xrootd_openverify_rucio_cmsd_compare_total counter\n";
    for (size_t i = 0; i < std::size(kCompareResults); ++i) {
        body << "xrootd_openverify_rucio_cmsd_compare_total{result=\"" << kCompareResults[i] << "\"" << lbl << "} "
             << m_rucio_cmsd_compare[i].load(std::memory_order_relaxed) << "\n";
    }
    body << "# HELP xrootd_openverify_requests_total Requests other than read opens, by who answered them. "
            "Series appear after the first request.\n"
            "# TYPE xrootd_openverify_requests_total counter\n";
    {
        static constexpr const char* kRequests[] = {"stat",  "locate",  "dirlist", "checksum", "statfs",
                                                    "xattr", "prepare", "plugin",  "modify",   "open_write"};
        static constexpr const char* kResults[] = {"rucio", "locator", "locator_wait", "http_refused", "redirect",
                                                   "stall", "ok",      "enoent",       "error"};
        static_assert(std::size(kRequests) == static_cast<size_t>(OpenVerifyRequest::Count));
        static_assert(std::size(kResults) == static_cast<size_t>(OpenVerifyRequestResult::Count));
        for (size_t q = 0; q < std::size(kRequests); ++q) {
            for (size_t r = 0; r < std::size(kResults); ++r) {
                for (size_t n = 0; n < std::size(kNamespaces); ++n) {
                    const auto count = m_requests[q][r][n].load(std::memory_order_relaxed);
                    if (!count) continue;
                    body << "xrootd_openverify_requests_total{request=\"" << kRequests[q] << "\",result=\""
                         << kResults[r] << "\",namespace=\"" << kNamespaces[n] << "\"" << lbl << "} " << count << "\n";
                }
            }
        }
    }
    body << "# HELP xrootd_openverify_opens_total Plugin open() calls that entered OpenVerify "
            "(excludes write/create bypass).\n"
            "# TYPE xrootd_openverify_opens_total counter\n"
            "xrootd_openverify_opens_total"
         << (m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}")) << " "
         << m_opens.load(std::memory_order_relaxed)
         << "\n"
            "# HELP xrootd_openverify_open_outcome_total Terminal outcome of each OpenVerify open(). "
            "One sample per opens_total. rucio_*/cmsd_* verified and cache passed a check; "
            "unverified is queue, cleartext, or unparsed pass-through.\n"
            "# TYPE xrootd_openverify_open_outcome_total counter\n";
    {
        static constexpr const char* kOutcomeNames[] = {
            "rucio_verified", "rucio_cache",     "rucio_unverified", "cmsd_verified", "cmsd_cache",
            "cmsd_unverified", "transit",        "skip",             "stall",         "retry_exhausted",
            "observe",         "http_refused",   "locator_verified", "locator_cache", "locator_unverified",
            "locator_wait",    "no_other_source", "cmsd_error",      "cmsd_ok",       "other"};
        static_assert(sizeof(kOutcomeNames) / sizeof(kOutcomeNames[0]) == kOpenOutcomeCount,
                      "open outcome label count");
        for (int i = 0; i < kOpenOutcomeCount; ++i) {
            body << "xrootd_openverify_open_outcome_total{outcome=\"" << kOutcomeNames[i] << "\"" << lbl << "} "
                 << m_open_outcome[i].load(std::memory_order_relaxed) << "\n";
        }
    }
    auto write_routes = [&](const char* name, const char* help, const auto& counts) {
        body << "# HELP " << name << " " << help << "\n# TYPE " << name << " counter\n";
        for (int d = 0; d < 2; ++d) {
            for (size_t r = 0; r < std::size(kRoutes); ++r) {
                for (size_t n = 0; n < std::size(kNamespaces); ++n) {
                    body << name << "{route=\"" << kRoutes[r] << "\",protocol=\"" << ProtocolLabel(d)
                         << "\",namespace=\"" << kNamespaces[n] << "\"" << lbl << "} "
                         << counts[d][r][n].load(std::memory_order_relaxed) << "\n";
                }
            }
        }
    };
    write_routes("xrootd_openverify_checked_total",
                 "Checked accepts in Rucio-first mode by route and bounded namespace.", m_checked);
    write_routes("xrootd_openverify_unverified_total",
                 "Redirects sent without a successful check in Rucio-first mode by route and bounded namespace.",
                 m_unverified);
    body << "# HELP xrootd_openverify_cmsd_fallback_total Terminal outcomes after Rucio fallback, including deliberate "
            "ignores.\n"
            "# TYPE xrootd_openverify_cmsd_fallback_total counter\n";
    std::ostringstream recovered;
    recovered << "# HELP xrootd_openverify_cmsd_recovered_total Verified or cached cmsd accepts after Rucio fallback.\n"
                 "# TYPE xrootd_openverify_cmsd_recovered_total counter\n";
    for (int d = 0; d < 2; ++d) {
        const char* protocol = d ? "davs" : "root";
        for (size_t r = 0; r < std::size(kFallbackReasons); ++r) {
            for (size_t o = 0; o < std::size(kFallbackOutcomes); ++o) {
                const auto n = m_fallback[d][r][o].load(std::memory_order_relaxed);
                body << "xrootd_openverify_cmsd_fallback_total{reason=\"" << kFallbackReasons[r] << "\",protocol=\""
                     << protocol << "\",outcome=\"" << kFallbackOutcomes[o] << "\"" << lbl << "} " << n << "\n";
                if (o < 2) {
                    recovered << "xrootd_openverify_cmsd_recovered_total{reason=\"" << kFallbackReasons[r]
                              << "\",protocol=\"" << protocol << "\",disposition=\"" << (o ? "cache" : "verified")
                              << "\"" << lbl << "} " << n << "\n";
                }
            }
        }
    }
    body << recovered.str()
         << "# HELP xrootd_openverify_rucio_empty_total Empty list results by observed cause including cache hits.\n"
            "# TYPE xrootd_openverify_rucio_empty_total counter\n";
    for (int d = 0; d < 2; ++d) {
        for (size_t c = 0; c < std::size(kEmptyCauses); ++c) {
            body << "xrootd_openverify_rucio_empty_total{cause=\"" << kEmptyCauses[c] << "\",protocol=\""
                 << (d ? "davs" : "root") << "\"" << lbl << "} " << m_empty_causes[d][c].load(std::memory_order_relaxed)
                 << "\n";
        }
    }
    body << "# HELP xrootd_openverify_exhaustion_total Exhausted opens by Rucio candidate exclusion source and checked CMSD recovery. Excludes cmsd stalls.\n"
            "# TYPE xrootd_openverify_exhaustion_total counter\n";
    for (size_t i = 0; i < std::size(kExclusions); ++i) {
        for (int recovered = 0; recovered < 2; ++recovered) {
            body << "xrootd_openverify_exhaustion_total{source=\"" << kExclusions[i] << "\",recovered=\""
                 << (recovered ? "yes" : "no") << "\"" << lbl << "} " << m_exclusions[i][recovered].load() << "\n";
        }
    }
    body << "# HELP xrootd_openverify_incoming_retry_total Exhaustions with an incoming candidate match by latest reported retry code.\n"
            "# TYPE xrootd_openverify_incoming_retry_total counter\n";
    for (size_t i = 0; i < std::size(kRetryCodes); ++i) {
        body << "xrootd_openverify_incoming_retry_total{code=\"" << kRetryCodes[i] << "\"" << lbl << "} "
             << m_retry_codes[i].load() << "\n";
    }
    body << "# HELP xrootd_openverify_trace_records_total Client trace writes.\n"
            "# TYPE xrootd_openverify_trace_records_total counter\n";
    for (int success = 0; success < 2; ++success) {
        body << "xrootd_openverify_trace_records_total{result=\"" << (success ? "written" : "failed")
             << "\"" << lbl << "} " << m_trace_writes[success].load() << "\n";
    }
    body << "# HELP xrootd_openverify_exhausted_trace_records_total Trace writes for checked CMSD recoveries after candidate exhaustion.\n"
            "# TYPE xrootd_openverify_exhausted_trace_records_total counter\n";
    for (int success = 0; success < 2; ++success) {
        body << "xrootd_openverify_exhausted_trace_records_total{result=\"" << (success ? "written" : "failed")
             << "\"" << lbl << "} " << m_exhausted_trace_writes[success].load() << "\n";
    }
    body << "# HELP xrootd_openverify_audit_records_total Recovery audit write results.\n"
            "# TYPE xrootd_openverify_audit_records_total counter\n"
            "xrootd_openverify_audit_records_total{result=\"written\""
         << lbl << "} " << m_audit_written.load()
         << "\n"
            "xrootd_openverify_audit_records_total{result=\"failed\""
         << lbl << "} " << m_audit_failed.load() << "\n";
    body << "# HELP xrootd_openverify_location_source_total Where the client redirect was sent, "
            "and whether that hop was checked. disposition=verified|cache|unverified on rucio/cmsd; "
            "passthrough on xrootd (transit) and skip. unverified is not a successful probe.\n"
            "# TYPE xrootd_openverify_location_source_total counter\n"
            "xrootd_openverify_location_source_total{source=\"rucio\",disposition=\"verified\""
         << lbl << "} " << m_loc_rucio_verified.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_location_source_total{source=\"rucio\",disposition=\"cache\""
         << lbl << "} " << m_loc_rucio_cache.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_location_source_total{source=\"rucio\",disposition=\"unverified\""
         << lbl << "} " << m_loc_rucio_unverified.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_location_source_total{source=\"cmsd\",disposition=\"verified\""
         << lbl << "} " << m_loc_cmsd_verified.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_location_source_total{source=\"cmsd\",disposition=\"cache\""
         << lbl << "} " << m_loc_cmsd_cache.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_location_source_total{source=\"cmsd\",disposition=\"unverified\""
         << lbl << "} " << m_loc_cmsd_unverified.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_location_source_total{source=\"locator\",disposition=\"verified\""
         << lbl << "} " << m_loc_locator[0].load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_location_source_total{source=\"locator\",disposition=\"cache\""
         << lbl << "} " << m_loc_locator[1].load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_location_source_total{source=\"locator\",disposition=\"unverified\""
         << lbl << "} " << m_loc_locator[2].load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_location_source_total{source=\"xrootd\",disposition=\"passthrough\""
         << lbl << "} " << m_loc_xrootd_passthrough.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_location_source_total{source=\"skip\",disposition=\"passthrough\""
         << lbl << "} " << m_loc_skip_passthrough.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_rucio_curl_tcp_total Rucio HTTP transfers by TCP reuse "
            "(CURLINFO_NUM_CONNECTS: reused=0 new connections, new>=1).\n"
            "# TYPE xrootd_openverify_rucio_curl_tcp_total counter\n"
            "xrootd_openverify_rucio_curl_tcp_total{result=\"reused\""
         << lbl << "} " << m_rucio_curl_tcp_reused.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_rucio_curl_tcp_total{result=\"new\""
         << lbl << "} " << m_rucio_curl_tcp_new.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_rucio_curl_handle_total Rucio transfers by libcurl easy-handle reuse "
            "(reused=from idle pool, new=curl_easy_init under load).\n"
            "# TYPE xrootd_openverify_rucio_curl_handle_total counter\n"
            "xrootd_openverify_rucio_curl_handle_total{result=\"reused\""
         << lbl << "} " << m_rucio_curl_handle_reused.load(std::memory_order_relaxed) << "\n"
            "xrootd_openverify_rucio_curl_handle_total{result=\"new\""
         << lbl << "} " << m_rucio_curl_handle_new.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_rucio_curl_pool_handles Current libcurl easy handles in the Rucio pool.\n"
            "# TYPE xrootd_openverify_rucio_curl_pool_handles gauge\n"
            "xrootd_openverify_rucio_curl_pool_handles"
         << (m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}")) << " "
         << m_rucio_curl_pool_handles.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_rucio_curl_pool_idle Idle easy handles in the Rucio pool.\n"
            "# TYPE xrootd_openverify_rucio_curl_pool_idle gauge\n"
            "xrootd_openverify_rucio_curl_pool_idle"
         << (m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}")) << " "
         << m_rucio_curl_pool_idle.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_rucio_curl_pool_inflight Checked-out easy handles in the Rucio pool.\n"
            "# TYPE xrootd_openverify_rucio_curl_pool_inflight gauge\n"
            "xrootd_openverify_rucio_curl_pool_inflight"
         << (m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}")) << " "
         << m_rucio_curl_pool_inflight.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_rucio_curl_pool_grows_total Times the Rucio curl pool created a handle above warm min.\n"
            "# TYPE xrootd_openverify_rucio_curl_pool_grows_total counter\n"
            "xrootd_openverify_rucio_curl_pool_grows_total"
         << (m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}")) << " "
         << m_rucio_curl_pool_grows.load(std::memory_order_relaxed) << "\n"
            "# HELP xrootd_openverify_rucio_curl_pool_shrinks_total Times the Rucio curl pool destroyed an idle extra handle.\n"
            "# TYPE xrootd_openverify_rucio_curl_pool_shrinks_total counter\n"
            "xrootd_openverify_rucio_curl_pool_shrinks_total"
         << (m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}")) << " "
         << m_rucio_curl_pool_shrinks.load(std::memory_order_relaxed) << "\n";

    body << "# HELP xrootd_openverify_redirect_delay_seconds OpenVerify handling time per redirect target "
            "(queue wait + verify RTT for miss path).\n"
            "# TYPE xrootd_openverify_redirect_delay_seconds histogram\n";
    for (int oi = 0; oi < static_cast<int>(DelayOutcome::Count); ++oi) {
        const auto outcome = static_cast<DelayOutcome>(oi);
        const char* olabel = DelayOutcomeLabel(outcome);
        const DelayHistogram& h = m_delay[oi];
        uint64_t cumulative = 0;
        for (size_t b = 0; b < DelayHistogram::kBucketCount; ++b) {
            cumulative += h.buckets[b].load(std::memory_order_relaxed);
            body << "xrootd_openverify_redirect_delay_seconds_bucket{outcome=\"" << olabel << "\",le=\"";
            if (b < DelayHistogram::kBoundCount) {
                body << DelayHistogram::kBounds[b];
            } else {
                body << "+Inf";
            }
            body << "\"" << lbl << "} " << cumulative << "\n";
        }
        const double sum_s = static_cast<double>(h.sum_micros.load(std::memory_order_relaxed)) / 1e6;
        body << "xrootd_openverify_redirect_delay_seconds_sum{outcome=\"" << olabel << "\"" << lbl << "} " << sum_s
             << "\n"
             << "xrootd_openverify_redirect_delay_seconds_count{outcome=\"" << olabel << "\"" << lbl << "} "
             << h.count.load(std::memory_order_relaxed) << "\n";
    }

    auto emit_labeled_delay_hist = [&](const char* name, const char* help, const char* label_name,
                                       const char* label_a, const DelayHistogram& ha, const char* label_b,
                                       const DelayHistogram& hb) {
        body << "# HELP " << name << " " << help << "\n"
             << "# TYPE " << name << " histogram\n";
        const DelayHistogram* histos[] = {&ha, &hb};
        const char* labels[] = {label_a, label_b};
        for (int i = 0; i < 2; ++i) {
            const DelayHistogram& h = *histos[i];
            uint64_t cumulative = 0;
            for (size_t b = 0; b < DelayHistogram::kBucketCount; ++b) {
                cumulative += h.buckets[b].load(std::memory_order_relaxed);
                body << name << "_bucket{" << label_name << "=\"" << labels[i] << "\",le=\"";
                if (b < DelayHistogram::kBoundCount) {
                    body << DelayHistogram::kBounds[b];
                } else {
                    body << "+Inf";
                }
                body << "\"" << lbl << "} " << cumulative << "\n";
            }
            const double sum_s = static_cast<double>(h.sum_micros.load(std::memory_order_relaxed)) / 1e6;
            body << name << "_sum{" << label_name << "=\"" << labels[i] << "\"" << lbl << "} " << sum_s << "\n"
                 << name << "_count{" << label_name << "=\"" << labels[i] << "\"" << lbl << "} "
                 << h.count.load(std::memory_order_relaxed) << "\n";
        }
    };

    emit_labeled_delay_hist(
        "xrootd_openverify_queue_wait_seconds",
        "FIFO wait for a verify slot (leaders only; excludes queue_full and cmsd_limit immediate rejects).", "result", "admitted",
        m_queue_wait_admitted, "timeout", m_queue_wait_timeout);
    emit_labeled_delay_hist("xrootd_openverify_verify_rtt_seconds",
                            "open_verify wall time after FIFO admission (excludes queue wait).", "result", "success",
                            m_verify_rtt_success, "failure", m_verify_rtt_failure);
    const auto emit_delay_hist = [&](const char* name, const char* help, const std::string& source,
                                     const DelayHistogram& h) {
        body << "# HELP " << name << " " << help << "\n# TYPE " << name << " histogram\n";
        uint64_t cumulative = 0;
        for (size_t b = 0; b < DelayHistogram::kBucketCount; ++b) {
            cumulative += h.buckets[b].load(std::memory_order_relaxed);
            body << name << "_bucket{source=\"" << source << "\",le=\"";
            if (b < DelayHistogram::kBoundCount) {
                body << DelayHistogram::kBounds[b];
            } else {
                body << "+Inf";
            }
            body << "\"" << lbl << "} " << cumulative << "\n";
        }
        const double sum_s = static_cast<double>(h.sum_micros.load(std::memory_order_relaxed)) / 1e6;
        body << name << "_sum{source=\"" << source << "\"" << lbl << "} " << sum_s << "\n"
             << name << "_count{source=\"" << source << "\"" << lbl << "} " << h.count.load(std::memory_order_relaxed)
             << "\n";
    };
    emit_delay_hist("xrootd_openverify_locate_rtt_seconds",
                    "Wall time of one Rucio list_replicas (cache miss; excludes verify).", "rucio", m_locate_rtt_rucio);

    // Only after the first list of sites, so that a server without the locator does not export zeros.
    if (m_locate_on.load(std::memory_order_relaxed)) {
        emit_delay_hist("xrootd_openverify_locator_seconds", "Wall time of one lookup that sent at least one stat.",
                        "sites", m_locate_rtt_sites);
        const auto counter = [&](const char* name, const char* help, const char* type = "counter") {
            body << "# HELP " << name << " " << help << "\n# TYPE " << name << " " << type << "\n";
        };
        const auto sample = [&](const char* name, const std::string& labels, auto value) {
            body << name << "{" << labels << lbl << "} " << value << "\n";
        };
        const auto label = [](const char* key, const char* value) {
            return std::string(key) + "=\"" + value + "\"";
        };
        const auto protocol = [&](int d) { return label("protocol", ProtocolLabel(d)); };

        const char* name = "xrootd_openverify_locator_lookups_total";
        counter(name, "Files that the locator looked for, by the answer of cmsd and of the locator.");
        for (int d = 0; d < 2; ++d) {
            for (size_t c = 0; c < std::size(kCmsdAnswers); ++c) {
                for (size_t r = 0; r < std::size(kLocateStatus); ++r) {
                    sample(name,
                           protocol(d) + "," + label("cmsd", kCmsdAnswers[c]) + "," +
                               label("locator", kLocateStatus[r]),
                           m_locate_answers[d][c][r].load(std::memory_order_relaxed));
                }
            }
        }
        name = "xrootd_openverify_locator_missed_total";
        counter(name,
                "Files that cmsd found and the locator did not, by the reason to ask cmsd. "
                "Series appear after the first file.");
        for (int d = 0; d < 2; ++d) {
            for (size_t c = 0; c < std::size(kFallbackReasons); ++c) {
                for (size_t n = 0; n < std::size(kNamespaces); ++n) {
                    for (size_t r = 0; r < std::size(kLocateStatus); ++r) {
                        const auto count = m_locate_missed[d][c][n][r].load(std::memory_order_relaxed);
                        if (!count) continue;
                        sample(name,
                               protocol(d) + "," + label("reason", kFallbackReasons[c]) + "," +
                                   label("namespace", kNamespaces[n]) + "," + label("locator", kLocateStatus[r]),
                               count);
                    }
                }
            }
        }
        name = "xrootd_openverify_locator_requests_total";
        counter(name,
                "The requests of locator_lookups_total. cached=no if the request needed a new search. "
                "Series appear after the first request.");
        for (int d = 0; d < 2; ++d) {
            for (size_t c = 0; c < std::size(kFallbackReasons); ++c) {
                for (size_t n = 0; n < std::size(kNamespaces); ++n) {
                    for (int h = 0; h < 2; ++h) {
                        for (size_t r = 0; r < std::size(kLocateStatus); ++r) {
                            const auto count = m_locate_requests[d][c][n][h][r].load(std::memory_order_relaxed);
                            if (!count) continue;
                            sample(name,
                                   protocol(d) + "," + label("reason", kFallbackReasons[c]) + "," +
                                       label("namespace", kNamespaces[n]) + "," + label("cached", h ? "yes" : "no") +
                                       "," + label("locator", kLocateStatus[r]),
                                   count);
                        }
                    }
                }
            }
        }
        name = "xrootd_openverify_locator_via_total";
        counter(name, "Lookups by the step that settled them.");
        for (int d = 0; d < 2; ++d) {
            for (size_t v = 0; v < std::size(kLocateVia); ++v) {
                for (size_t r = 0; r < std::size(kLocateStatus); ++r) {
                    sample(name,
                           protocol(d) + "," + label("via", kLocateVia[v]) + "," + label("locator", kLocateStatus[r]),
                           m_locate_via[d][v][r].load(std::memory_order_relaxed));
                }
            }
        }
        name = "xrootd_openverify_locator_stats_total";
        counter(name, "Stats sent to sites by lookups.");
        for (int d = 0; d < 2; ++d) {
            sample(name, protocol(d), m_locate_stats[d].load(std::memory_order_relaxed));
        }
        name = "xrootd_openverify_locator_broadcasts_total";
        counter(name, "Stats sent to all sites, for a file or for its directory.");
        for (int d = 0; d < 2; ++d) {
            for (int t = 0; t < 2; ++t) {
                sample(name, protocol(d) + "," + label("target", t ? "directory" : "file"),
                       m_locate_broadcasts[d][t].load(std::memory_order_relaxed));
            }
        }
        name = "xrootd_openverify_locator_site_total";
        counter(name, "Files that cmsd and the locator found, by comparison of the data servers.");
        for (size_t i = 0; i < std::size(kCompareResults); ++i) {
            sample(name, label("result", kCompareResults[i]), m_locate_site[i].load(std::memory_order_relaxed));
        }
        name = "xrootd_openverify_locator_dropped_total";
        counter(name, "Lookups dropped because the queue was full or too slow.");
        body << name << (m_instance_label.empty() ? "" : "{xrootd_instance=\"" + m_instance_label + "\"}") << " "
             << m_locate_dropped.load(std::memory_order_relaxed) << "\n";
        name = "xrootd_openverify_locator_sites";
        counter(name, "Sites that the locator asks. Those that it avoids are not counted.", "gauge");
        std::lock_guard<std::mutex> lock(m_locate_mtx);
        for (int d = 0; d < 2; ++d) {
            sample(name, protocol(d),
                   std::count_if(m_locate_sites.begin(), m_locate_sites.end(),
                                 [&](const auto& site) { return site.davs == d && !site.avoided; }));
        }
        const auto rse = [&](const std::string& value) { return label("rse", EscapeLabelValue(value).c_str()); };
        name = "xrootd_openverify_locator_site_health";
        counter(name, "Score of the missing replies to stats, 0 = good, 1 = bad. Not related to site_ewma_health.",
                "gauge");
        for (const auto& site : m_locate_sites) {
            sample(name, protocol(site.davs) + "," + rse(site.rse), site.health);
        }
        name = "xrootd_openverify_locator_site_avoided";
        counter(name, "1 if the locator avoids the site because it often does not reply, else 0.", "gauge");
        for (const auto& site : m_locate_sites) {
            sample(name, protocol(site.davs) + "," + rse(site.rse), static_cast<int>(site.avoided));
        }
        name = "xrootd_openverify_locator_site_answers_total";
        counter(name, "Answers of the sites to stats. Series appear after the first answer.");
        for (const auto& [site, counts] : m_locate_site_answers) {
            for (size_t r = 0; r < counts.size(); ++r) {
                if (!counts[r]) continue;
                sample(name, protocol(site.first) + "," + rse(site.second) + "," + label("result", kSiteAnswers[r]),
                       counts[r]);
            }
        }
        static constexpr const char* kQueue[][2] = {
            {"xrootd_openverify_locator_queue_length", "Lookups that wait for a worker."},
            {"xrootd_openverify_locator_parked", "Lookups that wait for another search in the same directory."},
            {"xrootd_openverify_locator_workers_busy", "Workers that run a lookup."},
            {"xrootd_openverify_locator_workers", "Lookups that can run at once."}};
        for (size_t i = 0; i < std::size(kQueue); ++i) {
            counter(kQueue[i][0], kQueue[i][1], "gauge");
            body << kQueue[i][0] << (m_instance_label.empty() ? "" : "{xrootd_instance=\"" + m_instance_label + "\"}")
                 << " " << m_locate_queue[i].load(std::memory_order_relaxed) << "\n";
        }
    }

    body << "# HELP xrootd_openverify_verify_failures_total OpenVerify verify failures by locate source, "
            "redirect target and reason.\n"
            "# TYPE xrootd_openverify_verify_failures_total counter\n";

    {
        std::lock_guard<std::mutex> lock(m_failure_mtx);
        for (const auto& kv : m_failures_by_target_reason) {
            const PerFailureMetrics* e = kv.second.get();
            if (!e) continue;
            body << "xrootd_openverify_verify_failures_total{source=\"" << e->source_esc << "\",host=\""
                 << e->host_esc << "\",port=\"" << e->port_lbl << "\",protocol=\"" << e->protocol
                 << "\",reason=\"" << e->reason_esc << "\"" << lbl
                 << "} " << e->count.load(std::memory_order_relaxed) << "\n";
        }
    }

    body << "# HELP xrootd_openverify_verify_probes_total Actual open_verify runs by locate source, "
            "redirect target and result (success|failure). Cache hits are not probes.\n"
            "# TYPE xrootd_openverify_verify_probes_total counter\n";
    {
        std::lock_guard<std::mutex> lock(m_probe_mtx);
        for (const auto& kv : m_probes_by_target_result) {
            const PerProbeMetrics* e = kv.second.get();
            if (!e) continue;
            body << "xrootd_openverify_verify_probes_total{source=\"" << e->source_esc << "\",host=\""
                 << e->host_esc << "\",port=\"" << e->port_lbl << "\",protocol=\"" << e->protocol
                 << "\",result=\"" << e->result_esc << "\"" << lbl
                 << "} " << e->count.load(std::memory_order_relaxed) << "\n";
        }
    }

    body << "# HELP xrootd_openverify_host_busy_total Leaders rejected because this host already "
            "held the per-host inflight cap (default 50% of MAX_INFLIGHT).\n"
            "# TYPE xrootd_openverify_host_busy_total counter\n";
    {
        std::lock_guard<std::mutex> lock(m_host_busy_mtx);
        for (const auto& kv : m_host_busy) {
            const PerHostBusyMetrics* e = kv.second.get();
            if (!e) continue;
            body << "xrootd_openverify_host_busy_total{host=\"" << e->host_esc << "\",port=\"" << e->port_lbl << "\""
                 << lbl << "} " << e->count.load(std::memory_order_relaxed) << "\n";
        }
    }

    OpenVerifyHostReliability* sites_src = m_sites.load(std::memory_order_acquire);
    if (sites_src) {
        const auto fs = sites_src->GetFailSafeSnapshot();
        const std::string inst =
            m_instance_label.empty() ? std::string() : ("{xrootd_instance=\"" + m_instance_label + "\"}");
        body << "# HELP xrootd_openverify_failsafe_active 1 if mass-quarantine circuit breaker is open "
                "(site skip disabled).\n"
                "# TYPE xrootd_openverify_failsafe_active gauge\n"
                "xrootd_openverify_failsafe_active"
             << inst << " " << (fs.active ? 1 : 0) << "\n"
             << "# HELP xrootd_openverify_failsafe_trips_total Times the mass-quarantine circuit breaker opened.\n"
                "# TYPE xrootd_openverify_failsafe_trips_total counter\n"
                "xrootd_openverify_failsafe_trips_total"
             << inst << " " << fs.trips << "\n"
             << "# HELP xrootd_openverify_failsafe_recent_sites Unique sites that entered quarantine in the "
                "fail-safe window.\n"
                "# TYPE xrootd_openverify_failsafe_recent_sites gauge\n"
                "xrootd_openverify_failsafe_recent_sites"
             << inst << " " << fs.recent_sites << "\n"
             << "# HELP xrootd_openverify_failsafe_max_sites Unique sites in the window that trip the fail-safe "
                "(0 disables).\n"
                "# TYPE xrootd_openverify_failsafe_max_sites gauge\n"
                "xrootd_openverify_failsafe_max_sites"
             << inst << " " << fs.max_sites << "\n";

        const auto sites = sites_src->Snapshot();
        body << "# HELP xrootd_openverify_site_ewma_health EWMA badness score (0=healthy, higher=worse).\n"
                "# TYPE xrootd_openverify_site_ewma_health gauge\n"
                "# HELP xrootd_openverify_site_healthy 1 if site is not quarantined, else 0.\n"
                "# TYPE xrootd_openverify_site_healthy gauge\n"
                "# HELP xrootd_openverify_site_verify_successes_total Per-site verify successes.\n"
                "# TYPE xrootd_openverify_site_verify_successes_total counter\n"
                "# HELP xrootd_openverify_site_verify_failures_total Per-site verify failures.\n"
                "# TYPE xrootd_openverify_site_verify_failures_total counter\n";
        for (const auto& s : sites) {
            const std::string host_esc = EscapeLabelValue(s.host);
            const std::string port_lbl = PortLabelForMetrics(s.port);
            body << "xrootd_openverify_site_ewma_health{host=\"" << host_esc << "\",port=\"" << port_lbl << "\"" << lbl
                 << "} " << s.ewma_health << "\n"
                 << "xrootd_openverify_site_healthy{host=\"" << host_esc << "\",port=\"" << port_lbl << "\"" << lbl
                 << "} " << (s.healthy ? 1 : 0) << "\n"
                 << "xrootd_openverify_site_verify_successes_total{host=\"" << host_esc << "\",port=\"" << port_lbl
                 << "\"" << lbl << "} " << s.successes << "\n"
                 << "xrootd_openverify_site_verify_failures_total{host=\"" << host_esc << "\",port=\"" << port_lbl
                 << "\"" << lbl << "} " << s.failures << "\n";
        }
    }

    return body.str();
}

void OpenVerifyMetrics::RecordCacheMiss() {
    m_cache_miss.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordCacheHitPositive(double delay_seconds) {
    m_cache_hit_positive.fetch_add(1, std::memory_order_relaxed);
    if (delay_seconds >= 0) RecordRedirectDelay(delay_seconds, DelayOutcome::CacheHitPositive);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordCacheHitNegative(double delay_seconds) {
    m_cache_hit_negative.fetch_add(1, std::memory_order_relaxed);
    if (delay_seconds >= 0) RecordRedirectDelay(delay_seconds, DelayOutcome::CacheHitNegative);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordVerifySuccess(const std::string& source, const std::string& host, int port,
                                            bool davs) {
    m_verify_success.fetch_add(1, std::memory_order_relaxed);
    EnsureProbe(source, host, port, davs, "success").count.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordVerifyFailure(const std::string& source, const std::string& host, int port, bool davs,
                                            const std::string& reason) {
    const std::string r = reason.empty() ? std::string("unknown") : reason;
    m_verify_failure.fetch_add(1, std::memory_order_relaxed);
    EnsureFailure(source, host, port, davs, r).count.fetch_add(1, std::memory_order_relaxed);
    EnsureProbe(source, host, port, davs, "failure").count.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordQueueAdmissionAdmitted() {
    m_queue_admitted.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordQueueAdmissionFull() {
    m_queue_full.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordQueueAdmissionTimeout() {
    m_queue_timeout.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordQueueAdmissionHostBusy() {
    m_queue_host_busy.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordQueueAdmissionCmsdLimit() {
    m_queue_cmsd_limit.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordHostBusy(const std::string& host, int port) {
    std::string h = host.empty() ? std::string("unknown") : host;
    const std::string pl = PortLabelForMetrics(port);
    {
        std::lock_guard<std::mutex> lock(m_host_busy_mtx);
        const std::string raw_key = h + '\x1e' + pl;
        if (m_host_busy.size() >= 4096 && !m_host_busy.count(raw_key)) {
            h = "other";
        }
        const std::string key = h + '\x1e' + pl;
        std::unique_ptr<PerHostBusyMetrics>& slot = m_host_busy[key];
        if (!slot) {
            slot = std::make_unique<PerHostBusyMetrics>();
            slot->host_esc = EscapeLabelValue(h);
            slot->port_lbl = pl;
        }
        slot->count.fetch_add(1, std::memory_order_relaxed);
    }
    NoteUpdate();
}

void OpenVerifyMetrics::RecordQueueWait(double seconds, bool timed_out) {
    ObserveHistogram(timed_out ? m_queue_wait_timeout : m_queue_wait_admitted, seconds);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordVerifyRtt(double seconds, bool success) {
    ObserveHistogram(success ? m_verify_rtt_success : m_verify_rtt_failure, seconds);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordSingleFlightLeader() {
    m_singleflight_leader.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordSingleFlightFollower() {
    m_singleflight_follower.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordRedirectHandled() {
    m_redirects_handled.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordRedirectAvoided(const std::string& reason, double delay_seconds) {
    if (reason == "quarantine") {
        m_redirects_avoided_quarantine.fetch_add(1, std::memory_order_relaxed);
        if (delay_seconds >= 0) RecordRedirectDelay(delay_seconds, DelayOutcome::Avoided);
    } else if (reason == "host_busy") {
        m_redirects_avoided_host_busy.fetch_add(1, std::memory_order_relaxed);
        if (delay_seconds >= 0) RecordRedirectDelay(delay_seconds, DelayOutcome::HostBusy);
    } else {
        m_redirects_avoided_negative_cache.fetch_add(1, std::memory_order_relaxed);
        if (delay_seconds >= 0) RecordRedirectDelay(delay_seconds, DelayOutcome::Avoided);
    }
    NoteUpdate();
}

void OpenVerifyMetrics::RecordRedirectVerifyFinished(bool success, double delay_seconds) {
    RecordRedirectDelay(delay_seconds, success ? DelayOutcome::VerifySuccess : DelayOutcome::VerifyFailure);
}

void OpenVerifyMetrics::RecordRedirectQueueRejected(const std::string& kind, double delay_seconds) {
    if (kind == "queue_full") {
        RecordRedirectDelay(delay_seconds, DelayOutcome::QueueFull);
    } else if (kind == "cmsd_limit") {
        RecordRedirectDelay(delay_seconds, DelayOutcome::CmsdLimit);
    } else {
        // Default / "queue_timeout"
        RecordRedirectDelay(delay_seconds, DelayOutcome::QueueTimeout);
    }
}

void OpenVerifyMetrics::RecordCmsdStall(int seconds) {
    if (seconds <= 0) return;
    m_cmsd_stall_events.fetch_add(1, std::memory_order_relaxed);
    m_cmsd_stall_seconds_sum.fetch_add(static_cast<uint64_t>(seconds), std::memory_order_relaxed);
    NoteUpdate();
}

namespace {

const char* CheckedKind(const char* kind) {
    if (kind != nullptr &&
        (std::strcmp(kind, "verified") == 0 || std::strcmp(kind, "cache") == 0 || std::strcmp(kind, "unverified") == 0)) {
        return kind;
    }
    return "unverified";
}

const char* OutcomeForChecked(const char* source, const char* disposition) {
    if (std::strcmp(source, "locator") == 0) {
        if (std::strcmp(disposition, "verified") == 0) return "locator_verified";
        return std::strcmp(disposition, "cache") == 0 ? "locator_cache" : "locator_unverified";
    }
    const bool rucio = std::strcmp(source, "rucio") == 0;
    if (std::strcmp(disposition, "verified") == 0) return rucio ? "rucio_verified" : "cmsd_verified";
    if (std::strcmp(disposition, "cache") == 0) return rucio ? "rucio_cache" : "cmsd_cache";
    return rucio ? "rucio_unverified" : "cmsd_unverified";
}

}  // namespace

OpenVerifyTerminal ClassifyOpenTerminal(OpenVerifyFinish finish, bool from_rucio, bool from_xrootd, bool from_skip,
                                        const char* accept_kind, bool observe, int retry_count, int max_retries,
                                        bool from_locator) {
    OpenVerifyTerminal term;
    term.outcome = "other";
    term.source = "none";
    term.disposition = "none";
    term.record_accept = false;
    term.record_location = false;
    term.record_retry_exhausted = false;
    term.record_static_fallback = false;

    if (finish == OpenVerifyFinish::Stall) {
        term.outcome = "stall";
        return term;
    }
    if (finish == OpenVerifyFinish::LocatorWait) {
        term.outcome = "locator_wait";
        return term;
    }
    if (finish == OpenVerifyFinish::Accepted) {
        if (from_xrootd) {
            term.outcome = "transit";
            term.source = "xrootd";
            term.disposition = "passthrough";
            term.record_static_fallback = true;
        } else if (from_skip) {
            term.outcome = "skip";
            term.source = "skip";
            term.disposition = "passthrough";
        } else {
            term.source = from_rucio ? "rucio" : from_locator ? "locator" : "cmsd";
            term.disposition = CheckedKind(accept_kind);
            term.outcome = OutcomeForChecked(term.source, term.disposition);
        }
        term.record_location = true;
        term.record_accept = std::strcmp(term.disposition, "unverified") != 0;
        return term;
    }
    if (finish == OpenVerifyFinish::Redirect && observe) {
        term.outcome = "observe";
        return term;
    }
    if (finish == OpenVerifyFinish::Redirect && retry_count >= max_retries) {
        term.outcome = "retry_exhausted";
        term.record_retry_exhausted = true;
        return term;
    }
    if (finish == OpenVerifyFinish::HttpRefused) {
        term.outcome = "http_refused";
        return term;
    }
    if (finish == OpenVerifyFinish::NoOtherSource) {
        term.outcome = "no_other_source";
        return term;
    }
    if (finish == OpenVerifyFinish::Error) {
        term.outcome = "cmsd_error";
        return term;
    }
    if (finish == OpenVerifyFinish::Ok) {
        term.outcome = "cmsd_ok";
        return term;
    }
    return term;
}

void OpenVerifyMetrics::RecordOpenStarted() {
    m_opens.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordOpenOutcome(const std::string& outcome) {
    static constexpr const char* kOutcomeNames[] = {
        "rucio_verified", "rucio_cache",     "rucio_unverified", "cmsd_verified", "cmsd_cache",
        "cmsd_unverified", "transit",        "skip",             "stall",         "retry_exhausted",
        "observe",         "http_refused",   "locator_verified", "locator_cache", "locator_unverified",
        "locator_wait",    "no_other_source", "cmsd_error",      "cmsd_ok",       "other"};
    static_assert(sizeof(kOutcomeNames) / sizeof(kOutcomeNames[0]) == kOpenOutcomeCount, "open outcome label count");
    int idx = kOpenOutcomeCount - 1;
    for (int i = 0; i < kOpenOutcomeCount; ++i) {
        if (outcome == kOutcomeNames[i]) {
            idx = i;
            break;
        }
    }
    m_open_outcome[idx].fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordOpenAccepted(int attempt, const std::string& source, const std::string& disposition) {
    if (disposition == "unverified" || disposition == "none") return;
    if (attempt < 1) attempt = 1;
    if (source == "rucio") {
        if (disposition != "verified" && disposition != "cache") return;
        if (attempt > kMaxRucioReplicaLabel) attempt = kMaxRucioReplicaLabel;
        {
            std::lock_guard<std::mutex> lock(m_rucio_accept_mtx);
            RucioAcceptCounts& counts = m_accepted_rucio_by_replica[attempt];
            if (disposition == "verified") {
                counts.verified += 1;
            } else {
                counts.cache += 1;
            }
        }
    } else if (source == "locator") {
        if (disposition != "verified" && disposition != "cache") return;
        if (attempt > kMaxCmsdAcceptAttempts) attempt = kMaxCmsdAcceptAttempts;
        m_accepted_locator[disposition == "cache"][attempt - 1].fetch_add(1, std::memory_order_relaxed);
    } else if (source == "xrootd") {
        if (disposition != "passthrough") return;
        m_accepted_xrootd.fetch_add(1, std::memory_order_relaxed);
    } else if (source == "skip") {
        if (disposition != "passthrough") return;
        m_accepted_skip.fetch_add(1, std::memory_order_relaxed);
    } else if (source == "cmsd") {
        if (disposition != "verified" && disposition != "cache") return;
        if (attempt > kMaxCmsdAcceptAttempts) attempt = kMaxCmsdAcceptAttempts;
        if (disposition == "verified") {
            m_accepted_cmsd_verified[attempt - 1].fetch_add(1, std::memory_order_relaxed);
        } else {
            m_accepted_cmsd_cache[attempt - 1].fetch_add(1, std::memory_order_relaxed);
        }
    } else {
        return;
    }
    NoteUpdate();
}

void OpenVerifyMetrics::RecordStaticFallback(const std::string& fallback) {
    if (fallback == "transit") {
        m_static_fallback_transit.fetch_add(1, std::memory_order_relaxed);
    }
    NoteUpdate();
}

void OpenVerifyMetrics::RecordSkipPrefix(const std::string& reason_in) {
    std::string reason = reason_in.empty() ? std::string("unknown") : reason_in;
    {
        std::lock_guard<std::mutex> lock(m_skip_prefix_mtx);
        if (m_skip_prefix_by_reason.size() >= 64 && !m_skip_prefix_by_reason.count(reason)) {
            reason = "other";
        }
        std::unique_ptr<PerSkipReasonMetrics>& slot = m_skip_prefix_by_reason[reason];
        if (!slot) {
            slot = std::make_unique<PerSkipReasonMetrics>();
            slot->reason_esc = EscapeLabelValue(reason);
        }
        slot->count.fetch_add(1, std::memory_order_relaxed);
    }
    NoteUpdate();
}

void OpenVerifyMetrics::RecordOpenRetryExhausted() {
    m_retry_exhausted.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordRucioLookup(const std::string& result, const std::string& skip_reason) {
    if (result == "ok") {
        m_rucio_lookup_ok.fetch_add(1, std::memory_order_relaxed);
    } else if (result == "empty") {
        m_rucio_lookup_empty.fetch_add(1, std::memory_order_relaxed);
    } else if (result == "auth_error") {
        m_rucio_lookup_auth_error.fetch_add(1, std::memory_order_relaxed);
    } else if (result == "timeout") {
        m_rucio_lookup_timeout.fetch_add(1, std::memory_order_relaxed);
    } else if (result == "skipped") {
        m_rucio_lookup_skipped.fetch_add(1, std::memory_order_relaxed);
        std::string reason = skip_reason.empty() ? std::string("unknown") : skip_reason;
        {
            std::lock_guard<std::mutex> lock(m_rucio_skip_mtx);
            if (m_rucio_skipped_by_reason.size() >= 64 && !m_rucio_skipped_by_reason.count(reason)) {
                reason = "other";
            }
            std::unique_ptr<PerSkipReasonMetrics>& slot = m_rucio_skipped_by_reason[reason];
            if (!slot) {
                slot = std::make_unique<PerSkipReasonMetrics>();
                slot->reason_esc = EscapeLabelValue(reason);
            }
            slot->count.fetch_add(1, std::memory_order_relaxed);
        }
    } else {
        m_rucio_lookup_error.fetch_add(1, std::memory_order_relaxed);
    }
    NoteUpdate();
}

void OpenVerifyMetrics::RecordRouting(OpenVerifyRucioLookupResult reason, bool davs, const OpenVerifyTerminal& terminal,
                                      const OpenVerifyRucioEvidence& evidence, const std::string& lfn) {
    const auto r = static_cast<size_t>(reason);
    if (r >= std::size(kFallbackReasons)) return;
    // The client comes back, and that open is counted.
    if (std::strcmp(terminal.outcome, "locator_wait") == 0) return;
    const bool direct = std::strcmp(terminal.source, "rucio") == 0;
    const bool locator = std::strcmp(terminal.source, "locator") == 0;
    // After the last failed retry the client still gets the last cmsd redirect.
    if (direct || locator || std::strcmp(terminal.source, "cmsd") == 0 || terminal.record_retry_exhausted) {
        const int route = direct ? 0 : locator ? 3 : (reason == OpenVerifyRucioLookupResult::Skipped ? 2 : 1);
        auto& counts = terminal.record_accept ? m_checked : m_unverified;
        counts[davs][route][NamespaceIndex(lfn)].fetch_add(1, std::memory_order_relaxed);
    }
    if (direct) {
        NoteUpdate();
        return;
    }
    if (!locator && std::strcmp(terminal.outcome, "http_refused") != 0 &&
        std::strcmp(terminal.outcome, "no_other_source") != 0) {
        size_t o = 0;
        while (o + 1 < std::size(kFallbackOutcomes) && std::strcmp(terminal.outcome, kFallbackOutcomes[o]) != 0) ++o;
        m_fallback[davs][r][o].fetch_add(1, std::memory_order_relaxed);
    }
    if (reason == OpenVerifyRucioLookupResult::Empty) {
        m_empty_causes[davs][static_cast<size_t>(evidence.EmptyCause())].fetch_add(1, std::memory_order_relaxed);
    }
    NoteUpdate();
}

void OpenVerifyMetrics::RecordTraceWrite(bool success, bool exhausted_recovery) {
    if (exhausted_recovery) m_exhausted_trace_writes[success].fetch_add(1, std::memory_order_relaxed);
    m_trace_writes[success].fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordExhaustion(size_t candidates, size_t incoming, bool recovered,
                                            const char* retry_code) {
    if (incoming) {
        size_t i = 0;
        while (i + 1 < std::size(kRetryCodes) && std::strcmp(retry_code, kRetryCodes[i]) != 0) ++i;
        m_retry_codes[i].fetch_add(1, std::memory_order_relaxed);
    }
    const int source = incoming == 0 ? 2 : (incoming == candidates ? 0 : 1);
    m_exclusions[source][recovered].fetch_add(1, std::memory_order_relaxed);
    m_rucio_exhausted.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordAuditWrite(bool success) {
    (success ? m_audit_written : m_audit_failed).fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordRucioListCache(const std::string& result) {
    if (result == "hit") {
        m_rucio_list_cache_hit.fetch_add(1, std::memory_order_relaxed);
    } else {
        m_rucio_list_cache_miss.fetch_add(1, std::memory_order_relaxed);
    }
    NoteUpdate();
}

void OpenVerifyMetrics::SetRucioListCacheEntries(std::size_t n) {
    m_rucio_list_cache_entries.store(static_cast<uint64_t>(n), std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordRucioCandidates(size_t count) {
    if (count == 0) return;
    m_rucio_candidates.fetch_add(static_cast<uint64_t>(count), std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordRucioGeo(OpenVerifyGeoLevel level) {
    if (level == OpenVerifyGeoLevel::NotRanked) return;
    m_rucio_geo[static_cast<size_t>(level)].fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordRucioExhaustedRecovered() {
    m_rucio_exhausted_recovered.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordRucioCmsdCompare(const std::string& result) {
    size_t i = 0;
    while (i + 1 < std::size(kCompareResults) && result != kCompareResults[i]) ++i;
    m_rucio_cmsd_compare[i].fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

size_t OpenVerifyMetrics::NamespaceIndex(const std::string& lfn) {
    const std::string_view path(lfn);
    size_t n = 0;
    for (; n + 1 < std::size(kNamespaces); ++n) {
        const std::string_view prefix(kNamespaces[n]);
        if (path.starts_with(prefix) && (path.size() == prefix.size() || path[prefix.size()] == '/')) break;
    }
    return n;
}

void OpenVerifyMetrics::RecordRequest(OpenVerifyRequest request, OpenVerifyRequestResult result,
                                      const std::string& lfn) {
    m_requests[static_cast<int>(request)][static_cast<int>(result)][NamespaceIndex(lfn)].fetch_add(
        1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordLocationSource(const std::string& source, const std::string& disposition) {
    std::atomic<uint64_t>* slot = nullptr;
    if (source == "rucio" && disposition == "verified") {
        slot = &m_loc_rucio_verified;
    } else if (source == "rucio" && disposition == "cache") {
        slot = &m_loc_rucio_cache;
    } else if (source == "rucio" && disposition == "unverified") {
        slot = &m_loc_rucio_unverified;
    } else if (source == "cmsd" && disposition == "verified") {
        slot = &m_loc_cmsd_verified;
    } else if (source == "cmsd" && disposition == "cache") {
        slot = &m_loc_cmsd_cache;
    } else if (source == "cmsd" && disposition == "unverified") {
        slot = &m_loc_cmsd_unverified;
    } else if (source == "locator") {
        slot = &m_loc_locator[disposition == "verified" ? 0 : disposition == "cache" ? 1 : 2];
    } else if (source == "xrootd" && disposition == "passthrough") {
        slot = &m_loc_xrootd_passthrough;
    } else if (source == "skip" && disposition == "passthrough") {
        slot = &m_loc_skip_passthrough;
    }
    if (slot == nullptr) return;
    slot->fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordLocate(const LocateSample& sample) {
    const auto add = [](std::atomic<uint64_t>& counter, uint64_t n = 1) {
        counter.fetch_add(n, std::memory_order_relaxed);
    };
    add(m_locate_via[sample.davs][sample.via][sample.status]);
    add(m_locate_stats[sample.davs], sample.stats);
    add(m_locate_broadcasts[sample.davs][0], sample.file_broadcasts);
    add(m_locate_broadcasts[sample.davs][1], sample.directory_broadcasts);
    if (sample.stats) ObserveHistogram(m_locate_rtt_sites, sample.seconds);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordLocateComparison(bool davs, OpenVerifyRucioLookupResult rucio, const std::string& lfn,
                                               OpenVerifyCmsdAnswer cmsd, int status, bool cached) {
    m_locate_answers[davs][static_cast<size_t>(cmsd)][status].fetch_add(1, std::memory_order_relaxed);
    const auto reason = static_cast<size_t>(rucio);
    if (reason < std::size(kFallbackReasons)) {
        m_locate_requests[davs][reason][NamespaceIndex(lfn)][cached][status].fetch_add(1, std::memory_order_relaxed);
    }
    const bool found = std::strcmp(kLocateStatus[status], "found") == 0;
    if (cmsd == OpenVerifyCmsdAnswer::Found && !found && reason < std::size(kFallbackReasons)) {
        m_locate_missed[davs][reason][NamespaceIndex(lfn)][status].fetch_add(1, std::memory_order_relaxed);
    }
    NoteUpdate();
}

void OpenVerifyMetrics::RecordLocateSite(const char* result) {
    for (size_t i = 0; i < std::size(kCompareResults); ++i) {
        if (std::strcmp(result, kCompareResults[i]) == 0) m_locate_site[i].fetch_add(1, std::memory_order_relaxed);
    }
    NoteUpdate();
}

void OpenVerifyMetrics::RecordLocateDropped() {
    m_locate_dropped.fetch_add(1, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordLocateAnswer(const std::string& rse, bool davs, LocateAnswer answer) {
    {
        std::lock_guard<std::mutex> lock(m_locate_mtx);
        ++m_locate_site_answers[{davs, rse}][static_cast<size_t>(answer)];
    }
    NoteUpdate();
}

void OpenVerifyMetrics::SetLocateQueue(size_t queued, size_t parked, size_t busy, size_t workers) {
    const size_t values[] = {queued, parked, busy, workers};
    for (size_t i = 0; i < std::size(values); ++i) m_locate_queue[i].store(values[i], std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::SetLocateSites(std::vector<LocateSiteState> sites) {
    std::sort(sites.begin(), sites.end(),
              [](const auto& a, const auto& b) { return std::tie(a.davs, a.rse) < std::tie(b.davs, b.rse); });
    {
        std::lock_guard<std::mutex> lock(m_locate_mtx);
        m_locate_sites = std::move(sites);
    }
    m_locate_on.store(true, std::memory_order_relaxed);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordLocateLatency(const std::string& source, double seconds) {
    if (seconds < 0 || source != "rucio") return;
    ObserveHistogram(m_locate_rtt_rucio, seconds);
    NoteUpdate();
}

void OpenVerifyMetrics::RecordRucioCurlTransfer(bool handle_reused, bool tcp_reused) {
    if (handle_reused) {
        m_rucio_curl_handle_reused.fetch_add(1, std::memory_order_relaxed);
    } else {
        m_rucio_curl_handle_new.fetch_add(1, std::memory_order_relaxed);
    }
    if (tcp_reused) {
        m_rucio_curl_tcp_reused.fetch_add(1, std::memory_order_relaxed);
    } else {
        m_rucio_curl_tcp_new.fetch_add(1, std::memory_order_relaxed);
    }
    NoteUpdate();
}

void OpenVerifyMetrics::SetRucioCurlPool(std::size_t handles, std::size_t idle, std::size_t inflight,
                                         std::uint64_t grows, std::uint64_t shrinks) {
    m_rucio_curl_pool_handles.store(static_cast<uint64_t>(handles), std::memory_order_relaxed);
    m_rucio_curl_pool_idle.store(static_cast<uint64_t>(idle), std::memory_order_relaxed);
    m_rucio_curl_pool_inflight.store(static_cast<uint64_t>(inflight), std::memory_order_relaxed);
    m_rucio_curl_pool_grows.store(grows, std::memory_order_relaxed);
    m_rucio_curl_pool_shrinks.store(shrinks, std::memory_order_relaxed);
    NoteUpdate();
}

OpenVerifyMetrics::RedirectTimer::RedirectTimer(OpenVerifyMetrics& metrics)
    : m_metrics(metrics), m_t0(std::chrono::steady_clock::now()) {
    m_metrics.RecordRedirectHandled();
}

double OpenVerifyMetrics::RedirectTimer::ElapsedSeconds() const {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - m_t0).count();
}

void OpenVerifyMetrics::RedirectTimer::CacheHitPositive() {
    if (m_done) return;
    m_done = true;
    m_metrics.RecordCacheHitPositive(ElapsedSeconds());
}

void OpenVerifyMetrics::RedirectTimer::CacheHitNegative(bool count_as_avoided) {
    if (m_done) return;
    m_done = true;
    m_metrics.RecordCacheHitNegative(ElapsedSeconds());
    if (count_as_avoided) {
        // Counter only — delay already attributed to cache_hit_negative.
        m_metrics.RecordRedirectAvoided("negative_cache");
    }
}

void OpenVerifyMetrics::RedirectTimer::Avoided(const std::string& reason) {
    if (m_done) return;
    m_done = true;
    m_metrics.RecordRedirectAvoided(reason, ElapsedSeconds());
}

void OpenVerifyMetrics::RedirectTimer::VerifyFinished(bool success) {
    if (m_done) return;
    m_done = true;
    m_metrics.RecordRedirectVerifyFinished(success, ElapsedSeconds());
}

void OpenVerifyMetrics::RedirectTimer::QueueRejected(const std::string& kind) {
    if (m_done) return;
    m_done = true;
    m_metrics.RecordRedirectQueueRejected(kind, ElapsedSeconds());
}

void OpenVerifyMetrics::RedirectTimer::Passthrough() {
    if (m_done) return;
    m_done = true;
    m_metrics.RecordRedirectDelay(ElapsedSeconds(), DelayOutcome::Passthrough);
}

void OpenVerifyMetrics::RecordRedirectDelay(double seconds, DelayOutcome outcome) {
    const int oi = static_cast<int>(outcome);
    if (oi < 0 || oi >= static_cast<int>(DelayOutcome::Count)) return;
    ObserveHistogram(m_delay[oi], seconds);
    NoteUpdate();
}

void OpenVerifyMetrics::ObserveHistogram(DelayHistogram& h, double seconds) {
    if (seconds < 0) seconds = 0;
    size_t bucket = DelayHistogram::kBoundCount;  // +Inf
    for (size_t i = 0; i < DelayHistogram::kBoundCount; ++i) {
        if (seconds <= DelayHistogram::kBounds[i]) {
            bucket = i;
            break;
        }
    }
    h.buckets[bucket].fetch_add(1, std::memory_order_relaxed);
    h.count.fetch_add(1, std::memory_order_relaxed);
    h.sum_micros.fetch_add(static_cast<uint64_t>(seconds * 1e6), std::memory_order_relaxed);
}

bool OpenVerifyMetrics::Flush() {
    const std::string tmp_path = m_path + ".tmp";

    // Snapshot under the write lock: a body built earlier must never be renamed over a newer one,
    // or Prometheus sees counters decrease and treats it as a reset.
    std::lock_guard<std::mutex> lock(m_write_mtx);
    const std::string content = BuildExpositionBody();

    {
        std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        if (!out.flush()) return false;
    }

    if (std::rename(tmp_path.c_str(), m_path.c_str()) != 0) {
        (void)std::remove(tmp_path.c_str());
        return false;
    }
    return true;
}
