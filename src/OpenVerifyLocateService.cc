#include "OpenVerifyLocateService.hh"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <nlohmann/json.hpp>

#include "OpenVerifyAudit.hh"
#include "OpenVerifyRucio.hh"
#include "XrdSys/XrdSysError.hh"

namespace {

constexpr auto kRefreshInterval = std::chrono::hours(1);
constexpr auto kRefreshRetry = std::chrono::seconds(60);    // no sites at all
constexpr auto kRefreshPartial = std::chrono::minutes(10);  // some sites failed

std::string Env(const char* name, const char* fallback) {
    const char* value = std::getenv(name);
    return value && *value ? value : fallback;
}

int PositiveEnv(const char* name, int fallback, int max) {
    const int value = std::atoi(Env(name, "0").c_str());
    return value > 0 ? std::min(value, max) : fallback;
}

std::vector<std::string> SplitCommas(const std::string& in) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start <= in.size()) {
        const auto end = std::min(in.find(',', start), in.size());
        if (end > start) out.push_back(in.substr(start, end - start));
        start = end + 1;
    }
    return out;
}

OpenVerifyCmsdAnswer CmsdAnswer(const std::string& outcome) {
    using Answer = OpenVerifyCmsdAnswer;
    if (outcome == "cmsd_verified" || outcome == "cmsd_cache") return Answer::Found;
    if (outcome == "cmsd_unverified" || outcome == "retry_exhausted") return Answer::Unverified;
    if (outcome == "stall") return Answer::Stall;
    if (outcome == "cmsd_error" || outcome == "transit") return Answer::Missing;
    if (outcome == "http_refused") return Answer::NotAsked;
    return Answer::Other;
}

const char* StatusName(OpenVerifyLocation::Status status) {
    switch (status) {
        case OpenVerifyLocation::Status::Found:
            return "found";
        case OpenVerifyLocation::Status::Absent:
            return "absent";
        case OpenVerifyLocation::Status::Directory:
            return "directory";
        default:
            return "unknown";
    }
}

// host:port of a PFN or of a host:port string.
std::pair<std::string, int> Endpoint(const std::string& in) {
    const auto scheme = in.find("://");
    const auto start = scheme == std::string::npos ? 0 : scheme + 3;
    const std::string authority = in.substr(start, in.find('/', start) - start);
    const auto colon = authority.rfind(':');
    if (colon == std::string::npos) return {authority, -1};
    return {authority.substr(0, colon), std::atoi(authority.c_str() + colon + 1)};
}

}  // namespace

std::unique_ptr<OpenVerifyLocateService> OpenVerifyLocateService::FromEnv(XrdSysError& log, OpenVerifyMetrics& metrics,
                                                                          OpenVerifyRucio& rucio,
                                                                          OpenVerifyStatCredentials credentials) {
    const std::string mode = Env("XRD_OPENVERIFY_LOCATE", "");
    if (mode.empty() || mode == "0") return nullptr;
    if (mode != "shadow") {
        log.Emsg(" WARN", "openverify locate: XRD_OPENVERIFY_LOCATE only supports \"shadow\"; ignoring", mode.c_str());
        return nullptr;
    }
    if (!rucio.Enabled()) {
        log.Emsg(" WARN", "openverify locate: needs XRD_OPENVERIFY_RUCIO=1 for the list of sites; disabled");
        return nullptr;
    }
    Config config;
    const std::string prefixes = Env("XRD_OPENVERIFY_LOCATE_PREFIX", "/store/user,/store/group,/store/unmerged");
    config.prefixes = OpenVerifyRucioParseIgnorePrefixes(prefixes);
    config.redirectors = SplitCommas(Env("XRD_OPENVERIFY_LOCATE_REDIRECTORS", "xrootd-cms.infn.it"));
    config.workers = PositiveEnv("XRD_OPENVERIFY_LOCATE_WORKERS", 8, 256);
    config.timeout_seconds = PositiveEnv("XRD_OPENVERIFY_LOCATE_TIMEOUT", 10, 300);
    const std::string message = "openverify locate shadow prefixes=" + prefixes +
                                " workers=" + std::to_string(config.workers) +
                                " timeout=" + std::to_string(config.timeout_seconds);
    log.Emsg(" INFO", message.c_str());
    auto prober = OpenVerifyMakeStatProber(std::move(credentials), config.timeout_seconds);
    return std::make_unique<OpenVerifyLocateService>(log, metrics, &rucio, std::move(prober), std::move(config));
}

OpenVerifyLocateService::OpenVerifyLocateService(XrdSysError& log, OpenVerifyMetrics& metrics, OpenVerifyRucio* rucio,
                                                 std::unique_ptr<OpenVerifyStatProber> prober, Config config)
    : m_log(log), m_metrics(metrics), m_rucio(rucio), m_config(std::move(config)), m_prober(std::move(prober)) {
    OpenVerifyLocatorConfig locator;
    // The prober gives up first, so that a slow site counts as one without an answer.
    locator.timeout = std::chrono::seconds(m_config.timeout_seconds + 1);
    m_locator = std::make_unique<OpenVerifyLocator>(*m_prober, locator);
    if (m_rucio) m_threads.emplace_back([this] { RefreshLoop(); });
    for (size_t i = 0; i < m_config.workers; ++i) m_threads.emplace_back([this] { Work(); });
}

OpenVerifyLocateService::~OpenVerifyLocateService() {
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_stop = true;
        m_queue.clear();
    }
    m_wake.notify_all();
    for (auto& thread : m_threads) thread.join();
    m_prober.reset();  // late answers still use the locator
}

void OpenVerifyLocateService::Submit(const std::string& lfn, bool davs, OpenVerifyRucioLookupResult rucio,
                                     const std::string& outcome, const std::string& cmsd_host,
                                     const std::string& data_server) {
    // Only files that Rucio does not know. Skipped is a path in RUCIO_IGNORE_PREFIX.
    if (rucio != OpenVerifyRucioLookupResult::Skipped && rucio != OpenVerifyRucioLookupResult::Empty) return;
    if (OpenVerifyRucioMatchedIgnorePrefix(lfn, m_config.prefixes).empty() || !OpenVerifyLocatablePath(lfn)) return;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_stop) return;
        if (m_queue.size() < m_config.max_queue) {
            m_queue.push_back({lfn, davs, CmsdAnswer(outcome), cmsd_host, data_server});
            m_wake.notify_all();
            return;
        }
    }
    m_metrics.RecordLocateDropped();
}

void OpenVerifyLocateService::Drain() {
    std::unique_lock<std::mutex> lock(m_mutex);
    m_idle.wait(lock, [this] { return m_queue.empty() && m_running == 0; });
}

void OpenVerifyLocateService::Work() {
    std::unique_lock<std::mutex> lock(m_mutex);
    while (true) {
        m_wake.wait(lock, [this] { return m_stop || !m_queue.empty(); });
        if (m_stop) return;
        const Job job = std::move(m_queue.front());
        m_queue.pop_front();
        ++m_running;
        lock.unlock();
        Run(job);
        lock.lock();
        --m_running;
        m_idle.notify_all();
    }
}

void OpenVerifyLocateService::Run(const Job& job) {
    const auto start = std::chrono::steady_clock::now();
    const auto result = m_locator->Locate(job.lfn, job.davs);
    const std::chrono::duration<double> elapsed = std::chrono::steady_clock::now() - start;

    OpenVerifyMetrics::LocateSample sample;
    sample.davs = job.davs;
    sample.cmsd = job.cmsd;
    sample.status = static_cast<int>(result.status);
    sample.via = static_cast<int>(result.via);
    sample.stats = result.stats;
    sample.file_broadcasts = result.file_broadcasts;
    sample.directory_broadcasts = result.directory_broadcasts;
    sample.seconds = elapsed.count();

    const bool found = result.status == OpenVerifyLocation::Status::Found;
    // A redirector does not say which site has the file.
    const char* site = "unknown";
    if (job.cmsd == OpenVerifyCmsdAnswer::Found && found && !result.redirector) {
        const auto [host, port] = Endpoint(result.pfn);
        const auto [server, server_port] = Endpoint(job.data_server);
        site = OpenVerifyCompareServer({host, host + ":" + std::to_string(port)}, server, server_port);
        sample.site = site;
    }
    m_metrics.RecordLocate(sample);
    m_metrics.SetLocateSites(m_locator->ActiveSites(false), m_locator->ActiveSites(true));

    const bool only_cmsd = job.cmsd == OpenVerifyCmsdAnswer::Found && !found;
    const bool only_locator = job.cmsd == OpenVerifyCmsdAnswer::Missing && found;
    const bool other_site = std::strcmp(site, "catalog_disagree") == 0;
    if (only_cmsd || only_locator || other_site) WriteDisagreement(job, result, site);
}

void OpenVerifyLocateService::WriteDisagreement(const Job& job, const OpenVerifyLocation& found, const char* site) {
    static const bool enabled = Env("XRD_OPENVERIFY_AUDIT", "") == "1";
    if (!enabled) return;
    using namespace std::chrono;
    const auto [host, port] = Endpoint(found.pfn);
    const nlohmann::json record = {
        {"timestamp_ms", duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count()},
        {"lfn", job.lfn},
        {"protocol", job.davs ? "davs" : "root"},
        {"cmsd", job.cmsd == OpenVerifyCmsdAnswer::Found ? "found" : "missing"},
        {"cmsd_host", job.cmsd_host},
        {"data_server", job.data_server},
        {"locator", StatusName(found.status)},
        {"rse", found.rse},
        {"host", host},
        {"site", site},
        {"skipped_sites",
         found.via == OpenVerifyLocation::Via::FileCache ? nlohmann::json() : nlohmann::json(found.skipped)}};
    const bool ok = OpenVerifyAppendAudit(record.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) + "\n",
                                          ".locate.jsonl");
    m_metrics.RecordAuditWrite(ok);
}

void OpenVerifyLocateService::RefreshLoop() {
    std::unique_lock<std::mutex> lock(m_mutex);
    while (!m_stop) {
        lock.unlock();
        const auto pause = Refresh();
        lock.lock();
        const auto until = std::chrono::steady_clock::now() + pause;
        while (!m_stop && m_wake.wait_until(lock, until) != std::cv_status::timeout) {
        }
    }
}

std::chrono::seconds OpenVerifyLocateService::Refresh() {
    const auto list = m_rucio->Get("/rses/");
    const auto names = list ? OpenVerifySiteNames(*list) : std::vector<std::string>{};
    std::vector<OpenVerifySite> sites;
    size_t failed = 0;
    for (const auto& name : names) {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_stop) return kRefreshRetry;
        }
        if (const auto body = m_rucio->Get("/rses/" + name)) {
            if (auto site = OpenVerifyParseSite(*body, m_config.redirectors)) sites.push_back(std::move(*site));
            continue;
        }
        ++failed;
        // Keep the last good entry.
        for (const auto& old : m_known_sites) {
            if (old.rse == name) sites.push_back(old);
        }
    }
    if (sites.empty()) {
        m_log.Emsg(" WARN", "openverify locate: no sites from Rucio; keeping the previous list");
        return kRefreshRetry;
    }
    const std::string message =
        "openverify locate: " + std::to_string(sites.size()) + " sites, " + std::to_string(failed) + " not refreshed";
    m_log.Emsg(failed ? " WARN" : " INFO", message.c_str());
    m_known_sites = sites;
    SetSites(std::move(sites));
    m_metrics.SetLocateSites(m_locator->ActiveSites(false), m_locator->ActiveSites(true));
    if (failed) return kRefreshPartial;
    return kRefreshInterval;
}
