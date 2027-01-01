#include "OpenVerifyLocateService.hh"

#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <nlohmann/json.hpp>
#include <unordered_set>

#include "OpenVerifyAudit.hh"
#include "OpenVerifyRucio.hh"
#include "XrdSys/XrdSysError.hh"

namespace {

// Retries of clients during one slow search.
constexpr size_t kMaxComparisons = 100;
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
    if (outcome == "http_refused" || outcome.starts_with("locator_")) return Answer::NotAsked;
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

// Splits host:port.
std::pair<std::string, int> Endpoint(const std::string& in) {
    const auto colon = in.rfind(':');
    if (colon == std::string::npos) return {in, -1};
    return {in.substr(0, colon), std::atoi(in.c_str() + colon + 1)};
}

}  // namespace

std::unique_ptr<OpenVerifyLocateService> OpenVerifyLocateService::FromEnv(XrdSysError& log, OpenVerifyMetrics& metrics,
                                                                          OpenVerifyRucio& rucio,
                                                                          OpenVerifyStatCredentials credentials) {
    const std::string mode = Env("XRD_OPENVERIFY_LOCATE", "");
    if (mode.empty() || mode == "0") return nullptr;
    const bool live = mode == "live";
    if (!live && mode != "shadow") {
        log.Emsg(" WARN", "openverify locate: XRD_OPENVERIFY_LOCATE is \"shadow\" or \"live\"; ignoring", mode.c_str());
        return nullptr;
    }
    if (!rucio.Enabled()) {
        log.Emsg(" WARN", "openverify locate: needs XRD_OPENVERIFY_RUCIO=1 for the list of sites; disabled");
        return nullptr;
    }
    Config config;
    config.live = live;
    const std::string prefixes =
        Env("XRD_OPENVERIFY_LOCATE_PREFIX", live ? "/store" : "/store/user,/store/group,/store/unmerged");
    config.prefixes = OpenVerifyRucioParseIgnorePrefixes(prefixes);
    config.redirectors = SplitCommas(Env("XRD_OPENVERIFY_LOCATE_REDIRECTORS", "xrootd-cms.infn.it"));
    // Set by systemd (StateDirectory). The folder stays after a reboot.
    const std::string state = Env("STATE_DIRECTORY", "");
    if (!state.empty()) config.sites_path = state.substr(0, state.find(':')) + "/openverify-sites.json";
    config.workers = PositiveEnv("XRD_OPENVERIFY_LOCATE_WORKERS", live ? 64 : 8, 256);
    config.timeout_seconds = PositiveEnv("XRD_OPENVERIFY_LOCATE_TIMEOUT", 5, 300);
    // The same settings as for the read checks, but another instance.
    config.health = OpenVerifyHostReliability().GetConfig();
    config.health.failsafe_max_sites = 0;
    const std::string message = "openverify locate " + mode + " prefixes=" + prefixes +
                                " workers=" + std::to_string(config.workers) +
                                " timeout=" + std::to_string(config.timeout_seconds);
    log.Emsg(" INFO", message.c_str());
    auto prober = OpenVerifyMakeStatProber(std::move(credentials), config.timeout_seconds);
    return std::make_unique<OpenVerifyLocateService>(
        log, metrics, [&rucio](const std::string& path) { return rucio.Get(path); }, std::move(prober),
        std::move(config));
}

struct OpenVerifyLocateService::Search {
    std::string key;
    OpenVerifyLocateRequest request;
    std::chrono::steady_clock::time_point start;
    bool resumed{false};  // was parked
    // Protected by m_mutex of the service.
    bool done{false};
    bool dropped{false};
    OpenVerifyLocation result;
    std::vector<Job> comparisons;
};

OpenVerifyLocateService::OpenVerifyLocateService(XrdSysError& log, OpenVerifyMetrics& metrics, RucioGet rucio,
                                                 std::unique_ptr<OpenVerifyStatProber> prober, Config config)
    : m_log(log),
      m_metrics(metrics),
      m_rucio(std::move(rucio)),
      m_config(std::move(config)),
      m_prober(std::move(prober)) {
    OpenVerifyLocatorConfig locator;
    locator.timeout = std::chrono::seconds(m_config.timeout_seconds);
    locator.health = m_config.health;
    locator.on_answer = [this](const std::string& rse, bool davs, OpenVerifyStatAnswer answer) {
        RecordAnswer(rse, davs, answer);
    };
    m_locator = std::make_unique<OpenVerifyLocator>(*m_prober, locator);
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        UpdateQueue();
    }
    if (m_rucio) LoadSites();
    if (m_rucio) m_threads.emplace_back([this] { RefreshLoop(); });
    for (size_t i = 0; i < m_config.workers; ++i) m_threads.emplace_back([this] { Work(); });
}

OpenVerifyLocateService::~OpenVerifyLocateService() {
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_stop = true;
        m_queue.clear();
        m_search_queue.clear();
        m_parked.clear();
    }
    m_wake.notify_all();
    m_settled.notify_all();
    for (auto& thread : m_threads) thread.join();
    m_closing = true;
    m_prober.reset();  // late answers still use the locator
}

void OpenVerifyLocateService::SetSites(std::vector<OpenVerifySite> sites) {
    if (m_config.live) {
        // A redirector asks its sites through cmsd, and never says that a file is missing. The fallback to
        // cmsd covers these sites.
        for (auto& site : sites) {
            if (!site.root_is_redirector) continue;
            site.root.reset();
            site.root_is_redirector = false;
        }
    }
    m_locator->SetSites(std::move(sites));
    UpdateSites();
}

void OpenVerifyLocateService::UpdateSites() {
    std::lock_guard<std::mutex> lock(m_sites_mutex);
    std::vector<OpenVerifyMetrics::LocateSiteState> states;
    for (auto& site : m_locator->SiteStates()) {
        states.push_back({std::move(site.rse), site.davs, site.health, site.avoided});
    }
    m_metrics.SetLocateSites(std::move(states));
}

void OpenVerifyLocateService::RecordAnswer(const std::string& rse, bool davs, OpenVerifyStatAnswer answer) {
    using Answer = OpenVerifyStatAnswer;
    using Result = OpenVerifyMetrics::LocateAnswer;
    // The site did not fail to reply. The prober ended the stat.
    if (m_closing && answer == Answer::NoReply) return;
    m_metrics.RecordLocateAnswer(rse, davs,
                                 answer == Answer::Absent    ? Result::Absent
                                 : answer == Answer::Refused ? Result::Refused
                                 : answer == Answer::Error   ? Result::Error
                                 : answer == Answer::NoReply ? Result::NoReply
                                                             : Result::Found);
}

void OpenVerifyLocateService::UpdateQueue() {
    m_metrics.SetLocateQueue(m_queue.size() + m_search_queue.size(), m_parked_count, m_running, m_config.workers);
}

bool OpenVerifyLocateService::Covers(const std::string& lfn) const {
    return m_config.live && !OpenVerifyRucioMatchedIgnorePrefix(lfn, m_config.prefixes).empty() &&
           OpenVerifyLocatablePath(lfn);
}

OpenVerifyLocateService::Answer OpenVerifyLocateService::Find(
    const std::string& lfn, bool davs, const std::function<bool(const std::string& host, int port)>& rejected,
    std::chrono::steady_clock::time_point deadline) {
    using State = Answer::State;
    OpenVerifyLocateRequest request{lfn, davs, m_locator->SitesWith(lfn, davs, rejected), false, {}};
    // Only requests with the same rejected sites share a search.
    std::string key = (davs ? "davs " : "root ") + lfn;
    for (const auto& rse : request.exclude) key += " -" + rse;
    if (const auto cached = m_locator->Cached(request)) {
        RecordStats(davs, *cached, 0);
        return {State::Done, *cached, nullptr};
    }

    Lock lock(m_mutex);
    if (m_stop) return {};
    auto& slot = m_searches[key];
    if (!slot) {
        if (m_search_queue.size() + m_parked_count >= m_config.max_queue) {
            m_searches.erase(key);
            lock.unlock();
            m_metrics.RecordLocateDropped();
            return {};
        }
        slot = std::make_shared<Search>();
        slot->key = key;
        slot->request = std::move(request);
        slot->start = std::chrono::steady_clock::now();
        m_search_queue.push_back(slot);
        UpdateQueue();
        m_wake.notify_all();
    }
    const auto search = slot;
    const auto limit = search->start + (davs ? m_config.limit_http : m_config.limit_root);
    m_settled.wait_until(lock, std::min(deadline, limit), [&] { return m_stop || search->done; });
    if (search->dropped) return {};
    if (search->done) return {State::Done, search->result, nullptr};
    return {std::chrono::steady_clock::now() < limit ? State::Running : State::Late, {}, search};
}

void OpenVerifyLocateService::Compare(const Answer& answer, const std::string& lfn, bool davs,
                                      OpenVerifyRucioLookupResult rucio, const std::string& outcome,
                                      const std::string& cmsd_host, const std::string& data_server) {
    Job job{lfn, davs, rucio, CmsdAnswer(outcome), cmsd_host, data_server};
    auto result = answer.location;
    bool dropped = answer.state == Answer::State::Busy;
    if (answer.search) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto& waiting = answer.search->comparisons;
        if (!answer.search->done && waiting.size() < kMaxComparisons) waiting.push_back(std::move(job));
        if (!answer.search->done) return;
        result = answer.search->result;
        dropped = answer.search->dropped;
    }
    RecordComparison(job, result, dropped);
}

void OpenVerifyLocateService::Settle(const std::shared_ptr<Search>& search, const OpenVerifyLocation* result) {
    std::vector<Job> comparisons;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (search->done) return;
        search->done = true;
        search->dropped = !result;
        if (result) search->result = *result;
        comparisons.swap(search->comparisons);
        m_searches.erase(search->key);
    }
    m_settled.notify_all();
    for (const auto& job : comparisons) RecordComparison(job, search->result, !result);
}

std::string OpenVerifyLocateService::DirectoryKey(const Search& search) {
    const auto& lfn = search.request.lfn;
    return (search.request.davs ? "davs " : "root ") + lfn.substr(0, lfn.rfind('/'));
}

void OpenVerifyLocateService::RunSearch(const std::shared_ptr<Search>& search, Lock& lock) {
    const std::string directory = DirectoryKey(*search);
    const auto start = std::chrono::steady_clock::now();
    if (!search->resumed && start - search->start > m_config.max_queue_time) {
        lock.unlock();
        m_metrics.RecordLocateDropped();
        Settle(search, nullptr);
        lock.lock();
        return;
    }
    ++m_running_in[directory];
    lock.unlock();

    auto request = search->request;
    request.settled = [&](const OpenVerifyLocation& result) { Settle(search, &result); };
    const auto result = m_locator->Locate(request);
    if (result) {
        const std::chrono::duration<double> elapsed = std::chrono::steady_clock::now() - start;
        RecordStats(request.davs, *result, elapsed.count());
        Settle(search, &*result);
    }

    lock.lock();
    const bool others = --m_running_in[directory] > 0;
    if (!others) m_running_in.erase(directory);
    if (!result && others) {
        m_parked[directory].push_back(search);
        ++m_parked_count;
        return;
    }
    auto resume = std::vector<std::shared_ptr<Search>>{};
    if (const auto it = m_parked.find(directory); it != m_parked.end()) {
        resume = std::move(it->second);
        m_parked_count -= resume.size();
        m_parked.erase(it);
    }
    if (!result) resume.push_back(search);  // the other search ended in the meantime
    for (auto& waiting : resume) {
        waiting->resumed = true;
        m_search_queue.push_front(std::move(waiting));
    }
    m_wake.notify_all();
}

void OpenVerifyLocateService::Submit(const std::string& lfn, bool davs, OpenVerifyRucioLookupResult rucio,
                                     const std::string& outcome, const std::string& cmsd_host,
                                     const std::string& data_server) {
    // Only files that Rucio does not know. Skipped is a path in RUCIO_IGNORE_PREFIX.
    if (m_config.live) return;
    if (rucio != OpenVerifyRucioLookupResult::Skipped && rucio != OpenVerifyRucioLookupResult::Empty) return;
    if (OpenVerifyRucioMatchedIgnorePrefix(lfn, m_config.prefixes).empty() || !OpenVerifyLocatablePath(lfn)) return;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_stop) return;
        if (m_queue.size() < m_config.max_queue) {
            m_queue.push_back({lfn, davs, rucio, CmsdAnswer(outcome), cmsd_host, data_server});
            UpdateQueue();
            m_wake.notify_all();
            return;
        }
    }
    m_metrics.RecordLocateDropped();
}

void OpenVerifyLocateService::Drain() {
    std::unique_lock<std::mutex> lock(m_mutex);
    m_idle.wait(lock,
                [this] { return m_queue.empty() && m_search_queue.empty() && m_parked.empty() && m_running == 0; });
}

void OpenVerifyLocateService::Work() {
    std::unique_lock<std::mutex> lock(m_mutex);
    while (true) {
        m_wake.wait(lock, [this] { return m_stop || !m_queue.empty() || !m_search_queue.empty(); });
        if (m_stop) return;
        if (!m_search_queue.empty()) {
            const auto search = std::move(m_search_queue.front());
            m_search_queue.pop_front();
            ++m_running;
            UpdateQueue();
            RunSearch(search, lock);
            --m_running;
            UpdateQueue();
            m_idle.notify_all();
            continue;
        }
        const Job job = std::move(m_queue.front());
        m_queue.pop_front();
        ++m_running;
        UpdateQueue();
        lock.unlock();
        Run(job);
        lock.lock();
        --m_running;
        UpdateQueue();
        m_idle.notify_all();
    }
}

void OpenVerifyLocateService::Run(const Job& job) {
    const auto start = std::chrono::steady_clock::now();
    const auto result = m_locator->Locate(job.lfn, job.davs);
    const std::chrono::duration<double> elapsed = std::chrono::steady_clock::now() - start;
    RecordStats(job.davs, result, elapsed.count());
    RecordComparison(job, result);
}

void OpenVerifyLocateService::RecordStats(bool davs, const OpenVerifyLocation& result, double seconds) {
    OpenVerifyMetrics::LocateSample sample;
    sample.davs = davs;
    sample.status = static_cast<int>(result.status);
    sample.via = static_cast<int>(result.via);
    sample.stats = result.stats;
    sample.file_broadcasts = result.file_broadcasts;
    sample.directory_broadcasts = result.directory_broadcasts;
    sample.seconds = seconds;
    m_metrics.RecordLocate(sample);
    if (result.stats) UpdateSites();
}

void OpenVerifyLocateService::RecordComparison(const Job& job, const OpenVerifyLocation& result, bool dropped) {
    // The client that starts a slow search is told to come back and is not recorded then. So the search belongs to
    // the first request that is recorded with its result.
    const bool cached = !dropped && (!result.counted || result.counted->exchange(true));
    const bool found = result.status == OpenVerifyLocation::Status::Found;
    // A redirector does not say which site has the file.
    const char* site = "unknown";
    if (job.cmsd == OpenVerifyCmsdAnswer::Found && found && !result.redirector) {
        const auto [server, server_port] = Endpoint(job.data_server);
        std::unordered_set<std::string> hosts{result.host, result.host + ":" + std::to_string(result.port)};
        for (const auto& copy : result.others) {
            hosts.insert({copy.host, copy.host + ":" + std::to_string(copy.port)});
        }
        site = OpenVerifyCompareServer(hosts, server, server_port);
        m_metrics.RecordLocateSite(site);
    }
    m_metrics.RecordLocateComparison(job.davs, job.rucio, job.lfn, job.cmsd, static_cast<int>(result.status), cached);

    const bool only_cmsd = job.cmsd == OpenVerifyCmsdAnswer::Found && !found;
    const bool only_locator = job.cmsd == OpenVerifyCmsdAnswer::Missing && found;
    const bool other_site = std::strcmp(site, "catalog_disagree") == 0;
    if (only_cmsd || only_locator || other_site) WriteDisagreement(job, result, site);
}

void OpenVerifyLocateService::WriteDisagreement(const Job& job, const OpenVerifyLocation& found, const char* site) {
    static const bool enabled = Env("XRD_OPENVERIFY_AUDIT", "") == "1";
    if (!enabled) return;
    using namespace std::chrono;
    const nlohmann::json record = {
        {"timestamp_ms", duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count()},
        {"lfn", job.lfn},
        {"protocol", job.davs ? "davs" : "root"},
        {"rucio", kFallbackReasons[static_cast<size_t>(job.rucio)]},
        {"cmsd", job.cmsd == OpenVerifyCmsdAnswer::Found ? "found" : "missing"},
        {"cmsd_host", OpenVerifyAuditHost(job.cmsd_host)},
        {"data_server", OpenVerifyAuditHost(job.data_server)},
        {"locator", StatusName(found.status)},
        {"rse", found.rse},
        {"host", found.host},
        {"site", site},
        {"skipped_sites",
         found.via == OpenVerifyLocation::Via::FileCache ? nlohmann::json() : nlohmann::json(found.undecided)}};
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

void OpenVerifyLocateService::LoadSites() {
    std::ifstream in(m_config.sites_path);
    if (!in) return;
    const auto saved = nlohmann::json::parse(in, nullptr, false);
    std::vector<OpenVerifySite> sites;
    if (saved.is_object()) {
        for (const auto& [name, reply] : saved.items()) {
            if (!reply.is_string()) continue;
            auto site = OpenVerifyParseSite(reply.get<std::string>(), m_config.redirectors);
            if (!site) continue;
            sites.push_back(std::move(*site));
            m_replies.emplace(name, reply.get<std::string>());
        }
    }
    const std::string message =
        "openverify locate: " + std::to_string(sites.size()) + " sites from " + m_config.sites_path;
    m_log.Emsg(sites.empty() ? " WARN" : " INFO", message.c_str());
    if (!sites.empty()) SetSites(std::move(sites));
}

void OpenVerifyLocateService::SaveSites() {
    if (m_config.sites_path.empty()) return;
    // Instances of XRootD can share the folder, so each one writes its own temporary file.
    const std::string temporary = m_config.sites_path + "." + std::to_string(getpid());
    std::ofstream out(temporary, std::ios::trunc);
    out << nlohmann::json(m_replies).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    out.close();
    if (out && std::rename(temporary.c_str(), m_config.sites_path.c_str()) == 0) return;
    std::remove(temporary.c_str());
    m_log.Emsg(" WARN", "openverify locate: cannot save the sites to", m_config.sites_path.c_str());
}

std::chrono::seconds OpenVerifyLocateService::Refresh() {
    const auto list = m_rucio("/rses/");
    const auto names = list ? OpenVerifySiteNames(*list) : std::vector<std::string>{};
    std::vector<OpenVerifySite> sites;
    std::map<std::string, std::string> replies;
    size_t failed = 0;
    for (const auto& name : names) {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_stop) return kRefreshRetry;
        }
        auto body = m_rucio("/rses/" + name);
        if (!body) {
            ++failed;
            const auto old = m_replies.find(name);
            if (old == m_replies.end()) continue;
            body = old->second;
        }
        auto site = OpenVerifyParseSite(*body, m_config.redirectors);
        if (!site) continue;
        sites.push_back(std::move(*site));
        replies.emplace(name, std::move(*body));
    }
    if (sites.empty()) {
        m_log.Emsg(" WARN", "openverify locate: no sites from Rucio; keeping the previous list");
        return kRefreshRetry;
    }
    const std::string message =
        "openverify locate: " + std::to_string(sites.size()) + " sites, " + std::to_string(failed) + " not refreshed";
    m_log.Emsg(failed ? " WARN" : " INFO", message.c_str());
    m_replies = std::move(replies);
    SetSites(std::move(sites));
    SaveSites();
    if (failed) return kRefreshPartial;
    return kRefreshInterval;
}
