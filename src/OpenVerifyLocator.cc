#include "OpenVerifyLocator.hh"

#include <algorithm>

#include "OpenVerifyUrl.hh"

namespace {

constexpr size_t kMaxNames = 4;

std::string Keyed(bool davs, const std::string& path) { return (davs ? "davs " : "root ") + path; }

std::string FileKey(const OpenVerifyLocateRequest& request) {
    std::string key = Keyed(request.davs, request.lfn);
    for (const auto& rse : request.exclude) key += " -" + rse;
    return key;
}

std::string Parent(const std::string& lfn) { return lfn.substr(0, lfn.rfind('/')); }

bool Contains(const std::vector<std::string>& names, const std::string& name) {
    return std::find(names.begin(), names.end(), name) != names.end();
}

// The path up to its n-th component. Empty if the path has no component after that.
std::string Head(const std::string& path, int n) {
    size_t pos = 0;
    while (n-- > 0) {
        pos = path.find('/', pos + 1);
        if (pos == std::string::npos) return {};
    }
    return path.substr(0, pos);
}

// A rule can give a full URL with another host. At CERNBox it depends on the user name. The port can be missing, as
// for /store/temp/user at Fermilab.
std::pair<std::string, int> Endpoint(const OpenVerifySiteProtocol& protocol, const std::string& lfn) {
    if (std::any_of(protocol.tfc.begin(), protocol.tfc.end(),
                    [](const auto& rule) { return rule.out.find("://") != std::string::npos; })) {
        const auto parts = OpenVerifyUrl::DescribeRedirect(protocol.Pfn(lfn), -1);
        const int default_port = protocol.scheme == "root" ? 1094 : 443;
        if (!parts.host.empty()) return {parts.host, parts.port > 0 ? parts.port : default_port};
    }
    return {protocol.host, protocol.port};
}

}  // namespace

// The answers to the stats for one path. Late answers can arrive after the caller has left.
struct OpenVerifyLocator::Wave {
    explicit Wave(std::chrono::milliseconds timeout) : deadline(Clock::now() + timeout) {}

    const Clock::time_point deadline;
    std::mutex mutex;
    std::condition_variable changed;
    size_t pending{0};
    std::vector<std::string> asked;
    std::vector<std::string> found;
    std::vector<std::string> directories;  // the ones in `found` where the path is a directory
    std::vector<std::string> absent;

    enum class Until { FirstFound, AllAnswered };

    // The first site that has the path. Empty if there is none yet.
    std::string Wait(Until until, Clock::time_point limit) {
        std::unique_lock<std::mutex> lock(mutex);
        changed.wait_until(lock, std::min(limit, deadline),
                           [&] { return pending == 0 || (until == Until::FirstFound && !found.empty()); });
        return found.empty() ? std::string() : found.front();
    }
    std::string Wait(Until until) { return Wait(until, deadline); }
};

OpenVerifyLocator::OpenVerifyLocator(OpenVerifyStatProber& prober, OpenVerifyLocatorConfig config)
    : m_prober(prober),
      m_config(config),
      m_health(config.health),
      m_sites(std::make_shared<Sites>()),
      m_files(config.max_files),
      m_directories(config.max_directories),
      m_hints(config.max_directories),
      m_checked_directories(config.max_directories) {}

void OpenVerifyLocator::SetSites(std::vector<OpenVerifySite> sites) {
    auto next = std::make_shared<const Sites>(std::move(sites));
    std::lock_guard<std::mutex> lock(m_mutex);
    m_sites = std::move(next);
}

std::vector<OpenVerifyLocator::SiteState> OpenVerifyLocator::SiteStates() const {
    std::unordered_map<std::string, OpenVerifyHostReliability::SiteSnapshot> known;
    for (auto& site : m_health.Snapshot()) known.emplace(Keyed(site.port, site.host), site);
    std::vector<SiteState> out;
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto& site : *m_sites) {
        for (const bool davs : {false, true}) {
            if (!site.Protocol(davs)) continue;
            const auto& health = known[Keyed(davs, site.rse)];
            out.push_back({site.rse, davs, health.ewma_health, !health.healthy});
        }
    }
    return out;
}

std::string OpenVerifyLocator::HintKey(const std::string& lfn) {
    if (lfn.rfind("/store/user/rucio/", 0) == 0) return Head(lfn, 4);
    if (lfn.rfind("/store/user/", 0) == 0) return Head(lfn, 3);
    if (lfn.rfind("/store/group/", 0) == 0) return Head(lfn, 4);
    if (lfn.rfind("/store/unmerged/", 0) == 0) return Head(lfn, 6);
    return {};
}

size_t OpenVerifyLocator::Ask(const std::shared_ptr<Wave>& wave, const Sites& sites, const std::string& path, bool davs,
                              const std::function<bool(const OpenVerifySite&)>& wanted) {
    if (Clock::now() >= wave->deadline) return 0;
    std::vector<std::pair<const OpenVerifySite*, std::string>> targets;
    {
        std::lock_guard<std::mutex> lock(wave->mutex);
        for (const auto& site : sites) {
            const auto& protocol = site.Protocol(davs);
            if (!protocol || !wanted(site) || Contains(wave->asked, site.rse)) continue;
            auto pfn = protocol->Pfn(path);
            if (pfn.empty() || m_health.AvoidSite(site.rse, davs)) continue;
            targets.emplace_back(&site, std::move(pfn));
            wave->asked.push_back(site.rse);
            ++wave->pending;
        }
    }
    for (const auto& [site, pfn] : targets) {
        // A redirector has no answer for a missing file. That says nothing about its health.
        const bool redirector = !davs && site->root_is_redirector;
        // Can be called after the search has ended. The owner destroys the prober before the locator.
        m_prober.Stat(pfn, davs, [this, wave, davs, redirector, rse = site->rse](OpenVerifyStatAnswer answer) {
            using Answer = OpenVerifyStatAnswer;
            // XrdCl gives up as much as 15 seconds after its timeout, and can still get an answer until then.
            if (Clock::now() > wave->deadline) answer = Answer::NoReply;
            if (!redirector) {
                answer == Answer::NoReply ? m_health.RecordVerifyFailure(rse, davs)
                                          : m_health.RecordVerifySuccess(rse, davs);
            }
            if (m_config.on_answer) m_config.on_answer(rse, davs, answer);
            std::lock_guard<std::mutex> lock(wave->mutex);
            --wave->pending;
            if (answer == Answer::Found || answer == Answer::Directory) wave->found.push_back(rse);
            if (answer == Answer::Directory) wave->directories.push_back(rse);
            if (answer == Answer::Absent) wave->absent.push_back(rse);
            wave->changed.notify_all();
        });
    }
    return targets.size();
}

void OpenVerifyLocator::Remember(const OpenVerifyLocateRequest& request, const OpenVerifyLocation& result) {
    const auto& [lfn, davs, exclude, wait, settled] = request;
    const auto now = Clock::now();
    const bool found = result.status == OpenVerifyLocation::Status::Found;
    const bool exists = found || result.status == OpenVerifyLocation::Status::Directory;
    auto cached = result;
    cached.undecided = {};  // too large to keep for every file
    std::lock_guard<std::mutex> lock(m_mutex);
    m_files.Put(FileKey(request), std::move(cached), now + (exists ? m_config.found_ttl : m_config.missing_ttl));
    // The site behind a redirector is not known, so it says nothing about the other files.
    if (!found || result.redirector) return;
    auto promote = [&](OpenVerifyTtlLru<Names>& map, const std::string& key) {
        Names names{result.rse};
        const auto add = [&](const std::string& name) {
            if (names.size() < kMaxNames && !Contains(names, name)) names.push_back(name);
        };
        for (const auto& copy : result.others) add(copy.rse);
        if (const auto* old = map.Get(key, now)) std::for_each(old->begin(), old->end(), add);
        map.Put(key, std::move(names), now + m_config.directory_ttl);
    };
    promote(m_directories, Parent(lfn));
    const auto hint = HintKey(lfn);
    if (!hint.empty()) promote(m_hints, hint);
}

OpenVerifyLocation OpenVerifyLocator::Search(const OpenVerifyLocateRequest& request) {
    const std::string& lfn = request.lfn;
    const bool davs = request.davs;
    using Until = Wave::Until;
    using Via = OpenVerifyLocation::Via;
    using Status = OpenVerifyLocation::Status;
    const std::string directory = Parent(lfn);

    std::shared_ptr<const Sites> sites;
    Names likely;
    std::optional<Names> checked;
    OpenVerifyLocation result;
    {
        const auto now = Clock::now();
        std::lock_guard<std::mutex> lock(m_mutex);
        sites = m_sites;
        if (sites->empty()) return result;  // no list yet
        result.via = Via::Directory;
        if (const auto* names = m_directories.Get(directory, now)) likely = *names;
        if (const auto* known = m_checked_directories.Get(Keyed(davs, directory), now)) checked = *known;
        if (likely.empty() && !checked) {
            const auto hint = HintKey(lfn);
            const auto* names = hint.empty() ? nullptr : m_hints.Get(hint, now);
            if (names) likely = *names;
            result.via = Via::Hint;
        }
    }

    const auto wave = std::make_shared<Wave>(m_config.timeout);
    std::string rse;
    auto ask = [&](const std::function<bool(const OpenVerifySite&)>& wanted) {
        const auto sent = Ask(wave, *sites, lfn, davs, [&](const OpenVerifySite& site) {
            return wanted(site) && !Contains(request.exclude, site.rse);
        });
        result.stats += sent;
        if (sent && !result.counted) result.counted = std::make_shared<std::atomic<bool>>(false);
        return sent;
    };
    auto redirector = [&](const OpenVerifySite& site) { return !davs && site.root_is_redirector; };

    if (!likely.empty() && ask([&](const auto& site) { return Contains(likely, site.rse); })) {
        rse = wave->Wait(Until::FirstFound, Clock::now() + m_config.head_start);
    }
    if (rse.empty()) {
        result.via = checked ? Via::Directory : Via::Broadcast;
        const auto candidate = [&](const auto& site) { return !checked || Contains(*checked, site.rse); };
        const auto sent = ask([&](const auto& site) { return !redirector(site) && candidate(site); });
        if (sent && !checked) ++result.file_broadcasts;
        rse = wave->Wait(Until::FirstFound);
        if (rse.empty() && ask([&](const auto& site) { return redirector(site) && candidate(site); })) {
            rse = wave->Wait(Until::FirstFound);
        }
    }

    if (!rse.empty()) {
        const auto find = [&](const std::string& name) -> const OpenVerifySite& {
            return *std::find_if(sites->begin(), sites->end(), [&](const auto& s) { return s.rse == name; });
        };
        const auto copy_at = [&](const std::string& name) {
            const auto& protocol = *find(name).Protocol(davs);
            const auto [host, port] = Endpoint(protocol, lfn);
            return OpenVerifyCopy{name, protocol.Pfn(lfn), host, port};
        };
        static_cast<OpenVerifyCopy&>(result) = copy_at(rse);
        result.redirector = redirector(find(rse));
        if (result.redirector) result.via = Via::Redirector;
        // The client can be closer to another copy.
        if (!result.redirector) wave->Wait(Until::AllAnswered, Clock::now() + m_config.more_copies);
        {
            std::lock_guard<std::mutex> lock(wave->mutex);
            result.status = Contains(wave->directories, rse) ? Status::Directory : Status::Found;
            for (const auto& name : wave->found) {
                if (name == rse || result.redirector || Contains(wave->directories, name)) continue;
                auto copy = copy_at(name);
                // Some sites have two RSEs for the same files.
                const auto same = [&](const OpenVerifyCopy& other) { return other.pfn == copy.pfn; };
                if (same(result) || std::ranges::any_of(result.others, same)) continue;
                result.others.push_back(std::move(copy));
            }
        }
        Remember(request, result);
        return result;
    }

    size_t endpoints = 0;
    {
        std::lock_guard<std::mutex> lock(wave->mutex);
        for (const auto& site : *sites) {
            if (!site.Protocol(davs)) continue;
            ++endpoints;
            // A site without the directory does not have the file. A redirector cannot say no for all its sites.
            const bool no_directory = checked && !Contains(*checked, site.rse);
            const bool no = !redirector(site) && (no_directory || Contains(wave->absent, site.rse));
            if (!no) result.undecided.push_back(site.rse);
        }
    }
    // The other sites are ignored: some site nearly always fails. If most of them do, the problem is probably here.
    result.status = endpoints && result.undecided.size() * 2 <= endpoints ? Status::Absent : Status::Unknown;
    Remember(request, result);
    if (request.settled) request.settled(result);
    if (checked) return result;

    const auto directory_wave = std::make_shared<Wave>(m_config.timeout);
    const auto sent = Ask(directory_wave, *sites, directory, davs, [](const auto&) { return true; });
    if (!sent) return result;
    result.stats += sent;
    ++result.directory_broadcasts;
    directory_wave->Wait(Until::AllAnswered);
    Names candidates;
    {
        std::lock_guard<std::mutex> lock(directory_wave->mutex);
        for (const auto& site : *sites) {
            // A redirector does not answer for a missing path. So it is only asked again if it has the directory.
            if (redirector(site) ? Contains(directory_wave->found, site.rse)
                                 : !Contains(directory_wave->absent, site.rse)) {
                candidates.push_back(site.rse);
            }
        }
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    m_checked_directories.Put(Keyed(davs, directory), std::move(candidates),
                              Clock::now() + m_config.missing_directory_ttl);
    return result;
}

std::optional<OpenVerifyLocation> OpenVerifyLocator::CachedLocked(const OpenVerifyLocateRequest& request,
                                                                  Clock::time_point now) {
    const auto* cached = m_files.Get(FileKey(request), now);
    if (!cached) return std::nullopt;
    auto result = *cached;
    result.via = OpenVerifyLocation::Via::FileCache;
    result.stats = 0;
    result.file_broadcasts = result.directory_broadcasts = 0;
    return result;
}

std::optional<OpenVerifyLocation> OpenVerifyLocator::Cached(const OpenVerifyLocateRequest& request) {
    std::lock_guard<std::mutex> lock(m_mutex);
    return CachedLocked(request, Clock::now());
}

// Results for clients that exclude some sites stay. They can name the bad copy again, but its failed check is in
// the cache then, so at most it is checked once more.
void OpenVerifyLocator::Forget(const std::string& lfn, bool davs) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_files.Erase(Keyed(davs, lfn));
}

std::vector<std::string> OpenVerifyLocator::SitesWith(
    const std::string& lfn, bool davs, const std::function<bool(const std::string& host, int port)>& match) {
    std::shared_ptr<const Sites> sites;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        sites = m_sites;
    }
    std::vector<std::string> names;
    for (const auto& site : *sites) {
        const auto& protocol = site.Protocol(davs);
        if (!protocol) continue;
        const auto [host, port] = Endpoint(*protocol, lfn);
        if (match(host, port)) names.push_back(site.rse);
    }
    std::sort(names.begin(), names.end());
    return names;
}

std::optional<OpenVerifyLocation> OpenVerifyLocator::Locate(const OpenVerifyLocateRequest& request) {
    const std::string directory = Parent(request.lfn);
    const std::string search_key = Keyed(request.davs, directory);
    std::shared_ptr<bool> search;  // set if this thread looks for a new directory
    {
        std::unique_lock<std::mutex> lock(m_mutex);
        for (bool waited = false;; waited = true) {
            const auto now = Clock::now();
            if (auto cached = CachedLocked(request, now)) return cached;
            if (m_directories.Get(directory, now) || m_checked_directories.Get(search_key, now)) break;
            // The search can end without a site for the directory, for example behind a redirector. Then the
            // others search at the same time and not one after the other.
            if (waited) break;
            // One thread looks for a new directory. The others then know where it is.
            auto& current = m_searching[search_key];
            if (!current) {
                current = search = std::make_shared<bool>(false);
                break;
            }
            if (!request.wait) return std::nullopt;
            m_directory_done.wait(lock, [done = current] { return *done; });
        }
    }
    struct Release {
        OpenVerifyLocator& locator;
        const std::string& key;
        std::shared_ptr<bool> search;
        ~Release() {
            if (!search) return;
            std::lock_guard<std::mutex> lock(locator.m_mutex);
            *search = true;
            locator.m_searching.erase(key);
            locator.m_directory_done.notify_all();
        }
    } release{*this, search_key, search};
    return Search(request);
}
