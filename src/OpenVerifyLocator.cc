#include "OpenVerifyLocator.hh"

#include <algorithm>
#include <tuple>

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

// The answers to the stats of one lookup step. Late answers can arrive after the caller has left.
struct OpenVerifyLocator::Wave {
    std::mutex mutex;
    std::condition_variable changed;
    size_t pending{0};
    std::vector<std::string> asked;
    std::vector<std::string> skipped;  // left out for lack of answers, also while a stat tests them again
    std::vector<std::string> no_path;  // have no rule for this path
    std::vector<std::string> found;
    std::vector<std::string> directories;  // the ones in `found` where the path is a directory
    std::vector<std::string> absent;

    enum class Until { FirstFound, AllAnswered };

    // The first site that has the path. Empty if there is none yet.
    std::string Wait(std::chrono::milliseconds limit, Until until) {
        std::unique_lock<std::mutex> lock(mutex);
        changed.wait_for(lock, limit, [&] { return pending == 0 || (until == Until::FirstFound && !found.empty()); });
        return found.empty() ? std::string() : found.front();
    }

    // Asked sites that did not say that they lack the path.
    std::vector<std::string> NotAbsent() {
        std::lock_guard<std::mutex> lock(mutex);
        return NotAbsentLocked();
    }
    std::vector<std::string> NotAbsentLocked() const {
        std::vector<std::string> out;
        for (const auto& rse : asked) {
            if (!Contains(absent, rse)) out.push_back(rse);
        }
        return out;
    }
};

OpenVerifyLocator::OpenVerifyLocator(OpenVerifyStatProber& prober, OpenVerifyLocatorConfig config)
    : m_prober(prober),
      m_config(config),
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

std::pair<size_t, size_t> OpenVerifyLocator::CountSites(bool davs) const {
    size_t active = 0;
    size_t total = 0;
    for (const auto& site : *m_sites) {
        if (!site.Protocol(davs)) continue;
        ++total;
        active += !LeftOut(site.rse, davs);
    }
    return {active, total};
}

bool OpenVerifyLocator::LeftOut(const std::string& rse, bool davs) const {
    const auto it = m_health.find(Keyed(davs, rse));
    return it != m_health.end() && it->second.unknown >= m_config.max_unknown;
}

std::vector<OpenVerifyLocator::SiteState> OpenVerifyLocator::SiteStates() const {
    std::vector<SiteState> out;
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto& site : *m_sites) {
        for (const bool davs : {false, true}) {
            if (site.Protocol(davs)) out.push_back({site.rse, davs, LeftOut(site.rse, davs)});
        }
    }
    return out;
}

size_t OpenVerifyLocator::ActiveSites(bool davs) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return CountSites(davs).first;
}

std::string OpenVerifyLocator::HintKey(const std::string& lfn) {
    if (lfn.rfind("/store/user/rucio/", 0) == 0) return Head(lfn, 4);
    if (lfn.rfind("/store/user/", 0) == 0) return Head(lfn, 3);
    if (lfn.rfind("/store/group/", 0) == 0) return Head(lfn, 4);
    if (lfn.rfind("/store/unmerged/", 0) == 0) return Head(lfn, 6);
    return {};
}

OpenVerifyLocator::Use OpenVerifyLocator::HowToUse(const std::string& rse, bool davs) {
    const auto now = Clock::now();
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto it = m_health.find(Keyed(davs, rse));
    if (it == m_health.end() || it->second.unknown < m_config.max_unknown) return Use::Ask;
    // If most sites do not answer, the problem is probably here: the network or the credentials.
    // Without those sites, a file at one of them would look absent.
    const auto [active, total] = CountSites(davs);
    if (active * 2 < total) return Use::Ask;
    if (now < it->second.retry_at) return Use::Skip;
    it->second.retry_at = now + m_config.retry_site;
    return Use::Retry;
}

bool OpenVerifyLocator::NoteAnswer(const std::string& rse, bool davs, OpenVerifyStatAnswer answer) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (answer != OpenVerifyStatAnswer::Unknown) {
        const bool changed = LeftOut(rse, davs);
        m_health.erase(Keyed(davs, rse));
        return changed;
    }
    auto& health = m_health[Keyed(davs, rse)];
    if (++health.unknown != m_config.max_unknown) return false;
    health.retry_at = Clock::now() + m_config.retry_site;
    return true;
}

size_t OpenVerifyLocator::Ask(const std::shared_ptr<Wave>& wave, const Sites& sites, const std::string& path, bool davs,
                              const std::function<bool(const OpenVerifySite&)>& wanted) {
    struct Target {
        const OpenVerifySite* site;
        std::string pfn;
        bool retry;
    };
    std::vector<Target> targets;
    for (const auto& site : sites) {
        const auto& protocol = site.Protocol(davs);
        if (!protocol || !wanted(site)) continue;
        {
            std::lock_guard<std::mutex> lock(wave->mutex);
            if (Contains(wave->asked, site.rse)) continue;
        }
        auto pfn = protocol->Pfn(path);
        if (pfn.empty()) {
            std::lock_guard<std::mutex> lock(wave->mutex);
            wave->no_path.push_back(site.rse);
            continue;
        }
        const auto use = HowToUse(site.rse, davs);
        if (use != Use::Ask) {
            std::lock_guard<std::mutex> lock(wave->mutex);
            if (!Contains(wave->skipped, site.rse)) wave->skipped.push_back(site.rse);
        }
        if (use != Use::Skip) targets.push_back({&site, std::move(pfn), use == Use::Retry});
    }
    {
        std::lock_guard<std::mutex> lock(wave->mutex);
        for (const auto& target : targets) {
            if (target.retry) continue;
            ++wave->pending;
            wave->asked.push_back(target.site->rse);
        }
    }
    for (const auto& [site, pfn, retry] : targets) {
        // A redirector has no answer for a missing file. That says nothing about its health.
        const bool redirector = !davs && site->root_is_redirector;
        // Can be called after the search has ended. The owner destroys the prober before the locator.
        m_prober.Stat(pfn, davs, [this, wave, davs, redirector, retry, rse = site->rse](OpenVerifyStatAnswer answer) {
            const bool changed = !redirector && NoteAnswer(rse, davs, answer);
            if (m_config.on_answer) m_config.on_answer(rse, davs, answer, changed);
            std::lock_guard<std::mutex> lock(wave->mutex);
            if (!retry) {
                --wave->pending;
            } else if (answer != OpenVerifyStatAnswer::Unknown) {
                std::erase(wave->skipped, rse);
                wave->asked.push_back(rse);
            }
            if (answer == OpenVerifyStatAnswer::Found) wave->found.push_back(rse);
            if (answer == OpenVerifyStatAnswer::Directory) {
                wave->found.push_back(rse);
                wave->directories.push_back(rse);
            }
            if (answer == OpenVerifyStatAnswer::Absent) wave->absent.push_back(rse);
            wave->changed.notify_all();
        });
    }
    return targets.size();
}

void OpenVerifyLocator::Remember(const OpenVerifyLocateRequest& request, const OpenVerifyLocation& result,
                                 const OpenVerifySite* site) {
    const auto& [lfn, davs, exclude, wait, settled] = request;
    const auto now = Clock::now();
    const bool found = result.status == OpenVerifyLocation::Status::Found;
    const bool exists = found || result.status == OpenVerifyLocation::Status::Directory;
    auto cached = result;
    cached.skipped = {};  // too large to keep for every file
    std::lock_guard<std::mutex> lock(m_mutex);
    m_files.Put(FileKey(request), std::move(cached), now + (exists ? m_config.found_ttl : m_config.missing_ttl));
    // The site behind a redirector is not known, so it says nothing about the other files.
    if (!found || (!davs && site->root_is_redirector)) return;
    auto promote = [&](OpenVerifyTtlLru<Names>& map, const std::string& key) {
        Names names{site->rse};
        if (const auto* old = map.Get(key, now)) {
            for (const auto& name : *old) {
                if (name != site->rse && names.size() < kMaxNames) names.push_back(name);
            }
        }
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
    std::optional<CheckedDirectory> checked;
    OpenVerifyLocation result;
    {
        const auto now = Clock::now();
        std::lock_guard<std::mutex> lock(m_mutex);
        sites = m_sites;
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

    const auto wave = std::make_shared<Wave>();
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
        rse = wave->Wait(checked ? m_config.timeout : m_config.head_start, Until::FirstFound);
    }
    if (rse.empty() && checked) {
        result.via = Via::Directory;
        ask([&](const auto& site) { return !redirector(site) && Contains(checked->candidates, site.rse); });
        rse = wave->Wait(m_config.timeout, Until::FirstFound);
    } else if (rse.empty()) {
        result.via = Via::Broadcast;
        if (ask([&](const auto& site) { return !redirector(site); })) ++result.file_broadcasts;
        rse = wave->Wait(m_config.timeout, Until::FirstFound);
    }
    if (rse.empty() && ask([&](const auto& site) {
            return redirector(site) && (!checked || Contains(checked->candidates, site.rse));
        })) {
        rse = wave->Wait(m_config.timeout, Until::FirstFound);
    }

    if (!rse.empty()) {
        const auto site = std::find_if(sites->begin(), sites->end(), [&](const auto& s) { return s.rse == rse; });
        {
            std::lock_guard<std::mutex> lock(wave->mutex);
            result.status = Contains(wave->directories, rse) ? Status::Directory : Status::Found;
        }
        result.rse = rse;
        result.redirector = redirector(*site);
        if (result.redirector) result.via = Via::Redirector;
        result.pfn = site->Protocol(davs)->Pfn(lfn);
        std::tie(result.host, result.port) = Endpoint(*site->Protocol(davs), lfn);
        Remember(request, result, &*site);
        return result;
    }

    {
        std::lock_guard<std::mutex> lock(wave->mutex);
        // Without a stat or a checked directory, nothing is known about the file. A test of a site that was left
        // out only counts if the site answers.
        if (!checked && wave->asked.empty()) return result;
        result.skipped = wave->skipped;
    }
    // Sites that were left out do not make the result unknown, because some site is nearly always down. They are
    // in `skipped`, and HowToUse() asks them all when it is more than half of them.
    bool only_redirector = checked && checked->only_redirector;
    // The silence of a redirector says nothing. Answers that came while it was asked count.
    const auto unclear = wave->NotAbsent();
    const bool all_absent = std::none_of(sites->begin(), sites->end(), [&](const auto& site) {
        return !redirector(site) && Contains(unclear, site.rse);
    });
    result.status = all_absent && !only_redirector ? Status::Absent : Status::Unknown;
    if (!checked) {
        // Only a redirector can still change the result.
        if (request.settled && std::none_of(sites->begin(), sites->end(), redirector)) {
            Remember(request, result, nullptr);
            request.settled(result);
        }
        const auto directory_wave = std::make_shared<Wave>();
        const auto sent = Ask(directory_wave, *sites, directory, davs, [](const auto&) { return true; });
        result.stats += sent;
        if (sent) {
            ++result.directory_broadcasts;
            directory_wave->Wait(m_config.timeout, Until::AllAnswered);
            CheckedDirectory known;
            size_t redirectors = 0;
            {
                // One lock for everything: a site that is tested can answer now, and moves from skipped to asked.
                std::lock_guard<std::mutex> lock(directory_wave->mutex);
                const auto candidates = directory_wave->NotAbsentLocked();
                for (const auto& site : *sites) {
                    const bool has = Contains(directory_wave->found, site.rse);
                    redirectors += has && redirector(site);
                    // A redirector does not answer for a missing path. It waits for its sites for minutes.
                    // A site that was left out stays a candidate. It is asked when it works again.
                    // A site can have a rule for the file and none for its directory.
                    if (has || (!redirector(site) && Contains(candidates, site.rse)) ||
                        Contains(directory_wave->skipped, site.rse) || Contains(directory_wave->no_path, site.rse)) {
                        known.candidates.push_back(site.rse);
                    }
                }
                known.only_redirector = redirectors && redirectors == directory_wave->found.size();
            }
            only_redirector = known.only_redirector;
            std::lock_guard<std::mutex> lock(m_mutex);
            m_checked_directories.Put(Keyed(davs, directory), std::move(known),
                                      Clock::now() + m_config.missing_directory_ttl);
        }
    }
    // If only a redirector has the directory, its silence about the file is not a no.
    if (only_redirector) result.status = Status::Unknown;
    Remember(request, result, nullptr);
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
