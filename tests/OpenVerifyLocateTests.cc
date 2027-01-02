#include <unistd.h>

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <thread>

#include "OpenVerifyLocateService.hh"
#include "OpenVerifyLocator.hh"
#include "OpenVerifyRucio.hh"
#include "OpenVerifySiteMap.hh"
#include "OpenVerifyStatProbers.hh"
#include "XrdSys/XrdSysError.hh"
#include "XrdSys/XrdSysLogger.hh"

namespace {

using Status = OpenVerifyLocation::Status;
using Via = OpenVerifyLocation::Via;
using Answer = OpenVerifyStatAnswer;

int g_failures = 0;

void Expect(bool cond, const std::string& msg) {
    if (!cond) {
        ++g_failures;
        std::cerr << "FAIL: " << msg << "\n";
    }
}

// Answers from a list of paths per site. Site names are the hosts of the PFNs.
class FakeProber : public OpenVerifyStatProber {
   public:
    void Stat(const std::string& pfn, bool davs, Done done) override {
        const auto start = pfn.find("://") + 3;
        const std::string site = pfn.substr(start, pfn.find_first_of(":/", start) - start);
        const std::string path = pfn.substr(pfn.find("/store"));
        ++stats;
        davs_stats += davs;
        {
            std::lock_guard<std::mutex> lock(mutex);
            asked[site].push_back(path);
        }
        if (delay.count()) std::this_thread::sleep_for(delay);
        for (int i = 0; hold && i < 10000; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        if (silent.count(site)) return done(Answer::NoReply);
        if (refusing.count(site)) return done(Answer::Refused);
        if (failing.count(site)) return done(Answer::Error);
        // Lookups can run at the same time, so do not add the site to the map.
        static const std::set<std::string> nothing;
        const auto known = content.find(site);
        const auto& files = known == content.end() ? nothing : known->second;
        const auto it = files.lower_bound(path);
        if (it != files.end() && it->rfind(path + "/", 0) == 0) return done(Answer::Directory);
        const bool found = it != files.end() && *it == path;
        done(found ? Answer::Found : mute.count(site) ? Answer::NoReply : Answer::Absent);
    }

    std::map<std::string, std::set<std::string>> content;
    std::set<std::string> silent;
    std::set<std::string> refusing;
    std::set<std::string> failing;
    std::set<std::string> mute;  // like a redirector: no answer for a missing path
    std::chrono::milliseconds delay{0};
    std::atomic<bool> hold{false};  // no answers for now
    std::atomic<int> stats{0};
    std::atomic<int> davs_stats{0};
    std::mutex mutex;
    std::map<std::string, std::vector<std::string>> asked;
};

// Site D does not answer. Its stats end when Release() is called or the prober is destroyed.
class HangingProber : public FakeProber {
   public:
    ~HangingProber() override { Release(Answer::NoReply); }
    void Stat(const std::string& pfn, bool davs, Done done) override {
        if (pfn.find("://D:") == std::string::npos) return FakeProber::Stat(pfn, davs, std::move(done));
        std::lock_guard<std::mutex> lock(m_mutex);
        m_held.push_back(std::move(done));
    }
    void Release(Answer answer) {
        std::vector<Done> held;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            held.swap(m_held);
        }
        for (auto& done : held) done(answer);
    }
    bool Holds() {
        std::lock_guard<std::mutex> lock(m_mutex);
        return !m_held.empty();
    }

   private:
    std::mutex m_mutex;
    std::vector<Done> m_held;
};

OpenVerifySite Site(const std::string& name, bool redirector = false) {
    OpenVerifySite site;
    site.rse = name;
    OpenVerifySiteProtocol p;
    p.scheme = "root";
    p.host = name;
    p.port = 1094;
    p.prefix = "/";
    site.root = p;
    p.scheme = "davs";
    p.port = 1095;
    site.davs = p;
    site.root_is_redirector = redirector;
    return site;
}

struct Fixture {
    explicit Fixture(OpenVerifyLocatorConfig config = {}) : locator(prober, config) {
        locator.SetSites({Site("A"), Site("B"), Site("C"), Site("D")});
    }
    // Stats sent by one lookup.
    int Count(const std::string& lfn, bool davs = false) {
        const int before = prober.stats;
        last = locator.Locate(lfn, davs);
        return prober.stats - before;
    }
    FakeProber prober;
    OpenVerifyLocator locator;
    OpenVerifyLocation last;
};

void Test_Pfn() {
    const std::string body = R"json({"rse":"T2_XX_Site","protocols":[
        {"scheme":"root","hostname":"old","port":1094,"prefix":"/","extended_attributes":null,
         "domains":{"wan":{"read":2},"lan":{"read":1}}},
        {"scheme":"root","hostname":"x.example","port":1094,"prefix":"//eos/cms","extended_attributes":null,
         "domains":{"wan":{"read":1},"lan":{"read":1}}},
        {"scheme":"davs","hostname":"d.example","port":2880,"prefix":"/","domains":{"wan":{"read":1}},
         "extended_attributes":{"web_service_path":"","tfc_proto":"webdav","tfc":[
            {"proto":"pnfs","path":"/+store/user/(.*)","out":"/pnfs/user/$1"},
            {"proto":"pnfs","path":"/+store/data/(.*)","out":"/pnfs/data/$1"},
            {"proto":"webdav","path":"/pnfs/(.*)","out":"/cms/$1","chain":"pnfs"}]}},
        {"scheme":"srm","hostname":"s","port":1,"prefix":"/","domains":{"wan":{"read":1}}}]})json";
    const auto site = OpenVerifyParseSite(body, {"x.example"});
    Expect(site && site->root && site->davs, "both protocols are parsed");
    if (!site || !site->root || !site->davs) return;
    Expect(site->root_is_redirector, "a listed host is a redirector");
    Expect(site->root->Pfn("/store/user/a/f.root") == "root://x.example:1094//eos/cms/store/user/a/f.root",
           "prefix PFN of the preferred endpoint");
    Expect(site->davs->Pfn("/store/user/a/f.root") == "davs://d.example:2880/cms/user/a/f.root", "chained TFC PFN");
    Expect(site->davs->Pfn("/store/unmerged/f.root").empty(), "no PFN without a matching rule");
    Expect(site->root->Pfn("/" + std::string(5000, 'a')).empty(), "no PFN for a very long name");
    Expect(!OpenVerifyParseSite(R"json({"rse":"T","protocols":[{"scheme":"root","hostname":"h","port":1,"prefix":"/",
        "domains":{"wan":{"read":null}}}]})json",
                                {}),
           "a site without a WAN read endpoint is left out");
    Expect(!OpenVerifyParseSite("no json", {}), "a broken reply gives no site");
    Expect(!OpenVerifyParseSite(R"json({"rse":"T","protocols":[{"scheme":"root","hostname":"h","port":1,"prefix":"/",
        "domains":{"wan":{"read":1}},"extended_attributes":{"tfc":[{"path":"("}]}}]})json",
                                {}),
           "a broken rule gives no site");
}

void Test_SiteNames() {
    const auto names = OpenVerifySiteNames(
        "{\"rse\":\"T2_CH_CERN\",\"rse_type\":\"DISK\"}\n{\"rse\":\"T1_X_Tape\",\"rse_type\":\"TAPE\"}\n"
        "{\"rse\":\"T2_CH_CERN_Temp\",\"rse_type\":\"DISK\"}\n{\"rse\":\"T2_X_Test\",\"rse_type\":\"DISK\"}\nbroken\n");
    Expect(names == std::vector<std::string>{"T2_CH_CERN"}, "only disk sites with final names");
}

void Test_Paths() {
    Expect(OpenVerifyLocatablePath("/store/user/a/f_1-2.root"), "normal path");
    for (const char* bad : {"", "/", "store/a", "/store/../a", "/store/..", "/store//a", "/store/a?b", "/store/a b",
                            "/store/a%2f", "/store/dir/", "/store/a\nb"}) {
        Expect(!OpenVerifyLocatablePath(bad), std::string("rejected path ") + bad);
    }
    Expect(OpenVerifyLocator::HintKey("/store/user/alice/x/f") == "/store/user/alice", "user hint");
    Expect(OpenVerifyLocator::HintKey("/store/user/rucio/alice/x/f") == "/store/user/rucio/alice", "Rucio user hint");
    Expect(OpenVerifyLocator::HintKey("/store/group/phys/area/x/f") == "/store/group/phys/area", "group hint");
    Expect(OpenVerifyLocator::HintKey("/store/unmerged/Era/PD/AOD/v1/0/f") == "/store/unmerged/Era/PD/AOD/v1",
           "dataset hint");
    Expect(OpenVerifyLocator::HintKey("/store/user/f").empty(), "no hint for a file in /store/user");
    Expect(OpenVerifyHttpStatAnswer(200) == Answer::Found && OpenVerifyHttpStatAnswer(404) == Answer::Absent &&
               OpenVerifyHttpStatAnswer(403) == Answer::Refused && OpenVerifyHttpStatAnswer(401) == Answer::Refused &&
               OpenVerifyHttpStatAnswer(302) == Answer::Error && OpenVerifyHttpStatAnswer(500) == Answer::Error,
           "HTTP answers");
}

void Test_OneBroadcastPerDirectory() {
    Fixture f;
    f.prober.content["B"] = {"/store/user/u/d1/1", "/store/user/u/d1/2", "/store/user/u/d2/1"};
    Expect(f.Count("/store/user/u/d1/1") == 4 && f.last.via == Via::Broadcast, "the first file asks every site");
    Expect(f.last.status == Status::Found && f.last.rse == "B" && f.last.pfn == "root://B:1094//store/user/u/d1/1",
           "location of the first file");
    Expect(f.Count("/store/user/u/d1/1") == 0 && f.last.via == Via::FileCache, "a known file needs no stat");
    Expect(f.Count("/store/user/u/d1/2") == 1 && f.last.via == Via::Directory, "same directory: one stat");
    Expect(f.Count("/store/user/u/d2/1") == 1 && f.last.via == Via::Hint, "same user: one stat");
    Expect(f.prober.davs_stats == 0, "a root client only causes root stats");
    Expect(f.Count("/store/user/u/d1/1", true) == 1 && f.prober.davs_stats == 1 &&
               f.last.pfn == "davs://B:1095/store/user/u/d1/1",
           "an HTTP client gets its own check, at the known site");
}

void Test_AllCopiesAreFound() {
    Fixture f;
    f.prober.content["A"] = {"/store/user/u/d/1", "/store/user/u/d/2"};
    f.prober.content["B"] = {"/store/user/u/d/1/x"};
    f.prober.content["C"] = f.prober.content["A"];
    f.Count("/store/user/u/d/1");
    Expect(f.last.rse == "A" && f.last.others.size() == 1, "both copies, but not the directory with that name");
    Expect(f.last.others.at(0).rse == "C" && f.last.others.at(0).pfn == "root://C:1094//store/user/u/d/1" &&
               f.last.others.at(0).host == "C" && f.last.others.at(0).port == 1094,
           "the other copy");
    f.Count("/store/user/u/d/1");
    Expect(f.last.via == Via::FileCache && f.last.others.size() == 1, "they are remembered");
    Expect(f.Count("/store/user/u/d/2") == 2 && f.last.others.size() == 1, "the directory has two sites");
}

void Test_Redirectors() {
    Expect(OpenVerifyIsRedirector("xrootd-cms.infn.it") && !OpenVerifyIsRedirector("t2-xrdcms.lnl.infn.it"), "default");
    const auto left = [](const std::string& server) { return OpenVerifyLeftFederation("xrootd-cms.infn.it", server); };
    Expect(!left("xs-1.cr.cnaf.infn.it") && !left("xrootd-cms.infn.it"), "servers of the federation");
    Expect(left("eos.cms.rcac.purdue.edu") && left("notinfn.it"), "servers of another federation");
    Expect(!left("") && !left("192.0.2.1") && !left("2001:db8::1") && !left("[2001:db8::1]"), "the name is not known");
}

void Test_TwoRsesWithTheSameFiles() {
    Fixture f;
    const auto stage = [](const std::string& name) {
        auto site = Site(name);
        site.rse += "_Stage";
        return site;
    };
    f.locator.SetSites({Site("A"), stage("A"), Site("B"), stage("B")});
    f.prober.content["A"] = f.prober.content["B"] = {"/store/user/u/d/1"};
    f.Count("/store/user/u/d/1");
    Expect(f.last.status == Status::Found && f.last.others.size() == 1 && f.last.others.at(0).pfn != f.last.pfn,
           "each copy once");
}

void Test_TheOtherCopiesCanBeLate() {
    auto prober = std::make_unique<HangingProber>();
    OpenVerifyLocatorConfig config;
    config.more_copies = std::chrono::milliseconds(50);
    OpenVerifyLocator locator(*prober, config);
    locator.SetSites({Site("A"), Site("D")});
    prober->content["A"] = {"/store/user/u/d/1"};
    const auto start = OpenVerifyLocator::Clock::now();
    const auto result = locator.Locate("/store/user/u/d/1", false);
    const auto time = OpenVerifyLocator::Clock::now() - start;
    Expect(result.rse == "A" && result.others.empty(), "the copy that answered");
    Expect(time >= config.more_copies && time < config.timeout / 2, "a silent site only costs the short wait");
    prober.reset();  // before the locator
}

void Test_WrongHintStillFindsTheFile() {
    Fixture f;
    f.prober.content["B"] = {"/store/user/u/d1/1"};
    f.prober.content["C"] = {"/store/user/u/d1/2", "/store/user/u/d2/1"};
    f.Count("/store/user/u/d1/1");
    Expect(f.Count("/store/user/u/d1/2") == 4 && f.last.rse == "C", "a file at another site than its directory");
    Expect(f.last.via == Via::Broadcast && f.last.file_broadcasts == 1, "it needs a broadcast");
    // Both sites are now known for the user. The most recent one is C.
    Expect(f.Count("/store/user/u/d2/1") <= 2 && f.last.rse == "C", "two known sites need no broadcast");
}

void Test_MissingFiles() {
    Fixture f;
    f.prober.content["B"] = {"/store/user/u/d1/1"};
    Expect(f.Count("/store/user/u/d1/x") == 8 && f.last.status == Status::Absent, "file and directory broadcast");
    Expect(f.last.file_broadcasts == 1 && f.last.directory_broadcasts == 1, "one broadcast of each kind");
    Expect(f.Count("/store/user/u/d1/x") == 0 && f.last.status == Status::Absent, "a missing file is cached");
    Expect(f.Count("/store/user/u/d1/y") == 1 && f.last.status == Status::Absent, "only the site with the directory");
    Expect(f.Count("/store/user/u/d1/1") == 1 && f.last.rse == "B", "an existing file there is found");
    Expect(f.Count("/store/user/v/none/1") == 8, "directory that no site has");
    Expect(f.Count("/store/user/v/none/2") == 0 && f.last.status == Status::Absent, "then no stat at all");
}

void Test_MissingEntriesExpire() {
    OpenVerifyLocatorConfig config;
    config.missing_ttl = std::chrono::seconds(0);
    config.missing_directory_ttl = std::chrono::seconds(0);
    Fixture f(config);
    f.Count("/store/user/u/d/1");
    f.prober.content["A"] = {"/store/user/u/d/1"};
    f.Count("/store/user/u/d/1");
    Expect(f.last.status == Status::Found, "a file that appears later is found");
}

void Test_RedirectorIsLast() {
    Fixture f;
    f.locator.SetSites({Site("R", true), Site("A"), Site("B")});
    f.prober.content["A"] = {"/store/user/u/d/1"};
    f.prober.content["R"] = {"/store/user/u/d/1", "/store/user/w/d/1", "/store/user/w/d/2"};
    f.Count("/store/user/u/d/1");
    Expect(f.last.rse == "A" && !f.prober.asked.count("R"), "the redirector is not asked if a site has the file");
    f.Count("/store/user/w/d/1");
    Expect(f.last.rse == "R" && f.last.via == Via::Redirector && f.last.pfn == "root://R:1094//store/user/w/d/1",
           "the redirector URL is returned");
    Expect(f.Count("/store/user/w/d/2") == 3, "a redirector is not the site of a directory");
}

void Test_SilentRedirector() {
    Fixture f;
    f.locator.SetSites({Site("R", true), Site("A"), Site("B")});
    f.prober.mute = {"R"};
    f.prober.content["A"] = {"/store/user/u/d/1"};
    f.prober.content["R"] = {"/store/user/u/d/1", "/store/user/w/d/1"};
    f.Count("/store/user/w/d/8");
    Expect(f.last.status == Status::Absent, "the silence of a redirector is ignored");
    f.Count("/store/user/w/d/9");
    Expect(f.last.status == Status::Absent && f.last.via == Via::Directory, "also for the next file there");
    f.Count("/store/user/w/d/1");
    Expect(f.last.status == Status::Found && f.last.redirector, "a file there is still found");
    f.Count("/store/user/w/d/1");
    Expect(f.last.via == Via::FileCache && f.last.redirector, "a cached result keeps the redirector");
    f.Count("/store/user/u/d/9");
    Expect(f.last.status == Status::Absent, "absent if a site has the directory but not the file");
    f.Count("/store/user/v/none/1");
    Expect(f.last.status == Status::Absent, "absent if nobody has the directory");
}

void Test_ExcludedSites() {
    Fixture f;
    f.prober.content["A"] = {"/store/user/u/d/1"};
    f.prober.content["C"] = {"/store/user/u/d/1"};
    const std::string lfn = "/store/user/u/d/1";
    f.Count(lfn);
    Expect(f.last.rse == "A", "found at the first site");
    f.prober.asked.clear();
    auto other = f.locator.Locate({lfn, false, {"A"}, true, {}});
    Expect(other->rse == "C" && f.prober.asked["A"].empty(), "an excluded site is not asked and not returned");
    other = f.locator.Locate({lfn, false, {"A", "C"}, true, {}});
    Expect(other->status == Status::Absent, "absent at the other sites");
    f.Count(lfn);
    Expect(f.last.rse == "A" && f.last.via == Via::FileCache, "that is not the answer without exclusions");
    Expect(f.locator.Cached({lfn, false, {"A"}, true, {}})->rse == "C", "but it is remembered");
    f.locator.Forget(lfn, false);
    Expect(!f.locator.Cached({lfn, false, {}, true, {}}) && f.Count(lfn) > 0, "a forgotten file is looked for again");
    const auto names = f.locator.SitesWith(
        lfn, true, [](const std::string& host, int port) { return port == 1095 && (host == "D" || host == "B"); });
    Expect(names == std::vector<std::string>{"B", "D"}, "sites by endpoint");
}

void Test_ADirectoryIsNotAFile() {
    Fixture f;
    f.prober.content["A"] = {"/store/user/u/d/1"};
    f.Count("/store/user/u/d");
    Expect(f.last.status == Status::Directory, "a directory is not a found file");
    Expect(f.Count("/store/user/u/d") == 0 && f.last.status == Status::Directory, "and it is remembered");
}

// The rule of CERNBox gives a full URL. The host depends on the user name.
void Test_ARuleCanGiveAnotherHost() {
    Fixture f;
    auto home = Site("home-");
    home.davs->tfc_proto = "webdav";
    home.davs->tfc = {{"webdav", "", "davs://home-$1:8444/eos/store/user/$1$2", std::regex("/store/user/(\\w)(.*)")}};
    f.locator.SetSites({home});
    const std::string lfn = "/store/user/u/d/1";
    f.prober.content["home-u"] = {"/store/user/u/d/1"};
    f.Count(lfn, true);
    Expect(f.last.status == Status::Found && f.last.host == "home-u" && f.last.port == 8444,
           "the endpoint is the one of the PFN");
    const auto is_home = [](const std::string& host, int port) { return host == "home-u" && port == 8444; };
    Expect(f.locator.SitesWith(lfn, true, is_home).size() == 1, "a failed host is recognized");
    Expect(f.locator.SitesWith("/store/user/v/d/1", true, is_home).empty(), "also when it is another one");
}

// As at Fermilab for /store/temp/user.
void Test_ARuleCanLackThePort() {
    Fixture f;
    auto site = Site("E");
    site.root->tfc_proto = site.davs->tfc_proto = "p";
    site.root->tfc = {{"p", "", "root://other//store/$1", std::regex("/store/(.*)")}};
    site.davs->tfc = {{"p", "", "davs://other/store/$1", std::regex("/store/(.*)")}};
    f.locator.SetSites({site});
    f.prober.content["other"] = {"/store/temp/user/u/1"};
    f.Count("/store/temp/user/u/1");
    Expect(f.last.host == "other" && f.last.port == 1094, "the default port of XRootD");
    f.Count("/store/temp/user/u/1", true);
    Expect(f.last.host == "other" && f.last.port == 443, "and of HTTPS");
}

void Test_ARuleCanLackTheDirectory() {
    Fixture f;
    auto site = Site("E");
    site.root->tfc_proto = "direct";
    site.root->tfc = {{"direct", "", "/store/$1", std::regex("/store/(.*[.]root)")}};
    f.locator.SetSites({Site("A"), site});
    f.Count("/store/user/u/d/1.root");
    Expect(f.last.status == Status::Absent, "nobody has the file");
    f.prober.content["E"] = {"/store/user/u/d/2.root"};
    f.Count("/store/user/u/d/2.root");
    Expect(f.last.rse == "E", "the site is still asked for other files of the directory");
}

// A client gets the answer for a missing file before the search for its directory.
void Test_SettledBeforeTheDirectorySearch() {
    Fixture f;
    int calls = 0;
    size_t stats = 0;
    const OpenVerifyLocateRequest request{
        "/store/user/u/d/1", false, {}, true, [&](const OpenVerifyLocation& result) {
            ++calls;
            stats = f.prober.stats;
            Expect(result.status == Status::Absent, "settled as absent");
            Expect(f.locator.Cached({"/store/user/u/d/1", false, {}, true, {}}).has_value(), "and remembered at once");
        }};
    f.locator.Locate(request);
    Expect(calls == 1 && stats == 4 && f.prober.stats == 8, "before the stats of the directory");
}

void Test_NoWaitForAnotherSearch() {
    Fixture f;
    f.prober.content["A"] = {"/store/user/u/d/1", "/store/user/u/d/2"};
    f.prober.hold = true;
    std::thread first([&] { f.locator.Locate("/store/user/u/d/1", false); });
    while (!f.prober.stats) std::this_thread::yield();
    Expect(!f.locator.Locate({"/store/user/u/d/2", false, {}, false, {}}), "another thread looks for the directory");
    f.prober.hold = false;
    first.join();
    Expect(f.locator.Locate({"/store/user/u/d/2", false, {}, false, {}})->rse == "A", "and now it is known");
}

// The metrics count one request per search as not cached.
void Test_EachSearchHasItsOwnFlag() {
    Fixture f;
    f.prober.content["B"] = {"/store/user/u/d/1"};
    const OpenVerifyLocateRequest request{"/store/user/u/d/1", false, {}, true, {}};
    const auto first = f.locator.Locate(request);
    const auto cached = f.locator.Cached(request);
    Expect(first && first->counted && cached && cached->counted == first->counted, "shared with the cache");
    f.locator.Forget("/store/user/u/d/1", false);
    const auto second = f.locator.Locate(request);
    Expect(second && second->stats && second->counted && second->counted != first->counted, "new for a new search");
}

// The settings of the tests. A site is avoided after 3 missing replies and used again after one reply.
OpenVerifyHostReliability::Config FastHealth() {
    OpenVerifyHostReliability::Config health;
    health.ewma_alpha_success = 1.0;
    health.min_attempts = 3;
    health.quarantine_threshold = 0.1;
    health.recover_threshold = 0.05;
    health.probe_cooldown = std::chrono::seconds(1);
    health.failsafe_max_sites = 0;
    return health;
}

bool Avoided(const OpenVerifyLocator& locator, const std::string& rse, bool davs = false) {
    for (const auto& site : locator.SiteStates()) {
        if (site.rse == rse && site.davs == davs) return site.avoided;
    }
    return false;
}

void Test_OnlyYesAndNoCount() {
    for (auto kind : {&FakeProber::silent, &FakeProber::refusing, &FakeProber::failing}) {
        Fixture f;
        (f.prober.*kind) = {"D"};
        f.Count("/store/user/u/d1/1");
        Expect(f.last.status == Status::Absent && f.last.undecided == std::vector<std::string>{"D"},
               "a site that says neither yes nor no is ignored, and named");
        Expect(f.Count("/store/user/u/d1/2") == 1 && f.last.status == Status::Absent,
               "also if it is the only one that could have the directory");
        (f.prober.*kind) = {"C", "D"};
        f.Count("/store/user/u/d2/1");
        Expect(f.last.status == Status::Absent, "half of the sites say no: absent");
        (f.prober.*kind) = {"B", "C", "D"};
        f.Count("/store/user/u/d3/1");
        Expect(f.last.status == Status::Unknown && f.last.undecided.size() == 3, "fewer than half: unknown");
        Expect(f.Count("/store/user/u/d3/2") == 3 && f.last.status == Status::Unknown, "also for the next file there");
        f.prober.content["A"] = {"/store/user/u/d4/1"};
        f.Count("/store/user/u/d4/1");
        Expect(f.last.status == Status::Found && f.last.undecided.empty(), "one yes is enough");
    }
}

void Test_SitesWithoutARuleOrExcludedSaidNothing() {
    Fixture f;
    f.Count("/store/user/u/d/1");
    const auto rest = f.locator.Locate({"/store/user/u/e/1", false, {"A", "B", "C"}, true, {}});
    Expect(rest->status == Status::Unknown, "one of four sites was asked");

    auto a = Site("A");
    auto b = Site("B");
    for (auto* site : {&a, &b}) {
        site->root->tfc_proto = "p";
        site->root->tfc = {{"p", "", "/store/data/$1", std::regex("/store/data/(.*)")}};
    }
    f.locator.SetSites({a, b, Site("D")});
    f.Count("/store/user/u/x/1");
    Expect(f.last.status == Status::Unknown, "two of three have no rule for the path");
}

void Test_ASearchEndsAtTheDeadline() {
    auto prober = std::make_unique<HangingProber>();
    OpenVerifyLocatorConfig config;
    config.head_start = std::chrono::milliseconds(100);
    config.timeout = std::chrono::milliseconds(500);
    std::vector<Answer> answers;
    config.on_answer = [&](const std::string& rse, bool, Answer answer) {
        if (rse == "D") answers.push_back(answer);
    };
    OpenVerifyLocator locator(*prober, config);
    locator.SetSites({Site("A"), Site("B"), Site("C"), Site("D"), Site("R", true)});
    prober->content["A"] = {"/store/user/u/d/1"};
    prober->mute = {"R"};

    using Clock = OpenVerifyLocator::Clock;
    auto start = Clock::now();
    Expect(locator.Locate("/store/user/u/d/1", false).rse == "A" && Clock::now() - start < config.timeout,
           "a yes ends the search at once");
    // The usual site has the directory but not this file, so there is a head start before the others are asked.
    Clock::duration waited{};
    start = Clock::now();
    const auto missing = locator.Locate(
        {"/store/user/u/d/2", false, {}, true, [&](const OpenVerifyLocation&) { waited = Clock::now() - start; }});
    Expect(missing->status == Status::Absent, "the site that hangs is ignored");
    Expect(waited >= config.timeout && waited < config.timeout + std::chrono::milliseconds(400),
           "one deadline for all steps of the search");

    answers.clear();
    prober->Release(Answer::Found);
    Expect(!answers.empty() && std::count(answers.begin(), answers.end(), Answer::NoReply) == std::ssize(answers),
           "an answer after the deadline counts as no reply");
    prober.reset();  // the locator still exists
}

void Test_AYesBeforeTheDeadlineWins() {
    auto prober = std::make_unique<HangingProber>();
    OpenVerifyLocatorConfig config;
    config.timeout = std::chrono::seconds(60);
    OpenVerifyLocator locator(*prober, config);
    locator.SetSites({Site("A"), Site("B"), Site("C"), Site("D")});
    std::thread late([&] {
        while (!prober->Holds()) std::this_thread::sleep_for(std::chrono::milliseconds(10));
        std::this_thread::sleep_for(std::chrono::milliseconds(600));  // longer than the head start
        prober->Release(Answer::Found);
    });
    const auto result = locator.Locate("/store/user/u/d/1", false);
    late.join();
    Expect(result.status == Status::Found && result.rse == "D", "found although all others said no long before");
}

void Test_SilentSitesAreAvoided(bool davs) {
    OpenVerifyLocatorConfig config;
    config.health = FastHealth();
    Fixture f(config);
    f.prober.silent = {"D"};
    for (int i = 0; i < 2; ++i) f.Count("/store/user/u/d" + std::to_string(i) + "/1", davs);
    Expect(Avoided(f.locator, "D", davs) && !Avoided(f.locator, "D", !davs) && !Avoided(f.locator, "A", davs),
           "a site that does not reply is avoided, for this protocol");
    Expect(f.Count("/store/user/u/e/1", davs) == 6 && f.last.status == Status::Absent, "D is not asked");

    f.prober.silent.clear();
    f.prober.content["D"] = {"/store/user/u/e/2", "/store/user/u/g/1"};
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    f.Count("/store/user/u/e/2", davs);
    Expect(f.last.rse == "D", "after the cooldown it is asked again, also for a directory that was checked without it");
    Expect(!Avoided(f.locator, "D", davs), "and used as before");

    f.prober.refusing = {"A"};
    f.prober.failing = {"B"};
    for (int i = 0; i < 5; ++i) f.Count("/store/user/u/h" + std::to_string(i) + "/1", davs);
    Expect(!Avoided(f.locator, "A", davs) && !Avoided(f.locator, "B", davs), "refusals and errors are replies");
}

void Test_AnOutageIsNotAnAbsentFile() {
    OpenVerifyLocatorConfig config;
    config.health = FastHealth();
    config.missing_ttl = config.missing_directory_ttl = std::chrono::seconds(0);
    Fixture f(config);
    f.prober.content["D"] = {"/store/user/u/d/1"};
    f.prober.silent = {"A", "B", "C", "D"};
    for (int i = 0; i < 4; ++i) {
        f.Count("/store/user/u/d/1");
        Expect(f.last.status == Status::Unknown, "unknown while no site replies, also when all are avoided");
    }
    f.prober.silent.clear();
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    f.Count("/store/user/u/d/1");
    Expect(f.last.rse == "D", "found after the outage");
}

void Test_NoSites() {
    Fixture f;
    f.locator.SetSites({});
    Expect(f.Count("/store/user/u/d/1") == 0 && f.last.status == Status::Unknown, "no sites: unknown");
    f.locator.SetSites({Site("A")});
    f.prober.content["A"] = {"/store/user/u/d/1"};
    f.Count("/store/user/u/d/1");
    Expect(f.last.status == Status::Found, "the result without sites was not cached");
}

void Test_ConcurrentRequestsShareTheBroadcast() {
    Fixture f;
    f.prober.delay = std::chrono::milliseconds(5);
    for (int i = 0; i < 16; ++i) f.prober.content["C"].insert("/store/user/u/d/" + std::to_string(i));
    std::vector<std::thread> threads;
    std::atomic<int> found{0};
    for (int i = 0; i < 16; ++i) {
        threads.emplace_back(
            [&, i] { found += f.locator.Locate("/store/user/u/d/" + std::to_string(i), false).rse == "C"; });
    }
    for (auto& t : threads) t.join();
    Expect(found == 16, "every request finds its file");
    Expect(f.prober.stats == 4 + 15, "one broadcast for 16 files, got " + std::to_string(f.prober.stats));
}

// The site behind a redirector is not known, so each file needs its own search. They must not queue up.
void Test_RedirectorFilesDoNotQueueUp() {
    Fixture f;
    f.locator.SetSites({Site("R", true)});
    f.prober.delay = std::chrono::milliseconds(100);
    for (int i = 0; i < 16; ++i) f.prober.content["R"].insert("/store/user/u/d/" + std::to_string(i));
    const auto start = std::chrono::steady_clock::now();
    std::vector<std::thread> threads;
    std::atomic<int> found{0};
    for (int i = 0; i < 16; ++i) {
        threads.emplace_back(
            [&, i] { found += f.locator.Locate("/store/user/u/d/" + std::to_string(i), false).rse == "R"; });
    }
    for (auto& t : threads) t.join();
    Expect(found == 16, "every file is found behind the redirector");
    Expect(std::chrono::steady_clock::now() - start < std::chrono::milliseconds(800), "the searches run in parallel");
}

std::string ReadFile(const std::string& path) {
    std::ifstream in(path);
    return {std::istreambuf_iterator<char>(in), {}};
}

void Test_Shadow(const std::string& dir) {
    XrdSysLogger logger;
    XrdSysError log(&logger, "test");
    OpenVerifyMetrics metrics;
    auto prober = std::make_unique<FakeProber>();
    auto* fake = prober.get();
    fake->content["A.one.example"] = {"/store/user/u/d/1", "/store/user/u/d/2", "/store/user/u/d/3"};
    OpenVerifyLocateService::Config config;
    config.prefixes = {"/store/user"};
    config.workers = 1;
    OpenVerifyLocateService shadow(log, metrics, nullptr, std::move(prober), config);
    shadow.SetSites({Site("A.one.example"), Site("B.two.example")});

    using Rucio = OpenVerifyRucioLookupResult;
    shadow.Submit("/store/data/f", false, Rucio::Empty, "cmsd_error", "", "");
    shadow.Submit("/store/user/u/d/1", false, Rucio::Ok, "rucio_verified", "", "");
    shadow.Submit("/store/user/u/d/1", false, Rucio::Disabled, "skip", "", "");
    shadow.Drain();
    Expect(fake->stats == 0, "registered files and other prefixes are ignored");

    shadow.Submit("/store/user/u/d/1", false, Rucio::Skipped, "cmsd_verified", "r:1094", "A.one.example:1094");
    shadow.Submit("/store/user/u/d/2", false, Rucio::Empty, "cmsd_error", "", "");
    shadow.Submit("/store/user/u/d/3", false, Rucio::Skipped, "cmsd_verified", "r:1094", "x.three.test:1094");
    shadow.Submit("/store/user/u/d/9", false, Rucio::Skipped, "cmsd_cache", "r:1094?key=private", "x.three.test:1094");
    shadow.Submit("/store/user/u/d/1", true, Rucio::Skipped, "http_refused", "", "");
    shadow.Drain();
    metrics.FlushNow();
    const auto prom = ReadFile(dir + "/metrics.prom");
    const auto has = [&](const std::string& line) {
        Expect(prom.find("\nxrootd_openverify_locator_" + line + "\n") != std::string::npos, "metric " + line);
    };
    has("lookups_total{protocol=\"root\",cmsd=\"found\",locator=\"found\"} 2");
    has("lookups_total{protocol=\"root\",cmsd=\"found\",locator=\"absent\"} 1");
    has("lookups_total{protocol=\"root\",cmsd=\"missing\",locator=\"found\"} 1");
    has("lookups_total{protocol=\"davs\",cmsd=\"not_asked\",locator=\"found\"} 1");
    has("site_total{result=\"overlap\"} 1");
    has("site_total{result=\"catalog_disagree\"} 1");
    has("broadcasts_total{protocol=\"root\",target=\"directory\"} 1");
    has("sites{protocol=\"root\"} 2");
    has("dropped_total 0");
    has("requests_total{protocol=\"root\",reason=\"skipped\",namespace=\"/store/"
        "user\",cached=\"no\",locator=\"found\"} 2");
    has("requests_total{protocol=\"root\",reason=\"empty\",namespace=\"/store/user\",cached=\"no\",locator=\"found\"} "
        "1");
    has("requests_total{protocol=\"root\",reason=\"skipped\",namespace=\"/store/"
        "user\",cached=\"no\",locator=\"absent\"} 1");
    has("requests_total{protocol=\"davs\",reason=\"skipped\",namespace=\"/store/"
        "user\",cached=\"no\",locator=\"found\"} 1");
    has("site_answers_total{protocol=\"davs\",rse=\"A.one.example\",result=\"found\"} 1");
    has("workers 1");

    const auto path = dir + "/audit.jsonl.locate.jsonl";
    const auto records = ReadFile(path);
    Expect(std::count(records.begin(), records.end(), '\n') == 3, "one record per disagreement");
    Expect(records.find("\"locator\":\"absent\"") != std::string::npos, "record of a file that only cmsd found");
    Expect(records.find("\"cmsd_host\":\"r:1094\"") != std::string::npos, "with the host");
    Expect(records.find("private") == std::string::npos, "but never with CGI");
    Expect(
        std::filesystem::exists(path) && std::filesystem::status(path).permissions() ==
                                             (std::filesystem::perms::owner_read | std::filesystem::perms::owner_write),
        "the log is private");
}

void Test_ShadowStopsWithAFullQueue() {
    XrdSysLogger logger;
    XrdSysError log(&logger, "test");
    OpenVerifyMetrics metrics;
    auto prober = std::make_unique<FakeProber>();
    prober->delay = std::chrono::milliseconds(20);
    OpenVerifyLocateService::Config config;
    config.prefixes = {"/store/user"};
    config.workers = 1;
    config.max_queue = 2;
    const auto start = std::chrono::steady_clock::now();
    {
        OpenVerifyLocateService shadow(log, metrics, nullptr, std::move(prober), config);
        shadow.SetSites({Site("A")});
        for (int i = 0; i < 1000; ++i) {
            shadow.Submit("/store/user/u/" + std::to_string(i) + "/f", false, OpenVerifyRucioLookupResult::Skipped,
                          "stall", "", "");
        }
    }
    Expect(std::chrono::steady_clock::now() - start < std::chrono::seconds(5), "neither submit nor stop waits");
}

// The lookup gives up, and its stats end only when the prober is destroyed.
void Test_ShadowStopsWithPendingStats(const std::string& dir) {
    XrdSysLogger logger;
    XrdSysError log(&logger, "test");
    OpenVerifyMetrics metrics;
    OpenVerifyLocateService::Config config;
    config.prefixes = {"/store/user"};
    config.workers = 1;
    config.timeout_seconds = 1;
    {
        OpenVerifyLocateService shadow(log, metrics, nullptr, std::make_unique<HangingProber>(), config);
        shadow.SetSites({Site("B"), Site("D")});
        shadow.Submit("/store/user/u/d/1", false, OpenVerifyRucioLookupResult::Skipped, "stall", "", "");
        shadow.Drain();
    }
    metrics.FlushNow();
    const auto prom = ReadFile(dir + "/metrics.prom");
    Expect(prom.find("locator_site_health{") != std::string::npos && prom.find("no_reply") == std::string::npos,
           "the end of the prober is not a failure of the sites");
}

// A start while Rucio is down uses the sites that an earlier run saved.
void Test_SitesAreSaved(const std::string& dir) {
    XrdSysLogger logger;
    XrdSysError log(&logger, "test");
    const auto reply = [](const std::string& name) {
        return "{\"rse\":\"" + name + "\",\"protocols\":[{\"scheme\":\"root\",\"hostname\":\"" + name +
               "\",\"port\":1094,\"prefix\":\"/\",\"domains\":{\"wan\":{\"read\":1}}}]}";
    };
    OpenVerifyLocateService::Config config;
    config.prefixes = {"/store/user"};
    config.workers = 1;
    config.sites_path = dir + "/sites.json";
    // Starts a service, waits for `asked` requests to Rucio, and returns the sites in the metrics after its end.
    const auto run = [&](size_t asked, const OpenVerifyLocateService::RucioGet& rucio) {
        OpenVerifyMetrics metrics;
        std::atomic<size_t> requests{0};
        {
            OpenVerifyLocateService shadow(
                log, metrics,
                [&](const std::string& path) {
                    auto answer = rucio(path);
                    ++requests;
                    return answer;
                },
                std::make_unique<FakeProber>(), config);
            for (int i = 0; requests < asked && i < 10000; ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        metrics.FlushNow();
        const auto prom = ReadFile(dir + "/metrics.prom");
        std::string sites;
        for (const std::string name : {"A", "B"}) {
            if (prom.find("locator_site_health{protocol=\"root\",rse=\"" + name + "\"") != std::string::npos)
                sites += name;
        }
        return sites;
    };
    const std::string list = "{\"rse\":\"A\",\"rse_type\":\"DISK\"}\n{\"rse\":\"B\",\"rse_type\":\"DISK\"}\n";
    const auto down = [](const std::string&) { return std::optional<std::string>(); };
    Expect(run(1, down).empty(), "no sites without Rucio and without a file");
    Expect(run(3,
               [&](const std::string& path) {
                   return std::optional(path == "/rses/" ? list : reply(path.substr(6)));
               }) == "AB",
           "sites from Rucio");
    Expect(run(1, down) == "AB", "saved sites while Rucio is down");
    Expect(run(3,
               [&](const std::string& path) {
                   return path == "/rses/"    ? std::optional(list)
                          : path == "/rses/A" ? std::optional(reply("A"))
                                              : std::nullopt;
               }) == "AB",
           "the saved entry of a site that Rucio does not return");
    Expect(run(2,
               [&](const std::string& path) {
                   return std::optional(path == "/rses/" ? list.substr(0, list.find('\n')) : reply("A"));
               }) == "A",
           "a site that Rucio no longer lists is removed");
    Expect(run(1, down) == "A", "it is also removed from the file");
    std::ofstream(config.sites_path) << "{\"A\":";
    Expect(run(1, down).empty(), "a broken file is ignored");
    size_t files = 0;
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        files += entry.path().filename().string().starts_with("sites.json");
    }
    Expect(files == 1, "no temporary file is left");
}

void Test_ShadowIsOffByDefault() {
    XrdSysLogger logger;
    XrdSysError log(&logger, "test");
    OpenVerifyMetrics metrics;
    unsetenv("XRD_OPENVERIFY_LOCATE");
    unsetenv("XRD_OPENVERIFY_RUCIO");
    OpenVerifyRucio rucio(log);
    Expect(!OpenVerifyLocateService::FromEnv(log, metrics, rucio, {}), "off by default");
    setenv("XRD_OPENVERIFY_LOCATE", "shadow", 1);
    Expect(!OpenVerifyLocateService::FromEnv(log, metrics, rucio, {}), "off without Rucio");
    setenv("XRD_OPENVERIFY_LOCATE", "serve", 1);
    Expect(!OpenVerifyLocateService::FromEnv(log, metrics, rucio, {}), "off for an unknown mode");
    unsetenv("XRD_OPENVERIFY_LOCATE");
}

// Nothing listens on the port, so both probers must report "no reply", also when they are destroyed. The last URL has
// a wrong scheme.
void Test_ProbersReportUnreachableSites() {
    std::atomic<int> answers[3]{}, other{0};
    const auto count = [&](int i) {
        return [&, i](Answer answer) {
            ++answers[i];
            other += answer != (i == 2 ? Answer::Error : Answer::NoReply);
        };
    };
    {
        auto prober = OpenVerifyMakeStatProber({}, 2);
        prober->Stat("root://127.0.0.1:1//store/f", false, count(0));
        prober->Stat("davs://127.0.0.1:1/store/f", true, count(1));
        prober->Stat("http://127.0.0.1:1/store/f", true, count(2));
    }
    Expect(answers[0] == 1 && answers[1] == 1 && answers[2] == 1 && other == 0, "every stat gets exactly one answer");
}

}  // namespace

int main() {
    char dir[] = "/tmp/openverify-locate-XXXXXX";
    if (!mkdtemp(dir)) return 1;
    const std::string base(dir);
    setenv("XRD_OPENVERIFY_METRICS_PATH", (base + "/metrics.prom").c_str(), 1);
    setenv("XRD_OPENVERIFY_METRICS_INSTANCE", "", 1);
    setenv("XRD_OPENVERIFY_AUDIT", "1", 1);
    setenv("XRD_OPENVERIFY_AUDIT_PATH", (base + "/audit.jsonl").c_str(), 1);
    unsetenv("XRD_OPENVERIFY_LOCATE_REDIRECTORS");

    Test_Pfn();
    Test_SiteNames();
    Test_Paths();
    Test_OneBroadcastPerDirectory();
    Test_AllCopiesAreFound();
    Test_Redirectors();
    Test_TwoRsesWithTheSameFiles();
    Test_TheOtherCopiesCanBeLate();
    Test_WrongHintStillFindsTheFile();
    Test_MissingFiles();
    Test_MissingEntriesExpire();
    Test_RedirectorIsLast();
    Test_SilentRedirector();
    Test_ExcludedSites();
    Test_ADirectoryIsNotAFile();
    Test_ARuleCanGiveAnotherHost();
    Test_ARuleCanLackThePort();
    Test_ARuleCanLackTheDirectory();
    Test_SettledBeforeTheDirectorySearch();
    Test_NoWaitForAnotherSearch();
    Test_EachSearchHasItsOwnFlag();
    Test_OnlyYesAndNoCount();
    Test_SitesWithoutARuleOrExcludedSaidNothing();
    Test_ASearchEndsAtTheDeadline();
    Test_AYesBeforeTheDeadlineWins();
    Test_SilentSitesAreAvoided(false);
    Test_SilentSitesAreAvoided(true);
    Test_AnOutageIsNotAnAbsentFile();
    Test_NoSites();
    Test_ConcurrentRequestsShareTheBroadcast();
    Test_RedirectorFilesDoNotQueueUp();
    Test_Shadow(base);
    Test_ShadowStopsWithAFullQueue();
    Test_ShadowStopsWithPendingStats(base);
    Test_SitesAreSaved(base);
    Test_ShadowIsOffByDefault();
    Test_ProbersReportUnreachableSites();
    std::filesystem::remove_all(base);
    if (g_failures) {
        std::cerr << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "All locate tests passed\n";
    return 0;
}
