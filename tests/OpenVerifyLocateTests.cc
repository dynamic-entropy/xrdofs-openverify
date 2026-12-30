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
        if (silent.count(site)) return done(Answer::Unknown);
        if (!refused.empty() && path.rfind(refused, 0) == 0 && site == "D") return done(Answer::Refused);
        // Lookups can run at the same time, so do not add the site to the map.
        static const std::set<std::string> nothing;
        const auto known = content.find(site);
        const auto& files = known == content.end() ? nothing : known->second;
        const auto it = files.lower_bound(path);
        if (it != files.end() && it->rfind(path + "/", 0) == 0) return done(Answer::Directory);
        const bool found = it != files.end() && *it == path;
        done(found ? Answer::Found : mute.count(site) ? Answer::Unknown : Answer::Absent);
    }

    std::map<std::string, std::set<std::string>> content;
    std::set<std::string> silent;
    std::string refused;         // D refuses this path and everything below
    std::set<std::string> mute;  // like a redirector: no answer for a missing path
    std::chrono::milliseconds delay{0};
    std::atomic<bool> hold{false};  // no answers for now
    std::atomic<int> stats{0};
    std::atomic<int> davs_stats{0};
    std::mutex mutex;
    std::map<std::string, std::vector<std::string>> asked;
};

// Site A answers when the redirector R is asked. All other answers come when the prober is destroyed.
class LateProber : public OpenVerifyStatProber {
   public:
    ~LateProber() override {
        for (auto& [pfn, done] : m_held) done(Answer::Unknown);
    }
    void Stat(const std::string& pfn, bool, Done done) override {
        std::unique_lock<std::mutex> lock(m_mutex);
        const auto late = m_held.find("root://A:1094//store/user/u/d/1");
        if (pfn.rfind("root://R:", 0) == 0 && late != m_held.end()) {
            auto answer = std::move(late->second);
            m_held.erase(late);
            m_held.emplace(pfn, std::move(done));
            lock.unlock();
            return answer(late_answer);
        }
        m_held.emplace(pfn, std::move(done));
    }
    Answer late_answer{Answer::Found};

   private:
    std::mutex m_mutex;
    std::multimap<std::string, Done> m_held;
};

// D can hang. Then its answers come when the prober is destroyed.
class HangingProber : public FakeProber {
   public:
    ~HangingProber() override {
        for (auto& done : m_held) done(Answer::Unknown);
    }
    void Stat(const std::string& pfn, bool davs, Done done) override {
        if (!hang || pfn.find("://D:") == std::string::npos) return FakeProber::Stat(pfn, davs, std::move(done));
        ++held;
        m_held.push_back(std::move(done));
    }
    std::atomic<bool> hang{false};
    std::atomic<int> held{0};

   private:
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
               OpenVerifyHttpStatAnswer(302) == Answer::Unknown && OpenVerifyHttpStatAnswer(500) == Answer::Unknown,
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

void Test_SilentSites() {
    OpenVerifyLocatorConfig config;
    config.max_unknown = 2;
    config.missing_ttl = config.missing_directory_ttl = std::chrono::seconds(0);
    Fixture f(config);
    f.prober.silent = {"D"};
    f.Count("/store/user/u/d/1");
    Expect(f.last.status == Status::Unknown, "no answer is not a no");
    Expect(f.locator.ActiveSites(false) == 3 && f.locator.ActiveSites(true) == 4, "D is left out for root only");
    Expect(f.Count("/store/user/u/d/2") == 6 && f.last.status == Status::Absent, "D is not asked again");
    size_t left_out = 0;
    for (const auto& site : f.locator.SiteStates()) left_out += site.left_out && site.rse == "D" && !site.davs;
    Expect(f.locator.SiteStates().size() == 8 && left_out == 1, "the state of each site and protocol");

    config.retry_site = std::chrono::seconds(0);
    Fixture g(config);
    g.prober.silent = {"D"};
    g.Count("/store/user/u/d/1");
    g.prober.silent.clear();
    g.prober.content["D"] = {"/store/user/u/d/2"};
    g.Count("/store/user/u/d/2");
    Expect(g.last.rse == "D" && g.locator.ActiveSites(false) == 4, "a site that answers again is used again");
}

// As at Wisconsin on 2026-12-30: a site hangs for some time and then works again.
void Test_ASiteThatHungIsFoundAgain(bool davs) {
    OpenVerifyLocatorConfig config;
    config.timeout = std::chrono::seconds(60);
    config.retry_site = config.missing_ttl = std::chrono::seconds(0);
    auto prober = std::make_unique<HangingProber>();
    prober->content["D"] = {"/store/user/u/d/1", "/store/user/u/d/2"};
    OpenVerifyLocator locator(*prober, config);
    locator.SetSites({Site("A"), Site("B"), Site("C"), Site("D")});
    prober->silent = {"D"};  // the stats time out
    for (int i = 0; i < 3; ++i) locator.Locate("/store/user/u/x" + std::to_string(i) + "/1", davs);
    Expect(locator.ActiveSites(davs) == 3, "a site that hangs is left out");

    prober->silent.clear();
    prober->hang = true;
    const auto start = OpenVerifyLocator::Clock::now();
    const auto missed = locator.Locate("/store/user/u/d/1", davs);
    Expect(OpenVerifyLocator::Clock::now() - start < std::chrono::seconds(30), "a search does not wait for its test");
    Expect(prober->held == 2, "a stat tests it for the file and for the directory");
    Expect(missed.status == Status::Absent && missed.skipped == std::vector<std::string>{"D"},
           "the result names the site that did not answer");

    prober->hang = false;
    const auto found = locator.Locate("/store/user/u/d/2", davs);
    Expect(found.status == Status::Found && found.rse == "D", "its files are found when it works again");
    Expect(locator.ActiveSites(davs) == 4, "and it is used as before");
    Expect(locator.Locate("/store/user/u/d/1", davs).rse == "D", "also the file that was missed");
    prober.reset();  // the late answers come now, and the locator still exists
}

void Test_AnswersOfATestedSite() {
    OpenVerifyLocatorConfig config;
    config.max_unknown = 1;
    config.retry_site = std::chrono::seconds(0);
    Fixture f(config);
    f.prober.silent = {"D"};
    f.Count("/store/user/u/d1/1");
    f.prober.silent.clear();
    f.Count("/store/user/u/d2/1");
    Expect(f.last.status == Status::Absent && f.last.skipped.empty(), "a site that answers again is not named");
    Expect(f.locator.ActiveSites(false) == 4 && f.Count("/store/user/u/d2/2") == 0, "nor asked in vain");

    Fixture g(config);
    g.prober.silent = {"D"};
    g.Count("/store/user/u/d1/1");
    g.prober.silent.clear();
    g.prober.refused = "/store/user/u";
    g.Count("/store/user/u/d2/1");
    Expect(g.last.status == Status::Unknown && g.last.skipped.empty(), "a refusal is still not a no");
}

// Only D has a rule for the file, and it does not answer.
void Test_AnUnansweredTestSaysNothing() {
    OpenVerifyLocatorConfig config;
    config.max_unknown = 1;
    config.retry_site = std::chrono::seconds(0);
    Fixture f(config);
    auto a = Site("A");
    auto b = Site("B");
    for (auto* site : {&a, &b}) {
        site->root->tfc_proto = "p";
        site->root->tfc = {{"p", "", "/store/data/$1", std::regex("/store/data/(.*)")}};
    }
    f.locator.SetSites({a, b, Site("D")});
    f.prober.silent = {"D"};
    f.Count("/store/user/u/d1/1");
    Expect(f.locator.ActiveSites(false) == 2, "D is left out");
    f.Count("/store/user/u/d2/1");
    Expect(f.last.status == Status::Unknown && !f.locator.Cached({"/store/user/u/d2/1", false, {}, true, {}}),
           "nobody answered: unknown, and not remembered");
}

void Test_ARefusalIsASignOfLife() {
    OpenVerifyLocatorConfig config;
    config.max_unknown = 3;
    config.missing_ttl = config.missing_directory_ttl = std::chrono::seconds(0);
    Fixture f(config);
    f.prober.refused = "/store/user/u";
    f.prober.content["D"] = {"/store/data/d/1"};
    for (int i = 0; i < 5; ++i) f.Count("/store/user/u/d/" + std::to_string(i));
    Expect(f.last.status == Status::Unknown, "a refusal is not a no");
    Expect(f.locator.ActiveSites(false) == 4, "a site that refuses is not left out");
    f.Count("/store/data/d/1");
    Expect(f.last.rse == "D", "and is asked for other paths");

    // Two timeouts before each refusal: the file and its directory.
    for (int i = 0; i < 3; ++i) {
        f.prober.silent = {"D"};
        f.locator.Locate({"/store/data/x/" + std::to_string(i), false, {"A", "B", "C"}, true, {}});
        f.prober.silent.clear();
        f.Count("/store/user/u/d/" + std::to_string(i));
    }
    Expect(f.locator.ActiveSites(false) == 4, "a refusal ends a series of timeouts");
}

void Test_AnOutageIsNotAnAbsentFile() {
    OpenVerifyLocatorConfig config;
    config.max_unknown = 1;
    config.missing_ttl = config.missing_directory_ttl = std::chrono::seconds(0);
    Fixture f(config);
    f.prober.content["D"] = {"/store/user/u/d/1"};
    f.prober.silent = {"B", "C", "D"};
    for (int i = 0; i < 3; ++i) {
        f.Count("/store/user/u/d/1");
        Expect(f.last.status == Status::Unknown, "unknown while most sites do not answer");
    }
    Expect(f.locator.ActiveSites(false) == 1, "the metric still shows the outage");
    f.prober.silent.clear();
    f.Count("/store/user/u/d/1");
    Expect(f.last.rse == "D", "found at once after the outage");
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
    Expect(f.last.status == Status::Unknown, "unknown if only the redirector has the directory");
    f.Count("/store/user/w/d/9");
    Expect(f.last.status == Status::Unknown && f.last.via == Via::Directory, "also for the next file there");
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

void Test_ASkippedSiteStaysACandidate() {
    OpenVerifyLocatorConfig config;
    config.max_unknown = 1;
    config.retry_site = std::chrono::milliseconds(300);
    Fixture f(config);
    f.prober.silent = {"D"};
    f.Count("/store/user/u/d1/1");
    f.Count("/store/user/u/d2/1");
    Expect(f.last.status == Status::Absent && f.last.skipped == std::vector<std::string>{"D"},
           "the result names the site that was left out");
    f.prober.silent.clear();
    f.prober.content["D"] = {"/store/user/u/d2/2"};
    std::this_thread::sleep_for(std::chrono::milliseconds(350));
    f.Count("/store/user/u/d2/2");
    Expect(f.last.rse == "D", "it is asked for the directory when it works again");
}

void Test_ALateSiteIsNotARedirector() {
    auto prober = std::make_unique<LateProber>();
    OpenVerifyLocatorConfig config;
    config.timeout = std::chrono::milliseconds(50);
    OpenVerifyLocator locator(*prober, config);
    locator.SetSites({Site("A"), Site("R", true)});
    const auto result = locator.Locate("/store/user/u/d/1", false);
    Expect(result.rse == "A" && result.via == Via::Broadcast && !result.redirector,
           "a site that answers while the redirector is asked");
    prober.reset();  // the redirector answers now, and the locator still exists
}

void Test_ALateNoCounts() {
    auto prober = std::make_unique<LateProber>();
    prober->late_answer = Answer::Absent;
    OpenVerifyLocatorConfig config;
    config.timeout = std::chrono::milliseconds(50);
    OpenVerifyLocator locator(*prober, config);
    locator.SetSites({Site("A"), Site("R", true)});
    Expect(locator.Locate("/store/user/u/d/1", false).status == Status::Absent,
           "a site that says no while the redirector is asked");
    prober.reset();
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
    config.timeout_seconds = 0;
    {
        OpenVerifyLocateService shadow(log, metrics, nullptr, std::make_unique<LateProber>(), config);
        shadow.SetSites({Site("B"), Site("C")});
        shadow.Submit("/store/user/u/d/1", false, OpenVerifyRucioLookupResult::Skipped, "stall", "", "");
        shadow.Drain();
    }
    metrics.FlushNow();
    const auto prom = ReadFile(dir + "/metrics.prom");
    Expect(prom.find("locator_site_left_out{") != std::string::npos && prom.find("no_answer") == std::string::npos,
           "the end of the prober is not a failure of the sites");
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

// Nothing listens on the port, so both probers must report "unknown", also when they are destroyed.
void Test_ProbersReportUnreachableSites() {
    std::atomic<int> answers[3]{}, other{0};
    const auto count = [&](int i) {
        return [&, i](Answer answer) {
            ++answers[i];
            other += answer != Answer::Unknown;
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

    Test_Pfn();
    Test_SiteNames();
    Test_Paths();
    Test_OneBroadcastPerDirectory();
    Test_WrongHintStillFindsTheFile();
    Test_MissingFiles();
    Test_MissingEntriesExpire();
    Test_SilentSites();
    Test_ASiteThatHungIsFoundAgain(false);
    Test_ASiteThatHungIsFoundAgain(true);
    Test_AnswersOfATestedSite();
    Test_AnUnansweredTestSaysNothing();
    Test_ARefusalIsASignOfLife();
    Test_AnOutageIsNotAnAbsentFile();
    Test_RedirectorIsLast();
    Test_SilentRedirector();
    Test_ExcludedSites();
    Test_ADirectoryIsNotAFile();
    Test_ARuleCanGiveAnotherHost();
    Test_ARuleCanLackThePort();
    Test_ARuleCanLackTheDirectory();
    Test_SettledBeforeTheDirectorySearch();
    Test_NoWaitForAnotherSearch();
    Test_ASkippedSiteStaysACandidate();
    Test_ALateSiteIsNotARedirector();
    Test_ALateNoCounts();
    Test_EachSearchHasItsOwnFlag();
    Test_NoSites();
    Test_ConcurrentRequestsShareTheBroadcast();
    Test_RedirectorFilesDoNotQueueUp();
    Test_Shadow(base);
    Test_ShadowStopsWithAFullQueue();
    Test_ShadowStopsWithPendingStats(base);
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
