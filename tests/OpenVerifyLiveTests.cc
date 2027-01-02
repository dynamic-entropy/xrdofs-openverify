#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <thread>

#include "OpenVerifyCacheKey.hh"
#include "XrdOfsOpenVerify.hh"
#include "XrdSec/XrdSecEntity.hh"
#include "XrdSys/XrdSysLogger.hh"

// open() in live mode: Rucio, then the locator, then cmsd. Rucio is a local HTTP server, the sites are
// a table, and the checks of copies are cached results, so nothing leaves this host.

namespace {

using Answer = OpenVerifyStatAnswer;
using Milliseconds = std::chrono::milliseconds;

int g_failures = 0;

void ExpectOpen(const std::string& got, const std::string& want, const std::string& msg) {
    if (got != want) {
        ++g_failures;
        std::cerr << "FAIL: " << msg << ": " << got << "\n";
    }
}

void Expect(bool cond, const std::string& msg) {
    if (!cond) {
        ++g_failures;
        std::cerr << "FAIL: " << msg << "\n";
    }
}

// Knows files with "in_rucio" in the name, at bad.example only, or for "closed" at a port that refuses connections.
// Fails for "rucio_down".
class FakeRucio {
   public:
    FakeRucio() {
        m_socket = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t size = sizeof(address);
        if (bind(m_socket, reinterpret_cast<sockaddr*>(&address), size) || listen(m_socket, 16) ||
            getsockname(m_socket, reinterpret_cast<sockaddr*>(&address), &size)) {
            std::abort();
        }
        url = "http://127.0.0.1:" + std::to_string(ntohs(address.sin_port));
        m_thread = std::thread([this] { Serve(); });
    }
    ~FakeRucio() {
        shutdown(m_socket, SHUT_RDWR);
        m_thread.join();
        close(m_socket);
    }
    std::string url;

   private:
    void Serve() {
        while (true) {
            const int client = accept(m_socket, nullptr, nullptr);
            if (client < 0) return;
            std::string request;
            char buffer[4096];
            while (true) {
                const auto n = read(client, buffer, sizeof(buffer));
                if (n <= 0) break;
                request.append(buffer, n);
                const auto end = request.find("\r\n\r\n");
                if (end == std::string::npos) continue;
                const auto length = request.find("Content-Length: ");
                const size_t body = length < end ? std::strtoul(request.c_str() + length + 16, nullptr, 10) : 0;
                if (request.size() >= end + 4 + body) break;
            }
            std::string status = "404 Not Found";
            std::string body;
            if (request.find("/auth/") != std::string::npos) {
                status = "200 OK\r\nX-Rucio-Auth-Token: token";
            } else if (request.find("rucio_down") != std::string::npos) {
                status = "500 Error";
            } else if (const auto name = request.find("/store/mc/in_rucio"); name != std::string::npos) {
                const auto lfn = request.substr(name, request.find('"', name) - name);
                status = "200 OK";
                const std::string site = lfn.find("closed") != std::string::npos ? "127.0.0.1:1" : "bad.example:1094";
                body = R"({"name":")" + lfn + R"(","scope":"cms","pfns":{"root://)" + site + "/" + lfn +
                       R"(":{"rse":"T2_BAD","type":"DISK","priority":1}}})" + "\n";
            }
            const std::string reply = "HTTP/1.1 " + status + "\r\nContent-Type: application/x-json-stream\r\n" +
                                      "Content-Length: " + std::to_string(body.size()) +
                                      "\r\nConnection: close\r\n\r\n" + body;
            if (write(client, reply.data(), reply.size()) < 0) std::cerr << "reply failed\n";
            close(client);
        }
    }
    int m_socket;
    std::thread m_thread;
};

struct Sites {
    std::map<std::string, std::set<std::string>> files;  // by host
    std::map<std::string, int> asked;
    std::mutex mutex;
    std::condition_variable changed;
    bool hold{false};  // no site answers for now
    bool down{false};  // no site gives a clear answer

    // Searches can still run after their result was used, so change the files with the lock.
    void Add(const std::string& host, const std::string& lfn) {
        std::lock_guard<std::mutex> lock(mutex);
        files[host].insert(lfn);
    }

    void Release() {
        std::lock_guard<std::mutex> lock(mutex);
        hold = false;
        changed.notify_all();
    }
    int Asked(const std::string& host) {
        std::lock_guard<std::mutex> lock(mutex);
        return asked[host];
    }
};

class TableProber : public OpenVerifyStatProber {
   public:
    explicit TableProber(Sites& sites) : m_sites(sites) {}
    ~TableProber() override {
        m_sites.Release();
        for (auto& thread : m_threads) thread.join();
    }
    void Stat(const std::string& pfn, bool, Done done) override {
        const auto start = pfn.find("://") + 3;
        const auto host = pfn.substr(start, pfn.find('.', start) - start);
        const auto path = pfn.substr(pfn.find("/store"));
        std::unique_lock<std::mutex> lock(m_sites.mutex);
        ++m_sites.asked[host];
        const auto& files = m_sites.files[host];
        const auto it = files.lower_bound(path);
        auto answer = m_sites.down ? Answer::NoReply : Answer::Absent;
        if (it != files.end() && *it == path) answer = Answer::Found;
        if (it != files.end() && it->rfind(path + "/", 0) == 0) answer = Answer::Directory;
        if (!m_sites.hold) {
            lock.unlock();
            return done(answer);
        }
        m_threads.emplace_back([this, answer, done = std::move(done)] {
            std::unique_lock<std::mutex> wait(m_sites.mutex);
            m_sites.changed.wait(wait, [this] { return !m_sites.hold; });
            wait.unlock();
            done(answer);
        });
    }

   private:
    Sites& m_sites;
    std::vector<std::thread> m_threads;
};

// cmsd. Finds every file at cmsd.example.
class CmsdFile final : public XrdSfsFile {
   public:
    explicit CmsdFile(int& opens) : m_opens(opens) {}
    int open(const char* path, XrdSfsFileOpenMode, mode_t, const XrdSecEntity*, const char* opaque) override {
        ++m_opens;
        last_opaque = opaque ? opaque : "";
        if (std::string(path).find("nowhere") != std::string::npos) {
            error.setErrInfo(ENOENT, "no such file");
            return SFS_ERROR;
        }
        error.setErrInfo(1094, "cmsd.example");
        return SFS_REDIRECT;
    }
    static inline std::string last_opaque;
    int close() override { return 0; }
    int fctl(int, const char*, XrdOucErrInfo&) override { return 0; }
    const char* FName() override { return ""; }
    int getMmap(void**, off_t&) override { return 0; }
    int read(XrdSfsFileOffset, XrdSfsXferSize) override { return 0; }
    XrdSfsXferSize read(XrdSfsFileOffset, char*, XrdSfsXferSize) override { return 0; }
    int read(XrdSfsAio*) override { return 0; }
    XrdSfsXferSize write(XrdSfsFileOffset, const char*, XrdSfsXferSize) override { return 0; }
    int write(XrdSfsAio*) override { return 0; }
    int stat(struct stat*) override { return 0; }
    int sync() override { return 0; }
    int sync(XrdSfsAio*) override { return 0; }
    int truncate(XrdSfsFileOffset) override { return 0; }
    int getCXinfo(char*, int&) override { return 0; }

   private:
    int& m_opens;
};

OpenVerifySite Site(const std::string& name, bool redirector = false) {
    OpenVerifySite site;
    site.rse = name;
    OpenVerifySiteProtocol p;
    p.scheme = "root";
    p.host = name + ".example";
    p.port = 1094;
    p.prefix = "/";
    site.root = p;
    p.scheme = "davs";
    p.port = 1095;
    site.davs = p;
    site.root_is_redirector = redirector;
    return site;
}

OpenVerifyLocateService::Config LiveConfig() {
    OpenVerifyLocateService::Config config;
    config.live = true;
    config.prefixes = {"/store"};
    config.workers = 4;
    config.timeout_seconds = 60;
    // Answers end the wait. The time is only for slow test machines.
    config.client_wait = config.limit_root = config.limit_http = std::chrono::seconds(60);
    return config;
}

struct Daemon {
    explicit Daemon(OpenVerifyLocateService::Config config = LiveConfig())
        : log(&logger, "test"), flight(metrics), rucio(log) {
        locate = std::make_unique<OpenVerifyLocateService>(log, metrics, nullptr, std::make_unique<TableProber>(sites),
                                                           config);
        locate->SetSites({Site("bad"), Site("a"), Site("b"), Site("c"), Site("d"), Site("aaa", true)});
    }
    ~Daemon() { sites.Release(); }
    std::unique_ptr<OpenVerifyFile> NewFile() {
        return std::make_unique<OpenVerifyFile>(
            std::make_unique<CmsdFile>(cmsd_opens), log, cache, metrics, flight, health, rucio, false, false, "", "",
            std::vector<std::string>{"/store/test/xrootd"}, redirects, locate.get());
    }
    // Where the client is sent, "wait", or "error <code>".
    std::string Open(const std::string& lfn, bool http = false, const std::string& opaque = "") {
        XrdSecEntity client(http ? "https" : "gsi");
        const auto file = NewFile();
        return Describe(*file, file->open(lfn.c_str(), SFS_O_RDONLY, 0, &client, opaque.c_str()));
    }
    std::string Stat(const std::string& lfn, bool http = false) {
        XrdSecEntity client(http ? "https" : "gsi");
        const auto file = NewFile();
        return Describe(*file, file->Locate(lfn.c_str(), &client, ""));
    }
    static std::string Describe(OpenVerifyFile& file, int rc) {
        int code = 0;
        const std::string text = file.error.getErrText(code);
        if (rc > 0) return "wait";
        if (rc == SFS_ERROR) return "error " + std::to_string(code);
        return code < 0 ? text : text + ":" + std::to_string(code);
    }
    // The result of the check of a copy.
    void Check(const std::string& host, int port, const std::string& lfn, bool ok) {
        const auto key = MakeOpenVerifyCacheKey("/" + lfn, host + ".example", port, port == 1095 ? "https" : "");
        if (ok) {
            cache.PutPositive(key, std::chrono::seconds(60));
        } else {
            cache.PutNegative(key, std::chrono::seconds(60));
        }
    }
    void CheckCmsd(const std::string& lfn) {
        cache.PutPositive(MakeOpenVerifyCacheKey(lfn, "cmsd.example", 1094), std::chrono::seconds(60),
                          "server.b.example", 1094);
    }

    XrdSysLogger logger;
    XrdSysError log;
    OpenVerifyCache cache;
    OpenVerifyMetrics metrics;
    OpenVerifySingleFlight flight;
    OpenVerifyHostReliability health;
    OpenVerifyRucio rucio;
    OpenVerifyStaticRedirect redirects;
    Sites sites;
    std::unique_ptr<OpenVerifyLocateService> locate;
    int cmsd_opens{0};
};

std::string g_prom;

// For something that happens in another thread. Test machines can be slow.
bool Soon(const std::function<bool()>& condition) {
    const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (!condition()) {
        if (std::chrono::steady_clock::now() > limit) return false;
        std::this_thread::sleep_for(Milliseconds(2));
    }
    return true;
}

bool HasMetric(Daemon& d, const std::string& line, const char* end = "\n") {
    d.metrics.FlushNow();
    std::ifstream in(g_prom);
    const std::string body{std::istreambuf_iterator<char>(in), {}};
    return body.find("xrootd_openverify_" + line + end) != std::string::npos;
}

void Test_RucioFirst() {
    Daemon d;
    const std::string lfn = "/store/mc/in_rucio/1.root";
    d.Check("bad", 1094, lfn, true);
    ExpectOpen(d.Open(lfn), "root://bad.example:1094/" + lfn, "a good Rucio copy is used");
    Expect(d.sites.Asked("a") == 0 && d.cmsd_opens == 0, "without the locator and cmsd");
}

void Test_LocatorBeforeCmsd() {
    Daemon d;
    const std::string lfn = "/store/user/u/d/1.root";
    d.sites.Add("b", lfn);
    d.Check("b", 1094, lfn, true);
    ExpectOpen(d.Open(lfn), "root://b.example:1094/" + lfn, "found by the locator");
    Expect(d.cmsd_opens == 0, "cmsd is not asked");
    Expect(d.sites.Asked("aaa") == 0, "nor a redirector");
    Expect(d.Stat(lfn) == "root://b.example:1094/" + lfn && d.cmsd_opens == 0, "also for stat");
    Expect(HasMetric(d, "open_outcome_total{outcome=\"locator_cache\"} 1"), "outcome of the open");
    Expect(HasMetric(d, "checked_total{route=\"locator\",protocol=\"root\",namespace=\"/store/user\"} 1"), "route");
    Expect(HasMetric(d, "locator_lookups_total{protocol=\"root\",cmsd=\"not_asked\",locator=\"found\"} 1"),
           "no answer of cmsd");
    Expect(HasMetric(d, "location_source_total{source=\"locator\",disposition=\"cache\"} 1"), "location source");
    Expect(HasMetric(d, "accepted_total{source=\"locator\",disposition=\"cache\",attempt=\"1\"} 1"), "accept");
    Expect(HasMetric(d, "cmsd_fallback_total{reason=\"empty\",protocol=\"root\",outcome=\"other\"} 0"),
           "not a fallback to cmsd");
}

void Test_CmsdIsLast() {
    Daemon d;
    const std::string lfn = "/store/user/u/d/2.root";
    d.CheckCmsd(lfn);
    ExpectOpen(d.Open(lfn), "cmsd.example:1094", "cmsd finds what the locator does not");
    Expect(d.cmsd_opens == 1 && d.sites.Asked("a") > 0, "once, after the locator");
    Expect(HasMetric(d, "locator_lookups_total{protocol=\"root\",cmsd=\"found\",locator=\"absent\"} 1"),
           "the comparison is recorded");
    Expect(HasMetric(d,
                     "locator_missed_total{protocol=\"root\",reason=\"empty\",namespace=\"/store/user\","
                     "locator=\"absent\"} 1"),
           "also by the reason");
    ExpectOpen(d.Open("/store/user/nowhere/1.root"), "error " + std::to_string(ENOENT), "nobody has the file");
}

// Per site: what it answered, how well it replies, and whether it is avoided.
void Test_SiteMetrics() {
    auto config = LiveConfig();
    config.health.min_attempts = 3;
    config.health.quarantine_threshold = 0.1;
    Daemon d(config);
    const auto metric = [&](const std::string& name, const std::string& site, const std::string& value) {
        return HasMetric(d, "locator_site_" + name + "{protocol=\"root\",rse=\"" + site + "\"" + value,
                         value.empty() ? "" : "\n");
    };
    Expect(metric("health", "a", "} 0") && metric("avoided", "a", "} 0"), "good before the first search");
    Expect(!metric("health", "aaa", "") && HasMetric(d, "locator_site_health{protocol=\"davs\",rse=\"aaa\"} 0"),
           "only for protocols with an endpoint");
    Expect(!HasMetric(d, "locator_site_answers_total{", ""), "no series without answers");

    d.sites.Add("b", "/store/user/u/d/1.root");
    d.Check("b", 1094, "/store/user/u/d/1.root", true);
    d.Open("/store/user/u/d/1.root");
    d.locate->Drain();
    Expect(
        metric("answers_total", "b", ",result=\"found\"} 1") && metric("answers_total", "a", ",result=\"absent\"} 1"),
        "answers by site");

    d.sites.down = true;
    for (int i = 0; i < 2; ++i) d.Open("/store/user/v/d" + std::to_string(i) + "/1.root");
    d.locate->Drain();
    // For the file and its directory. The third missing reply is enough.
    Expect(metric("answers_total", "a", ",result=\"no_reply\"} 3") && metric("avoided", "a", "} 1") &&
               metric("health", "a", "} 0.142625"),
           "avoided");
    Expect(HasMetric(d, "locator_sites{protocol=\"root\"} 0"), "and not in the number of sites");

    d.locate->SetSites({Site("a")});
    Expect(metric("avoided", "a", "} 1") && !metric("avoided", "b", "") && !metric("health", "b", ""),
           "a site that Rucio no longer lists disappears");
}

// The health of the read checks decides about copies from Rucio and cmsd. The locator has its own.
void Test_TheLocatorDoesNotChangeTheReadHealth(bool live) {
    auto config = LiveConfig();
    config.live = live;
    config.health.min_attempts = 1;
    config.health.quarantine_threshold = 0.01;
    Daemon d(config);
    d.sites.down = true;
    for (int i = 0; i < 30; ++i) {
        const auto lfn = "/store/user/u/d" + std::to_string(i) + "/1.root";
        d.CheckCmsd(lfn);
        d.Open(lfn);
    }
    d.locate->Drain();
    Expect(HasMetric(d, "locator_site_avoided{protocol=\"root\",rse=\"a\"} 1"), "the locator avoids the site");
    Expect(d.health.Snapshot().empty() && !d.health.AvoidSite("a.example", 1094), "the read health does not know it");

    // Nor the other way round.
    Daemon e(config);
    for (int i = 0; i < 30; ++i) e.health.RecordVerifyFailure("a.example", 1094);
    e.CheckCmsd("/store/user/u/d/1.root");
    e.Open("/store/user/u/d/1.root");
    e.locate->Drain();
    Expect(e.sites.Asked("a") > 0, "a site with failed reads is still asked");
}

// One request of each search counts as not cached, also if the first client was only told to come back.
void Test_CachedRequests() {
    auto config = LiveConfig();
    config.client_wait = Milliseconds(50);
    Daemon d(config);
    const std::string lfn = "/store/user/u/d/1.root";
    d.sites.Add("a", lfn);
    d.Check("a", 1094, lfn, true);
    const auto requests = [&](const std::string& cached, const std::string& status, const std::string& value) {
        return HasMetric(
            d,
            "locator_requests_total{protocol=\"root\",reason=\"empty\",namespace=\"/store/user\",cached=\"" + cached +
                "\",locator=\"" + status + "\"}" + value,
            value.empty() ? "" : "\n");
    };
    d.sites.hold = true;
    ExpectOpen(d.Open(lfn), "wait", "the search is slow");
    Expect(!HasMetric(d, "locator_requests_total{", ""), "this request is not counted yet");
    d.sites.Release();
    d.locate->Drain();
    ExpectOpen(d.Open(lfn), "root://a.example:1094/" + lfn, "the client comes back");
    Expect(requests("no", "found", " 1") && !requests("yes", "found", ""), "it needed a search");
    d.Open(lfn);
    d.Open(lfn);
    Expect(requests("no", "found", " 1") && requests("yes", "found", " 2"), "the next ones did not");
    Expect(HasMetric(d, "locator_lookups_total{protocol=\"root\",cmsd=\"not_asked\",locator=\"found\"} 3"), "same sum");
}

void Test_MetricsStayWithoutSites() {
    auto config = LiveConfig();
    config.health.min_attempts = 3;
    config.health.quarantine_threshold = 0.1;
    Daemon d(config);
    Expect(HasMetric(d, "locator_sites{protocol=\"root\"} 5"), "exported before the first search");
    d.sites.down = true;
    for (int i = 0; i < 5; ++i) {
        const auto lfn = "/store/user/u/d" + std::to_string(i) + "/1.root";
        d.CheckCmsd(lfn);
        d.Open(lfn);
        d.Open(lfn, true);
    }
    d.locate->Drain();
    Expect(HasMetric(d, "locator_sites{protocol=\"root\"} 0") && HasMetric(d, "locator_sites{protocol=\"davs\"} 0"),
           "zero if no site answers");
    Expect(HasMetric(d, "locator_lookups_total{protocol=\"root\",cmsd=\"found\",locator=\"unknown\"} 5"),
           "and the other metrics stay");
}

void Test_AnotherSiteThanRucio() {
    Daemon d;
    const std::string lfn = "/store/mc/in_rucio/2.root";
    d.sites.Add("bad", lfn);
    d.sites.Add("c", lfn);
    d.Check("bad", 1094, lfn, false);
    d.Check("c", 1094, lfn, true);
    ExpectOpen(d.Open(lfn), "root://c.example:1094/" + lfn, "another site than the failed one of Rucio");
    Expect(d.sites.Asked("bad") == 0 && d.cmsd_opens == 0, "which is not asked again");
}

void Test_FailedCopies() {
    Daemon d;
    const std::string lfn = "/store/user/u/d/3.root";
    for (const char* host : {"a", "b"}) d.sites.Add(host, lfn);
    d.Check("a", 1094, lfn, false);
    d.Check("b", 1094, lfn, true);
    ExpectOpen(d.Open(lfn), "root://b.example:1094/" + lfn, "the next site after a failed check");

    const std::string all = "/store/user/u/d/4.root";
    for (const char* host : {"a", "b", "c", "d"}) {
        d.sites.Add(host, all);
        d.Check(host, 1094, all, false);
    }
    d.CheckCmsd(all);
    ExpectOpen(d.Open(all), "cmsd.example:1094", "cmsd after three failed sites");
    Expect(CmsdFile::last_opaque.find("a.example") != std::string::npos, "cmsd hears about them");
    Expect(HasMetric(d,
                     "locator_missed_total{protocol=\"root\",reason=\"empty\",namespace=\"/store/user\","
                     "locator=\"unknown\"} 1"),
           "a copy that nobody can read is not a found file");
}

void Test_ClientTried() {
    Daemon d;
    const std::string lfn = "/store/user/u/d/5.root";
    for (const char* host : {"a", "b"}) d.sites.Add(host, lfn);
    d.Check("a", 1094, lfn, true);
    d.Check("b", 1094, lfn, true);
    ExpectOpen(d.Open(lfn, false, "tried=a.example&triedrc=ioerr"), "root://b.example:1094/" + lfn,
               "not the site where the client failed");
    ExpectOpen(d.Open(lfn, false, "tried=b.example"), "root://a.example:1094/" + lfn, "other clients can still use it");
}

void Test_NoOtherSource() {
    Daemon d;
    const std::string lfn = "/store/mc/in_rucio/5.root";
    d.sites.Add("a", lfn);
    d.Check("bad", 1094, lfn, true);
    d.Check("a", 1094, lfn, true);
    d.CheckCmsd(lfn);
    const std::string no_replicas = "error " + std::to_string(EADDRNOTAVAIL);
    ExpectOpen(d.Open(lfn, false, "tried=bad.example&triedrc=resel"), no_replicas, "the client has all copies");
    ExpectOpen(d.Open(lfn, false, "tried=x.example,bad.example&triedrc=resel,enoent"), no_replicas,
               "also after another redirector");
    Expect(d.sites.Asked("a") == 0 && d.cmsd_opens == 0, "nobody was asked");
    Expect(HasMetric(d, "open_outcome_total{outcome=\"no_other_source\"} 2"), "it has its own outcome");
    ExpectOpen(d.Open(lfn, false, "tried=x.example&triedrc=resel"), "root://bad.example:1094/" + lfn,
               "a copy that the client does not have yet");
    ExpectOpen(d.Open(lfn, false, "tried=bad.example&triedrc=ioerr"), "root://a.example:1094/" + lfn,
               "a client without a working server still gets a search");
}

void Test_RucioDown() {
    Daemon d;
    const std::string lfn = "/store/data/rucio_down/1.root";
    d.sites.Add("a", lfn);
    d.Check("a", 1094, lfn, true);
    d.Check("a", 1095, lfn, true);
    ExpectOpen(d.Open(lfn), "root://a.example:1094/" + lfn, "the locator answers without Rucio");
    ExpectOpen(d.Open(lfn, true), "https://a.example:1095" + lfn, "also over HTTP");
}

void Test_NotCovered() {
    Daemon d;
    d.CheckCmsd("/tmp/1.root");
    ExpectOpen(d.Open("/store/test/xrootd/T2_XX/1.root"), "cmsd.example:1094", "SAM tests of AAA use cmsd");
    ExpectOpen(d.Open("/tmp/1.root"), "cmsd.example:1094", "/tmp uses cmsd");
    Expect(d.sites.asked.empty(), "without the locator");
}

void Test_Directory() {
    Daemon d;
    d.sites.Add("a", "/store/user/u/d/1.root");
    Expect(d.Stat("/store/user/u/d").rfind("error", 0) == 0, "a directory is left to cmsd");
    Expect(!HasMetric(d, "verify_probes_total{source=\"locator\"", ""), "and not opened at the site");
}

void Test_SlowSearch() {
    auto config = LiveConfig();
    config.client_wait = Milliseconds(50);
    config.limit_root = Milliseconds(2000);
    config.limit_http = Milliseconds(4000);
    Daemon d(config);
    const std::string lfn = "/store/user/u/d/6.root";
    d.sites.Add("a", lfn);
    d.Check("a", 1094, lfn, true);
    d.Check("a", 1095, lfn, true);
    d.CheckCmsd(lfn);
    d.sites.hold = true;
    const auto start = std::chrono::steady_clock::now();
    Expect(d.Open(lfn) == "wait" && d.Stat(lfn) == "wait" && d.Open(lfn, true) == "wait", "clients come back");
    Expect(std::chrono::steady_clock::now() - start < Milliseconds(1900), "and are not held");
    Expect(Soon([&] { return d.sites.Asked("a") == 2; }) && d.cmsd_opens == 0,
           "one search for all of them, per protocol");
    Expect(HasMetric(d, "open_outcome_total{outcome=\"locator_wait\"} 2"), "waits have their own outcome");
    Expect(HasMetric(d, "open_outcome_total{outcome=\"stall\"} 0"), "and are no cmsd stalls");
    std::this_thread::sleep_until(start + Milliseconds(2100));
    ExpectOpen(d.Open(lfn), "cmsd.example:1094", "root goes to cmsd after the limit");
    ExpectOpen(d.Open(lfn, true), "wait", "HTTP still waits");
    std::this_thread::sleep_for(Milliseconds(4000));
    Expect(d.Open(lfn, true) == "error " + std::to_string(ETIMEDOUT) && d.cmsd_opens == 1,
           "HTTP gets an error in the end and never cmsd");
    d.sites.Release();
    d.locate->Drain();
    ExpectOpen(d.Open(lfn), "root://a.example:1094/" + lfn, "the finished search answers the next client");
    Expect(HasMetric(d, "locator_lookups_total{protocol=\"root\",cmsd=\"found\",locator=\"found\"} 1"),
           "the comparison waits for the end of the search");
}

// Otherwise a client that comes back repeats checks that can take 15 seconds each.
void Test_FailedChecksAreRemembered() {
    auto config = LiveConfig();
    config.client_wait = Milliseconds(20);
    Daemon d(config);
    d.sites.hold = true;
    const std::string lfn = "/store/mc/in_rucio/closed.root";
    ExpectOpen(d.Open(lfn), "wait", "the check failed and the search runs");
    const auto key = MakeOpenVerifyCacheKey("/" + lfn, "127.0.0.1", 1);
    const auto later = [](int seconds) { return std::chrono::steady_clock::now() + std::chrono::seconds(seconds); };
    Expect(d.cache.Get(key, later(25)).status == OpenVerifyCache::Status::Negative, "remembered while it comes back");
    ExpectOpen(d.Open(lfn), "wait", "the client comes back");
    Expect(d.cache.Get(key, later(31)).status == OpenVerifyCache::Status::Miss, "but not longer for each return");
    Expect(HasMetric(d,
                     "verify_probes_total{source=\"rucio\",host=\"127.0.0.1\",port=\"1\",protocol=\"root\","
                     "result=\"failure\"} 1"),
           "one check for both");
}

void Test_ABusySiteIsNotAFailedCheck() {
    setenv("XRD_OPENVERIFY_MAX_INFLIGHT_PER_HOST", "1", 1);
    auto config = LiveConfig();
    config.client_wait = Milliseconds(20);
    Daemon d(config);
    unsetenv("XRD_OPENVERIFY_MAX_INFLIGHT_PER_HOST");
    d.sites.hold = true;
    std::atomic<bool> running{false};
    std::atomic<bool> finish{false};
    std::thread other([&] {
        d.flight.Run("another file", "127.0.0.1", 1, [&] {
            running = true;
            Soon([&] { return finish.load(); });
            return XrdCl::XRootDStatus();
        });
    });
    Expect(Soon([&] { return running.load(); }), "the site is busy with another check");
    const std::string lfn = "/store/mc/in_rucio/closed.root";
    ExpectOpen(d.Open(lfn), "wait", "the locator is asked");
    Expect(HasMetric(d, "queue_admissions_total{result=\"host_busy\"} 1"), "because the site was busy");
    Expect(d.cache.Get(MakeOpenVerifyCacheKey("/" + lfn, "127.0.0.1", 1)).status == OpenVerifyCache::Status::Miss,
           "the next client can use the copy");
    finish = true;
    other.join();
}

void Test_HttpNeverUsesCmsd() {
    Daemon d;
    const std::string lfn = "/store/user/u/d/7.root";
    d.sites.Add("a", lfn);
    d.Check("a", 1095, lfn, true);
    ExpectOpen(d.Open(lfn, true), "https://a.example:1095" + lfn, "found over HTTP");
    ExpectOpen(d.Stat(lfn, true), "https://a.example:1095" + lfn, "also for HEAD");
    ExpectOpen(d.Open("/store/user/u/d/8.root", true), "error " + std::to_string(ENOENT), "404 if no site has it");
    const std::string bad = "/store/user/u/d/9.root";
    d.sites.Add("a", bad);
    d.Check("a", 1095, bad, false);
    ExpectOpen(d.Open(bad, true), "error " + std::to_string(EHOSTUNREACH), "502 if the copy cannot be read");
    Expect(d.cmsd_opens == 0, "cmsd is never asked");
}

void Test_FullQueue() {
    auto config = LiveConfig();
    config.workers = 1;
    config.max_queue = 1;
    config.client_wait = Milliseconds(20);
    Daemon d(config);
    d.sites.hold = true;
    d.CheckCmsd("/store/user/u/d3/1.root");
    ExpectOpen(d.Open("/store/user/u/d1/1.root"), "wait", "running");
    Expect(Soon([&] { return d.sites.Asked("a") == 1; }), "the worker is busy");
    ExpectOpen(d.Open("/store/user/u/d2/1.root"), "wait", "queued");
    Expect(HasMetric(d, "locator_queue_length 1") && HasMetric(d, "locator_workers_busy 1") &&
               HasMetric(d, "locator_workers 1") && HasMetric(d, "locator_parked 0"),
           "the metrics of the queue");
    ExpectOpen(d.Open("/store/user/u/d3/1.root"), "cmsd.example:1094", "cmsd at once if the queue is full");
    ExpectOpen(d.Open("/store/user/u/d3/1.root", true), "error " + std::to_string(ETIMEDOUT), "an error for HTTP");
    Expect(HasMetric(d,
                     "locator_requests_total{protocol=\"root\",reason=\"empty\",namespace=\"/store/user\","
                     "cached=\"no\",locator=\"unknown\"} 1"),
           "a dropped lookup is not cached");
    d.sites.Release();
    d.locate->Drain();
    Expect(HasMetric(d, "locator_queue_length 0") && HasMetric(d, "locator_workers_busy 0"), "idle again");
}

void Test_ParkedSearchesFillTheQueue() {
    auto config = LiveConfig();
    config.workers = 2;
    config.max_queue = 2;
    config.client_wait = Milliseconds(100);
    Daemon d(config);
    d.sites.hold = true;
    const std::string dir = "/store/user/u/d/";
    ExpectOpen(d.Open(dir + "1"), "wait", "one runs");
    Expect(Soon([&] { return d.sites.Asked("a") == 1; }), "and has asked the sites");
    // A worker takes each of the others for a moment before it parks it, so more than two can get in.
    std::string last;
    for (int i = 2; i < 30 && last != "cmsd.example:1094"; ++i) {
        d.CheckCmsd(dir + std::to_string(i));
        last = d.Open(dir + std::to_string(i));
    }
    ExpectOpen(last, "cmsd.example:1094", "parked searches count for the limit");
    ExpectOpen(d.Open(dir + "2"), "wait", "a retry still joins its search");
    d.sites.Release();
    d.locate->Drain();
    Expect(Soon([&] { return d.Open(dir + "40", true) == "error " + std::to_string(ENOENT); }), "there is room again");
}

void Test_ComparisonsOfASlowSearchAreLimited() {
    auto config = LiveConfig();
    config.limit_root = Milliseconds(1);
    Daemon d(config);
    const std::string lfn = "/store/user/u/d/1";
    d.CheckCmsd(lfn);
    d.sites.hold = true;
    for (int i = 0; i < 150; ++i) d.Open(lfn);
    Expect(d.cmsd_opens == 150, "all retries go to cmsd");
    d.sites.Release();
    d.locate->Drain();
    Expect(HasMetric(d, "locator_lookups_total{protocol=\"root\",cmsd=\"found\",locator=\"absent\"} 100"),
           "100 of them are compared");
    const std::string labels =
        "locator_requests_total{protocol=\"root\",reason=\"empty\",namespace=\"/store/user\",cached=";
    Expect(HasMetric(d, labels + "\"no\",locator=\"absent\"} 1") &&
               HasMetric(d, labels + "\"yes\",locator=\"absent\"} 99"),
           "one of them started the search");
}

// Files of a new directory wait for the first search there without a worker each.
void Test_OneDirectoryDoesNotBlockTheWorkers() {
    auto config = LiveConfig();
    config.workers = 3;
    config.client_wait = Milliseconds(50);
    Daemon d(config);
    for (const char* name : {"1", "2", "3", "4"}) d.sites.Add("a", std::string("/store/user/u/d/") + name);
    d.sites.Add("b", "/store/user/v/d/1");
    d.Check("b", 1094, "/store/user/v/d/1", true);
    d.sites.hold = true;
    for (int i = 1; i <= 4; ++i) {
        const auto lfn = "/store/user/u/d/" + std::to_string(i);
        d.Check("a", 1094, lfn, true);
        ExpectOpen(d.Open(lfn), "wait", "the site does not answer yet");
    }
    ExpectOpen(d.Open("/store/user/v/d/1"), "wait", "nor for another directory");
    Expect(Soon([&] { return d.sites.Asked("b") == 2; }), "which has a worker");
    Expect(d.sites.Asked("a") == 2, "one search for each directory");
    Expect(Soon([&] { return HasMetric(d, "locator_parked 3") && HasMetric(d, "locator_workers_busy 2"); }) &&
               HasMetric(d, "locator_queue_length 0"),
           "the others are parked, not queued");
    d.sites.Release();
    d.locate->Drain();
    for (int i = 1; i <= 4; ++i) {
        const auto lfn = "/store/user/u/d/" + std::to_string(i);
        ExpectOpen(d.Open(lfn), "root://a.example:1094/" + lfn, "all files are found");
    }
    Expect(d.sites.Asked("b") == 2, "and the other files only need one stat");
}

void Test_ManyClients() {
    auto config = LiveConfig();
    config.client_wait = Milliseconds(500);  // the clients come back
    Daemon d(config);
    for (int i = 0; i < 40; ++i) {
        const auto lfn = "/store/user/u/d" + std::to_string(i % 5) + "/" + std::to_string(i % 20);
        d.sites.Add(i % 2 ? "a" : "b", lfn);
        for (const char* host : {"a", "b"}) d.Check(host, 1094, lfn, true);
    }
    std::atomic<int> found{0};
    std::vector<std::thread> clients;
    for (int t = 0; t < 8; ++t) {
        clients.emplace_back([&] {
            for (int i = 0; i < 40; ++i) {
                const auto lfn = "/store/user/u/d" + std::to_string(i % 5) + "/" + std::to_string(i % 20);
                XrdSecEntity client("gsi");
                int opens = 0;
                OpenVerifyFile file(std::make_unique<CmsdFile>(opens), d.log, d.cache, d.metrics, d.flight, d.health,
                                    d.rucio, false, false, "", "", {}, d.redirects, d.locate.get());
                int rc = 0;
                while ((rc = file.open(lfn.c_str(), SFS_O_RDONLY, 0, &client, "")) > 0) {
                }
                found += rc == SFS_REDIRECT && opens == 0;
            }
        });
    }
    for (auto& client : clients) client.join();
    Expect(found == 320, "every client gets every file");
}

}  // namespace

int main() {
    char dir[] = "/tmp/openverify-live-XXXXXX";
    if (!mkdtemp(dir)) return 1;
    const std::string base(dir);
    g_prom = base + "/metrics.prom";
    std::ofstream(base + "/proxy") << "\n";
    FakeRucio rucio;
    setenv("X509_USER_PROXY", (base + "/proxy").c_str(), 1);
    setenv("XRD_OPENVERIFY_RUCIO", "1", 1);
    // For the one check that is really made.
    setenv("XRD_CONNECTIONRETRY", "1", 1);
    setenv("XRD_CONNECTIONWINDOW", "1", 1);
    setenv("XRD_TIMEOUTRESOLUTION", "1", 1);
    setenv("XRD_OPENVERIFY_VERIFY_TIMEOUT", "2", 1);
    setenv("XRD_OPENVERIFY_RUCIO_ACCOUNT", "test", 1);
    setenv("XRD_OPENVERIFY_RUCIO_URL", rucio.url.c_str(), 1);
    setenv("XRD_OPENVERIFY_RUCIO_AUTH_URL", rucio.url.c_str(), 1);
    unsetenv("XRD_OPENVERIFY_RUCIO_IGNORE_PREFIX");
    unsetenv("XRD_OPENVERIFY_AUDIT");
    setenv("XRD_OPENVERIFY_METRICS_PATH", g_prom.c_str(), 1);
    setenv("XRD_OPENVERIFY_METRICS_INSTANCE", "", 1);

    Test_RucioFirst();
    Test_LocatorBeforeCmsd();
    Test_CmsdIsLast();
    Test_SiteMetrics();
    Test_TheLocatorDoesNotChangeTheReadHealth(true);
    Test_TheLocatorDoesNotChangeTheReadHealth(false);
    Test_CachedRequests();
    Test_MetricsStayWithoutSites();
    Test_AnotherSiteThanRucio();
    Test_FailedCopies();
    Test_ClientTried();
    Test_NoOtherSource();
    Test_RucioDown();
    Test_NotCovered();
    Test_Directory();
    Test_SlowSearch();
    Test_FailedChecksAreRemembered();
    Test_ABusySiteIsNotAFailedCheck();
    Test_HttpNeverUsesCmsd();
    Test_FullQueue();
    Test_ParkedSearchesFillTheQueue();
    Test_ComparisonsOfASlowSearchAreLimited();
    Test_OneDirectoryDoesNotBlockTheWorkers();
    Test_ManyClients();
    std::filesystem::remove_all(base);
    if (g_failures) {
        std::cerr << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "All live tests passed\n";
    return 0;
}
