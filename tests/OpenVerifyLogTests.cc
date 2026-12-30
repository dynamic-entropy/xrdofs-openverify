#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <nlohmann/json.hpp>

#include "OpenVerifyCacheKey.hh"
#include "XrdOfsOpenVerify.hh"
#include "XrdSec/XrdSecEntity.hh"
#include "XrdSys/XrdSysLogger.hh"

// Exercise the real open path without a network connection or a running cmsd.
class LocateFile final : public XrdSfsFile {
   public:
    int open(const char* path, XrdSfsFileOpenMode, mode_t, const XrdSecEntity*, const char*) override {
        if (std::string(path) == "/store/data/test.root") {
            error.setErrInfo(1094, ++attempt == 1 ? "negative.example" : "regional.example");
            return SFS_REDIRECT;
        }
        if (std::string(path) == "/store/data/exhausted.root") {
            const char* hosts[] = {"first.example", "second.example", "last.example"};
            if (exhausted_attempt >= 3) return SFS_ERROR;
            error.setErrInfo(1094, hosts[exhausted_attempt++]);
            return SFS_REDIRECT;
        }
        if (std::string(path) == "/stall") return 5;
        error.setErrInfo(std::string(path) == "/missing" ? -ENOENT : -EIO, "locate failed");
        return SFS_ERROR;
    }
    int attempt{0};
    int exhausted_attempt{0};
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
};

// Finds every file and counts the stats.
struct CountingProber : OpenVerifyStatProber {
    explicit CountingProber(int& stats) : m_stats(stats) {}
    void Stat(const std::string&, bool davs, Done done) override {
        m_stats += davs;
        done(OpenVerifyStatAnswer::Found);
    }
    int& m_stats;
};

int main(int argc, char** argv) {
    unsetenv("XRD_OPENVERIFY_RUCIO");
    unsetenv("XRD_OPENVERIFY_METRICS_PATH");
    // A real open with no account must fall back locally, without an auth request.
    const std::string mode = argc > 1 ? argv[1] : "";
    const bool audit = mode == "audit";
    const bool transit = mode == "transit";
    const bool http = mode == "http";
    char dir[] = "/tmp/openverify-open-XXXXXX";
    if (audit && !mkdtemp(dir)) return 1;
    const auto prom = "/tmp/openverify-transit-" + std::to_string(getpid()) + ".prom";
    if (transit) {
        setenv("XRD_OPENVERIFY_METRICS_PATH", prom.c_str(), 1);
        setenv("XRD_OPENVERIFY_METRICS_INSTANCE", "test", 1);
    }
    const auto path = std::string(dir) + "/recovery.jsonl";
    if (audit) {
        setenv("XRD_OPENVERIFY_RUCIO", "1", 1);
        unsetenv("XRD_OPENVERIFY_RUCIO_ACCOUNT");
        unsetenv("XRD_OPENVERIFY_RUCIO_IGNORE_PREFIX");
        setenv("XRD_OPENVERIFY_AUDIT", "1", 1);
        setenv("XRD_OPENVERIFY_AUDIT_TRACE_PERCENT", "100", 1);
        setenv("XRD_OPENVERIFY_AUDIT_PATH", path.c_str(), 1);
        setenv("XRD_OPENVERIFY_METRICS_PATH", "", 1);
    }
    if (http) {
        setenv("XRD_OPENVERIFY_RUCIO", "1", 1);
        unsetenv("XRD_OPENVERIFY_RUCIO_ACCOUNT");
        setenv("XRD_OPENVERIFY_RUCIO_IGNORE_PREFIX", "/store/user", 1);
        setenv("XRD_OPENVERIFY_METRICS_PATH", "", 1);
    }
    XrdSysLogger logger;
    XrdSysError log(&logger, "ofs_plugin");
    OpenVerifyCache cache;
    OpenVerifyMetrics metrics;
    OpenVerifySingleFlight flight(metrics);
    OpenVerifyHostReliability sites;
    OpenVerifyRucio rucio(log);
    OpenVerifyStaticRedirect redirects;
    int stats = 0;
    OpenVerifyLocateService::Config shadow_config;
    shadow_config.prefixes = {"/store/user"};
    shadow_config.workers = 1;
    OpenVerifyLocateService shadow(log, metrics, nullptr, std::make_unique<CountingProber>(stats), shadow_config);
    OpenVerifySite site;
    site.rse = "T2_XX_Site";
    site.davs.emplace();
    site.davs->scheme = "davs";
    site.davs->host = "site.example";
    site.davs->port = 2880;
    shadow.SetSites({site});
    OpenVerifyFile file(std::make_unique<LocateFile>(), log, cache, metrics, flight, sites, rucio, false, false, "", "",
                        {}, redirects, http ? &shadow : nullptr);
    if (http) {
        // cmsd would redirect test.root and answer EIO for the others. HTTP must not reach it.
        XrdSecEntity client("https");
        auto fails = [&](const char* path, XrdSfsFileOpenMode mode, int code) {
            return file.open(path, mode, 0, &client, "") == SFS_ERROR && file.error.getErrInfo() == code;
        };
        const bool ok = fails("/store/data/test.root", SFS_O_RDONLY, ETIMEDOUT) &&  // no Rucio account
                        fails("/store/user/a.root", SFS_O_RDONLY, ENOENT) && fails("/", SFS_O_RDONLY, ENOENT) &&
                        fails("/store/data/new.root", SFS_O_CREAT, EROFS) &&
                        file.Locate("/store/user/a.root", &client, "") == SFS_ERROR;
        // Only the open of the unregistered user file causes a background lookup.
        shadow.Drain();
        if (stats != 1) return 1;
        XrdSecEntity root("gsi");
        return ok && file.open("/stall", SFS_O_RDONLY, 0, &root, "") == 5 ? 0 : 1;
    }
    if (transit) {
        char config[] = "/tmp/openverify-config-XXXXXX";
        const int fd = mkstemp(config);
        if (fd < 0) return 1;
        close(fd);
        std::ofstream(config) << "xrootd.redirect transit.example:1094 ? /missing\n";
        setenv("XRDINSTANCE", "xrootd test@localhost", 1);  // the config parser needs it
        redirects.Load(config, log);
        std::filesystem::remove(config);
        setenv("XRDCMSCLUSTERID", "global", 1);
        // The error is returned unchanged. XRootD sends the redirect.
        for (const char* opaque : {"", "tried=old.example", "tried=old.example,+global"})
            if (file.open("/missing", SFS_O_RDONLY, 0, nullptr, opaque) != SFS_ERROR) return 1;
        if (file.open("/broken", SFS_O_RDONLY, 0, nullptr) != SFS_ERROR) return 1;
        metrics.FlushNow();
        std::ifstream input(prom);
        const std::string body{std::istreambuf_iterator<char>(input), {}};
        std::filesystem::remove(prom);
        return body.find("static_fallback_total{fallback=\"transit\",xrootd_instance=\"test\"} 2\n") !=
                           std::string::npos &&
                       body.find("open_outcome_total{outcome=\"transit\",xrootd_instance=\"test\"} 2\n") !=
                           std::string::npos &&
                       body.find("open_outcome_total{outcome=\"cmsd_error\",xrootd_instance=\"test\"} 2\n") !=
                           std::string::npos
                   ? 0
                   : 1;
    }
    if (audit) {
        const std::string lfn = "/store/data/test.root";
        cache.PutNegative(MakeOpenVerifyCacheKey(lfn, "negative.example", 1094), std::chrono::seconds(60));
        cache.PutPositive(MakeOpenVerifyCacheKey(lfn, "regional.example", 1094), std::chrono::seconds(60));
        XrdSecEntity client("gsi");
        char host[] = "worker.example";
        client.host = host;
        client.tident = "job.11:22@worker.example";
        const int rc = file.open("/eos/cms/store/data/test.root", SFS_O_RDONLY, 0, &client,
                                 "authz=SECRET&tried=old.example,SECRET&triedrc=ioerr");
        const std::string exhausted = "/store/data/exhausted.root";
        for (auto hostName : {"first.example", "second.example", "last.example"})
            cache.PutNegative(MakeOpenVerifyCacheKey(exhausted, hostName, 1094), std::chrono::seconds(60));
        if (file.open(exhausted.c_str(), SFS_O_RDONLY, 0, &client) != SFS_REDIRECT) return 1;
        int port = 0;
        const char* last = file.error.getErrText(port);
        if (!last || std::string(last) != "last.example" || port != 1094) return 1;

        std::ifstream trace(path + ".trace.jsonl");
        std::string record;
        if (!std::getline(trace, record) || record.find("SECRET") != std::string::npos ||
            record.find(R"("session":"job.11:22@worker.example")") == std::string::npos ||
            record.find(R"("client_host":"worker.example")") == std::string::npos ||
            record.find(R"("incoming_triedrc":"ioerr")") == std::string::npos ||
            record.find(R"("incoming_tried":true)") == std::string::npos ||
            record.find(R"("ov_rucio_added":[])") == std::string::npos ||
            record.find(R"("ov_cmsd_added":["negative.example:1094"])") == std::string::npos)
            return 1;
        const auto recoveryTrace = nlohmann::json::parse(record);
        if (!std::getline(trace, record)) return 1;
        const auto exhaustedTrace = nlohmann::json::parse(record);
        if (exhaustedTrace.at("outcome") != "retry_exhausted" || exhaustedTrace.at("gateway") != "last.example:1094" ||
            exhaustedTrace.at("lfn") != exhausted || std::getline(trace, record))
            return 1;
        std::ifstream input(path);
        std::string line, extra;
        const bool ok = rc == SFS_REDIRECT && std::getline(input, line) && !std::getline(input, extra) &&
                        line.find(R"("lfn":"/store/data/test.root")") != std::string::npos &&
                        line.find(R"("reason":"auth_error")") != std::string::npos &&
                        line.find(R"("cmsd_host":"regional.example:1094")") != std::string::npos &&
                        line.find(R"("disposition":"cache")") != std::string::npos &&
                        line.find(R"("cmsd_attempts":2)") != std::string::npos &&
                        line.find("SECRET") == std::string::npos;
        if (!ok) return 1;
        const auto recovery = nlohmann::json::parse(line);
        if (recoveryTrace.at("elapsed_us") != recovery.at("elapsed_us") ||
            recoveryTrace.at("timestamp_us").get<int64_t>() / 1000 != recovery.at("timestamp_ms"))
            return 1;
        std::filesystem::remove_all(dir);
        return 0;
    }
    if (file.open("/stall", SFS_O_RDONLY, 0, nullptr) != 5 ||
        file.open("/missing", SFS_O_RDONLY, 0, nullptr) != SFS_ERROR ||
        file.open("/broken", SFS_O_RDONLY, 0, nullptr) != SFS_ERROR) {
        return 1;
    }
    return 0;
}
