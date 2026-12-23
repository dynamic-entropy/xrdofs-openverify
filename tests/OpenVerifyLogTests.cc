#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>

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
        if (std::string(path) == "/stall") return 5;
        error.setErrInfo(std::string(path) == "/missing" ? -ENOENT : -EIO, "locate failed");
        return SFS_ERROR;
    }
    int attempt{0};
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

int main(int argc, char**) {
    unsetenv("XRD_OPENVERIFY_RUCIO");
    unsetenv("XRD_OPENVERIFY_METRICS_PATH");
    // A real open with no account must fall back locally, without an auth request.
    const bool audit = argc > 1;
    char dir[] = "/tmp/openverify-open-XXXXXX";
    if (audit && !mkdtemp(dir)) return 1;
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
    XrdSysLogger logger;
    XrdSysError log(&logger, "ofs_plugin");
    OpenVerifyCache cache;
    OpenVerifyMetrics metrics;
    OpenVerifySingleFlight flight(metrics);
    OpenVerifyHostReliability sites;
    OpenVerifyRucio rucio(log);
    OpenVerifyFile file(std::make_unique<LocateFile>(), log, cache, metrics, flight, sites, rucio, false, false, "", "",
                        {});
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
        std::ifstream input(path);
        std::string line, extra;
        const bool ok = rc == SFS_REDIRECT && std::getline(input, line) && !std::getline(input, extra) &&
                        line.find(R"("lfn":"/store/data/test.root")") != std::string::npos &&
                        line.find(R"("reason":"auth_error")") != std::string::npos &&
                        line.find(R"("cmsd_host":"regional.example:1094")") != std::string::npos &&
                        line.find(R"("disposition":"cache")") != std::string::npos &&
                        line.find(R"("cmsd_attempts":2)") != std::string::npos &&
                        line.find("SECRET") == std::string::npos;
        std::filesystem::remove_all(dir);
        return ok ? 0 : 1;
    }
    if (file.open("/stall", SFS_O_RDONLY, 0, nullptr) != 5 ||
        file.open("/missing", SFS_O_RDONLY, 0, nullptr) != SFS_ERROR ||
        file.open("/broken", SFS_O_RDONLY, 0, nullptr) != SFS_ERROR) {
        return 1;
    }
    return 0;
}
