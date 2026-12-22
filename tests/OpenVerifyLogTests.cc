#include <cerrno>
#include <cstdlib>
#include <memory>

#include "XrdOfsOpenVerify.hh"
#include "XrdSys/XrdSysLogger.hh"

// Exercise the real open path without a network connection or a running cmsd.
class LocateFile final : public XrdSfsFile {
   public:
    int open(const char* path, XrdSfsFileOpenMode, mode_t, const XrdSecEntity*, const char*) override {
        if (std::string(path) == "/stall") return 5;
        error.setErrInfo(std::string(path) == "/missing" ? -ENOENT : -EIO, "locate failed");
        return SFS_ERROR;
    }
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

int main() {
    unsetenv("XRD_OPENVERIFY_RUCIO");
    unsetenv("XRD_OPENVERIFY_METRICS_PATH");
    XrdSysLogger logger;
    XrdSysError log(&logger, "ofs_plugin");
    OpenVerifyCache cache;
    OpenVerifyMetrics metrics;
    OpenVerifySingleFlight flight(metrics);
    OpenVerifyHostReliability sites;
    OpenVerifyRucio rucio(log);
    OpenVerifyFile file(std::make_unique<LocateFile>(), log, cache, metrics, flight, sites, rucio, false, false, "", "", {});
    if (file.open("/stall", SFS_O_RDONLY, 0, nullptr) != 5 ||
        file.open("/missing", SFS_O_RDONLY, 0, nullptr) != SFS_ERROR ||
        file.open("/broken", SFS_O_RDONLY, 0, nullptr) != SFS_ERROR) {
        return 1;
    }
    return 0;
}
