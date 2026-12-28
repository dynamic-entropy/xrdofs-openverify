#include <unistd.h>

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>

#include "OpenVerifyStaticRedirect.hh"
#include "XrdSys/XrdSysError.hh"
#include "XrdSys/XrdSysLogger.hh"

namespace {

int g_failures = 0;

void Expect(bool cond, const std::string& msg) {
    if (!cond) {
        ++g_failures;
        std::cerr << "FAIL: " << msg << "\n";
    }
}

OpenVerifyStaticRedirect LoadText(const std::string& text) {
    static XrdSysLogger logger;
    static XrdSysError log(&logger, "test");
    char path[] = "/tmp/openverify-redirect-XXXXXX";
    const int fd = mkstemp(path);
    if (fd >= 0) close(fd);
    std::ofstream(path) << text;
    OpenVerifyStaticRedirect rules;
    rules.Load(path, log);
    unlink(path);
    return rules;
}

}  // namespace

int main() {
    // The daemon exports these before it loads plugins. The config parser needs them.
    setenv("XRDINSTANCE", "xrootd test@localhost", 1);
    setenv("XRDHOST", "localhost", 1);
    setenv("XRDNAME", "test", 1);
    setenv("XRDPROG", "xrootd", 1);
    unsetenv("XRDCMSCLUSTERID");
    const auto cms = LoadText(
        "all.role meta manager\n"
        "xrootd.redirect cms-xrd-transit.cern.ch:1094 ? /store\n"
        "xrootd.trace emsg\n");
    Expect(cms.Applies("/store/data/a.root", ""), "path under the rule");
    Expect(cms.Applies("/store/data/a.root", nullptr), "no opaque");
    Expect(!cms.Applies("/eos/cms/store/data/a.root", ""), "XRootD matches the client path, not the LFN");
    Expect(!cms.Applies("/tmp/a", ""), "path outside the rule");
    Expect(!cms.Applies(nullptr, nullptr), "no path");

    setenv("XRDCMSCLUSTERID", "global", 1);
    Expect(cms.Applies("/store/a", "authz=x&tried=site.example"), "other hosts in tried=");
    Expect(!cms.Applies("/store/a", "tried=site.example,+global&triedrc=enoent"), "client came back");
    Expect(cms.Applies("/store/a", "tried=+global2"), "longer cluster ID is another redirector");
    Expect(!cms.Applies("/store/a", "tried=site.example&tried=+global"), "last tried= is used");
    Expect(!cms.Applies("/store/a", "tried=+global&tried="), "empty tried= is ignored");
    Expect(cms.Applies("/store/a", "path=tried=+global"), "tried= inside a value");

    const auto several =
        LoadText("xrootd.redirect a.example:1094 enoent /one /two\nxrootd.redirect b.example:1094 ? /three\n");
    Expect(several.Applies("/two/x", "") && several.Applies("/three/x", ""), "enoent keyword and several paths");

    const auto others = LoadText(
        "xrootd.redirect a.example:1094 /store\n"
        "xrootd.redirect a.example:1094 stat\n"
        "# xrootd.redirect a.example:1094 ? /store\n"
        "if exec cmsd\n"
        "xrootd.redirect a.example:1094 ? /store\n"
        "fi\n"
        "if exec xrootd\n"
        "xrootd.redirect a.example:1094 ? /active\n"
        "fi\n");
    Expect(!others.Applies("/store/a", ""), "other redirect forms, comments and inactive if blocks");
    Expect(others.Applies("/active/a", ""), "active if block");

    if (g_failures) {
        std::cerr << g_failures << " test(s) failed.\n";
        return 1;
    }
    std::cout << "All tests passed.\n";
    return 0;
}
