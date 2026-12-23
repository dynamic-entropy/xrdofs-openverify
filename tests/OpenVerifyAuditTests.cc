#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <string>
#include <thread>
#include <vector>

#include "OpenVerifyAudit.hh"
#include "XrdSys/XrdSysError.hh"
#include "XrdSys/XrdSysLogger.hh"

namespace {
int failures = 0;
void Check(bool ok, const char* message) {
    if (!ok) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}
}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    const std::string mode = argv[1];
    const bool enabled = mode != "off";
    const bool skipped = mode == "skipped";
    char dir[] = "/tmp/openverify-audit-XXXXXX";
    if (!mkdtemp(dir)) return 1;
    const std::string path = std::string(dir) + "/audit.jsonl";
    const std::string prom = std::string(dir) + "/metrics.prom";
    setenv("XRD_OPENVERIFY_METRICS_PATH", prom.c_str(), 1);
    setenv("XRD_OPENVERIFY_METRICS_INSTANCE", "canary", 1);
    setenv("XRD_OPENVERIFY_AUDIT_PATH", path.c_str(), 1);
    unsetenv("XRD_OPENVERIFY_AUDIT");
    if (enabled) setenv("XRD_OPENVERIFY_AUDIT", "1", 1);
    setenv("XRD_OPENVERIFY_AUDIT_INCLUDE_SKIPPED", skipped ? "1" : "0", 1);
    setenv("XRD_OPENVERIFY_AUDIT_TRACE_PERCENT", skipped ? "100" : "0", 1);
    Check(OpenVerifyFallback::TraceSelected("/store/data/test.root") == skipped, "trace selection");
    XrdSysLogger logger;
    XrdSysError log(&logger, "audit_test");
    using Result = OpenVerifyRucioLookupResult;
    using Finish = OpenVerifyFinish;
    {
        OpenVerifyMetrics metrics;
        OpenVerifyFallback f;
        f.gateway = "regional.example:1094";
        f.started = f.listed = std::chrono::steady_clock::now();
        auto finish = [&](Finish what, const char* kind, bool direct = false, bool transit = false) {
            auto terminal = ClassifyOpenTerminal(what, direct, transit, false, kind, false, 3, 3);
            f.Finish(metrics, log, "/store/data/a\"\nb?authz=SECRET", terminal, 2, nullptr,
                     "?authz=SECRET&tried=old.example&triedrc=srverr");
        };
        finish(Finish::Accepted, "verified");  // disabled
        f.status = Result::Ok;
        f.trace = skipped;
        f.candidates = 2;
        finish(Finish::Accepted, "verified", true);
        f.tried = 2;
        f.incoming_matches = {"one.example:1094", "two.example:1094"};
        finish(Finish::Stall, nullptr);
        f.tried = 1;
        f.incoming_matches.pop_back();
        f.rucio_added = {"two.example:1094"};
        finish(Finish::Error, nullptr);
        std::ifstream trace(path + ".trace.jsonl");
        Check(trace.good() == skipped, "separate opt-in trace");
        if (skipped) {
            std::string line;
            std::getline(trace, line);
            Check(nlohmann::json::parse(line).at("route") == "rucio" && line.find("SECRET") == std::string::npos,
                  "initial redirect");
            std::getline(trace, line);
            Check(nlohmann::json::parse(line).at("incoming_matches").size() == 2, "incoming only");
            std::getline(trace, line);
            const auto j = nlohmann::json::parse(line);
            Check(j.at("incoming_matches").size() == 1 && j.at("ov_rucio_added").at(0) == "two.example:1094",
                  "mixed provenance");
        }
        // Leave the trace vectors populated to check that only counters drive the
        // openverify_only attribution below, even when tracing is disabled.
        f.trace = false;
        f.tried = 0;
        f.status = Result::Empty;
        f.evidence.http_status = 404;
        finish(Finish::Stall, nullptr);
        finish(Finish::Error, nullptr);
        finish(Finish::Redirect, nullptr);
        finish(Finish::Accepted, "unverified");
        finish(Finish::Accepted, nullptr, false, true);
        Check(!std::filesystem::exists(path), "no audit on non-recoveries");
        f.from_cache = true;
        finish(Finish::Accepted, "verified");
        f.status = Result::Ok;
        f.candidates = 3;
        f.evidence = {.http_status = 200, .pfns = 3};
        f.negative_cache = 2;
        f.failed = 1;
        f.davs = true;
        f.from_cache = false;
        finish(Finish::Accepted, "cache");
        f.status = Result::Skipped;
        finish(Finish::Accepted, "verified");

        Check(std::filesystem::exists(path) == enabled, "audit disabled by default");
        if (enabled) {
            struct stat st{};
            Check(stat(path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "private file");
            std::ifstream in(path);
            std::string line;
            int n = 0;
            while (std::getline(in, line)) {
                const auto j = nlohmann::json::parse(line);
                Check(j.at("lfn") == "/store/data/a\"\nb" && line.find("SECRET") == std::string::npos, "redaction");
                Check(j.at("cmsd_host") == f.gateway && j.at("cmsd_attempts") == 2, "gateway");
                if (n == 0)
                    Check(j.at("reason") == "empty" && j.at("empty_cause") == "http_404" &&
                              j.at("rucio_cache_hit") == true && j.at("disposition") == "verified",
                          "cached empty");
                if (n == 1)
                    Check(j.at("reason") == "exhausted" && j.at("protocol") == "davs" &&
                              j.at("disposition") == "cache" && j.at("negative_cache") == 2,
                          "exhausted");
                if (n == 2) Check(j.at("reason") == "skipped", "ignored prefix");
                ++n;
            }
            Check(n == 2 + skipped, "one record per enabled recovery");
            std::filesystem::rename(path, path + ".old");
            f.status = Result::Timeout;
            f.gateway = "root://user:SECRET@host/?authz=SECRET";
            std::vector<std::thread> writers;
            for (int i = 0; i < 4; ++i)
                writers.emplace_back([&] {
                    for (int j = 0; j < 20; ++j) finish(Finish::Accepted, "cache");
                });
            for (auto& t : writers) t.join();
            std::ifstream rotated(path);
            n = 0;
            while (std::getline(rotated, line)) {
                Check(nlohmann::json::parse(line).at("cmsd_host") == "", "no URL credentials");
                ++n;
            }
            Check(n == 80, "rotation and concurrent writers");
            chmod(path.c_str(), 0644);
            finish(Finish::Accepted, "cache");
        }
        metrics.FlushNow();
        std::ifstream input(prom);
        const std::string body((std::istreambuf_iterator<char>(input)), {});
        auto sample = [&](const std::string& labels, int count) {
            const auto key =
                "xrootd_openverify_" + labels + ",xrootd_instance=\"canary\"} " + std::to_string(count) + "\n";
            Check(body.find(key) != std::string::npos, key.c_str());
        };
        sample(R"(cmsd_recovered_total{reason="empty",protocol="root",disposition="verified")", 1);
        sample(R"(cmsd_recovered_total{reason="exhausted",protocol="davs",disposition="cache")", 1);
        sample(R"(cmsd_recovered_total{reason="skipped",protocol="davs",disposition="verified")", 1);
        sample(R"(cmsd_recovered_total{reason="timeout",protocol="davs",disposition="cache")", enabled ? 81 : 0);
        sample(R"(cmsd_fallback_total{reason="empty",protocol="root",outcome="stall")", 1);
        sample(R"(cmsd_fallback_total{reason="empty",protocol="root",outcome="transit")", 1);
        sample(R"(exhaustion_total{source="incoming_only",recovered="no")", 1);
        sample(R"(exhaustion_total{source="mixed",recovered="no")", 1);
        sample(R"(exhaustion_total{source="openverify_only",recovered="yes")", 1);
        sample(R"(incoming_retry_total{code="srverr")", 2);
        sample(R"(trace_records_total{result="written")", skipped ? 3 : 0);
        sample(R"(rucio_empty_total{cause="http_404",protocol="root")", 6);
        sample(R"(checked_total{route="rucio",protocol="root",namespace="/store/data")", 1);
        sample(R"(checked_total{route="cmsd",protocol="root",namespace="/store/data")", 1);
        sample(R"(audit_records_total{result="written")", enabled ? 82 + skipped : 0);
        sample(R"(audit_records_total{result="failed")", enabled ? 1 : 0);
        Check(body.find("SECRET") == std::string::npos, "no filename in labels");
    }
    std::filesystem::remove_all(dir);
    return failures ? 1 : 0;
}
