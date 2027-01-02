#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "OpenVerifyMetrics.hh"

namespace {

int g_failures = 0;

void Expect(bool cond, const std::string& msg) {
    if (!cond) {
        ++g_failures;
        std::cerr << "FAIL: " << msg << "\n";
    }
}

bool ReadCacheMiss(const std::string& path, uint64_t& out) {
    std::ifstream in(path);
    if (!in) return false;
    const std::string needle = "xrootd_openverify_cache_lookups_total{result=\"miss\"";
    std::string line;
    while (std::getline(in, line)) {
        if (line.compare(0, needle.size(), needle) != 0) continue;
        const auto sp = line.rfind(' ');
        if (sp == std::string::npos) return false;
        out = std::strtoull(line.c_str() + sp + 1, nullptr, 10);
        return true;
    }
    return false;
}

// Prometheus treats any decrease of a counter as a reset; the textfile must be monotonic.
void Test_ConcurrentFlushNeverGoesBackwards() {
    const std::string path = "/tmp/openverify_metrics_test_" + std::to_string(getpid()) + ".prom";
    setenv("XRD_OPENVERIFY_METRICS_PATH", path.c_str(), 1);
    setenv("XRD_OPENVERIFY_METRICS_INSTANCE", "test", 1);

    OpenVerifyMetrics metrics;
    constexpr int kWriters = 8;
    constexpr int kPerWriter = 2000;

    std::atomic<bool> writers_done{false};
    std::atomic<int> started{0};
    std::atomic<uint64_t> flushes{0};
    constexpr int kParties = kWriters + 2;
    uint64_t regressions = 0;
    uint64_t last = 0;
    std::thread reader([&]() {
        while (!writers_done.load()) {
            uint64_t v = 0;
            if (ReadCacheMiss(path, v)) {
                if (v < last) ++regressions;
                last = v;
            }
        }
    });

    auto wait_all = [&] {
        started.fetch_add(1);
        while (started.load() < kParties) std::this_thread::yield();
    };

    std::vector<std::thread> writers;
    for (int i = 0; i < kWriters; ++i) {
        writers.emplace_back([&]() {
            wait_all();
            for (int j = 0; j < kPerWriter; ++j) {
                metrics.RecordCacheMiss();
                // Stay inside the run until a flusher has published once.
                if (j + 1 == kPerWriter / 2) {
                    while (flushes.load() == 0) std::this_thread::yield();
                }
            }
        });
    }
    std::vector<std::thread> flushers;
    for (int i = 0; i < 2; ++i) {
        flushers.emplace_back([&]() {
            wait_all();
            while (!writers_done.load()) {
                metrics.FlushNow();
                flushes.fetch_add(1);
            }
        });
    }
    for (auto& t : writers) t.join();
    writers_done = true;
    for (auto& t : flushers) t.join();
    metrics.FlushNow();
    Expect(flushes.load() > 0, "a flush ran while writers were still active");
    writers_done = true;
    reader.join();

    uint64_t final_value = 0;
    Expect(ReadCacheMiss(path, final_value), "metrics file readable");
    Expect(final_value == static_cast<uint64_t>(kWriters) * kPerWriter,
           "final file holds the last value (got " + std::to_string(final_value) + ")");
    Expect(regressions == 0, "counter never decreases in the file (regressions=" + std::to_string(regressions) + ")");

    std::remove(path.c_str());
    unsetenv("XRD_OPENVERIFY_METRICS_PATH");
}

std::string Exposition(OpenVerifyMetrics& metrics) {
    metrics.FlushNow();
    const char* path = std::getenv("XRD_OPENVERIFY_METRICS_PATH");
    std::ifstream in(path);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

uint64_t SampleValue(const std::string& body, const std::string& prefix) {
    std::istringstream in(body);
    std::string line;
    while (std::getline(in, line)) {
        if (line.compare(0, prefix.size(), prefix) != 0) continue;
        const auto sp = line.rfind(' ');
        if (sp == std::string::npos) return 0;
        return std::strtoull(line.c_str() + sp + 1, nullptr, 10);
    }
    return 0;
}

bool HasSample(const std::string& body, const std::string& prefix) {
    std::istringstream in(body);
    std::string line;
    while (std::getline(in, line)) {
        if (line.compare(0, prefix.size(), prefix) == 0) return true;
    }
    return false;
}

void Test_UnverifiedPassthroughIsNotAnAccept() {
    const std::string path = "/tmp/openverify_metrics_disp_" + std::to_string(getpid()) + ".prom";
    setenv("XRD_OPENVERIFY_METRICS_PATH", path.c_str(), 1);
    setenv("XRD_OPENVERIFY_METRICS_INSTANCE", "test", 1);
    OpenVerifyMetrics metrics;

    metrics.RecordOpenStarted();
    metrics.RecordLocationSource("rucio", "verified");
    metrics.RecordOpenAccepted(1, "rucio", "verified");
    metrics.RecordOpenOutcome("rucio_verified");

    metrics.RecordOpenStarted();
    metrics.RecordLocationSource("rucio", "cache");
    metrics.RecordOpenAccepted(2, "rucio", "cache");
    metrics.RecordOpenOutcome("rucio_cache");

    metrics.RecordOpenStarted();
    metrics.RecordLocationSource("rucio", "unverified");
    metrics.RecordOpenAccepted(1, "rucio", "unverified");
    metrics.RecordOpenOutcome("rucio_unverified");

    metrics.RecordOpenStarted();
    metrics.RecordLocationSource("cmsd", "unverified");
    metrics.RecordOpenOutcome("cmsd_unverified");

    metrics.RecordRucioGeo(OpenVerifyGeoLevel::Continent);
    metrics.RecordRucioGeo(OpenVerifyGeoLevel::NotRanked);
    metrics.RecordRequest(OpenVerifyRequest::Stat, OpenVerifyRequestResult::Redirect, "/store/user/a/b");
    metrics.RecordRequest(OpenVerifyRequest::Stat, OpenVerifyRequestResult::Redirect, "/store/user/c");
    metrics.RecordRequest(OpenVerifyRequest::Stat, OpenVerifyRequestResult::Rucio, "/store/mc/d");
    metrics.RecordVerifySuccess("rucio", "gw.example", 443, true);
    metrics.RecordVerifySuccess("rucio", "gw.example", 443, false);
    metrics.RecordVerifyFailure("rucio", "gw.example", 443, true, "tls_error");
    metrics.RecordRequest(OpenVerifyRequest::OpenWrite, OpenVerifyRequestResult::Error, "/store/username");
    metrics.RecordRucioCmsdCompare("same_domain");

    const std::string body = Exposition(metrics);
    const std::string requests = "xrootd_openverify_requests_total{request=";
    Expect(SampleValue(body, requests + "\"stat\",result=\"redirect\",namespace=\"/store/user\"") == 2,
           "requests are counted by type, result and namespace");
    Expect(SampleValue(body, requests + "\"open_write\",result=\"error\",namespace=\"other\"") == 1,
           "namespace matches whole path components");
    Expect(SampleValue(body, requests + "\"stat\",result=\"rucio\",namespace=\"/store/mc\"") == 1,
           "stat answered from Rucio is not a cmsd redirect");
    const std::string gateway = "{source=\"rucio\",host=\"gw.example\",port=\"443\",protocol=\"";
    Expect(SampleValue(body, "xrootd_openverify_verify_probes_total" + gateway + "davs\",result=\"success\"") == 1 &&
               SampleValue(body, "xrootd_openverify_verify_probes_total" + gateway + "root\",result=\"success\"") == 1 &&
               SampleValue(body, "xrootd_openverify_verify_failures_total" + gateway + "davs\",reason=\"tls_error\"") == 1,
           "checks of one port are split by protocol");
    Expect(!HasSample(body, requests + "\"locate\""), "no series before the first request");
    Expect(SampleValue(body, "xrootd_openverify_rucio_cmsd_compare_total{result=\"same_domain\"") == 1 &&
               HasSample(body, "xrootd_openverify_rucio_cmsd_compare_total{result=\"overlap\""),
           "server comparison");
    Expect(SampleValue(body, "xrootd_openverify_rucio_geo_total{level=\"continent\"") == 1, "geo level is counted");
    Expect(SampleValue(body, "xrootd_openverify_rucio_geo_total{level=\"unknown\"") == 0,
           "no geo sample for other selectors");
    Expect(SampleValue(body, "xrootd_openverify_opens_total{") == 4, "one opens_total sample per open");
    Expect(SampleValue(body, "xrootd_openverify_location_source_total{source=\"rucio\",disposition=\"verified\"") == 1,
           "verified rucio landing is its own series");
    Expect(SampleValue(body, "xrootd_openverify_location_source_total{source=\"rucio\",disposition=\"unverified\"") == 1,
           "queue/cleartext pass-through is not a verified landing");
    Expect(SampleValue(body, "xrootd_openverify_accepted_total{source=\"rucio\",disposition=\"verified\",attempt=\"1\"") == 1,
           "verified replica 1 is an accept");
    Expect(SampleValue(body, "xrootd_openverify_accepted_total{source=\"rucio\",disposition=\"cache\",attempt=\"2\"") == 1,
           "positive-cache replica is an accept");
    Expect(!HasSample(body, "xrootd_openverify_accepted_total{source=\"rucio\",disposition=\"unverified\""),
           "unverified pass-through is not accepted_total");
    Expect(SampleValue(body, "xrootd_openverify_open_outcome_total{outcome=\"rucio_unverified\"") == 1,
           "unverified rucio open has its own outcome");
    Expect(SampleValue(body, "xrootd_openverify_open_outcome_total{outcome=\"cmsd_error\"") == 0,
           "unused outcomes are still exported at zero");
    Expect(SampleValue(body, "xrootd_openverify_location_source_total{source=\"xrootd\",disposition=\"passthrough\"") == 0,
           "transit disposition is passthrough and always present");

    std::remove(path.c_str());
    unsetenv("XRD_OPENVERIFY_METRICS_PATH");
}

void ExpectOutcome(OpenVerifyFinish finish, bool from_rucio, bool from_xrootd, bool from_skip, const char* kind,
                   bool observe, int retry_count, int max_retries, const char* outcome, bool accept, bool location,
                   bool exhausted) {
    const OpenVerifyTerminal term =
        ClassifyOpenTerminal(finish, from_rucio, from_xrootd, from_skip, kind, observe, retry_count, max_retries);
    Expect(std::string(term.outcome) == outcome, std::string("outcome ") + outcome + " got " + term.outcome);
    Expect(term.record_accept == accept, std::string(outcome) + " record_accept");
    Expect(term.record_location == location, std::string(outcome) + " record_location");
    Expect(term.record_retry_exhausted == exhausted, std::string(outcome) + " record_retry_exhausted");
}

void Test_OpenTerminalIsOneExclusiveOutcome() {
    ExpectOutcome(OpenVerifyFinish::Accepted, true, false, false, "verified", false, 0, 3, "rucio_verified", true, true,
                  false);
    ExpectOutcome(OpenVerifyFinish::Accepted, true, false, false, "cache", false, 0, 3, "rucio_cache", true, true, false);
    ExpectOutcome(OpenVerifyFinish::Accepted, true, false, false, "unverified", false, 1, 3, "rucio_unverified", false,
                  true, false);
    ExpectOutcome(OpenVerifyFinish::Accepted, false, false, false, "verified", false, 1, 3, "cmsd_verified", true, true,
                  false);
    ExpectOutcome(OpenVerifyFinish::Accepted, false, false, false, "cache", false, 1, 3, "cmsd_cache", true, true, false);
    ExpectOutcome(OpenVerifyFinish::Accepted, false, false, false, "unverified", false, 1, 3, "cmsd_unverified", false,
                  true, false);
    ExpectOutcome(OpenVerifyFinish::Accepted, false, false, false, nullptr, false, 1, 3, "cmsd_unverified", false, true,
                  false);
    ExpectOutcome(OpenVerifyFinish::Accepted, false, true, false, nullptr, false, 0, 3, "transit", true, true, false);
    ExpectOutcome(OpenVerifyFinish::Accepted, false, false, true, nullptr, false, 0, 3, "skip", true, true, false);

    ExpectOutcome(OpenVerifyFinish::Stall, false, false, false, nullptr, false, 0, 3, "stall", false, false, false);
    ExpectOutcome(OpenVerifyFinish::Redirect, false, false, false, nullptr, false, 3, 3, "retry_exhausted", false, false,
                  true);
    ExpectOutcome(OpenVerifyFinish::Redirect, false, false, false, nullptr, true, 1, 1, "observe", false, false, false);
    ExpectOutcome(OpenVerifyFinish::Error, false, false, false, nullptr, false, 1, 3, "cmsd_error", false, false, false);
    ExpectOutcome(OpenVerifyFinish::HttpRefused, false, false, false, nullptr, false, 0, 3, "http_refused", false, false,
                  false);
    ExpectOutcome(OpenVerifyFinish::NoOtherSource, false, false, false, nullptr, false, 0, 3, "no_other_source", false,
                  false, false);
    ExpectOutcome(OpenVerifyFinish::Ok, false, false, false, nullptr, false, 1, 3, "cmsd_ok", false, false, false);
    ExpectOutcome(OpenVerifyFinish::Other, false, false, false, nullptr, false, 0, 3, "other", false, false, false);

    const OpenVerifyTerminal transit =
        ClassifyOpenTerminal(OpenVerifyFinish::Accepted, false, true, false, nullptr, false, 0, 3);
    Expect(std::string(transit.disposition) == "passthrough", "transit disposition is passthrough");
    Expect(transit.record_static_fallback, "transit records static fallback");
    const OpenVerifyTerminal unverified =
        ClassifyOpenTerminal(OpenVerifyFinish::Accepted, true, false, false, "unverified", false, 1, 3);
    Expect(std::string(unverified.source) == "rucio", "unverified rucio keeps the rucio source");
    Expect(std::string(unverified.disposition) == "unverified", "unverified disposition");
}

}  // namespace

int main() {
    Test_ConcurrentFlushNeverGoesBackwards();
    Test_UnverifiedPassthroughIsNotAnAccept();
    Test_OpenTerminalIsOneExclusiveOutcome();
    if (g_failures) {
        std::cerr << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "All metrics tests passed\n";
    return 0;
}
