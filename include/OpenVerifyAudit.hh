#pragma once

#include <chrono>
#include <string>
#include <vector>

#include "OpenVerifyMetrics.hh"

class XrdSysError;
class XrdSecEntity;

// Per-open facts, independent of the lifetime of the candidate vector and redirect rewrites.
struct OpenVerifyFallback {
    OpenVerifyRucioLookupResult status{OpenVerifyRucioLookupResult::Disabled};
    OpenVerifyRucioEvidence evidence;
    bool davs{false};
    bool from_cache{false};
    size_t candidates{0};
    int tried{0};
    int quarantined{0};
    int negative_cache{0};
    int failed{0};
    std::string gateway;
    // Sampled LFNs and optional exhaustive recovery tracing share one record. Never retain the incoming CGI or identity
    // beyond open().
    bool trace{false};
    std::vector<std::string> incoming_matches;
    std::vector<std::string> rucio_added;
    std::vector<std::string> cmsd_added;
    bool hosts_truncated{false};
    void TraceHost(std::vector<std::string>& hosts, const std::string& value);
    static bool TraceExhausted();
    static bool TraceSelected(const std::string& lfn);
    std::chrono::steady_clock::time_point started;
    std::chrono::steady_clock::time_point listed;

    void Finish(OpenVerifyMetrics& metrics, XrdSysError& log, const std::string& lfn,
                const OpenVerifyTerminal& terminal, int cmsd_attempts, const XrdSecEntity* client = nullptr,
                const char* opaque = nullptr) const;
};
