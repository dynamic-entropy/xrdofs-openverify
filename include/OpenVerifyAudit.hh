#pragma once

#include <chrono>
#include <string>

#include "OpenVerifyMetrics.hh"

class XrdSysError;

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
    std::chrono::steady_clock::time_point started;
    std::chrono::steady_clock::time_point listed;

    void Finish(OpenVerifyMetrics& metrics, XrdSysError& log, const std::string& lfn,
                const OpenVerifyTerminal& terminal, int cmsd_attempts) const;
};
