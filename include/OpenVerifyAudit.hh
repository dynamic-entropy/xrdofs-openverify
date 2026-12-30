#pragma once

#include <chrono>
#include <string>
#include <unordered_set>
#include <vector>

#include "OpenVerifyMetrics.hh"

class XrdSysError;
class XrdSecEntity;

// Compares the data server behind a cmsd accept with the Rucio hosts (bare and host:port spellings).
// overlap: Rucio listed this server. same_domain: Rucio listed another host of its domain, usually the
// gateway of the same site. Sites can share a domain (in2p3.fr). catalog_disagree: no such host.
// unknown: no name to compare, for example an IP address.
const char* OpenVerifyCompareServer(const std::unordered_set<std::string>& rucio_hosts, const std::string& host,
                                    int port);

// The host or host:port as it may be written to an audit file. Empty if it contains anything else, like CGI.
std::string OpenVerifyAuditHost(const std::string& host);

// Appends to XRD_OPENVERIFY_AUDIT_PATH plus `suffix`. False if the file is not private or not writable.
bool OpenVerifyAppendAudit(const std::string& line, const char* suffix = "");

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
    // Where the probe of an accepted cmsd redirect ended, host:port. Empty when XrdCl did not report it.
    std::string data_server;
    // Sampled LFNs and optional exhaustive recovery tracing share one record. Never retain the incoming CGI or identity
    // beyond open().
    bool trace{false};
    std::vector<std::string> incoming_matches;
    std::vector<std::string> rucio_added;
    std::vector<std::string> locator_added;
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
