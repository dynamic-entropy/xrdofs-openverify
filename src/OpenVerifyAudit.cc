#include "OpenVerifyAudit.hh"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string_view>

#include "OpenVerifyTried.hh"
#include "XrdSec/XrdSecEntity.hh"
#include "XrdSys/XrdSysError.hh"

namespace {
bool Enabled(const char* key) {
    const char* value = std::getenv(key);
    return value && std::strcmp(value, "1") == 0;
}
}  // namespace

// Open per recovery so rename-based rotation takes effect without a daemon restart.
// Serialize writes, including short writes, and never wait for a FIFO reader.
bool OpenVerifyAppendAudit(const std::string& line, const char* suffix) {
    static std::mutex mutex;
    std::lock_guard<std::mutex> guard(mutex);
    static const std::string audit_path = [] {
        const char* value = std::getenv("XRD_OPENVERIFY_AUDIT_PATH");
        return value ? value : "/var/log/xrootd/openverify-audit.jsonl";
    }();
    if (audit_path.empty() || audit_path.front() != '/') return false;
    const std::string path = audit_path + suffix;
    int fd = ::open(path.c_str(), O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0) return false;
    struct stat st{};
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && !(st.st_mode & 0077);
    size_t pos = 0;
    while (ok && pos < line.size()) {
        const auto n = write(fd, line.data() + pos, line.size() - pos);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0)
            ok = false;
        else
            pos += n;
    }
    return close(fd) == 0 && ok;
}

namespace {

// Client input is untrusted. Only retain bounded XRootD identifiers and known retry codes.
std::string Identifier(const char* raw, bool session = false) {
    if (!raw) return {};
    const size_t n = strnlen(raw, 257);
    if (n > 256) return {};
    const std::string_view value(raw, n);
    constexpr std::string_view allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:[]%@";
    if (value.find_first_not_of(session ? allowed : allowed.substr(0, allowed.size() - 1)) != std::string_view::npos)
        return {};
    return std::string(value);
}

// XrdCl appends codes across redirects. XrdCmsFinder uses the last component.
// A null view means no triedrc key. An explicitly empty value is unknown.
std::string_view RetryCodes(const char* opaque) {
    std::string_view query(opaque ? opaque : "");
    if (query.starts_with('?')) query.remove_prefix(1);
    while (!query.empty()) {
        const auto end = query.find('&');
        const auto entry = query.substr(0, end);
        if (entry.starts_with("triedrc=")) return entry.substr(8);
        if (end == query.npos) break;
        query.remove_prefix(end + 1);
    }
    return {};
}

const char* RetryCode(std::string_view value) {
    for (auto code : {"enoent", "ioerr", "fserr", "srverr", "resel"})
        if (value == code) return code;
    return "other";
}

const char* LatestCode(std::string_view codes) {
    if (!codes.data()) return "absent";
    const auto last = codes.rfind(',');
    return RetryCode(last == codes.npos ? codes : codes.substr(last + 1));
}

constexpr size_t kTraceLimit = 32;

// Keep the tail, including the latest code, without copying arbitrary CGI values.
nlohmann::json CodeHistory(std::string_view codes, bool& truncated) {
    auto history = nlohmann::json::array();
    if (!codes.data()) return history;
    while (true) {
        const auto comma = codes.rfind(',');
        history.push_back(RetryCode(comma == codes.npos ? codes : codes.substr(comma + 1)));
        if (comma == codes.npos) break;
        if (history.size() == kTraceLimit) {
            truncated = true;
            break;
        }
        codes = codes.substr(0, comma);
    }
    std::reverse(history.begin(), history.end());
    return history;
}

// Only plain DNS names and IP addresses are eligible. Never serialize opaque
// tokens, cluster IDs, URL credentials, paths or query strings.
std::string IncomingHost(std::string_view token) {
    if (token.empty() || token.size() > 270 || token.find_first_of("/@?#&=%") != token.npos) return {};
    auto host = NormalizeCmsdTriedEntry(std::string(token));
    if (host.empty() || host.front() == '+') return {};
    if (host.front() == '[' && host.back() == ']') {
        in6_addr addr{};
        return inet_pton(AF_INET6, host.substr(1, host.size() - 2).c_str(), &addr) == 1 ? host : "";
    }
    if (host.back() == '.') host.pop_back();
    if (host.find_first_not_of("0123456789.") == host.npos) {
        in_addr addr{};
        return inet_pton(AF_INET, host.c_str(), &addr) == 1 ? host : "";
    }
    if (host.size() > 253 || host.find('.') == host.npos ||
        host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.") != host.npos)
        return {};
    std::string_view rest(host);
    while (true) {
        const auto dot = rest.find('.');
        const auto label = rest.substr(0, dot);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return {};
        if (dot == rest.npos) return host;
        rest.remove_prefix(dot + 1);
    }
}

nlohmann::json IncomingHosts(std::string_view list, bool& truncated) {
    auto hosts = nlohmann::json::array();
    while (!list.empty()) {
        const auto comma = list.find(',');
        auto host = IncomingHost(list.substr(0, comma));
        if (!host.empty()) {
            if (hosts.size() == kTraceLimit) {
                truncated = true;
                break;
            }
            hosts.push_back(host);
        }
        if (comma == list.npos) break;
        list.remove_prefix(comma + 1);
    }
    return hosts;
}

nlohmann::json Hosts(const std::vector<std::string>& values) {
    auto hosts = nlohmann::json::array();
    for (const auto& value : values) {
        auto host = Identifier(value.c_str());
        if (!host.empty()) hosts.push_back(host);
    }
    return hosts;
}

// Everything after the first label. Empty for IP addresses and for names with fewer than three labels.
std::string_view Domain(std::string_view host) {
    if (host.find_first_not_of("0123456789.") == host.npos || host.find(':') != host.npos) return {};
    const auto dot = host.find('.');
    if (dot == host.npos) return {};
    host.remove_prefix(dot + 1);
    return host.find('.') == host.npos ? std::string_view{} : host;
}
}  // namespace

std::string OpenVerifyAuditHost(const std::string& host) { return Identifier(host.c_str()); }

const char* OpenVerifyCompareServer(const std::unordered_set<std::string>& rucio_hosts, const std::string& host,
                                    int port) {
    if (host.empty()) return "unknown";
    if (IsInTriedList(rucio_hosts, host, port)) return "overlap";
    const auto domain = Domain(host);
    if (domain.empty()) return "unknown";
    for (const auto& listed : rucio_hosts) {
        if (Domain(std::string_view(listed).substr(0, listed.find(':'))) == domain) return "same_domain";
    }
    return "catalog_disagree";
}

void OpenVerifyFallback::TraceHost(std::vector<std::string>& hosts, const std::string& value) {
    if (!trace && !(status == OpenVerifyRucioLookupResult::Ok && TraceExhausted())) return;
    if (hosts.size() >= kTraceLimit) {
        hosts_truncated = true;
        return;
    }
    hosts.push_back(value);
}

bool OpenVerifyFallback::TraceExhausted() {
    static const bool enabled = Enabled("XRD_OPENVERIFY_AUDIT") && Enabled("XRD_OPENVERIFY_AUDIT_TRACE_EXHAUSTED");
    return enabled;
}

bool OpenVerifyFallback::TraceSelected(const std::string& lfn) {
    static const unsigned percent = [] {
        const char* raw = std::getenv("XRD_OPENVERIFY_AUDIT_TRACE_PERCENT");
        if (!raw || !Enabled("XRD_OPENVERIFY_AUDIT")) return 0u;
        unsigned n = 0;
        const auto end = raw + std::strlen(raw);
        const auto result = std::from_chars(raw, end, n);
        return result.ec == std::errc{} && result.ptr == end && n <= 100 ? n : 0u;
    }();
    if (!percent) return false;
    // Keep the entire retry chain in the sample even after a PFN rewrite.
    uint64_t hash = 14695981039346656037ULL;
    for (unsigned char c : lfn) {
        if (c == '?' || c == '#') break;
        hash = (hash ^ c) * 1099511628211ULL;
    }
    return hash % 100 < percent;
}

void OpenVerifyFallback::Finish(OpenVerifyMetrics& metrics, XrdSysError& log, const std::string& lfn,
                                const OpenVerifyTerminal& terminal, int cmsd_attempts, const XrdSecEntity* client,
                                const char* opaque) const {
    using Result = OpenVerifyRucioLookupResult;
    if (status == Result::Disabled) return;
    metrics.RecordRouting(status, davs, terminal, evidence, lfn);
    static const bool enabled = Enabled("XRD_OPENVERIFY_AUDIT");
    static const bool include_skipped = Enabled("XRD_OPENVERIFY_AUDIT_INCLUDE_SKIPPED");
    const bool recovered = terminal.record_accept && std::strcmp(terminal.source, "cmsd") == 0;
    const bool exhausted = status == Result::Ok && std::strcmp(terminal.source, "rucio") != 0;
    const bool exhausted_recovery = exhausted && recovered;
    const bool write_trace = trace || (exhausted_recovery && TraceExhausted());
    const auto codes = (write_trace || (exhausted && tried)) ? RetryCodes(opaque) : std::string_view{};
    // A stalled client opens the file again every few seconds. Count the open that ends the wait.
    const bool stalled =
        std::strcmp(terminal.outcome, "stall") == 0 || std::strcmp(terminal.outcome, "locator_wait") == 0;
    const bool no_other_source = std::strcmp(terminal.outcome, "no_other_source") == 0;
    if (exhausted && !stalled && !no_other_source) {
        metrics.RecordExhaustion(candidates, tried, recovered, LatestCode(codes));
    }
    if (!enabled || (!write_trace && !recovered) || (status == Result::Skipped && !include_skipped)) return;

    // Both records describe the same decision. Exclude serialization, lock waits and both appends.
    using namespace std::chrono;
    const auto elapsed_us = duration_cast<microseconds>(steady_clock::now() - started).count();
    const auto timestamp = system_clock::now().time_since_epoch();
    if (write_trace) {
        bool ok = false;
        try {
            const auto path = lfn.substr(0, lfn.find_first_of("?#"));
            const auto incoming = TriedCgiValue(opaque);
            bool truncated = hosts_truncated;
            bool codes_truncated = false;
            const auto history = CodeHistory(codes, codes_truncated);
            const auto incoming_hosts = IncomingHosts(incoming, truncated);
            nlohmann::json record = {{"timestamp_us", duration_cast<microseconds>(timestamp).count()},
                                     {"elapsed_us", elapsed_us},
                                     {"lfn", path.starts_with('/') ? path : ""},
                                     {"client_host", Identifier(client ? client->host : nullptr)},
                                     {"session", Identifier(client ? client->tident : nullptr, true)},
                                     {"protocol", davs ? "davs" : "root"},
                                     {"outcome", terminal.outcome},
                                     {"route", terminal.source},
                                     {"gateway", Identifier(gateway.c_str())},
                                     {"data_server", Identifier(data_server.c_str())},
                                     {"rucio_candidates", candidates},
                                     {"incoming_match_count", tried},
                                     {"sampled_lfn", trace},
                                     {"exhausted_recovery", exhausted_recovery},
                                     {"incoming_tried", !incoming.empty()},
                                     {"incoming_hosts", incoming_hosts},
                                     {"incoming_triedrc_history", history},
                                     {"triedrc_truncated", codes_truncated},
                                     {"incoming_triedrc", LatestCode(codes)},
                                     {"incoming_matches", Hosts(incoming_matches)},
                                     {"ov_rucio_added", Hosts(rucio_added)},
                                     {"ov_locator_added", Hosts(locator_added)},
                                     {"ov_cmsd_added", Hosts(cmsd_added)},
                                     {"hosts_truncated", truncated},
                                     {"failed_attempts", failed},
                                     {"negative_cache", negative_cache},
                                     {"quarantined", quarantined}};
            ok = OpenVerifyAppendAudit(record.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) + "\n",
                                       ".trace.jsonl");
        } catch (...) {
            // Trace failures must not suppress the recovery record.
        }
        metrics.RecordTraceWrite(ok, exhausted_recovery);
    }
    if (!recovered) return;

    bool written = false;
    try {
        // Only the normalized path and a parsed gateway authority are eligible for logging.
        // Never serialize opaque CGI, candidate URLs, raw errors or client credentials.
        const auto path = lfn.substr(0, lfn.find_first_of("?#"));
        const bool safe_host = gateway.find_first_of("/@?#") == std::string::npos;
        nlohmann::json event = {{"timestamp_ms", duration_cast<milliseconds>(timestamp).count()},
                                {"lfn", !path.empty() && path.front() == '/' ? path : ""},
                                {"protocol", davs ? "davs" : "root"},
                                {"reason", kFallbackReasons[static_cast<size_t>(status)]},
                                {"rucio_http_status", evidence.http_status},
                                {"rucio_cache_hit", from_cache},
                                {"rucio_pfns", evidence.pfns},
                                {"rucio_candidates", candidates},
                                {"filtered_scheme", evidence.wrong_scheme},
                                {"filtered_tape", evidence.tape},
                                {"invalid_pfns", evidence.invalid},
                                {"client_tried", tried},
                                {"quarantined", quarantined},
                                {"negative_cache", negative_cache},
                                {"failed_attempts", failed},
                                {"cmsd_host", safe_host ? gateway : ""},
                                {"data_server", Identifier(data_server.c_str())},
                                {"cmsd_attempts", cmsd_attempts},
                                {"disposition", terminal.disposition},
                                {"lookup_us", duration_cast<microseconds>(listed - started).count()},
                                {"elapsed_us", elapsed_us}};
        if (status == Result::Empty) event["empty_cause"] = evidence.EmptyCauseLabel();
        written = OpenVerifyAppendAudit(event.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) + "\n");
    } catch (...) {
        // Audit failure must not change the redirect.
    }
    metrics.RecordAuditWrite(written);
    static std::atomic_flag warned = ATOMIC_FLAG_INIT;
    if (!written && !warned.test_and_set()) {
        log.Emsg(" WARN", "openverify audit write failed; check XRD_OPENVERIFY_AUDIT_PATH and file permissions");
    }
}
