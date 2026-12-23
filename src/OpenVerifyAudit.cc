#include "OpenVerifyAudit.hh"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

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

// Open per recovery so rename-based rotation takes effect without a daemon restart.
// Serialize writes, including short writes, and never wait for a FIFO reader.
bool Append(const std::string& line, bool trace = false) {
    static std::mutex mutex;
    std::lock_guard<std::mutex> guard(mutex);
    static const std::string audit_path = [] {
        const char* value = std::getenv("XRD_OPENVERIFY_AUDIT_PATH");
        return value ? value : "/var/log/xrootd/openverify-audit.jsonl";
    }();
    static const std::string trace_path = audit_path + ".trace.jsonl";
    const auto& path = trace ? trace_path : audit_path;
    if (path.empty() || path.front() != '/') return false;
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

const char* RetryCode(const char* opaque) {
    if (!opaque) return "absent";
    std::string_view query(opaque);
    if (query.starts_with('?')) query.remove_prefix(1);
    while (!query.empty()) {
        const auto end = query.find('&');
        const auto entry = query.substr(0, end);
        if (entry.starts_with("triedrc=")) {
            for (auto code : {"enoent", "ioerr", "fserr", "srverr", "resel"})
                if (entry.substr(8) == code) return code;
            return "other";
        }
        if (end == query.npos) break;
        query.remove_prefix(end + 1);
    }
    return "absent";
}

nlohmann::json Hosts(const std::vector<std::string>& values) {
    auto hosts = nlohmann::json::array();
    for (const auto& value : values) {
        auto host = Identifier(value.c_str());
        if (!host.empty()) hosts.push_back(host);
    }
    return hosts;
}
}  // namespace

void OpenVerifyFallback::TraceHost(std::vector<std::string>& hosts, const std::string& value) {
    if (!trace) return;
    if (hosts.size() >= 32) {
        hosts_truncated = true;
        return;
    }
    hosts.push_back(value);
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
    if (status == Result::Ok && std::strcmp(terminal.source, "rucio") != 0)
        metrics.RecordExhaustion(candidates, tried, recovered, tried ? RetryCode(opaque) : "absent");
    if (!enabled || (!trace && !recovered) || (status == Result::Skipped && !include_skipped)) return;

    // Both records describe the same decision. Exclude serialization, lock waits and both appends.
    using namespace std::chrono;
    const auto elapsed_us = duration_cast<microseconds>(steady_clock::now() - started).count();
    const auto timestamp = system_clock::now().time_since_epoch();
    if (trace) {
        bool ok = false;
        try {
            const auto path = lfn.substr(0, lfn.find_first_of("?#"));
            nlohmann::json record = {{"timestamp_us", duration_cast<microseconds>(timestamp).count()},
                                     {"elapsed_us", elapsed_us},
                                     {"lfn", path.starts_with('/') ? path : ""},
                                     {"client_host", Identifier(client ? client->host : nullptr)},
                                     {"session", Identifier(client ? client->tident : nullptr, true)},
                                     {"protocol", davs ? "davs" : "root"},
                                     {"outcome", terminal.outcome},
                                     {"route", terminal.source},
                                     {"gateway", Identifier(gateway.c_str())},
                                     {"rucio_candidates", candidates},
                                     {"incoming_match_count", tried},
                                     {"incoming_tried", !TriedCgiValue(opaque).empty()},
                                     {"incoming_triedrc", RetryCode(opaque)},
                                     {"incoming_matches", Hosts(incoming_matches)},
                                     {"ov_rucio_added", Hosts(rucio_added)},
                                     {"ov_cmsd_added", Hosts(cmsd_added)},
                                     {"hosts_truncated", hosts_truncated},
                                     {"failed_attempts", failed},
                                     {"negative_cache", negative_cache},
                                     {"quarantined", quarantined}};
            ok = Append(record.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) + "\n", true);
        } catch (...) {
            // Trace failures must not suppress the recovery record.
        }
        metrics.RecordTraceWrite(ok);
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
                                {"cmsd_attempts", cmsd_attempts},
                                {"disposition", terminal.disposition},
                                {"lookup_us", duration_cast<microseconds>(listed - started).count()},
                                {"elapsed_us", elapsed_us}};
        if (status == Result::Empty) event["empty_cause"] = evidence.EmptyCauseLabel();
        written = Append(event.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) + "\n");
    } catch (...) {
        // Audit failure must not change the redirect.
    }
    metrics.RecordAuditWrite(written);
    static std::atomic_flag warned = ATOMIC_FLAG_INIT;
    if (!written && !warned.test_and_set()) {
        log.Emsg(" WARN", "openverify audit write failed; check XRD_OPENVERIFY_AUDIT_PATH and file permissions");
    }
}
