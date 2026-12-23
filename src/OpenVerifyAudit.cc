#include "OpenVerifyAudit.hh"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <nlohmann/json.hpp>

#include "XrdSys/XrdSysError.hh"

namespace {
bool Enabled(const char* key) {
    const char* value = std::getenv(key);
    return value && std::strcmp(value, "1") == 0;
}

// Open per recovery so rename-based rotation takes effect without a daemon restart.
// Serialize writes, including short writes, and never wait for a FIFO reader.
bool Append(const std::string& line) {
    static std::mutex mutex;
    std::lock_guard<std::mutex> guard(mutex);
    static const std::string path = [] {
        const char* value = std::getenv("XRD_OPENVERIFY_AUDIT_PATH");
        return value ? value : "/var/log/xrootd/openverify-audit.jsonl";
    }();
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
}  // namespace

void OpenVerifyFallback::Finish(OpenVerifyMetrics& metrics, XrdSysError& log, const std::string& lfn,
                                const OpenVerifyTerminal& terminal, int cmsd_attempts) const {
    using Result = OpenVerifyRucioLookupResult;
    if (status == Result::Disabled) return;
    metrics.RecordRouting(status, davs, terminal, evidence, lfn);
    static const bool enabled = Enabled("XRD_OPENVERIFY_AUDIT");
    static const bool include_skipped = Enabled("XRD_OPENVERIFY_AUDIT_INCLUDE_SKIPPED");
    if (!enabled || !terminal.record_accept || std::strcmp(terminal.source, "cmsd") != 0 ||
        (status == Result::Skipped && !include_skipped))
        return;

    bool written = false;
    try {
        using namespace std::chrono;
        const auto now = steady_clock::now();
        // Only the normalized path and a parsed gateway authority are eligible for logging.
        // Never serialize opaque CGI, candidate URLs, raw errors or client credentials.
        const auto path = lfn.substr(0, lfn.find_first_of("?#"));
        const bool safe_host = gateway.find_first_of("/@?#") == std::string::npos;
        nlohmann::json event = {
            {"timestamp_ms", duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count()},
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
            {"elapsed_us", duration_cast<microseconds>(now - started).count()}};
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
