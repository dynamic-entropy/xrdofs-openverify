#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <random>
#include <string>
#include <unordered_set>
#include <vector>

#include "OpenVerifyAudit.hh"
#include "OpenVerifyCacheKey.hh"
#include "OpenVerifySiteMap.hh"
#include "OpenVerifyStaticRedirect.hh"
#include "OpenVerifyTimeout.hh"
#include "OpenVerifyTried.hh"
#include "OpenVerifyUrl.hh"
#include "XrdOfsOpenVerify.hh"
#include "XrdSfs/XrdSfsInterface.hh"

namespace {

// Redirect targets may use IPv6 loopback ("[::1]"); XrdCl rejects root://[::1]:port/... ("Invalid address").
// Later will fix in upstream xrootd later
std::string NormalizeHostForXrdCl(const std::string& host) {
    if (host == "[::1]" || host == "::1") {
        return "127.0.0.1";
    }
    return host;
}

bool ShouldBypassOpenVerify(const XrdSfsFileOpenMode openMode) {
    constexpr int kAccessModeMask = 0x3;
    const int accessMode = (openMode & kAccessModeMask);
    const bool writeAccess = (accessMode == SFS_O_WRONLY || accessMode == SFS_O_RDWR);
    const bool createOrTruncate = (openMode & SFS_O_CREAT) || (openMode & SFS_O_CREATAT) || (openMode & SFS_O_TRUNC);
    return writeAccess || createOrTruncate;
}

// How long a failed check is remembered once the locator is asked. The client may have to come back for the
// locator (10 seconds) and then for cmsd, and must not repeat the checks of all copies each time.
constexpr auto kFailedCheckTTL = std::chrono::seconds(30);

// Returns base_s ± (fraction * base_s)
std::chrono::seconds JitteredNegativeTTL(int base_s, float fraction = 0.2f) {
    static thread_local std::mt19937 rng{std::random_device{}()};
    const int delta = static_cast<int>(base_s * fraction);
    std::uniform_int_distribution<int> dist(-delta, +delta);
    return std::chrono::seconds(base_s + dist(rng));
}

bool IsQueueCapacityReject(const XrdCl::XRootDStatus& st) {
    const std::string& e = st.GetErrorMessage();
    return e == "openverify_queue_timeout" || e == "openverify_queue_full" ||
           e == "openverify_cmsd_limit";
}

bool IsCleartextBearerReject(const XrdCl::XRootDStatus& st) {
    return st.GetErrorMessage() == "openverify_cleartext_bearer";
}

// The copy was not checked, so nothing is known about it.
bool WasNotChecked(const XrdCl::XRootDStatus& st) {
    return st.GetErrorMessage() == "openverify_host_busy" || IsCleartextBearerReject(st);
}

// A check over http has the scheme in its key.
bool KeyIsHttp(const std::string& key) { return key.rfind("https://", 0) == 0 || key.rfind("http://", 0) == 0; }

void FinishVerifyHop(OpenVerifyMetrics::RedirectTimer& hop, const XrdCl::XRootDStatus& st) {
    const std::string& err = st.GetErrorMessage();
    if (err == "openverify_queue_timeout") {
        hop.QueueRejected("queue_timeout");
    } else if (err == "openverify_queue_full") {
        hop.QueueRejected("queue_full");
    } else if (err == "openverify_cmsd_limit") {
        hop.QueueRejected("cmsd_limit");
    } else if (err == "openverify_host_busy") {
        hop.Avoided("host_busy");
    } else {
        hop.VerifyFinished(st.IsOK());
    }
}

// Rewrite SFS_REDIRECT ErrInfo to the verified data server when known.
// cmsd path only — do not use for Rucio gateway redirects (EOS FST lacks MGM opaque).
// Leading slashes only. A full-URL path of //store/a matches the inbound /store/a.
bool SameVerifyPath(const std::string& a, const std::string& b) {
    auto strip = [](const std::string& s) {
        size_t i = 0;
        while (i < s.size() && s[i] == '/') ++i;
        return s.substr(i);
    };
    return strip(a) == strip(b);
}

void MaybeRewriteRedirectToFinalServer(XrdOucErrInfo& err, bool enabled, const std::string& final_host, int final_port) {
    if (!enabled || final_host.empty() || final_port < 0) {
        return;
    }
    err.setErrInfo(final_port, final_host.c_str());
}

bool ClientIsHttp(const XrdSecEntity* client) {
    const std::string prot = OpenVerifyClientWireProt(client);
    return prot == "http" || prot == "https";
}

// Apply Rucio gateway redirect: full URL with the catalog PFN path (or LFN fallback).
void ApplyRucioRedirect(XrdOucErrInfo& err, const XrdSecEntity* client, const std::string& host, int port,
                        const std::string& pfn, const std::string& path) {
    const auto target = OpenVerifyUrl::MakeRucioRedirect(ClientIsHttp(client), host, port, pfn, path);
    err.setErrInfo(target.code, target.text.c_str());
}

// Index Rucio PFN hosts for later cmsd-accept compare (bare host + host:port).
void IndexRucioHosts(const std::vector<OpenVerifyRucioCandidate>& candidates, std::unordered_set<std::string>& out) {
    for (const auto& cand : candidates) {
        const std::string host = BracketIpv6Host(NormalizeHostForXrdCl(cand.host));
        if (host.empty()) continue;
        out.insert(host);
        if (cand.port >= 0) {
            out.insert(host + ":" + std::to_string(cand.port));
        }
    }
}

const char* RucioLookupResultLabel(OpenVerifyRucioLookupResult status) {
    switch (status) {
        case OpenVerifyRucioLookupResult::Ok:
            return "ok";
        case OpenVerifyRucioLookupResult::Empty:
            return "empty";
        case OpenVerifyRucioLookupResult::AuthError:
            return "auth_error";
        case OpenVerifyRucioLookupResult::Timeout:
            return "timeout";
        case OpenVerifyRucioLookupResult::Error:
            return "error";
        case OpenVerifyRucioLookupResult::Disabled:
            return "error";
        case OpenVerifyRucioLookupResult::Skipped:
            return "skipped";
    }
    return "error";
}

void LogOpenVerifyFail(XrdSysError& log, const char* source, const std::string& hostPort, const std::string& reason,
                       const std::string& path, const std::string& stage) {
    std::string msg = std::string("source=") + source + " host=" + hostPort + " reason=" + reason + " path=" + path;
    if (!stage.empty()) {
        msg += " stage=";
        msg += stage;
    }
    log.Emsg(" DEBUG", "openverify_fail", msg.c_str());
}

constexpr int kLocatorRetrySeconds = 2;
constexpr int kMaxLocatorSites = 3;

// XRootD turns the error into the HTTP status.
void SetHttpError(XrdOucErrInfo& err, OpenVerifyRucioLookupResult status, bool static_redirect, bool search_failed,
                  bool copy_failed) {
    using Result = OpenVerifyRucioLookupResult;
    if (search_failed) {
        err.setErrInfo(ETIMEDOUT, "the search for the file at the sites took too long");  // 504
    } else if (copy_failed) {
        err.setErrInfo(EHOSTUNREACH, "no copy of the file is available over HTTP");  // 502
    } else if (status == Result::Timeout || status == Result::Error || status == Result::AuthError) {
        err.setErrInfo(ETIMEDOUT, "the Rucio lookup failed");  // 504
    } else if (status == Result::Ok) {
        err.setErrInfo(EHOSTUNREACH, "no copy of the file is available over HTTP");  // 502
    } else {
        // XRootD answers ENOENT with its static redirect to the AAA transit redirector, which
        // does not work over HTTP. No other error gives 404.
        err.setErrInfo(static_redirect ? EHOSTUNREACH : ENOENT, "no copy of the file for HTTP was found");
    }
}

std::string HostPortFromErrInfo(XrdOucErrInfo& err) {
    int port = 0;
    const char* host = err.getErrText(port);
    std::string hostStr = host ? host : "";
    if (hostStr.empty()) return {};
    return (port < 0) ? OpenVerifyUrl::StripUrlQuery(hostStr) : (hostStr + ":" + std::to_string(port));
}

}  // namespace

bool OpenVerifyRucioOnly(const OpenVerifyRucio& rucio, bool observe, const XrdSecEntity* client) {
    return !observe && rucio.Enabled() && ClientIsHttp(client);
}

int OpenVerifyRefuseHttpWrite(OpenVerifyMetrics& metrics, OpenVerifyRequest request, const char* path,
                              XrdOucErrInfo& error) {
    metrics.RecordRequest(request, OpenVerifyRequestResult::HttpRefused,
                          OpenVerifyUrl::CmsLfnFromPath(path ? path : ""));
    error.setErrInfo(EROFS, "this redirector is read-only over HTTP");  // 403
    return SFS_ERROR;
}

OpenVerifyFile::OpenVerifyFile(std::unique_ptr<XrdSfsFile> wrapF, XrdSysError& log, OpenVerifyCache& cache,
                               OpenVerifyMetrics& metrics, OpenVerifySingleFlight& single_flight,
                               OpenVerifyHostReliability& host_reliability, OpenVerifyRucio& rucio, bool observe,
                               bool direct_server, std::string ov_cert, std::string ov_key,
                               std::vector<std::string> skip_prefixes, const OpenVerifyStaticRedirect& static_redirect,
                               OpenVerifyLocateService* locate)
    : XrdSfsFile(*wrapF),  // share ErrInfo with the wrapped OFS file
      m_wrapped(std::move(wrapF)),
      m_log(log),
      m_cache(cache),
      m_metrics(metrics),
      m_single_flight(single_flight),
      m_host_reliability(host_reliability),
      m_rucio(rucio),
      m_observe(observe),
      m_direct_server(direct_server),
      m_ov_cert(std::move(ov_cert)),
      m_ov_key(std::move(ov_key)),
      m_skip_prefixes(std::move(skip_prefixes)),
      m_static_redirect(static_redirect),
      m_locate(locate) {}

int OpenVerifyFile::Locate(const char* fileName, const XrdSecEntity* client, const char* opaque) {
    m_locate_only = true;
    const int rc = open(fileName, SFS_O_RDONLY, 0, client, opaque);
    m_locate_only = false;
    return rc;
}

int OpenVerifyFile::open(const char* fileName, XrdSfsFileOpenMode openMode, mode_t createMode,
                         const XrdSecEntity* client, const char* opaque) {
    // HTTP does not work through AAA. HTTP clients only get Rucio copies.
    const bool rucio_only = OpenVerifyRucioOnly(m_rucio, m_observe, client);
    // PUT/CREATE-style requests should not go through open-verify.
    if (ShouldBypassOpenVerify(openMode)) {
        if (rucio_only) return OpenVerifyRefuseHttpWrite(m_metrics, OpenVerifyRequest::OpenWrite, fileName, error);
        const int rc = m_wrapped->open(fileName, openMode, createMode, client, opaque);
        return RecordOpenVerifyRequest(m_metrics, OpenVerifyRequest::OpenWrite, fileName, rc, m_wrapped->error);
    }
    static const bool debug = std::getenv("XRDDEBUG") != nullptr;
    if (!m_locate_only) m_metrics.RecordOpenStarted();

    int rc = 0;
    std::string tried_hosts;  // hosts OpenVerify added this open; merged into cgi `tried=`
    int retry_count{0};
    const int max_retries = m_observe ? 1 : OpenVerifyMetrics::kMaxAcceptAttempts;
    bool retry = true;
    bool accepted = false;
    int rucio_sites_tried = 0;
    int cmsd_sites_tried = 0;
    bool accepted_from_rucio = false;
    bool accepted_from_locator = false;
    int locator_sites_tried = 0;
    bool accepted_from_xrootd = false;
    bool accepted_from_skip = false;
    // verified | cache | unverified. xrootd/skip ignore this (passthrough).
    const char* accept_kind = "unverified";
    OpenVerifyFallback fallback;
    auto addTried = [&](const std::string& endpoint, std::vector<std::string>& additions) {
        const auto before = tried_hosts.size();
        AppendTriedHost(tried_hosts, endpoint);
        if (tried_hosts.size() != before) fallback.TraceHost(additions, endpoint);
    };
    std::unordered_set<std::string> rucio_host_index;
    // cmsd names a regional redirector, so only the server behind it says which site saved the open.
    auto noteCmsdServer = [&](const std::string& host, int port) {
        if (!host.empty()) fallback.data_server = port < 0 ? host : host + ":" + std::to_string(port);
        if (fallback.status != OpenVerifyRucioLookupResult::Ok) return;
        m_metrics.RecordRucioExhaustedRecovered();
        m_metrics.RecordRucioCmsdCompare(OpenVerifyCompareServer(rucio_host_index, host, port));
    };
    // Sanitize inbound path once to CMS LFN for Rucio list_replicas and cmsd open.
    // Clients that bounce after a PFN redirect (xrootd#2394) otherwise reopen
    // /eos/cms/store/... here and get Rucio http=400. Outbound redirects still use
    // the catalog/cmsd PFN path.
    const std::string pathStr = OpenVerifyUrl::CmsLfnFromPath(fileName ? fileName : "");
    const std::string skip_reason = OpenVerifyRucioMatchedIgnorePrefix(pathStr, m_skip_prefixes);
    const auto client_tried = ParseTriedHosts(opaque);
    // Some sites serve root and https on one port. A result for one says nothing about the other.
    const std::string http_scheme = ClientIsHttp(client) ? "https" : "";
    std::vector<std::string> failed_checks;  // cache keys, only of the checks made by this open
    // Checks one copy at a site and points the client to it. Sets `accepted` if the client may use it.
    auto tryCopy = [&](const char* source, const std::string& hostStr, int portVal, const std::string& pfn) {
        const bool from_rucio = std::strcmp(source, "rucio") == 0;
        auto& added = from_rucio ? fallback.rucio_added : fallback.locator_added;
        const auto accept = [&](const char* kind) {
            accepted = true;
            (from_rucio ? accepted_from_rucio : accepted_from_locator) = true;
            accept_kind = kind;
        };
        const std::string hostPort = portVal < 0 ? hostStr : hostStr + ":" + std::to_string(portVal);
        // Verify and redirect with the catalog PFN path (site prefix);
        // `pathStr` is only the sanitized inbound name for Rucio/cmsd.
        std::string verify_path = pathStr;
        if (!pfn.empty()) {
            const std::string pfn_path = OpenVerifyUrl::PathFromUrl(pfn);
            if (!pfn_path.empty()) verify_path = pfn_path;
        }

        ApplyRucioRedirect(error, client, hostStr, portVal, pfn, verify_path);
        rc = SFS_REDIRECT;
        OpenVerifyMetrics::RedirectTimer hop(m_metrics);

        const auto url = MakeOpenVerifyCacheKey(verify_path, hostStr, portVal, http_scheme);
        // At a redirector this check is stricter than the one for cmsd, so they do not share results.
        const bool is_redirector = OpenVerifyIsRedirector(hostStr);
        const auto key = is_redirector ? "federation " + url : url;
        const auto cached = m_cache.Get(key);
        // Opaque is only for bearer extraction inside open_verify — never put on the
        // probe URL (Rucio verifies a concrete PFN; client tried=/gsiusrpxy must not apply).

        switch (cached.status) {
            case OpenVerifyCache::Status::Miss: {
                // A fresh positive/negative result is cheaper and more specific than
                // the site EWMA. Quarantine only applies when we would actually probe.
                if (m_host_reliability.AvoidSite(hostStr, portVal)) {
                    ++fallback.quarantined;
                    addTried(hostPort, added);
                    hop.Avoided("quarantine");
                    break;
                }
                m_metrics.RecordCacheMiss();
                const auto verify_result = m_single_flight.Run(key, hostStr, portVal, [&]() {
                    std::string final_host;
                    int final_port = -1;
                    std::string fail_stage;
                    auto st = open_verify(url, opaque, client, OpenVerifyTimeoutSeconds(), &final_host, &final_port,
                                          &fail_stage);
                    if (st.IsOK() && is_redirector && OpenVerifyLeftFederation(hostStr, final_host)) {
                        fail_stage = "redirect";
                        st = XrdCl::XRootDStatus{XrdCl::stError, XrdCl::errNotFound, 0, "other_federation"};
                    }
                    if (st.IsOK()) {
                        m_metrics.RecordVerifySuccess(source, hostStr, portVal, KeyIsHttp(url));
                        m_host_reliability.RecordVerifySuccess(hostStr, portVal);
                        // Store DS for metrics/cache completeness; do not rewrite Rucio redirect to it.
                        m_cache.PutPositive(key, std::chrono::seconds(120), std::move(final_host), final_port);
                    } else {
                        const std::string failure_reason =
                            st.GetErrorMessage().empty() ? "openverify_failure" : st.GetErrorMessage();
                        m_metrics.RecordVerifyFailure(source, hostStr, portVal, KeyIsHttp(url), failure_reason);
                        if (debug) {
                            LogOpenVerifyFail(m_log, source, hostPort, failure_reason, pathStr, fail_stage);
                        }
                        if (OpenVerifyFailureAffectsSiteHealth(failure_reason)) {
                            m_host_reliability.RecordVerifyFailure(hostStr, portVal);
                        }
                        m_cache.PutNegative(key, JitteredNegativeTTL(15));
                    }
                    return st;
                });

                FinishVerifyHop(hop, verify_result);
                if (verify_result.IsOK()) {
                    accept("verified");
                    // Keep Rucio gateway redirect already in error (no DIRECT_SERVER rewrite).
                } else if (IsQueueCapacityReject(verify_result)) {
                    // Global FIFO congestion: do not tried= / EWMA / negative-cache this site.
                    // Pass through the current Rucio redirect; attempt index stays this replica.
                    // Not a verified accept — disposition stays unverified.
                    accept("unverified");
                } else {
                    ++fallback.failed;
                    addTried(hostPort, added);
                    if (!WasNotChecked(verify_result)) failed_checks.push_back(key);
                }
                break;
            }
            case OpenVerifyCache::Status::Positive:
                hop.CacheHitPositive();
                accept("cache");
                break;
            case OpenVerifyCache::Status::Negative:
                ++fallback.negative_cache;
                hop.CacheHitNegative(/*count_as_avoided=*/true);
                addTried(hostPort, added);
                break;
        }
    };
    // --- Rucio-first locate (feature-flagged) ---------------------------------
    // SKIP_PREFIX: no REST and no verify; cmsd still locates (see skip_prefix hop).
    // Observe: no Rucio either, so the client always gets the unchanged cmsd redirect.
    // Rucio has no other CMS names than /store/...
    const bool in_rucio = rucio_only ? pathStr.rfind("/store/", 0) == 0 : !pathStr.empty();
    if (!m_observe && skip_reason.empty() && m_rucio.Enabled() && in_rucio) {
        const std::string scheme = OpenVerifyRucioSchemeFromProt(OpenVerifyClientWireProt(client).c_str());
        const std::string client_ip = OpenVerifyClientAddress(client);

        fallback.trace = OpenVerifyFallback::TraceSelected(pathStr);
        fallback.started = std::chrono::steady_clock::now();
        const auto listed = m_rucio.ListReplicas(pathStr, scheme, client_ip);
        fallback.listed = std::chrono::steady_clock::now();
        fallback.status = listed.status;
        fallback.davs = scheme == "davs";
        fallback.from_cache = listed.from_cache;
        fallback.evidence = listed.evidence;
        fallback.candidates = listed.candidates.size();
        if (listed.status != OpenVerifyRucioLookupResult::Disabled) {
            if (listed.status != OpenVerifyRucioLookupResult::Skipped) {
                if (m_rucio.ListCacheEnabled()) {
                    if (listed.from_cache) {
                        m_metrics.RecordRucioListCache("hit");
                    } else {
                        m_metrics.RecordRucioListCache("miss");
                    }
                    m_metrics.SetRucioListCacheEntries(m_rucio.ListCacheSize());
                }
                if (!listed.from_cache) {
                    const double rucio_s = std::chrono::duration<double>(fallback.listed - fallback.started).count();
                    m_metrics.RecordLocateLatency("rucio", rucio_s);
                }
            }
            if (!m_locate_only) {
                m_metrics.RecordRucioLookup(RucioLookupResultLabel(listed.status), listed.skip_reason);
            }
        }
        if (listed.status == OpenVerifyRucioLookupResult::Ok) {
            if (!m_locate_only) m_metrics.RecordRucioCandidates(listed.candidates.size());
            IndexRucioHosts(listed.candidates, rucio_host_index);
            // Walk every Rucio PFN (no 3-cap).
            for (const auto& cand : listed.candidates) {
                // One spelling for quarantine, the inflight cap, and tried=.
                // [::1] is rewritten to 127.0.0.1 before brackets are applied.
                std::string hostStr = BracketIpv6Host(NormalizeHostForXrdCl(cand.host));
                const int portVal = cand.port;
                const std::string shownHost = BracketIpv6Host(hostStr);
                const std::string hostPort = (portVal < 0) ? shownHost : (shownHost + ":" + std::to_string(portVal));

                // Honour client tried= (bare host or host:port) before counting an attempt.
                if (IsInTriedList(client_tried, hostStr, portVal)) {
                    ++fallback.tried;
                    fallback.TraceHost(fallback.incoming_matches, hostPort);
                    continue;
                }

                ++rucio_sites_tried;
                tryCopy("rucio", hostStr, portVal, cand.pfn);
                if (accepted) {
                    if (!m_locate_only) m_metrics.RecordRucioGeo(cand.geo);
                    if (fallback.trace) fallback.gateway = hostPort;
                    break;
                }
            }
            // PFNs were returned but none accepted (verify fail / cache-neg / quarantine / tried=).
            if (!accepted && debug) m_log.Emsg(" DEBUG", "openverify rucio_exhausted", pathStr.c_str());
        }
    }

    // The client already reads the file and only wants a second server, but it has all copies of Rucio. cmsd would
    // nearly always name one of their sites again.
    const bool no_other_source = !accepted && !m_locate_only && !rucio_only &&
                                 fallback.status == OpenVerifyRucioLookupResult::Ok &&
                                 static_cast<size_t>(fallback.tried) == fallback.candidates &&
                                 WantsAnotherSource(opaque);

    // --- Locator (live mode) --------------------------------------------------
    // Rucio does not know the file, has no copy that works, or did not answer.
    OpenVerifyLocateService::Answer located;
    const bool use_locator = !accepted && !no_other_source && !m_observe && skip_reason.empty() && m_locate &&
                             fallback.status != OpenVerifyRucioLookupResult::Disabled && m_locate->Covers(pathStr);
    if (use_locator) {
        using State = OpenVerifyLocateService::Answer::State;
        // Not the sites that failed for this client, here or before.
        std::unordered_set<std::string> failed;
        const auto rejected = [&](const std::string& host, int port) {
            const auto name = BracketIpv6Host(NormalizeHostForXrdCl(host));
            return IsInTriedList(client_tried, name, port) || IsInTriedList(failed, name, port);
        };
        const auto deadline = m_locate->ClientDeadline();
        while (!accepted && locator_sites_tried < kMaxLocatorSites) {
            failed = ParseTriedHosts(("tried=" + tried_hosts).c_str());
            located = m_locate->Find(pathStr, rucio_only, rejected, deadline);
            if (located.state != State::Done || located.location.status != OpenVerifyLocation::Status::Found) break;
            std::vector<OpenVerifyRucioCandidate> copies;
            const auto add = [&](const OpenVerifyCopy& copy) {
                auto& candidate = copies.emplace_back();
                candidate.host = BracketIpv6Host(NormalizeHostForXrdCl(copy.host));
                candidate.port = copy.port;
                candidate.pfn = copy.pfn;
                candidate.rse = copy.rse;
            };
            add(located.location);
            for (const auto& copy : located.location.others) add(copy);
            m_rucio.Order(copies, OpenVerifyClientAddress(client));
            for (const auto& copy : copies) {
                if (locator_sites_tried == kMaxLocatorSites) break;
                ++locator_sites_tried;
                tryCopy("locator", copy.host, copy.port, copy.pfn);
                if (!accepted) continue;
                if (fallback.trace) fallback.gateway = copy.host + ":" + std::to_string(copy.port);
                break;
            }
            if (!accepted) {
                m_locate->Forget(pathStr, rucio_only);
                located.location.status = OpenVerifyLocation::Status::Unknown;  // for the comparison with cmsd
            }
        }
        if (located.state == State::Running) {
            error.setErrInfo(0, "looking for the file at the sites");
            rc = kLocatorRetrySeconds;
        }
    }
    if (use_locator && !accepted) {
        // The checks can take longer than their results are kept, so the first ones may have expired.
        for (const auto& key : failed_checks) m_cache.PutNegativeUnlessPositive(key, kFailedCheckTTL);
    }
    const bool locator_wait = use_locator && !accepted && rc > 0;
    m_found_by_locator = accepted_from_locator;

    if (rucio_only && !accepted && !locator_wait) {
        // A finished search counts as a clear answer, also if it is "unknown". Some site nearly always fails to
        // answer, so otherwise a missing file would never give a 404.
        const bool search_failed = use_locator && located.state != OpenVerifyLocateService::Answer::State::Done;
        SetHttpError(error, fallback.status, m_static_redirect.Applies(fileName, opaque), search_failed,
                     locator_sites_tried > 0);
    }
    if (m_locate_only) return accepted ? SFS_REDIRECT : locator_wait ? rc : SFS_ERROR;

    // --- cmsd fallback (base OFS) ---------------------------------------------
    // Fresh attempt budget for cmsd (Rucio failures still feed tried=).
    if (!accepted) {
        retry_count = 0;
        cmsd_sites_tried = 0;
        retry = true;
    } else {
        retry = false;
    }

    auto noteTerminal = [&](OpenVerifyFinish finish) {
        const OpenVerifyTerminal term =
            ClassifyOpenTerminal(finish, accepted_from_rucio, accepted_from_xrootd, accepted_from_skip, accept_kind,
                                 m_observe, retry_count, max_retries, accepted_from_locator);
        fallback.Finish(m_metrics, m_log, pathStr, term, cmsd_sites_tried, client, opaque);
        m_metrics.RecordOpenOutcome(term.outcome);
        if (use_locator) {
            if (finish != OpenVerifyFinish::LocatorWait) {
                m_locate->Compare(located, pathStr, rucio_only, fallback.status, term.outcome, fallback.gateway,
                                  fallback.data_server);
            }
        } else if (m_locate) {
            m_locate->Submit(pathStr, rucio_only, fallback.status, term.outcome, fallback.gateway,
                             fallback.data_server);
        }
        if (term.record_retry_exhausted) m_metrics.RecordOpenRetryExhausted();
        if (term.record_location) m_metrics.RecordLocationSource(term.source, term.disposition);
        if (term.record_accept) {
            const int attempt = accepted_from_rucio                            ? rucio_sites_tried
                                : accepted_from_locator                        ? locator_sites_tried
                                : (accepted_from_xrootd || accepted_from_skip) ? 1
                                                                               : cmsd_sites_tried;
            m_metrics.RecordOpenAccepted(attempt, term.source, term.disposition);
        }
        if (term.record_static_fallback) m_metrics.RecordStaticFallback("transit");
    };

    if (locator_wait) {
        noteTerminal(OpenVerifyFinish::LocatorWait);
        return rc;
    }
    if (rucio_only && !accepted) {
        noteTerminal(OpenVerifyFinish::HttpRefused);
        return SFS_ERROR;
    }

    if (no_other_source) {
        // XrdCl does not ask another redirector after this error, and XRootD does not replace it with its static
        // redirect, as it does for ENOENT.
        error.setErrInfo(EADDRNOTAVAIL, "no other site has a copy of the file");
        noteTerminal(OpenVerifyFinish::NoOtherSource);
        return SFS_ERROR;
    }

    while (retry && retry_count < max_retries) {
        // if max_retries exhausts and open_verify fail on all of them
        // currently we return the last redirect, thus only performing a best effort verify
        // another approach is we change this and return SFS_ERROR instead

        // cmsd locate needs tried= (client CGI + failed Rucio/cmsd hops) to return the next site.
        std::string opaque_str = MergeTriedOpaque(opaque, tried_hosts, m_observe);

        if (debug && retry_count > 0) m_log.Emsg(" DEBUG", "openverify cmsd retry", pathStr.c_str());

        rc = m_wrapped->open(pathStr.c_str(), openMode, createMode, client, opaque_str.c_str());

        // SFS_STALL: pass through to the protocol layer (kXR_wait for root; Bridge
        // redrive for HTTP). Do not sleep here — that holds an open worker for the
        // stall duration and prevents the client/bridge from owning the delay.
        if (rc > 0) {
            m_metrics.RecordCmsdStall(rc);
            noteTerminal(OpenVerifyFinish::Stall);
            return rc;
        }
        retry_count++;

        if (rc != SFS_REDIRECT) {
            if (rc == SFS_ERROR) {
                int ecode = 0;
                m_wrapped->error.getErrText(ecode);
                const bool miss = ecode == -ENOENT || ecode == ENOENT;
                // XRootD turns this error into its static redirect after open() returns.
                // It matches the path and tried= from the client, not our edited ones.
                if (miss && m_static_redirect.Applies(fileName, opaque)) {
                    accepted = true;
                    accepted_from_xrootd = true;
                }
                if (!miss || debug) {
                    const std::string msg = "ecode=" + std::to_string(ecode) + " path=" + pathStr;
                    m_log.Emsg(miss ? " DEBUG" : " WARN", "openverify cmsd_error", msg.c_str());
                }
            }
            break;
        }

        OpenVerifyMetrics::RedirectTimer hop(m_metrics);

        int port;
        const char* host = m_wrapped->error.getErrText(port);
        std::string hostStr = host ? host : "";
        hostStr = NormalizeHostForXrdCl(hostStr);
        int portVal = (port >= 0) ? port : -1;

        // Configured skip: cmsd located a next hop; do not verify-open it from here.
        // SAM AAA `/store/test/xrootd/<SITE>/...` is a TFC pin, not a DID — probing
        // the regional with the global host cert hammers the federation (see docs/sam-aaa.md).
        if (!skip_reason.empty()) {
            hop.Passthrough();
            accepted = true;
            accepted_from_skip = true;
            retry = false;
            m_metrics.RecordSkipPrefix(skip_reason);
            break;
        }

        ++cmsd_sites_tried;

        std::string verify_path = pathStr;
        std::string redirect_scheme;
        if (port < 0 && hostStr.find("://") != std::string::npos) {
            // Full-URL redirect: the client will open that URL, including its
            // scheme and path. Probe that endpoint. An unparseable URL is passed
            // through rather than turned into root://root://...
            const auto parts = OpenVerifyUrl::DescribeRedirect(hostStr, port);
            if (parts.host.empty()) {
                hop.Passthrough();
                accepted = true;
                retry = false;
                m_log.Emsg(" WARN", "openverify unparsed redirect", pathStr.c_str());
                break;
            }
            hostStr = NormalizeHostForXrdCl(parts.host);
            portVal = parts.port;
            redirect_scheme = parts.scheme;
            // No path in the URL means the client opens "/". Do not keep the inbound LFN.
            verify_path = OpenVerifyUrl::VerifyPathForRedirect(pathStr, parts, true);
        }
        hostStr = BracketIpv6Host(hostStr);
        std::string hostPort = (portVal < 0) ? hostStr : (hostStr + ":" + std::to_string(portVal));

        const auto key = MakeOpenVerifyCacheKey(verify_path, hostStr, portVal,
                                                redirect_scheme.empty() ? http_scheme : redirect_scheme);
        // Host-only direct-server rewrite drops the URL path. Skip it when the
        // client would then open a different path from the one we probed.
        const bool direct_same_path = m_direct_server && SameVerifyPath(pathStr, verify_path);
        const auto cached = m_cache.Get(key);

        // Verify probe: opaque only for bearer extraction (not forwarded onto the URL).
        // tried= already did its job on m_wrapped->open above.
        const char* verify_opaque = opaque;

        switch (cached.status) {
            case OpenVerifyCache::Status::Miss: {
                if (!m_observe && m_host_reliability.AvoidSite(hostStr, portVal)) {
                    addTried(hostPort, fallback.cmsd_added);
                    hop.Avoided("quarantine");
                    break;
                }
                m_metrics.RecordCacheMiss();
                const auto verify_result = m_single_flight.Run(key, hostStr, portVal, [&]() {
                    std::string final_host;
                    int final_port = -1;
                    std::string fail_stage;
                    const auto st = open_verify(key, verify_opaque, client, OpenVerifyTimeoutSeconds(), &final_host,
                                                &final_port, &fail_stage);
                    if (st.IsOK()) {
                        m_metrics.RecordVerifySuccess("cmsd", hostStr, portVal, KeyIsHttp(key));
                        m_host_reliability.RecordVerifySuccess(hostStr, portVal);
                        m_cache.PutPositive(key, std::chrono::seconds(120), std::move(final_host), final_port);
                    } else {
                        const std::string failure_reason =
                            st.GetErrorMessage().empty() ? "openverify_failure" : st.GetErrorMessage();
                        m_metrics.RecordVerifyFailure("cmsd", hostStr, portVal, KeyIsHttp(key), failure_reason);
                        if (debug) {
                            LogOpenVerifyFail(m_log, "cmsd", hostPort, failure_reason, pathStr, fail_stage);
                        }
                        if (OpenVerifyFailureAffectsSiteHealth(failure_reason)) {
                            m_host_reliability.RecordVerifyFailure(hostStr, portVal);
                        }
                        // A refused cleartext probe was not a result for this URL.
                        if (failure_reason != "openverify_cleartext_bearer") {
                            m_cache.PutNegative(key, JitteredNegativeTTL(15));
                        }
                    }
                    return st;
                }, OpenVerifySingleFlight::Source::Cmsd);

                FinishVerifyHop(hop, verify_result);
                if (verify_result.IsOK()) {
                    accepted = true;
                    accepted_from_rucio = false;
                    accept_kind = "verified";
                    retry = false;
                    // Leader and followers both read the DS from cache after put.
                    const auto after = m_cache.Get(key);
                    noteCmsdServer(after.final_host, after.final_port);
                    MaybeRewriteRedirectToFinalServer(error, direct_same_path, after.final_host, after.final_port);
                } else if (IsQueueCapacityReject(verify_result)) {
                    // FIFO congestion or cmsd limit: do not tried= / EWMA this site. Pass through
                    // the current cmsd redirect. Not a verified accept.
                    accepted = true;
                    accepted_from_rucio = false;
                    accept_kind = "unverified";
                    retry = false;
                } else if (IsCleartextBearerReject(verify_result)) {
                    accepted = true;
                    accepted_from_rucio = false;
                    accept_kind = "unverified";
                    retry = false;
                } else {
                    addTried(hostPort, fallback.cmsd_added);
                }
                break;
            }
            case OpenVerifyCache::Status::Positive:
                hop.CacheHitPositive();
                accepted = true;
                accepted_from_rucio = false;
                accept_kind = "cache";
                noteCmsdServer(cached.final_host, cached.final_port);
                MaybeRewriteRedirectToFinalServer(error, direct_same_path, cached.final_host, cached.final_port);
                retry = false;
                break;
            case OpenVerifyCache::Status::Negative:
                hop.CacheHitNegative(/*count_as_avoided=*/!m_observe);
                addTried(hostPort, fallback.cmsd_added);
                break;
        }
        // On exhaustion the last redirect still goes to the client, without a checked recovery.
        if (accepted || (fallback.trace && retry_count == max_retries)) fallback.gateway = std::move(hostPort);
    }

    OpenVerifyFinish finish = OpenVerifyFinish::Other;
    if (accepted) {
        finish = OpenVerifyFinish::Accepted;
    } else if (rc == SFS_REDIRECT) {
        finish = OpenVerifyFinish::Redirect;
    } else if (rc == SFS_ERROR) {
        finish = OpenVerifyFinish::Error;
    } else if (rc == SFS_OK) {
        finish = OpenVerifyFinish::Ok;
    } else if (rc > 0) {
        finish = OpenVerifyFinish::Stall;
    }
    noteTerminal(finish);
    if (accepted && (accepted_from_rucio || accepted_from_locator)) {
        rc = SFS_REDIRECT;
    } else if (!accepted && !m_observe && rc == SFS_REDIRECT && retry_count >= max_retries) {
        std::string msg = std::string("path=") + pathStr + " last=" + HostPortFromErrInfo(error);
        m_log.Emsg(" WARN", "openverify cmsd_exhausted", msg.c_str());
    }

    return rc;
}

int OpenVerifyFile::close() { return m_wrapped->close(); }

int OpenVerifyFile::checkpoint(cpAct act, struct iov* range, int n) { return m_wrapped->checkpoint(act, range, n); }

int OpenVerifyFile::fctl(const int cmd, const char* args, XrdOucErrInfo& out_error) {
    return m_wrapped->fctl(cmd, args, out_error);
}

const char* OpenVerifyFile::FName() { return m_wrapped->FName(); }

int OpenVerifyFile::getMmap(void** Addr, off_t& Size) { return m_wrapped->getMmap(Addr, Size); }

XrdSfsXferSize OpenVerifyFile::pgRead(XrdSfsFileOffset offset, char* buffer, XrdSfsXferSize rdlen, uint32_t* csvec,
                                      uint64_t opts) {
    return m_wrapped->pgRead(offset, buffer, rdlen, csvec, opts);
}

XrdSfsXferSize OpenVerifyFile::pgRead(XrdSfsAio* aioparm, uint64_t opts) { return m_wrapped->pgRead(aioparm, opts); }

XrdSfsXferSize OpenVerifyFile::pgWrite(XrdSfsFileOffset offset, char* buffer, XrdSfsXferSize rdlen, uint32_t* csvec,
                                       uint64_t opts) {
    return m_wrapped->pgWrite(offset, buffer, rdlen, csvec, opts);
}

XrdSfsXferSize OpenVerifyFile::pgWrite(XrdSfsAio* aioparm, uint64_t opts) { return m_wrapped->pgWrite(aioparm, opts); }

int OpenVerifyFile::read(XrdSfsFileOffset fileOffset, XrdSfsXferSize amount) {
    return m_wrapped->read(fileOffset, amount);
}

XrdSfsXferSize OpenVerifyFile::read(XrdSfsFileOffset fileOffset, char* buffer, XrdSfsXferSize buffer_size) {
    return m_wrapped->read(fileOffset, buffer, buffer_size);
}

int OpenVerifyFile::read(XrdSfsAio* aioparm) { return m_wrapped->read(aioparm); }

XrdSfsXferSize OpenVerifyFile::write(XrdSfsFileOffset fileOffset, const char* buffer, XrdSfsXferSize buffer_size) {
    return m_wrapped->write(fileOffset, buffer, buffer_size);
}

int OpenVerifyFile::write(XrdSfsAio* aioparm) { return m_wrapped->write(aioparm); }

int OpenVerifyFile::sync() { return m_wrapped->sync(); }

int OpenVerifyFile::sync(XrdSfsAio* aiop) { return m_wrapped->sync(aiop); }

int OpenVerifyFile::stat(struct stat* buf) { return m_wrapped->stat(buf); }

int OpenVerifyFile::truncate(XrdSfsFileOffset fileOffset) { return m_wrapped->truncate(fileOffset); }

int OpenVerifyFile::getCXinfo(char cxtype[4], int& cxrsz) { return m_wrapped->getCXinfo(cxtype, cxrsz); }

int OpenVerifyFile::SendData(XrdSfsDio* sfDio, XrdSfsFileOffset offset, XrdSfsXferSize size) {
    return m_wrapped->SendData(sfDio, offset, size);
}
