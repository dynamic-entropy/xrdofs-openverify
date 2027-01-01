#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>

#include "OpenVerifyUrl.hh"
#include "XrdCl/XrdClDefaultEnv.hh"
#include "XrdOfsOpenVerify.hh"
#include "XrdOuc/XrdOucTList.hh"

namespace {

bool OpenVerifyObserveModeEnabled() {
    const char* p = std::getenv("XRD_OPENVERIFY_OBSERVE");
    return p && std::strcmp(p, "1") == 0;
}

bool OpenVerifyDirectServerEnabled() {
    const char* p = std::getenv("XRD_OPENVERIFY_DIRECT_SERVER");
    return p && std::strcmp(p, "1") == 0;
}

}  // namespace

OpenVerifyFileSystem* ofs = nullptr;

int RecordOpenVerifyRequest(OpenVerifyMetrics& metrics, OpenVerifyRequest request, const char* path, int rc,
                            XrdOucErrInfo& error) {
    auto result = OpenVerifyRequestResult::Ok;
    if (rc > 0) {
        result = OpenVerifyRequestResult::Stall;
    } else if (rc == SFS_REDIRECT) {
        result = OpenVerifyRequestResult::Redirect;
    } else if (rc == SFS_ERROR) {
        const int ecode = error.getErrInfo();
        result = ecode == ENOENT || ecode == -ENOENT ? OpenVerifyRequestResult::Enoent : OpenVerifyRequestResult::Error;
    }
    metrics.RecordRequest(request, result, OpenVerifyUrl::CmsLfnFromPath(path ? path : ""));
    return rc;
}

void OpenVerifyFileSystem::Configure() {
    const char* cert = std::getenv("XRD_OPENVERIFY_CERT");
    const char* key = std::getenv("XRD_OPENVERIFY_KEY");
    const bool haveCert = cert && *cert;
    const bool haveKey = key && *key;

    if (haveCert != haveKey) {
        m_log.Emsg(" WARN",
                   "openverify: XRD_OPENVERIFY_CERT and XRD_OPENVERIFY_KEY must both be set; ignoring incomplete pair");
        return;
    }
    if (!haveCert) {
        m_log.Emsg(" INFO",
                   "openverify: XRD_OPENVERIFY_CERT/KEY not set; no-token verifies use default XrdCl credentials");
        return;
    }

    m_ov_cert = cert;
    m_ov_key = key;

    // HTTPS outbound opens ignore xrd.gsiusr* CGI and use XrdCl DefaultEnv only.
    if (XrdCl::Env* env = XrdCl::DefaultEnv::GetEnv()) {
        env->PutString("HttpClientCertFile", m_ov_cert);
        env->PutString("HttpClientKeyFile", m_ov_key);
    }

    m_log.Emsg(" INFO", "openverify: service X.509 credentials configured");
}

OpenVerifyFileSystem::OpenVerifyFileSystem(XrdSfsFileSystem* nativeFS, XrdSysLogger* Logger, const char* configFn,
                                           XrdOucEnv* envP)
    : m_next_sfs(nativeFS),
      m_log(0, "ofs_plugin"),
      m_config(configFn),
      m_env(envP),
      m_rucio(m_log),
      m_observe(OpenVerifyObserveModeEnabled()),
      m_direct_server(OpenVerifyDirectServerEnabled()) {
    m_log.logger(Logger);
    m_log.Emsg(" INFO", "*** XrdOfsOpenVerify Initialised ****");
    if (m_observe) {
        m_log.Emsg(" INFO",
                   "openverify observe mode (XRD_OPENVERIFY_OBSERVE): verify on cache miss, "
                   "no Rucio, no tried=, no retry; cmsd redirect unchanged");
        if (m_rucio.Enabled()) {
            m_log.Emsg(" INFO", "openverify observe mode: XRD_OPENVERIFY_RUCIO ignored; cmsd locate only");
        }
    }
    if (m_direct_server) {
        m_log.Emsg(" INFO",
                   "openverify direct server (XRD_OPENVERIFY_DIRECT_SERVER): rewrite accepted redirects to "
                   "verified data-server host:port (cmsd path only; unsafe for EOS FST)");
    }
    const char* skip_spec = std::getenv("XRD_OPENVERIFY_SKIP_PREFIX");
    m_skip_prefixes = OpenVerifyRucioParseIgnorePrefixes(skip_spec ? skip_spec : "");
    if (!m_skip_prefixes.empty()) {
        std::string joined;
        for (size_t i = 0; i < m_skip_prefixes.size(); ++i) {
            if (i) joined += ",";
            joined += m_skip_prefixes[i];
        }
        const std::string msg =
            std::string("openverify skip_prefix=") + joined + " (no rucio, no verify; cmsd redirect passthrough)";
        m_log.Emsg(" INFO", msg.c_str());
    }
    m_static_redirect.Load(m_config, m_log);
    m_rucio.LogConfig();
    m_rucio.SetMetrics(&m_metrics);
    const std::string health_cfg = m_host_reliability.ConfigSummary();
    m_log.Emsg(" INFO", health_cfg.c_str());
    // After a failed connection, XrdCl returns the same error for 30 minutes without a new attempt. Make that
    // shorter than the time between two probes of a quarantined site, so that a site that is back is noticed.
    // XRD_STREAMERRORWINDOW has priority.
    XrdCl::DefaultEnv::GetEnv()->PutInt("StreamErrorWindow",
                                        static_cast<int>(m_host_reliability.GetConfig().probe_cooldown.count() / 2));
    m_host_reliability.SetEventLog([this](const char* msg) { m_log.Emsg(" WARN", msg); });
    Configure();
    m_metrics.SetSiteSource(&m_host_reliability);
    m_cache.StartExpiryThread();
    // Observe mode does not ask Rucio, so it does not know which files are missing there.
    if (!m_observe) {
        const char* ca_dir = std::getenv("X509_CERT_DIR");
        m_locate = OpenVerifyLocateService::FromEnv(
            m_log, m_metrics, m_rucio,
            {m_ov_cert, m_ov_key, ca_dir && *ca_dir ? ca_dir : "/etc/grid-security/certificates"});
    }
}

XrdSfsDirectory* OpenVerifyFileSystem::newDir(char* user, int monid) {
    return Wrap(std::unique_ptr<XrdSfsDirectory>(m_next_sfs->newDir(user, monid)));
}

XrdSfsDirectory* OpenVerifyFileSystem::newDir(XrdOucErrInfo& einfo) {
    return Wrap(std::unique_ptr<XrdSfsDirectory>(m_next_sfs->newDir(einfo)));
}

XrdSfsDirectory* OpenVerifyFileSystem::Wrap(std::unique_ptr<XrdSfsDirectory> dir) {
    return dir ? new OpenVerifyDirectory(std::move(dir), m_metrics) : nullptr;
}

OpenVerifyFile* OpenVerifyFileSystem::Wrap(std::unique_ptr<XrdSfsFile> f) {
    if (!f) return nullptr;
    return new OpenVerifyFile(std::move(f), m_log, m_cache, m_metrics, m_single_flight, m_host_reliability, m_rucio,
                              m_observe, m_direct_server, m_ov_cert, m_ov_key, m_skip_prefixes, m_static_redirect,
                              m_locate.get());
}

XrdSfsFile* OpenVerifyFileSystem::newFile(char* user, int monid) {
    std::unique_ptr<XrdSfsFile> f(m_next_sfs->newFile(user, monid));
    if (!f) {
        m_log.Emsg(" ERROR", "openverify newFile: underlying newFile returned null");
        return nullptr;
    }
    return Wrap(std::move(f));
}

// XrdSfsFileSystem::newFile(XrdOucErrInfo&) defaults to returning null and the
// header says a wrapper must implement it. Forwarding unwrapped would skip verify
// for every caller that uses the ErrInfo constructor (backward propagation).
XrdSfsFile* OpenVerifyFileSystem::newFile(XrdOucErrInfo& einfo) {
    std::unique_ptr<XrdSfsFile> f(m_next_sfs->newFile(einfo));
    if (!f) {
        m_log.Emsg(" ERROR", "openverify newFile(einfo): underlying newFile returned null");
        return nullptr;
    }
    return Wrap(std::move(f));
}

int OpenVerifyFileSystem::chksum(csFunc Func, const char* csName, const char* path, XrdOucErrInfo& eInfo,
                                 const XrdSecEntity* client, const char* opaque) {
    if (Func != csSize && RucioOnly(client)) {
        return LocateForHttp(OpenVerifyRequest::Checksum, path, eInfo, client, opaque);
    }
    const int rc = m_next_sfs->chksum(Func, csName, path, eInfo, client, opaque);
    // csSize only asks for the length of a checksum type.
    return Func == csSize ? rc : Count(OpenVerifyRequest::Checksum, path, rc, eInfo);
}

int OpenVerifyFileSystem::chmod(const char* path, XrdSfsMode mode, XrdOucErrInfo& eInfo, const XrdSecEntity* client,
                                const char* opaque) {
    if (RucioOnly(client)) return RefuseHttpWrite(path, eInfo);
    const int rc = m_next_sfs->chmod(path, mode, eInfo, client, opaque);
    return Count(OpenVerifyRequest::Modify, path, rc, eInfo);
}

void OpenVerifyFileSystem::Connect(const XrdSecEntity* client) { m_next_sfs->Connect(client); }

void OpenVerifyFileSystem::Disc(const XrdSecEntity* client) { m_next_sfs->Disc(client); }

void OpenVerifyFileSystem::EnvInfo(XrdOucEnv* envP) { m_next_sfs->EnvInfo(envP); }

int OpenVerifyFileSystem::exists(const char* path, XrdSfsFileExistence& eFlag, XrdOucErrInfo& eInfo,
                                 const XrdSecEntity* client, const char* opaque) {
    if (RucioOnly(client)) return LocateForHttp(OpenVerifyRequest::Stat, path, eInfo, client, opaque);
    const int rc = m_next_sfs->exists(path, eFlag, eInfo, client, opaque);
    return Count(OpenVerifyRequest::Stat, path, rc, eInfo);
}

int OpenVerifyFileSystem::FAttr(XrdSfsFACtl* faReq, XrdOucErrInfo& eInfo, const XrdSecEntity* client) {
    const int rc = m_next_sfs->FAttr(faReq, eInfo, client);
    // XRootD passes no request at startup, to ask if xattrs are supported. The path is in
    // XrdSfsFAttr.hh, which xrootd-devel does not install, so the namespace is "other".
    return faReq ? Count(OpenVerifyRequest::Xattr, nullptr, rc, eInfo) : rc;
}

int OpenVerifyFileSystem::FSctl(const int cmd, XrdSfsFSctl& args, XrdOucErrInfo& eInfo, const XrdSecEntity* client) {
    const int rc = m_next_sfs->FSctl(cmd, args, eInfo, client);
    return Count(OpenVerifyRequest::Plugin, nullptr, rc, eInfo);
}

int OpenVerifyFileSystem::fsctl(const int cmd, const char* args, XrdOucErrInfo& eInfo, const XrdSecEntity* client) {
    const int rc = m_next_sfs->fsctl(cmd, args, eInfo, client);
    switch (cmd & SFS_FSCTL_CMD) {
        case SFS_FSCTL_LOCATE:
            return Count(OpenVerifyRequest::Locate, args, rc, eInfo);
        case SFS_FSCTL_STATFS:
        case SFS_FSCTL_STATLS:
            return Count(OpenVerifyRequest::Statfs, args, rc, eInfo);
        case SFS_FSCTL_STATXA:
            return Count(OpenVerifyRequest::Xattr, args, rc, eInfo);
        default:
            return rc;  // SFS_FSCTL_STATCC reads local state
    }
}

int OpenVerifyFileSystem::getChkPSize() { return m_next_sfs->getChkPSize(); }

int OpenVerifyFileSystem::getStats(char* buff, int blen) { return m_next_sfs->getStats(buff, blen); }

const char* OpenVerifyFileSystem::getVersion() { return XrdVERSION; }

int OpenVerifyFileSystem::gpFile(gpfFunc& gpAct, XrdSfsGPFile& gpReq, XrdOucErrInfo& eInfo,
                                 const XrdSecEntity* client) {
    return m_next_sfs->gpFile(gpAct, gpReq, eInfo, client);
}

int OpenVerifyFileSystem::mkdir(const char* path, XrdSfsMode mode, XrdOucErrInfo& eInfo, const XrdSecEntity* client,
                                const char* opaque) {
    if (RucioOnly(client)) return RefuseHttpWrite(path, eInfo);
    const int rc = m_next_sfs->mkdir(path, mode, eInfo, client, opaque);
    return Count(OpenVerifyRequest::Modify, path, rc, eInfo);
}

int OpenVerifyFileSystem::prepare(XrdSfsPrep& pargs, XrdOucErrInfo& eInfo, const XrdSecEntity* client) {
    const int rc = m_next_sfs->prepare(pargs, eInfo, client);
    return Count(OpenVerifyRequest::Prepare, pargs.paths ? pargs.paths->text : nullptr, rc, eInfo);
}

int OpenVerifyFileSystem::rem(const char* path, XrdOucErrInfo& eInfo, const XrdSecEntity* client, const char* opaque) {
    if (RucioOnly(client)) return RefuseHttpWrite(path, eInfo);
    const int rc = m_next_sfs->rem(path, eInfo, client, opaque);
    return Count(OpenVerifyRequest::Modify, path, rc, eInfo);
}

int OpenVerifyFileSystem::remdir(const char* path, XrdOucErrInfo& eInfo, const XrdSecEntity* client,
                                 const char* opaque) {
    if (RucioOnly(client)) return RefuseHttpWrite(path, eInfo);
    const int rc = m_next_sfs->remdir(path, eInfo, client, opaque);
    return Count(OpenVerifyRequest::Modify, path, rc, eInfo);
}

int OpenVerifyFileSystem::rename(const char* oPath, const char* nPath, XrdOucErrInfo& eInfo, const XrdSecEntity* client,
                                 const char* opaqueO, const char* opaqueN) {
    if (RucioOnly(client)) return RefuseHttpWrite(oPath, eInfo);
    const int rc = m_next_sfs->rename(oPath, nPath, eInfo, client, opaqueO, opaqueN);
    return Count(OpenVerifyRequest::Modify, oPath, rc, eInfo);
}

bool OpenVerifyFileSystem::RucioOnly(const XrdSecEntity* client) const {
    return OpenVerifyRucioOnly(m_rucio, m_observe, client);
}

int OpenVerifyFileSystem::LocateForHttp(OpenVerifyRequest request, const char* path, XrdOucErrInfo& eInfo,
                                        const XrdSecEntity* client, const char* opaque) {
    const int rc = LocateCopy(request, path, eInfo, client, opaque);
    if (rc == SFS_ERROR) {
        m_metrics.RecordRequest(request, OpenVerifyRequestResult::HttpRefused,
                                OpenVerifyUrl::CmsLfnFromPath(path ? path : ""));
    }
    return rc;
}

int OpenVerifyFileSystem::LocateCopy(OpenVerifyRequest request, const char* path, XrdOucErrInfo& eInfo,
                                     const XrdSecEntity* client, const char* opaque) {
    std::unique_ptr<XrdSfsFile> native(m_next_sfs->newFile(eInfo));
    if (!native) {
        eInfo.setErrInfo(ENOMEM, "cannot create a file object");
        return SFS_ERROR;
    }
    const std::unique_ptr<OpenVerifyFile> file(Wrap(std::move(native)));
    const int rc = file->Locate(path, client, opaque);
    if (rc != SFS_ERROR) {
        const auto result = rc != SFS_REDIRECT       ? OpenVerifyRequestResult::LocatorWait
                            : file->FoundByLocator() ? OpenVerifyRequestResult::Locator
                                                     : OpenVerifyRequestResult::Rucio;
        m_metrics.RecordRequest(request, result, OpenVerifyUrl::CmsLfnFromPath(path ? path : ""));
    }
    return rc;
}

int OpenVerifyFileSystem::RefuseHttpWrite(const char* path, XrdOucErrInfo& eInfo) {
    return OpenVerifyRefuseHttpWrite(m_metrics, OpenVerifyRequest::Modify, path, eInfo);
}

int OpenVerifyFileSystem::stat(const char* Name, struct stat* buf, XrdOucErrInfo& eInfo, const XrdSecEntity* client,
                               const char* opaque) {
    if (RucioOnly(client)) return LocateForHttp(OpenVerifyRequest::Stat, Name, eInfo, client, opaque);
    // The locator covers no path in observe mode. A directory or a file that is not found goes to cmsd.
    if (!m_observe && m_locate && m_locate->Covers(OpenVerifyUrl::CmsLfnFromPath(Name ? Name : ""))) {
        const int found = LocateCopy(OpenVerifyRequest::Stat, Name, eInfo, client, opaque);
        if (found != SFS_ERROR) return found;
        eInfo.setErrInfo(0, "");
    }
    const int rc = m_next_sfs->stat(Name, buf, eInfo, client, opaque);
    return Count(OpenVerifyRequest::Stat, Name, rc, eInfo);
}

int OpenVerifyFileSystem::stat(const char* path, mode_t& mode, XrdOucErrInfo& eInfo, const XrdSecEntity* client,
                               const char* opaque) {
    if (RucioOnly(client)) return LocateForHttp(OpenVerifyRequest::Stat, path, eInfo, client, opaque);
    const int rc = m_next_sfs->stat(path, mode, eInfo, client, opaque);
    return Count(OpenVerifyRequest::Stat, path, rc, eInfo);
}

int OpenVerifyFileSystem::truncate(const char* path, XrdSfsFileOffset fsize, XrdOucErrInfo& eInfo,
                                   const XrdSecEntity* client, const char* opaque) {
    if (RucioOnly(client)) return RefuseHttpWrite(path, eInfo);
    const int rc = m_next_sfs->truncate(path, fsize, eInfo, client, opaque);
    return Count(OpenVerifyRequest::Modify, path, rc, eInfo);
}

XrdVERSIONINFO(XrdSfsGetFileSystem2, OpenVerifyFileSystem);

extern "C" {
XrdSfsFileSystem* XrdSfsGetFileSystem2(XrdSfsFileSystem* nativeFS, XrdSysLogger* Logger, const char* configFn,
                                       XrdOucEnv* envP) {
    ofs = new OpenVerifyFileSystem(nativeFS, Logger, configFn, envP);
    return ofs;
}
}
