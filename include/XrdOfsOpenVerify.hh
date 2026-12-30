#ifndef __XRDOFSOPENVERIFY_H_
#define __XRDOFSOPENVERIFY_H_

#include <ctime>
#include <memory>
#include <string>
#include <vector>

#include "OpenVerifyCache.hh"
#include "OpenVerifyHostReliability.hh"
#include "OpenVerifyLocateService.hh"
#include "OpenVerifyMetrics.hh"
#include "OpenVerifyRucio.hh"
#include "OpenVerifySingleFlight.hh"
#include "OpenVerifyStaticRedirect.hh"
#include "XrdCl/XrdClXRootDResponses.hh"
#include "XrdOuc/XrdOucErrInfo.hh"
#include "XrdSec/XrdSecEntity.hh"
#include "XrdSfs/XrdSfsInterface.hh"
#include "XrdVersion.hh"

// Counts one request that the wrapped OFS answered. Returns rc.
int RecordOpenVerifyRequest(OpenVerifyMetrics& metrics, OpenVerifyRequest request, const char* path, int rc,
                            XrdOucErrInfo& error);

// True if a request may only use Rucio copies: an HTTP client, with Rucio on and not in observe mode.
bool OpenVerifyRucioOnly(const OpenVerifyRucio& rucio, bool observe, const XrdSecEntity* client);

// Counts and refuses a write request of an HTTP client. Returns SFS_ERROR.
int OpenVerifyRefuseHttpWrite(OpenVerifyMetrics& metrics, OpenVerifyRequest request, const char* path,
                              XrdOucErrInfo& error);

// Counts directory listings. Everything else goes to the wrapped directory.
class OpenVerifyDirectory : public XrdSfsDirectory {
   public:
    OpenVerifyDirectory(std::unique_ptr<XrdSfsDirectory> dir, OpenVerifyMetrics& metrics)
        : XrdSfsDirectory(*dir), m_wrapped(std::move(dir)), m_metrics(metrics) {}

    int open(const char* path, const XrdSecEntity* client = 0, const char* opaque = 0) override {
        const int rc = m_wrapped->open(path, client, opaque);
        return RecordOpenVerifyRequest(m_metrics, OpenVerifyRequest::Dirlist, path, rc, error);
    }
    const char* nextEntry() override { return m_wrapped->nextEntry(); }
    int close() override { return m_wrapped->close(); }
    const char* FName() override { return m_wrapped->FName(); }
    int autoStat(struct stat* buf) override { return m_wrapped->autoStat(buf); }

   private:
    std::unique_ptr<XrdSfsDirectory> m_wrapped;
    OpenVerifyMetrics& m_metrics;
};

class OpenVerifyFile;

class OpenVerifyFileSystem : public XrdSfsFileSystem {
   public:
    XrdSfsDirectory* newDir(char* user = 0, int monid = 0) override;

    XrdSfsDirectory* newDir(XrdOucErrInfo& einfo) override;

    XrdSfsFile* newFile(char* user = 0, int monid = 0) override;

    XrdSfsFile* newFile(XrdOucErrInfo& einfo) override;

    int chksum(csFunc Func, const char* csName, const char* path, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0,
               const char* opaque = 0) override;

    int chmod(const char* path, XrdSfsMode mode, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0,
              const char* opaque = 0) override;

    void Connect(const XrdSecEntity* client = 0) override;

    void Disc(const XrdSecEntity* client = 0) override;

    void EnvInfo(XrdOucEnv* envP) override;

    int exists(const char* path, XrdSfsFileExistence& eFlag, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0,
               const char* opaque = 0) override;

    int FAttr(XrdSfsFACtl* faReq, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0) override;

    int FSctl(const int cmd, XrdSfsFSctl& args, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0) override;

    int fsctl(const int cmd, const char* args, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0) override;

    int getChkPSize() override;

    int getStats(char* buff, int blen) override;

    const char* getVersion() override;

    int gpFile(gpfFunc& gpAct, XrdSfsGPFile& gpReq, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0) override;

    int mkdir(const char* path, XrdSfsMode mode, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0,
              const char* opaque = 0) override;

    int prepare(XrdSfsPrep& pargs, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0) override;

    int rem(const char* path, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0, const char* opaque = 0) override;

    int remdir(const char* path, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0, const char* opaque = 0) override;

    int rename(const char* oPath, const char* nPath, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0,
               const char* opaqueO = 0, const char* opaqueN = 0) override;

    int stat(const char* Name, struct stat* buf, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0,
             const char* opaque = 0) override;

    int stat(const char* path, mode_t& mode, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0,
             const char* opaque = 0) override;

    int truncate(const char* path, XrdSfsFileOffset fsize, XrdOucErrInfo& eInfo, const XrdSecEntity* client = 0,
                 const char* opaque = 0) override;

    OpenVerifyFileSystem(XrdSfsFileSystem* nativeFS, XrdSysLogger* Logger, const char* configFn, XrdOucEnv* envP);

    XrdSfsFileSystem* m_next_sfs;
    XrdSysError m_log;
    const char* m_config;
    XrdOucEnv* m_env;
    // Declared before m_metrics. Members are destroyed in reverse order, and
    // ~OpenVerifyMetrics joins the flush thread then snapshots site health.
    OpenVerifyHostReliability m_host_reliability;
    OpenVerifyMetrics m_metrics;
    OpenVerifyCache m_cache;
    OpenVerifySingleFlight m_single_flight{m_metrics};
    OpenVerifyRucio m_rucio;
    const bool m_observe;
    // When true, rewrite accepted SFS_REDIRECT host/port to the verified data server
    // (XRD_OPENVERIFY_DIRECT_SERVER=1). cmsd path only — do not use for EOS FSTs.
    const bool m_direct_server;
    // XRD_OPENVERIFY_SKIP_PREFIX: no Rucio, no verify; cmsd redirect is passed through.
    std::vector<std::string> m_skip_prefixes;
    // xrootd.redirect ... ? <path> rules, applied by XRootD after an ENOENT from open().
    OpenVerifyStaticRedirect m_static_redirect;

    std::string m_ov_cert;
    std::string m_ov_key;
    // Null unless XRD_OPENVERIFY_LOCATE is shadow or live. Last, because its threads use the members above.
    std::unique_ptr<OpenVerifyLocateService> m_locate;

   private:
    void Configure();
    OpenVerifyFile* Wrap(std::unique_ptr<XrdSfsFile> f);
    // HTTP does not work through AAA, so HTTP clients only get Rucio copies and cmsd is not asked.
    bool RucioOnly(const XrdSecEntity* client) const;
    // Redirects to a checked copy from Rucio or the locator, or asks the client to come back. SFS_ERROR if
    // there is none. Does not ask cmsd.
    int LocateCopy(OpenVerifyRequest request, const char* path, XrdOucErrInfo& eInfo, const XrdSecEntity* client,
                   const char* opaque);
    // The same for HTTP clients. Counts a failure as refused.
    int LocateForHttp(OpenVerifyRequest request, const char* path, XrdOucErrInfo& eInfo, const XrdSecEntity* client,
                      const char* opaque);
    // Refuse a request that changes a file or directory.
    int RefuseHttpWrite(const char* path, XrdOucErrInfo& eInfo);
    XrdSfsDirectory* Wrap(std::unique_ptr<XrdSfsDirectory> dir);
    int Count(OpenVerifyRequest request, const char* path, int rc, XrdOucErrInfo& error) {
        return RecordOpenVerifyRequest(m_metrics, request, path, rc, error);
    }
};

class OpenVerifyFile : public XrdSfsFile {
   public:
    int open(const char* fileName, XrdSfsFileOpenMode openMode, mode_t createMode, const XrdSecEntity* client,
             const char* opaque = 0) override;

    // For HTTP clients: only looks for a checked Rucio copy. Returns SFS_REDIRECT with the target
    // in `error`, or SFS_ERROR if there is none. Does not count as an open.
    int Locate(const char* fileName, const XrdSecEntity* client, const char* opaque);
    // True if the last Locate() was answered by the locator and not by Rucio.
    bool FoundByLocator() const { return m_found_by_locator; }

    int close() override;

    int checkpoint(cpAct act, struct iov* range = 0, int n = 0) override;

    int fctl(const int cmd, const char* args, XrdOucErrInfo& out_error) override;

    const char* FName() override;

    int getMmap(void** Addr, off_t& Size) override;

    XrdSfsXferSize pgRead(XrdSfsFileOffset offset, char* buffer, XrdSfsXferSize rdlen, uint32_t* csvec,
                          uint64_t opts = 0) override;

    XrdSfsXferSize pgRead(XrdSfsAio* aioparm, uint64_t opts = 0) override;

    XrdSfsXferSize pgWrite(XrdSfsFileOffset offset, char* buffer, XrdSfsXferSize rdlen, uint32_t* csvec,
                           uint64_t opts = 0) override;

    XrdSfsXferSize pgWrite(XrdSfsAio* aioparm, uint64_t opts = 0) override;

    int read(XrdSfsFileOffset fileOffset, XrdSfsXferSize amount) override;

    XrdSfsXferSize read(XrdSfsFileOffset fileOffset, char* buffer, XrdSfsXferSize buffer_size) override;

    int read(XrdSfsAio* aioparm) override;

    XrdSfsXferSize write(XrdSfsFileOffset fileOffset, const char* buffer, XrdSfsXferSize buffer_size) override;

    int write(XrdSfsAio* aioparm) override;

    int sync() override;

    int sync(XrdSfsAio* aiop) override;

    int stat(struct stat* buf) override;

    int truncate(XrdSfsFileOffset fileOffset) override;

    int getCXinfo(char cxtype[4], int& cxrsz) override;

    int SendData(XrdSfsDio* sfDio, XrdSfsFileOffset offset, XrdSfsXferSize size) override;

    OpenVerifyFile(std::unique_ptr<XrdSfsFile> wrapF, XrdSysError& log, OpenVerifyCache& cache,
                   OpenVerifyMetrics& metrics, OpenVerifySingleFlight& single_flight,
                   OpenVerifyHostReliability& host_reliability, OpenVerifyRucio& rucio, bool observe,
                   bool direct_server, std::string ov_cert, std::string ov_key, std::vector<std::string> skip_prefixes,
                   const OpenVerifyStaticRedirect& static_redirect, OpenVerifyLocateService* locate = nullptr);

    std::unique_ptr<XrdSfsFile> m_wrapped;
    XrdSysError& m_log;
    OpenVerifyCache& m_cache;
    OpenVerifyMetrics& m_metrics;
    OpenVerifySingleFlight& m_single_flight;
    OpenVerifyHostReliability& m_host_reliability;
    OpenVerifyRucio& m_rucio;
    const bool m_observe;
    const bool m_direct_server;
    const std::string m_ov_cert;
    const std::string m_ov_key;
    const std::vector<std::string> m_skip_prefixes;
    const OpenVerifyStaticRedirect& m_static_redirect;
    OpenVerifyLocateService* const m_locate;

   private:
    bool m_locate_only{false};
    bool m_found_by_locator{false};

    // On success, optionally fills final_host/final_port with the data server XrdCl reached.
    // On failure, optionally fills fail_stage (open / stat / vector_read / …).
    XrdCl::XRootDStatus open_verify(const std::string& key, const char* opaque, const XrdSecEntity* client,
                                    time_t timeout_seconds, std::string* final_host = nullptr,
                                    int* final_port = nullptr, std::string* fail_stage = nullptr);
};

#endif