#pragma once

#include <string>
#include <vector>

class XrdSysError;

// XRootD answers an ENOENT from open() with a redirect when the config has
//   xrootd.redirect <host>:<port> ? <path> ...
// CMS global redirectors send /store to cms-xrd-transit this way. The protocol layer
// does it after open() returns, so the plugin only sees the error. This class applies
// the same rule, so that these opens are counted as redirects and not as errors.
class OpenVerifyStaticRedirect {
   public:
    // Read the rules, including if/else blocks, from the daemon config file.
    void Load(const char* config_path, XrdSysError& log);

    // True when XRootD redirects an ENOENT for this client request. Pass the path and
    // opaque from the client. A client that comes back with this redirector in tried=
    // gets the error instead.
    bool Applies(const char* path, const char* opaque) const;

   private:
    std::vector<std::string> m_prefixes;
};
