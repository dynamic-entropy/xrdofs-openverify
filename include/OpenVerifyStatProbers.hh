#pragma once

#include <memory>
#include <string>

#include "OpenVerifyLocator.hh"

// Stats over the network: XrdCl for root, HEAD requests for davs. Uses the credentials of the service,
// never those of a client, because each stat goes to many sites.
struct OpenVerifyStatCredentials {
    std::string cert;  // empty: the default of XrdCl, X509_USER_PROXY for HTTPS
    std::string key;
    std::string ca_dir;
};

std::unique_ptr<OpenVerifyStatProber> OpenVerifyMakeStatProber(OpenVerifyStatCredentials credentials,
                                                               int timeout_seconds);

// Meaning of a final HTTP status. 403 does not say that a file exists: many sites give it for missing files too.
OpenVerifyStatAnswer OpenVerifyHttpStatAnswer(long status);
