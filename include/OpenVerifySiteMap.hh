#pragma once

#include <optional>
#include <regex>
#include <string>
#include <vector>

// Turns an LFN into the PFN at a site, from the RSE protocols in Rucio. This is the cmstfc
// algorithm of the CMS Rucio policy package, so no request to Rucio is needed per file.
struct OpenVerifySiteProtocol {
    struct Rule {
        std::string proto;
        std::string chain;
        std::string out;
        std::regex path;
    };

    std::string scheme;  // root or davs
    std::string host;
    int port{-1};
    std::string prefix;
    std::string web_service_path;
    std::string tfc_proto;
    std::vector<Rule> tfc;  // empty: the PFN is prefix + LFN

    // Empty when no rule matches the LFN.
    std::string Pfn(const std::string& lfn) const;
};

struct OpenVerifySite {
    std::string rse;
    std::optional<OpenVerifySiteProtocol> root;
    std::optional<OpenVerifySiteProtocol> davs;
    // The root endpoint is a federation redirector. A file found there can be at any site.
    bool root_is_redirector{false};

    const std::optional<OpenVerifySiteProtocol>& Protocol(bool use_davs) const { return use_davs ? davs : root; }
};

// Disk RSEs that hold files under their final LFN. Input: the reply of /rses/, one object per line.
std::vector<std::string> OpenVerifySiteNames(const std::string& body);

// Input: the reply of /rses/<rse>. Uses the preferred WAN read endpoint of each scheme.
// Empty when the reply is not usable or has no such endpoint.
std::optional<OpenVerifySite> OpenVerifyParseSite(const std::string& body, const std::vector<std::string>& redirectors);

// True for an absolute, normalized path that needs no URL encoding.
bool OpenVerifyLocatablePath(const std::string& lfn);
