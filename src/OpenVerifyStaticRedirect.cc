#include "OpenVerifyStaticRedirect.hh"

#include <fcntl.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <string_view>

#include "XrdOuc/XrdOucEnv.hh"
#include "XrdOuc/XrdOucStream.hh"
#include "XrdSys/XrdSysError.hh"

namespace {

// Name that XRootD looks for in tried= to detect a loop. Only a redirector has a static
// ENOENT redirect in front of a cluster, and it is listed there by its cluster ID.
std::string OwnTriedName() {
    const char* id = std::getenv("XRDCMSCLUSTERID");
    return (id && *id) ? std::string("+") + id : std::string();
}

// XRootD uses the last tried= that has a value.
std::string_view LastTried(std::string_view query) {
    std::string_view last;
    while (!query.empty()) {
        const auto end = query.find('&');
        const auto entry = query.substr(0, end);
        if (entry.starts_with("tried=") && entry.size() > 6) last = entry.substr(6);
        if (end == query.npos) break;
        query.remove_prefix(end + 1);
    }
    return last;
}

bool ListHas(std::string_view list, std::string_view name) {
    while (!list.empty()) {
        const auto comma = list.find(',');
        if (list.substr(0, comma) == name) return true;
        if (comma == list.npos) break;
        list.remove_prefix(comma + 1);
    }
    return false;
}

}  // namespace

void OpenVerifyStaticRedirect::Load(const char* config_path, XrdSysError& log) {
    m_prefixes.clear();
    if (!config_path || !*config_path) return;
    const int fd = ::open(config_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        log.Emsg(" WARN", errno, "openverify read static redirects from", config_path);
        return;
    }
    XrdOucEnv env;
    XrdOucStream config(&log, std::getenv("XRDINSTANCE"), &env, "");
    config.Attach(fd);
    while (const char* word = config.GetMyFirstWord()) {
        if (std::strcmp(word, "xrootd.redirect") != 0) continue;
        if (!config.GetWord()) continue;  // target host
        word = config.GetWord();
        if (!word || (std::strcmp(word, "?") != 0 && std::strcmp(word, "enoent") != 0)) continue;
        while ((word = config.GetWord()) && *word == '/') m_prefixes.emplace_back(word);
    }
    config.Close();
}

bool OpenVerifyStaticRedirect::Applies(const char* path, const char* opaque) const {
    const std::string_view p(path ? path : "");
    if (std::none_of(m_prefixes.begin(), m_prefixes.end(), [&](const auto& prefix) { return p.starts_with(prefix); }))
        return false;
    const std::string own = OwnTriedName();
    return own.empty() || !ListHas(LastTried(opaque ? opaque : ""), own);
}
