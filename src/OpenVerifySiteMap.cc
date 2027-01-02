#include "OpenVerifySiteMap.hh"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <nlohmann/json.hpp>
#include <sstream>

namespace {

constexpr int kMaxChainDepth = 5;
// std::regex recurses once per character.
constexpr size_t kMaxLfn = 1024;

std::string CollapseSlashes(const std::string& in) {
    std::string out;
    for (char c : in) {
        if (c != '/' || out.empty() || out.back() != '/') out.push_back(c);
    }
    return out;
}

std::string StripLeadingSlashes(const std::string& in) {
    const auto pos = in.find_first_not_of('/');
    return pos == std::string::npos ? std::string() : in.substr(pos);
}

// Rules apply in order. A rule can first send the name through the rules of another protocol. The next rules
// then get the changed name, also if this rule does not match. CMSRucio does the same (tfc_lfn2pfn).
std::optional<std::string> ApplyTfc(const std::vector<OpenVerifySiteProtocol::Rule>& rules, const std::string& proto,
                                    std::string name, int depth = 0) {
    if (depth > kMaxChainDepth) return std::nullopt;
    for (const auto& rule : rules) {
        if (rule.proto != proto) continue;
        if (!rule.chain.empty()) {
            auto chained = ApplyTfc(rules, rule.chain, name, depth + 1);
            if (!chained) return std::nullopt;
            name = std::move(*chained);
        }
        if (std::regex_search(name, rule.path, std::regex_constants::match_continuous)) {
            return std::regex_replace(name, rule.path, rule.out, std::regex_constants::format_first_only);
        }
    }
    if (depth > 0) return name;
    return std::nullopt;
}

bool EndsWith(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string Text(const nlohmann::json& object, const char* key) {
    const auto it = object.find(key);
    return it != object.end() && it->is_string() ? it->get<std::string>() : std::string();
}

std::optional<OpenVerifySiteProtocol> ParseProtocol(const nlohmann::json& in) {
    OpenVerifySiteProtocol p;
    p.scheme = Text(in, "scheme");
    p.host = Text(in, "hostname");
    p.prefix = Text(in, "prefix");
    p.port = in.value("port", -1);
    if (p.host.empty() || p.port <= 0) return std::nullopt;
    const auto attributes = in.find("extended_attributes");
    if (attributes == in.end() || !attributes->is_object()) return p;
    p.web_service_path = Text(*attributes, "web_service_path");
    p.tfc_proto = Text(*attributes, "tfc_proto");
    const auto tfc = attributes->find("tfc");
    if (tfc == attributes->end() || !tfc->is_array()) return p;
    for (const auto& rule : *tfc) {
        p.tfc.push_back({Text(rule, "proto"), Text(rule, "chain"), Text(rule, "out"), std::regex(Text(rule, "path"))});
    }
    return p;
}

}  // namespace

std::string OpenVerifySiteProtocol::Pfn(const std::string& lfn) const {
    if (lfn.size() > kMaxLfn) return {};
    const std::string base = scheme + "://" + host + ":" + std::to_string(port) + web_service_path;
    std::string path;
    if (tfc.empty()) {
        path = CollapseSlashes(prefix + "/" + lfn);
    } else {
        const auto name = ApplyTfc(tfc, tfc_proto, lfn);
        if (!name) return {};
        if (name->find("://") != std::string::npos) return *name;
        path = CollapseSlashes(prefix + "/" + *name);
    }
    // XRootD needs a double slash before an absolute path.
    return base + (scheme == "root" ? "//" : "/") + StripLeadingSlashes(path);
}

std::vector<std::string> OpenVerifySiteNames(const std::string& body) {
    std::vector<std::string> out;
    std::istringstream lines(body);
    std::string line;
    while (std::getline(lines, line)) {
        const auto rse = nlohmann::json::parse(line, nullptr, false);
        if (!rse.is_object() || Text(rse, "rse_type") != "DISK") continue;
        const std::string name = Text(rse, "rse");
        // _Temp maps the same LFN to /store/temp. The others hold no user data.
        if (name.empty() || EndsWith(name, "_Temp") || EndsWith(name, "_User") ||
            name.find("_Test") != std::string::npos || name.find("MOCK") != std::string::npos ||
            name.find_first_of("/?#% ") != std::string::npos) {
            continue;
        }
        out.push_back(name);
    }
    return out;
}

const std::vector<std::string>& OpenVerifyRedirectors() {
    static const auto redirectors = [] {
        const char* env = std::getenv("XRD_OPENVERIFY_LOCATE_REDIRECTORS");
        std::stringstream list(env && *env ? env : "xrootd-cms.infn.it");
        std::vector<std::string> hosts;
        for (std::string host; std::getline(list, host, ',');) {
            if (!host.empty()) hosts.push_back(host);
        }
        return hosts;
    }();
    return redirectors;
}

bool OpenVerifyIsRedirector(const std::string& host) {
    return std::ranges::find(OpenVerifyRedirectors(), host) != OpenVerifyRedirectors().end();
}

bool OpenVerifyLeftFederation(const std::string& redirector, const std::string& server) {
    const auto is_name = [](const std::string& host) {
        return host.find(':') == host.npos && std::ranges::any_of(host, [](unsigned char c) { return std::isalpha(c); });
    };
    const auto dot = redirector.find('.');
    if (dot == redirector.npos || !is_name(redirector) || !is_name(server)) return false;
    return !server.ends_with(redirector.substr(dot));
}

std::optional<OpenVerifySite> OpenVerifyParseSite(const std::string& body,
                                                  const std::vector<std::string>& redirectors) {
    try {
        const auto rse = nlohmann::json::parse(body);
        OpenVerifySite site;
        site.rse = rse.at("rse").get<std::string>();
        int best[2] = {0, 0};
        for (const auto& protocol : rse.at("protocols")) {
            const std::string scheme = Text(protocol, "scheme");
            if (scheme != "root" && scheme != "davs") continue;
            // 1 is the preferred endpoint. 0 or null means that it is not for WAN reads.
            const auto& read = protocol.at("domains").at("wan").at("read");
            const int priority = read.is_number_integer() ? read.get<int>() : 0;
            const bool davs = scheme == "davs";
            if (priority <= 0 || (best[davs] && best[davs] <= priority)) continue;
            auto parsed = ParseProtocol(protocol);
            if (!parsed) continue;
            best[davs] = priority;
            (davs ? site.davs : site.root) = std::move(parsed);
        }
        if (!site.root && !site.davs) return std::nullopt;
        site.root_is_redirector =
            site.root && std::find(redirectors.begin(), redirectors.end(), site.root->host) != redirectors.end();
        return site;
    } catch (const nlohmann::json::exception&) {
        return std::nullopt;
    } catch (const std::regex_error&) {
        return std::nullopt;
    }
}

bool OpenVerifyLocatablePath(const std::string& lfn) {
    static const std::string allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-=+:,@~";
    return lfn.size() > 1 && lfn.size() <= kMaxLfn && lfn.front() == '/' && lfn.back() != '/' &&
           lfn.find_first_not_of(allowed) == std::string::npos && lfn.find("//") == std::string::npos &&
           (lfn + "/").find("/../") == std::string::npos && (lfn + "/").find("/./") == std::string::npos;
}
