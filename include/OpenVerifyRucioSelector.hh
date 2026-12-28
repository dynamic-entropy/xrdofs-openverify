#pragma once

#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "OpenVerifyGeo.hh"
#include "OpenVerifyRucio.hh"

// Pluggable try-order for Rucio PFN candidates.
//
// OpenVerify always walks candidates sequentially and only advances on failure
// (observe: first only). The selector only chooses the order.
//
// XRD_OPENVERIFY_RUCIO_SELECT:
//   rucio    — keep the order Rucio returned for sort=geoip (default)
//   random   — shuffle
//   priority — Rucio PFN priority ascending
//   geoip    — client's country first, then its continent, then the rest

struct OpenVerifyRucioSelectContext {
    std::string client_ip;
};

class OpenVerifyRucioSelector {
   public:
    virtual ~OpenVerifyRucioSelector() = default;
    virtual const char* Name() const = 0;
    // Sort option for list_replicas. Rucio needs the client address only for "geoip",
    // which is also its default when the option is missing.
    virtual const char* RucioSort() const { return "geoip"; }
    // Startup problem to log, or empty.
    virtual std::string Warning() const { return {}; }
    // Reorder in-place. Must not drop or invent candidates.
    virtual void Order(std::vector<OpenVerifyRucioCandidate>& candidates,
                       const OpenVerifyRucioSelectContext& ctx) const = 0;
};

// Identity: list_replicas already asks Rucio for sort=geoip.
class OpenVerifyRucioServerOrderSelector final : public OpenVerifyRucioSelector {
   public:
    const char* Name() const override { return "rucio"; }
    void Order(std::vector<OpenVerifyRucioCandidate>&, const OpenVerifyRucioSelectContext&) const override {}
};

// Fisher–Yates shuffle. Optional fixed seed for tests.
class OpenVerifyRucioRandomSelector final : public OpenVerifyRucioSelector {
   public:
    OpenVerifyRucioRandomSelector() = default;
    explicit OpenVerifyRucioRandomSelector(uint64_t seed) : m_seed(seed), m_has_seed(true) {}

    const char* Name() const override { return "random"; }
    void Order(std::vector<OpenVerifyRucioCandidate>& candidates,
               const OpenVerifyRucioSelectContext& ctx) const override;

   private:
    uint64_t m_seed{0};
    bool m_has_seed{false};
};

// Stable sort by Rucio priority (lower first).
class OpenVerifyRucioPrioritySelector final : public OpenVerifyRucioSelector {
   public:
    const char* Name() const override { return "priority"; }
    void Order(std::vector<OpenVerifyRucioCandidate>& candidates,
               const OpenVerifyRucioSelectContext& ctx) const override;
};

// Client's country first, then its continent, then the rest. The order is random within
// each group, so that one site does not get every client of a country. The site place comes
// from the RSE name and the client place from OpenVerifyGeoDb. When the client place is
// unknown, the whole order is random. Rucio only supplies the list of sites: its own
// geoip order was the same for all clients.
class OpenVerifyRucioGeoIpSelector final : public OpenVerifyRucioSelector {
   public:
    explicit OpenVerifyRucioGeoIpSelector(OpenVerifyGeoLookup lookup, std::string warning = {})
        : m_lookup(std::move(lookup)), m_warning(std::move(warning)) {}
    static std::unique_ptr<OpenVerifyRucioGeoIpSelector> FromEnv();

    const char* Name() const override { return "geoip"; }
    const char* RucioSort() const override { return "random"; }
    std::string Warning() const override { return m_warning; }
    void Order(std::vector<OpenVerifyRucioCandidate>& candidates,
               const OpenVerifyRucioSelectContext& ctx) const override;

   private:
    OpenVerifyGeoLookup m_lookup;
    std::string m_warning;
};

// Build selector from env name ("rucio"|"random"|"priority"|"geoip"). Unknown → rucio.
std::unique_ptr<OpenVerifyRucioSelector> OpenVerifyRucioMakeSelector(const std::string& name);
std::string OpenVerifyRucioSelectorNameFromEnv();
