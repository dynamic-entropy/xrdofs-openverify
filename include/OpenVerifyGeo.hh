#pragma once

#include <functional>
#include <memory>
#include <string>

struct MMDB_s;

// Coarse location: enough to prefer a replica in the same country, then the same continent.
struct OpenVerifyGeoPlace {
    std::string country;    // ISO 3166 code. Empty when unknown.
    std::string continent;  // EU, NA, SA, AS, AF or OC. Empty when unknown.
};

enum class OpenVerifyGeoLevel { NotRanked, Country, Continent, World, Unknown };

// Prometheus label. Empty for NotRanked.
const char* OpenVerifyGeoLevelLabel(OpenVerifyGeoLevel level);

// Unknown when the client place is empty. A site without a known place is World.
OpenVerifyGeoLevel OpenVerifyGeoCompare(const OpenVerifyGeoPlace& client, const OpenVerifyGeoPlace& site);

// Place from a CMS site name such as T2_US_Nebraska or T1_UK_RAL_Disk.
OpenVerifyGeoPlace OpenVerifyGeoPlaceFromRse(const std::string& rse);

using OpenVerifyGeoLookup = std::function<OpenVerifyGeoPlace(const std::string& ip)>;

// Client IP to place, from a MaxMind country or city database.
// XRD_OPENVERIFY_GEOIP_DB   default /usr/share/GeoIP/GeoLite2-Country.mmdb
class OpenVerifyGeoDb {
   public:
    explicit OpenVerifyGeoDb(const std::string& path);
    ~OpenVerifyGeoDb();
    OpenVerifyGeoDb(const OpenVerifyGeoDb&) = delete;
    OpenVerifyGeoDb& operator=(const OpenVerifyGeoDb&) = delete;

    static std::string PathFromEnv();
    const std::string& Error() const { return m_error; }  // empty when the database is open
    // Thread-safe. Empty for a host name, a private address or an address that is not listed.
    OpenVerifyGeoPlace Lookup(const std::string& ip) const;

   private:
    std::unique_ptr<MMDB_s> m_db;
    std::string m_error;
};
