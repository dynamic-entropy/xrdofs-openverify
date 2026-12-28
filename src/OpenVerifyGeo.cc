#include "OpenVerifyGeo.hh"

#include <maxminddb.h>

#include <cctype>
#include <cstdlib>
#include <string_view>
#include <utility>

namespace {

// Countries with CMS sites, and their neighbours. The table is used for sites and
// clients alike, so both sides agree on countries that span two continents.
std::string ContinentOf(std::string_view country) {
    static constexpr std::pair<std::string_view, std::string_view> kContinents[] = {
        {"EU",
         "AT BE BG BY CH CY CZ DE DK EE ES FI FR GB GE GR HR HU IE IS IT LT LU LV ME MK NL NO PL PT RO RS RU SE SI "
         "SK TR UA"},
        {"NA", "CA MX PR US"},
        {"SA", "AR BR CL CO EC PE"},
        {"AS", "AE CN HK IN IR JP KR LK MY PK SA SG TH TW VN"},
        {"AF", "EG MA TN ZA"},
        {"OC", "AU NZ"},
    };
    if (country.size() != 2) return {};
    for (const auto& [continent, countries] : kContinents) {
        if (countries.find(country) != countries.npos) return std::string(continent);
    }
    return {};
}

std::string ReadCode(MMDB_entry_s& entry, const char* section, const char* field) {
    MMDB_entry_data_s data;
    if (MMDB_get_value(&entry, &data, section, field, nullptr) != MMDB_SUCCESS || !data.has_data ||
        data.type != MMDB_DATA_TYPE_UTF8_STRING)
        return {};
    return std::string(data.utf8_string, data.data_size);
}

}  // namespace

const char* OpenVerifyGeoLevelLabel(OpenVerifyGeoLevel level) {
    switch (level) {
        case OpenVerifyGeoLevel::Country:
            return "country";
        case OpenVerifyGeoLevel::Continent:
            return "continent";
        case OpenVerifyGeoLevel::World:
            return "world";
        case OpenVerifyGeoLevel::Unknown:
            return "unknown";
        case OpenVerifyGeoLevel::NotRanked:
            break;
    }
    return "";
}

OpenVerifyGeoLevel OpenVerifyGeoCompare(const OpenVerifyGeoPlace& client, const OpenVerifyGeoPlace& site) {
    if (client.country.empty() && client.continent.empty()) return OpenVerifyGeoLevel::Unknown;
    if (!client.country.empty() && client.country == site.country) return OpenVerifyGeoLevel::Country;
    if (!client.continent.empty() && client.continent == site.continent) return OpenVerifyGeoLevel::Continent;
    return OpenVerifyGeoLevel::World;
}

OpenVerifyGeoPlace OpenVerifyGeoPlaceFromRse(const std::string& rse) {
    // T<tier>_<country>_<name>
    if (rse.size() < 7 || rse[0] != 'T' || !std::isdigit(static_cast<unsigned char>(rse[1])) || rse[2] != '_' ||
        rse[5] != '_')
        return {};
    OpenVerifyGeoPlace place;
    place.country = rse.substr(3, 2);
    if (place.country == "UK") place.country = "GB";  // CMS uses UK, ISO uses GB
    place.continent = ContinentOf(place.country);
    return place;
}

OpenVerifyGeoDb::OpenVerifyGeoDb(const std::string& path) : m_db(std::make_unique<MMDB_s>()) {
    const int rc = MMDB_open(path.c_str(), MMDB_MODE_MMAP, m_db.get());
    if (rc != MMDB_SUCCESS) {
        m_db.reset();
        m_error = path + ": " + MMDB_strerror(rc);
    }
}

OpenVerifyGeoDb::~OpenVerifyGeoDb() {
    if (m_db) MMDB_close(m_db.get());
}

std::string OpenVerifyGeoDb::PathFromEnv() {
    const char* p = std::getenv("XRD_OPENVERIFY_GEOIP_DB");
    return (p && *p) ? p : "/usr/share/GeoIP/GeoLite2-Country.mmdb";
}

OpenVerifyGeoPlace OpenVerifyGeoDb::Lookup(const std::string& ip) const {
    if (!m_db || ip.empty()) return {};
    int gai_error = 0;
    int db_error = MMDB_SUCCESS;
    MMDB_lookup_result_s found = MMDB_lookup_string(m_db.get(), ip.c_str(), &gai_error, &db_error);
    if (gai_error != 0 || db_error != MMDB_SUCCESS || !found.found_entry) return {};
    OpenVerifyGeoPlace place;
    place.country = ReadCode(found.entry, "country", "iso_code");
    place.continent = ContinentOf(place.country);
    if (place.continent.empty()) place.continent = ReadCode(found.entry, "continent", "code");
    return place;
}
