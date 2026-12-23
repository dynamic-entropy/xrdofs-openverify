#pragma once

#include <cstddef>
#include <iterator>

// A successful list only reaches the fallback path when its candidates were exhausted.
enum class OpenVerifyRucioLookupResult { Ok, Empty, AuthError, Timeout, Error, Skipped, Disabled };
inline constexpr const char* kFallbackReasons[] = {"exhausted", "empty", "auth_error", "timeout", "error", "skipped"};
static_assert(std::size(kFallbackReasons) == static_cast<std::size_t>(OpenVerifyRucioLookupResult::Disabled));

enum class OpenVerifyEmptyCause { Http404, ParseError, NoPfns, Scheme, Tape, Invalid, Mixed };
inline constexpr const char* kEmptyCauses[] = {"http_404",      "parse_error", "no_pfns",      "scheme_filtered",
                                               "tape_filtered", "invalid_pfn", "mixed_filters"};

// Keep these facts alongside cached lists. A 200 with no usable PFN does not prove a missing DID.
struct OpenVerifyRucioEvidence {
    long http_status{0};
    std::size_t pfns{0};
    std::size_t wrong_scheme{0};
    std::size_t invalid{0};
    std::size_t tape{0};
    bool parse_error{false};

    OpenVerifyEmptyCause EmptyCause() const {
        using Cause = OpenVerifyEmptyCause;
        if (http_status == 404) return Cause::Http404;
        if (parse_error) return Cause::ParseError;
        if (!pfns) return Cause::NoPfns;
        if (wrong_scheme == pfns) return Cause::Scheme;
        if (tape == pfns) return Cause::Tape;
        if (invalid == pfns) return Cause::Invalid;
        return Cause::Mixed;
    }

    const char* EmptyCauseLabel() const { return kEmptyCauses[static_cast<std::size_t>(EmptyCause())]; }
};
