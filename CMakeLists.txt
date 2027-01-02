cmake_minimum_required(VERSION 3.15)
project(XrdOfsOpenVerify LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(GNUInstallDirs)

find_package(XRootD CONFIG REQUIRED)
find_package(CURL 7.68 REQUIRED)  # curl_multi_wakeup
find_package(nlohmann_json 3.2.0 REQUIRED)
find_path(MAXMINDDB_INCLUDE_DIR maxminddb.h REQUIRED)
find_library(MAXMINDDB_LIBRARY maxminddb REQUIRED)
include_directories(${MAXMINDDB_INCLUDE_DIR})

add_library(XrdOfsOpenVerify SHARED
    src/OpenVerifyAudit.cc
    src/XrdOfsOpenVerifyFile.cc
    src/XrdOfsOpenVerifyFileSystem.cc
    src/OpenVerifyCache.cpp
    src/OpenVerifyStaticRedirect.cc
    src/OpenVerifyUrl.cc
    src/OpenVerifyHostReliability.cc
    src/OpenVerifyMetrics.cc
    src/OpenVerifySingleFlight.cc
    src/XrdOfsOpenVerifyImpl.cc
    src/OpenVerifyRucio.cc
    src/OpenVerifyRucioSelector.cc
    src/OpenVerifyGeo.cc
    src/OpenVerifyRucioListCache.cc
    src/OpenVerifyRucioCurlPool.cc
    src/OpenVerifySiteMap.cc
    src/OpenVerifyLocator.cc
    src/OpenVerifyStatProbers.cc
    src/OpenVerifyLocateService.cc
)

target_include_directories(XrdOfsOpenVerify
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(XrdOfsOpenVerify
    PRIVATE
        XRootD::XrdServer
        XRootD::XrdUtils
        XRootD::XrdCl
        CURL::libcurl
        nlohmann_json::nlohmann_json
        ${MAXMINDDB_LIBRARY}
)

set_target_properties(XrdOfsOpenVerify PROPERTIES
    PREFIX "lib"
    OUTPUT_NAME "XrdOfsOpenVerify"
)

install(TARGETS XrdOfsOpenVerify
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
)

enable_testing()

add_executable(openverify_log_tests tests/OpenVerifyLogTests.cc)
target_include_directories(openverify_log_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(openverify_log_tests PRIVATE XrdOfsOpenVerify XRootD::XrdServer XRootD::XrdUtils XRootD::XrdCl
    nlohmann_json::nlohmann_json)
add_test(NAME openverify_log_default COMMAND ${CMAKE_COMMAND} -E env --unset=XRDDEBUG $<TARGET_FILE:openverify_log_tests>)
set_tests_properties(openverify_log_default PROPERTIES
    PASS_REGULAR_EXPRESSION "WARN: openverify cmsd_error .*path=/broken"
    FAIL_REGULAR_EXPRESSION "/missing|/stall|DEBUG:|INFO:")
add_test(NAME openverify_audit_open COMMAND openverify_log_tests audit)
add_test(NAME openverify_transit_open COMMAND openverify_log_tests transit)
add_test(NAME openverify_http_open COMMAND openverify_log_tests http)
add_test(NAME openverify_log_debug COMMAND openverify_log_tests)
set_tests_properties(openverify_log_debug PROPERTIES
    ENVIRONMENT "XRDDEBUG=1"
    PASS_REGULAR_EXPRESSION "DEBUG: openverify cmsd_error .*path=/missing")

add_executable(openverify_cache_tests
    tests/OpenVerifyCacheTests.cc
    src/OpenVerifyCache.cpp
)

target_include_directories(openverify_cache_tests
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

add_test(NAME openverify_cache_tests COMMAND openverify_cache_tests)

add_executable(openverify_singleflight_tests
    tests/OpenVerifySingleFlightTests.cc
    src/OpenVerifySingleFlight.cc
    src/OpenVerifyMetrics.cc
    src/OpenVerifyHostReliability.cc
    src/OpenVerifyGeo.cc
)

target_include_directories(openverify_singleflight_tests
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(openverify_singleflight_tests
    PRIVATE
        ${MAXMINDDB_LIBRARY}
        XRootD::XrdCl
)

add_test(NAME openverify_singleflight_tests COMMAND openverify_singleflight_tests)

add_executable(openverify_rucio_tests
    tests/OpenVerifyRucioTests.cc
    src/OpenVerifyRucio.cc
    src/OpenVerifySiteMap.cc
    src/OpenVerifyRucioSelector.cc
    src/OpenVerifyGeo.cc
    src/OpenVerifyRucioListCache.cc
    src/OpenVerifyRucioCurlPool.cc
    src/OpenVerifyMetrics.cc
    src/OpenVerifyHostReliability.cc
)

target_include_directories(openverify_rucio_tests
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(openverify_rucio_tests
    PRIVATE
        CURL::libcurl
        nlohmann_json::nlohmann_json
        ${MAXMINDDB_LIBRARY}
        XRootD::XrdUtils
        XRootD::XrdCl
)

add_test(NAME openverify_rucio_tests COMMAND openverify_rucio_tests)

add_executable(openverify_rucio_listcache_tests
    tests/OpenVerifyRucioListCacheTests.cc
    src/OpenVerifyRucioListCache.cc
    src/OpenVerifyRucio.cc
    src/OpenVerifySiteMap.cc
    src/OpenVerifyRucioSelector.cc
    src/OpenVerifyGeo.cc
    src/OpenVerifyRucioCurlPool.cc
    src/OpenVerifyMetrics.cc
    src/OpenVerifyHostReliability.cc
)

target_include_directories(openverify_rucio_listcache_tests
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(openverify_rucio_listcache_tests
    PRIVATE
        CURL::libcurl
        nlohmann_json::nlohmann_json
        ${MAXMINDDB_LIBRARY}
        XRootD::XrdUtils
        XRootD::XrdCl
)

add_test(NAME openverify_rucio_listcache_tests COMMAND openverify_rucio_listcache_tests)

add_executable(openverify_rucio_curlpool_tests
    tests/OpenVerifyRucioCurlPoolTests.cc
    src/OpenVerifyRucioCurlPool.cc
)

target_include_directories(openverify_rucio_curlpool_tests
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(openverify_rucio_curlpool_tests
    PRIVATE
        CURL::libcurl
)

add_test(NAME openverify_rucio_curlpool_tests COMMAND openverify_rucio_curlpool_tests)

add_executable(openverify_url_tests
    tests/OpenVerifyUrlTests.cc
    src/OpenVerifyUrl.cc
)

target_include_directories(openverify_url_tests
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
)

add_test(NAME openverify_url_tests COMMAND openverify_url_tests)

add_executable(openverify_static_redirect_tests
    tests/OpenVerifyStaticRedirectTests.cc
    src/OpenVerifyStaticRedirect.cc
)

target_include_directories(openverify_static_redirect_tests
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(openverify_static_redirect_tests
    PRIVATE
        XRootD::XrdUtils
)

add_test(NAME openverify_static_redirect_tests COMMAND openverify_static_redirect_tests)

add_executable(openverify_tried_tests
    tests/OpenVerifyTriedTests.cc
)

target_include_directories(openverify_tried_tests
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
)

add_test(NAME openverify_tried_tests COMMAND openverify_tried_tests)

add_executable(openverify_hostreliability_tests
    tests/OpenVerifyHostReliabilityTests.cc
    src/OpenVerifyHostReliability.cc
)

target_include_directories(openverify_hostreliability_tests
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
)

add_test(NAME openverify_hostreliability_tests COMMAND openverify_hostreliability_tests)

add_executable(openverify_metrics_tests
    tests/OpenVerifyMetricsTests.cc
    src/OpenVerifyMetrics.cc
    src/OpenVerifyHostReliability.cc
    src/OpenVerifyGeo.cc
)

target_include_directories(openverify_metrics_tests
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(openverify_metrics_tests PRIVATE ${MAXMINDDB_LIBRARY})

add_test(NAME openverify_metrics_tests COMMAND openverify_metrics_tests)

add_executable(openverify_locate_tests tests/OpenVerifyLocateTests.cc)
target_include_directories(openverify_locate_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(openverify_locate_tests PRIVATE XrdOfsOpenVerify XRootD::XrdUtils XRootD::XrdCl
    nlohmann_json::nlohmann_json)
add_test(NAME openverify_locate_tests COMMAND openverify_locate_tests)
# XrdCl checks its timeouts only every 15 seconds by default.
set_tests_properties(openverify_locate_tests PROPERTIES
    ENVIRONMENT "XRD_TIMEOUTRESOLUTION=1;XRD_CONNECTIONRETRY=1;XRD_CONNECTIONWINDOW=1")

add_executable(openverify_live_tests tests/OpenVerifyLiveTests.cc)
target_include_directories(openverify_live_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(openverify_live_tests PRIVATE XrdOfsOpenVerify XRootD::XrdUtils XRootD::XrdCl
    XRootD::XrdServer nlohmann_json::nlohmann_json)
add_test(NAME openverify_live_tests COMMAND openverify_live_tests)

add_executable(openverify_audit_tests tests/OpenVerifyAuditTests.cc)
target_include_directories(openverify_audit_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(openverify_audit_tests PRIVATE XrdOfsOpenVerify XRootD::XrdUtils nlohmann_json::nlohmann_json)
foreach(mode off on skipped exhausted)
    add_test(NAME openverify_audit_${mode} COMMAND openverify_audit_tests ${mode})
endforeach()
