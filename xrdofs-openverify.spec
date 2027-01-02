%{!?xrootd_min_evr:%global xrootd_min_evr 6.0.0}

Name:           xrdofs-openverify
Version:        0.6.8
Release:        1%{?dist}
Summary:        OpenVerify OFS plugin for XRootD

License:        MIT
URL:            https://github.com/dynamic-entropy/xrdofs-openverify
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cmake
BuildRequires:  gcc-c++
BuildRequires:  make
BuildRequires:  xrootd-server-devel >= 6.0.0
BuildRequires:  libcurl-devel >= 7.68.0
BuildRequires:  nlohmann-json-devel
BuildRequires:  libmaxminddb-devel
# Only for the database test in %%check. Hosts get their database from geoipupdate.
BuildRequires:  geolite2-country

Requires:       xrootd-server%{?_isa} >= %{xrootd_min_evr}
Requires:       libcurl%{?_isa} >= 7.68.0
Requires(post): systemd

%description
XrdOfsOpenVerify is an XRootD OFS plugin that wraps the native filesystem
and checks that a copy can be read before it redirects a client there.

%prep
%autosetup -n %{name}-%{version}

%build
%cmake
%cmake_build

%check
%ctest --output-on-failure

%install
%cmake_install

# Upgrade only ($1 >= 2). A first install leaves the daemon to the caller.
# Restart instances whose config loads this plugin. Other xrootd@ units on
# the same host do not, and bouncing them would drop traffic for no reason.
%post
if [ "$1" -ge 2 ]; then
  for cfg in /etc/xrootd/xrootd-*.cfg; do
    [ -f "$cfg" ] || continue
    grep -q 'libXrdOfsOpenVerify' "$cfg" || continue
    instance=${cfg##*/}
    instance=${instance#xrootd-}
    instance=${instance%.cfg}
    systemctl try-restart "xrootd@${instance}.service" >/dev/null 2>&1 || :
  done
fi

%files
%doc README.md docs/*.md
%{_libdir}/libXrdOfsOpenVerify.so

%changelog
* Sat Jan 02 2027 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.6.8-1
- Use up to 4 connections for checks of the same server. Before, checks at a slow server waited for each other until
  they timed out.

* Sat Jan 02 2027 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.6.7-1
- Locator: if a site's redirector sends a request to a data server that does not reply, ask it again for another one.
- Dashboard: show how much of what was sent to cmsd it really found.

* Sat Jan 02 2027 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.6.6-1
- Copies in Rucio whose endpoint is a federation redirector, such as CNAF's, are tried last. They are refused if
  the file comes from another federation.

* Sat Jan 02 2027 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.6.5-1
- Clients that read a file and want a second server get an error if they have all copies in Rucio. Before, they went to
  the locator and cmsd.
- Locator: list a copy only once if a site has two RSEs for the same files.

* Sat Jan 02 2027 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.6.4-1
- Locator: find all sites that have a file, and sort them for each client like copies in Rucio.

* Fri Jan 01 2027 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.6.3-1
- Use a site again soon after it is back. Before, XrdCl did not reconnect for 30 minutes after an error.
- Locator: avoid sites that refuse the login. XRootD leaks memory in each GSI login, most of all in refused ones.

* Wed Dec 30 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.6.2-1
- Locator: save the list of sites in the state directory of the service, so that it works after a restart while
  Rucio is down.

* Wed Dec 30 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.6.1-1
- Locator: end a search after 5 seconds. XRD_OPENVERIFY_LOCATE_TIMEOUT is now the limit for the whole search.
- Locator: ignore sites that refuse, fail or do not reply. A file is absent if at least half of all sites said no.
- Locator: avoid sites that often do not reply. The scores are separate from the read checks, so they do not
  change where clients are sent for copies from Rucio and cmsd.
- Export the answers and scores of each site, the requests by path and Rucio result, and the queue of the locator.
- Add a Grafana dashboard for the locator.

* Wed Dec 30 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.6.0-1
- Add a locator for files that are not in Rucio. It finds them with stats at the sites, without cmsd.
  Off by default. Set XRD_OPENVERIFY_LOCATE to shadow or live.
- shadow runs in the background, compares the result with cmsd and does not change what clients get.
- live answers opens and root stats in the order Rucio, locator, cmsd. HTTP clients never go to cmsd.
- A site that refuses a stat is not left out. Only sites that do not answer are, for 10 minutes.
- Export locator metrics and add them to the dashboards.

* Tue Dec 29 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.21-1
- Do not ask cmsd for HTTP clients. They get a checked Rucio copy or an error, never an AAA redirector.
- Count these errors as http_refused in open_outcome_total and requests_total.

* Tue Dec 29 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.20-1
- Count redirects sent without a successful check in unverified_total, by route, protocol and namespace.
- Count HEAD and PROPFIND answered from Rucio as result="rucio" in requests_total, not as Rucio lookups of opens.
- Add the protocol label to verify_probes_total and verify_failures_total.
- Correct the Grafana dashboards and remove duplicate panels.

* Tue Dec 29 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.19-1
- Check HTTPS copies with one byte range per request. XrdClHttp rejects valid multipart replies from dCache.
- Redirect HEAD and PROPFIND from HTTP clients to a checked Rucio copy, as for GET.
- Keep check results for https and root apart when a site serves both on one port.

* Tue Dec 29 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.18-1
- Limit checks of cmsd redirects to half of MAX_INFLIGHT (XRD_OPENVERIFY_MAX_INFLIGHT_CMSD).
  cmsd redirects beyond it go to the client unverified and count as cmsd_limit.
  Slow regional redirectors no longer take every slot from Rucio redirects.

* Tue Dec 29 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.17-1
- Count requests other than read opens in requests_total, by type, result and namespace.
- Record the data server behind each cmsd recovery in the audit and the trace.
- Compare that data server with the Rucio hosts in rucio_cmsd_compare_total, not the regional redirector.
- Do not count opens that end in a cmsd stall as exhausted. Waiting clients inflated the count.

* Tue Dec 29 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.16-1
- XRD_OPENVERIFY_RUCIO_SELECT=geoip tries sites in the client's country first, then its continent, then the rest.
- Count the distance to the accepted Rucio site in rucio_geo_total.
- Send Rucio the client IP instead of the host name, and nothing about the client with geoip.

* Mon Dec 28 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.15-1
- Give every counted verify failure full weight so that a site that always fails is quarantined.
- Pass a queue-rejected redirect through at once instead of repeating the request on a full queue.
- Count locate misses that XRootD redirects to transit as transit instead of cmsd_error.

* Wed Dec 23 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.14-1
- Report the latest retry code and trace bounded retry histories and incoming hosts.
- Optionally trace every checked CMSD recovery after candidate exhaustion and measure coverage.

* Wed Dec 23 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.13-1
- Separate incoming exclusions from OpenVerify decisions and count reported retry codes.
- Add optional per-file sampling of client sessions and redirect decisions in a private trace.

* Wed Dec 23 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.12-1
- Add optional JSONL audit records for checked CMSD recoveries, including configurable Rucio skips.
- Expose routing outcomes, empty Rucio result causes and audit writes in Prometheus.

* Tue Dec 22 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.11-1
- Use metrics for routine opens and XRootD debug mode for probe failures and locate misses.

* Sat Nov 28 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.10-1
- Split unverified pass-through (queue, cleartext, unparsed URL) from checked accepts.
- Record one open outcome per open so the funnel partitions opens_total. Dashboards follow disposition, delay outcome, catalog compare, queue wait, and fail-safe trips.

* Sat Nov 28 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.9-1
- No plugin change. Publish this version so the canary can install a package it does not already have.

* Sat Nov 28 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.8-2
- Runtime xrootd floor comes from xrootd_min_evr so a CI build can refuse
  servers older than the xrootd it was compiled against.

* Sat Nov 28 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.8-1
- On upgrade, try-restart each xrootd instance whose config loads libXrdOfsOpenVerify.

* Thu Nov 26 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.7-1
- Read the client wire protocol from the link dialect. HTTPS probes stay HTTPS after VOMS sets prot to gsi, and an xroot client stays on xroot.

* Sat Sep 05 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.6-1
- Per-site verify_probes_total{source,host,port,result} so Grafana can show query/success/fail rates per hop.

* Sat Sep 05 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.5-1
- XRD_OPENVERIFY_SKIP_PREFIX: skip Rucio and verify; pass cmsd redirect through (SAM AAA /store/test/xrootd).
- Metrics: location_source=skip, skip_prefix_total{reason=}, accepted_total source=skip.

* Fri Aug 28 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.4-1
- Export rucio_skipped_total{reason=matched ignore prefix} and Grafana panel.
- Log skip reason= on openverify rucio_skipped.

* Thu Aug 20 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.3-1
- Default Rucio curl pool min to 1 (grow under load; raise warm floor via puppet).
- Clarify MAXAGE_CONN vs warm handles; Grafana Locate path cache stats cleanup.

* Thu Aug 20 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.2-1
- Instrument Rucio curl pool: TCP/handle reuse (CURLINFO_NUM_CONNECTS), size gauges, grow/shrink.
- Add Grafana "Rucio curl pool" panels on openverify-cms-ops.

* Thu Aug 20 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.1-1
- Sanitize inbound open paths to CMS LFN once (strip site PFN prefixes) before Rucio/cmsd.
- Keeps catalog/cmsd PFN paths on outbound verify and client redirects (xrootd#2394 bounce fix).

* Thu Aug 20 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.5.0-1
- Elastic Rucio libcurl pool (min 50 / max 500): grow under load, shrink idle extras after 15s.
- Drop idle keep-alives after 15s; per-handle connection cache (no CURLSH CONNECT share).
- Disable Expect: 100-continue on list_replicas POST.
- Drop cmsd locate-RTT metric (stalls start a new client open; the per-call mean was not useful).

* Thu Aug 20 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.4.12-1
- Drop cmsd stall-duration histogram; keep stall event/sum counters (stall seconds are config, not latency).

* Thu Aug 20 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.4.11-1
- Reuse Rucio HTTPS via a libcurl easy-handle pool (XRD_OPENVERIFY_RUCIO_POOL_SIZE; default MAX_INFLIGHT).
- Split exhaust/retry logs into client_tried= vs ov_tried=.

* Wed Aug 19 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.4.10-1
- TTL LRU for Rucio list_replicas (lfn, scheme → PFN list) so cmsd-stall retries skip REST.

* Wed Aug 19 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.4.9-1
- Skip Rucio lookups for LFN prefixes (XRD_OPENVERIFY_RUCIO_IGNORE_PREFIX; CMS /store/user).

* Tue Aug 18 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.4.8-1
- Fix fail-safe Prometheus samples (missing braces) so node_exporter accepts the textfile again.

* Tue Aug 18 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.4.7-1
- Raise default XRD_OPENVERIFY_VERIFY_TIMEOUT from 5s to 15s.

* Tue Aug 18 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.4.6-1
- Mass-quarantine fail-safe: stop skipping sites if N unique sites enter quarantine in window T.

* Tue Aug 18 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.4.5-1
- Env-tunable EWMA quarantine (alpha, thresholds, probe cooldown).
- Grafana site-health panel fixed to 0–1 with quarantine threshold lines.

* Tue Aug 18 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.4.4-1
- Drop per-open FileWrapper/Connect/Disc INFO noise from the daemon log.
- Greppable cmsd stall/error/exhaust lines include path=; do not log client opaque.

* Tue Aug 18 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.4.3-1
- Greppable daemon lines: rucio_empty, rucio_exhausted (path + rucio=[] + errors=), openverify_fail reason=.
- Drop XRD_OPENVERIFY_FAILURE_LOG campaign file; grep xrootd.log instead.

* Tue Aug 18 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.4.2-1
- Log result= and path= on rucio lookup soft-fail (empty replica list is greppable).

* Tue Aug 18 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.4.1-1
- Log LFN on rucio-candidates-exhausted (path= next to rucio=[...]).

* Tue Aug 18 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.4.0-1
- Queue wait defaults to twice the verify timeout; requeue queue_timeout/queue_full without tried=.
- Cap per-host inflight at 50% of MAX_INFLIGHT; host_busy skips via tried= and is labeled in metrics.

* Tue Aug 11 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.3.0-1
- Fix memory leak: own wrapped OFS file with std::unique_ptr (RAII).

* Tue Aug 11 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.2.9-1
- Pass through cms-xrd-transit static xrootd.redirect without verify.
- Label accepts as source=xrootd / fallback=transit (not cmsd).

* Mon Aug 10 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.2.8-1
- Skip tape RSEs in Rucio-first locate (type=TAPE / RSE *_Tape).
- Normalize Rucio schemes: wire http/https → davs (never send http to Rucio).

* Mon Aug 10 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.2.7-1
- Lockstep release with xrdmon-collector (systemd enable after reinstall).

* Mon Aug 10 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.2.6-1
- Do not forward client opaque (xrd.gsiusrpxy/tried=) onto outbound verify URLs.

* Mon Aug 10 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.2.5-1
- Rucio verify and accepted redirects use the catalog PFN path (site prefix).
- Root clients get a full-URL redirect (SFS port -1); HTTP keeps host:port.
- Label verify_failures_total with source=rucio|cmsd for Grafana breakdowns.
- Failure log records probe URL/path actually used by XrdCl Open/Stat.

* Mon Aug 10 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.2.4-1
- Write failure campaign log via private append FILE (not XrdSysLogger::Bind).
- Keep normal daemon/plugin traffic on the main xrootd log only.

* Mon Aug 10 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.2.3-1
- Add optional XRD_OPENVERIFY_FAILURE_LOG campaign file for live verify failures.
- Record source, attempt, host/port, LFN, PFN, protocol, stage, reason, and status.

* Wed Aug 05 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.2.2-1
- Enforce walks all Rucio PFNs (cmsd remains capped at 3).
- Pluggable Rucio try-order selector (default random; priority/geoip hooks).
- Split Grafana success/accept-rate panels by source (rucio vs cmsd).

* Wed Aug 05 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.2.1-1
- Split accepted_total attempt counters by source (rucio vs cmsd).
- Honour client tried= when walking Rucio PFN candidates.

* Tue Aug 04 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.2.0-1
- Add feature-flagged Rucio-first replica lookup with cmsd fallback.
- Redirect to site gateway from Rucio PFNs; match scheme to client protocol.
- Add Rucio/location-source Prometheus metrics.

* Fri May 08 2026 OpenVerify maintainers <xrootd-dev@cern.ch> - 0.1.0-1
- Initial RPM packaging for the OpenVerify plugin.
