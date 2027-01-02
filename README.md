# XrdOfsOpenVerify

An XRootD `XrdSfsFileSystem` plugin that wraps the native filesystem and
checks that a copy can be read before it sends a client there. The check opens
the file and reads its first and last byte. It compares no checksum.

## Build

```bash
cd build
cmake ..
make
```

## Tests

```bash
ctest --test-dir build --output-on-failure
python3 tests/integration/run.py build/libXrdOfsOpenVerify.so
```

The first command runs the unit tests. The second starts a real redirector with the plugin, cmsd, data servers and
a fake Rucio on loopback addresses, in both locator modes, and reads files with `xrdcp` and HTTP. It needs the
server and client packages of XRootD 6.2 or later, `openssl` and a user other than root, and takes about a minute.
Add `-k http` to run only the tests with `http` in the name. If a test fails, it keeps the logs of the servers.

GitHub runs both on EL9 and EL10 with the latest XRootD, for every pull request and every push to `master`. A
release is only published if the integration tests pass with its RPMs.

`python3 tests/integration/benchmark.py build/libXrdOfsOpenVerify.so` measures on the same servers how long opens take.

## Website

The website is in `site/`, without a build step. A push to `master` that changes it publishes it on GitHub Pages.
Its `reference.html` lists all settings, so update it with the table below.

## Installation

```bash
sudo cmake --install build
```

## RPM packaging

```bash
# Local build (needs rpmdevtools, cmake toolchain, xrootd-server-devel, …)
./build-all-rpms.sh

# Normal release: build in podman, publish to the yum repo, puppet lab nodes
./scripts/publish-rpms-to-yum.sh
```

RPMs land under `~/rpmbuild/RPMS`. Lab canary/cluster hosts install from the yum repo via puppet.

## XRootD configuration

Add the plugin in your server config:
```
xrootd.fslib ++ libXrdOfsOpenVerify.so
```

Optional environment variables (see `include/OpenVerifyMetrics.hh` for the full set):

| Variable | Effect |
|----------|--------|
| `XRD_OPENVERIFY_OBSERVE=1` | Metrics + verify on miss; no Rucio lookup (even with `XRD_OPENVERIFY_RUCIO=1`); no `tried=` / retry; cmsd redirect unchanged |
| `XRD_OPENVERIFY_DIRECT_SERVER=1` | After a successful verify on the **cmsd** path (or positive cache with a recorded data server), rewrite the client redirect to that final data-server host:port. Unsafe for EOS when the recorded server is an FST (missing MGM-signed opaque). Not applied to Rucio-first redirects. |
| `XRD_OPENVERIFY_RUCIO=1` | Enable Rucio-first locate: query CMS Rucio for replicas before cmsd; redirect to the site gateway from the PFN; fall back to cmsd on empty/auth/timeout/all candidates failed |
| `XRD_OPENVERIFY_RUCIO_URL` | Rucio REST base URL (default `https://cms-rucio.cern.ch`) |
| `XRD_OPENVERIFY_RUCIO_AUTH_URL` | Rucio auth base URL (default `https://cms-rucio-auth.cern.ch`) |
| `XRD_OPENVERIFY_RUCIO_ACCOUNT` | Rucio account (required when Rucio lookup is enabled) |
| `XRD_OPENVERIFY_RUCIO_TIMEOUT` | HTTP timeout seconds for Rucio auth/list (default `10`) |
| `XRD_OPENVERIFY_VERIFY_TIMEOUT` | Outbound XrdCl Open/Stat/VectorRead probe timeout in seconds (default `15`). FIFO wait defaults to twice this |
| `XRD_OPENVERIFY_MAX_INFLIGHT_CMSD` | Most checks of cmsd redirects that may wait or run at once (default 50% of `XRD_OPENVERIFY_MAX_INFLIGHT`). cmsd redirects beyond it go to the client unverified, so slow regional redirectors cannot take every slot from Rucio redirects |
| `XRD_OPENVERIFY_RUCIO_SELECT` | Rucio PFN try-order: `rucio` (default; the order Rucio returns for `sort=geoip`), `random`, `priority` (Rucio priority), or `geoip` (sites in the client's country first, then its continent, then the rest; random within each group). `geoip` takes the client's country from its IP address with `XRD_OPENVERIFY_GEOIP_DB` and the site's country from the RSE name. If the client's place is unknown, the order is random. In this mode Rucio only supplies the list of sites and does not receive the client address. With the other values the client IP is sent as `X-Forwarded-For` for `sort=geoip`, but the CMS Rucio order was the same for European and American clients in December 2026. Next PFNs are tried only after the current one fails verify |
| `XRD_OPENVERIFY_GEOIP_DB` | MaxMind country or city database for `geoip` (default `/usr/share/GeoIP/GeoLite2-Country.mmdb`, where `geoipupdate` writes it). The RPM does not install a database. Without one, `geoip` logs a warning and uses a random order. Read once at startup |
| `XRD_OPENVERIFY_RUCIO_IGNORE_PREFIX` | Comma-separated LFN prefixes that skip Rucio `list_replicas` and fall through to **cmsd with verify still on**. Examples: `/store/user` (not in Rucio), `/tmp` (local SAM/test files). Does **not** stop OpenVerify probes. |
| `XRD_OPENVERIFY_SKIP_PREFIX` | Comma-separated LFN prefixes that skip Rucio **and** the verify probe. One cmsd locate; the redirect is passed to the client (same idea as transit). Matching is the same path-component rule as ignore-prefix. Put `/store/test/xrootd` here — see [SAM AAA](#sam-aaa-storetestxrootd) below. |
| `XRD_OPENVERIFY_RUCIO_CACHE_TTL` | `list_replicas` LRU TTL in seconds (default `60`; `0` disables). Key is `(lfn, scheme)`; replica set is reused across cmsd-stall retries |
| `XRD_OPENVERIFY_RUCIO_CACHE_SIZE` | Max LRU entries (default `8192`; `0` disables) |
| `XRD_OPENVERIFY_RUCIO_POOL_MIN` | Warm libcurl easy handles for Rucio HTTPS (default `1`; raise via puppet under load) |
| `XRD_OPENVERIFY_RUCIO_POOL_MAX` | Pool cap (default `500`). Grows when all handles are busy; shrinks idle extras after 15s. Wait only at max |
| `XRD_OPENVERIFY_RUCIO_POOL_SIZE` | Optional alias for `POOL_MIN` |
| `XRD_OPENVERIFY_EWMA_ALPHA_FAIL` | Failure blend into site badness score (default `0.05`; smaller = slower quarantine) |
| `XRD_OPENVERIFY_EWMA_ALPHA_SUCCESS` | Success decay of site badness score (default `0.10`; larger = faster recovery) |
| `XRD_OPENVERIFY_MIN_ATTEMPTS` | Verify samples before a site can enter or leave quarantine (default `20`) |
| `XRD_OPENVERIFY_QUARANTINE_THRESHOLD` | Enter quarantine when EWMA is at/above this (default `0.6`) |
| `XRD_OPENVERIFY_RECOVER_THRESHOLD` | Leave quarantine when EWMA is at/below this (default `0.4`; clamped to quarantine) |
| `XRD_OPENVERIFY_PROBE_COOLDOWN` | Seconds between probes of a quarantined site (default `60`). Sets the time in which XrdCl does not reconnect after an error to half of it, unless `XRD_STREAMERRORWINDOW` is set |
| `XRD_OPENVERIFY_FAILSAFE_MAX_SITES` | Unique sites entering quarantine in the fail-safe window that trip the circuit breaker (default `8`; `0` disables). While tripped, OpenVerify stops skipping sites for one window |
| `XRD_OPENVERIFY_FAILSAFE_WINDOW` | Fail-safe detection window and hold time in seconds (default `300`) |
| `X509_USER_PROXY` | X.509 proxy used for Rucio `x509_proxy` auth (same default credentials path as verify) |
| `X509_CERT_DIR` | Grid CA directory for checks over HTTPS, normally `/etc/grid-security/certificates`. Without it they trust only the system CAs, and copies at many grid sites fail with `tls_error` |

Rucio scheme selection follows the client wire protocol: `http`/`https` → Rucio protocol `davs` (Rucio does not know `http`), otherwise `root`. `list_replicas` always sends the normalized Rucio scheme. Successful and empty lists are cached in a TTL LRU keyed by `(lfn, scheme)` (`XRD_OPENVERIFY_RUCIO_CACHE_TTL` / `_SIZE`) so cmsd-stall client retries do not re-hit the REST API; try-order is re-applied on every cache hit. Auth and `list_replicas` share an elastic pool of long-lived libcurl easy handles (`XRD_OPENVERIFY_RUCIO_POOL_MIN`/`_MAX`, default 1–500; set `POOL_MIN` in puppet if a host needs a warm floor) with a DNS/TLS-session cache; idle TCP keep-alives older than 15s are not reused (`CURLOPT_MAXAGE_CONN` — the warm min still keeps the *handles*), and idle extra handles shrink back toward min. Candidate try-order is pluggable (`OpenVerifyRucioSelector`); only the first chosen PFN is verified unless it fails, then the next, and so on. Client `tried=` is honoured when walking Rucio PFNs. In enforce mode every Rucio PFN is tried (no 3-cap); cmsd fallback remains capped at 3. Failed Rucio gateway candidates are accumulated into `tried=` for the cmsd fallback. **Tape replicas are dropped** before try-order (PFN `type=TAPE` or RSE name ending in `_Tape`) so OpenVerify never verify-opens or redirects to tape — Disk and Tape often share a gateway host with different PFN paths. LFNs matching `XRD_OPENVERIFY_RUCIO_IGNORE_PREFIX` skip `list_replicas` entirely and go straight to cmsd **with verify still on**. LFNs matching `XRD_OPENVERIFY_SKIP_PREFIX` skip Rucio **and** verify: cmsd locates once and the client follows the hop.

OpenVerify sanitizes the **inbound** open path once to a CMS LFN (substring from the first `/store/`), stripping site prefixes such as `/eos/cms/` or `/dcache/uscmsdisk/`. That way a client that retries the federation with a PFN after load-balancer fallback ([xrootd#2394](https://github.com/xrootd/xrootd/issues/2394)) still hits Rucio/`cmsd` with `/store/...` instead of `http=400`. Rucio `list_replicas` and the wrapped cmsd `open` use that LFN. **Outbound** verify and client redirects keep the catalog PFN path (site prefix) that Rucio returned — or whatever path cmsd redirects with. Both dialects redirect with a full URL (`SFS_REDIRECT` with port `-1`). Because Rucio reports WebDAV replicas under its `davs` protocol id, and `dav`/`davs` are client-side input aliases that no HTTP client will follow in a `Location:` header, HTTP redirect URLs are translated to their wire scheme first (`davs://` → `https://`, `dav://` → `http://`).

**HTTP clients never go to cmsd.** HTTP redirects do not work through AAA, because the regional redirectors do not serve HTTPS. From 0.5.21 the plugin does not ask cmsd for HTTP clients, except in observe mode or without `XRD_OPENVERIFY_RUCIO`. `GET`, `HEAD`, `PROPFIND` and checksum requests go to a checked Rucio copy, or to one found by the [live locator](#locating-files-without-cmsd) if that is on. Otherwise the client gets an error:

| Case | Status |
|------|--------|
| Rucio has no copy for HTTP, or the path is in `RUCIO_IGNORE_PREFIX` or `SKIP_PREFIX` | 502 for paths with a static `xrootd.redirect` (normally `/store`), else 404 |
| Rucio has copies or the live locator found some, but none passed the check | 502 |
| The Rucio lookup failed, or the live locator took too long or was too busy | 504 |
| `PUT`, `MKCOL` and other changes | 403 |

XRootD answers a 404 under `/store` with its static redirect to the AAA transit redirector, so the plugin cannot use 404 there. XRootD looks up a file before it deletes it, so `DELETE` is redirected to one of the copies, and that site decides. Full-URL redirects over HTTP need XRootD 6.2.0 or later.

**Jobs that want a second server:** CMSSW reads a file from two servers if it can. To get another one, it opens the file again with the servers it has in `tried=` and `triedrc=resel`. If these are all copies in Rucio, the open ends with "no replicas" (0.6.5+) and the job goes on with the server it has. Before, cmsd was asked, and nearly always named a site that the job already had. Without a working server CMSSW does not send `resel`, and cmsd is still asked.

**Static xrootd.redirect fallback:** CMS global redirectors have `xrootd.redirect cms-xrd-transit.cern.ch:1094 ? /store`. When cmsd has no server for a file, XRootD replaces the ENOENT with this redirect after the plugin's `open()` returns, so OpenVerify never sees or verifies it. OpenVerify reads the same rules from the config file and counts these opens as `outcome=transit` (`source=xrootd` / `fallback=transit`) instead of `cmsd_error`. A client that comes back with this redirector in `tried=` gets the ENOENT, and that still counts as `cmsd_error`.

## SAM AAA `/store/test/xrootd`

CMS SAM/ETF AAA tests open this namespace **themselves**. OpenVerify does not invent the path. Typical LFN:

```
/store/test/xrootd/<CMS_SITE>/store/mc/SAM/...
```

ETF `org.cms.SE-XRootD-9federation` and WN `CE-cms-xrootd-access` hardcode `root://cms-xrd-global.cern.ch//store/test/xrootd/` + sitename + SAM LFN. Site-direct `SE-XRootD-4crt-read` never appears on global.

The prefix is a **cmsd/TFC pin**, not a Rucio DID ([XRootDTFCchanges](https://twiki.cern.ch/twiki/bin/view/CMSPublic/XRootDTFCchanges)). The SAM files exist at tens of RSEs; without a unique namespace, cmsd could send the client anywhere. Each **site** TFC maps `/store/test/xrootd/$SITENAME/store/(.*)` to the same PFN as `/store/$1`. Global has `all.export /` and **no** per-site rewrite. Subscription bubbles site → regional → global, so `xrdfs cms-xrd-global01 locate //store/test/xrootd/T2_US_Wisconsin/...` correctly returns **US regionals** (e.g. `xrootd.unl.edu`, `cmsxrootd2.fnal.gov`), not Wisconsin.

Vanilla AAA (no OpenVerify): cmsd redirects the **client** to the regional; the client walks to the site; site TFC strips the prefix. OpenVerify instead verify-opens the regional hop **from the global host**.

Two knobs, different strength:

| Env | Rucio REST | Verify probe | Client redirect |
|-----|------------|--------------|-----------------|
| `XRD_OPENVERIFY_RUCIO_IGNORE_PREFIX=/store/test/xrootd` | skipped | **still runs** on cmsd hops | after up to 3 probes |
| `XRD_OPENVERIFY_SKIP_PREFIX=/store/test/xrootd` | skipped | **skipped** | cmsd hop unchanged (client follows AAA) |

Ignore-prefix alone does **not** stop hammering. Put `/store/test/xrootd` on `SKIP_PREFIX`. Do not unwrap the pin and Rucio-lookup the inner `/store/mc/SAM/...` DID — that would test the catalog, not cmsd export + site TFC.

### Why the caches do not absorb this traffic

1. **Inbound LFN is the wrapper.** `CmsLfnFromPath` takes the first `/store/`, so the path stays `/store/test/xrootd/<SITE>/store/mc/SAM/...`. The real DID is the inner `/store/mc/SAM/...`. Rucio `list_replicas` on the wrapper is empty or meaningless; each site wrapper is a distinct LFN.

2. **Rucio list cache is `(lfn, scheme)`** on that inbound wrapped path. Every `/store/test/xrootd/<SITE>/...` is a separate empty entry. ETF hits every CMS site in parallel, so the LRU fills with unique keys instead of coalescing.

3. **Verify cache is `(host:port, path)`** with ~15s negative / 120s positive TTL. The path includes the site wrapper, so Wisconsin vs Nebraska vs CIEMAT are different keys for the same file. **Same-key repeats are cached:** one `(xrootd.unl.edu:1094, /store/test/xrootd/T2_US_Wisconsin/...)` is probed on miss, then negative for ~15s; 5Hz client retries of that exact key are `negative_cache` / single-flight, not 5 XrdCl opens per second. A 5Hz line at a regional (or on the `/store/test/xrootd` prefix) is **fan-out**: ETF opens every `<SITE>` wrapper in parallel; each wrapper is a different path and usually locates the **same** regional first. N site keys × ~1 probe per 15s is several Hz at UNL/FNAL.

4. **The verify cache comes before quarantine.** Quarantine only applies if the cache has no result for the key. So a wrapper that was not checked recently is skipped at a hot regional, which is probed again after the cooldown.

5. **`tried=` dialect mismatch.** OpenVerify injects `host:port`; clients often send `+NNhostname`. cmsd frequently returns the **same regional** again (`ov_tried=unl,unl,unl`), so the 3-cap does not walk the tree.

6. **Empty Rucio does not stop cmsd.** cmsd still locates the **export prefix**. UNL/FNAL advertise `/store/test/xrootd/...` even when the file is not at that regional.

### Structural hammering from the global redirector

Monitoring “source site = `cms-xrd-global-test.cern.ch`” (or prod global) for `/store/test/xrootd/T2_US_Wisconsin` is **OpenVerify’s outbound XrdCl probes**, not ETF. The SAM client opened global; the plugin then opened the regional from CERN.

Typical enforce flow without `SKIP_PREFIX`:

1. Client opens the wrapped LFN on global.
2. Rucio ignore/empty — cmsd still runs.
3. cmsd locates a regional (UNL/FNAL for a US-site pin).
4. OpenVerify **from CERN** opens `root://xrootd.unl.edu:1094//store/test/xrootd/T2_US_Wisconsin/store/mc/SAM/...` with the **redirector** host proxy/cert, not the SAM client’s VOMS/GSI.
5. UNL TFC does not map Wisconsin’s prefix → `permission_denied` / `operation_expired`.
6. Enforce retries up to 3 cmsd hops (often the same regional). The client retries after 5s stalls. ETF does this for **every** CMS site’s wrapper at once.

What is wrong in the strategy for this namespace:

- Verify treats a **locate hop** (regional redirector) as a file server.
- The probe uses redirector credentials, so site authz/TFC never sees the real client.
- Rucio ignore/empty only skips REST; cmsd verify still runs.
- Enforce `tried=` + 3-cap **multiplies** probes; same regional repeats.
- Each site wrapper is a new cache key, so caches cannot collapse the fan-out.

`SKIP_PREFIX` restores vanilla AAA for this namespace: one cmsd open, pass the redirect, let the **client** walk regional → site, let **site TFC** strip the pin.

Use `skip_prefix_total{reason=…}` to count these requests.

## Daemon logging

- INFO records startup configuration.
- WARN identifies degraded operation, including Rucio service failures, refused
  cleartext bearer probes, unexpected cmsd errors, exhausted cmsd retries and
  fail-safe transitions.
- ERROR identifies local failures such as an unavailable curl pool, inability
  to create a token file or failure to allocate an underlying file.
- XRootD debug mode (`XRDDEBUG` set) adds DEBUG records for failed probes
  (`openverify_fail` with source, host, reason, path and stage), Rucio
  candidate exhaustion, cmsd retries and ordinary ENOENT misses. Enable this
  briefly for diagnosis since XRootD itself also emits detailed traces.

Use the Prometheus counters for successes, cache hits, skipped requests,
quarantine, queue pressure, stalls and lookup outcomes. A failed probe is
counted once by the worker that issued it, including when other requests
share its result.

## CMSD recovery audit

Prometheus counts fallback outcomes even with auditing off. To collect individual
LFNs on a Rucio-first canary, set these variables in the daemon environment
and restart that instance. No XRootD debug flag is needed.

```ini
XRD_OPENVERIFY_AUDIT=1
XRD_OPENVERIFY_AUDIT_PATH=/var/log/xrootd/fed/openverify-audit.jsonl
XRD_OPENVERIFY_AUDIT_INCLUDE_SKIPPED=0
```

- `XRD_OPENVERIFY_AUDIT` defaults to off. Only `1` enables writes.
- `XRD_OPENVERIFY_AUDIT_PATH` defaults to `/var/log/xrootd/openverify-audit.jsonl`.
  Use a separate absolute path per daemon on local storage. Pre-create a
  private directory writable by the service account. New files use mode
  `0600`. The plugin rejects symlinks, non-regular files and group or other
  permissions. Rotate by rename and keep archives private. The plugin
  synchronously appends one line per selected recovery and reopens the file
  for each append. Monitor write failures and space on the canary.
- `XRD_OPENVERIFY_AUDIT_INCLUDE_SKIPPED=1` also records verified or cached
  CMSD accepts for `RUCIO_IGNORE_PREFIX` paths. This can include many personal
  LFNs. `SKIP_PREFIX` passthroughs never qualify.

A record means a Rucio-first open fell back to CMSD and OpenVerify accepted
a verified or positive-cache redirect. It does not confirm a client read.
Retries within that open produce one record. Stalls, failures, unverified
redirects, static transit, observe mode and direct Rucio successes stay out
of this file. A later client retry is a new open. To count distinct files,
deduplicate on `lfn` within the chosen time window.

The JSON line contains Unix `timestamp_ms`, normalized `lfn` without query or
fragment, `protocol` (`root` or `davs`), `reason`, `cmsd_host` before any
direct-server rewrite, `data_server` (where the probe behind `cmsd_host` ended,
empty if unknown), `cmsd_attempts` and `disposition` (`verified` or `cache`).
`rucio_http_status` is the list response code or zero if none was received.
`rucio_cache_hit` means the list evidence came from cache. It is independent
of the positive verification cache. `lookup_us` covers the list call and
`elapsed_us` spans that call through the terminal decision, before audit I/O.
PFN counts cover returned entries, scheme filtering, invalid PFNs, tape
filtering and eligible candidates. Exhaustion records include counts of
client exclusions, quarantines, negative cache entries and failed attempts.
No opaque CGI, raw PFNs, client identities or error text are copied.

List distinct LFNs recovered after empty results, including cached results.

```sh
jq -r 'select(.reason == "empty") | .lfn' /var/log/xrootd/fed/openverify-audit.jsonl | LC_ALL=C sort -u
```

See [CMSD dependency measurements](docs/prometheus.md#cmsd-dependency) for
counter definitions, empty-result caveats and example queries.

### Sampled client retry trace

Enable `XRD_OPENVERIFY_AUDIT=1` and set `XRD_OPENVERIFY_AUDIT_TRACE_PERCENT=5`
to trace a stable sample of approximately 5% of normalized LFNs. The default
is 0. Invalid percentages disable sampling. Every eligible open of a selected
file is logged, so a hot file can account for more than 5% of requests.
The trace includes direct Rucio decisions, retries, stalls and errors.
It follows `AUDIT_INCLUDE_SKIPPED` for ignored prefixes and excludes full
verification bypasses. The separate file appends `.trace.jsonl` to the
audit path. Rotate and protect both files. Session IDs can contain login
names, process numbers and network addresses. Keep them out of Prometheus.

Starting in 0.5.14, `XRD_OPENVERIFY_AUDIT_TRACE_EXHAUSTED=1` also traces
every verified or cached CMSD recovery after Rucio candidate exhaustion.
It defaults to off and requires auditing. It works even at 0% sampling.
An open matching both rules produces one trace. Check `sampled_lfn` and
`exhausted_recovery` to see which rules matched. An unsampled file may
lack earlier redirects. Empty results, stalls and unsuccessful fallbacks
remain subject to sampling. Set both trace controls to zero to stop tracing.

Group events by redirector, nonempty `session`, `client_host` and `lfn`
in `timestamp_us` order. Check whether a previous `gateway` appears in the
next open's `incoming_matches`. For `retry_exhausted`, the trace records the
last CMSD gateway returned to the client without counting a checked recovery.
The trace and recovery record share a decision timestamp and elapsed time
captured before either file write. `incoming_matches` contains only Rucio candidates
skipped because of the incoming list. The separate `incoming_hosts` array includes
other reported hops such as managers and data servers. It keeps up to 32
dotted DNS names and IP addresses in request order, stripping ports and
omitting URLs, single-label names and cluster tokens. Raw CGI is never saved.
`ov_rucio_added` and `ov_cmsd_added` record distinct endpoints added to
OpenVerify's local list during this open, before normalization for CMSD.
The last addition might never be sent if retries end. Each array is limited
to 32 entries. `hosts_truncated` flags overflow.

`incoming_triedrc` reports the latest comma-separated code, matching CMSD.
`incoming_triedrc_history` preserves the last 32 entries in order and
`triedrc_truncated` flags overflow. Unknown values become `other`. An
absent key produces `absent` and an empty history. Hosts and codes need
not correspond one-to-one. A manager can be listed alongside a failed server.
A session may belong to a proxy, and reconnects may change the session.
Only client or storage logs can establish a particular read failure.
The trace captures routing decisions and leaves retry policy unchanged.

## Locating files without cmsd

Most files in `/store/user`, `/store/group` and `/store/unmerged` are not in Rucio. The locator finds them
without cmsd, by asking the sites. It needs 0.6.0 or later and is off by default. It has two modes:

- `shadow`: it runs in the background after each open that Rucio could not answer, and its result is compared
  with that of cmsd. Clients do not notice it.
- `live`: it answers clients. The order is Rucio, then the locator, then cmsd.

```bash
XRD_OPENVERIFY_LOCATE=shadow   # or live
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `XRD_OPENVERIFY_LOCATE` | off | `shadow` or `live`. Needs `XRD_OPENVERIFY_RUCIO=1`. |
| `XRD_OPENVERIFY_LOCATE_PREFIX` | `/store/user,/store/group,/store/unmerged`; `/store` in live mode | Paths to look for. |
| `XRD_OPENVERIFY_LOCATE_WORKERS` | `8`; `64` in live mode | Lookups at once. If 1000 more are waiting, new ones are dropped. |
| `XRD_OPENVERIFY_LOCATE_TIMEOUT` | `5` | Seconds for a search to find the file (`10` seconds per step in 0.6.0). |
| `XRD_OPENVERIFY_LOCATE_REDIRECTORS` | `xrootd-cms.infn.it` | Root endpoints in Rucio that are redirectors of a federation. The locator asks them last, and not at all in live mode. Copies that Rucio lists there are also tried last (0.6.6+). The check of such a copy fails if it ends at a server with another domain, because the redirector then sent it to another federation. |

How it works:

- Every hour it reads the disk RSEs and their WAN read endpoints from Rucio. It computes the PFNs itself.
  It saves the list in `$STATE_DIRECTORY/openverify-sites.json` (`/var/lib/xrootd` with the systemd units of XRootD),
  so that it also works after a restart while Rucio is down (0.6.2+). Without `STATE_DIRECTORY` nothing is saved.
- It sends stats in the protocol of the client: XRootD stats for root, HEAD requests for HTTP. They use
  `XRD_OPENVERIFY_CERT` and `XRD_OPENVERIFY_KEY`, or else `X509_USER_PROXY`, and never a client token. That
  identity needs read access to the user areas of the sites.
- It remembers the site of each file (30 minutes) and of each directory (1 day). The next file of a directory
  needs one stat instead of one per site. The usual site of a user, group area or dataset is tried first for a
  new directory.
- A file that is not at the expected site is looked for at all sites. If no site has it, one stat of its
  directory at every site tells where later files of that directory can be (5 minutes).
- After the first site that has the file, it waits up to 0.3 seconds for others (0.6.4+). It remembers up to 4 sites
  for each directory.
- A search ends when a site has the file, when all sites have replied, or after `XRD_OPENVERIFY_LOCATE_TIMEOUT`.
  For a missing file, the search for its directory follows, but a client does not wait for that.
- Only "yes" and "no" count (0.6.1+). Sites that refuse, fail or do not reply in time are ignored. A missing file is
  "absent" if at least half of all sites said no, else "unknown". A redirector never counts as a site that says no.
- Sites that often do not reply are avoided (0.6.1+). The locator scores them like the read checks do, with the same
  `XRD_OPENVERIFY_EWMA_*`, `MIN_ATTEMPTS`, `*_THRESHOLD` and `PROBE_COOLDOWN` settings, but separately: a missing
  reply or a failed login is a failure, any reply is a success. An avoided site is asked once per cooldown. These scores have no effect
  on copies from Rucio and cmsd, and failed read checks have no effect on the locator.

In live mode:

- Files are looked for when Rucio has no copy, when none of its copies could be read, when the Rucio lookup
  failed, and for paths in `RUCIO_IGNORE_PREFIX`. Paths in `SKIP_PREFIX` still go to cmsd.
- If more than one site has the file, the order is the one of `XRD_OPENVERIFY_RUCIO_SELECT` (0.6.4+). With `geoip`, the
  client goes to a site in its country or continent if there is one.
- A file that was found is checked like a Rucio copy before the client is sent there. At most 3 sites are tried.
  Sites in the client's `tried=` and sites that just failed the check are not asked.
- An open waits up to 2 seconds. If the search still runs, the client is told to come back after 2 seconds and
  joins the same search. A search for a missing file takes up to 5 seconds.
- Root clients go to cmsd if the file was not found, or after 10 seconds. If the queue is full, they go at once.
- Failed checks are remembered for 30 seconds instead of 15, so that a client that comes back does not repeat them.
- HTTP clients never go to cmsd. They get an error if the file was not found, or after 45 seconds.
- `stat` from root clients is answered in the same order. `locate`, `exists`, `dirlist`, checksums of root clients
  and all writes are not changed, and on a redirector most of them still need cmsd.

With `XRD_OPENVERIFY_AUDIT=1`, disagreements go to `<XRD_OPENVERIFY_AUDIT_PATH>.locate.jsonl`: files that only
cmsd or only the locator found, and files found at different sites. `skipped_sites` lists the sites that
did not say no and could have a file that only cmsd found (`null` for a cached result). `rucio` is the result of the Rucio lookup. Like the audit log, it contains personal
LFNs, is only readable by the service account, and needs its own rotation.

The metrics are in [docs/prometheus.md](docs/prometheus.md#locator). Sites without a usable endpoint are in
[docs/rse-endpoints-todo.md](docs/rse-endpoints-todo.md).

## Metrics (Prometheus)

Counters and example queries are documented in
[docs/prometheus.md](docs/prometheus.md). Set `XRD_OPENVERIFY_METRICS_PATH` (and
optionally `XRD_OPENVERIFY_METRICS_INSTANCE`) for textfile export; see
`include/OpenVerifyMetrics.hh` for environment variables.