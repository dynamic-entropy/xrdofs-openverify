# Configuration

Settings are environment variables of the daemon and are read at startup. The settings of the
[locator](locator.md) and the [audit](audit.md) are described there. The
[configuration reference](https://dynamic-entropy.github.io/xrdofs-openverify/reference.html) on the website lists all
settings.

## Mode

| Variable | Effect |
|----------|--------|
| `XRD_OPENVERIFY_OBSERVE` | With `1`, checks the redirects of cmsd and counts the results, but never changes a redirect. No Rucio lookup, even with `XRD_OPENVERIFY_RUCIO=1`, no `tried=` and no second attempt. An open that is not in the cache still waits for its check |
| `XRD_OPENVERIFY_DIRECT_SERVER=1` | After a successful verify on the **cmsd** path (or positive cache with a recorded data server), rewrite the client redirect to that final data-server host:port. Unsafe for EOS when the recorded server is an FST (missing MGM-signed opaque). Not applied to Rucio-first redirects. |
| `XRD_OPENVERIFY_SKIP_PREFIX` | Comma-separated LFN prefixes that skip Rucio **and** the verify probe. One cmsd locate; the redirect is passed to the client (same idea as transit). Matching is the same path-component rule as ignore-prefix. Put `/store/test/xrootd` here — see [SAM AAA](sam-aaa.md). |

## Credentials

The proxy or certificate needs read access at the sites.

| Variable | Effect |
|----------|--------|
| `X509_USER_PROXY` | Proxy for the login to Rucio. Without it every lookup fails. Also used for checks without a client token if `XRD_OPENVERIFY_CERT` is not set |
| `X509_CERT_DIR` | Directory of the grid CAs, normally `/etc/grid-security/certificates`. Without it, checks over HTTPS trust only the system CAs, and copies at many grid sites fail with `tls_error`. The locator uses the normal directory if this is not set |
| `XRD_OPENVERIFY_CERT` | Service certificate for checks without a client token. Ignored unless `XRD_OPENVERIFY_KEY` is also set |
| `XRD_OPENVERIFY_KEY` | Private key for `XRD_OPENVERIFY_CERT` |

## Rucio

| Variable | Effect |
|----------|--------|
| `XRD_OPENVERIFY_RUCIO` | With `1`, asks Rucio for copies before cmsd and redirects to the site gateway in the PFN. If Rucio has no usable copy or does not answer, the live locator and cmsd follow. HTTP clients never go to cmsd |
| `XRD_OPENVERIFY_RUCIO_ACCOUNT` | Rucio account. Required for Rucio. Without it every lookup fails |
| `XRD_OPENVERIFY_RUCIO_URL` | Rucio REST base URL (default `https://cms-rucio.cern.ch`) |
| `XRD_OPENVERIFY_RUCIO_AUTH_URL` | Rucio auth base URL (default `https://cms-rucio-auth.cern.ch`) |
| `XRD_OPENVERIFY_RUCIO_TIMEOUT` | HTTP timeout seconds for Rucio auth/list (default `10`) |
| `XRD_OPENVERIFY_RUCIO_SELECT` | Rucio PFN try-order: `rucio` (default; the order Rucio returns for `sort=geoip`), `random`, `priority` (Rucio priority), or `geoip` (sites in the client's country first, then its continent, then the rest; random within each group). `geoip` takes the client's country from its IP address with `XRD_OPENVERIFY_GEOIP_DB` and the site's country from the RSE name. If the client's place is unknown, the order is random. In this mode Rucio only supplies the list of sites and does not receive the client address. With the other values the client IP is sent as `X-Forwarded-For` for `sort=geoip`, but the CMS Rucio order was the same for European and American clients in December 2026. Next PFNs are tried only after the current one fails verify |
| `XRD_OPENVERIFY_GEOIP_DB` | MaxMind country or city database for `geoip` (default `/usr/share/GeoIP/GeoLite2-Country.mmdb`, where `geoipupdate` writes it). The RPM does not install a database. Without one, `geoip` logs a warning and uses a random order. Read once at startup |
| `XRD_OPENVERIFY_RUCIO_IGNORE_PREFIX` | Comma-separated LFN prefixes that skip Rucio `list_replicas` and fall through to **cmsd with verify still on**. Examples: `/store/user` (not in Rucio), `/tmp` (local SAM/test files). Does **not** stop OpenVerify probes. |
| `XRD_OPENVERIFY_RUCIO_CACHE_TTL` | `list_replicas` LRU TTL in seconds (default `60`; `0` disables). Key is `(lfn, scheme)`; replica set is reused across cmsd-stall retries |
| `XRD_OPENVERIFY_RUCIO_CACHE_SIZE` | Max LRU entries (default `8192`; `0` disables) |
| `XRD_OPENVERIFY_RUCIO_POOL_MIN` | Warm libcurl easy handles for Rucio HTTPS (default `1`; raise it under load) |
| `XRD_OPENVERIFY_RUCIO_POOL_MAX` | Pool cap (default `500`). Grows when all handles are busy; shrinks idle extras after 15s. Wait only at max |
| `XRD_OPENVERIFY_RUCIO_POOL_SIZE` | Optional alias for `POOL_MIN` |

## Checks

| Variable | Effect |
|----------|--------|
| `XRD_OPENVERIFY_VERIFY_TIMEOUT` | Timeout in seconds for each step of a check: open, stat, read and close (default `15`) |
| `XRD_OPENVERIFY_CACHE_MAX` | Most check results in the cache (default `65536`; `0` removes the limit). The least recently used ones are dropped first |
| `XRD_OPENVERIFY_MAX_INFLIGHT` | Most checks that run at once (default `32`) |
| `XRD_OPENVERIFY_MAX_INFLIGHT_PER_HOST` | Most checks that run at once for one `host:port` (default 50% of `XRD_OPENVERIFY_MAX_INFLIGHT`). Other copies at that host are skipped |
| `XRD_OPENVERIFY_MAX_INFLIGHT_CMSD` | Most checks of cmsd redirects that may wait or run at once (default 50% of `XRD_OPENVERIFY_MAX_INFLIGHT`). cmsd redirects beyond it go to the client unverified, so slow regional redirectors cannot take every slot from Rucio redirects |
| `XRD_OPENVERIFY_MAX_WAITERS` | Most checks that may wait for a slot (default `128`). Redirects beyond it go to the client unverified |
| `XRD_OPENVERIFY_QUEUE_TIMEOUT_MS` | Longest wait for a slot in milliseconds (default twice `XRD_OPENVERIFY_VERIFY_TIMEOUT`). After it the redirect goes to the client unverified |

Checks of one server that run at the same time use up to 4 connections, because a server handles the requests of a
connection one after the other. In the logs of the site, the additional ones have the user names `verify1` to `verify3`.
This is only for root.

## Quarantine

| Variable | Effect |
|----------|--------|
| `XRD_OPENVERIFY_EWMA_ALPHA_FAIL` | Failure blend into site badness score (default `0.05`; smaller = slower quarantine) |
| `XRD_OPENVERIFY_EWMA_ALPHA_SUCCESS` | Success decay of site badness score (default `0.10`; larger = faster recovery) |
| `XRD_OPENVERIFY_MIN_ATTEMPTS` | Verify samples before a site can enter or leave quarantine (default `20`) |
| `XRD_OPENVERIFY_QUARANTINE_THRESHOLD` | Enter quarantine when EWMA is at/above this (default `0.6`) |
| `XRD_OPENVERIFY_RECOVER_THRESHOLD` | Leave quarantine when EWMA is at/below this (default `0.4`; clamped to quarantine) |
| `XRD_OPENVERIFY_PROBE_COOLDOWN` | Seconds between probes of a quarantined site (default `60`). Sets the time in which XrdCl does not reconnect after an error to half of it, unless `XRD_STREAMERRORWINDOW` is set |
| `XRD_OPENVERIFY_FAILSAFE_MAX_SITES` | Unique sites entering quarantine in the fail-safe window that trip the circuit breaker (default `8`; `0` disables). While tripped, OpenVerify stops skipping sites for one window |
| `XRD_OPENVERIFY_FAILSAFE_WINDOW` | Fail-safe detection window and hold time in seconds (default `300`) |

## Metrics

| Variable | Effect |
|----------|--------|
| `XRD_OPENVERIFY_METRICS_PATH` | Absolute path of the metrics file. If it is not set, the plugin writes `openverify_metrics.prom` in the working directory of the daemon. An empty value turns the file off |
| `XRD_OPENVERIFY_METRICS_INSTANCE` | Value of the label `xrootd_instance` (default the name of the working directory). An empty value removes the label |
