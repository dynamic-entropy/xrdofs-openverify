# OpenVerify Prometheus metrics

Metrics are written in Prometheus text exposition format via
`XRD_OPENVERIFY_METRICS_PATH` (node_exporter `textfile_collector`).

The settings are in the [configuration](configuration.md).
Rucio-first locate (`XRD_OPENVERIFY_RUCIO=1`) adds lookup/source counters below.

## Grafana dashboards

Importable JSON (Grafana → Dashboards → Import; pick your Prometheus datasource).
Panels use the **Datasource** dropdown (`$datasource`). Pasting JSON into an
existing dashboard without that variable leaves `${DS_PROMETHEUS}` as a literal UID.

| File | Audience |
|------|----------|
| [`docs/grafana/openverify-developer.json`](grafana/openverify-developer.json) | Plugin internals: result cache, check queue, timing, Rucio connections |
| [`docs/grafana/openverify-cms-ops.json`](grafana/openverify-cms-ops.json) | CMS ops: where each open was sent, whether that was checked, and which sites fail |
| [`docs/grafana/openverify-cmsd-readiness.json`](grafana/openverify-cmsd-readiness.json) | CMSD retirement readiness (0.5.20+): dependency and its trend, why cmsd was asked, requests other than read opens, bypassed paths, audit writes and whether the locator can replace cmsd (0.6.0+) |
| [`docs/grafana/openverify-locator.json`](grafana/openverify-locator.json) | Locator (0.6.0+, some panels 0.6.1+): share of files found, requests, results, speed, sites, workers and live mode |

For **CMSD retirement readiness**, select the scrape target and XRootD instance.
The protocol filter applies to the routing panels. The rows on other requests,
bypassed paths and audit files cover all protocols. CMSD dependency is the share
of redirects after a Rucio lookup that came from cmsd, whether they were checked
or not. It needs `unverified_total` (0.5.20+). Ranges that start before 0.5.20
was installed show a share that is too low, because older versions did not
export the unchecked redirects. The dependency also counts files for which
cmsd only named another server of a site that Rucio had listed. **Only CMSD
knew the site** leaves these out, and **Found by CMSD** shows how many of its
answers were a readable file. Look at ignored paths, SAM bypasses and other
requests separately before retiring CMSD. Use the private audit for individual
LFNs and distinct file counts.

**CMS ops variables** (top of dashboard):

| Variable | Use |
|----------|-----|
| Datasource | Prometheus (`$datasource`) |
| Redirector | Which `xrootd_instance` daemon(s). **All** aggregates every scraped deployment: rates and counts are summed, ratios and percentiles are volume-weighted, site health is one row per site (worst score; quarantined if any redirector has it). |
| Rate interval | Bin for `rate()` panels (`auto`, `1m`, `5m`, `1h`, …) |
| Site | Multi-select `host` from probe/failure/`host_busy` series. Applies to the panels in rows 3 and 4 that show sites. |
| Error reason | Multi-select `reason` (scoped to selected sites) |

Sections:

- **1. What happened to each open** — share of Rucio, share of redirects that were checked, outcome of each open, why an open went to cmsd, why a redirect was not checked, HTTP compared with `root`
- **2. Choice of copy** — which Rucio copy or cmsd destination was accepted, distance to the client, Rucio lookup time
- **3. Checks by site** — checks and failures by site, route, protocol and reason
- **4. Site health** — quarantine, fail-safe, health scores, skipped destinations

Rates of opens leave out cmsd stalls, because a waiting client opens the file
again every few seconds. Stalls have their own panel. The **Delay outcome**
filter is on the developer dashboard.

New series appear after deploying a build that includes latency / avoid / site
export, and after at least one redirect has been handled (site gauges appear
once a host has a verify outcome recorded).

## Always-present series

- `xrootd_openverify_cache_lookups_total` (`miss` | `hit_positive` | `hit_negative`)
- `xrootd_openverify_runs_total` (`success` | `failure`)
- `xrootd_openverify_queue_admissions_total` (`admitted` | `queue_full` | `queue_timeout` | `host_busy` | `cmsd_limit`)
- `xrootd_openverify_singleflight_requests_total` (`leader` | `follower`)
- `xrootd_openverify_redirects_handled_total`
- `xrootd_openverify_redirects_avoided_total` (`quarantine` | `negative_cache` | `host_busy`)
- `xrootd_openverify_redirect_delay_seconds` (histogram by `outcome`; total hop = queue + RTT on miss)
- `xrootd_openverify_queue_wait_seconds` (histogram by `result` = `admitted` | `timeout`)
- `xrootd_openverify_verify_rtt_seconds` (histogram by `result` = `success` | `failure`)
- `xrootd_openverify_cmsd_stalls_total` / `cmsd_stall_seconds_total` (event rate / configured stall seconds sum; not a latency histogram)
- `xrootd_openverify_opens_total` (one sample per plugin `open()` that entered OpenVerify)
- `xrootd_openverify_open_outcome_total` (`outcome` = `rucio_verified` \| `rucio_cache` \| `rucio_unverified` \| `cmsd_verified` \| `cmsd_cache` \| `cmsd_unverified` \| `transit` \| `skip` \| `locator_verified` \| `locator_cache` \| `locator_unverified` \| `locator_wait` \| `stall` \| `retry_exhausted` \| `observe` \| `cmsd_error` \| `cmsd_ok` \| `other`; the outcomes partition `opens_total`)
- `xrootd_openverify_accepted_total` (`source` = `rucio` \| `cmsd` \| `xrootd` \| `skip`; `disposition` = `verified` \| `cache` on rucio/cmsd, `passthrough` on xrootd/skip; cmsd `attempt` = redirect candidate `1`|`2`|`3`; rucio `attempt` = ordered replica that passed verify or the positive cache `1`…`4`|`5+`; xrootd/skip `attempt` = `1`). Unverified queue/cleartext pass-through is not an accept.
- `xrootd_openverify_static_fallback_total` (`fallback` = `transit` — static `xrootd.redirect` ENOENT hop, no verify)
- `xrootd_openverify_skip_prefix_total` (`reason` = matched `XRD_OPENVERIFY_SKIP_PREFIX`, e.g. `/store/test/xrootd`)
- `xrootd_openverify_retry_exhausted_total`
- `xrootd_openverify_rucio_lookups_total` (`result` = `ok` \| `empty` \| `auth_error` \| `timeout` \| `error` \| `skipped`; `empty` = no replicas; `skipped` = ignore-prefix)
- `xrootd_openverify_rucio_skipped_total` (`reason` = matched `XRD_OPENVERIFY_RUCIO_IGNORE_PREFIX`, e.g. `/store/user` \| `/tmp`)
- `xrootd_openverify_rucio_list_cache_total` (`result` = `hit` \| `miss` — `(lfn, scheme)` LRU; not recorded for disabled/skipped)
- `xrootd_openverify_rucio_list_cache_entries` (gauge: current LRU occupancy)
- `xrootd_openverify_rucio_candidates_total`
- `xrootd_openverify_rucio_exhausted_total` (lookup `ok` but no PFN accepted → cmsd fallthrough, without stalls)
- `xrootd_openverify_rucio_curl_tcp_total` (`result` = `reused` \| `new` — `CURLINFO_NUM_CONNECTS`)
- `xrootd_openverify_rucio_curl_handle_total` (`result` = `reused` \| `new` — idle pool vs new easy)
- `xrootd_openverify_rucio_curl_pool_handles` / `_idle` / `_inflight` (gauges)
- `xrootd_openverify_rucio_curl_pool_grows_total` / `_shrinks_total`
- `xrootd_openverify_location_source_total` (`source` = `rucio` \| `cmsd` \| `xrootd` \| `skip`; `disposition` = `verified` \| `cache` \| `unverified` on rucio/cmsd, `passthrough` on xrootd/skip). `unverified` did not pass verify or the positive cache.
- `xrootd_openverify_locate_rtt_seconds` (histogram `source=rucio` — cache-miss list_replicas)

**Appear after first event:**

- `xrootd_openverify_verify_failures_total` — first verify failure (**includes per-site timeouts**)
- `xrootd_openverify_verify_probes_total` — first `open_verify` against a host (`source`,`host`,`port`,`protocol`,`result=success\|failure`)
- `xrootd_openverify_host_busy_total` — first per-host inflight-cap reject (`host`, `port`)
- `xrootd_openverify_rucio_skipped_total` — first ignore-prefix skip (`reason` = matched prefix)
- `xrootd_openverify_site_*` — first per-site verify success/failure
- `xrootd_openverify_failsafe_active` / `failsafe_trips_total` / `failsafe_recent_sites` / `failsafe_max_sites` — exported with site gauges (mass-quarantine circuit breaker)

Optional label **`xrootd_instance`** when `XRD_OPENVERIFY_METRICS_INSTANCE` is set.

Use **`rate()`** / **`increase()`** on counters; gauges (`site_ewma_health`,
`site_healthy`, `failsafe_active`, `failsafe_recent_sites`) are instantaneous.

---

## Metric reference

### Cache / verify / queue / single-flight

Same meanings as before:

| Metric | Labels | Meaning |
|--------|--------|---------|
| `cache_lookups_total` | `result` | Cache consult on redirect |
| `runs_total` | `result` | Actual `open_verify` after miss |
| `queue_admissions_total` | `result` | Inflight queue gate (`admitted` \| `queue_full` \| `queue_timeout` \| `host_busy` \| `cmsd_limit`, 0.5.18+) |
| `host_busy_total` | `host`,`port` | Leader rejected: this host already held 50% of `MAX_INFLIGHT` |
| `singleflight_requests_total` | `role` | Leader runs verify; follower waits |
| `verify_failures_total` | `source`,`host`,`port`,`protocol`,`reason` | Failed verifies by locate path (`rucio`\|`cmsd`) and target. `reason="other_federation"` (0.6.6+): the copy is listed at a redirector, which sent the check to a server with another domain |
| `verify_probes_total` | `source`,`host`,`port`,`protocol`,`result` | Actual `open_verify` runs (`success`\|`failure`). Cache hits are not probes. Use this for per-site query rate. `protocol` is `root` or `davs` (0.5.20+, also on `verify_failures_total`) |

`reason` includes `operation_expired`, `socket_timeout`, `auth_failed`,
`permission_denied`, `redirect_limit`, … (see `ClassifyXrdClStatus`).

### cmsd lookup stalls (not per-site)

cmsd returns `SFS_STALL` (positive seconds) **before** a redirect target is
known, so these counters have no `host` label. The seconds value is almost
always a **configured** manager delay (`delay lookup`, overload, …), not
measured client wait across retries — use the **event rate**, not the duration
distribution.

OpenVerify passes the stall through to the protocol layer (`kXR_wait` for root;
Bridge redrive for HTTP) rather than sleeping in the plugin.

| Metric | Labels | Meaning |
|--------|--------|---------|
| `cmsd_stalls_total` | (instance) | Number of stall responses passed to the client |
| `cmsd_stall_seconds_total` | (instance) | Sum of configured stall seconds requested |

Stall event rate:

```promql
sum(rate(xrootd_openverify_cmsd_stalls_total[5m]))
```

### Rucio-first locate

When `XRD_OPENVERIFY_RUCIO=1`, OpenVerify queries CMS Rucio before cmsd.
Soft-fails (empty / auth / timeout / error) and all-candidates-failed fall back
to cmsd. LFNs matching `XRD_OPENVERIFY_RUCIO_IGNORE_PREFIX` skip the REST call
(`result=skipped`) and also fall through to cmsd **with verify still on**. LFNs matching `XRD_OPENVERIFY_SKIP_PREFIX`
skip Rucio **and** the verify probe (cmsd locate, pass the redirect through).
Tape PFNs are excluded from the candidate list (`type=TAPE` or RSE
name ending in `_Tape`) before try-order. PFN try-order is selected by
`XRD_OPENVERIFY_RUCIO_SELECT` (`rucio` default = Rucio `sort=geoip` order; `random`; `priority`; `geoip` = client's country, continent, then the rest)
— subsequent PFNs are tried only after the current verify fails. See the
**Choice of copy** row on
[`openverify-cms-ops.json`](grafana/openverify-cms-ops.json).

| Metric | Labels | Meaning |
|--------|--------|---------|
| `rucio_lookups_total` | `result=ok\|empty\|auth_error\|timeout\|error\|skipped` | `list_replicas` outcome; `empty` = no replicas (soft-fail); `skipped` = ignore-prefix (no REST call) |
| `rucio_skipped_total` | `reason=/store/user\|/tmp\|…` | Ignore-prefix skips split by the matched prefix (appears after the first skip) |
| `skip_prefix_total` | `reason=/store/test/xrootd\|…` | `XRD_OPENVERIFY_SKIP_PREFIX`: cmsd locate, no Rucio, no verify (appears after the first skip) |
| `rucio_list_cache_total` | `result=hit\|miss` | LRU of `(lfn, scheme)` → PFN list (TTL `XRD_OPENVERIFY_RUCIO_CACHE_TTL`) |
| `rucio_list_cache_entries` | (instance) | Current LRU occupancy |
| `rucio_candidates_total` | (instance) | PFN candidates from successful lookups |
| `rucio_geo_total` | `level=country\|continent\|world\|unknown` | Distance from the client to the accepted Rucio site. Only with `XRD_OPENVERIFY_RUCIO_SELECT=geoip`. `unknown` = the client IP is not in the database |
| `rucio_exhausted_total` | (instance) | Lookup `ok` but no PFN accepted (verify/cache/quarantine/`tried=`); fall through to cmsd. From 0.5.17 opens that end in a cmsd stall do not count, because the client opens the file again every few seconds and each repeat counted. `cmsd_fallback_total{reason="exhausted",outcome="stall"}` has them. The recovery ratio is higher than before for the same reason |
| `rucio_exhausted_recovered_total` | (instance) | Subset of exhaust where **cmsd openverify then accepted** (Rucio failed, cmsd saved the open) |
| `rucio_cmsd_compare_total` | `result=overlap\|same_domain\|catalog_disagree\|unknown` | Data server behind the cmsd accept vs the Rucio hosts (sum = recovered). `overlap` = Rucio listed that server; `same_domain` = Rucio listed another host of its domain, usually the gateway of the same site, but sites can share a domain (`in2p3.fr`); `catalog_disagree` = no listed host in that domain; `unknown` = no name to compare, for example an IP address. Before 0.5.17 this compared the regional redirector that cmsd names, so nearly every sample was `catalog_disagree`. |
| `requests_total` | `request=stat\|locate\|dirlist\|checksum\|statfs\|xattr\|prepare\|plugin\|modify\|open_write`, `result=rucio\|locator\|locator_wait\|http_refused\|redirect\|stall\|ok\|enoent\|error`, `namespace` | Requests other than read opens. The plugin forwards them to XRootD, except those of HTTP clients. With the live locator, it also answers `stat` of root clients for files that Rucio or the locator found (`result=rucio`, `locator`), or tells them to come back (`locator_wait`). It redirects their `stat` (`HEAD`, `PROPFIND`) and `checksum` to a checked Rucio copy (`result=rucio`) and refuses everything else (`result=http_refused`, 0.5.21+; 0.5.19 counted `HEAD` redirects as `redirect` and also in `rucio_lookups_total`). On a redirector cmsd answers them, except `dirlist`, which XRootD reads from the local disk unless `ofs.dirlist remote` is set. `modify` = chmod, mkdir, mv, rm, rmdir, truncate. `xattr` and `plugin` mostly report namespace `other`. `enoent` may become a static redirect (transit). A client that is told to wait asks again, so count `stall` separately. Series appear after the first request (0.5.17+) |
| `rucio_curl_tcp_total` | `result=reused\|new` | After each Rucio HTTP transfer: `CURLINFO_NUM_CONNECTS==0` (TCP reuse) vs new connect |
| `rucio_curl_handle_total` | `result=reused\|new` | Easy handle from idle pool vs freshly `curl_easy_init` (pool growth) |
| `rucio_curl_pool_handles` | (instance) | Current easy handles in the pool (warm min … max) |
| `rucio_curl_pool_idle` | (instance) | Idle handles waiting for Acquire |
| `rucio_curl_pool_inflight` | (instance) | Checked-out handles (in a transfer) |
| `rucio_curl_pool_grows_total` | (instance) | Demand-driven creates above warm min |
| `rucio_curl_pool_shrinks_total` | (instance) | Idle extras destroyed (15s TTL / shrink) |
| `location_source_total` | `source=rucio\|cmsd\|xrootd\|skip`, `disposition=verified\|cache\|unverified\|passthrough` | Where the client was sent. `unverified` = queue, cleartext, or unparsed pass-through (not a checked accept). `passthrough` = transit or `SKIP_PREFIX` |
| `locate_rtt_seconds` | `source=rucio` | Cache-miss `list_replicas` wall time (Acquire + optional auth + POST). Not cmsd select; stall wait is `cmsd_stalls_total` |
| `static_fallback_total` | `fallback=transit` | Locate misses that XRootD redirects with its static `xrootd.redirect … ? <path>` rule (not an error, not verified). Always 0 before 0.5.15, when they counted as `cmsd_error` |

```promql
# TCP keep-alive working? (want reused >> new under steady load)
sum(rate(xrootd_openverify_rucio_curl_tcp_total{result="reused"}[5m]))
/
clamp_min(sum(rate(xrootd_openverify_rucio_curl_tcp_total[5m])), 1e-9)

# Easy-handle pool hit rate (new only when growing past warm min)
sum(rate(xrootd_openverify_rucio_curl_handle_total{result="reused"}[5m]))
/
clamp_min(sum(rate(xrootd_openverify_rucio_curl_handle_total[5m])), 1e-9)

# Pool shape under load (handles should rise with inflight, then fall after idle TTL)
max(xrootd_openverify_rucio_curl_pool_handles)
max(xrootd_openverify_rucio_curl_pool_inflight)
max(xrootd_openverify_rucio_curl_pool_idle)
rate(xrootd_openverify_rucio_curl_pool_grows_total[5m])
rate(xrootd_openverify_rucio_curl_pool_shrinks_total[5m])
```

Primary fallthrough success signal: `recovered / exhausted` (how often cmsd
openverify succeeds after every Rucio PFN failed). Soft-fail→cmsd is **not**
included (Rucio never produced a tryable list).

When Rucio is enabled, cmsd + static-fallback accepts should satisfy:

`cmsd-path + xrootd-path ≤ soft-fail + rucio_exhausted`

(`soft-fail` = `empty|auth_error|timeout|error`; usually strictly smaller when cmsd also fails).
Static `xrootd` accepts (transit) are successful pass-throughs, not errors.

```promql
# Share of checked accepts from Rucio (verified or positive cache).
# Excludes unverified pass-through, transit, and SKIP_PREFIX.
sum(rate(xrootd_openverify_location_source_total{source="rucio",disposition=~"verified|cache"}[5m]))
/
clamp_min(sum(rate(xrootd_openverify_location_source_total{source=~"rucio|locator|cmsd",disposition=~"verified|cache"}[5m])), 1e-9)

# Soft-fail (no usable list_replicas — includes empty replica list)
sum(rate(xrootd_openverify_rucio_lookups_total{result=~"empty|auth_error|timeout|error"}[5m]))

# Ignore-prefix skips by matched prefix (/store/user, /tmp, …)
sum by (reason) (rate(xrootd_openverify_rucio_skipped_total[5m]))

# ok-but-no-accept fallthrough
sum(rate(xrootd_openverify_rucio_exhausted_total[5m]))

# cmsd openverify succeeded after that fallthrough
sum(rate(xrootd_openverify_rucio_exhausted_recovered_total[5m]))

# recovery fraction (cmsd saved the open)
sum(rate(xrootd_openverify_rucio_exhausted_recovered_total[5m]))
/
clamp_min(sum(rate(xrootd_openverify_rucio_exhausted_total[5m])), 1e-9)

# Bound check (expect ≤ 1 when Rucio is always on). Include static fallback accepts
# (source=xrootd) — those often follow empty soft-fail and are not errors.
sum(rate(xrootd_openverify_location_source_total{source=~"cmsd|xrootd"}[5m]))
/
clamp_min(
  sum(rate(xrootd_openverify_rucio_lookups_total{result=~"empty|auth_error|timeout|error"}[5m]))
  + sum(rate(xrootd_openverify_rucio_exhausted_total[5m]))
, 1e-9)

# Rucio list_replicas latency percentiles (cache-miss REST only)
histogram_quantile(0.50, sum by (le) (rate(xrootd_openverify_locate_rtt_seconds_bucket{source="rucio"}[5m])))
histogram_quantile(0.95, sum by (le) (rate(xrootd_openverify_locate_rtt_seconds_bucket{source="rucio"}[5m])))
histogram_quantile(0.99, sum by (le) (rate(xrootd_openverify_locate_rtt_seconds_bucket{source="rucio"}[5m])))
```

### Locator

From 0.6.0, and only with `XRD_OPENVERIFY_LOCATE=shadow` or `live` (see [the locator](locator.md)), after the first list of sites from Rucio.
All names start with `xrootd_openverify_locator`.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `_lookups_total` | `protocol`, `cmsd`, `locator` | Lookups by the answer of cmsd (`found`, `unverified`, `stall`, `missing`, `not_asked`, `other`) and of the locator (`found`, `absent`, `unknown`, or `directory` if the path is a directory). `unknown` includes lookups that were dropped, because the file then needed cmsd too. `not_asked` is an HTTP client, or a file that the live locator found. `missing` is any cmsd error. |
| `_missed_total` | `protocol`, `reason`, `namespace`, `locator` | Files that cmsd found and the locator did not. `reason` is why Rucio did not answer, as in `cmsd_fallback_total`. These files still need cmsd. |
| `_via_total` | `protocol`, `via`, `locator` | The step that settled the lookup: `file_cache`, `directory`, `hint`, `broadcast` or `redirector`. |
| `_stats_total` | `protocol` | Stats sent to sites. |
| `_broadcasts_total` | `protocol`, `target` | Stats sent to all sites, for a `file` or for its `directory`. |
| `_site_total` | `result` | Files that both found, with the server compared as in `rucio_cmsd_compare_total`. |
| `_seconds` | `source` | Time of a lookup that sent stats. |
| `_dropped_total` | | Lookups dropped because the queue was full or, in live mode, because no worker was free for 10 seconds. |
| `_sites` | `protocol` | Sites with an endpoint that the locator does not avoid. |
| `_requests_total` | `protocol`, `reason`, `namespace`, `cached`, `locator` | The same requests as `_lookups_total`, by the reason that Rucio did not settle them and by path (0.6.1+). `cached="no"` is the first counted request of a search that sent stats, and every dropped lookup. `cached="yes"` is a request that used the result of such a search or needed no stat. In live mode a client that is told to come back is not counted, so the request that gets the result has `cached="no"`. Series appear after the first request. |
| `_site_answers_total` | `protocol`, `rse`, `result` | Answers of each site to stats (0.6.1+): `found` (the file or directory exists), `absent`, `refused` (HTTP 401 or 403, "not authorized" from XRootD), `error` (another error from the site) or `no_reply` (no connection, or no answer before the deadline). Only `found` and `absent` count for the result. Includes redirectors. Series appear after the first answer. |
| `_site_health` | `protocol`, `rse` | Score of the missing replies, 0 = good, 1 = bad (0.6.1+). The same formula and settings as `site_ewma_health`, but only for the stats of the locator. One series for each site with an endpoint for the protocol. Redirectors have no score and stay 0. |
| `_site_avoided` | `protocol`, `rse` | 1 if the locator avoids the site because of its score, else 0 (0.6.1+). It is then asked once per `XRD_OPENVERIFY_PROBE_COOLDOWN`. |
| `_queue_length` | | Lookups that wait for a worker (0.6.1+). |
| `_parked` | | Lookups that wait for another search in the same directory, without a worker (0.6.1+). Live mode only. |
| `_workers_busy`, `_workers` | | Workers that run a lookup, and all of them (0.6.1+). A lookup in shadow mode that waits for another one in its directory keeps its worker busy. |

```promql
# Share of the files found by cmsd that the locator finds too
sum(rate(xrootd_openverify_locator_lookups_total{cmsd="found",locator="found"}[1h]))
  / sum(rate(xrootd_openverify_locator_lookups_total{cmsd="found"}[1h]))

# Stats per lookup. A broadcast for every open would be about 75.
sum(rate(xrootd_openverify_locator_stats_total[1h]))
  / sum(rate(xrootd_openverify_locator_lookups_total[1h]))

# Files that still need cmsd
sum by (namespace, reason) (rate(xrootd_openverify_locator_missed_total[1h]))

# Sites that say neither yes nor no (0.6.1+)
topk(10, sum by (protocol, rse, result) (rate(xrootd_openverify_locator_site_answers_total{result=~"no_reply|refused|error"}[1h])))

# Share of requests that needed a new search (0.6.1+)
sum(rate(xrootd_openverify_locator_requests_total{cached="no"}[1h]))
  / sum(rate(xrootd_openverify_locator_requests_total[1h]))
```

In live mode the locator is also a source and a route of its own:

| Metric | Value | Meaning |
| --- | --- | --- |
| `open_outcome_total` | `locator_verified`, `locator_cache`, `locator_unverified` | The client was sent to a site that the locator found. |
| `open_outcome_total` | `locator_wait` | The client was told to come back while the search runs. It opens the file again, so leave this out of open rates, like `stall`. It is not a request to cmsd. |
| `checked_total`, `unverified_total` | `route="locator"` | Include it when you compute the share of cmsd. |
| `location_source_total`, `accepted_total`, `verify_probes_total` | `source="locator"` | As for `rucio`. |
| `requests_total` | `result="locator"`, `result="locator_wait"` | `stat` answered by the locator, or told to come back. |

### Accept attempt (retry depth)

When enforce mode retries candidates, record which attempt finally accepted a
verified / positive-cache redirect. **Rucio and cmsd are counted separately**
(`source` label). Enforce walks **all** Rucio PFNs; cmsd is still capped at 3.
Quarantine skips and failed verifies advance the attempt counter within that
source; client `tried=` skips on the Rucio path do not.

| Metric | Labels | Meaning |
|--------|--------|---------|
| `accepted_total` | `source=…`, `disposition=verified\|cache\|passthrough`, `attempt=…` | Checked accepts only. rucio/cmsd: `verified` or `cache` on that attempt (`5+` overflow for rucio). xrootd/skip: `passthrough`, attempt `1`. Unverified pass-through is `location_source` / `open_outcome`, not this counter. |
| `retry_exhausted_total` | (instance) | Enforce only: cmsd max attempts with no verify success; last redirect returned best-effort |

```promql
# Frequency over a window (bar chart), split by source
sum by (source, attempt) (increase(xrootd_openverify_accepted_total[6h]))

# Share accepted on first try (all sources)
sum(rate(xrootd_openverify_accepted_total{attempt="1"}[5m]))
/
clamp_min(sum(rate(xrootd_openverify_accepted_total[5m])), 1e-9)
```

### Redirect traffic and “bad redirects saved”

| Metric | Labels | Meaning |
|--------|--------|---------|
| `redirects_handled_total` | (instance) | Every `SFS_REDIRECT` seen |
| `redirects_avoided_total` | `reason=quarantine\|negative_cache\|host_busy` | Target skipped via `tried=` before client follow |

`queue_timeout` / `queue_full` / `cmsd_limit` do **not** add the site to `tried=` and do not
touch EWMA / negative cache; the plugin passes through the current redirect
without a retry. One rejected redirect counts once in `queue_admissions_total`
(twice before 0.5.15). `host_busy` **does** add the host to `tried=` (this site is
saturating its probe cap) but still does not affect EWMA.

FIFO wait defaults to **twice** `XRD_OPENVERIFY_VERIFY_TIMEOUT` (30s when the
probe timeout is 15s). Override with `XRD_OPENVERIFY_QUEUE_TIMEOUT_MS`. Per-host
inflight cap defaults to 50% of `XRD_OPENVERIFY_MAX_INFLIGHT` (override
`XRD_OPENVERIFY_MAX_INFLIGHT_PER_HOST`).

Checks of cmsd redirects have their own limit from 0.5.18, 50% of
`XRD_OPENVERIFY_MAX_INFLIGHT` by default (override
`XRD_OPENVERIFY_MAX_INFLIGHT_CMSD`). It counts waiting and running checks. cmsd
redirects beyond it go to the client unverified as `cmsd_limit`, so slow
regional redirectors cannot take the slots that Rucio redirects need.

Avoidance rate ≈  
`rate(redirects_avoided_total) / rate(redirects_handled_total)`.

### Time penalty (redirect handling delay)

Histogram of wall time from receiving `SFS_REDIRECT` until accept/retry
decision (cache hit, verify, or avoid) — the OpenVerify-added latency for that
hop (cmsd stalls are returned to the client and are not part of this timer).
On the miss path this total includes FIFO queue wait + `open_verify` RTT.

| Series | Labels |
|--------|--------|
| `redirect_delay_seconds_bucket` | `outcome`, `le` |
| `redirect_delay_seconds_sum` | `outcome` |
| `redirect_delay_seconds_count` | `outcome` |

`outcome` ∈ `cache_hit_positive` | `cache_hit_negative` | `verify_success` |
`verify_failure` | `avoided` | `queue_timeout` | `queue_full` | `cmsd_limit` | `host_busy` |
`passthrough`
(static `xrootd.redirect` fallback such as transit; no verify).

Capacity rejects (`queue_timeout` / `queue_full` / `cmsd_limit`) never ran `open_verify` — they are
**not** counted in `runs_total` or `verify_failures_total`. `host_busy` is also
not a verify failure; it is a per-site inflight-cap skip (`tried=`). Do not read
`outcome=verify_failure` delay as including capacity waits.

Buckets (seconds): 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5,
7.5, 10, 15, 30, +Inf.

### Queue wait vs verify RTT (miss-path split)

Leaders only (followers coalesce on the in-flight key and are not timed here).

| Series | Labels | Meaning |
|--------|--------|---------|
| `queue_wait_seconds_*` | `result=admitted\|timeout` | Time waiting for a FIFO verify slot |
| `verify_rtt_seconds_*` | `result=success\|failure` | Wall time inside `open_verify` after admission |

`queue_full` and `cmsd_limit` immediate rejects do not record a queue-wait sample. Same bucket
bounds as `redirect_delay_seconds`.

```promql
# Mean queue wait (admitted leaders)
sum(rate(xrootd_openverify_queue_wait_seconds_sum{result="admitted"}[5m]))
/
clamp_min(sum(rate(xrootd_openverify_queue_wait_seconds_count{result="admitted"}[5m])), 1e-9)

# Mean verify RTT (successful opens)
sum(rate(xrootd_openverify_verify_rtt_seconds_sum{result="success"}[5m]))
/
clamp_min(sum(rate(xrootd_openverify_verify_rtt_seconds_count{result="success"}[5m])), 1e-9)
```

### Site status / scores

Exported from `OpenVerifyHostReliability` on each metrics flush:

| Metric | Type | Meaning |
|--------|------|---------|
| `site_ewma_health` | gauge | EWMA “badness” (0 = good, higher = worse) |
| `site_healthy` | gauge | `1` if not quarantined, else `0` |
| `site_verify_successes_total` | counter | Per-site verify successes |
| `site_verify_failures_total` | counter | Per-site verify failures |
| `failsafe_active` | gauge | `1` if the mass-quarantine circuit breaker is open (site skip disabled) |
| `failsafe_trips_total` | counter | Times the circuit breaker opened |
| `failsafe_recent_sites` | gauge | Unique sites that entered quarantine in the fail-safe window |
| `failsafe_max_sites` | gauge | Configured trip threshold (`0` disables) |

Labels: `host`, `port` (`none` if no port), optional `xrootd_instance`.
Fail-safe series have only the optional instance label.
These are the read checks. The stats of the locator have [their own scores](#locator).

Quarantine/recovery rates are env-tunable (`XRD_OPENVERIFY_EWMA_ALPHA_FAIL` /
`XRD_OPENVERIFY_EWMA_ALPHA_SUCCESS`, thresholds, `XRD_OPENVERIFY_PROBE_COOLDOWN`);
see `OpenVerifyHostReliability.hh`. Every counted failure has the same weight.
With different alphas the score is not a failure rate: 0.02 / 0.25 and a 0.6
threshold quarantine a site after 46 failures in a row, or at a steady failure
rate of about 95%. If `XRD_OPENVERIFY_FAILSAFE_MAX_SITES` unique
sites enter quarantine within `XRD_OPENVERIFY_FAILSAFE_WINDOW` seconds (defaults
8 / 300s; `0` sites disables), OpenVerify trips a circuit breaker: currently
quarantined sites are released, new quarantines are blocked, and `AvoidSite`
returns false until the hold expires.

---

## CMSD dependency

These counters use the `xrootd_openverify_` prefix and the existing optional
`xrootd_instance` label. All combinations are exported at zero on startup.
No LFN, raw error, user name, gateway or arbitrary path component becomes a
label. The counters work with [audit logging](audit.md)
off. They measure decisions on the Rucio-first read path. Observe mode,
disabled lookups, writes, and `SKIP_PREFIX` passthroughs are outside this cohort.

| Counter | Labels | Counts |
|---|---|---|
| `checked_total` | `route`, `protocol`, `namespace` | Verified and positive-cache accepts. `rucio` is a direct candidate, `locator` is a site found by the live locator, `cmsd` follows a lookup, and `ignored` follows deliberate `RUCIO_IGNORE_PREFIX` bypass. |
| `unverified_total` | `route`, `protocol`, `namespace` | Redirects sent without a successful check: queue rejections, `cmsd_limit`, cleartext bearer refusals, unparsed URLs, and the last cmsd redirect after all retries failed (0.5.20+). Same routes as `checked_total`. The two never count the same open. |
| `cmsd_fallback_total` | `reason`, `protocol`, `outcome` | One terminal result per open that entered fallback, regardless of internal retries. |
| `cmsd_recovered_total` | `reason`, `protocol`, `disposition` | The verified and cached subset of fallback. Never add this to the fallback total. |
| `open_outcome_total{outcome="http_refused"}` | (instance) | Opens of HTTP clients without a usable Rucio copy (0.5.21+). They do not go to cmsd and are not in `cmsd_fallback_total`. |
| `open_outcome_total{outcome="no_other_source"}` | (instance) | Clients that already read the file, wanted a second server (`triedrc=resel`) and had all copies in Rucio (0.6.5+). They get an error, and do not go to the locator or cmsd. They are not in `cmsd_fallback_total` or the `exhausted` counters. |
| `rucio_empty_total` | `cause`, `protocol` | Empty lists, including cached ones, for every terminal outcome. |
| `audit_records_total` | `result` | Audit append attempts, `written` or `failed`. A failure emits one warning per process and leaves routing unchanged. |

`protocol` is the requested Rucio scheme (`root` or `davs`). The fixed
namespace labels are `/store/data`, `/store/mc`, `/store/hidata`, `/store/group`,
`/store/user`, `/store/unmerged`, `/store/relval`, `/store/test`, `/store/himc`,
`/tmp` and `other`. Prefix matching respects path components.

Reasons are `empty`, `exhausted`, `auth_error`, `timeout`, `error` and
`skipped`. Exhaustion means candidates were returned but none was accepted.
The sum of exhausted recoveries matches `rucio_exhausted_recovered_total`.
`skipped` counts intentional ignore-prefix routes separately. Outcomes are
`cmsd_verified`, `cmsd_cache`, `cmsd_unverified`, `stall`, `cmsd_error`,
`retry_exhausted`, `transit`, `cmsd_ok` and `other`. A stall ends one open.
A retry by the client increments the counts again.

The cause of an empty result is observable only within the returned response.
`http_404` identifies an HTTP 404. `no_pfns` covers an empty body, an empty
list or no PFN entries. `parse_error` covers invalid JSON or unexpected record
shape. `scheme_filtered`, `tape_filtered`, `invalid_pfn` and `mixed_filters`
describe client-side exclusions. Rucio may already filter by scheme, state
or availability before replying. None of these proves that a DID is absent.
A cache hit retains the original response's status and filter counts.

### Retry provenance

The counters below cover all protocols. The first two work with tracing
disabled. The [client trace](audit.md#sampled-client-retry-trace)
provides per-file evidence for sampled LFNs and optionally all exhausted recoveries.

| Counter | Labels | Counts |
|---|---|---|
| `exhaustion_total` | `source`, `recovered` | One per exhausted open, without stalls from 0.5.17. The sum equals `rucio_exhausted_total`. `incoming_only` means every candidate matched the incoming tried list. `openverify_only` means all were excluded locally. `mixed` involves both. `recovered="yes"` selects verified and cached CMSD recoveries. |
| `incoming_retry_total` | `code` | One per exhausted open with at least one incoming match, without stalls from 0.5.17. From 0.5.14 the last comma-separated `triedrc` value is used. Earlier versions grouped combined codes under `other`. Labels are bounded to `enoent`, `ioerr`, `fserr`, `srverr`, `resel`, `absent` or `other`. A code applies to the request and cannot be attributed to every listed host. |
| `trace_records_total` | `result` | Client trace append attempts, `written` or `failed`. An open selected by both trace rules counts once. |
| `exhausted_trace_records_total` | `result` | Subset of trace writes for checked recoveries after candidate exhaustion (0.5.14+). Divide successful writes by `exhaustion_total{recovered="yes"}` over the same time range to measure coverage. |

### Queries

Percentage of redirects that needed CMSD after a Rucio lookup, without
deliberate bypasses. Count unchecked redirects too: from 0.5.18 most cmsd
redirects of a busy redirector are not checked, so `checked_total` alone gives a
share that is far too low. This measures routing dependency, not the predicted
client failure rate.

```promql
100 * (
    sum by (namespace, protocol) (rate(xrootd_openverify_checked_total{route="cmsd"}[1h]))
  + sum by (namespace, protocol) (rate(xrootd_openverify_unverified_total{route="cmsd"}[1h])))
/ ((
    sum by (namespace, protocol) (rate(xrootd_openverify_checked_total{route=~"rucio|locator|cmsd"}[1h]))
  + sum by (namespace, protocol) (rate(xrootd_openverify_unverified_total{route=~"rucio|locator|cmsd"}[1h]))) > 0)
```

CMSD recoveries by cause, including bypasses. Use `reason="empty"` to
compare against historical empty-then-success counts. For a count over a
window, Prometheus extrapolates `increase` at the window boundaries.

```promql
sum by (reason, protocol, disposition) (increase(xrootd_openverify_cmsd_recovered_total[24h]))
```

Outcomes of empty results, including stalls and unverified redirects.

```promql
sum by (outcome, protocol) (rate(xrootd_openverify_cmsd_fallback_total{reason="empty"}[1h]))
```

Check for dropped audit records before comparing LFNs with historical data.

```promql
increase(xrootd_openverify_audit_records_total{result="failed"}[1h]) > 0
```

## Example PromQL

### Developer

```promql
# Positive cache hit ratio (exclude hit_negative — known-bad)
sum(rate(xrootd_openverify_cache_lookups_total{result="hit_positive"}[5m]))
/
sum(rate(xrootd_openverify_cache_lookups_total[5m]))

# Single-flight followers per leader
sum(rate(xrootd_openverify_singleflight_requests_total{role="follower"}[5m]))
/
clamp_min(sum(rate(xrootd_openverify_singleflight_requests_total{role="leader"}[5m])), 1e-9)

# p95 redirect penalty
histogram_quantile(0.95,
  sum by (le) (rate(xrootd_openverify_redirect_delay_seconds_bucket[5m])))
```

### Operator / CMS redirector

```promql
# Redirects handled (proxy for redirector open load through OV)
sum(rate(xrootd_openverify_redirects_handled_total[5m]))

# Bad redirects saved
sum by (reason) (rate(xrootd_openverify_redirects_avoided_total[5m]))

# Unhealthy sites
count(xrootd_openverify_site_healthy == 0) or vector(0)

# Quarantine fail-safe (1 = OpenVerify stopped skipping sites)
xrootd_openverify_failsafe_active
xrootd_openverify_failsafe_recent_sites
increase(xrootd_openverify_failsafe_trips_total[1h])

# Worst site scores
topk(10, xrootd_openverify_site_ewma_health)

# Per-site probe rate (Site picker / Wisconsin story): Rucio vs cmsd, success vs failure
sum by (source, result) (
  rate(xrootd_openverify_verify_probes_total{host=~"pubxrootd.hep.wisc.edu|.*wisc.edu"}[5m]))

# Success ratio for one host
sum(rate(xrootd_openverify_verify_probes_total{host=~".*wisc.edu",result="success"}[5m]))
/
clamp_min(sum(rate(xrootd_openverify_verify_probes_total{host=~".*wisc.edu"}[5m])), 1e-9)

# Top sites by verify TIMEOUT (operation_expired / socket_timeout)
topk(15, sum by (host) (
  rate(xrootd_openverify_verify_failures_total{
    reason=~"operation_expired|socket_timeout"}[5m])))

# Top sites by ANY verify failure, split by reason
topk(15, sum by (host, reason) (
  rate(xrootd_openverify_verify_failures_total[5m])))

# cmsd stall rate (lookup delay; not attributed to a site)
sum(rate(xrootd_openverify_cmsd_stalls_total[5m]))
sum(rate(xrootd_openverify_cmsd_stall_seconds_total[5m]))

# Per-site inflight cap (host holding 50% of MAX_INFLIGHT)
topk(15, sum by (host) (rate(xrootd_openverify_host_busy_total[5m])))
```

### Observe mode

`XRD_OPENVERIFY_OBSERVE=1` still records metrics (including delay). Quarantine /
negative-cache avoidance counters only increment when enforcement applies
`tried=` (observe does not skip via quarantine the same way for client path;
quarantine avoid is skipped entirely in observe).

In observe:
- `accepted_total` is only `attempt=1`; `retry_exhausted_total` is not incremented
- `redirects_avoided_total` stays 0 (neg-cache hits use delay outcome
  `cache_hit_negative` but are not counted as avoided)
- `site_healthy` / EWMA still update from verify outcomes, but quarantine does
  not change the client redirect path — treat “Unhealthy sites” as a forecast
  signal, not “bad redirects saved”
- Fail-safe still trips from those forecast quarantines (`failsafe_active`);
  clients are already not skipped in observe
- Miss-path delay outcomes include `queue_timeout` / `queue_full` / `cmsd_limit` / `host_busy`
  when the FIFO or per-host cap rejects before verify
