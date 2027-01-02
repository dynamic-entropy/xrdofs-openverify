# cmsd recovery audit

Prometheus counts fallback outcomes even with auditing off. To collect individual
LFNs on a redirector with Rucio, set these variables in the daemon environment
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
  for each append. Monitor write failures and free space.
- `XRD_OPENVERIFY_AUDIT_INCLUDE_SKIPPED=1` also records verified or cached
  cmsd accepts for `RUCIO_IGNORE_PREFIX` paths. This can include many personal
  LFNs. `SKIP_PREFIX` passthroughs never qualify.

A record means a Rucio-first open fell back to cmsd and OpenVerify accepted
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

See [cmsd dependency measurements](prometheus.md#cmsd-dependency) for
counter definitions, empty-result caveats and example queries.

## Sampled client retry trace

Enable `XRD_OPENVERIFY_AUDIT=1` and set `XRD_OPENVERIFY_AUDIT_TRACE_PERCENT=5`
to trace a stable sample of approximately 5% of normalized LFNs. The default
is 0. Invalid percentages disable sampling. Every eligible open of a selected
file is logged, so a hot file can account for more than 5% of requests.
The trace includes direct Rucio decisions, retries, stalls and errors.
It follows `AUDIT_INCLUDE_SKIPPED` for ignored prefixes and excludes full
verification bypasses. The separate file appends `.trace.jsonl` to the
audit path. Rotate and protect both files. Session IDs can contain login
names, process numbers and network addresses. Keep them out of Prometheus.

`XRD_OPENVERIFY_AUDIT_TRACE_EXHAUSTED=1` also traces
every verified or cached cmsd recovery after Rucio candidate exhaustion.
It defaults to off and requires auditing. It works even at 0% sampling.
An open matching both rules produces one trace. Check `sampled_lfn` and
`exhausted_recovery` to see which rules matched. An unsampled file may
lack earlier redirects. Empty results, stalls and unsuccessful fallbacks
remain subject to sampling. Set both trace controls to zero to stop tracing.

Group events by redirector, nonempty `session`, `client_host` and `lfn`
in `timestamp_us` order. Check whether a previous `gateway` appears in the
next open's `incoming_matches`. For `retry_exhausted`, the trace records the
last cmsd gateway returned to the client without counting a checked recovery.
The trace and recovery record share a decision timestamp and elapsed time
captured before either file write. `incoming_matches` contains only Rucio candidates
skipped because of the incoming list. The separate `incoming_hosts` array includes
other reported hops such as managers and data servers. It keeps up to 32
dotted DNS names and IP addresses in request order, stripping ports and
omitting URLs, single-label names and cluster tokens. Raw CGI is never saved.
`ov_rucio_added` and `ov_cmsd_added` record distinct endpoints added to
OpenVerify's local list during this open, before normalization for cmsd.
The last addition might never be sent if retries end. Each array is limited
to 32 entries. `hosts_truncated` flags overflow.

`incoming_triedrc` reports the latest comma-separated code, matching cmsd.
`incoming_triedrc_history` preserves the last 32 entries in order and
`triedrc_truncated` flags overflow. Unknown values become `other`. An
absent key produces `absent` and an empty history. Hosts and codes need
not correspond one-to-one. A manager can be listed alongside a failed server.
A session may belong to a proxy, and reconnects may change the session.
Only client or storage logs can establish a particular read failure.
The trace captures routing decisions and leaves retry policy unchanged.
