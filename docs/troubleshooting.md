# Troubleshooting

The metrics have the prefix `xrootd_openverify_`.

| Symptom | Log or metric | What to do |
|---------|---------------|------------|
| The plugin does nothing | No `XrdOfsOpenVerify Initialised` in the log | Check the `xrootd.fslib` line and restart |
| Rucio is never used | `rucio enabled but XRD_OPENVERIFY_RUCIO_ACCOUNT unset` or `X509_USER_PROXY unset`, or `observe mode: XRD_OPENVERIFY_RUCIO ignored` | Correct the setting and restart |
| HTTP clients get 504, root clients go to cmsd | `rucio auth failed`, `rucio auth timed out`, `rucio_lookups_total{result="auth_error"}` | Renew the proxy and check that it belongs to the account. A new proxy in the same file needs no restart |
| The same, but the login works | `rucio list_replicas timed out`, `list_replicas http=`, `rucio_lookups_total` with `timeout` or `error` | Check Rucio and the network |
| HTTP clients get 502 or 404 | `open_outcome_total{outcome="http_refused"}` | See [HTTP clients](request-handling.md#http-clients) |
| A site gets no clients | `site_healthy` is `0` | See the `reason` in `verify_failures_total`. The site is checked again about every 60 seconds and comes back by itself |
| Many sites fail at once | `fail-safe tripped`, `failsafe_active` is `1` | Look for a local cause first: proxy, CA directory, network. Sites are not skipped until the fail-safe ends |
| Checks over HTTPS fail | `verify_failures_total{reason="tls_error"}` | Set `X509_CERT_DIR` |
| Many redirects are unverified | `queue_admissions_total` with `queue_full`, `queue_timeout` or `cmsd_limit` | Look for slow sites in `verify_failures_total{reason="operation_expired"}`, then raise the limits in [Checks](configuration.md#checks) |
| Clients are sent to a broken server | `cmsd_exhausted` in the log, `retry_exhausted_total` | cmsd named only servers that failed the check, see [Failed checks](request-handling.md#failed-checks) |
| The audit file stays empty | `audit write failed`, `audit_records_total{result="failed"}` | Check the path and that only the service account has access to the file |

To see why single checks fail, set `XRDDEBUG` for a short time and look for `openverify_fail`.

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
