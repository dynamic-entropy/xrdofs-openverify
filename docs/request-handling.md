# Request handling

A read open goes through these steps until one has a copy that the client can be sent to:

1. Rucio, if it is on. Its copies are tried in order.
2. The [locator](locator.md), if it is in live mode. At most 3 sites are tried.
3. cmsd, but not for HTTP clients. At most 3 of its redirects are tried.

For each copy, the plugin first looks for a recent check result: a success is kept for 120 seconds, a failure for about
15 seconds. Without one, it skips the copy if its site is in quarantine, and else checks it. Copies in the client's
`tried=` are left out. Opens that write or create a file are not checked. They go to XRootD, or get a 403 over HTTP.

## Failed checks

A redirect does not always mean that the copy was checked:

| Case | What the client gets | Metric |
|------|----------------------|--------|
| All 3 redirects of cmsd failed the check or were skipped | The last of them | `retry_exhausted_total` |
| Too many checks are running or waiting | The redirect, unverified | `queue_admissions_total` with `queue_full`, `queue_timeout` or `cmsd_limit` |
| The check of a cmsd redirect would send the client's token without encryption | The redirect, unverified | `open_outcome_total` with `cmsd_unverified` |
| cmsd has no server, and XRootD has a static redirect | The static redirect | `static_fallback_total` |
| The path is in `XRD_OPENVERIFY_SKIP_PREFIX` | The redirect of cmsd | `skip_prefix_total` |

`unverified_total` counts the first three after a Rucio lookup. HTTP clients get an error instead if all copies fail.

## Copies from Rucio

**Lookup.** Root clients get copies with a `root` PFN, HTTP clients copies with a `davs` PFN. Lists, also empty ones, are
cached by LFN and protocol (`XRD_OPENVERIFY_RUCIO_CACHE_TTL` and `_SIZE`), so clients that come back after a stall do
not cause new lookups. The order is computed again for each open.

**Copies.** The next copy is only checked if the one before failed. There is no limit of 3 as for cmsd. Failed copies are
added to the `tried=` that cmsd gets. Copies on tape are left out (PFN `type=TAPE` or an RSE name that ends in
`_Tape`), because disk and tape often share a gateway.

**If Rucio fails.** Each lookup needs a token, which the plugin gets with `X509_USER_PROXY` and uses for 50 minutes. If
the account or proxy is missing, the proxy has expired or Rucio does not answer, root clients go to the live locator
or cmsd. HTTP clients get a 504, unless the live locator finds the file. So an expired proxy can stop all HTTP reads.

**Connections.** The login and the lookups share a pool of libcurl handles (`XRD_OPENVERIFY_RUCIO_POOL_MIN` and `_MAX`).
It grows when all handles are busy and shrinks again after 15 seconds. Connections that were idle for more than
15 seconds are not used again.

## Paths

The plugin cuts the path of a client at the first `/store/`, so `/eos/cms/store/...` and `/dcache/uscmsdisk/store/...`
become `/store/...`. Rucio and cmsd get this LFN. Clients come back with such a site path when they retry after a load
balancer failed ([xrootd#2394](https://github.com/xrootd/xrootd/issues/2394)), and Rucio would answer with `http=400`.

Checks and redirects use the full path of the site, from Rucio or from cmsd. HTTP clients do not follow `davs://` and
`dav://`, so these become `https://` and `http://` in the redirect.

## HTTP clients

**HTTP clients never go to cmsd.** HTTP redirects do not work through AAA, because the regional redirectors do not serve HTTPS. The plugin does not ask cmsd for HTTP clients, except in observe mode or without `XRD_OPENVERIFY_RUCIO`. `GET`, `HEAD`, `PROPFIND` and checksum requests go to a checked Rucio copy, or to one found by the [live locator](locator.md) if that is on. Otherwise the client gets an error:

| Case | Status |
|------|--------|
| Rucio has no copy for HTTP, or the path is in `RUCIO_IGNORE_PREFIX` or `SKIP_PREFIX` | 502 for paths with a static `xrootd.redirect` (normally `/store`), else 404 |
| Rucio has copies or the live locator found some, but none passed the check | 502 |
| The Rucio lookup failed, or the live locator took too long or was too busy | 504 |
| `PUT`, `MKCOL` and other changes | 403 |

XRootD answers a 404 under `/store` with its static redirect to the AAA transit redirector, so the plugin cannot use 404 there. XRootD looks up a file before it deletes it, so `DELETE` is redirected to one of the copies, and that site decides. Full-URL redirects over HTTP need XRootD 6.2.0 or later.

## Jobs that want a second server

CMSSW reads a file from two servers if it can. To get another one, it opens the file again with the servers it has in `tried=` and `triedrc=resel`. If these are all copies in Rucio, the open ends with "no replicas" and the job goes on with the server it has. cmsd would nearly always name a site that the job already has. Without a working server CMSSW does not send `resel`, and cmsd is still asked.

## Static redirect of XRootD

CMS global redirectors have `xrootd.redirect cms-xrd-transit.cern.ch:1094 ? /store`. When cmsd has no server for a file, XRootD replaces the ENOENT with this redirect after the plugin's `open()` returns, so OpenVerify never sees or verifies it. OpenVerify reads the same rules from the config file and counts these opens as `outcome=transit` (`source=xrootd` / `fallback=transit`) instead of `cmsd_error`. A client that comes back with this redirector in `tried=` gets the ENOENT, and that still counts as `cmsd_error`.
