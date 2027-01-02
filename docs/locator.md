# Locating files without cmsd

Most files in `/store/user`, `/store/group` and `/store/unmerged` are not in Rucio. The locator finds them
without cmsd, by asking the sites. It is off by default. It has two modes:

- `shadow`: it runs in the background after each open that Rucio could not answer, and its result is compared
  with that of cmsd. It does not change the answer to clients.
- `live`: it answers clients. The order is Rucio, then the locator, then cmsd.

```bash
XRD_OPENVERIFY_LOCATE=shadow   # or live
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `XRD_OPENVERIFY_LOCATE` | off | `shadow` or `live`. Needs `XRD_OPENVERIFY_RUCIO=1`. |
| `XRD_OPENVERIFY_LOCATE_PREFIX` | `/store/user,/store/group,/store/unmerged`; `/store` in live mode | Paths to look for. |
| `XRD_OPENVERIFY_LOCATE_WORKERS` | `8`; `64` in live mode | Lookups at once. If 1000 more are waiting, new ones are dropped. |
| `XRD_OPENVERIFY_LOCATE_TIMEOUT` | `5` | Seconds for a search to find the file. |
| `XRD_OPENVERIFY_LOCATE_REDIRECTORS` | `xrootd-cms.infn.it` | Root endpoints in Rucio that are redirectors of a federation. The locator asks them last, and not at all in live mode. Copies that Rucio lists there are also tried last. The check of such a copy fails if it ends at a server with another domain, because the redirector then sent it to another federation. |

How it works:

- Every hour it reads the disk RSEs and their WAN read endpoints from Rucio. It computes the PFNs itself.
  It saves the list in `$STATE_DIRECTORY/openverify-sites.json` (`/var/lib/xrootd` with the systemd units of XRootD),
  so that it also works after a restart while Rucio is down. Without `STATE_DIRECTORY` nothing is saved.
- It sends stats in the protocol of the client: XRootD stats for root, HEAD requests for HTTP. They use
  `XRD_OPENVERIFY_CERT` and `XRD_OPENVERIFY_KEY`, or else `X509_USER_PROXY`, and never a client token. That
  identity needs read access to the user areas of the sites.
- It remembers the site of each file (30 minutes) and of each directory (1 day). The next file of a directory
  needs one stat instead of one per site. The usual site of a user, group area or dataset is tried first for a
  new directory.
- A file that is not at the expected site is looked for at all sites. If no site has it, one stat of its
  directory at every site tells where later files of that directory can be (5 minutes).
- After the first site that has the file, it waits up to 0.3 seconds for others. It remembers up to 4 sites
  for each directory.
- A search ends when a site has the file, when all sites have replied, or after `XRD_OPENVERIFY_LOCATE_TIMEOUT`.
  For a missing file, the search for its directory follows, but a client does not wait for that.
- Only "yes" and "no" count. Sites that refuse, fail or do not reply in time are ignored. A missing file is
  "absent" if at least half of all sites said no, else "unknown". A redirector never counts as a site that says no.
- Sites that often do not reply are avoided. The locator scores them like the read checks do, with the same
  `XRD_OPENVERIFY_EWMA_*`, `MIN_ATTEMPTS`, `*_THRESHOLD` and `PROBE_COOLDOWN` settings, but separately: a missing
  reply or a failed login is a failure, any reply is a success. An avoided site is asked once per cooldown. These scores have no effect
  on copies from Rucio and cmsd, and failed read checks have no effect on the locator.
- A site's redirector can send a stat to a data server that is down. If that server does not reply, the locator asks
  the redirector for another one (`tried=`), until a server replies, the redirector has no other server, or the time
  of the search is over. In the second case the site has said no. It avoids the server for 1 minute. This is only for
  root.

In live mode:

- Files are looked for when Rucio has no copy, when none of its copies could be read, when the Rucio lookup
  failed, and for paths in `RUCIO_IGNORE_PREFIX`. Paths in `SKIP_PREFIX` still go to cmsd.
- If more than one site has the file, the order is the one of `XRD_OPENVERIFY_RUCIO_SELECT`. With `geoip`, the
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

The metrics are in [docs/prometheus.md](prometheus.md#locator). Sites without a usable endpoint are in
[docs/rse-endpoints-todo.md](rse-endpoints-todo.md).
