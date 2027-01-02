# SAM AAA `/store/test/xrootd`

**On a CMS global redirector, set `XRD_OPENVERIFY_SKIP_PREFIX=/store/test/xrootd`.** Otherwise the plugin sends many
checks to the regional redirectors, and they fail. `skip_prefix_total` counts these requests. `GET` and `HEAD` of HTTP
clients under this prefix get an error, because HTTP clients never go to cmsd. The rest of this page explains why.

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

Ignore-prefix alone does **not** stop hammering. Do not unwrap the pin and Rucio-lookup the inner `/store/mc/SAM/...` DID — that would test the catalog, not cmsd export + site TFC.

## Why the caches do not absorb this traffic

1. **Inbound LFN is the wrapper.** `CmsLfnFromPath` takes the first `/store/`, so the path stays `/store/test/xrootd/<SITE>/store/mc/SAM/...`. The real DID is the inner `/store/mc/SAM/...`. Rucio `list_replicas` on the wrapper is empty or meaningless; each site wrapper is a distinct LFN.

2. **Rucio list cache is `(lfn, scheme)`** on that inbound wrapped path. Every `/store/test/xrootd/<SITE>/...` is a separate empty entry. ETF hits every CMS site in parallel, so the LRU fills with unique keys instead of coalescing.

3. **Verify cache is `(protocol, host:port, path)`** with ~15s negative / 120s positive TTL. The path includes the site wrapper, so Wisconsin vs Nebraska vs CIEMAT are different keys for the same file. **Same-key repeats are cached:** one `(xrootd.unl.edu:1094, /store/test/xrootd/T2_US_Wisconsin/...)` is probed on miss, then negative for ~15s; 5Hz client retries of that exact key are `negative_cache` / single-flight, not 5 XrdCl opens per second. A 5Hz line at a regional (or on the `/store/test/xrootd` prefix) is **fan-out**: ETF opens every `<SITE>` wrapper in parallel; each wrapper is a different path and usually locates the **same** regional first. N site keys × ~1 probe per 15s is several Hz at UNL/FNAL.

4. **The verify cache comes before quarantine.** Quarantine only applies if the cache has no result for the key. So a wrapper that was not checked recently is skipped at a hot regional, which is probed again after the cooldown.

5. **`tried=` dialect mismatch.** OpenVerify injects `host:port`; clients often send `+NNhostname`. cmsd frequently returns the **same regional** again (`ov_tried=unl,unl,unl`), so the 3-cap does not walk the tree.

6. **Empty Rucio does not stop cmsd.** cmsd still locates the **export prefix**. UNL/FNAL advertise `/store/test/xrootd/...` even when the file is not at that regional.

## Structural hammering from the global redirector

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
