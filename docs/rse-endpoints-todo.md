# TODO: RSE endpoints to fix in Rucio

The locator builds PFNs from the RSE protocols in Rucio and sends a
stat to each site in the client's own protocol. A site without a usable endpoint for a
protocol cannot be found that way. The DM team needs to ask the site admins to
register or repair the endpoints below.

Source: `/rses/` and `/rses/<rse>` on cms-rucio.cern.ch, 2026-12-30. Disk RSEs
only, without `_Temp`, `_Test`, `_User` and mock RSEs.

## No root endpoint for WAN reads

Root clients cannot be sent to these sites directly.

| Done | RSE | HTTPS endpoint in Rucio | Root server seen in cmsd |
|---|---|---|---|
| [ ] | T2_BE_UCL | `ingrid-se02.cism.ucl.ac.be:1094` | `ingrid-se08.cism.ucl.ac.be:1094` |
| [ ] | T2_FR_GRIF | `eos.grif.fr:11000` |  |
| [ ] | T2_FR_GRIF_IRFU | `eos.grif.fr:11000` |  |
| [ ] | T2_FR_GRIF_LLR | `eos.grif.fr:11000` |  |
| [ ] | T2_IT_Bari | `webdav.recas.ba.infn.it:8443` | `xr-3-10-18-a.recas.ba.infn.it:8080` (also 19-a) |
| [ ] | T2_IT_Pisa | `stwebdav.pi.infn.it:8443` | `stormgf1.pi.infn.it:1094` (also stormgf2, stormgf3) |
| [ ] | T2_IT_Rome | `cmsrm-webdav.roma1.infn.it:2880` | `cmsrm-xrootd01.roma1.infn.it:7070` (also 02, 03) |
| [ ] | T3_TW_NTU_HEP | `ntugrid9.phys.ntu.edu.tw:443` |  |

Pisa was in downtime on 2026-12-29. A file could be read from stormgf1 and stormgf3, stormgf2 timed out, and the
HTTPS endpoint did not answer. Test again after the downtime.

## Root endpoint is a federation redirector

| Done | RSE | Root endpoint in Rucio |
|---|---|---|
| [ ] | T1_IT_CNAF_Disk | `xrootd-cms.infn.it:1194` |

Shadow mode uses it as registered. Live mode does not ask it, so root clients only get files at CNAF through Rucio or cmsd. It is the cmsd redirector for a whole region: it found 155 of
160 test files, including files in the US. While it is registered, root
lookups still depend on cmsd. A CNAF server of its own would remove that.

## No HTTPS endpoint for WAN reads

- [ ] T3_US_Rice

## No WAN read endpoint for either protocol

Check first whether these RSEs are still in use.

- [ ] T2_PL_Warsaw
- [ ] T2_RU_IHEP
- [ ] T2_RU_ITEP
- [ ] T3_US_NERSC
- [ ] T3_US_OSU

## Registered, but no usable answer in our test

Seen from one client with a normal CMS user proxy on 2026-12-29/30, with a 10 s
timeout. Test again before contacting a site.

| RSE | Protocol | Endpoint | Result |
|---|---|---|---|
| T2_FR_IPHC | root | `sbgdcache.in2p3.fr:1094` | timeout |
| T2_PK_NCP | root | `pcncp22.ncp.edu.pk:1094` | cannot connect |
| T2_TR_METU | root | `eymir.grid.metu.edu.tr:1094` | authentication failed |
| T3_BG_UNI_SOFIA | root | `se01.grid.uni-sofia.bg:1094` | timeout |
| T3_CH_PSI | root | `t3se01.psi.ch:1094` | authentication failed |
| T3_CY_UCY | root | `heptaur2.ucy.ac.cy:1094` | authentication failed |
| T3_FR_IPNL | root | `lyoeos.in2p3.fr:1094` | timeout |
| T3_IR_IPM | root | `se1.hep.ipm.ir:1094` | timeout |
| T3_MX_Cinvestav | root | `proton.fis.cinvestav.mx:1094` | permission denied |
| T3_TW_TIDC | root | `tidc-smstor1.grid.sinica.edu.tw:1094` | authentication failed |
| T3_UK_SGrid_Bristol | root | `xrootd.phy.bris.ac.uk:1094` | authentication failed |
| T3_US_Brown | root | `bruxmg.hep.brown.edu:1094` | authentication failed |
| T3_US_CMU | root | `cmsdata.phys.cmu.edu:1094` | timeout |
| T3_US_Colorado | root | `hepxrd01-colorado.sites.opensciencegrid.org:1094` | TLS error |
| T3_US_PuertoRico | root | `cms-se.hep.uprm.edu:1094` | TLS error |
| T3_US_Rice | root | `bonner04.rice.edu:1094` | cannot connect |
| T3_US_UMD | root | `hepcms-se2.umd.edu:1094` | permission denied |
| T2_IT_Pisa | HTTPS | `stwebdav.pi.infn.it:8443` | timeout |
| T2_LB_HPC4L | HTTPS | `mgm.hpc4l.org:8444` | TLS error |
| T2_PK_NCP | HTTPS | `pcncp22.ncp.edu.pk:443` | cannot connect |
| T2_PT_NCG_Lisbon | HTTPS | `gftp06.a.incd.pt:8443` | connection closed |
| T2_UA_KIPT | HTTPS | `cms-se0.kipt.kharkov.ua:443` | timeout |
| T3_BG_UNI_SOFIA | HTTPS | `se01.grid.uni-sofia.bg:443` | cannot connect, timeout |
| T3_CY_UCY | HTTPS | `heptaur2.ucy.ac.cy:1094` | connection closed |
| T3_FR_IPNL | HTTPS | `lyoeos.in2p3.fr:8443` | timeout |
| T3_IR_IPM | HTTPS | `se1.hep.ipm.ir:443` | timeout |
| T3_IT_MIB | HTTPS | `storm.mib.infn.it:8443` | connection closed |
| T3_MX_Cinvestav | HTTPS | `proton.fis.cinvestav.mx:1094` | TLS error |
| T3_TW_NTU_HEP | HTTPS | `ntugrid9.phys.ntu.edu.tw:443` | certificate not trusted |
| T3_TW_TIDC | HTTPS | `tidc-smstor1.grid.sinica.edu.tw:9000` | TLS error |
| T3_US_Brown | HTTPS | `bruxmg.hep.brown.edu:1094` | connection closed |
| T3_US_CMU | HTTPS | `cmsdata.phys.cmu.edu:1094` | timeout |
| T3_US_Colorado | HTTPS | `hepxrd01-colorado.sites.opensciencegrid.org:1094` | certificate not trusted |
| T3_US_PuertoRico | HTTPS | `cms-se.hep.uprm.edu:1094` | certificate not trusted |
| T3_US_UMD | HTTPS | `hepcms-se2.umd.edu:1094` | permission denied |
