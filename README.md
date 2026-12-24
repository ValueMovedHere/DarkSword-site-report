# DarkSword site report

**Refreshed:** 2026-12-24 05:45 UTC (13:45 UTC+8). Baseline: `main` at `31f55b9` (2026-11-06).
**Full analysis:** [2/ANALYSIS.md](2/ANALYSIS.md) - includes method, confidence, limitations and public-reporting context.
**Machine-readable indicators:** [2/iocs-2026-12-24.csv](2/iocs-2026-12-24.csv). **Evidence bundle:** [2/](2/) ([samples](2/samples/), [CT](2/ct/), [URLScan](2/urlscan/)).

## At a glance

- The O.E.KI C2 is still live at `3[.]0[.]239[.]81`. Both C2 domains share a new Let's Encrypt certificate issued **2026-12-22** (valid to 2027-03-22).
- A new hostname, `asfdgf.kjd-ptd[.]com`, now resolves to the C2 IP. The parent domain `kjd-ptd[.]com` is a newly discovered probable shell/C2 domain.
- Most recorded landing pages now embed `ttfs[.]wtyubz[.]top` instead of `tf[.]dzhkfz[.]cn`. `tf[.]dzhkfz[.]cn` is still live and still used by `gepvh[.]com`.
- `wtyubz[.]top` was struck through in the old notes; it is active again (new wildcard certificate 2026-12-17). Two additional injecting sites were found: `99re[.]me` and `zgg77[.]com`.
- The current `pe_worker.js` was updated **2026-12-23 10:47 UTC** (SHA-256 `ba3ff872...f746a`). The only code change is an extension of imToken file coverage in one collection routine. The exploit chain, C2 endpoints and C2 agent version `1.0.56` are unchanged.
- `hsykfz[.]cn` and `shebvb[.]cn` have new live `admin-main`/`back-main`/`admin-sh-a`/`back-sh-a`/`file-sh-a` hosts on Huawei Cloud. Passive data shows MinIO/MySQL/nginx on the `-sh-a` nodes; those services were not accessed.
- `hsylc888[.]com` is suspended (`clientHold`, updated 2026-11-18) and its `c2` host is dead. `sddfgth[.]top` lapsed at its 2026-12-24 01:17:35 UTC expiry and its DNS delegation fails.
- The J.I.N2 cluster is a **separate** deployment: its live delivery host `jx9adrpc5z8094di7[.]net` forwards to chain/C2 `kfsdljlows[.]com`. It is not the O.E.KI C2.
- Many other same-kit weifile deployments were observed (different channels/hosts). They are unattributed and listed separately in [2/adjacent-deployments-2026-12-24.csv](2/adjacent-deployments-2026-12-24.csv).

## Current delivery map (channel O.E.KI)

```
99vv89[.]com, www[.]99vv82[.]com, qyul30[.]com, 99jj16[.]com, qyl0016[.]com
99re[.]me, zgg77[.]com
        |
        +--> https://ttfs[.]wtyubz[.]top/channel/O.E.KI/weifile/weifile[.]html
        |
gepvh[.]com/49646/video.html
        |
        +--> https://tf[.]dzhkfz[.]cn/channel/O.E.KI/weifile/weifile[.]html

both weifiles are byte-identical (SHA-256 cbd2c4cd...d6182)
        |
        +--> /next-chain/frame.html?c=O.E.KI (hidden 1px iframe on landing pages)
        +--> /next-chain/rce_loader.js -> rce_worker_18.[467].js
        +--> /next-chain/pe_worker.js  (C2 agent 1.0.56)
                          |
                          +--> https://37ole7no82xtgse[.]icu/beacon
                          +--> https://37ole7no82xtgse[.]icu/result
                               (37ole7no82xtgse[.]icu and ryh0o60i5lem3xs[.]icu
                                both -> 3[.]0[.]239[.]81)
```

Both delivery hosts serve the same current weifile and `pe_worker.js`, and the other chain file names/sizes match on both. The landing pages use a hidden iframe (1px x 1px, opacity 0, off-screen); no click is required. Page-hit reporting now goes to `/hit?t=...&k=html` rather than `/log.html`.

## The C2

```
Domain: 37ole7no82xtgse[.]icu
        ryh0o60i5lem3xs[.]icu
IP:     3[.]0[.]239[.]81  (AWS Singapore, unchanged)
        PTR ec2-3-0-239-81.ap-southeast-1.compute.amazonaws.com
        new hostname on this IP: asfdgf.kjd-ptd[.]com

Certificate (shared by both C2 domains):
        Let's Encrypt YR2, 2026-12-22 16:05:50 UTC -> 2027-03-22 16:05:49 UTC
        SAN: 37ole7no82xtgse[.]icu, ryh0o60i5lem3xs[.]icu
        serial 055BE2BCCAAFF56ED6DF82AC08FE4B570856
        SHA-256 49:B6:E8:78:A5:62:9A:CE:10:E5:BA:1F:49:ED:35:D8:0C:2C:5C:92:4B:20:7D:68:28:E8:8D:4D:9F:13:60:CF
```

- `pe_worker.js` uses `https://37ole7no82xtgse[.]icu/beacon` and `/result`; no alternate C2 was found in the current sample.
- The old IP `54[.]254[.]139[.]54` from the prior notes has no current passive data. Treat it as historical.
- `kjd-ptd[.]com` (created 2026-08-20, nameservers `share-dns`, registrar Gransy) is a newly discovered probable shell/C2 domain. Its certificates cover `asfdgf`, `back-sh-d`, `file-sh-d` and `merww-sh-d`; only `asfdgf` currently resolves, and it resolves to the C2 IP. See [2/ANALYSIS.md](2/ANALYSIS.md) section 3.2 for confidence.

## Shell companies (as of 2026-12-24)

Active/renewed:

- `dzhkfz[.]cn` - new wildcard 2026-12-13, `beian` 2026-12-05; still serving the chain via `tf[.]dzhkfz[.]cn`.
- `hsykfz[.]cn` - new wildcard 2026-12-13; new backend hosts (below).
- `shebvb[.]cn` - new wildcard 2026-12-13; new backend hosts (below).
- `zxcmnbd[.]top` - wildcard 2026-11-14 and 2026-12-13.
- `wtyubz[.]top` - **reactivated**; wildcard and `beian` certificates 2026-12-17; now the primary O.E.KI delivery domain via `ttfs[.]wtyubz[.]top`. Third-party ICP lead: 天津市余建科技有限公司 / 津ICP备2023008896号.
- `wewrt[.]top` - wildcard 2026-12-13; new `sqcdn.wewrt[.]top` (certificate 2026-12-17).
- `ajhsftee[.]top` - wildcard 2026-11-15, `beian` 2026-12-06.

Newly discovered probable shell domain:

- `kjd-ptd[.]com` - see The C2.

Lapsed/suspended:

- `sddfgth[.]top` - registry expiry 2026-12-24 01:17:35 UTC; no A/NS answers via Google DoH at collection; `xzt.sddfgth[.]top` does not resolve. Certificate had been renewed 2026-12-05.
- `hsylc888[.]com` - `clientHold` (updated 2026-11-18); apex, `www` and `c2` do not resolve. Its 2026-11-01 certificate covered `admin`, `c2`, `www` and apex.

Ownership pivot (context, not a unique identifier): the three `.cn` domains `dzhkfz[.]cn`, `hsykfz[.]cn` and `shebvb[.]cn` have different Chinese registrant companies but share the registrant contact email `477454251@qq.com` and the same atrustdns nameserver pair. The email also appears on an unrelated-looking domain, so treat it as a shared registration/agency contact rather than proof of a person.

## New backend hosts

```
hsykfz[.]cn:
  admin-main / back-main                 -> 119[.]13[.]90[.]233
  admin-sh-a / back-sh-a / file-sh-a      -> 94[.]74[.]105[.]12
  sgx                                    -> 18[.]162[.]152[.]59  (shared hosting)
shebvb[.]cn:
  admin-main / back-main                 -> 119[.]13[.]125[.]119
  admin-sh-a / back-sh-a / file-sh-a      -> 94[.]74[.]125[.]84
```

Passive Shodan InternetDB data shows MinIO (9000/9001), nginx and management ports on the `-sh-a` Huawei Cloud hosts; `94[.]74[.]105[.]12` also shows MySQL 8.0.33 on 3306. These services were not accessed. The addresses are likely dedicated to the operation, except `sgx.hsykfz[.]cn` which shares its AWS host with many unrelated names. The older `dzhkfz[.]cn` backend names (`back-main`, `back-main-hk`, `back-sh-e`, `back-sh-g`, `ymx-*`) no longer resolve. See [2/whois-2026-12-24.txt](2/whois-2026-12-24.txt) and [2/tls-2026-12-24.txt](2/tls-2026-12-24.txt).

## Active exploit chain and current samples

- Current `pe_worker.js`: 878,811 bytes, SHA-256 `ba3ff8722274748ab8bf6fdaa0bcb8efbe75c0b862099bd11f89c0e3b59f746a`, Last-Modified 2026-12-23 10:47:07 UTC; identical on both delivery hosts.
- Baseline `0/pe_worker.js`: 878,644 bytes, SHA-256 `9c9a6f0a32a776c31c81e30fc106fd4a04a49525060a59b3585a52d367e821ed`.
- Semantic diff: exactly one record, the `WAR_SANDBOX_SPECS` imToken entry. Four paths were added (`Documents/wallets/*`, `Documents/default.realm`, `Documents/RCTAsyncLocalStorage_V1/*`, `Library/Application Support/im.token.app/RCTAsyncLocalStorage_V1/*`). The sample's separate `WALLET_BUNDLE_IDS` map already had broader imToken paths. See [2/samples/pe_worker_2026-12-23.diff](2/samples/pe_worker_2026-12-23.diff).
- `rce_loader.js`, `rce_module.js`, `rce_worker_18.6.js` and `rce_worker_18.7.js` are byte-identical to the baseline. The DarkSword loader supports iOS 18.4.0-18.7.2 and marks 18.7.3+ as patched/out of range. The weifile routes devices below iOS 18 to `index.js` (the non-DarkSword branch; public reporting attributes the iOS 13-17 chain to Coruna), and takes no action on iOS 19+/26+.
- Newly saved from the same server: `rce_worker_18.4.js` and the `rce_module_18.6.js` / `rce_module_18.7.js` stubs (previously referenced by the loader but absent from the baseline).
- Current weifile: SHA-256 `cbd2c4cd48e0f1ed78b598274ffcf82884886d160a6b1c8d7fecb1861ffd6182`, Last-Modified 2026-11-05. It uses `/hit?t=...&k=html` instead of `/log.html` for page-hit logging.
- Sample hashes: [2/samples/SHA256SUMS.txt](2/samples/SHA256SUMS.txt).

## J.I.N2 cluster (separate from O.E.KI)

```
www[.]jx9adrpc5z8094di7[.]net/channel/J.I.N2/weifile/weifile[.]html
        |  (live; root / returns 404)
        +--> https://kfsdljlows[.]com/next-chain/frame.html?c=J.I.N2
        +--> kfsdljlows[.]com/beacon, /result   (chain host is also the C2)
```

- `kfsdljlows[.]com` was registered 2026-09-11; its chain files are dated the same day. It shares the same Cloudflare nameserver pair (`COLEMAN`/`YOLANDA`) with `jx9adrpc5z8094di7[.]net`.
- Its `pe_worker.js` is a different, older build: 789,245 bytes, SHA-256 `0175ff21b9c5471b590c758afada070ede14eba1f7521a0eb826c4e84ce29fd0`; its C2 URLs point to `kfsdljlows[.]com`.
- `/t.js` uses `__CORUNA_CHANNEL__` / `__CORUNA_STAT_ORIGIN__` and posts to `/statistic/t`. The J.I.N2 landing pages use channels B.A.IL, H.E.I8, J.U.N5, X.H.X2 and D.I.TE, plus a `/web/<32-hex>/` route.
- Old `dkj84dkfgljf74[.]vip` no longer references the chain in the HTML retrieved; `baoz3[.]top` is dead. The J.I.N2 endpoint itself remains live.

## Adjacent same-kit deployments (unattributed)

New loaders with the same `weifile`/`next-chain` naming were seen on `qd.scriptcachehub[.]com`, `qd.cloudfff[.]com`, `qd.typescripthub[.]com`, `woyao1688[.]top`, `auuabuub[.]top`, `f3dlvbk5edo5s57[.]icu`, `0nfbrjhtnxogiho[.]icu`, `supleaderkim[.]click`, `asdf3[.]xyz`, `trxusdtvip[.]com` and `seddatao[.]shop`, using different channels. Some variants add fingerprinting (`thumbmark.js`), visitor tokens and gates, or move to cross-origin script loading to avoid cross-site iframe restrictions. These are not attributed to the O.E.KI actor. Details: [2/adjacent-deployments-2026-12-24.csv](2/adjacent-deployments-2026-12-24.csv).

## What changed / what stayed the same

- **Changed:** C2 certificate (new, 2026-12-22); delivery default (`ttfs[.]wtyubz[.]top`); new injection sites (`99re[.]me`, `zgg77[.]com`); payload (2026-12-23); shell-company certificates and backend hosts; `wtyubz[.]top` reactivated; `kjd-ptd[.]com` found; `hsylc888[.]com` suspended; `sddfgth[.]top` lapsed; J.I.N2 chain/C2 identified.
- **Unchanged:** C2 IP `3[.]0[.]239[.]81`, both C2 domains, C2 agent version `1.0.56`, `rce_loader.js`, `rce_module.js`, `rce_worker_18.6.js`, `rce_worker_18.7.js`, and the DarkSword branch's supported iOS range (18.4.0-18.7.2); iOS <18 is still routed to `index.js`.

## How this was collected

Low-interaction only: certificate transparency (Cert Spotter; `crt.sh` returned HTTP 502), Google/Cloudflare DoH, WHOIS, TLS handshakes, unauthenticated static HTTP GET/HEAD, URLScan public search metadata, Shodan InternetDB and a third-party ICP aggregator. No exploit JavaScript was executed, no admin panels were accessed and no port scanning was performed. The original retrieval commands still work against `tf[.]dzhkfz[.]cn`; the current sample was also retrieved from `ttfs[.]wtyubz[.]top`.

```
# The older commands from this repository remain valid for the current chain:
# [.] is defanged for safety; replace it with the real dot before running.
curl -sS -D hdr_pe.txt -c cj.txt -b cj.txt \
  -A 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1' \
  -e 'https://tf[.]dzhkfz[.]cn/next-chain/frame.html?c=O.E.KI' \
  'https://tf[.]dzhkfz[.]cn/next-chain/pe_worker.js?t=1' -o pe_worker.js
```

(The URL in the example above is shown in defanged form; use the real host when reproducing.)

## External context

Public reporting (Google GTIG, March 2026; Kaspersky and VirusTotal, 21 December 2026) describes the wider Coruna/DarkSword ecosystem as leaked, resold and financially motivated, with separate operators and emerging iOS 26 chains. The tracked domains were not among the public clusters we reviewed, but the wallet focus and rapid iteration fit that pattern. See [2/ANALYSIS.md](2/ANALYSIS.md) for citations and the confidence discussion.
