# DarkSword site report - intelligence refresh 2026-12-24

**Collection window:** 2026-12-24 05:00-05:45 UTC (13:00-13:45 UTC+8).
**Baseline:** repository `main` at commit `31f55b9` (last content change 2026-11-06).
**Scope:** every infrastructure item and sample in the baseline, its state on 2026-12-24, and adjacent same-kit deployments found from those pivots.
**Bottom line:** the tracked O.E.KI operation was still active at collection time. Its C2 was re-certificated on 22 December, a new hostname appeared on the same C2 IP, most recorded landing pages had moved to the reactivated `wtyubz[.]top` domain, and a revised payload was published on 23 December. At the same time `hsylc888[.]com` was suspended and `sddfgth[.]top` lapsed. The previously unattributed J.I.N2 cluster resolves to separate infrastructure, not to the O.E.KI C2.

## 1. Method and limits

All work was low-interaction only:

- certificate transparency through the Cert Spotter (SSLMate) API (`crt.sh` returned HTTP 502 throughout);
- DNS through Google and Cloudflare DNS-over-HTTPS (DoH), plus port-43 WHOIS;
- direct TLS handshakes to read current certificates;
- unauthenticated static HTTP GET/HEAD requests to public pages and to the already-known chain file names, with an iPhone iOS 18.7 User-Agent and no JavaScript execution;
- public URLScan search metadata, Shodan InternetDB hostnames/ports, and a third-party ICP aggregator.

No exploit JavaScript was executed, no login or admin panel was accessed, no port scan was run, and no data was submitted to any of the adversary services. The only non-static interaction was HTTP GET/HEAD retrieval of files that the sites serve publicly. The dynamic state of this infrastructure means that every 'active'/'inactive' statement below is a snapshot at the collection time.

## 2. Summary of changes since 2026-11-06

| Area | Baseline | 2026-12-24 observation | What it means |
| --- | --- | --- | --- |
| C2 certificate | Baseline notes said the two C2 domains share a certificate; no new CT record was stored | Both C2 domains share a freshly issued Let's Encrypt certificate (22 Dec, valid to 22 Mar 2027) | The C2 was maintained and re-certificated shortly before collection |
| C2/edge hostname | C2 IP 3[.]0[.]239[.]81; one prior IP 54[.]254[.]139[.]54 in the README | IP unchanged; new hostname `asfdgf.kjd-ptd[.]com` resolves to it | New domain `kjd-ptd[.]com` is linked to the C2 by IP, certificate pattern and nameserver provider |
| Delivery host | `tf[.]dzhkfz[.]cn/channel/O.E.KI/weifile/weifile[.]html` | Most recorded landings now embed `ttfs[.]wtyubz[.]top/channel/O.E.KI/weifile/weifile[.]html`; `tf[.]dzhkfz[.]cn` is still live | Front-end rotation while keeping the same channel and payload |
| Landing sites | `99vv89[.]com`, `99vv82[.]com`, `gepvh[.]com`, `qyul30[.]com`, `99jj16[.]com`, `qyl0016[.]com`, `dkj84...`, `baoz3[.]top`, `jx9adrpc...`, `hsylc888[.]com` | `99vv89[.]com`/`99vv82[.]com`/`qyul30[.]com`/`99jj16[.]com`/`qyl0016[.]com` switched to `ttfs[.]wtyubz[.]top`; `gepvh[.]com` still uses `tf[.]dzhkfz[.]cn`; `99re[.]me` and `zgg77[.]com` newly found injecting the same chain; hsylc888 suspended, baoz3 dead | Distribution expanded to compromised high-traffic sites; several old entries are stale |
| Shell-company certificates | Baseline CT dumps ended 6-11 October | Coordinated renewals across all eight shell domains between 14 November and 17 December | The shell-company set is actively managed, not abandoned |
| Backend hosts | Baseline had only the shell roots and some older subdomains | New live `admin-main`, `back-main`, `admin-sh-a`, `back-sh-a`, `file-sh-a` and `sgx` hosts for `hsykfz[.]cn` and `shebvb[.]cn`; new `sqcdn.wewrt[.]top` | New dedicated control/file/backend nodes outside the CDN edge |
| Payload | `0/pe_worker.js` (Oct build), C2 agent 1.0.56 | New build fetched 23 Dec; same agent version; only one record changed, extending imToken file coverage | Active tuning of wallet data collection, not a new exploit chain |
| Web layer | Weifile reported hits to `/log.html` | Current weifile reports to `/hit?t=...&k=html` | New page-hit telemetry signature |
| J.I.N2 cluster | Listed as '待归因' (to be attributed) | Delivery host `jx9adrpc5z8094di7[.]net` forwards to chain/C2 `kfsdljlows[.]com`; additional channels observed on the same host | Separate deployment using leaked DarkSword/Coruna code, not the O.E.KI C2 |
| Takedowns/lapses | hsylc888 active; sddfgth active | hsylc888 has status `clientHold` (updated 18 Nov) and no DNS; sddfgth expired/delegation fails since 24 Dec | Enforcement and/or abandonment; replacements are already live |
| Ecosystem | Baseline was a single-cluster report | Many unrelated weifile/next-chain deployments with different channels, plus public reporting of iOS 26 chains and an Azure API Management staging endpoint | The leaked kit is widely resold and still evolving; do not treat all DarkSword deployments as one actor |

## 3. Findings in detail

### 3.1 The C2 is still live and was re-certificated

- `37ole7no82xtgse[.]icu` and `ryh0o60i5lem3xs[.]icu` both resolve to `3[.]0[.]239[.]81` through Google and Cloudflare DoH.
- The PTR is `ec2-3-0-239-81.ap-southeast-1.compute.amazonaws.com` (AWS Singapore). Shodan InternetDB lists the hostname `asfdgf.kjd-ptd[.]com` on the same IP and ports 80/443 (nginx).
- The current certificate is a Let's Encrypt YR2 certificate with SANs for both C2 names. It is valid 2026-12-22 16:05:50 UTC to 2027-03-22 16:05:49 UTC, serial `055BE2BCCAAFF56ED6DF82AC08FE4B570856`, SHA-256 fingerprint `49:B6:E8:78:A5:62:9A:CE:10:E5:BA:1F:49:ED:35:D8:0C:2C:5C:92:4B:20:7D:68:28:E8:8D:4D:9F:13:60:CF`. Cert Spotter shows two certificates for these names, issued 2026-10-23 and 2026-12-22, both with the same shared SAN; this is a renewal, not a new registration.
- The current `pe_worker.js` still contains `https://37ole7no82xtgse[.]icu/beacon` and `/result`, and `C2_AGENT_VERSION` is still `1.0.56`. We found no alternate C2 host embedded in the sample.
- `54[.]254[.]139[.]54`, the earlier IP shown in the prior README, returned no current passive data from InternetDB. We cannot say whether it is permanently retired; treat it as historical rather than current.

**Meaning:** the core command-and-control service has not been disrupted. The operator renewed TLS before the old certificate expired, while changing front-end names and adding a new hostname on the same address.

### 3.2 A probable new shell/C2 domain: kjd-ptd[.]com

- `kjd-ptd[.]com` was registered on 2026-08-20, with nameservers `a6.share-dns.com` and `b6.share-dns.net` (the same provider used by the two C2 domains) and registrar Gransy.
- Its certificate history contains `merww-sh-d`, `back-sh-d`, `file-sh-d` (issued 19 October) and `asfdgf` (issued 31 October). The `back-*` / `file-*` naming matches the existing shell-company role naming.
- Only `asfdgf.kjd-ptd[.]com` resolved at collection time, to the C2 address `3[.]0[.]239[.]81`; the apex and the other certificate names did not resolve. A separate Let's Encrypt certificate for `asfdgf` (issued 31 October) is still served.
- The C2 IP already had `asfdgf.kjd-ptd[.]com` in passive Shodan hostname data, independently of our DNS resolution.

**Meaning:** `kjd-ptd[.]com` is likely a newly prepared management/C2 domain for the same operation. The evidence for a link is strong (C2 IP, nameserver provider, certificate naming pattern); its exact role (replacement C2 front, admin host, or staging domain) is an inference and is marked medium confidence. It should be monitored and blocked at the hostname level even though the apex is not currently resolving.

### 3.3 Delivery moved to ttfs.wtyubz[.]top; the original host is still live

The active O.E.KI pages observed on 2026-12-24:

| Site | Embedded chain URL |
| --- | --- |
| `gepvh[.]com/49646/video.html` | `tf[.]dzhkfz[.]cn/channel/O.E.KI/weifile/weifile[.]html` |
| `99vv89[.]com`, `www[.]99vv82[.]com`, `qyul30[.]com`, `99jj16[.]com`, `qyl0016[.]com` | `ttfs[.]wtyubz[.]top/channel/O.E.KI/weifile/weifile[.]html` |
| `99re[.]me`, `zgg77[.]com` (new in this refresh) | `ttfs[.]wtyubz[.]top/channel/O.E.KI/weifile/weifile[.]html` |

- The iframe in the adult-video/entertainment pages is hidden (`1px x 1px`, opacity 0, positioned off-screen). Visiting the page is enough to load the chain; no click is needed.
- `wtyubz[.]top` was struck through in the previous shell-company list. It has since received new wildcard and `beian` certificates (17 December), resolves through Alibaba Cloud ESA, and is now the preferred delivery domain for channel O.E.KI.
- A third-party ICP record associates `wtyubz[.]top` with 天津市余建科技有限公司 under 津ICP备2023008896号 (review date 2026-08-13). The company also has other unrelated-looking filed sites and an office app. This is consistent with use of a Chinese corporate ICP filing to front a malicious domain, but a filing can be purchased, borrowed, or fraudulent, so this is an attribution lead rather than proof of operator identity.
- `tf[.]dzhkfz[.]cn` was not retired. It serves the identical current weifile and payload and is still used by `gepvh[.]com`. The two delivery domains therefore provide redundancy.
- A URLScan scan of `99re[.]me` on 7 December was returned by a search for `domain:dzhkfz.cn`, while the page retrieved on 24 December references `ttfs.wtyubz[.]top`. The page itself may have changed independently, but the observation fits a front-end migration between those dates.

**Meaning:** only a subset of the old indicators (the C2 domains and IP) stayed stable. Most landing pages rotated to a previously dormant shell company; the operation maintains parallel delivery hosts and can shift traffic without changing the C2 or payload. Blocking only the baseline landing/chain host would miss most current traffic.

### 3.4 Current chain and payload

- Both `tf[.]dzhkfz[.]cn` and `ttfs[.]wtyubz[.]top` serve the same `pe_worker.js`: 878,811 bytes, SHA-256 `ba3ff8722274748ab8bf6fdaa0bcb8efbe75c0b862099bd11f89c0e3b59f746a`, Last-Modified 2026-12-23 10:47:07 UTC. The baseline file `0/pe_worker.js` is 878,644 bytes, SHA-256 `9c9a6f0a32a776c31c81e30fc106fd4a04a49525060a59b3585a52d367e821ed`.
- The semantic diff contains exactly one changed record, in the `WAR_SANDBOX_SPECS` imToken entry. The old list was `Documents/walletsV2/*`; the new list adds `Documents/wallets/*`, `Documents/default.realm`, `Documents/RCTAsyncLocalStorage_V1/*` and `Library/Application Support/im.token.app/RCTAsyncLocalStorage_V1/*`. The agent already had a separate `WALLET_BUNDLE_IDS` map with broader imToken paths, so this change aligns another collection routine with that existing targeting. It is a coverage enhancement, not the first targeting of imToken.
- Wallet handlers visible in the sample cover Solflare, MetaMask, Tonkeeper, Bitget, Ronin, Coinbase Wallet, MyTonWallet, Tonhub, OKX, TronLink, TokenPocket, Trust Wallet and imToken. The sample also contains handlers for Telegram/WhatsApp data, photos, keychain material and other device data.
- `rce_loader.js`, `rce_module.js`, `rce_worker_18.6.js` and `rce_worker_18.7.js` are byte-identical to the baseline. The DarkSword loader still supports iOS 18.4.0-18.7.2 and marks iOS 18.7.3+ as patched/out of range. The weifile routes devices below iOS 18 to `index.js` (the non-DarkSword branch; public reporting attributes the iOS 13-17 chain to Coruna) and takes no action on iOS 19+/26+.
- Newly retrieved files that were referenced by the loader but not present in the baseline are now stored: `rce_worker_18.4.js` and the `rce_module_18.6.js` / `rce_module_18.7.js` stubs. No new iOS 26-capable chain is present on this infrastructure.
- The current weifile (SHA-256 `cbd2c4cd48e0f1ed78b598274ffcf82884886d160a6b1c8d7fecb1861ffd6182`, Last-Modified 2026-11-05) is identical on `tf[.]dzhkfz[.]cn` and `ttfs[.]wtyubz[.]top`. Its main change from the baseline weifile is page-hit reporting to `/hit?t=...&k=html` instead of `/log.html`.

**Meaning:** the exploit chain itself was not updated in this window; only the post-exploitation payload was adjusted. The operator is doing small, targeted maintenance (more imToken data) rather than deploying a new exploit. The unchanged C2 agent version and unchanged C2 endpoints fit that conclusion.

### 3.5 New backend hosts for hsykfz[.]cn and shebvb[.]cn

Certificate issuance and live DNS show new operational subdomains on two shell domains:

| Hostnames | Current address | First certificate seen |
| --- | --- | --- |
| `admin-main.hsykfz[.]cn`, `back-main.hsykfz[.]cn` | `119[.]13[.]90[.]233` | 2026-11-16 |
| `admin-sh-a.hsykfz[.]cn`, `back-sh-a.hsykfz[.]cn`, `file-sh-a.hsykfz[.]cn` | `94[.]74[.]105[.]12` | 2026-11-16 |
| `sgx.hsykfz[.]cn` | `18[.]162[.]152[.]59` | 2026-11-20 |
| `admin-main.shebvb[.]cn`, `back-main.shebvb[.]cn` | `119[.]13[.]125[.]119` | 2026-12-17 |
| `admin-sh-a.shebvb[.]cn`, `back-sh-a.shebvb[.]cn`, `file-sh-a.shebvb[.]cn` | `94[.]74[.]125[.]84` | 2026-12-17 |

- The first four addresses are Huawei Cloud hosts; `18[.]162[.]152[.]59` is AWS ap-east-1 (Hong Kong).
- Passive Shodan InternetDB data shows MinIO (9000/9001), nginx and port 8090 on `94[.]74[.]125[.]84`; on `94[.]74[.]105[.]12` it also shows MySQL 8.0.33 on 3306 and additional nginx/management ports. We did not connect to these services. The combination is consistent with dedicated file storage/database infrastructure for the operation.
- `18[.]162[.]152[.]59` is clearly shared: reverse-IP data lists many unrelated and other-suspicious domains (including `futuregold[.]xyz`, `kejidaworker[.]com` and various test hosts). Do not assume every co-hosted name belongs to this actor.
- The shell domains share the same registrant contact email `477454251@qq.com` across three different Chinese company names (`dzhkfz[.]cn`, `hsykfz[.]cn`, `shebvb[.]cn`) and the same atrustdns nameserver pair. A reverse search also surfaces `zqykfz[.]cn`, which has a different nameserver setup and app/CDN subdomains; the email is therefore probably a shared registration/agency contact, not a unique personal identifier.
- `dzhkfz[.]cn`'s older `back-main`, `back-main-hk`, `back-sh-e`, `back-sh-g` and `ymx-*` names no longer resolve, although their certificates remain in CT. The active backend effort appears to have moved to the hsykfz/shebvb hosts.

**Meaning:** the operation is not just using CDN edges for the weifile. It is maintaining an administrative/storage layer behind the shell domains, with separate hosts for administration, files and possibly database/MinIO storage. The use of different Chinese company names with a common contact email and broadly similar naming patterns is tradecraft for compartmentalization, not proof of a single legal entity. The shared monitoring of `sgx` is a caution against over-blocking every name on that address.

### 3.6 The J.I.N2 cluster is a separate deployment

- In the baseline, `dkj84dkfgljf74[.]vip` and `baoz3[.]top` were linked to `www[.]jx9adrpc5z8094di7[.]net/channel/J.I.N2/weifile/weifile[.]html` and marked '待归因'.
- On 2026-12-24, the J.I.N2 weifile is still live. Its iOS 18 branch creates a full-page iframe to `https://kfsdljlows[.]com/next-chain/frame.html?c=J.I.N2` and the page loads `/t.js`.
- `kfsdljlows[.]com` was registered 2026-09-11, the same day as its chain files (Last-Modified 2026-09-11 19:50-20:37 UTC), and shares the exact Cloudflare nameserver pair `COLEMAN`/`YOLANDA` with `jx9adrpc5z8094di7[.]net` (also created 2026-08-09).
- Its `pe_worker.js` is a different build (789,245 bytes, SHA-256 `0175ff21b9c5471b590c758afada070ede14eba1f7521a0eb826c4e84ce29fd0`) and its C2 beacon/result URLs point to `kfsdljlows[.]com`, not the O.E.KI C2.
- `t.js` uses variables named `__CORUNA_CHANNEL__` and `__CORUNA_STAT_ORIGIN__` and posts channel, user id, path and referrer to `/statistic/t`. That naming matches the Coruna delivery-kit observables described in public VirusTotal reporting.
- The same `jx9adrpc...` host is now used by multiple channels. Pages sampled on 24 December used B.A.IL, H.E.I8, J.U.N5, X.H.X2 and D.I.TE, and one used a `/web/<32-hex>/support.html` route. The original J.I.N2 channel is one tenant among several.

**Meaning:** the '待归因' J.I.N2 entry should be split from the O.E.KI campaign. It is a different chain/C2 deployment using the same leaked code family, and `jx9adrpc...` is a multi-channel delivery host. The actor attribution remains unresolved, but the infrastructure distinction is clear.

### 3.7 Takedowns, lapses and stale entries

- `hsylc888[.]com`: a 1 November certificate covered `admin`, `c2`, `www` and the apex. WHOIS now shows `clientHold` (updated 2026-11-18) and the apex/c2/www names do not resolve. The prior `c2[.]hsylc888[.]com/next-chain` entry is therefore dead. We did not identify the takedown initiator.
- `sddfgth[.]top`: its registry expiry was 2026-12-24 01:17:35 UTC. At collection time WHOIS still listed nameservers, but Google DoH returned SERVFAIL for NS/A/SOA and `xzt.sddfgth[.]top` did not resolve. It may be recoverable during a registrar grace period, but it was not serving at collection time. Certificate renewals on 5 December had not prevented the lapse.
- `baoz3[.]top` returned only a CNAME to `usdt-1063893959.ap-southeast-1.elb.amazonaws.com`; the ELB name no longer resolves and the site is unreachable.
- `dkj84dkfgljf74[.]vip` still resolves but its page had no iframe/weifile reference in the HTML retrieved; the old mapping appears stale.

**Meaning:** disruption of individual domains has occurred (or operators have abandoned them), but the main O.E.KI operation has walked around it with active certificates, renewed shell domains and new backend nodes. Blocklists need frequent review; old entries should not be assumed active.

### 3.8 Adjacent same-kit deployments

URLScan and direct fetches showed many other weifile deployments in November-December 2026 that share file names and path structure but use different channels and hosts. Examples (all unattributed to the tracked actor):

- `qd.scriptcachehub[.]com` (channels A.M.GX, Z.M.LI), `qd.cloudfff[.]com` (R.Q.AQ), `qd.typescripthub[.]com` (G.W.IR, not resolving at collection), `woyao1688[.]top` (L.A.OJ), `auuabuub[.]top` (L.A.OJ), `f3dlvbk5edo5s57[.]icu` (Q.J.09), `0nfbrjhtnxogiho[.]icu` (R.A.UA, not resolving), `supleaderkim[.]click` (PBMP2E), `asdf3[.]xyz` (8TZ41S), `trxusdtvip[.]com` (8.X.6Q) and `seddatao[.]shop` (V.L.X9).
- Several variants go beyond the O.E.KI implementation: one requires a visitor token and sends a postMessage receipt; `supleaderkim[.]click` loads `thumbmark.js` fingerprinting; `auuabuub[.]top` explicitly switches to cross-origin `config.js`/`boot.js` script loading because it says cross-site iframes are blocked by Safari tracking protection; `qd.cloudfff[.]com` targets `aj.cloudfff[.]com` for its frame.
- `solidgatedomain[.]com` is another example discussed in public reporting: VirusTotal observed it as the loader host injected into 43 hacked sites, with stolen data directed to `ai2.0neclaw[.]com`; the domain was registered in October and no longer resolves at collection. We observed the same host in URLScan results, corroborating the public reporting.
- URLScan scans dated 17-22 December recorded requests to `pe_worker.js` on the Azure API Management hostname `aeg-apim-prd-001.azure-api.net` under paths including `/ds/`, `/rce/`, `/26x/`, `/27x/` and `/ios26/`. Other scanned paths included `ios26_gadgets.js`, `ios26_profiles.js`, `ios26_symbols.js` and `sbx0_main_27.js`. We could not retrieve the URLScan result bodies (the detail API requires authentication), and our own requests to the known paths returned HTTP 404 on 24 December. There is no evidence linking this endpoint to the tracked O.E.KI actor, and no evidence that an iOS 26/27 chain there was operational.

**Meaning:** the leaked DarkSword/Coruna code is being resold and independently modified. Some operators are already experimenting with newer iOS branches and with delivery techniques that avoid cross-site iframes. Those variants are not part of the O.E.KI infrastructure, but they show why IOC blocking alone is insufficient and why the tracked chain's 'iOS 19+/26+ no action' behavior could change over time.

### 3.9 Public reporting context

- Google Threat Intelligence Group (March 2026) described DarkSword as an iOS full-chain exploit affecting iOS 18.4-18.7 and used by multiple actors (UNC6748, PARS Defense, UNC6353).
- Kaspersky GReAT (21 December 2026) reported a financially motivated campaign pairing Coruna (iOS 13-17) with DarkSword (iOS 18), targeting crypto wallets (Coinbase, MetaMask, imToken, TokenPocket, TronLink, Trust Wallet; latent Tonkeeper) and hijacking Instagram/Telegram accounts. It noted persistent task clients, local staging and C2 derivation from the delivery origin.
- VirusTotal (21 December 2026) described widespread reuse of the leaked kits, including hacked websites, unfinished/test deployments, gambling mirrors and separate operators with new loaders.
- Censys (October 2026) reported exposed DarkSword/Coruna platforms, victim recovery phrases and a Chinese-speaking commercial exploitation-as-a-service operation; it also described unfinished iOS 26 exploitation work (CVE-2026-31001) that it did not find operational.
- Mallory's November 2026 summary of public research described newer routers using SilkPath and GhostWave chains, with GhostWave advertised for iOS 26.

These reports are context, not independent confirmation of our infrastructure links. We did not find the tracked C2 or shell domains in the reviewed public reports. What they do corroborate is the general pattern: a leaked, modular, financially motivated iPhone exploit ecosystem in which the same code base is resold to different operators and continuously modified. Our findings fit that pattern; they do not by themselves attribute the O.E.KI operation to any named group.

## 4. What the new changes mean

1. **The operation is active and managed, not dormant.** A C2 certificate renewed on 22 December, a payload updated on 23 December, wildcard certificates renewed through 17 December and active iframes on 24 December collectively show continuing operations. The baseline is not merely stale; it understates current activity.
2. **Infrastructure is layered for resilience.** The C2 service remains on `3[.]0[.]239[.]81`; the delivery front rotates among shell domains; control/file nodes are on separate cloud hosts; each landing site/channel is a replaceable tenant. Removing one domain (for example `hsylc888[.]com`) does not remove the operation. New names (`kjd-ptd[.]com`, `ttfs.wtyubz[.]top`) already replace old ones.
3. **The immediate risk remains concentrated on unpatched iPhones in the supported range.** The DarkSword branch supports iOS 18.4.0-18.7.2; devices below iOS 18 are routed to `index.js`, which public reporting attributes to the Coruna family (iOS 13-17). The DarkSword weifile does nothing on iOS 19+/26+. Public reporting says the underlying bugs were patched in later iOS releases, and device updates are the primary control. This does not justify complacency about newer iOS versions because other operators are developing iOS 26 branches.
4. **The financial objective is visible in the code.** The agent covers a broad set of crypto wallets and Telegram/WhatsApp/photo/keychain data. The 23 December change is small but consistent with an operator tuning wallet exfiltration. This is a theft and account-takeover threat, not just a generic backdoor.
5. **Traffic acquisition is moving through compromised high-traffic sites.** Hidden iframes on long-standing adult/entertainment sites mean victims need only visit a page; no click or install prompt is required. The same kit is also deployed on purpose-registered domains. Web operators should look for injected iframes rather than assuming their domain being old makes it clean.
6. **The 'DarkSword' label spans multiple independent operations.** The J.I.N2 cluster uses separate chain/C2 infrastructure; the same delivery host serves many channels; other hosts use different channels; public reporting describes multiple actors and resold platforms. Defenders should track specific infrastructure and behaviour, not just the kit name or one domain list.

## 5. Recommendations and detection opportunities

- **Patch and reduce exposure.** Update iOS to a current release; enable Lockdown Mode for high-risk users; reboot potentially exposed devices (public reporting describes in-memory persistence until reboot). Public reporting identifies fixes for the underlying bugs in later iOS 18/26 releases, but the exact applicable patch level depends on the device and the wider ecosystem.
- **Monitor the refreshed indicators.** Block or alert on `37ole7no82xtgse[.]icu`, `ryh0o60i5lem3xs[.]icu`, `3[.]0[.]239[.]81`, `asfdgf.kjd-ptd[.]com`, `ttfs[.]wtyubz[.]top`, `tf[.]dzhkfz[.]cn`, the shell domains and the backend IPs in `2/iocs-2026-12-24.csv`. Prefer domain/host indicators over shared CDN addresses.
- **Hunt web and proxy logs for the model, not just domains.** High-value strings include `/next-chain/frame.html`, `/next-chain/rce_loader.js`, `/next-chain/pe_worker.js`, `/next-chain/rce_worker_18.`, `/channel/<X.Y.ZZ>/weifile/weifile.html`, `/hit?t=` with `k=html`, `/beacon` and `/result` to the C2. Self-hosted or compromised pages may embed their own copies.
- **Watch certificate transparency.** New certificates on the shell domains or new `back-`/`admin-`/`file-`/`sqcdn`/`ttfs` subdomains are leading indicators. The C2 shared certificate should be watched for renewal around March 2027; the shell-company certificates for February-March 2027.
- **For website owners.** Audit templates, plugins, third-party scripts, error pages and shared hosting for hidden iframes pointing at `/channel/.../weifile/...` or `/next-chain/`. Do not block an entire compromised site merely because a page is on the URLScan or VirusTotal list; remove the injected element and audit persistence.
- **For incident response.** Assume possible theft of wallet seed/keystore data, keychain items, messages, photos and account sessions. Move crypto assets to fresh wallets created on a clean device; rotate credentials; review Instagram/Telegram sessions; preserve device logs before wiping. Reboot and update the device.
- **For tracking the next iteration.** Watch `kjd-ptd[.]com` for new resolving subdomains, the J.I.N2 `jx9adrpc...` host for new channels, `kfsdljlows[.]com` for updated chain files, and whether any O.E.KI infrastructure adopts the newer delivery techniques observed in adjacent deployments (visitor tokens, fingerprinting, cross-origin script loading).

## 6. Confidence and limitations

- **High confidence:** DNS answers, certificate contents, file hashes, direct HTTP retrieval of page HTML and chain files, WHOIS records and current non-resolution of suspended/expired names. These were checked against public DoH resolvers and, where possible, reproduced from two independent sources.
- **Medium confidence:** inferred roles (for example, that `admin-main`/`back-main` are control nodes, that `kjd-ptd` is a replacement C2 host, or that the Huawei Cloud `-sh-a` nodes are dedicated). These rest on naming, certificates and passive service data, not authenticated access or content review. The link between `kjd-ptd` and the C2 is strong, but the precise role is inferred.
- **Low confidence / open attribution:** that the same human actor operates all shell domains; the legal significance of the shared registrant email or ICP filing; the actor behind the Azure APIM staging host; and the operational status of iOS 26/27 chains. The WHOIS email also appears on an unrelated-looking domain, and ICP filings may be abused or borrowed. Public reporting is third-party context, not our verification.
- **Coverage gaps:** `crt.sh` was down; Cert Spotter's unauthenticated domain quota limited some searches. We did not use a paid passive-DNS/historical-WHOIS service. URLScan result-detail API required authentication, so our URLScan use is limited to public search metadata and the pages we fetched directly. We did not re-analyse the `index.js` branch beyond identifying its routing role. `sddfgth[.]top` may be in a grace period; `hsylc888[.]com` may be restored; these are snapshots. Cloudflare/Alibaba CDN addresses vary by resolver and are not suitable as sole block indicators.
- **No exploitation was attempted.** Conclusions about the exploit chain, offsets, or victim impact come from static review of the retrieved JavaScript and from public reporting; we did not run the code or test it against a device.

## 7. Artifacts

| Path | Description |
| --- | --- |
| `2/ANALYSIS.md` | This report |
| `2/iocs-2026-12-24.csv` | Consolidated IOC/status table (tracked campaign and associated J.I.N2 cluster) |
| `2/new_certs-2026-12-24.csv` | New/renewed certificates derived from CT data |
| `2/adjacent-deployments-2026-12-24.csv` | Same-kit deployments not attributed to the tracked actor |
| `2/delivery-mapping-2026-12-24.txt` | Directly observed page -> iframe/redirect mapping |
| `2/dns-2026-12-24.txt` | Google/Cloudflare DoH snapshot and NS records |
| `2/whois-2026-12-24.txt` | WHOIS extracts |
| `2/tls-2026-12-24.txt` | Current certificate details |
| `2/http-headers-2026-12-24.txt` | HTTP HEAD metadata for the current chain files on both delivery hosts and for kfsdljlows.com |
| `2/icp-wtyubz-2026-12-24.txt` | Third-party ICP filing lead |
| `2/samples/` | Current weifile, current pe_worker, semantic diff, J.I.N2 chain files, new 18.4 worker and module stubs; checksums in `SHA256SUMS.txt` |
| `2/ct/` | Raw Cert Spotter JSON evidence |
| `2/urlscan/` | Selected URLScan search snapshots + query list |
| `0/`, `1/` | Original baseline evidence (unchanged) |

Key external references used for context:

- Google Threat Intelligence Group, 'The Proliferation of DarkSword' (18 March 2026): https://cloud.google.com/blog/topics/threat-intelligence/darksword-ios-exploit-chain
- VirusTotal blog, 'Hunting Coruna and DarkSword iOS exploit pages by what they leave in the browser' (21 December 2026): https://blog.virustotal.com/2026/12/CorunaDarkSwordiOSDec26_0733860851.html
- Kaspersky press release, 'Kaspersky uncovers iPhone attacks using Coruna and DarkSword to steal cryptocurrency and hijack Instagram and Telegram accounts' (21 December 2026): https://www.kaspersky.com/about/press-releases/kaspersky-uncovers-iphone-attacks-using-coruna-and-darksword-to-steal-cryptocurrency-and-hijack-instagram-and-telegram-accounts
- Mallory summaries of Censys and Ohey research (2026): https://mallory.ai/stories/01a1175f-24a7-7a03-bb16-5a28e65aed9d , https://mallory.ai/stories/01a1e86b-7243-7249-ab45-eea0fd3fc7f0 , https://mallory.ai/stories/01a2927b-c1ae-7b64-8981-ce04de7aee2c
- ICP filing lead (third-party aggregator): https://www.aichaicp.com/cd-1c301f87a073d2bc64c2bf932ce80501.html
