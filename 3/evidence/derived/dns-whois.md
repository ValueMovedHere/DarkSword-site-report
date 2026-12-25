# DarkSword site report — DNS / WHOIS / ASN / email-auth reconnaissance (2026-12-25)

**Collection window:** 2026-12-25 15:45–16:11 UTC (main DNS 15:46:27–16:06:00; WHOIS/RDAP 15:46:11–15:55:08; IP/ASN 15:46–16:07; email-auth 16:03–16:10).
**Analyst:** `dns-whois` subagent (task-1), for root agent `lead`.
**Scope:** O.E.KI main chain (C2, delivery hosts, shell roots and backend subdomains, historical CT subdomains, landings, legacy), J.I.N2 cluster and adjacent same-kit deployments for exclusion/contrast, plus new candidates discovered during 25 Dec collection (ayxpg.com, i9top.com, trx1.lol, trxusdtvip cluster, seddata cluster).
**Raw evidence:** `3/evidence/dns/`, `3/evidence/whois/`, `3/evidence/osint/ip-asn/`.
**Machine-readable:** `3/evidence/derived/dns-observations-2026-12-25.json`, `3/evidence/whois/whois-rdap-observations-2026-12-25.json`, `3/evidence/osint/ip-asn/ip-asn-observations-2026-12-25.json`, `3/evidence/dns/email-auth-2026-12-25.json`.
**Safety/OPSEC note:** this work was passive/low-interaction only: DNS queries via public resolvers, port-43 WHOIS/RDAP, and public OSINT APIs (ipinfo, ip-api, RIPEstat, Shodan InternetDB). No port scanning, no HTTP POST, no login/credential attempt, no form submission, no payload execution, no target modification. Retrieved content is treated as untrusted data. I did not read or use `k0`. All requests were paced at about 1 query/second per source with jitter (supplemental/email loops briefly overlapped the tail of the main DNS run; no target was contacted).

**Admiralty scale used:** source reliability A (completely reliable) → F (cannot be judged); information credibility 1 (confirmed by other sources) → 6 (cannot be judged). Grades below are for the specific statement, not for the actor behind it. 'Fact' = directly observed in raw evidence; 'Inference' = analytic judgement.

## 1. Bottom line

1. **The O.E.KI C2 is unchanged (Fact, A1).** `37ole7no82xtgse.icu`, `ryh0o60i5lem3xs.icu` and `asfdgf.kjd-ptd.com` all resolve to `3.0.239.81` on all three resolver paths; PTR `ec2-3-0-239-81.ap-southeast-1.compute.amazonaws.com` agrees on 1.1.1.1, Google DoH and Cloudflare DoH. `kjd-ptd.com` apex and its other certificate names (`back-sh-d`, `file-sh-d`, `merww-sh-d`) still have no A/AAAA. The old C2 IP `54.254.139.54` still has PTR `ec2-54-254-139-54.ap-southeast-1.compute.amazonaws.com` (AS16509, `54.254.128.0/17`) but no InternetDB data (HTTP 404) and no current hostname; treat as historical (A1 for PTR/ASN; B2 for no current service).
2. **`sddfgth.top` entered registrar expiry-parking during the collection window, not a clean lapse (Fact, A1).** RDAP/WHOIS updated `2026-12-25T02:00:11Z`, status `ok` + `autoRenewPeriod`, expiry extended `2026-12-24` → `2027-12-24T01:17:35Z`; registry NS changed from `taurus/murray.ns.atrustdns.com` to `expirens3/expirens4.hichina.com`; live NS answers are `dns25/dns26.hichina.com`. Apex, `xzt`, `beian`, `www` all CNAME to `expired.hichina.com` → `47.76.127.217`, `47.91.170.222`, `8.218.208.240` (Alibaba parking). It is not serving campaign content (A1 for DNS/WHOIS; inference that it remains unusable for the campaign, B2).
3. **Two candidate/adjacent domains moved to suspension or hold; J.I.N2 landing rotated origin (Fact, A1/B1).** `0nfbrjhtnxogiho.icu` became `clientHold` + `ns1/ns2.suspended-domain.com` at `2026-12-24T12:01:07Z` (after the 05:45 UTC repo snapshot) and is NXDOMAIN. `walletc.me` has been `clientHold` since `2026-12-15T01:22:01Z` (`hold1/hold2.gname-dns.com`); `claim-eth.walletc.me` and apex are NXDOMAIN. The other live J.I.N2 landing `unlockbrieff.com` now resolves directly to a new origin `64.90.30.192` (AS979 NetLab Global, HK; dedicated/low co-tenancy).
4. **All `beian.*` names are now live; `beian.ajhsftee.top` uniquely points to an AWS EC2 host (Fact, A1).** `beian.dzhkfz.cn`, `beian.wewrt.top`, `beian.hsykfz.cn`, `beian.shebvb.cn`, `beian.wtyubz.top`, `www.wtyubz.top` and `beian.zxcmnbd.top` resolve to Alibaba ESA edge IPs (`163.181.78.x` / `43.109.129.x`, AS24429). `beian.ajhsftee.top` resolves only to `95.40.1.80` = AWS ap-east-1 Hong Kong EC2 (`ec2-95-40-1-80.ap-east-1.compute.amazonaws.com`), single PTR, InternetDB only port 80/nginx and no co-hosted names — **not shared hosting in passive data; appears dedicated/single-tenant**. This matches the historical baseline diagram (removed in `31f55b9`) that placed `95.40.1.80` in the AWS ap-east-1 Hong Kong node.
5. **Historical `back-*` / `ymx-*` / `admin|agent|api|ftp|wap.wewrt.top` remain dead (Fact, A1).** All returned NXDOMAIN on all three resolvers (28 names). C2/apex, delivery hosts and current backend hosts resolve unchanged (CDN edge IPs rotate).
6. **Landing and legacy picture is stable (Fact, A1).** `99vv89.com` remains direct on Sharktech `64.32.9.195`; `99re.me` remains on shared Sharktech `170.178.180.235` (PTR `slot5.whateverwhen.com`); the other tracked landings are Cloudflare-fronted. `hsylc888.com` (+`c2`/`www`/`admin`) is NXDOMAIN; `baoz3.top` CNAMEs to a dead ELB name (`NXDOMAIN`); `dkj84dkfgljf74.vip` still resolves to `156.225.81.133`, a shared host with dozens of unrelated gambling/Chinese domains.
7. **WHOIS/NS clustering adds account-level links among adjacent/J.I.N2 infrastructure (Fact for NS pairs, B2; Inference for ownership, C3).** Exact Cloudflare NS pairs link `scriptcachehub.com` + `cloudfff.com` + `typescripthub.com` (CHAD/NADIA); J.I.N2 `jx9adrpc5z8094di7.net` + `kfsdljlows.com` + adjacent `f3dlvbk5edo5s57.icu` (COLEMAN/YOLANDA); `99vv82.com` + `99jj16.com` (BRIAN/URSULA); `qyl0016.com` + `zgg77.com` (KELLEN/PRISCILLA). Registry `share-dns` aN/bN pairs overlap for `kjd-ptd.com`/`trxusdtvip.vip` (a6/b6), `baoz3.top`/`mncs01.com` (a9/b9), `unlockbrieff.com`/`hvnxxldmzj70xcu.icu` (a7/b7) and `fdgdfgdgh.info`/`ymxim-shd.com` (a8/b8); shared pairs are a lead, not proof, because the provider may recycle pairs. `woyao1688.top` uses atrustdns (`huron/tyree`) like the tracked `.top/.cn` set (same provider, different pair; low-medium signal).
8. **Three new same-kit candidates are live and were DNS/WHOIS/ASN verified today; they are not attributed to O.E.KI (Fact for DNS/WHOIS; role inference C3).**
   - `ayxpg.com` + `admin.ayxpg.com` → `207.2.122.86` (AS216382 Layer Marketing, Singapore; PTR `207-2-122-86.hostedby.layer.ae`; nginx 1.24/OpenSSH 9.6p1; ports 22/80/443/8443; WHOIS updated **today 08:42Z**; URLScan teammate observed `/rce_loader.js` on `admin.ayxpg.com` 22–23 Dec).
   - `trx1.lol`, `trx3.lol`, `meetyou.lol` → `38.55.252.131` (AS154376 Cloudvalley, MY; trx1 created **2026-12-21**; URLScan teammate observed `/assets/rce_loader.js` + `/assets/rce_worker_18.6.js` today 10:11/11:50Z).
   - `i9top.com` + `www/vmt/qfz/hgp/brk/ndswj.i9top.com` → Cloudflare `104.21.77.251` / `172.67.214.16`; WHOIS updated 2026-12-24; URLScan teammate observed `/prlmezza/` on these subdomains today (00:54–02:30Z).
9. **Email is not used by any of the 58 root domains tested (Fact, A1).** Zero MX and zero SPF across all 58 roots; zero DKIM selectors (8 common selectors) and zero MTA-STS on the 17 applicable roots tested. The only DMARC record is a GoDaddy default on `99vv89.com` (`p=quarantine; rua=mailto:dmarc_rua@onsecureserver.net`); `coinexbig.com` has only a `google-site-verification` TXT. `mail.i9top.com` resolves via Cloudflare wildcard; `mail.sddfgth.top` follows the parking CNAME.
10. **Passive DNS/InternetDB produced new adjacent hostnames (Fact, A2/B2).** See §5.4 and §5.5; examples: `admin.auuabuub.top`, `admin.ayxpg.com`, `trx3.lol`, `meetyou.lol`, `seddatat.shop`, `managerdata.shop`, `1fz5rysiddcwml8.icu`, `adm.typescripthub.com`, `adm.scriptcachehub.com`, `fdgdfgdgh.info`, `hvnxxldmzj70xcu.icu`, `yjulcvyk6z60wsh.icu`, `jcimdkrj7hp1qv4.icu`, `2zem3e5c3n8gr8h.icu`, `555590kn90b4f44.icu`.

## 2. Method, resolvers and limitations

### 2.1 Resolvers and coverage

| Source ID | Method | Status |
| --- | --- | --- |
| `dig_1.1.1.1` | Direct UDP DNS to `1.1.1.1:53` (dnspython; TCP fallback; EDNS 1232) | Working; ~1 q/s with jitter |
| `doh_google` | Google DoH JSON `https://dns.google/resolve` | Working; ~1 q/s with jitter |
| `doh_cloudflare` | Cloudflare DoH JSON `https://cloudflare-dns.com/dns-query` (Accept: application/dns-json) | Working; ~1 q/s with jitter |

- **8.8.8.8 and other direct UDP resolvers were network-unreachable from the collection host.** Tested `8.8.8.8`, `8.8.4.4`, `1.0.0.1`, `9.9.9.9`, `149.112.112.112`, `208.67.222.222`, `185.228.168.9`: all returned `network unreachable`; TCP/53 to 8.8.8.8 was refused. Google independence is therefore covered by Google DoH (a different resolver path from 1.1.1.1/Cloudflare), not by port-53 8.8.8.8. The local resolver (`10.0.2.3`) agreed with the above and was not used for the record set.
- **Query plan:** all eight types `A, AAAA, CNAME, NS, MX, TXT, SOA, CAA` for 130 main-chain/candidate names (3 sources) + 25 newly discovered candidates (3 sources) + 5 extra roots (3 sources) = **160 hostnames**; plus 2 reverse-PTR targets (`3.0.239.81`, `54.254.139.54`). Email-auth: `_dmarc` TXT on 58 roots; `_domainkey`, `_mta-sts` TXT, `mta-sts` A, `mail` A and 8 DKIM selectors (`default`, `google`, `mail`, `selector1`, `selector2`, `k1`, `s1`, `dkim`) on 17 applicable roots. Total **4,632 parsed query records** (NOERROR 3,216 / NXDOMAIN 1,416; **0 errors, SERVFAIL, REFUSED**).
- **Per-source records, raw wire text, timestamps and rcodes** are retained in `3/evidence/dns/raw/`, `raw-supplement/`, `raw-extra/`, `raw-email/`. The derived JSON stores each RRset per source with `rcode` and UTC timestamp; `sources_differ: true` marks resolver-dependent answers (CDN edges, TTL/order differences).

### 2.2 WHOIS/RDAP and IP sources

- **WHOIS:** port-43 registry/registrar WHOIS via system `whois`. Recursive lookups hung >25 s on NameSilo/registrar referrals (`jx9adrpc...`, `kfsdljlows.com`, `unlockbrieff.com`, `hsylc888.com`, `kjd-ptd.com`); a supplemental `--no-recursion` pass captured registry records for 29 domains. Raw: `3/evidence/whois/raw/<domain>.whois*.txt`.
- **RDAP:** IANA bootstrap endpoints for `.com/.net` (Verisign), `.icu/.xyz/.lol` (CentralNic), `.top` (ZDNS), `.vip`, `.info/.me` (IdentityDigital), `.org` (PIR), `.click`, `.shop` (GMoregistry). `.cn` has no RDAP (CNNIC port-43 only). RDAP succeeded for **51/58** domains; `seddatao.shop` and `managerdata.shop` returned HTTP 403/429 from GMoregistry and their WHOIS timed out; `seddatat.shop` RDAP succeeded on retry. **Composite WHOIS/RDAP data was obtained for 56/58 domains.**
- **IP/ASN:** Team Cymru whois (`whois.cymru.com`), `ipinfo.io`, `ip-api.com` batch, Shodan InternetDB (`internetdb.shodan.io`), RIPEstat `prefix-overview`, and reverse DNS via `1.1.1.1`. **105 IPv4 addresses profiled** (all 90 IPv4 addresses resolved on 2026-12-25 plus 15 additional repo/known addresses, e.g. earlier Alibaba ESA edges), plus 33 Cloudflare IPv6 addresses recorded as shared anycast (not individually profiled). `bgpview.io` was NXDOMAIN; `api.bgpview.io` did not resolve.

### 2.3 CT / passive DNS limitations

- `crt.sh` was unusable throughout 2026-12-25 (HTTP 502 and 429); Cert Spotter returned `429 rate_limited` (domain-search quota exhausted, as on 2026-12-24). No fresh CT search was possible. CT context therefore relies on the already-stored `2/ct/` Cert Spotter evidence (2026-12-24) plus names found by DNS, InternetDB and the URLScan work done by a teammate (`3/evidence/urlscan/`).
- URLScan public search API was used by the teammate; my two quick `ip:` checks (`ip:3.0.239.81`, `ip:94.74.105.12`) returned 0 results (search window 30 days). Cross-team URLScan records are cited explicitly as such, not as my own collection.
- No paid passive-DNS or historical-WHOIS service was used. 'Current state' statements are snapshots at the times above; TTLs and CDN edges change.

## 3. Main-chain DNS results (2026-12-25 snapshot)

All values below were seen on all three resolver paths unless a per-resolver column shows different CDN edges. Full per-source evidence (answers, rcodes, authority, TTLs, timestamps) is in `3/evidence/derived/dns-observations-2026-12-25.json`.

### 3.1 C2 and `kjd-ptd.com`

| Host | A (all 3 sources) | NS / PTR | 2026-12-24 snapshot | Assessment | Grade |
| --- | --- | --- | --- | --- | --- |
| `37ole7no82xtgse.icu` | `3.0.239.81` | live NS `a.share-dns.com`, `b.share-dns.net`; SOA serial `1793446659` | same A; NS `a/b.share-dns` | Unchanged; live C2 | A1 |
| `ryh0o60i5lem3xs.icu` | `3.0.239.81` | live NS `a/b.share-dns`; SOA `a.share-dns.com. master.share-dns.com. 1793446669` | same A | Unchanged; live C2 | A1 |
| `asfdgf.kjd-ptd.com` | `3.0.239.81` | no AAAA/CNAME; no NS at subdomain | same A | Unchanged; still the only resolving `kjd-ptd` name | A1 |
| `kjd-ptd.com` | none (`NOERROR`, empty) | live NS `a/b.share-dns`; registry NS `a6/b6.share-dns`; SOA serial `1793446512` | no A | Unchanged; apex still not serving | A1 |
| `back-sh-d`, `file-sh-d`, `merww-sh-d.kjd-ptd.com` | none (`NXDOMAIN`) | none | did not resolve | Unchanged; certificate-only names | A1 |
| `ec2-3-0-239-81.ap-southeast-1.compute.amazonaws.com` | `3.0.239.81` | PTR of `3.0.239.81`: same name (1.1.1.1, Google, Cloudflare agree) | same | PTR unchanged | A1 |
| `ec2-54-254-139-54.ap-southeast-1.compute.amazonaws.com` | `54.254.139.54` | PTR of `54.254.139.54`: same name (3/3 agree) | old C2 IP; no passive data | Historical IP still allocated AWS ap-southeast-1; no current hostname/service evidence | A1 PTR; B2 no-service |

**Facts:** `3.0.239.81` has AS16509 prefix `3.0.0.0/15`, IPinfo hostname `ec2-3-0-239-81.ap-southeast-1.compute.amazonaws.com`, Singapore. InternetDB (HTTP 200) lists hostnames `[ec2-3-0-239-81..., asfdgf.kjd-ptd.com]`, ports `[80,443]`, CPE `f5:nginx`, tags `[pqc,cloud]`, no vulns. No unrelated co-hosted names were observed (see §5). `54.254.139.54` has AS16509 prefix `54.254.128.0/17`, PTR as above, **InternetDB 404 (no information)** and no other hostname; it is not referenced by current main-chain resolution.

**Inference (C3):** `3.0.239.81` remains a dedicated/single-tenant EC2 C2 endpoint; `54.254.139.54` is retired or inactive at the IP level, but AWS addresses can be reassigned so 'retired' is not provable from passive data alone.

### 3.2 Delivery hosts and shell-company roots

Per-resolver A records show Alibaba Cloud ESA (AS24429) anycast rotation; Google DoH returns `43.109.129.x` while 1.1.1.1 and Cloudflare DoH return `163.181.78.x`. These are shared CDN edges, not actor-dedicated IPs. No AAAA records exist for the tracked shell/delivery domains; no MX/TXT (see §6).

| Host | A via `1.1.1.1` | A via Google DoH | A via Cloudflare DoH | NS | Delta vs 2026-12-24 |
| --- | --- | --- | --- | --- | --- |
| `tf.dzhkfz.cn` | `163.181.78.223` | `43.109.129.195` | `163.181.78.189` | parent `dzhkfz.cn` atrustdns; subdomain NS query empty | ESA edge rotation; still live |
| `ttfs.wtyubz.top` | `163.181.78.186` | `43.109.129.207` | `163.181.78.172` | parent `wtyubz.top` atrustdns; subdomain NS query empty | ESA edge rotation; still live |
| `dzhkfz.cn` | `163.181.78.215` | `43.109.129.180` | `163.181.78.215` | `aoraki/caribbean.ns.atrustdns.com` | unchanged NS; ESA edge changed |
| `hsykfz.cn` | `163.181.78.172` | `43.109.129.210` | `163.181.78.172` | `aoraki/caribbean.ns.atrustdns.com` | unchanged NS |
| `shebvb.cn` | `163.181.78.144` | `43.109.129.219` | `163.181.78.208` | `aoraki/caribbean.ns.atrustdns.com` | unchanged NS |
| `zxcmnbd.top` | `163.181.78.173` | `43.109.129.212` | `163.181.78.207` | `aoraki/caribbean.ns.atrustdns.com` | unchanged NS |
| `wewrt.top` | `163.181.78.173` | `43.109.129.228` | `163.181.78.222` | `aoraki/caribbean.ns.atrustdns.com` | unchanged NS |
| `ajhsftee.top` | `163.181.78.207` | `43.109.129.200` | `163.181.78.207` | `brooks-range/nasser.ns.atrustdns.com` | unchanged NS |
| `sddfgth.top` | `47.76.127.217`, `47.91.170.222`, `8.218.208.240` | same set (order differs) | same set | live `dns25/dns26.hichina.com`; registry `expirens3/expirens4.hichina.com` | **CHANGED** — CNAME `expired.hichina.com` parking; see §3.6 |
| `wtyubz.top` | `163.181.78.207` | `43.109.129.187` | `163.181.78.207` | `aoraki/caribbean.ns.atrustdns.com` | unchanged NS; ESA edge changed |

Repo snapshot `47.246.38.x` edges were not returned for these tracked roots on 2026-12-25; `43.109.129.x` is newly observed (mainly via Google DoH) and `163.181.78.x` continues. This is normal CDN anycast rotation (Fact, A1; resolver-dependent).

### 3.3 Current backend hosts (all unchanged, dedicated Huawei/AWS addresses)

| Host(s) | A (all 3 sources) | 2026-12-24 | Notes |
| --- | --- | --- | --- |
| `admin-main.hsykfz.cn`, `back-main.hsykfz.cn` | `119.13.90.233` | same | AS136907 Huawei Cloud (HK geo); 80/443/33060 in InternetDB |
| `admin-sh-a.hsykfz.cn`, `back-sh-a.hsykfz.cn`, `file-sh-a.hsykfz.cn` | `94.74.105.12` | same | AS136907 Huawei Cloud; ports 80/82/83/443/3306/8090/9000/9001 |
| `sgx.hsykfz.cn` | `18.162.152.59` | same | AS16509 AWS ap-east-1; shared EC2 hosting (prior reverse-IP evidence) |
| `admin-main.shebvb.cn`, `back-main.shebvb.cn` | `119.13.125.119` | same | AS136907 Huawei Cloud; ports 80/8888 |
| `admin-sh-a.shebvb.cn`, `back-sh-a.shebvb.cn`, `file-sh-a.shebvb.cn` | `94.74.125.84` | same | AS136907 Huawei Cloud; ports 443/3306/8090/9000/9001 (**InternetDB now also lists 3306 on this host**, vs 2026-12-24 note: new passive observation) |
| `sqcdn.wewrt.top` | `163.181.78.164` (1.1.1.1/CF), `43.109.129.227` (Google) | `47.246.38.225`/`163.181.78.195` | Alibaba ESA shared edge; rotation |

### 3.4 Historical CT subdomains: only the `beian` family is live

- **NXDOMAIN on all three resolvers (28 names):** all `back-main-cn`, `back-main-hk`, `back-main`, `back-sh-a..h.dzhkfz.cn`; `ymx-a,-b,-d,-e,-f,-g.dzhkfz.cn`; `admin`, `agent`, `api`, `back-sh-b..e`, `ftp`, `wap.wewrt.top`; `baian.shebvb.cn`; `zxcmnbd.top.zxcmnbd.top` (artifact CT name). This matches the 2026-12-24 finding that old backend names no longer resolve.
- **Live `beian`/`www` names (Fact, A1):**

| Host | 1.1.1.1 | Google DoH | Cloudflare DoH | Assessment |
| --- | --- | --- | --- | --- |
| `beian.dzhkfz.cn` | `163.181.78.164` | `43.109.129.210` | `163.181.78.196` | Alibaba ESA shared edge (A1) |
| `beian.wewrt.top` | `163.181.78.172` | `43.109.129.204` | `163.181.78.186` | Alibaba ESA shared edge |
| `beian.hsykfz.cn` | `163.181.78.184` | `43.109.129.207` | `163.181.78.184` | Alibaba ESA shared edge |
| `beian.shebvb.cn` | `163.181.78.172` | `43.109.129.187` | `163.181.78.172` | Alibaba ESA shared edge |
| `beian.wtyubz.top` | `163.181.78.166` | `43.109.129.200` | `163.181.78.166` | Alibaba ESA shared edge |
| `www.wtyubz.top` | `163.181.78.215` | `43.109.129.192` | `163.181.78.215` | Alibaba ESA shared edge |
| `beian.zxcmnbd.top` | `163.181.78.211` | `43.109.129.183` | `163.181.78.211` | Alibaba ESA shared edge |
| **`beian.ajhsftee.top`** | **`95.40.1.80`** | **`95.40.1.80`** | **`95.40.1.80`** | **AWS ap-east-1 HK EC2; unique; see §5.3** |

These names have no AAAA, MX, TXT, or CAA records. `beian.ajhsftee.top` is the only non-ESA `beian` host and the only one with a direct EC2 origin; its certificate was issued 2026-12-06 per `2/new_certs-2026-12-24.csv`. **Inference (C3):** the `beian` hosts are likely registration/ICP-support front pages; the ESA ones share CDN edges and cannot be blocked by IP; `beian.ajhsftee.top` points to an actual origin worth separate monitoring.

### 3.5 Landings and legacy

| Host | A (3-source union) | NS | Status / delta |
| --- | --- | --- | --- |
| `gepvh.com`, `www.gepvh.com` | `104.21.81.200`, `172.67.146.65` (+2 CF AAAA each) | `fatima/rocco.ns.cloudflare.com` | unchanged; live |
| `99vv89.com`, `www.99vv89.com` | `64.32.9.195`; `www` CNAME `99vv89.com` | `ns67/ns68.domaincontrol.com` | unchanged; direct Sharktech IP; no AAAA |
| `99vv82.com`, `www.99vv82.com` | `104.21.10.29`, `172.67.189.222` (+2 CF AAAA) | `brian/ursula.ns.cloudflare.com` | unchanged |
| `qyul30.com` | `104.21.63.138`, `172.67.146.16` (+2 CF AAAA) | `melina/quentin.ns.cloudflare.com` | unchanged |
| `99jj16.com` | `104.21.11.42`, `172.67.147.180` (+2 CF AAAA) | `brian/ursula.ns.cloudflare.com` | unchanged; shares CF NS pair with 99vv82.com |
| `qyl0016.com` | `104.21.47.156`, `172.67.148.222` (+2 CF AAAA) | `kellen/priscilla.ns.cloudflare.com` | unchanged; shares CF NS pair with zgg77.com |
| `99re.me` | `170.178.180.235` | `ns13/ns14.domaincontrol.com` | unchanged; PTR `slot5.whateverwhen.com`; shared Sharktech host |
| `zgg77.com`, `www.zgg77.com` | `104.21.28.7`, `172.67.170.32` (+2 CF AAAA) | `kellen/priscilla.ns.cloudflare.com` | unchanged; shares CF NS pair with qyl0016.com |
| `hsylc888.com`, `c2`, `www`, `admin` | **none — NXDOMAIN all 3 sources** | none (clientHold) | unchanged dead |
| `baoz3.top` | none for A (`NXDOMAIN`); CNAME `usdt-1063893959.ap-southeast-1.elb.amazonaws.com`; NS live `a/b.share-dns` | `a.share-dns.com`, `b.share-dns.net` | ELB target itself NXDOMAIN; dead |
| `dkj84dkfgljf74.vip` | `156.225.81.133` | `lennon/radius.dnspod.net` | unchanged; shared gambling host (see §5) |
| `usdt-1063893959.ap-southeast-1.elb.amazonaws.com` | none — NXDOMAIN all 3 sources | none | dead ELB target |

All landings have **no MX and no TXT**; most have Cloudflare AAAA; `99vv89.com` and `99re.me` are direct-IP sites; `99re.me` (created 2021) is the oldest landing and looks like a compromised long-standing site, while `99vv89`/`99vv82` (created 2023) were already labelled phishing sites in the baseline (see §4.5).

### 3.6 `sddfgth.top` — registrar auto-renew/parking deep dive (key delta)

- **WHOIS/RDAP (Fact, A1):** Created `2025-12-24T01:17:35Z`; **updated `2026-12-25T02:00:11Z`**; expiry **`2027-12-24T01:17:35Z`** (was `2026-12-24T01:17:35Z` on 2026-12-24); status `ok` + `autoRenewPeriod` (RDAP: `active`, `auto renew period`); registrar Alibaba Cloud (HiChina); registry NS `expirens3.hichina.com`, `expirens4.hichina.com` (was `taurus/murray.ns.atrustdns.com` in the repo snapshot); registrant country CN, state `hu bei sheng`; registrar abuse `DomainAbuse@service.aliyun.com`.
- **Live DNS (Fact, A1):** NS `dns25.hichina.com`, `dns26.hichina.com` (Alibaba default/expired zone); `sddfgth.top A` → CNAME `expired.hichina.com` → `47.76.127.217`, `47.91.170.222`, `8.218.208.240`; same for `xzt.sddfgth.top`, `beian.sddfgth.top`, `www.sddfgth.top`. MX/TXT/CAA at these names return only the CNAME (no MX/TXT/CAA); authority SOA is `ns1.alidns.com. hostmaster.hichina.com.` (serial `2026081813/2026082617`).
- **Parking IPs:** `47.76.127.217` (AS45102 Alibaba, InternetDB 404), `47.91.170.222` (AS45102, InternetDB `inbounds.trafficmanager.net`, port 80), `8.218.208.240` (AS45102, InternetDB `paysdk.baidu.com`, port 80). They are shared Alibaba parking/ingress addresses, not campaign origins.
- **Interpretation (Fact + Inference, B2):** the registry auto-renewed the domain at/after expiry and Alibaba moved it into its expired-domain holding state (`expired.hichina.com`). It is **not** serving the old shell site or campaign content; unlike 2026-12-24 (no NS/A), it now has parked A records. Because `autoRenewPeriod` is typically a grace window, the registrant could still redeem it; monitoring WHOIS status/NS and whether atrustdns/operational records return is warranted. No evidence of active campaign use on 2026-12-25.
- **Contrast:** `wewrt.top` (same creation second as `sddfgth.top`) remains on `aoraki/caribbean.ns.atrustdns.com`, expiry 2027-12-24, updated 2026-12-13, and resolves via Alibaba ESA. The shared-registration-second pair is confirmed (A1) but the two domains diverged in status.

### 3.7 Resolver differences and CDN caveats

- **Alibaba ESA anycast:** Google DoH consistently returned `43.109.129.x` for `tf.dzhkfz.cn`, `ttfs.wtyubz.top`, shell roots, `sqcdn.wewrt.top` and `beian.*`; 1.1.1.1 and Cloudflare DoH returned `163.181.78.x` (sometimes different `163.181.78.x` hosts from each other). All are AS24429 Taobao/Alibaba Cloud ESA edge, shared, with InternetDB hostname `certfallback-esa.com` and many proxy ports. Not block indicators.
- **Cloudflare anycast:** all tracked landings, J.I.N2 hosts and most adjacent hosts return resolver-consistent CF A/AAAA sets; CF IPv6 is always `2606:4700::/32` (33 unique addresses). Shared edge, not block indicators.
- **Order/TTL differences** are not treated as substantive; `sources_differ` in JSON is set when normalized RRset values differ (e.g. CDN A sets).
- **CNAME-following artifact:** for `sddfgth.top` and subdomains, recursive resolvers return CNAME `expired.hichina.com` plus the target's A/NS/SOA in answer/authority. The builder keeps only records matching the queried type and stores the CNAME chain separately; `xzt.sddfgth.top` NS records shown in JSON (`ns1/ns2.alidns.com`) are the **CNAME target's** NS, not a delegation of `xzt`. MX/TXT/CAA remain empty.
- **`qd.scriptcachehub.com` changed from direct origin to Cloudflare proxy:** 2026-12-24 repo recorded `186.241.66.37`; on 2026-12-25 `qd`, `adm`, `aj`, `nav` and root `scriptcachehub.com` all resolve to Cloudflare `104.26.14.90`, `104.26.15.90`, `172.67.68.164` on all three resolvers. `186.241.66.37` still carries `adm.scriptcachehub.com` in InternetDB and is likely the origin/VPS. Similarly `qd.typescripthub.com` / `adm.typescripthub.com` are NXDOMAIN now, while `adm.typescripthub.com` appears in InternetDB on `103.112.97.105` (same host as `qd.cloudfff.com`/`aj.cloudfff.com`).

## 4. WHOIS / RDAP and registration analysis

### 4.1 Coverage and method

- 58 domains queried: 50 primary (tracked + J.I.N2 + adjacent + context) and 8 new candidates (i9top.com, trx1.lol, trxusdtvip.vip, seddatat.shop, managerdata.shop, fdgdfgdgh.info, hvnxxldmzj70xcu.icu, ymxim-shd.com).
- RDAP HTTP 200 for **51/58**; port-43 WHOIS obtained for most gTLD/.cn roots; composite data for **56/58**. Missing: `seddatao.shop` and `managerdata.shop` (GMoregistry 403 then 429; WHOIS timeout). `fdgdfgdgh.info` has no WHOIS server (RDAP used); `supleaderkim.click` registry WHOIS interface does not support the TLD (RDAP used); `seddatat.shop` WHOIS timed out (RDAP used).
- Structured results: `3/evidence/whois/whois-rdap-observations-2026-12-25.json`; raw: `3/evidence/whois/raw/`.

### 4.2 Changes versus the 2026-12-24 snapshot

| Domain | 2026-12-24 | 2026-12-25 | Evidence |
| --- | --- | --- | --- |
| **`sddfgth.top`** | updated 2026-09-15; expiry 2026-12-24; NS `taurus/murray.ns.atrustdns.com`; no DNS | **updated 2026-12-25T02:00:11Z; expiry 2027-12-24; `autoRenewPeriod`; NS `expirens3/4.hichina.com`; CNAME `expired.hichina.com` → Alibaba parking IPs** | `raw/sddfgth.top.*`, §3.6 |
| **`0nfbrjhtnxogiho.icu`** | not resolving; no hold recorded at 05:45 UTC 24 Dec | **`clientHold` (+ server/client prohibitions), NS `ns1/ns2.suspended-domain.com`, updated 2026-12-24T12:01:07Z; NXDOMAIN 25 Dec** | `raw/0nfbrjhtnxogiho.icu.whois-norec.txt`, `.rdap.json` |
| **`walletc.me`** (J.I.N2 landing parent) | not previously flagged | **`clientHold` + `clientTransferProhibited`, NS `hold1/hold2.gname-dns.com`, updated 2026-12-15T01:22:01Z; apex & `claim-eth` NXDOMAIN** | `raw/walletc.me.whois-norec.txt`, `.rdap.json` |
| **`ayxpg.com`** | candidate from CT README (rate-limited on 24 Dec) | **updated 2026-12-25T08:42:00Z**; created 2026-10-30; Spaceship; CF NS; A `207.2.122.86` (origin, DNS-only) | `raw/ayxpg.com.*`, §5 |
| **`i9top.com`** | not tracked | **updated 2026-12-24T03:41:48Z**; created 2026-01-01; Xiamen Nawang Technology; CF NS; 7 hostnames (apex + 6 subdomains) resolve via CF; URLScan `/prlmezza/` today | `raw/i9top.com.*` |
| **`trx1.lol`** | not tracked | **created 2026-12-21T14:56:44Z**; Dynadot; `ns1/ns2.dyna-ns.net`; A `38.55.252.131`; URLScan `rce_loader.js`/`rce_worker_18.6.js` today | `raw/trx1.lol.*` |
| **`woyao1688.top`** | adjacent L.A.OJ host; IP `47.246.38.210` | **updated 2026-12-19T14:07:45Z**; NS `huron/tyree.ns.atrustdns.com` (same provider as tracked shells); ESA edges `163.181.78.184/.212`, `43.109.129.190` | `raw/woyao1688.top.*` |
| **`f3dlvbk5edo5s57.icu`** | adjacent, unattributed (Q.J.09) | **exact CF NS pair COLEMAN/YOLANDA with J.I.N2 `jx9adrpc...` + `kfsdljlows.com`**; created 2026-08-29 (before J.I.N2 chain 2026-09-11) | `raw/f3dlvbk5edo5s57.icu.*` |
| **`auuabuub.top`, `9ncqaz4ofzqaup7.icu`** | adjacent (L.A.OJ) | **same registration second 2026-12-03T13:59:25Z**, same NameSilo NS, both A `38.76.181.136`; `admin.auuabuub.top` also same IP | `raw/auuabuub.top.*`, `raw/9ncqaz4ofzqaup7.icu.*` |
| **`scriptcachehub.com`, `cloudfff.com`, `typescripthub.com`** | separate adjacent hosts (scriptcachehub, cloudfff; typescripthub not resolving) | **share exact CF NS pair CHAD/NADIA**; qd/aj cloudfff → `103.112.97.105`; qd/adm typescripthub NXDOMAIN; qd/adm/aj/nav scriptcachehub now CF proxy | `raw/*.rdap.json`, DNS |
| `dzhkfz.cn`, `hsykfz.cn`, `shebvb.cn`, `wtyubz.top`, `kjd-ptd.com`, `37ole...`, `ryh...`, `kfsdljlows.com`, `jx9adrpc...`, `zqykfz.cn` | — | **No registry/registrant/NS changes** vs 2026-12-24; same shared CN contact `477454251@qq.com`, same NS/registrar/expiry | `2/whois-2026-12-24.txt` vs raw |
| `hsylc888.com` | clientHold, updated 2026-11-18 | unchanged; apex/c2/www/admin NXDOMAIN on all 3 resolvers | `raw/hsylc888.com.*` |
| `solidgatedomain.com` | no A at 24 Dec | updated 2026-12-23T18:51:11Z; NS `ns1/ns2.ezydomain.com`; still no A (`NOERROR` empty) | `raw/solidgatedomain.com.*` |
| `seddatat.shop` / `managerdata.shop` / `1fz5rysiddcwml8.icu` | new names from InternetDB | all A `156.254.20.148`; NS `launch1/launch2.spaceship.net`; `seddatat.shop` created 2026-10-28, Spaceship | `raw/seddatat.shop.rdap.json`, DNS |

### 4.3 Nameserver clusters (exact registry/WHOIS NS pairs)

| Count | NS pair | Domains | Interpretation |
| --- | --- | --- | --- |
| 6 | `aoraki/caribbean.ns.atrustdns.com` | `dzhkfz.cn`, `hsykfz.cn`, `shebvb.cn`, `zxcmnbd.top`, `wewrt.top`, `wtyubz.top` | Tracked shell set; same NS pair (A1 fact) |
| 3 | `chad/nadia.ns.cloudflare.com` | `scriptcachehub.com`, `cloudfff.com`, `typescripthub.com` | **Cloudflare NS pairs are per-account**; shared pair indicates same CF account → adjacent cluster link (facts A1; account link B2/C3) |
| 3 | `coleman/yolanda.ns.cloudflare.com` | `jx9adrpc5z8094di7.net`, `kfsdljlows.com`, **`f3dlvbk5edo5s57.icu`** | J.I.N2 chain/C2 + adjacent f3dlv in same CF account; revises f3dlv toward J.I.N2 infra (B2/C3) |
| 2 | `brian/ursula.ns.cloudflare.com` | `99vv82.com`, `99jj16.com` | Two tracked landings in same CF account (A1 fact; same operator inference C2) |
| 2 | `kellen/priscilla.ns.cloudflare.com` | `qyl0016.com`, `zgg77.com` | Tracked landing + new injection site in same CF account → links zgg77 to same landing account (B2/C3) |
| 2 | `a6/b6.share-dns.com/.net` | `kjd-ptd.com`, `trxusdtvip.vip` | Same registry pair; share-dns may recycle pairs (C3 lead, low-medium) |
| 2 | `a7/b7.share-dns.com/.net` | `unlockbrieff.com` (J.I.N2 landing), `hvnxxldmzj70xcu.icu` (trx cluster on `8.216.40.189`) | Cross-cluster NS-pair overlap; C3 lead, low-medium (provider recycling possible) |
| 2 | `a8/b8.share-dns.com/.net` | `fdgdfgdgh.info` (trx cluster), `ymxim-shd.com` (baseline-linked shell domain; no A now) | C3 lead, low-medium |
| 2 | `a9/b9.share-dns.com/.net` | `baoz3.top` (old J.I.N2 landing), `mncs01.com` (J.I.N2 landing host) | Consistent with shared J.I.N2 account; C3 lead |
| 2 | `ns1/ns2/ns3.dnsowl.com` | `auuabuub.top`, `9ncqaz4ofzqaup7.icu` | NameSilo default DNS; same-second registration; strong same-batch link |
| 2+ | `ns1/ns2.dyna-ns.net` | `supleaderkim.click`, `asdf3.xyz`, plus `trx1.lol`/`trx3.lol`/`meetyou.lol` | Dynadot default DNS; not account-unique |

Single-domain NS pairs include `brooks-range/nasser.ns.atrustdns.com` (`ajhsftee.top`), `huron/tyree.ns.atrustdns.com` (`woyao1688.top`, same atrustdns provider), `a12/b12` (`37ole...`), `a11/b11` (`ryh...`), `a10/b10` (`hsylc888`), `a5/b5` (`trxusdtvip.com`), `a4/b4` (`test6688.net`), `expirens3/4.hichina.com` (`sddfgth.top`), `lennon/radius.dnspod.net` (`dkj84...`), `fatima/rocco` (`gepvh.com`), `ns67/ns68.domaincontrol.com` (`99vv89.com`), `ns13/ns14.domaincontrol.com` (`99re.me`), `melina/quentin` (`qyul30.com`), `ricardo/thea` (`kklinkedin.com`), `kurt/ligia` (`linkedin5.com`), `hassan/stevie` (`coinexbig.com`), `clayton/pat` (`sfdflkjjsklfjskdf.icu`), `hold1/hold2.gname-dns.com` (`walletc.me`), `ns1/ns2.suspended-domain.com` (`0nfbrjhtnxogiho.icu`), `achiel/melina` (`abcmakemoney8.com`), `phoenix/stan` (`cbo38.org`), `derek/destiny` (`ayxpg.com`), `colette/curt` (`i9top.com`), `ns1/ns2.ezydomain.com` (`solidgatedomain.com`), `launch1/launch2.spaceship.net` (`seddatao`/`seddatat`/`managerdata`/`1fz5ry...`), `dns25/dns26.hichina.com` (`zqykfz.cn`), `ns1/ns2.onclouddns.com` per WHOIS vs live `ns1/ns2.julydns.com` for `gklate.cn` (registrar/zone difference).

### 4.4 Registration-time, registrar and registrant patterns

- **Same-second creation clusters (Fact, A1):** `hsykfz.cn` + `shebvb.cn` (`2025-06-16T17:26:29`); `sddfgth.top` + `wewrt.top` (`2025-12-24T01:17:35`); `trxusdtvip.com` + `trxusdtvip.vip` (`2026-09-03T06:06:39`); `37ole7no82xtgse.icu` + `ryh0o60i5lem3xs.icu` (`2026-10-23T05:48:17`); `auuabuub.top` + `9ncqaz4ofzqaup7.icu` (`2026-12-03T13:59:25`). `fdgdfgdgh.info` was created `2026-09-03T06:22:25`, 16 minutes after the trxusdtvip pair, same registrar family (Gname) and same host (`8.216.40.189`). `99vv82.com`/`99vv89.com` were created 4 seconds apart on `2023-09-19`.
- **Registrar clusters:** GoDaddy 7 (all tracked landings); Gname 6 (`37ole...`, `ryh...`, `baoz3.top`, `dkj84...`, `test6688.net`, `trxusdtvip.com`); Alibaba/HiChina 5 (`.top` shell set); NameSilo 5; Aliyun 4 (`.cn`); Dynadot 3+; Realtime Register 2; Porkbun 2; Spaceship 2+; others single.
- **Registrant/company identifiers (.cn only; others redacted):** `dzhkfz.cn` 随州市东健电子商务有限公司; `hsykfz.cn` 武汉市莱昌奕商贸有限公司; `shebvb.cn` 武汉市佳林弘商贸有限公司; all three share `477454251@qq.com`; `zqykfz.cn` 湖北省鹿卧屿网络科技有限公司 also uses `477454251@qq.com` (looks unrelated; shared agency/registrant contact). `gklate.cn` (ICP lead context) is 广州市默北网络科技有限公司 / `1428421@qq.com` under registrar 合肥聚名网络科技有限公司 — **not** the same email, so ICP-based links remain weak.
- **Privacy/suspension:** all GoDaddy landings use Domains By Proxy; `walletc.me` and `0nfbrjhtnxogiho.icu` were placed on hold; `sddfgth.top` in autoRenewPeriod.
- **`coinexbig.com`** (J.I.N2 landing) has a Google Search Console verification TXT — looks like a deliberately legitimized site; registered 2026-12-17, one day after `cloudfff.com` (2026-12-16) and two days after `test6688.net` (2026-12-15).

### 4.5 Classification notes (candidate vs attributed)

- **Strongly tied to O.E.KI main chain:** the 8 shell roots + `dzhkfz.cn`/`wtyubz.top` delivery hosts; `kjd-ptd.com` (C2 IP + cert naming + share-dns); `37ole`/`ryh`; backend hosts. These remain the tracked set (A1/A2).
- **J.I.N2 cluster:** `jx9adrpc5z8094di7.net`, `kfsdljlows.com`, landings `unlockbrieff.com`, `coinexbig.com`, `kklinkedin.com`, `linkedin5.com`, `claim-eth.test6688.net`, `ov.mncs01.com`, `sfdflkjjsklfjskdf.icu`, `claim-eth.walletc.me` (now dead). Separate from O.E.KI at the C2/domain level (repo evidence + distinct IPs/NS); `f3dlvbk5edo5s57.icu` now joins it via COLEMAN/YOLANDA CF NS pair (inference B2/C3). `baoz3.top` and `mncs01.com` share the `a9/b9` share-dns pair, consistent with the J.I.N2 legacy link.
- **Adjacent/unattributed (not O.E.KI):** qd.*/scriptcachehub/cloudfff/typescripthub (CHAD/NADIA cluster); woyao1688/abcmakemoney8/auuabuub/9ncqa/supleaderkim/asdf3/trxusdtvip/seddatao/cbo38 (various channels); f3dlv now closer to J.I.N2. `ayxpg.com`, `trx1.lol`, `i9top.com` are new candidates with their own hosting; no DNS/WHOIS link to O.E.KI was found, so do not merge them into O.E.KI attribution without payload/HTTP evidence (lead/other agents).
- **Compromised/legit-turned-landing:** `99re.me` (created 2021, GoDaddy privacy, shared Sharktech host with PTR `slot5.whateverwhen.com`), `dkj84...` (old, shared gambling host), `sub-marin.com`/`tr.dinsenmetal.com` (teammate URLScan finds) are not actor-registered infrastructure by WHOIS; treat as likely compromised sites.
- **`95.40.1.80`:** appears in the baseline historical diagram under AWS ap-east-1 HK and now serves `beian.ajhsftee.top`; this is the strongest link between the historical diagram's AWS node and current tracked subdomains. It is a tracked-campaign-adjacent host (not a landing/C2); whether it remains a general backend or only an ICP front is an inference (C3).

## 5. ASN / prefix / hosting / reverse-IP

### 5.1 Dedicated and adjacent IPv4 infrastructure

Full per-IP raw data: `3/evidence/osint/ip-asn/raw/<ip>.{cymru.txt,ipinfo.json,internetdb.json,ripestat.json,ptr.dig.txt}`; parsed: `3/evidence/osint/ip-asn/ip-asn-observations-2026-12-25.json`. All A/PTR values below were confirmed by DNS (3 sources for A, 1.1.1.1 for PTR; C2 PTR also confirmed by Google+Cloudflare DoH).

| IP | ASN / BGP prefix | Geo (ipinfo/ip-api) | PTR | InternetDB (ports / hostnames) | Role / sharing assessment |
| --- | --- | --- | --- | --- | --- |
| `3.0.239.81` | AS16509 `3.0.0.0/15` AMAZON-02 | Singapore | `ec2-3-0-239-81.ap-southeast-1.compute.amazonaws.com` | 80,443; PTR + `asfdgf.kjd-ptd.com`; nginx; tags pqc/cloud; no vulns | O.E.KI C2; appears dedicated EC2, no unrelated co-tenants (B2) |
| `54.254.139.54` | AS16509 `54.254.128.0/17` AMAZON-02 | Singapore | `ec2-54-254-139-54.ap-southeast-1.compute.amazonaws.com` | **HTTP 404**; no hostnames; no ports | Historical C2 IP; no current passive data; co-tenancy unknown (B2) |
| `119.13.90.233` | AS136907 `119.13.88.0/22` HUAWEI CLOUDS | Hong Kong | `ecs-119-13-90-233.compute.hwclouds-dns.com` | 80,443,33060; PTR only | `admin-main`/`back-main.hsykfz.cn`; dedicated Huawei ECS (B2) |
| `94.74.105.12` | AS136907 `94.74.96.0/20` HUAWEI CLOUDS | Hong Kong | `ecs-94-74-105-12.compute.hwclouds-dns.com` | 80,82,83,443,3306,8090,9000,9001; PTR only | `admin-sh-a`/`back-sh-a`/`file-sh-a.hsykfz.cn`; dedicated ECS (B2) |
| `119.13.125.119` | AS136907 `119.13.112.0/20` HUAWEI CLOUDS | Hong Kong | `ecs-119-13-125-119.compute.hwclouds-dns.com` | 80,8888; PTR only | `admin-main`/`back-main.shebvb.cn`; dedicated ECS (B2) |
| `94.74.125.84` | AS136907 `94.74.120.0/21` HUAWEI CLOUDS | Hong Kong | `ecs-94-74-125-84.compute.hwclouds-dns.com` | 443,3306,8090,9000,9001; PTR only | `admin-sh-a`/`back-sh-a`/`file-sh-a.shebvb.cn`; dedicated ECS (B2) |
| `18.162.152.59` | AS16509 `18.162.0.0/16` AMAZON-02 | Hong Kong | `ec2-18-162-152-59.ap-east-1.compute.amazonaws.com` | 80; PTR only | `sgx.hsykfz.cn`; **shared EC2** (prior reverse-IP evidence listed many unrelated names; current InternetDB only PTR) |
| **`95.40.1.80`** | AS16509 `95.40.0.0/15` AMAZON-02 | Hong Kong | `ec2-95-40-1-80.ap-east-1.compute.amazonaws.com` | 80; PTR only; nginx | **`beian.ajhsftee.top` only; appears dedicated/single-tenant EC2; no co-hosted names; not shared hosting in passive data** |
| `207.2.122.86` | AS216382 `207.2.122.0/24` LAYER MARKETING SERVICES | Singapore | `207-2-122-86.hostedby.layer.ae` | 22,80,443,8443; `admin.ayxpg.com` + PTR; nginx 1.24.0/OpenSSH 9.6p1/Ubuntu; 2 CVEs listed | `ayxpg.com` + `admin.ayxpg.com`; appears dedicated VPS; new adjacent candidate (B2/C3) |
| `38.55.252.131` | AS154376 `38.55.252.0/23` CLOUDVALLEY | Sepang, MY | none | 22,80,443; `trx1.lol`, `trx3.lol`, `meetyou.lol`; nginx 1.24.0/OpenSSH 9.6p1/Ubuntu | trx cluster; appears dedicated VPS; new adjacent candidate (B2/C3) |
| `64.90.30.192` | AS979 `64.90.30.0/24` NETLAB-SDN (NetLab Global) | Hong Kong | none | 22,80,443,888,8889; `unlockbrieff.com`, `www.unlockbrieff.com`; Debian/nginx/OpenSSH 9.2p1 | J.I.N2 landing origin; dedicated/low co-tenancy; direct origin A on 25 Dec (no CDN front observed) |
| `8.216.40.189` | AS45102 `8.216.0.0/18` ALIBABA-CN-NET | Tokyo, JP (ipinfo) | none | 22,80,443; 8 hostnames: `trxusdtvip.com/.vip`, `fdgdfgdgh.info`, `hvnxxldmzj70xcu.icu`, `yjulcvyk6z60wsh.icu`, `jcimdkrj7hp1qv4.icu`, `2zem3e5c3n8gr8h.icu`, `555590kn90b4f44.icu`; nginx 1.18.0/Ubuntu/OpenSSH 8.9p1; 4 CVEs | Dedicated to trx cluster; no unrelated co-tenants observed |
| `156.254.20.148` | AS153706 `156.254.20.0/24` STACKNETWORK | Hong Kong | none | 80,443,3622; `seddatao.shop`, `seddatat.shop`, `managerdata.shop`, `1fz5rysiddcwml8.icu` (+www); Ubuntu | Dedicated to seddata*/managerdata adjacent cluster; no unrelated co-tenants |
| `103.112.97.105` | AS400619 `103.112.97.0/24` AROSS-AS | Hong Kong | none | 80,443; `adm.typescripthub.com` | Adjacent cluster origin (AROSSCloud HK): `qd.cloudfff.com` + `aj.cloudfff.com`; likely dedicated VPS |
| `186.241.66.37` | AS400619 `186.241.66.0/24` AROSS-AS | Los Angeles | none | 80,443; `adm.scriptcachehub.com` | Adjacent cluster origin (AROSSCloud LA); `qd/adm/aj/nav.scriptcachehub.com` now CF-proxied; likely origin VPS |
| `38.76.181.136` | AS401701 `38.76.180.0/22` COGNETCLOUD-2 | Kwai Chung, HK | none | 22,443,8443; `admin.auuabuub.top`; nginx 1.18.0/Ubuntu/OpenSSH 8.9p1 | L.A.OJ cluster (`auuabuub.top`, `9ncqaz4ofzqaup7.icu`, `admin.auuabuub.top`); appears dedicated |
| `182.16.54.20` | AS45753 `182.16.54.0/24` NETSEC-HK | Hong Kong | none | 80,443; `supleaderkim.click` | Appears dedicated/low co-tenancy VPS |
| `104.238.141.119` | AS20473 `104.238.140.0/22` AS-VULTR | Los Angeles | `104.238.141.119.vultrusercontent.com` | 22,80,443; `asdf3.xyz`, `www.asdf3.xyz`, PTR | Appears dedicated/low co-tenancy VPS |
| `64.32.9.195` | AS46844 `64.32.9.0/24` SHARKTECH | Los Angeles | `customer.sharktech.net` | 21,80,161,443; PTR only | `99vv89.com`; generic customer PTR, shared-hosting provider; cannot confirm dedicated |
| `170.178.180.235` | AS46844 `170.178.180.0/24` SHARKTECH | Los Angeles | `slot5.whateverwhen.com` | 21,22,80,161,443,6556; `slot5.whateverwhen.com` | `99re.me`; **shared hosting** (unrelated PTR name) |
| `156.225.81.133` | AS140869 `156.225.81.0/24` TGL-AS-AP (Turing Group) | Los Angeles | none | 80,443,5432,5995,7302; ~40 unrelated gambling/Chinese names (e.g. `66219zy.vip`, `tk88567kj.com`) | `dkj84dkfgljf74.vip`; clearly shared hosting |
| `20.13.41.108` | AS8075 `20.0.0.0/11` MICROSOFT-CORP | Amsterdam | none | 80,443; many `aeg-apim-prd-001.*.azure-api.net` endpoints | Azure API Management (shared Microsoft service); `CNAME` chains to `*.trafficmanager.net` / `aeg-prd-api-01.westeurope.cloudapp.azure.com` |
| `156.238.125.143` | AS54801 `156.238.125.0/24` ZILLION-NETWORK | Hong Kong | none | 21,80,443; `00149989.com`, `www.00149989.com` | `ov.mncs01.com` (J.I.N2 landing); **shared/co-tenanted** with unrelated `00149989.com` |
| `130.94.6.173` | AS154177 `130.94.6.0/23` LIGHT4-AS-AP (LIGHT NODE) | Ho Chi Minh City, VN | none | 443; no InternetDB hostnames | `claim-eth.test6688.net` + `test6688.net`; low co-tenancy observed, cannot confirm dedicated |
| `157.245.251.231` | AS14061 `157.245.240.0/20` DIGITALOCEAN | North Bergen, US | none | 22,80,443; `sfdflkjjsklfjskdf.icu`, `www.sfdflkjjsklfjskdf.icu` | J.I.N2 landing; appears dedicated/low co-tenancy VPS |

### 5.2 Shared CDN / parking / provider addresses (not actor-dedicated)

- **AS24429 (Taobao/Alibaba Cloud ESA)** — `43.109.129.183/.187/.190/.192/.195/.200/.204/.207/.210/.212/.219/.227/.228`, `163.181.78.144/.164/.166/.172/.173/.184/.186/.189/.193/.195/.196/.199/.207/.208/.211/.212/.215/.222/.223`, plus 2026-12-24-era `47.246.38.x` (profiled in initial set). All carry InternetDB hostname `certfallback-esa.com` and proxy ports 80/443/2052/2053/2082/2083/2086/2087/2095/2096/8080/8443/8880. **Shared; do not block by IP.**
- **AS13335 Cloudflare** — all tracked CF landings, J.I.N2 CF hosts, and adjacent CF hosts (`104.21.x`, `104.26.x`, `172.67.x`; 33 IPv6 in `2606:4700::/32`). InternetDB hostnames are unrelated CF customers; shared. **Do not block by IP.**
- **Alibaba Cloud AS45102 parking/expired targets** — `47.76.127.217` (404), `47.91.170.222` (`inbounds.trafficmanager.net`), `8.218.208.240` (`paysdk.baidu.com`). Shared; not campaign origins.
- **AS8075 Microsoft Azure API Management** — `20.13.41.108`; `aeg-apim-prd-001.azure-api.net` and `aeg-apim-prd-001-westeurope-01.regional.azure-api.net` are two APIM endpoints on a shared Microsoft service; the latter CNAMEs to `aeg-prd-api-01.westeurope.cloudapp.azure.com`. Neither is attributable to O.E.KI by DNS/WHOIS.
- **Cloudflare IPv6:** 33 unique AAAA addresses, all in `2606:4700::/32`; shared anycast, listed in `ip-asn-observations-2026-12-25.json.ipv6_observed`.

### 5.3 `95.40.1.80` deep dive (per lead request)

- **DNS (3/3 resolvers, A1):** `beian.ajhsftee.top` A = `95.40.1.80`; no AAAA, no CNAME; no other hostname in our 160-host corpus resolves to this IP.
- **ASN/prefix (A1):** Team Cymru: AS16509 AMAZON-02, BGP prefix `95.40.0.0/15`, registry ARIN, allocated 2024-03-12. IPinfo: `ec2-95-40-1-80.ap-east-1.compute.amazonaws.com`, Hong Kong, AS16509 Amazon.com. RIPEstat aligned to `95.40.0.0/15` (less-specific; not announced as more-specific).
- **rDNS (A1):** PTR `ec2-95-40-1-80.ap-east-1.compute.amazonaws.com` (1.1.1.1 NOERROR; consistent with IPinfo hostname).
- **InternetDB (A2):** HTTP 200; hostnames ONLY `[ec2-95-40-1-80.ap-east-1.compute.amazonaws.com]`; ports `[80]`; CPE `f5:nginx`; tags `[cloud]`; vulns `[]`.
- **Shared hosting?** No evidence of shared hosting: single PTR, no unrelated hostnames in InternetDB, only `beian.ajhsftee.top` observed on it, only port 80/nginx in passive data. **Conclusion: appears dedicated/single-tenant EC2 (low co-tenancy), grade B2.** Caveat: AWS EC2 is inherently multi-tenant at the hypervisor/network level, and Shodan InternetDB is not exhaustive; a shared vhost not indexed in passive data cannot be fully excluded.
- **Historical context (A2):** the removed baseline diagram (`0/diagram-1793354433932.svg`, present in git history before `31f55b9`; text extracted to `3/evidence/osint/ip-asn/historical-baseline-diagram-text-2026-12-25.txt`) lists `95.40.1.80` in its AWS node: `18.162.152.59 / 54.179.171.50 / 13.215.140.19 / 54.46.62.167 / 95.40.1.80（ap-east-1香港）`. That independently corroborates the AWS ap-east-1 Hong Kong attribution and indicates the address was already associated with this infrastructure cluster in the earlier baseline material. The diagram also lists a Huawei node (`121.91.170.186`, `139.159.134.202`, `159.138.x`, `119.x`, `101.44.x`, `94.74.x`) and an Alibaba International/Singapore node (`8.217.17.144`, `8.217.158.14`, `8.138.246.204`), plus old shell domains (`ymxim-shd.com`, `yjx-shh.com`, `cdnyjx-shh.com`, etc.).
- **Role inference (C3):** `beian.ajhsftee.top` is likely the origin/registration front for `ajhsftee.top` on an EC2 instance that the operator already used historically; whether it also serves admin/backend functions is unproven from DNS/WHOIS/IP data alone. Keep it as tracked-campaign-adjacent, not as a landing or C2.

### 5.4 New hostnames observed via reverse-IP / InternetDB / URLScan

| New name | Source | Resolution / relation |
| --- | --- | --- |
| `admin.auuabuub.top` | InternetDB on `38.76.181.136` | resolves to same IP as `auuabuub.top`/`9ncqaz4ofzqaup7.icu` (supplement DNS) |
| `admin.ayxpg.com` | URLScan (`3/evidence/urlscan/domain-admin.ayxpg.com.json`) + InternetDB on `207.2.122.86` | resolves to `207.2.122.86`; `ayxpg.com` also resolves there (supplement DNS) |
| `trx3.lol`, `meetyou.lol` | InternetDB on `38.55.252.131` | resolve to same IP as `trx1.lol`; `ns1/ns2.dyna-ns.net` (supplement DNS) |
| `seddatat.shop`, `managerdata.shop`, `1fz5rysiddcwml8.icu` | InternetDB on `156.254.20.148` | resolve to same IP as `seddatao.shop`; NS `launch1/launch2.spaceship.net` |
| `trxusdtvip.vip`, `fdgdfgdgh.info`, `hvnxxldmzj70xcu.icu`, `yjulcvyk6z60wsh.icu`, `jcimdkrj7hp1qv4.icu`, `2zem3e5c3n8gr8h.icu`, `555590kn90b4f44.icu` | InternetDB on `8.216.40.189` (+ `trxusdtvip.vip` from WHOIS/DNS) | all resolve to `8.216.40.189`; NS live `a/b.share-dns` |
| `adm.typescripthub.com` | InternetDB on `103.112.97.105` | DNS NXDOMAIN now; `qd.cloudfff.com`/`aj.cloudfff.com` resolve to same IP |
| `adm.scriptcachehub.com` | InternetDB on `186.241.66.37` (also `2/adjacent-deployments`) | DNS now CF proxy via `scriptcachehub.com` zone |
| `i9top.com` subdomains `www/vmt/qfz/hgp/brk/ndswj` | URLScan (`domain-i9top.com.json`) | all resolve via Cloudflare to `104.21.77.251`/`172.67.214.16` (+2 AAAA) |
| `trx1.lol`, `www.trx1.lol` | URLScan (`domain-trx1.lol.json`) | resolve to `38.55.252.131` |
| `1fz5rysiddcwml8.icu`, `trxusdtvip.vip` etc. | InternetDB + DNS | as above; `ymxim-shd.com` (baseline domain) resolves NS only, no A |
| `00149989.com` | InternetDB co-tenant on `156.238.125.143` (`ov.mncs01.com`) | unrelated-looking co-hosted name; do not attribute without more evidence |
| `paysdk.baidu.com`, `inbounds.trafficmanager.net`, `slot5.whateverwhen.com`, `certfallback-esa.com` | InternetDB / PTR | shared provider/co-tenant names; explicitly **not** campaign infrastructure |

### 5.5 CT and passive-DNS gaps

- **No fresh CT:** `crt.sh` returned HTTP 502/429 and Cert Spotter returned HTTP 429 rate-limit throughout 2026-12-25. The existing `2/ct/` (Cert Spotter, 2026-12-24) remains the CT evidence base; no new certificate names were added from CT on 25 Dec.
- **URLScan:** teammate's public URLScan collection (`3/evidence/urlscan/`) supplied the new candidates `ayxpg.com`/`admin.ayxpg.com`, `trx1.lol`, `i9top.com`; my DNS/WHOIS/ASN steps independently resolved and profiled them. I did not have URLScan result-detail access (requires auth); bodies were not reviewed here.
- **Passive DNS:** no paid passive-DNS service. InternetDB `hostnames` and direct DNS are the only reverse-IP sources; InternetDB coverage is partial (54.254.139.54 = 404; many hosts return only PTR).

## 6. Email infrastructure

**Method:** MX and TXT from the 3-resolver base DNS run (all 58 roots); `_dmarc.<root>` TXT on all 58 roots (3 resolvers); `_domainkey`, `_mta-sts` TXT, `mta-sts` A, `mail` A and 8 DKIM selectors (`default`, `google`, `mail`, `selector1`, `selector2`, `k1`, `s1`, `dkim`) on 17 roots (the only root with TXT, plus campaign core and new candidates). Full data: `3/evidence/dns/email-auth-2026-12-25.json`; raw: `3/evidence/dns/raw-email/`.

| Check | Result across 58 roots | Grade |
| --- | --- | --- |
| MX records | **0/58 roots have any MX** (all empty or NXDOMAIN) | A1 |
| SPF (`v=spf1` in TXT) | **0/58** | A1 |
| DMARC (`_dmarc` TXT) | **1/58:** `99vv89.com` = `v=DMARC1; p=quarantine; adkim=r; aspf=r; rua=mailto:dmarc_rua@onsecureserver.net` (GoDaddy default) | A1 |
| DKIM selectors | **0 hits** across 8 selectors on 17 roots; `_domainkey` 0 hits | A1 (for tested selectors) |
| MTA-STS | **0/17** TXT; no `mta-sts` A in applicable roots | A1 |
| Other TXT | `coinexbig.com`: `google-site-verification=RdyOPn3_FIT2kVfA20AzIfZ8OD_hv7VLxAMadUmE-PI` only | A1 |
| `mail.<root>` A | `i9top.com` resolves via wildcard `*.i9top.com` to Cloudflare proxy IPs; `sddfgth.top` follows parking CNAME `expired.hichina.com`; none for the other 15 selector roots (mail A was probed only on the 17 selector roots) | A1 |
| `_dmarc.sddfgth.top` | CNAME `expired.hichina.com` (parking artifact, no DMARC) | A1 |

**Conclusion (Fact, A1):** the campaign's tracked and candidate infrastructure does **not** use email. There is no MX, SPF, DKIM or MTA-STS on any of the 58 roots. The single DMARC record on `99vv89.com` is the registrar's default and is not evidence of mail sending; `coinexbig.com`'s TXT is a Search Console verification token. Registrar abuse contacts in WHOIS should not be confused with operator email infrastructure; the only potentially actor-related contact pivot remains the shared CN registrant email `477454251@qq.com` (agency/registrant contact, not a live mail domain for the campaign).

## 7. OPSEC observations: blocking, rate limits, resolver variance, changes

1. **Direct public-DNS egress is restricted from this host (environment limitation, not target blocking).** `8.8.8.8`, `8.8.4.4`, `1.0.0.1`, `9.9.9.9`, `149.112.112.112`, `208.67.222.222`, `185.228.168.9` all failed with `network unreachable`; TCP/53 to 8.8.8.8 was refused. `1.1.1.1` UDP/53 and Google/Cloudflare DoH over HTTPS worked. Quad9 DoH required wire-format/base64 and was not usable in JSON mode; OpenDNS DoH returned HTTP 400 to JSON queries. I therefore used 1.1.1.1 + Google DoH + Cloudflare DoH (three paths; Google and Cloudflare are distinct resolver services).
2. **WHOIS registrar recursion timeouts.** System `whois` hung >25 s when recursing to NameSilo/registrar servers for `jx9adrpc5z8094di7.net`, `kfsdljlows.com`, `unlockbrieff.com`, `hsylc888.com`, `kjd-ptd.com`; the first pass was stopped at 26/50 and a `--no-recursion` supplemental pass (29 domains, all fast) captured registry records. This is public WHOIS server behavior, not target blocking. `whois.nic.shop` hung; `.shop` registry data for `seddatao.shop`/`managerdata.shop` could not be obtained (RDAP 403/429 from GMoregistry; `seddatat.shop` succeeded on retry).
3. **Public OSINT API rate limits.** `crt.sh` alternated HTTP 502/429 (and once returned `200 []` for `woyao1688.top`); Cert Spotter returned `429 rate_limited` (domain search quota exhausted). `api.bgpview.io` was NXDOMAIN. `urlscan.io` search API returns 429 quickly when queried fast; the teammate paced around it with 20 s sleeps. None of these are adversary actions.
4. **No target-side blocking or DNS cloaking observed.** All 160 hostnames and 2 PTR targets were answered consistently by 3 independent resolver paths; no SERVFAIL/REFUSED/timeouts from the servers. There is no evidence in DNS of geo-cloaking (resolver-dependent answers are explained by CDN anycast: Alibaba ESA `43.109.129.x` vs `163.181.78.x`, Cloudflare anycast). No query rate reaction was observed; queries were paced ~1/s/source with jitter.
5. **Infrastructure changes occurred around/within the collection window (not attributed to our queries; times precede our first query):** `sddfgth.top` registry update `2026-12-25T02:00:11Z`; `0nfbrjhtnxogiho.icu` suspension `2026-12-24T12:01:07Z`; `walletc.me` hold `2026-12-15T01:22:01Z`; `ayxpg.com` update `2026-12-25T08:42:00Z`; `i9top.com` update `2026-12-24T03:41:48Z`; `qd.scriptcachehub.com` now CF-proxied vs direct origin at 24 Dec. Our first DNS query was 15:46:27Z and first WHOIS 15:46:11Z, hours after these updates. Treat as operator/registrar dynamics, not counter-detection.
6. **Shared-edge variability is expected and can look like 'changes'.** Alibaba ESA and Cloudflare return different anycast addresses by resolver and time; 47.246.38.x from 24 Dec was not returned on 25 Dec for tracked roots. Do not infer migration from CDN edge IP changes. Do not add CDN edges or shared Huawei/Azure/Sharktech `/24`s to IP blocklists.
7. **No interactive probing of targets was performed in this task.** Only DNS, WHOIS/RDAP and public OSINT APIs. The HTTP/TLS/port findings referenced in this report (e.g. C2 admin panel, rce_loader paths) come from the lead's and teammates' evidence and are cited as such; I did not reproduce them.

## 8. Confidence and Admiralty grading summary

| Finding | Admiralty | Confidence | Basis |
| --- | --- | --- | --- |
| C2 domains + `asfdgf.kjd-ptd.com` → `3.0.239.81`; PTR agrees 3 sources | **A1** | High | 3-resolver DNS + PTR; matches 24 Dec |
| `3.0.239.81` is dedicated/low co-tenancy AWS ap-southeast-1; no unrelated co-tenants | **B2** | Medium-high | ASN/PTR/InternetDB (only PTR + asfdgf; 80/443) |
| `54.254.139.54` still AWS PTR but no InternetDB data/service; historical | **A1** PTR/ASN; **B2** no current service | Medium | PTR 3 sources + InternetDB 404 |
| `sddfgth.top` auto-renewed/parked (expiry 2027-12-24, `expired.hichina.com` CNAME, parking IPs), not serving campaign | **A1** | High | WHOIS+RDAP+3-resolver DNS+InternetDB |
| `0nfbrjhtnxogiho.icu` suspended 24 Dec 12:01Z; `walletc.me` clientHold 15 Dec; both NXDOMAIN | **A1** | High | WHOIS/RDAP + 3-resolver NXDOMAIN |
| All `beian.*` live; `beian.ajhsftee.top` uniquely `95.40.1.80` | **A1** | High | 3-resolver A + RDAP/WHOIS + prior CT cert |
| `95.40.1.80` is AWS ap-east-1 HK EC2; appears dedicated/single-tenant; not shared hosting in passive data | **A2** (PTR/InternetDB) / **B2** (co-tenancy) | Medium-high | Cymru, ipinfo, PTR, InternetDB, historical diagram |
| `95.40.1.80` historical presence in baseline AWS node; links to `beian.ajhsftee` | **B2** | Medium | Extracted old diagram text + current DNS |
| `f3dlvbk5edo5s57.icu` shares CF NS pair with J.I.N2 chain/C2; likely same CF account | **B2/C3** | Medium | Exact CF NS pair; creation predates J.I.N2 chain; CF pairs per account |
| `scriptcachehub`/`cloudfff`/`typescripthub` share CF account (CHAD/NADIA) | **B2** | Medium-high | Exact CF NS pair |
| `99vv82`+`99jj16` same CF account; `qyl0016`+`zgg77` same CF account | **B2** | Medium-high | Exact CF NS pairs |
| `woyao1688.top` uses atrustdns like tracked shells | **C3** | Low-medium | Same DNS provider, different NS pair |
| share-dns aN/bN pair overlaps (kjd-ptd/trxusdtvip.vip etc.) | **C3** | Low-medium | Same registry pairs; provider recycling possible |
| `ayxpg.com`+`admin.ayxpg.com` on `207.2.122.86`, updated today, URLScan `rce_loader.js` 22–23 Dec; adjacent candidate | **A1** DNS/WHOIS; **B2/C3** role | Medium | 3-resolver DNS + RDAP + IP intel + cross-team URLScan |
| `trx1.lol`/`trx3.lol`/`meetyou.lol` on `38.55.252.131`; trx1 created 21 Dec; URLScan loader+worker today | **A1** DNS/WHOIS; **B2/C3** role | Medium | 3-resolver DNS + WHOIS + InternetDB + cross-team URLScan |
| `i9top.com` + 5 subs via CF; updated 24 Dec; URLScan `/prlmezza/` today | **A1** DNS/WHOIS; **C3** role | Low-medium | DNS + WHOIS + cross-team URLScan metadata |
| Email not used: 0 MX/SPF/DKIM/MTA-STS across 58 roots; only GoDaddy default DMARC on 99vv89 | **A1** | High | 3-resolver DNS probes |
| New adjacent hostnames (`admin.auuabuub.top`, `trx3/meetyou.lol`, `seddatat/managerdata.shop`, trx cluster `.icu/.info`, etc.) | **A2/B2** | Medium-high | InternetDB + DNS confirmation |
| `qd.scriptcachehub.com` now CF-proxied vs direct `186.241.66.37` on 24 Dec | **A1** | High | 3-resolver DNS on 25 Dec vs repo DNS |

## 9. Evidence index

### 9.1 DNS (`3/evidence/dns/`)

- `targets-2026-12-25.json` (130 main/candidate hosts), `targets-supplement-2026-12-25.json` (25 new candidates), `targets-extra-2026-12-25.json` (5 extra roots), `email-roots-2026-12-25.json` (58 roots), `email-selector-roots-2026-12-25.json` (17 roots).
- `raw/1.1.1.1_2026-12-25.txt` (wire-text dig answers), `raw/doh_google_raw_2026-12-25.jsonl`, `raw/doh_cloudflare_raw_2026-12-25.jsonl`, and per-source parsed JSONL (`raw/*_parsed_2026-12-25.jsonl`).
- `raw-supplement/` (same structure for 25 new candidates), `raw-extra/` (same for 5 extra roots), `raw-email/` (DMARC + selector probes: wire text `1.1.1.1_email_*`, raw JSONL, parsed JSONL).
- `dns-raw-observations-2026-12-25.json` (combined main raw parse), `resolved-ips-2026-12-25.json` (90 IPv4 + 33 IPv6), `email-auth-2026-12-25.json`, `collection.log`, `collection-supplement.log`, `collection-extra.log`, `collection-email.log`.
- Scripts: `collect_dns_2026-12-25.py`, `collect_dns_supplement_2026-12-25.py`, `collect_dns_extra_2026-12-25.py`, `collect_email_auth_2026-12-25.py`, `extract_ips_from_dns.py`, `build_email_auth_summary.py`.

### 9.2 WHOIS/RDAP (`3/evidence/whois/`)

- `whois-targets-2026-12-25.json`, `iana-rdap-bootstrap-2026-12-25.json`.
- `raw/<domain>.whois.txt` (recursive attempt), `raw/<domain>.whois-norec.txt` (registry-only), `raw/<domain>.rdap.json` (RDAP response).
- `whois-rdap-parsed-2026-12-25.json`, `whois-rdap-observations-2026-12-25.json` (clusters, statuses, deltas).
- Scripts: `collect_whois_rdap_2026-12-25.py`, `collect_whois_norec_2026-12-25.py`, `collect_whois_newcandidates_2026-12-25.py`, `parse_whois_rdap_2026-12-25.py`, `build_whois_observations.py`.

### 9.3 IP/ASN (`3/evidence/osint/ip-asn/`)

- `initial-known-ips-2026-12-25.json` (56), `new-ips-batch1/2/2b/3/4/5-2026-12-25.json`.
- `raw/<ip>.cymru.txt`, `.ipinfo.json`, `.internetdb.json`, `.ripestat.json`, `.ptr.dig.txt`; `raw/ip-api-batch-run*.json`.
- `ip-asn-observations-2026-12-25.json` (105 IPv4 + IPv6 summary), `ip-asn-parsed-run1-2026-12-25.json`, `historical-baseline-diagram-text-2026-12-25.txt`.
- Scripts: `collect_ip_asn_2026-12-25.py`, `parse_ip_asn_2026-12-25.py`, `build_ip_asn_observations.py`.

### 9.4 Derived (`3/evidence/derived/`)

- `dns-whois.md` (this report), `dns-observations-2026-12-25.json` (160 hosts with per-type records, per-source answers/rcodes/timestamps, reverse DNS, email-auth summary).
- `build_dns_observations.py` (reproducible builder; see the DNS/WHOIS/IP scripts listed above).
- Cross-references (not produced by this task): `2/dns-2026-12-24.txt`, `2/whois-2026-12-24.txt`, `2/ANALYSIS.md`, `2/ct/`, `3/evidence/urlscan/` (teammate), `3/evidence/derived/lead-notes.md`, `0/diagram-*.svg` in git history.

### 9.5 Reproduction (defensive/research only)

- Raw DNS query example: `dig @1.1.1.1 37ole7no82xtgse.icu A +noall +answer +comments`; DoH: `curl -sS -H 'accept: application/dns-json' 'https://dns.google/resolve?name=37ole7no82xtgse.icu&type=A'`.
- PTR: `dig @1.1.1.1 -x 3.0.239.81 +noall +answer +comments`; WHOIS: `whois --no-recursion sddfgth.top`; RDAP: `curl -sS 'https://rdap.zdnsgtld.com/top/domain/sddfgth.top'`.
- IP: `whois -h whois.cymru.com ' -v 95.40.1.80'`; `curl -sS https://internetdb.shodan.io/95.40.1.80`; `curl -sS https://ipinfo.io/95.40.1.80/json`.
- Rebuild: `python3 3/evidence/dns/extract_ips_from_dns.py`; `python3 3/evidence/dns/build_email_auth_summary.py`; `python3 3/evidence/whois/parse_whois_rdap_2026-12-25.py && python3 3/evidence/whois/build_whois_observations.py`; `python3 3/evidence/derived/build_dns_observations.py`; `python3 3/evidence/osint/ip-asn/build_ip_asn_observations.py`.

## 10. Open items and recommendations for lead

1. **`sddfgth.top`:** don't list as 'expired/lapsed' without qualification — it is in registrar auto-renew/expired-parking (renewed to 2027-12-24, NS `expirens3/4.hichina.com`, CNAME `expired.hichina.com`). Recommend watch for redemption/NS change; do not treat parking IPs as actor IOCs. Include `xzt`/`beian`/`www.sddfgth.top` only as parked.
2. **`beian.ajhsftee.top` / `95.40.1.80`:** add to tracked-campaign-adjacent watchlist; host-based blocking preferred (AWS IP can be reassigned). Check HTTP content/hosting on `95.40.1.80` (lead/HTTP teammate) to confirm whether it is only an ICP front or a backend; no port scan by me.
3. **New candidates:** `ayxpg.com`/`admin.ayxpg.com` (207.2.122.86), `trx1.lol`/`trx3.lol`/`meetyou.lol` (38.55.252.131), `i9top.com` + `www/vmt/qfz/hgp/brk/ndswj` subdomains (CF) deserve payload/HTTP correlation before attribution. `i9top.com` could be a compromised site or a new kit front; `admin.ayxpg.com` serving `rce_loader.js` and `trx1.lol` serving `rce_loader.js`+`rce_worker_18.6.js` are the strongest new leads from URLScan teammate.
4. **Cloudflare account links are actionable for cluster tracking:** `f3dlvbk5edo5s57.icu` ↔ J.I.N2 (COLEMAN/YOLANDA); scriptcachehub/cloudfff/typescripthub (CHAD/NADIA); 99vv82/99jj16 (BRIAN/URSULA); qyl0016/zgg77 (KELLEN/PRISCILLA). Suggest STIX grouping/SROs for shared-account relations with confidence 'medium'.
5. **`woyao1688.top`** is now on atrustdns (`huron/tyree`); it remains formally adjacent/unattributed, but the DNS-provider overlap with the tracked shell set is worth noting. Also `gklate.cn` resolves NS `julydns.com` (same ecosystem as `woyao1688.top`'s registrar July Name), a weak ICP-context link only.
6. **J.I.N2 shift:** `unlockbrieff.com` direct origin `64.90.30.192`; `claim-eth.walletc.me` dead (clientHold); `coinexbig.com` is CF with Google verification; `ov.mncs01.com` on shared Zillion Network host with `00149989.com`. Update J.I.N2 landing IP map.
7. **Re-check CT when available** (crt.sh/Cert Spotter); new certs on `ayxpg.com`, `trx1.lol`, `i9top.com`, the `beian` names and any new shell subdomains would be leading indicators. `beian.ajhsftee.top` cert was issued 2026-12-06.
8. **Missing WHOIS:** retry `seddatao.shop` and `managerdata.shop` via GMoregistry RDAP after cooldown (I got 200 for `seddatat.shop`; the others 403/429). Both resolve to `156.254.20.148` with Spaceship NS; `seddatat.shop` registered 2026-10-28, Spaceship.
9. **Blocklist guidance:** prefer domains/hostnames and URL paths; do not block Alibaba ESA `43.109.129.x`/`163.181.78.x`, Cloudflare `104.21/104.26/172.67/2606:4700::/32`, Alibaba parking `47.76.127.217`/`47.91.170.222`/`8.218.208.240`, Azure APIM `20.13.41.108`, or shared Sharktech/TGL/StackNetwork/Zillion hosts wholesale. Dedicated IPs (`119.13.90.233`, `94.74.105.12`, `119.13.125.119`, `94.74.125.84`, `3.0.239.81`, `207.2.122.86`, `38.55.252.131`, `64.90.30.192`, `103.112.97.105`, `186.241.66.37`, `38.76.181.136`, `182.16.54.20`, `104.238.141.119`, `8.216.40.189`, `156.254.20.148`, `95.40.1.80`) can be watchlisted with host correlation; `18.162.152.59`, `64.32.9.195`, `170.178.180.235`, `156.225.81.133`, `156.238.125.143` are shared.
10. **Email:** no email infrastructure IOCs to add; only the shared registrant email `477454251@qq.com` as attribution/context pivot (not proof of operator identity).

