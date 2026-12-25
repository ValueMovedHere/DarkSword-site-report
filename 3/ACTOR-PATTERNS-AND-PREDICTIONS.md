# O.E.KI Actor — Operational Patterns and Predicted Movements (2026-12-25)

**Companion to:** [REPORT.md](REPORT.md) · **TLP:** AMBER · **Observation window:** repository 2026-10-29/30 + refresh 2026-12-24 05:45 UTC + active recon 2026-12-25 15:36–16:15 UTC.
**Method:** synthesis of repository intelligence and first-party active recon (DNS/WHOIS/CT/TLS/HTTP/JARM/JA3S/limited port-service probing/static payload analysis). `[F]` = observed fact; `[I]` = analytic inference. Predictions are labelled forecasts, not facts; each has observable triggers and falsifiers. No victim data was collected. No named threat actor is attributed.

---

## 1. Actor profile in one page

The O.E.KI operator runs a financially motivated iOS compromise-and-collection operation delivered through adult-video/gambling lure pages and Telegram link/WebApp distribution, using a leaked/resold DarkSword iOS 18 exploit chain plus a Coruna-style iOS<18 package. It combines a purpose-built Telegram lure (`gepvh[.]com`), a set of adult/gambling injection pages, an Alibaba-ESA-fronted delivery pair (`tf[.]dzhkfz[.]cn` / `ttfs[.]wtyubz[.]top`), an AWS-Singapore C2 (`37ole7no82xtgse[.]icu`/`ryh0o60i5lem3xs[.]icu` → `3.0.239.81`) with an `/adm` operator console on the same IP, and a batch-registered Chinese shell-company/beian cluster (`dzhkfz`, `hsykfz`, `shebvb`, `zxcmnbd`, `wewrt`, `ajhsftee`, `sddfgth`) with Huawei Cloud backend panels (GVA, TSDD/IM console, MinIO, MySQL, Go API). The chain is resilient through redundancy, rolling host rotation, short-lived DV certificates and reused kit/template fingerprints; operator discipline includes decoy roots, Host/SNI vhost splitting, TOTP on the admin console and TLS validation disabled in the implant. **[A1/A2 facts; B2/C3 role/identity inference]**

---

## 2. Observed operational patterns

### 2.1 Infrastructure acquisition and shell-company cover

- **Batch shell companies with shared agency fingerprints** `[F, A1]`: `dzhkfz[.]cn` (随州市东健电子商务有限公司), `hsykfz[.]cn` (武汉市莱昌奕商贸有限公司), `shebvb[.]cn` (武汉市佳林弘商贸有限公司), `wzx`/`zxcmnbd[.]top` (武汉市宏泽凯商贸有限公司), `wewrt[.]top` (湖北省姜景莎科技有限公司), `ajhsftee[.]top` (武汉市松理鸥涯贸易有限公司), `wtyubz[.]top` (天津市余建科技有限公司) all show an identical ~8.5 KB ICP/beian company-intro template with the same address `湖北省武汉经开万达广场3期3栋12层12室（CT-1613号）`. Some pairs share same-second registration timestamps (`hsykfz`/`shebvb`; `sddfgth`/`wewrt`; C2 domains `37ole`/`ryh0`). Registrant email `477454251@qq[.]com` is shared by dzhkfz/hsykfz/shebvb (also on unrelated `zqykfz[.]cn` — likely agency contact).
- **Registrar/DNS provider preferences** `[F, A2]`: Alibaba Cloud/HiChina for `.cn`/`.top` shells; atrustdns NS pairs (`aoraki`/`caribbean`, or `brooks-range`/`nasser` for ajhsftee) for shells; share-dns (`a.share-dns.com`/`b.share-dns.net`; C2 A11/A12; kjd A6) for C2/management; Cloudflare for adult landings; GoDaddy for adult domains; SevenX LLC for `gepvh`; Gransy for `kjd-ptd`. `sddfgth` expiry auto-renewed to `expired.hichina.com` parking.
- **Hosting/ASN preferences** `[F, A1/A2]`: AWS `ap-southeast-1` for C2 (`3.0.239.81`; historical `54.254.139.54`); AWS `ap-east-1` for `beian.ajhsftee`/`95.40.1.80` and shared `sgx`/`18.162.152.59`; Huawei Cloud HK `AS136907` for paired backend clusters (`119.13.90.233`/`94.74.105.12` hsykfz; `119.13.125.119`/`94.74.125.84` shebvb); Alibaba Cloud ESA/CDN `AS24429` for delivery and beian roots; Sharktech shared hosting (`AS46844`) for adult origins (`64.32.9.195`, `170.178.180.235`).
- **Purpose-built vs borrowed infrastructure** `[F/I, B2]`: `gepvh[.]com` is purpose-registered (created 2026-09-07, single-video Telegram template, no legitimate content); `kjd-ptd.com`/`asfdgf` are purpose-built C2 management; backend panels are custom/deployed for the operation. Adult landing sites are older domains (2021–2026) in template families with shared adult-network fingerprints; they are used as traffic sources via injected hidden iframes (ownership unresolved).
- **Reuse over invention** `[F, A1]`: shell/backend clusters reuse the same atrustdns/registrant/beian/LE/naming/panel kit; delivery hosts reuse identical payload bytes; new delivery host `ttfs` reuses `tf`'s content; `95.40.1.80` reuses the beian template and old AWS HK carrier IP; `kjd-ptd` management certs reuse `back-sh-d`/`file-sh-d`/`merww-sh-d` naming from the backend role template.

### 2.2 Naming and identifier patterns

- **Channel codes** `[F, A1]`: `X.Y.ZZ` three-token client/affiliate codes (`O.E.KI` observed; adjacent deployments use `J.I.N2`, `Z.M.LI`, `B.A.IL`, `H.E.I8`, `L.A.OJ`, `8.X.6Q`, `U.G.PX`, `R.A.UA`, `Q.J.09`, `P.X.KZ`, `E.Z.AZ`, etc.). The path regex `/channel/<X.Y.ZZ>/weifile/weifile.html` is generic; the server does **not** validate the channel, so any code returns the weifile. `O.E.KI` is the only channel in the tracked chain; it should be treated as the campaign label, not a server-side tenant isolation key.
- **Host/role naming** `[F, A1]`: `admin-main`, `back-main`, `admin-sh-a`, `back-sh-a`, `file-sh-a`, `sgx`, `sqcdn`, `beian`, `xzt`, `ymx-*`; `kjd-ptd` historical `back-sh-d`/`file-sh-d`/`merww-sh-d`; C2 domains random 18-char labels on `.icu`; delivery hosts descriptive subdomains (`tf`, `ttfs`).
- **Payload/path naming** `[F, A1]`: `/channel/O.E.KI/weifile/weifile.html`, `/channel/O.E.KI/weifile/index.js`, `/next-chain/frame.html`, `/next-chain/rce_loader.js`, `/next-chain/rce_worker_18.{4,6,7}.js`, `/next-chain/rce_module.js`, `/next-chain/sbx0_main_18.4.js`, `/next-chain/sbx1_main.js`, `/next-chain/pe_worker.js`; iOS<18 modules named `sha256('cecd08aa6ff548c2'+key)[:40] + '.js'`; high-entropy `7a7d99099b035b2c6512b6ebeeea6df1ede70fbb.min.js`; telemetry `/hit?t=…&k=html` (older `/log.html`); `/war`, `/kbd`, `/p`, `/u`, `/a`, `/event`, `/nb`, `/api/tg/t`, `/api/wp/t`.
- **Template/analytics identifiers** `[F, A1]`: `gepvh` unique 51.la `KnfWIDz6LN1BXfvS` + Baidu `33efb4c14f5b9c52d0c897363a70189f` + added `335d2e54c2fbe9b26c1879b61153d5b3`; adult networks have their own favicons/cnzz (`1281020458`)/51.la IDs; those are network-level, not O.E.KI actor-level.

### 2.3 Certificates, DNS and TLS fingerprints

- **Certificate automation** `[F, A1]`: Let’s Encrypt DV (`YR1`/`YR2`/`YE1`/`YE2`, ECDSA P-256, ~90 days) for C2, delivery, shell, backend and beian hosts; GTS WE1/Sectigo for some adult landings; issuance in coordinated batches (e.g., 2026-10-06 11:19–11:24Z six beian certs; 2026-11-14/15; 2026-12-05/06; 2026-12-13; 2026-12-17). C2 domains share one cert SAN pair; renewed proactively 2026-12-22 before 2027-01-21 expiry. `gepvh` GTS renewal 2026-11-05 (current to 2027-02-03); 99vv89 LE renewal 2026-11-28.
- **DNS architecture** `[F, A1]`: shell roots behind Alibaba ESA (resolver-dependent `43.109.129.x`/`163.181.78.x` shared anycast); delivery behind ESA with `Server: ESA`, `via: ens-cache*`, shared origin; landing CDN split between Cloudflare (6 hosts) and direct nginx/Sharktech (99vv89, 99re); C2 direct AWS EC2; backend direct Huawei ECS; beian.ajhsftee direct AWS EC2. No MX/SPF/DKIM/MTA-STS on tracked roots — no email infrastructure.
- **TLS/JARM stack clustering** `[F, A1; B2 interpretation]`: C2 + all four dedicated backend IPs + `95.40.1.80`/`beian.ajhsftee.top` share JARM `3fd3fd0003fd3fd00042d42d0000002059a3b916699461c5923779b77cf06b` and JA3S `15af977ce25de452b96affa2addb1036` (20 hosts). Delivery hosts share ESA JARM `40d40d40d0000001dc42d43d00041d96b25fa87f7e8a2ebdf899bba8a536a3` (also `sqcdn`; generic ESA). Landings split: Cloudflare JARM `27d40d40…d525c` (6), non-CF Sharktech pair `1dd40d40…c08d` (99vv89/99re); `sgx` distinct; parking all-zero. JARM/JA3S is stack-family evidence, not actor-unique, but the C2/backend/beian match is a strong bridge.
- **Host/SNI behavior** `[F, A1]`: C2 IP serves `asfdgf` cert by default; unknown Host/SNI is dropped; known vhosts route by Host/SNI. This deliberately separates decoy C2 domains from the admin console.

### 2.4 Admin/backoffice and operator tooling

- **Operator console** `[F, A1; role B2]`: `asfdgf[.]kjd-ptd[.]com/adm` — custom PHP login (`PHPSESSID`), username/password + optional Google TOTP, “独立管理台 · /adm”; unauthenticated `adm.css` declares Coruna/DarkSword/iOS18/SDK themes and classes for shell selection, locked-wallet/seed tables + password-crack UI, wallet pairs, keychain, photos, promo-iframe snippet toggles, “bomb” form/table. No login attempted.
- **Backend stack** `[F, A1; role B2]`: paired hsykfz/shebvb clusters; GVA frontend on `admin-main` with `baseURL https://back-main.<domain>/api`; `back-main` root Baota default; custom TSDD “Enterprise Console / 即时通讯运营管理中枢” on `admin-sh-a` with `APP_URL https://back-sh-a.<domain>/v1/`; Go/Gin API on `back-sh-a` (permissive CORS incl. `token, appid, noncestr, sign, timestamp`, credentials true); MinIO on `file-sh-a` (S3 443 → console :9001 plain HTTP); MySQL 8.0.33/8.0.46; Go services on 8090/8888/9000/9001; SSH 9.6p1 Ubuntu. `sgx` and `sqcdn` are default/unused; `95.40.1.80` is a static beian-only host.
- **Exposure / OPSEC weaknesses** `[F, A1]`: static client-side access-password literal in TSDD JS (value redacted; not used); permissive CORS; MinIO console redirected to plain HTTP; GVA API base disclosed; login page captcha loaded from back-main API; no HSTS weakness? HSTS present; no rate limiting observed on login GET/HEAD. These are operator-side weaknesses defenders can report for takedown/owner notification, not exploit.
- **Why this matters** `[I, B2/C3]`: the backend stack appears designed for wallet/seed/keychain/photo collection management and IM-account operations (TSDD IM console modules users/groups/messages/risk control), consistent with the implant’s wallet/keychain/Telegram/WhatsApp targeting. The TSDD template may be repurposed/commercial; actual use is unverified without login.

### 2.5 Delivery and luring tradecraft

- **Lure ecosystem** `[F, A1]`: `gepvh` is a purpose-built adult single-video page with a Telegram WebApp root (`start_param` → `?id=`, “from group link”, OG/Twitter video cards); seven older adult/gambling sites (久久热, 青娱乐, YJizz) carry server-rendered hidden iframes. No email; Telegram/link distribution is the inferred channel (T1566.003 medium; T1566.002 low/unconfirmed).
- **Hidden iframe** `[F, A1]`: style B on `gepvh` (`position:fixed;top:0;left:-1000px`), style A on 7 sites (`position:absolute;width:1px;height:1px;opacity:0;pointer-events:none;top:-9999px`); server-rendered for all UAs incl. Googlebot/curl; no click or landing JS needed. This is drive-by compromise (T1189) / Drive-by Target (T1608.004) with minimal user execution (T1204.001).
- **Redundancy & rotation** `[F, A1]`: two delivery hosts from one origin; 7/8 landings moved to `ttfs` while `gepvh` kept `tf`; CLI-side channel selection; plain HTTP mirror; `/hit` bare GIF telemetry; no UA/Referer blocking observed; 917 B benign root and 138 B nginx 404 as cover.
- **Kit delivery** `[F, A1]`: weifile routes iOS 18.4.0–18.7.2 to DarkSword; iOS<18 to Coruna-style index+13 modules; iOS 19+/26+ no action; iOS 18.1.1 special case to 18.6 worker; `frame.html` gate with 5 tries/10-min PE lock/`?force=1`; hidden sbx stages; no external Coruna C2 recovered.
- **Telemetry** `[F, A1]`: `/hit?t=…&k=html&c=…` on weifile; worker `/log.html`; C2 `/event` heartbeat (~60 s), `/a` startup telemetry, `/u` inventory, `/result` command results; `?e=` directory request returns 403.

### 2.6 Payload, targeting and anti-analysis

- **Kit lineage** `[F/I, A1/B2]`: DarkSword iOS18 chain (public reporting: leaked/resold, multiple operators); Coruna-style iOS<18 package (public reporting attributes iOS 13–17 to Coruna; behavioral match only, no `__CORUNA_*` identifiers in O.E.KI branch). `frame.html` is byte-identical to J.I.N2 frame — kit-level, not unique attribution.
- **Capabilities** `[F, A1]`: 18 wallet targets; keychain/keybag copier; wallet password capture via embedded KBD module (`reportAppPwd` via loopback 17321/`/var/tmp/kbd_q`); Telegram/WhatsApp DBs, Notes DB, photos; app inventory; shell/eval; SpringBoard/configd injection; TLS validation disabled; HTTP/1.0; debug/lab leftovers (`__labDeviceUUID`, `__exfilHost`, ports 8881/8882, `iosc2`, `P7 Debug Logger`, `migbypass`, `SERVER_LOG=false`); C2 agent 1.0.56.
- **Update cadence** `[F, A1]`: chain staged Sep 25; workers Oct 10; loader Oct 14; weifile Nov 5; min.js Dec 17; pe_worker Dec 23 (only imToken path coverage changed). Low-frequency maintenance, high reuse; C2 unchanged.
- **Anti-analysis** `[F, A1]`: obfuscated/encrypted iOS<18 modules (base64/XOR/new Function/WASM), high-entropy blob, placeholder `{{LPE_64BITE}}`, no Frida/Cydia/jailbreak checks in retrieved files, Safari/`navigator.webdriver`/IndexedDB checks on iOS<18, TLS cert validation disabled, decoy root, Host/SNI split.

### 2.7 OPSEC, tempo and response behaviour

- **Passive/defensive posture** `[F, A1]`: decoy C2 root -> baidu.com; admin on separate hostname; Host/SNI filtering; TOTP on console; no email infrastructure; no obvious UA/Referer cloaking; no WAF/CAPTCHA on tested chain paths; no rate limiting observed.
- **Reaction to probing** `[F, A2]`: no blocking/403/429/redirect change/UA blocking during recon; one transient all-filtered nmap result on a high-rate multi-port burst, resolved on slower/single-port retests (rate/firewall reaction or scanner artefact; not persistent). No evidence of adversary awareness/response.
- **Tempo** `[F/I, A2]`: setup May–Sep 2026; C2/admin Oct 2026; backend expansion Nov 2026; delivery rotation + renewal wave + payload update Dec 2026. Cadence looks operational/quarterly for certs and opportunistic for delivery/backend expansion; maintenance bursts cluster around certificate renewal windows and shell-domain availability.
- **Ecosystem** `[F/I, A2/B2]`: O.E.KI is one deployment within a wider multi-operator DarkSword/Coruna reseller ecosystem (J.I.N2, Globalso/Z.M.LI, L.A.OJ, trxusdtvip, cbo38, ayxpg/GhostWave, i9top, trx1.lol). Sharing of kit/template/path conventions is common; do not conflate. The closest ecosystem overlap is `trxusdtvip` (Gname/share-dns/same kit; different C2/IP/channel/cert/payload).

---

## 3. Predicted movements (forecasts; not facts)

| # | Forecast | Confidence | Timeframe | Observable early triggers | Falsifier / what would change it |
| --- | --- | --- | --- | --- | --- |
| 1 | **Another delivery rotation / new delivery hostname** for channel O.E.KI (new subdomain or new shell `.top`/`.cn` host, same weifile/chain bytes and channel regex), likely after blocking/exposure of `tf`/`ttfs` or before major campaign pushes. | Medium-high (B2) | 2–8 weeks; could be days if blocked | New cert SAN `*.shell`/delivery subdomain; new weifile copy with same hash or minor `/hit` change; landings updated; `wtyubz`/`dzhkfz` new A/cert | If `tf`/`ttfs` remain sole targets for months without new certs/subdomains; if traffic shifts to another channel code |
| 2 | **C2 certificate renewal ~Feb–Mar 2027** (before 2027-03-22), with same SAN pair or added hostname; possible new `kjd-ptd`/C2 hostname. | High for renewal; medium for new SAN/host | By 2027-03-22; likely early Mar | CT for C2 domains / new names; TLS serial/fingerprint change; `asfdgf`/kjd new cert | If C2 domains expire/abandoned; if C2 moves to a different domain/cert or stops |
| 3 | **C2 IP migration** if `3.0.239.81` is blocked/taken down (new AWS EC2 or alternate provider; C2 domains repointed or new random `.icu`/`.top`). IP/IP-SAN stability is a hallmark, so migration would likely retain SAN style and admin co-location. | Medium (B2) | Triggered by takedown/block; 1–4 weeks after | DNS changes on C2 domains; new cert/PTR; new `asfdgf`-style admin on new IP; old IP 302/404 changes | If C2 remains on 3.0.239.81 and domain/cert renew normally |
| 4 | **New backend shell batch** (new shell domain(s) + beian company/ICP + paired `admin-main`/`admin-sh-a`/`back-sh-a`/`file-sh-a` hosts on Huawei Cloud/other) continuing the hsykfz/shebvb pattern; old hosts retired. | Medium-high (B2) | 1–3 months | New beian template/CT-1613 company; new atrustdns NS; new LE cert batch; new GVA/TSDD/MinIO assets; new JARM-match hosts | If hsykfz/shebvb persist unchanged for >6 months and no new beian companies |
| 5 | **More beian/support hosts like `beian.ajhsftee.top`/`95.40.1.80`** (dedicated AWS HK EC2 hosting beian template, possibly new company/ICP) and/or revival of parking domains. | Medium (B2) | 2–8 weeks | New `beian.*` A record to a single-tier IP; new `95.40.1.x`/AWS HK hosts; JARM `3fd3fd…` matches; new ICP/company; `sddfgth` re-registration | If no new beian hosts/companies appear; if ajhsftee/95.40.1.80 goes dark |
| 6 | **More adult/gambling injection sites** using the same hidden iframe/channel `O.E.KI`, likely from the same 久久热/青娱乐/YJizz or other adult networks (server-rendered or template-level injection), plus new `gepvh` video IDs/pages. | Medium-high (B2) | Ongoing; 1–6 weeks | New domains/URLs with `ttfs`/`tf` iframe; URLScan/CT/Telegram; new `gepvh` `/video` IDs or new Telegram WebApp domain | If landing set shrinks; if adult network rotates away from O.E.KI; if iframe removed from template |
| 7 | **Adoption of iOS 26/27 or GhostWave-style routes** in the O.E.KI chain (or a new channel/domain for iOS 26) following the resale ecosystem (trx1.lol/ayxpg/i9top). O.E.KI loader currently stops at 18.7.2; would require replacing rce_loader/workers/weifile. | Low-medium (B3/C3) | 1–4 months | New `rce_worker_26.*`/`sbx*`/min.js on O.E.KI hosts; weifile UA branch change; new chain path; new channel code; public exploit release | If O.E.KI remains iOS 18-only through Q1 2027; if iOS 26 routes appear only on separate candidates |
| 8 | **Telegram lure expansion / update**: new video IDs, new Telegram WebApp lure domain or updated OG/preview template; addition/removal of analytics IDs (as seen with `335d2e54…`). | Medium-high (B2) | Ongoing; 1–4 weeks | New `gepvh` pages/analytics; new domains with `telegram-web-app.js` + hidden iframe; Telegram channel growth | If `gepvh` is abandoned; if no new pages/telegram links observed |
| 9 | **Payload/agent iteration**: further pe_worker updates (new wallets/data targets, anti-analysis, endpoint changes), C2 agent version bump, or new hidden stages; low-frequency but persistent. | Medium (B2) | 2–8 weeks (next update) | `pe_worker.js` hash/Last-Modified change; agent version; new `/result`/`/kbd`/endpoint strings; new stage filenames | If payload bytes remain unchanged for >3 months; if operation goes dormant |
| 10 | **Admin console hardening or relocation**: TOTP stays; possible fix of static password literal/CORS/MinIO plain HTTP, or new console hostname; `/adm` path/CSS changes; possibly IP allow-listing. | Medium (B2) | 2–8 weeks | Changes in `adm.css`/login; new kjd-ptd hostname/cert; access controls/403s; removal of exposed literal/CORS | If console remains exposed unchanged; if admin moves behind VPN/Cloudflare |
| 11 | **Handling/abuse actions increase** (registrar suspensions, clientHold, cert revocations, domain drops; e.g., `hsylc888`, `0nfbrj`, `sddfgth` expiry) as reporting/takedown occurs; actor responds with new domains/certs rather than fixing. | Medium-high (B2) | 1–8 weeks | New `clientHold`/suspended NS; revoked certs; new domains/certs; 302/404 changes; CT/WHOIS updates | If no enforcement; if actor proactively retires/rotates without external action |
| 12 | **Possible convergence or shared-service overlap with `trxusdtvip`/other reseller tenants** (share-dns/Gname/kit), e.g., shared NS pair or cert patterns; not proof of same operator. | Low (C3) | 1–3 months | Shared NS pair/cert issuer/host; same new channel codes; overlapping compromised sites | If infrastructure remains disjoint; if share-dns pairs stay separate |
| 13 | **`wtyubz` remains primary delivery parent; `sddfgth` stays parked/drops** unless re-registered; `kjd-ptd` apex remains non-resolving (used only for subdomains); `hsykfz`/`shebvb` continue as long as backends not taken down. | Medium-high (B2) | 1–3 months | WHOIS/DNS/cert changes | Re-registration/revival of sddfgth; shift away from wtyubz; backend takedown |

**Forecast confidence rationale:** high for certificate-renewal mechanics and continued adult/Telegram lure because they are grounded in observed automation and behaviour; medium for delivery/backend rotation because the actor has done it repeatedly; low for iOS 26 adoption and cross-tenant convergence because evidence is indirect/adjacent. All forecasts are bounded to the next 1–3 months and must be revalidated against evidence.

---

## 4. What to watch (collection plan)

| Watch item | Source/method | Trigger to escalate |
| --- | --- | --- |
| C2 domains/cert (`37ole`, `ryh0`) | CT (Cert Spotter/crt.sh), DoH, TLS | New cert/SAN/serial before 2027-03-22; new A/AAAA; C2 IP change; new CNAME |
| `kjd-ptd.com` / `asfdgf` / `/adm` | CT, DNS, TLS, light HTTP HEAD/GET | New subdomains/certs; `/adm` changes; TOTP/login changes; new admin host on new IP |
| Delivery pair (`tf`, `ttfs`) + `dzhkfz`/`wtyubz` | CT, DNS, HTTP parity/hash; `/hit` bare | New wildcard/beian cert; new delivery subdomain; payload hash/Last-Modified change; new channel path; root/404 change |
| Shell/beian cluster | CT, WHOIS/RDAP, DoH, beian template hash | New company/ICP/address; new `beian.*` A; new atrustdns NS pair; new JARM-match host; `sddfgth`/parked revival |
| Backend panels/hosts | DNS, TLS/JARM, limited HTTP banners (no login/API) | New admin/sh-a/file hosts; new GVA/TSDD/MinIO builds; JARM change; TSDD CSRF/CORS/password fixes; new Huawei/AWS IPs |
| Adult/Telegram lures | URLScan, CT, Telegram/public OSINT, page hash/iframe check | New domains embedding `ttfs`/`tf` O.E.KI iframe; new `gepvh` pages/startapp; iframe style change |
| Payload | HTTP GET + hash; static diff | New `pe_worker`/loader/worker/sbx/min.js; new C2 endpoint/agent version; new wallet/anti-analysis strings |
| Candidate ecosystem | CT/URLScan/DNS | New channels/NS/cert overlaps with O.E.KI; `trxusdtvip`/`ayxpg`/`i9top` convergence; new GhostWave/iOS26 routes |

**Recommended cadence:** daily automated DNS/CT/TLS-change monitoring for the ~45 attributed domains and ~10 IPs; weekly HTTP payload parity/hash check; monthly OSINT/abuse review; immediate re-check on any new cert, NS change, or takedown/abuse event.

---

## 5. OPSEC implications for defenders and responders

- **Do not interact with `/adm`, admin APIs, MinIO, MySQL, or Go services** beyond the read-only banner/health checks already performed; no credential/default tests. If takedown is intended, route through hosting/registrar abuse with the evidence bundle; do not attempt access.
- **Block precisely:** hostnames/exact IPs/URL patterns/hashes; avoid shared CDN/edge/shared-hosting IPs. Because HTTP and HTTPS both serve the chain, enforce both. Because channel is client-side, match the `/channel/<X.Y.ZZ>/weifile/` path pattern, not only `O.E.KI`.
- **Expect rapid rotation:** push detections to CT/DNS/JARM/cert tracking and URLScan/Telegram monitoring now; prepare to update blocklists when `tf`/`ttfs`/C2 rotate. Retain old indicators for retro-hunt.
- **Handle sensitive material:** operator console/backend details and raw payloads are TLP:AMBER+STRICT; do not publish raw screenshots/CSS/payloads; share TLP:GREEN detection rules and TLP:AMBER indicators per policy.
- **Victim protection:** advise iOS 18.7.3+ updates; caution against adult-video/Telegram lure links; wallet/seed/keychain rotation for suspected exposure; check on-device artifacts and loopback 17321; preserve device for forensics if compromise suspected. Do not attempt to access the adversary’s backend for victim data.
- **Repository hygiene:** rotate and remove the untracked `k0` credential; do not use it; ensure future intel staging excludes credentials/secrets and enforces TLP/scanning.

---

## 6. Limitations

- Short observation window (baseline 2026-10-29/30, refresh 2026-12-24, active recon 2026-12-25); no long-term churn series, no geo/time/device cloaking tests, single egress.
- Coruna-style C2/telemetry unresolved; 7a7d blob and 13 modules only partially analyzed; no login/API access; no Telegram message capture; public OSINT quotas/limits.
- Attribution is a tracking label; ownership of adult landings and legal identity of shell companies are unresolved; forecasts are bounded, falsifiable estimates. Revalidate before action.

---

*End of actor patterns and predictions.*