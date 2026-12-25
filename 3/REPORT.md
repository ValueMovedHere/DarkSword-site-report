# Active Reconnaissance Report — O.E.KI / `0/49646-video.html` Attack Chain

**Report ID:** `3/REPORT.md` · **Version:** 1.0 · **Date (UTC):** 2026-12-25 · **Branch:** `report-0-49646-video-2026-12-25` · **Staging only — not committed**
**TLP:** **AMBER** (main report/STIX); raw operator-console/backend evidence **AMBER+STRICT**; public context/identity **CLEAR**; detection rules **GREEN**. TLP:RED is reserved and unused because no victim/credential material was collected. See §3.5.
**Scope anchor:** `0/49646-video.html` -> `https://gepvh[.]com/49646/video.html` -> `https://tf[.]dzhkfz[.]cn/channel/O.E.KI/weifile/weifile[.]html` -> O.E.KI delivery/C2 chain.
**Machine-readable:** [STIX 2.1 main bundle](stix/oeki-infrastructure-bundle-2026-12-25.json) · [STIX 2.1 unattributed-candidates bundle](stix/oeki-unattributed-candidates-bundle-2026-12-25.json) · [iocs.csv](iocs.csv) · [provenance.csv](provenance.csv) · [evidence-grades.csv](evidence-grades.csv) · [validation report](stix/validation-report.json).
**Companion:** [ACTOR-PATTERNS-AND-PREDICTIONS.md](ACTOR-PATTERNS-AND-PREDICTIONS.md) · [Infrastructure graph SVG](infrastructure-graph.svg) / [PNG](infrastructure-graph.png) / [Mermaid](infrastructure-graph.mmd) / [edge table](infrastructure-graph-edges.csv) · [Detection rules](detection/README.md) · [Evidence index](evidence/INDEX.md).

> **Defanging convention.** Human-readable text defangs domains (`example[.]com`) and URLs (`hxxps://`) to prevent accidental clicks. The STIX bundle, `iocs.csv` and raw evidence files contain the actual values for machine ingestion. `kt_ips=194.29.186.134` observed on 青娱乐/YJizz pages is **our observer egress IP**, not an IOC; it is redacted from indicators.

---

## 1. Executive summary

**Bottom line (as of 2026-12-25 16:15 UTC):** the O.E.KI chain anchored at `0/49646-video.html` remains live and operational. Its C2 IP, C2 domains, delivery bytes, exploit chain and operator console are unchanged at the core; the visible movement since the 2026-12-24 refresh is a **rolling delivery rotation** (most landings now point at `ttfs[.]wtyubz[.]top`; `gepvh[.]com` keeps `tf[.]dzhkfz[.]cn`), an **active beian/backend consolidation** (including `beian[.]ajhsftee[.]top` now resolving to dedicated AWS host `95.40.1.80`, whose JARM/JA3S exactly match the C2/backend cluster), and a small content change on the anchor page (a second Baidu analytics tag).

Key judgements:

1. **Chain head and lure.** `0/49646-video.html` is very likely a purpose-built adult-video/Telegram lure operated for or aligned with the campaign: `gepvh[.]com` was registered 2026-09-07 (registrar SevenX LLC), its root is a Telegram Web App gate (`telegram-web-app.js`; `start_param` -> `?id=`; “请在 Telegram 内打开此页面”), and `/49646/video.html` embeds a hidden off-screen iframe to `tf[.]dzhkfz[.]cn/channel/O.E.KI/weifile/weifile[.]html`. Live page (5,451 B browser-like / 5,084 B bare) differs from repo `0/49646-video.html` (4,808 B) only by an added Baidu analytics tag `335d2e54…`; the iframe is unchanged. **[direct observation A1; ownership/role inference B2]**
2. **Seven other landing domains.** `99vv89[.]com`, `www[.]99vv82[.]com`, `qyul30[.]com`, `99jj16[.]com`, `qyl0016[.]com`, `99re[.]me`, `zgg77[.]com` all serve server-rendered hidden iframes to `ttfs[.]wtyubz[.]top/channel/O.E.KI/weifile/weifile[.]html` for every tested UA (iPhone 17/18.7/19, desktop Chrome, Googlebot, curl, empty UA). They are adult-video/gambling properties in three template families (久久热, 青娱乐, YJizz); ownership is unresolved and repo says `99re[.]me`/`zgg77[.]com` are not attacker-owned. They are included **only** as lure/injection nodes because of direct O.E.KI iframe overlap; the wider adult/gambling network is excluded (§10). **[A1 facts; B2/C3 ownership]**
3. **Delivery pair, one origin, no channel enforcement.** `tf[.]dzhkfz[.]cn` and `ttfs[.]wtyubz[.]top` serve byte-identical payloads (all 30 current chain files; e.g., weifile `cbd2c4cd…`, frame `62fd9708…`, `pe_worker.js` `ba3ff872…`), identical root/404 pages, ETags/Last-Modified and JARM (`40d40d40…536a3`, generic Alibaba ESA). `/channel/X.Y.ZZ/weifile/weifile.html` returns the same weifile as `O.E.KI`: channel selection is client-side. Plain HTTP serves the same files without redirect. **[A1]**
4. **Two exploit branches, C2 facts and one C2 gap.** (a) **iOS 18 DarkSword branch** (`18.4.0–18.7.2`): `rce_loader` -> `rce_worker_18.{4,6,7}` -> hidden stages `sbx0_main_18.4.js` -> `sbx1_main.js` -> `pe_worker.js` (C2 agent 1.0.56). Hardcoded C2: `37ole7no82xtgse[.]icu` (`/beacon`, `/result`, `/kbd`, `/war`, `/p`, `/u`, `/a`, `/event`, `/nb`, `/api/tg/t`, `/api/wp/t`); `ryh0o60i5lem3xs[.]icu` is a shared-SAN alternate; both resolve to `3.0.239.81` (AWS Singapore EC2). (b) **iOS<18 Coruna-style branch**: `/channel/O.E.KI/weifile/index.js` derives 13 SHA-256-named modules + a 1,320-byte high-entropy `7a7d…min.js` (LM 2026-12-17); no external C2 URL or telemetry endpoint was recovered in this branch; it appears to use delivery-origin relative loading/telemetry only. **The C2 for this second branch is unconfirmed** and is a gap; the shared operator console (`asfdgf.kjd-ptd[.]com/adm`) has CSS themes `--coruna`, `--ds`, `--ios18`, `--sdk`, evidencing management of both branches. **[A1 files; B2 role; Coruna C2 unconfirmed]**
5. **Operator console identified.** `asfdgf[.]kjd-ptd[.]com` resolves to the C2 IP and serves a Chinese “独立管理台 · /adm” login (`/adm/login`, PHP `PHPSESSID`, username/password/optional Google TOTP; static `adm.css` 21,697 B with `.bomb-*`, `.locked-*`, `.shell-pick`, `.wallet-pair`, `.photos`, `.secret` classes). No login/credential attempt was made. **[A1]**
6. **Shell-company/backend cluster.** `dzhkfz[.]cn`, `hsykfz[.]cn`, `shebvb[.]cn`, `zxcmnbd[.]top`, `wewrt[.]top`, `ajhsftee[.]top` and `sddfgth[.]top` share an identical 8.5 KB `beian` company-intro template and the same Wuhan address/secretary code `CT-1613`; `hsykfz`/`shebvb` share registrant email `477454251@qq[.]com`, atrustdns NS, cert automation and a coherent backend stack: Gin-Vue-Admin (`admin-main`), TSDD/IM-console (`admin-sh-a`), Go/Gin API (`back-sh-a`), MinIO (`file-sh-a`), MySQL, Huawei Cloud HK. `beian[.]ajhsftee[.]top` -> `95.40.1.80` (dedicated AWS ap-east-1 EC2, new resolution vs 2026-12-24) serves the same template with new company `武汉市松理鸥涯贸易有限公司` (`鄂ICP备2025167448号-1`). JARM `3fd3fd…7cf06b` and JA3S `15af977c…` are shared by 20 hosts across C2, the four dedicated backend IPs, and `beian.ajhsftee.top`/`95.40.1.80`. **[A1/A2]**
7. **No blocking, no adversarial cloaking.** Across the active recon window no 403/429/WAF/CAPTCHA, IP ban, redirect-policy change or UA/Referer cloaking was observed on tested paths. `gepvh` body differences are Cloudflare Web Analytics injection (Accept-header based); delivery hosts are UA-insensitive. `37ole/ryh0` root returns a 302 to `https://www.baidu.com/` decoy; unknown Host/SNI is dropped; `asfdgf` is Host/SNI-split. The only “reaction-like” event was a transient all-filtered result from an initial high-rate multi-port nmap burst against C2/backend IPs; immediate single-port and slower scans succeeded (possible rate/firewall reaction or scanner artefact; recorded, not over-interpreted). **[A1/A2]**
8. **Changes since 2026-12-24 / previously dead nodes.** `wtyubz[.]top` remains reactivated and is now the primary delivery parent (`ttfs`); `sddfgth[.]top` did **not** simply stay dead: WHOIS updated 2026-12-25 02:00:11Z, expiry extended to 2027-12-24, `autoRenewPeriod`, parked via `expired.hichina.com` (not campaign service); `beian.ajhsftee.top` became reachable at `95.40.1.80`; `gepvh` gained Baidu tag `335d2e54…`; `hsylc888[.]com` remains `clientHold`/NXDOMAIN; `baoz3[.]top` dead; `dkj84…vip` live but with no O.E.KI iframe; `0nfbrjhtnxogiho[.]icu` (candidate) became `clientHold` 2026-12-24 12:01Z. **[A1/A2]**
9. **Attribution boundary.** No public report reviewed names O.E.KI domains/analytics IDs; public reporting (GTIG, Kaspersky, VirusTotal, Ohey/Censys) describes a multi-operator resold DarkSword/Coruna ecosystem and names UNC6748/PARS Defense/UNC6353, none tied to O.E.KI infrastructure. No named-group attribution is made; the actor/intrusion objects are tracking constructs. New separate nodes/candidates (`ayxpg[.]com`/`207.2.122.86` GhostWave 26.x lab with “DarkSword 管理后台” per URLScan metadata; `trxusdtvip[.]com` C2 `trxusdtvip[.]vip`; `cbo38[.]org`; `i9top[.]com`; `trx1[.]lol`; J.I.N2; Globalso; L.A.OJ; etc.) are **excluded** from the main graph and listed in §10; the closest ecosystem overlap is `trxusdtvip` (Gname/share-dns/same kit only). **[B2]**
10. **Repository hygiene.** An untracked file `k0` in the workspace contains what appears to be a GitHub personal-access token. It was **not read, copied, used, or staged**; it is excluded from deliverables. Recommend immediate rotation and removal from the working area (see §13).

| Claim | Grade | Admiralty | STIX confidence |
| --- | --- | --- | --- |
| Anchor page live, hidden iframe, Telegram WebApp root; page delta | direct observation | A1 | 100 |
| Seven adult/gambling pages embed hidden O.E.KI iframe | direct observation | A1 | 100 |
| Delivery hosts byte-identical, one common origin; no channel validation; plain HTTP | direct observation / multi-source | A1 | 100 |
| DarkSword iOS18 chain, C2 endpoints, pe_worker 1.0.56 | direct observation + static code | A1 | 100 |
| iOS<18 Coruna-style branch + 13 hashed modules + 7a7d min.js | direct observation + static inference | A1/B2 | 92/83 |
| External Coruna C2 / telemetry endpoint | unconfirmed gap | F6-ish | 8–35 |
| asfdgf /adm operator console; CSS tags Coruna/DarkSword | direct observation | A1 | 100 (role B2, 83) |
| Shell/beian cluster, registrant email, atrustdns, CT-1613 | multi-source agreement | A1/A2 | 92–100 |
| 95.40.1.80 belongs to shell/beian layer | direct obs + JARM + history | A2/B2 | 83–92 |
| Adult-site ownership / “compromised” vs operator-aligned | conflicting / unconfirmed | B2/C3 | 67–75 |
| Named threat-actor attribution | not established | — | (tracking only) |

---

## 2. Scope, attribution boundary and ambiguity resolution

### 2.1 Target definition

- **Anchor:** repository file `0/49646-video.html` = live `https://gepvh[.]com/49646/video.html`; chain head recorded in the baseline README and `2/ANALYSIS.md`.
- **Included (attributed main graph):** the O.E.KI delivery/C2/backend/shell infrastructure and the specific lure/injection pages directly carrying the O.E.KI iframe; certificates, hosting IPs/ASNs and URLs linked by explicit evidence (iframe target, shared payload hashes, shared C2 cert/IP, shared JARM/JA3S, shared beian template/address, shared registrant email/NS, shared backend panel assets, shared bot/C2 endpoints).
- **Excluded from main graph (listed in §10 and separate STIX bundle):** J.I.N2 cluster; `hsylc888[.]com`; `baoz3[.]top`; `dkj84…vip`; adjacent same-kit deployments (Globalso/Z.M.LI, L.A.OJ, trxusdtvip, cbo38, ayxpg, i9top, trx1.lol, f3dlv, 0nfbr, etc.); generic adult/gambling mirror and ad domains; `aeg-apim`; `solidgatedomain`; `zqykfz.cn`; `gklate.cn`; shared CDN edge IPs as block targets; `18.162.152.59` co-hosted names.
- **Explicit evidence chain principle:** a candidate is admitted only if it shares at least one *O.E.KI-specific* observably repeated artifact/behaviour: hidden iframe URL with channel `O.E.KI`, shared delivery bytes/ETags, shared C2 cert/IP/endpoints, shared beian template+address+registrant/NS, or shared backend build/asset/JARM on a shell-domain host. Shared hosting/CDN platforms, adult-network templates/favicons, Let’s Encrypt DV, atrustdns/share-dns as generic providers, and generic CMS/admin templates are **not** sufficient alone.

### 2.2 Ambiguities and how they were handled (no silent choice)

The task’s §VII asks that ambiguities about “the first attack” and the basis for “pornographic-page phishing” be listed and confirmed rather than silently resolved. The repository does **not** use either phrase. **Confirmation request:** please confirm that (a) “the attack / first attack” means the O.E.KI campaign anchored at `0/49646-video.html`, and (b) the label “pornographic-page phishing” is adequately supported by adult-video/gambling pages with hidden-iframe injection (we do not claim a legal content classification or ownership). We proceeded on that evidence-based reading while preserving excluded material separately for re-scoping; no interpretation was chosen silently.

1. **“The first attack” / “this attack”.** The repository documents (a) the tracked O.E.KI operation (baseline `main@31f55b9`, refresh 2026-12-24), (b) a separate J.I.N2 cluster (`jx9adrpc…`/`kfsdljlows[.]com`), (c) `hsylc888[.]com` as a “previous cluster”, and (d) multiple adjacent same-kit deployments. No “first attack” label exists. We interpret “the attack” as **the O.E.KI campaign anchored at `0/49646-video.html`**, because that is the only repository chain whose landing file is `0/49646-video.html` and the task’s target explicitly names that file. J.I.N2, `hsylc888[.]com`, `baoz3[.]top` and adjacent deployments are therefore **not** merged, regardless of chronology. If “first attack” meant the earliest baseline snapshot (`main@31f55b9`) only, the same O.E.KI graph applies; evidence gathered after the refresh is marked by collection date so it can be excluded.
2. **“Pornographic-page phishing” / basis for the label.** The repository says “Phishing Sites” (baseline README) and “adult-video/entertainment pages” (`2/ANALYSIS.md`), never “pornographic”. Active recon shows: `gepvh` is an adult single-video page with title `绝美身材的女御果然就是不一样`, a 31:03 / 146,337,562-byte MP4 poster/video, and NSFW rendered screenshot; the seven other landing pages are adult-video/gambling tube/gambling pages (久久热/青娱乐/YJizz titles, adult thumbnails, VIP/register, gambling banners; screenshots NSFW). The page HTML comment claims the video is a placeholder public test video (Big Buck Bunny), but the comment is untrusted and the rendered page/title/poster are adult. **What is established:** adult-video/gambling lure pages plus hidden-iframe injection. **What is not established:** a formal legal determination that the media is “pornographic” in the requester’s jurisdiction, or that the actor owns the content. We therefore use “adult-video/gambling lure” and state the basis; `gepvh` is included as a purpose-built lure, the seven others only as injection pages with unresolved ownership.
3. **“Two exploit chains” / two C2s.** We interpret the two chains as the iOS 18 DarkSword branch and the iOS<18 Coruna-style branch (both are selected by the same weifile and both are represented in the operator console CSS: `--ds`/`--ios18` and `--coruna`). **Observed C2:** DarkSword `37ole7no82xtgse[.]icu` (+ shared-SAN `ryh0o60i5lem3xs[.]icu`, admin `asfdgf.kjd-ptd[.]com`). **Not resolved:** no external C2/telemetry hostname for the iOS<18 branch was found in the files; `index.js`/13 modules contain no C2 URL; active `/channel/O.E.KI/weifile/?e=<code>` returns 403 (directory/telemetry blind request). We do **not** claim a second external C2 exists. This is recorded as a gap, not filled by speculation.
4. **“Compromised” vs “operator-aligned” landing sites.** Baseline/`2/iocs` says `99re[.]me` and `zgg77[.]com` are “not attacker-owned”; `2/ANALYSIS.md` describes “adult/entertainment pages”. Active recon shows server-rendered iframe injection in the page template, shared adult-network templates/favicons/ad domains, and no legitimate business content — more consistent with an operator-aligned adult/gambling network **or** server/template-level compromise than isolated compromised legitimate sites. The two hypotheses are presented side by side; neither is used to expand attribution. Inclusion is based only on the directly observed O.E.KI iframe.
5. **`sddfgth[.]top` “lapsed”.** The refresh said lapsed at 2026-12-24 01:17:35Z with no DNS. On 2026-12-25 it is in `autoRenewPeriod`, expiry extended to 2027-12-24, and CNAMEs to `expired.hichina.com` parking. This is a **registrar auto-renew/parking** state, not evidence of operator reactivation; both facts are recorded.
6. **“Unattributed candidates” that look similar.** Newer DarkSword deployments (`trxusdtvip`, `cbo38`, `ayxpg`/GhostWave, `i9top`, `trx1.lol`) and the Globalso/L.A.OJ/J.I.N2 clusters are same-ecosystem/kit-family but do not share O.E.KI C2/IP/cert/NS-pair/channel/payload/analytics. They are excluded and listed with reasons; `trxusdtvip` is flagged for follow-up as the closest overlap.

### 2.3 Collection window and observation limits

- Repository baseline collection: 2026-10-29/30; baseline commit 2026-11-03/06 (`31f55b9`).
- Refresh snapshot: 2026-12-24 05:00–05:45 UTC (`64a8118`).
- Active reconnaissance: **2026-12-25 15:36–16:15 UTC** (HTTP/TLS/DNS/WHOIS/ports/screenshots; all timestamps UTC).
- All active collection was read-only and rate-limited (~1 HTTP req/s with jitter, ~1 TLS/s, slow nmap). No exploitation, payload execution, login/credential attempt, form submission, write/delete, brute force, or DoS. Details and disclosures are in §3 and the sub-reports.

---

## 3. Method, OPSEC, evidence grading and governance

### 3.1 Collection performed

| Layer | Methods | Main outputs |
| --- | --- | --- |
| DNS/WHOIS | 1.1.1.1 + Google/Cloudflare DoH, dig; 58-domain WHOIS/RDAP; 105 IPv4 + 3 IPv6 ASN/PTR/InternetDB; email-auth (MX/SPF/DKIM/DMARC/MTA-STS) | [dns-whois.md](evidence/derived/dns-whois.md), [dns-observations](evidence/derived/dns-observations-2026-12-25.json), [whois-rdap](evidence/whois/whois-rdap-observations-2026-12-25.json), [email-auth](evidence/dns/email-auth-2026-12-25.json) |
| CT/passive/OSINT | Cert Spotter (full + single-host), crt.sh, URLScan search, Shodan InternetDB, ipinfo/RIPEstat, reverse-IP, web search, 13 public pages | [ct-osint.md](evidence/derived/ct-osint.md), [unattributed candidates](evidence/derived/unattributed-candidates-2026-12-25.md), `3/evidence/ct/`, `3/evidence/urlscan/`, `3/evidence/osint/` |
| Lure/delivery HTTP+S | 112 HTTP observations (GET/HEAD/OPTIONS, UA/referer matrices, `/hit` bare), TLS, JA3S, JARM, favicons, 8 Chromium screenshots | [http-lure.md](evidence/derived/http-lure.md), [http-lure-index.json](evidence/derived/http-lure-index.json), `3/evidence/http/lure`, `3/evidence/http/delivery` |
| C2/backend/legacy | 78+104+51 HTTP requests (root/login only), TLS/JA3S/JARM, 19 screenshots, reverse-IP/InternetDB | [http-c2-backend.md](evidence/derived/http-c2-backend.md), `3/evidence/http/c2`, `backend`, `legacy`, `3/evidence/tls/` |
| Ports/services | Slow `nmap -sT -Pn -T2 --max-rate 5-6 -sV --version-light` on C2/backend/landing IPs; GET banners on nonstandard services; no auth/API/file access | `3/evidence/ports/`, `3/evidence/opsec/ports-services/` |
| Payloads | Static GET only; SHA-256; static JS analysis/deobfuscation; no execution; diff vs repo baseline | [payload-analysis.md](evidence/derived/payload-analysis.md), `3/evidence/payloads/`, `3/detection/` |
| OPSEC/C2 behaviour | GET/HEAD/OPTIONS to C2 root/endpoints, admin login page/CSS, `/hit` bare; no POST; response-change monitoring | `3/evidence/opsec/`, [lead-notes.md](evidence/derived/lead-notes.md) |

**Browser-rendering disclosure:** Chromium headless rendered landing pages with delivery/C2/shell hosts null-routed so the hidden chain was not fetched; landing-page analytics scripts could still run. C2/backend screenshots executed page JS; no forms were filled/submitted and no credentials used. The clean GVA login screenshot required allowing GVA’s hardcoded `back-main[.]hsykfz[.]cn/api`; the page automatically loaded its own captcha during rendering (visible in screenshot) — incidental to rendering, not a manual admin-API call. MinIO/login pages were rendered only to capture the login UI; no authenticated state was obtained. This is disclosed in [http-c2-backend.md](evidence/derived/http-c2-backend.md).

**`/hit` and C2 write-path discipline:** only bare `GET/OPTIONS /hit` (42-byte GIF, no `t`/`k`) was requested, to avoid writing victim-like telemetry; valid-token logging remains unverified. No POST was sent to `/beacon`, `/result`, `/kbd`, `/war`, `/p`, `/u`, `/a`, `/event`, `/nb`, `/api/tg/t`, `/api/wp/t`. The C2 root 302 decoy was followed one hop only in the automated screenshotter to capture the decoy page.

**`k0` hygiene finding:** workspace root contains untracked `k0` with a GitHub PAT-like value. It was not read, copied, used, staged or committed; it is excluded from all deliverables. Treat as an exposed credential: rotate immediately and remove from the working area.

### 3.2 OPSEC observations — did the adversary respond?

- **No blocking, WAF challenge, 403/429, CAPTCHA, redirect change, or UA/Referer cloaking** occurred on tested chain/lure/C2/backend paths during 2026-12-25. Response bodies stayed stable; both delivery hosts remained byte-identical at the final verify (16:01:55Z).
- **No adversary response to probing identified.** Infrastructure changes observed that day (`sddfgth` auto-renew/parking, `0nfbrj…` clientHold, `beian.ajhsftee` new A, `sddfgth` parking) occurred hours before our first query or are registrar/operator-side, not reactions to us.
- **Transient scan filtering:** an initial high-rate multi-port `nmap -sT -sV --max-rate 25` against `3.0.239.81`, `119.13.90.233`, `119.13.125.119`, `94.74.125.84`, `18.162.152.59` reported all tested ports “filtered”. Immediate single-port `nmap`/curl succeeded (443 open), and slower scans (`--max-rate 5–6`) found the expected open ports. This is consistent with a rate/firewall reaction **or** scanner concurrency artefact; both are recorded; no persistent blocking is claimed. Evidence: `3/evidence/ports/nmap-c2-backend-2026-12-25.txt` vs `nmap-remaining-2026-12-25.txt`.
- **Host/SNI vhost enforcement (not UA cloaking):** on `3.0.239.81`, unknown Host/SNI receives the `asfdgf` default cert then the connection is closed; known vhosts answer normally. `37ole/ryh0` root returns 302 to Baidu for all UAs/Referers. `asfdgf` root -> `/adm` -> `/adm/login`.
- **Plain HTTP:** delivery hosts serve the same chain over HTTP without redirect; an HTTPS-only block is bypassable on these paths (see recommendations).
- **Egress:** all collection used a single Hong Kong-side egress (`194.29.186.134`); that value is **observer infrastructure**, appears as `kt_ips` on 青娱乐/YJizz pages, and is excluded from indicators. Geo/time/device-fingerprint cloaking was not testable with one egress.

### 3.3 Evidence grades, Admiralty Code and STIX confidence

Every object/relationship carries `x_evidence_grade` (`direct_observation` / `multi_source_agreement` / `single_source_inference` / `unverified_hypothesis`), `x_admiralty` (A–F × 1–6), and numeric STIX `confidence`. Conversion: reliability A–F -> 6..1; credibility 1–6 -> 6..1; **STIX confidence = round(((reliability + credibility)/12) × 100)**. Examples: A1=100, A2=92, B2=83, B3=75, C3=67, D4=50, E5=33, F6=8. Full mapping in [oeki_model.py](scripts/oeki_model.py) and per-object values in [evidence-grades.csv](evidence-grades.csv) / STIX. `[F]` = observed fact; `[I]` = inference.

### 3.4 Vocabulary alignment

- **TLP:** OASIS TLP 2.0 marking-definition extension (`extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d`) with official IDs for TLP:CLEAR/GREEN/AMBER/AMBER+STRICT/RED; equivalent to MISP `tlp` taxonomy tags.
- **Admiralty:** MISP `admiralty-scale` semantics; `x_admiralty` and `x_evidence_grade`.
- **ATT&CK:** Enterprise ATT&CK IDs (T1583/T1584/T1608/TA0042; T1189/T1204/T1566/T1071/T1573/T1041/T1555/T1056/T1005 etc.) via STIX `attack-pattern` external references and `kill_chain_phases`; `x_mitre_id`. Victim is iOS; the actor-side resource development/C2 behaviours map to Enterprise ATT&CK, which the repository and task use.
- **MISP Galaxies:** TLP, Admiralty, ATT&CK; org/registrant and tool/panel names are descriptive only, not invented synonymous tags.
- **GB/T 36643 alignment:** report sections map to the standard’s threat-intelligence fields: source/collection method/time/location (provenance), object/indicator identity, confidence/Admiralty, attack technique/kill chain, relation graph, handling/TLP and sharing constraints; field map in §14.4.

### 3.5 TLP policy and provenance

| TLP | Applied to | Rationale |
| --- | --- | --- |
| **CLEAR** | Report metadata, identity, public ATT&CK references, extension/marking definitions | Public or structural |
| **GREEN** | Detection rules; ATT&CK patterns marked used | Shareable with defenders/community under normal rules |
| **AMBER** | Main infrastructure graph, indicators, campaign/actor tracking objects, candidate list | Limited to recipient organisation/need-to-know; live infrastructure |
| **AMBER+STRICT** | Operator console (`asfdgf`), backend/admin hosts & panel details, Malware objects, raw console/backend captures | Restricted within recipient organisation; sensitive attack-surface detail (payload File objects/hashes are AMBER for indicator sharing; raw payload captures remain TLP:AMBER+STRICT on disk) |
| **RED** | Reserved / unused | No victim/credential material collected; `k0` value not included |

Provenance is recorded two ways: (1) per-object `x_provenance` with `sources`, `collection_method`, `collected_at`, `evidence` in STIX; (2) field-level rows in [provenance.csv](provenance.csv). Raw evidence is under `3/evidence/` with per-request headers/bodies/timestamps; key evidence index in §14.

---

## 4. Attack chain reconstruction (Diamond Model pivots, layer by layer)

### 4.1 Lure / landing layer

**Anchor — `gepvh[.]com` / `0/49646-video.html`.**

- **Pivot source:** repository file `0/49646-video.html` (baseline), chain head in `README.md`/`2/ANALYSIS.md`; verified live 2026-12-25.
- **Direct observations:**
  - WHOIS: created `2026-09-07T13:30:48Z`, registrar SevenX LLC, Cloudflare NS `fatima/rocco`, expiry 2027-09-07. First cert GTS WE1 2026-09-07; current GTS WE1 cert 2026-11-05->2027-02-03 (SHA-256 `72f0006c…`; CT `85e8c53a…`), SAN `gepvh.com`, `*.gepvh.com`.
  - `https://gepvh[.]com/` root (1,985 B): Telegram Web App gate — loads `telegram.org/js/telegram-web-app.js`, reads `Telegram.WebApp.initDataUnsafe.start_param`, redirects to `?id=<start_param>`; otherwise “缺少视频 ID，请从群内链接点击进入。” / “请在 Telegram 内打开此页面。” **This is direct evidence of Telegram group-link/WebApp distribution, not email.**
  - `https://gepvh[.]com/49646/video.html`: live 2026-12-25 15:51Z, 5,084 B bare / 5,451 B browser-like, Cloudflare, title `绝美身材的女御果然就是不一样`, OG/Twitter video-card tags, `<video poster=.../preview.mp4.jpg src=.../49646.mp4>`, hidden `position:fixed;top:0;left:-1000px` iframe `https://tf[.]dzhkfz[.]cn/channel/O.E.KI/weifile/weifile[.]html` in `<head>`. Media: preview JPEG 852×480 35,400 B; MP4 146,337,562 B `video/mp4`, LM 2026-10-26; HEAD only (not downloaded).
  - Diff vs repo `0/49646-video.html` (4,808 B): live page adds a second Baidu hm script `335d2e54c2fbe9b26c1879b61153d5b3` in `<head>`; existing 51.la `KnfWIDz6LN1BXfvS` and Baidu `33efb4c14f5b9c52d0c897363a70189f` remain; hidden iframe unchanged. Browser-like Accept headers also receive the Cloudflare Insights beacon (`96f15eb0…`), a Cloudflare edge script, not adversary code.
  - Rendered screenshot is adult/NSFW; HTML comment claims the video is Big Buck Bunny placeholder (untrusted comment). Media content classification caveat in §2.2.
- **Inference:** purpose-built/operator-aligned Telegram adult-video lure; **blocklist** `gepvh[.]com` and the anchor URL with review.
- **Evidence:** `3/evidence/opsec/lure/`, `3/evidence/http/lure/pages/gepvh_root.html`, `gepvh_49646_video.html`, `3/evidence/screenshots/lure/gepvh_49646_video.png`, `3/evidence/derived/http-lure.md`.

**Seven injection sites (direct iframe overlap).**

| Domain | Template/title | Registration | Origin | O.E.KI iframe | Shared adult-network fingerprints | Ownership |
| --- | --- | --- | --- | --- | --- | --- |
| `99vv89[.]com` | 久久热 `久久热视频/这里只有精品` | 2023-09-19 GoDaddy | `64.32.9.195` Sharktech shared (default vhost 301 -> `99re.eth.limo`) | hidden style-A -> `ttfs…/O.E.KI/weifile/weifile.html` | favicon `522bd317…`; cnzz `1281020458`; 久久热 template; ad domains | Unresolved; included by iframe only |
| `www[.]99vv82[.]com` | 久久热 | 2023-09-19 GoDaddy | Cloudflare | same | same 久久热 cluster | Unresolved |
| `99jj16[.]com` | 久久热 | 2025-11-20 GoDaddy | Cloudflare | same | same | Unresolved |
| `99re[.]me` | 久久热 | 2021-09-02 GoDaddy (Domains By Proxy) | `170.178.180.235` Sharktech shared (default vhost 301 -> `99re.eth.limo`) | same | same; repo says not attacker-owned | Unresolved; **watchlist only** |
| `qyul30[.]com` | 青娱乐 `青娱乐主页` | 2026-04-19 GoDaddy | Cloudflare | same | favicon `2784a306…`; 51.la `K0M7jJZ2aLak9nj3`; 青娱乐 template | Unresolved |
| `qyl0016[.]com` | 青娱乐 | 2024-12-10 GoDaddy | Cloudflare | same | same 青娱乐 cluster | Unresolved |
| `zgg77[.]com` -> `www.zgg77[.]com` | YJizz `有基zz首页` | 2023-03-29 GoDaddy | Cloudflare | same | favicon `3bcedd39…`; 51.la `K0MAVX1RpD0hvyX2`; shares some ad domains | Repo says not attacker-owned; **watchlist only** |

- **Direct observation (A1):** all eight landing URLs (incl. `gepvh`) carry the hidden iframe in server-rendered HTML for all UAs including Googlebot/curl; no click or landing-page JS is needed. Style A (7 pages): `position:absolute;width:1px;height:1px;opacity:0;pointer-events:none;top:-9999px`; style B (gepvh): `position:fixed;top:0;left:-1000px;pointer-events:none;border:0`.
- **Ownership conflict:** repo says `99re[.]me`/`zgg77[.]com` are not attacker-owned; active recon shows server-rendered injection + shared adult-network templates, consistent with operator-aligned or server/template compromise. Neither ownership hypothesis is treated as fact; no adult-network fingerprint is used for O.E.KI attribution.
- **Excluded adult network:** other 久久热/青娱乐/YJizz mirrors and ad domains (`99re[.]com`, `99re[.]eth[.]limo`, `99jj54[.]com`, `99jj34[.]com`, `gdh288[.]com`, `fcw1[.]site`, `gc11mzg[.]lol`, `pp[.]vpp55[.]com`, `qxx556[.]com`, `zzn44[.]com`, etc.) do **not** directly carry the O.E.KI iframe and are listed as excluded candidates (§10).
- **Evidence:** [http-lure.md](evidence/derived/http-lure.md), `3/evidence/http/lure/pages/`, `3/evidence/screenshots/lure/`, `3/evidence/derived/http-lure-index.json`.

### 4.2 Redirect / delivery layer

- **Nodes:** `tf[.]dzhkfz[.]cn` (baseline delivery, parent `dzhkfz[.]cn`) and `ttfs[.]wtyubz[.]top` (added 2026-12-17, parent `wtyubz[.]top`).
- **Chain:** hidden iframe -> `/channel/O.E.KI/weifile/weifile.html` (2,619 B; `cbd2c4cd…`; LM 2026-11-05 08:39:20Z; `/hit?t=…&k=html` telemetry) -> `/next-chain/frame.html?c=O.E.KI` (3,186 B; `62fd9708…`; Gofun-style gate, 5 tries, 10-min PE lock, `?force=1`) -> iOS 18: `rce_loader.js` (`ef401bdb…`; LIVE 18.4.0–18.7.2; 18.7.3+ patched/out; iOS 19+/26+ no action) -> `rce_worker_18.{4,6,7}.js` -> `rce_module_18.{6,7}` / `rce_module.js` -> `sbx0_main_18.4.js` -> `sbx1_main.js` -> `pe_worker.js`; iOS<18: `/channel/O.E.KI/weifile/index.js` -> 13 SHA-256-derived modules + `7a7d…min.js`.
- **Byte parity:** 16/16 body-bearing pairs identical; 30 unique current payload hashes identical on both hosts; root 917 B `3b319a1e…` (benign Chinese hosting default), 404 138 B `301bd9f1…`, bare `/hit` 42 B GIF `ef1955ae…`; ETags/Last-Modified identical; Server `ESA` (Alibaba Cloud ESA), `via: ens-cache*`, edge `43.109.129.x`/`163.181.78.x` (shared, resolver-dependent). JARM both `40d40d40d0000001dc42d43d00041d96b25fa87f7e8a2ebdf899bba8a536a3`; note this JARM is generic to Alibaba ESA (also `sqcdn`).
- **No channel validation:** `/channel/X.Y.ZZ/weifile/weifile.html` returns byte-identical weifile; wrong-channel index HEAD same ETag. Channel is client-side; detection should match path pattern, not only `O.E.KI`.
- **No adversarial cloaking:** UA/referer matrices identical on weifile/frame/pe_worker; `/hit` bare returns 1×1 GIF and showed no state/cookie change; no Referer required. `gepvh` body difference is Cloudflare beacon by Accept header.
- **Plain HTTP:** root/weifile/frame return 200 same bodies over HTTP without redirect.
- **TLS:** `*.dzhkfz.cn` LE YE2 wildcard 2026-12-13 09:34:40Z->2027-03-13 (`1bf1650e…`, serial `056D9983…1728`), previous 2026-11-14 (`d084…`); `*.wtyubz.top` LE YE2 wildcard 2026-12-17 06:55:10Z->2027-03-17 (`6ff4af46…`, serial `055D4DFE…867B`); both same JARM; delivery TLS sees LE chain verify OK.
- **Timeline:** root/frame/sbx0/index/13 modules LM 2026-09-25 08:40–08:47Z; sbx1 2026-10-02; workers 2026-10-10; rce_loader/rce_module 2026-10-14; weifile 2026-11-05; min.js 2026-12-17; pe_worker 2026-12-23.
- **Migration:** `ttfs` is now the iframe target for 7/8 landings; `tf` remains live for `gepvh`. Parallel redundancy, rolling replacement; `tf` has `successor_ref` -> `del-ttfs`, `ttfs` `predecessor_ref` -> `del-tf`.
- **Evidence:** [payload-analysis.md](evidence/derived/payload-analysis.md), [http-lure.md](evidence/derived/http-lure.md), `3/evidence/payloads/`, `3/evidence/http/delivery/`.

### 4.3 C2 layer and operator console

**C2 domains and IP (DarkSword branch).**

- `37ole7no82xtgse[.]icu` (created 2026-10-23, Gname, share-dns) and `ryh0o60i5lem3xs[.]icu` both resolve to `3.0.239.81`; PTR `ec2-3-0-239-81.ap-southeast-1.compute.amazonaws.com` (AS16509 Amazon, Singapore). `ryh0` is **not** referenced in `pe_worker.js`; it is the shared-SAN alternate.
- **Current C2 leaf cert:** LE YR2, 2026-12-22 16:05:50Z->2027-03-22 16:05:49Z, SAN both C2 names, serial `055BE2BCCAAFF56ED6DF82AC08FE4B570856`, SHA-256 fingerprint `49:B6:E8:78:A5:62:9A:CE:10:E5:BA:1F:49:ED:35:D8:0C:2C:5C:92:4B:20:7D:68:28:E8:8D:4D:9F:13:60:CF`; replaces 2026-10-23 cert `25bd6935…` (valid to 2027-01-21). Proactive renewal before expiry; SAN pair retained (attribution bridge).
- **Behaviour (read-only):** root `GET /` -> 302 `https://www.baidu.com/` (0-byte body) for all UAs/Referers; `/beacon`, `/result`, `/kbd` GET -> 405 JSON `{"ok":false,"error":"method not allowed"}`, `ACAO: *`; `/p` GET -> 200 `ok`; OPTIONS -> 204; `/adm` -> nginx 404 (138 B). No POSTs sent.
- **Endpoints from `pe_worker.js`:** `/beacon` (device/status poll), `/result` (results/file chunks), `/war` (keychain + wallet/social sandbox archive), `/p` (photo upload, multipart `HqBound7photo`), `/kbd` (keyboard/wallet-password capture via `reportAppPwd`/`kbd_hello`), `/u` (app inventory), `/a` (device telemetry), `/event` (heartbeat), `/nb` (Notes DB), `/api/tg/t` (Telegram files), `/api/wp/t` (WhatsApp DBs); additional `/res/{S}/{H}` capability and `/log.html` debug. HTTP/1.0 POST over TLS with `kCFStreamSSLValidatesCertificateChain=false`; hardcoded iPhone iOS 18.5 Safari UA.
- **Ports/services:** slow nmap `3.0.239.81` -> 80/443 nginx; other tested ports filtered/closed; `54.254.139.54` host up, all tested ports filtered/closed, PTR remains.

**Operator console — `asfdgf[.]kjd-ptd[.]com`.**

- `kjd-ptd[.]com`: created 2026-08-20, registrar Gransy, NS `a.share-dns.com`/`b.share-dns.net`; apex and historical `back-sh-d`/`file-sh-d`/`merww-sh-d` do not resolve. Certs 2026-10-19 (historical names) and 2026-10-31 (`asfdgf`). `asfdgf` resolves to `3.0.239.81`; Shodan InternetDB also lists it on C2 IP. C2 IP default/no-SNI cert is the `asfdgf` cert; unknown Host/SNI is closed; `Host:` routing selects 37ole/ryh0 or asfdgf.
- `GET /` -> 302 `/adm`; `/adm` -> 302 `/adm/login`; `/adm/login` -> 200, 799 B, title `登录`, text `独立管理台 · /adm`; form `POST /adm/login` with `username`, `password`, `totp` (Google Authenticator, optional if unbound); sets `PHPSESSID`. `/robots.txt` allows all; `/favicon.ico` PNG 176×197 5,434 B; `/static/adm.css` 21,697 B.
- **CSS evidence (public, unauthenticated):** theme variables `--coruna`, `--ds`, `--ios18`, `--sdk`; classes `.bomb-table`, `.bomb-form`, `.bomb-result`, `.locked-table`, `.locked-crack`, `.crack-msg`, `.kc-table`, `.shell-pick`, `.wallet-pair`, `.wallet-fold`, `.lk-hist`, `.photos`, `.secret`, `.tabs`. Direct evidence the console is built to manage Coruna/DarkSword/iOS18/SDK operations, shell/exploit selection, wallet/seed “locked” tables + crack UI, wallet pairs, keychain, photos. Exact feature semantics are inference (C3); no login performed.
- **Role:** management/control endpoint on C2 IP for the O.E.KI operation; `c2-admin` controls `c2-domains`, `c2-ip`, `c2-kjd` (B3); `c2-kjd` hosts `c2-admin` (B2). Historical `54.254.139.54` is predecessor C2 IP (README; no current passive data; filtered).
- **Evidence:** `3/evidence/opsec/c2/`, `3/evidence/http/c2/`, `3/evidence/screenshots/c2-backend/c2-asfdgf-login.png`, [http-c2-backend.md](evidence/derived/http-c2-backend.md), `3/evidence/tls/c2-*`.

**“C2 for the two exploit chains” — status.**

- **DarkSword (iOS 18):** `37ole7no82xtgse[.]icu` (hardcoded) + shared-SAN `ryh0o60i5lem3xs[.]icu` -> `3.0.239.81`; admin console `asfdgf.kjd-ptd[.]com/adm`.
- **Coruna-style (iOS<18):** **no external C2 hostname recovered.** `index.js`/13 modules contain no C2/URL; active `/channel/O.E.KI/weifile/?e=<code>` returns 403; static decode suggests only delivery-origin-relative loading/telemetry. The admin console’s `--coruna` theme and public reporting (C2 derivation from delivery origin) support a shared management model, but the Coruna C2 endpoint remains **unconfirmed**; see §13 gap. The operator console is the only confirmed management point for both branches.

### 4.4 Shell-company and backend layer

- **Domains and beian template:** seven live `beian.*` hosts — `beian[.]dzhkfz[.]cn`, `beian[.]hsykfz[.]cn`, `beian[.]shebvb[.]cn`, `beian[.]wewrt[.]top`, `beian[.]wtyubz[.]top`, `beian[.]zxcmnbd[.]top`, `beian[.]ajhsftee[.]top` — return identical ~8.5 KB company-intro templates with **the same address** `湖北省武汉经开万达广场3期3栋12层12室（CT-1613号）`, different companies/ICP numbers: 随州市东健电子商务有限公司 (`鄂ICP备2025164968号-1`), 武汉市莱昌奕商贸有限公司 (`鄂ICP备2025125483号-1`), 武汉市佳林弘商贸有限公司 (`鄂ICP备2025106071号-5`), 湖北省姜景莎科技有限公司 (`鄂ICP备2026012277号-1`), 天津市余建科技有限公司 (`津ICP备2023008896号-12`), 武汉市宏泽凯商贸有限公司 (`鄂ICP备2025155361号-1`), 武汉市松理鸥涯贸易有限公司 (`鄂ICP备2025167448号-1`). Shared address/secretary code suggests batch/agency registration; ICP/company names do not prove operator identity.
- **Registrant/NS cluster:** `dzhkfz[.]cn` (随州市东健), `hsykfz[.]cn` (武汉市莱昌奕), `shebvb[.]cn` (武汉市佳林弘) share registrant email `477454251@qq[.]com` and atrustdns NS; `zxcmnbd[.]top`, `wewrt[.]top`, `wtyubz[.]top` use `aoraki/caribbean.ns.atrustdns.com`; `ajhsftee[.]top` uses `brooks-range/nasser.ns.atrustdns.com` (same provider, different pair). `kjd-ptd.com`/C2 use `a.share-dns.com/b.share-dns.net` (shared provider).
- **95.40.1.80 (new resolution):** `beian[.]ajhsftee[.]top` -> `95.40.1.80` (AWS ap-east-1, PTR `ec2-95-40-1-80.ap-east-1.compute.amazonaws.com`, AS16509; 22 OpenSSH 9.6p1 Ubuntu, 80/443 nginx; dedicated/single-tenant per passive data); same beian template, new company `武汉市松理鸥涯贸易有限公司`. It had no A record on 2026-12-24; old removed baseline diagrams listed `95.40.1.80` as an AWS HK carrier IP. **JARM/JA3S identical to C2/backend cluster**, strong link. **[A1 page/TLS; B2 role]**
- **Backend stack (Huawei Cloud HK AS136907):**
  - `119.13.90.233` (`admin-main.hsykfz.cn`, `back-main.hsykfz.cn`): 22 OpenSSH 9.6p1 Ubuntu, 80/443 nginx, 3306 MySQL 8.0.46, 8888 Golang; `admin-main` GVA login 9,808 B (ETag `6afab058-2650`, LM 2026-11-16 07:27:20Z); `back-main` root Baota default 917 B; GVA JS baseURL `https://back-main.hsykfz.cn/api` (API not touched); `:8888/` JSON `{"code":0,"data":{},"msg":"操作成功"}` with permissive CORS (no further calls).
  - `94.74.105.12` (`admin-sh-a/back-sh-a/file-sh-a.hsykfz.cn`): 22/80/443/3306 MySQL 8.0.33/8090 Go/9000->9001 MinIO Console; `admin-sh-a` TSDD “Enterprise Console / 即时通讯运营管理中枢” login (Vue 3.4.38 + Element Plus); `/tsdd-config.js` -> `APP_URL: https://back-sh-a.hsykfz.cn/v1/`; `back-sh-a` Go/Gin `404 page not found` + permissive CORS (`token, appid, noncestr, sign, timestamp`; credentials true); `file-sh-a` MinIO S3 API 307->Console; 443 path requests return `AccessDenied` echoing requested bucket path (no listing/file access).
  - `119.13.125.119` and `94.74.125.84`: parallel `shebvb` hosts with identical service mix; `admin-main.shebvb.cn` GVA 9,808 B (ETag `6b2458c9-2650`, LM 2026-12-17 21:48:57Z); `admin-sh-a.shebvb.cn` TSDD assets identical (`index-3fd1219c.js`, `vue-85c3a2bb.js`, `style-db754563.css`); `/tsdd-config.js` `APP_URL: https://back-sh-a.shebvb.cn/v1/`; MinIO console identical build/screenshot.
  - `18.162.152.59` / `sgx.hsykfz.cn`: shared AWS ap-east-1; default BT page; direct IP serves unrelated 30 KB “三方聊天工具｜简象限客户沟通与跟进” (`CN=jianxiangxianmanage.com`); reverse-IP has 16 unrelated names (`futuregold.xyz`, `kejidaworker.com`, `ty1026.com`, …); distinct JARM. **Shared; do not block IP; hostname watchlist only.**
  - `sqcdn.wewrt.top`: 2026-12-17 cert; Alibaba ESA edge to BT default page; edge cert `*.wewrt.top` 2026-12-13; role unconfirmed CDN/edge placeholder.
  - `sddfgth[.]top`: expired 2026-12-24 01:17:35Z -> `autoRenewPeriod` 2026-12-25 02:00:11Z, expiry 2027-12-24, NS `expirens3/4.hichina.com`/`dns25/26.hichina.com`, CNAME `expired.hichina.com` -> `47.76.127.217`, `47.91.170.222`, `8.218.208.240`; HTTP timeouts; **not serving campaign content**.
- **Shared kit/fingerprints:** GVA 9,808 B UI across hsykfz/shebvb; TSDD SPA asset hashes identical across hsykfz/shebvb; MinIO/MySQL/Go/Gin stack; all dedicated C2/backend/95.40.1.80 hosts share JARM `3fd3fd0003fd3fd00042d42d0000002059a3b916699461c5923779b77cf06b` and JA3S `15af977ce25de452b96affa2addb1036` (20 hosts). **Note:** TSDD is a generic/repurposed IM admin template; shared assets prove shared deployment kit, not unique actor identity alone; link to O.E.KI comes from shell domain/WHOIS/beian/cert + C2-cluster JARM.
- **Static exposures observed (not exercised):** client-side hardcoded access-password literal in admin-sh-a JS (value intentionally redacted here; not used); permissive CORS on back-sh-a; MinIO redirect to plain HTTP :9001; GVA API base disclosure. Reported for defender/owner notification; **no login, default credential, API call, bucket read, or write was performed**.
- **Evidence:** [http-c2-backend.md](evidence/derived/http-c2-backend.md), `3/evidence/opsec/beian/`, `3/evidence/opsec/ports-services/`, `3/evidence/screenshots/c2-backend/`, `3/evidence/tls/`.

### 4.5 Payload and exploit chain

| Component | Size | SHA-256 | Role | LM (UTC) |
| --- | --- | --- | --- | --- |
| `weifile.html` | 2,619 | `cbd2c4cd48e0f1ed78b598274ffcf82884886d160a6b1c8d7fecb1861ffd6182` | iOS routing, hidden iframe, `/hit` telemetry | 2026-11-05 08:39:20 |
| `frame.html` | 3,186 | `62fd9708c4d651de502ac7aa2524d66bfe83ec081e60b6382343b38f6aeeb5d5` | Gofun-style gate; shared with J.I.N2 | 2026-09-25 08:47:05 |
| `rce_loader.js` | 15,698 | `ef401bdb3c1164e1b30e3e6754a05e7d2f77deee256c209803086a34ac851b49` | iOS18 loader (18.4.0–18.7.2 LIVE) | 2026-10-14 17:02:47 |
| `rce_module.js` | 467,374 | `835b11f9a333d382a17e8006afe9729237f2c65ad25742502e04e2a43d432ad2` | iOS18 module | 2026-10-14 17:02:47 |
| `rce_worker_18.4/18.6/18.7.js` | 49,120 / 612,104 / 1,301,753 | `c531d185…`, `8399c833…`, `72a59132…` | stage-1 workers | 2026-10-10 |
| `rce_module_18.6/18.7.js` | 85 / 222 | `37efaa42…`, `9e1f1778…` | stubs | 2026-09-25 |
| `sbx0_main_18.4.js` | 425,856 | `a5ca944459c08038bfabf7ddbfc6ec2505ef0dc22b987569ed295f7378f30d59` | hidden stage; fetches sbx1 | 2026-09-25 08:47:04 |
| `sbx1_main.js` | 318,348 | `1be07adc4aca0741282a7d1cc442f28d6e7a693d09e42f3214bed81eaa1b2767` | hidden stage; fetches/injects pe_worker; unused `{{LPE_64BITE}}` | 2026-10-02 18:03:10 |
| `pe_worker.js` | 878,811 | `ba3ff8722274748ab8bf6fdaa0bcb8efbe75c0b862099bd11f89c0e3b59f746a` | C2 agent 1.0.56 | 2026-12-23 10:47:07 |
| `index.js` | 47,726 | `65f36adef5e3dbbe2dbd81be62085555d8c629dcde581dd809810801db831346` | iOS<18 Coruna-style loader; token `cecd08aa6ff548c2` | 2026-09-25 08:47:55 |
| 13 SHA-256-named modules | 14,558–164,440 | e.g. `7b843666…` … | iOS<18 WebKit/JSC/WebAssembly exploit stages | 2026-09-25 08:47 |
| `7a7d…0fbb.min.js` | 1,320 | `c46f10963abb667af65d53e9b1d867ae8f8e0243de5ca45dd5ead3931dd61056` | high-entropy 7.862 bits/B blob; role unresolved | 2026-12-17 08:34:14 |

- **No change since 2026-12-24:** all current chain files match `0/` or `2/samples/` byte-for-byte; both hosts identical; pe_worker differs from baseline only in one `WAR_SANDBOX_SPECS` imToken path record; C2 agent version/endpoints unchanged.
- **Capabilities (static):** iOS18 DarkSword chain routes 18.4.0–18.7.2, special-cases 18.1.1->18.6 worker, marks 18.7.3+ patched/out and iOS 19+/26+ no action; no iOS 26 evidence. `pe_worker.js`: keychain/keybag copier; 18 wallet targets (9 `WAR_SANDBOX_SPECS` + Solflare/Tonkeeper/Ronin/MyTonWallet + Bitpie/Coin98/Exodus/Phantom/Uniswap); Telegram/WhatsApp/Notes/photos; embedded keyboard module polling foreground wallet apps and exfiltrating typed content as `reportAppPwd` to `/kbd` via loopback `127.0.0.1:17321` or `/var/tmp/kbd_q`; shell/eval commands; anti-analysis/TLS validation off; debug artifacts `/var/tmp/cysb_fg_*`, `/tmp/keychain_c2_dump.json`, `/tmp/c2_wallet_debug.log`, etc. No Frida/Cydia/jailbreak checks found in retrieved files.
- **iOS<18 branch:** Safari-only, iOS≥13, ≥16 branch, `navigator.webdriver`/IndexedDB/WebSQL/WebGL/RTCPeerConnection checks, WebKit/JSC/WebAssembly exploit artifacts; **no `__CORUNA_*` identifiers, no `/t.js`, no `/statistic/t`, no C2/URL**; Coruna-family attribution is behavioral/public-reporting only (medium confidence).
- **C2 endpoints:** see §4.3; `pe_worker.js` comment references `command.py`/`server.py` at load time (operator tooling leak).
- **Detection:** 29 hash YARA rules, 12 string/structure YARA rules, 23 Sigma, 50 Suricata rules in [detection/](detection/README.md), including supplementary admin/backend rules (see §12).
- **Evidence:** [payload-analysis.md](evidence/derived/payload-analysis.md), `3/evidence/payloads/SHA256SUMS-2026-12-25.txt`, `3/evidence/payloads/payload-manifest-2026-12-25.csv`, `3/detection/`.

### 4.6 Email / sending infrastructure

- **Email is not used.** Across 58 root domains: **0 MX, 0 SPF, 0 DKIM (8 selectors, 17 applicable roots), 0 MTA-STS**; only `99vv89[.]com` has a DMARC record (`v=DMARC1; p=quarantine; adkim=r; aspf=r; rua=mailto:dmarc_rua@onsecureserver.net;`), consistent with a GoDaddy default; `coinexbig[.]com` (J.I.N2) has only a Google site-verification TXT. `sddfgth[.]top` `_dmarc` CNAMEs to `expired.hichina.com`. **[A1]**
- **Actual distribution:** Telegram group link/WebApp (`gepvh` root: `telegram-web-app.js`, `start_param` -> `?id=`; “从群内链接点击进入”), plus adult-video/gambling pages. T1566.002 (spearphishing link) is tagged **unconfirmed/low**; T1566.003 (via service/Telegram) is inferred medium; T1189 drive-by + T1204.001 malicious link/page visit are the observed primary delivery/execution model. No delivery message/group/email was captured.
- **Evidence:** [email-auth-2026-12-25.json](evidence/dns/email-auth-2026-12-25.json), `3/evidence/opsec/email/email-auth-quick-2026-12-25.txt`, `3/evidence/derived/dns-whois.md`.

---

## 5. Infrastructure graph and relationships

![O.E.KI attributed infrastructure graph](infrastructure-graph.svg)

*Full-resolution: [SVG](infrastructure-graph.svg) · [PNG](infrastructure-graph.png) · [Mermaid source](infrastructure-graph.mmd) · [edge table CSV](infrastructure-graph-edges.csv). Layered by role; edge labels show relationship type and STIX confidence. Dashed nodes = adult/gambling injection pages with unresolved ownership; dashed edges = `indicates`.*

**Layering and key paths:**

- **Threat actor / campaign:** `O.E.KI actor` (tracking label, unattributed) -> `O.E.KI campaign` -> clusters (`uses`); campaign/intrusion/actor `attributed-to`; campaign/actor use malware and ATT&CK patterns.
- **Lure layer:** `gepvh` and seven injection sites; all `communicates-with` their delivery host and iframe URL; all `delivers` the DarkSword/Coruna-style chain; `consists-of` domain/URL/cert SCOs.
- **Delivery layer:** `tf`/`ttfs`; cluster `consists-of`; `delivers` three Malware objects; `hosts` 30 payload File SCOs and chain URLs; `communicates-with` chain URL sequence; `resolves-to` CDN edge; `related-to` mirror pair; shell parents control/host delivery.
- **C2 layer:** `c2-domains` -> `c2-ip` (`resolves-to`), shared cert, endpoints; `c2-admin` controls C2 domains/IP/kjd; `c2-kjd` hosts admin; `mal-pe-worker` communicates-with C2; historical `c2-54` related-to IP.
- **Shell/backend:** shell domains control/consist-of backend hosts; backend IPs belong-to AS136907/AS16509; certs/URLs/panels; `95.40.1.80` linked via `ajhsftee.top`/beian and JARM; shared backend GVA/TSDD/MinIO kit.
- **Indicators:** 56 STIX `indicator` objects, each linked `indicates` to its target infrastructure/malware; `iocs.csv` is a view over these; no standalone indicator list.

**SRO coverage (STIX main bundle):** `consists-of`, `communicates-with`, `controls`, `uses`, `hosts`, `delivers`, `indicates`, `attributed-to`, `resolves-to`, `belongs-to`, `related-to` — **897 relationships**; each has `confidence`, `x_admiralty`, `x_evidence_grade`, `x_evidence_refs` and `x_provenance`. Counts: **1,246 objects** (35 infrastructure [5 clusters + 30 nodes], 897 relationships, 56 indicators, 47 X509 certs, 32 files, 45 domains, 27 IPs [24 v4 + 3 v6], 6 ASNs, 41 URLs, 43 ATT&CK patterns, 3 malware, 1 actor/1 intrusion set/1 campaign, 5 TLP markings, 2 extension definitions, 1 identity, 1 report).

**Relationship semantics and examples:**

| Relationship | Meaning in this graph | Example (confidence) |
| --- | --- | --- |
| `consists-of` | cluster -> nodes; node -> domains/IPs/URLs/certs/files; parent shell -> delivery | `cluster-all` -> `cluster-delivery` (92); `del-tf` -> 30 chain files (100); `c2-domains` -> C2 cert (100) |
| `communicates-with` | hidden iframe lure -> delivery; delivery -> chain URL sequence; malware -> C2; C2 -> endpoints | `gepvh` -> `del-tf` (100); `del-tf` -> `/next-chain/frame.html` (92); `mal-pe-worker` -> `c2-domains` (83) |
| `controls` | operator console / shell parents -> managed hosts | `c2-admin` -> `c2-domains`/`c2-ip`/`c2-kjd` (75); `shell-hsykfz` -> `be-hsykfz-main`/`-sha` (83) |
| `uses` | actor/intrusion/campaign -> clusters, malware, ATT&CK patterns | `campaign` -> `cluster-all` (83); `campaign` -> `T1608.004` (100) |
| `hosts` / `delivers` | infra -> files/URLs/malware | `del-tf` hosts `pe_worker.js`/`weifile` (100); `del-tf` delivers `mal-darksword-chain` (100); `gepvh` delivers chain (92) |
| `indicates` | indicator -> target infrastructure/malware | `ind-c2-37ole` -> `c2-domains` (100); `ind-file-peworker-cur` -> `mal-pe-worker` (100); `ind-email-477…` -> `cluster-shell` (75) |
| `attributed-to` | campaign/intrusion -> actor tracking label | `campaign` -> `intrusion` (83); `campaign` -> `actor` (83) |
| `resolves-to` / `belongs-to` | DNS and ASN | `37ole…` -> `3.0.239.81` (92); `3.0.239.81` -> AS16509 (100) |

Full edge list: [infrastructure-graph-edges.csv](infrastructure-graph-edges.csv) (110 key graph edges) and all 897 in STIX. The graph is a view; the STIX bundle is authoritative for node/SCO/SRO membership.

---

## 6. Time, lifetime, churn and migration

### 6.1 Migration timeline

| Date (UTC) | Event | From -> To / Change | Trigger (inference) | Persistent fingerprints / evidence |
| --- | --- | --- | --- | --- |
| 2026-05-20/21 | Initial shell/beian cert batch | dzhkfz/hsykfz/shebvb wildcard+beian certs | Setup | atrustdns; LE DV; beian template/CT-1613; `2/ct`, `0/*.json` |
| 2026-08-04 / 08-16 | wtyubz.top created; wtyubz/sddfgth beian certs | — | Setup / backup | atrustdns; LE; beian template |
| 2026-09-07 | `gepvh[.]com` created + first GTS cert | — | Lure setup | Telegram WebApp; 51.la/Baidu template; iframe; WHOIS |
| 2026-09-25 | Delivery chain staged | root/frame/sbx0/index.js/13 modules; rce_module stubs | Stage capabilities | Shared hashes; LM; JARM; ESA |
| 2026-10-02 -> 10-14 | sbx1, workers, rce_loader/rce_module | — | Chain completion | Shared hashes |
| 2026-10-19/31 | kjd-ptd management certs + asfdgf cert | — | C2/admin preparation | C2 IP; share-dns; LE; `/adm` |
| 2026-10-23 | C2 domains created + first shared cert | — | C2 setup | Shared SAN pair; share-dns; IP 3.0.239.81 |
| 2026-10-29/30 | Baseline collection; C2 IP migration recorded | `54.254.139.54` -> `3.0.239.81` | Proactive rotation (inference) | C2 domains/cert; README |
| 2026-11-05 | Current weifile (`/hit` telemetry); gepvh GTS renewal | `/log.html` -> `/hit?…&k=html` | Operational tuning | Weifile hash; iframe unchanged |
| 2026-11-14 -> 11-20 | Shell wildcard/beian renewals; hsykfz backends + sgx | new backend hosts | Expansion/resilience | atrustdns; beian; GVA/TSDD; Huawei Cloud |
| 2026-11-18 | `hsylc888[.]com` clientHold (separate previous cluster) | — | Unknown | Not O.E.KI; excluded |
| 2026-12-05/06 | beian batch (7 domains); ajhsftee beian cert | — | Renewal/cover | beian template/CT-1613 |
| 2026-12-13 | Shell wildcard renewals (dzhkfz/hsykfz/shebvb/zxcmnbd/wewrt) | — | Proactive renewal | LE YE2; atrustdns |
| 2026-12-17 | wtyubz reactivated; ttfs delivery + shebvb backends + sqcdn + min.js | `tf` primary -> `ttfs` primary (7/8 landings) | Proactive rotation/redundancy | Payload hashes; ETags; JARM; beian/atrustdns |
| 2026-12-22 | C2 shared cert renewal | 2026-10-23 cert -> 2026-12-22 cert | Proactive before expiry | Same SAN pair/IP; LE YR2 |
| 2026-12-23 | pe_worker update | imToken coverage patch | Capability tuning | Hash `ba3ff872…`; C2/version unchanged |
| 2026-12-24 01:17 | sddfgth expiry | active -> lapsed/parked | Cost/expiry or unknown | autoRenew 02:00Z 12-25; expired.hichina.com parking |
| 2026-12-24 12:01 | `0nfbrj…` clientHold (candidate) | active -> suspended | Registrar/abuse | excluded; candidate bundle |
| 2026-12-25 02:00 | sddfgth autoRenewPeriod | parking | Registrar auto-renew | Not campaign service |
| 2026-12-25 15:36–16:15 | Active recon: beian.ajhsftee -> 95.40.1.80; gepvh new Baidu tag; ttfs confirmed; C2 unchanged | — | — | This report |

### 6.2 Node inventory, observation window and lifetimes

**Observation window (applies to every node):** baseline collection 2026-10-29/30; refresh snapshot 2026-12-24 05:00–05:45 UTC; active recon 2026-12-25 15:36–16:15 UTC. Each Infrastructure object’s `active_window` in STIX records this window plus its own `first_seen`/`last_seen`/`status`; the extension also records `churn_role`, `predecessor_ref`/`successor_ref`, `retired_reason`, and `reuse_of_fingerprint` (see [stix/README.md](stix/README.md)).

*Definitions:* `first_seen` = earliest campaign-relevant evidence (purpose-built domain/cert/host creation, or first repo observation for pre-existing shell/landing hosts; adult-domain registration dates are kept on domain SCOs, not used as campaign first_seen); `last_seen` = last confirmed observation (2026-12-25 16:15Z for active; retirement/expiry for retired); lifetime = `last_seen - first_seen`; active nodes right-censored, pre-existing domains left-censored at first repo observation. Full table + CSV: [node-lifetime-metrics-2026-12-25.csv](evidence/derived/node-lifetime-metrics-2026-12-25.csv), [metrics-2026-12-25.json](evidence/derived/metrics-2026-12-25.json).

| Node | Role | First seen | Last seen | Days | Status / churn |
| --- | --- | --- | --- | ---: | --- |
| `gepvh[.]com` | Lure anchor | 2026-09-07 | 2026-12-25 | 109.1 | active / reused |
| `99vv89[.]com` | Injection landing | 2026-10-29 | 2026-12-25 | 57.7 | active / reused |
| `www[.]99vv82[.]com` | Injection landing | 2026-10-29 | 2026-12-25 | 57.7 | active / reused |
| `qyul30[.]com` | Injection landing | 2026-10-29 | 2026-12-25 | 57.7 | active / reused |
| `99jj16[.]com` | Injection landing | 2026-10-29 | 2026-12-25 | 57.7 | active / reused |
| `qyl0016[.]com` | Injection landing | 2026-10-29 | 2026-12-25 | 57.7 | active / reused |
| `99re[.]me` | Injection landing | 2026-10-29 | 2026-12-25 | 57.7 | active / reused |
| `zgg77[.]com` | Injection landing | 2026-12-24 | 2026-12-25 | 1.4 | active / reused |
| `tf[.]dzhkfz[.]cn` | Delivery | 2026-10-29 | 2026-12-25 | 57.6 | active / reused; successor ttfs |
| `ttfs[.]wtyubz[.]top` | Delivery (default) | 2026-12-17 | 2026-12-25 | 8.4 | active / added |
| `dzhkfz[.]cn` | Shell/delivery parent | 2025-07-08 | 2026-12-25 | 535.7 | active / reused |
| `wtyubz[.]top` | Reactivated shell | 2026-08-04 | 2026-12-25 | 143.4 | active / reused |
| `c2-domains` (`37ole`+`ryh0`) | C2 | 2026-10-23 | 2026-12-25 | 63.4 | active / reused |
| `3.0.239.81` | C2 IP | 2026-10-29 | 2026-12-25 | 57.7 | active / reused |
| `kjd-ptd[.]com` | Probable C2 mgmt | 2026-08-20 | 2026-12-25 | 127.6 | active / added |
| `asfdgf[.]kjd-ptd[.]com` | Admin console | 2026-10-31 | 2026-12-25 | 55.2 | active / added |
| `54.254.139.54` | Historical C2 IP | 2026-10-29 | 2026-12-25 | 57.7 | retired / retired (pre-baseline predecessor) |
| `hsykfz[.]cn` | Shell/backend | 2026-05-20 | 2026-12-25 | 219.3 | active / reused |
| `shebvb[.]cn` | Shell/backend | 2026-05-20 | 2026-12-25 | 219.3 | active / reused |
| `zxcmnbd[.]top` | Shell | 2025-10-24 | 2026-12-25 | 427.7 | active / reused |
| `wewrt[.]top` | Shell / sqcdn | 2025-12-24 | 2026-12-25 | 366.7 | active / reused |
| `ajhsftee[.]top` | Shell / beian | 2025-12-18 | 2026-12-25 | 372.7 | active / reused |
| `sddfgth[.]top` | Shell (expired/parked) | 2025-12-24 | 2026-12-24 | 365.0 | retired / retired |
| `119.13.90.233` | hsykfz main backend | 2026-11-16 | 2026-12-25 | 39.5 | active / added |
| `94.74.105.12` | hsykfz sh-a backend | 2026-11-16 | 2026-12-25 | 39.4 | active / added |
| `119.13.125.119` | shebvb main backend | 2026-12-17 | 2026-12-25 | 7.8 | active / added |
| `94.74.125.84` | shebvb sh-a backend | 2026-12-17 | 2026-12-25 | 7.8 | active / added |
| `18.162.152.59` / sgx | Shared AWS host | 2026-11-20 | 2026-12-25 | 35.4 | active / added |
| `95.40.1.80` | beian.ajhsftee host | 2026-12-06 | 2026-12-25 | 18.7 | active / reused |
| `sqcdn[.]wewrt[.]top` | CDN/edge/default | 2026-12-17 | 2026-12-25 | 8.3 | active / added |

### 6.3 Metrics

| Metric | Value | Basis / caveat |
| --- | --- | --- |
| **Median active node lifetime** | **57.7 days** | 28 active modeled nodes; right-censored at 2026-12-25; median 57.68, mean 116.72, range 1.4–535.7 days |
| **Median retired node lifetime** | **365.0 days** | `sddfgth[.]top` (2025-12-24 -> 2026-12-24); `c2-54` retirement date unknown (pre-baseline), excluded |
| **Churn rate (additions:retirements, 2026-11-06 -> 2026-12-25)** | **9 : 1 = 9.00** | 9 added modeled nodes vs 1 in-window retirement (`sddfgth`); including pre-baseline retired `c2-54` -> **9 : 2 = 4.50** |
| **Cross-batch fingerprint reuse rate** | **9/9 = 100%** of added nodes reuse ≥1 stable fingerprint from an earlier batch; per-fingerprint: delivery payload 2/2; C2 cert SAN 2/2; atrustdns provider 7/7; beian template/CT-1613 7/7; LE DV web tier 100%; JARM/JA3S C2+dedicated backends+95.40.1.80 20/20; GVA/TSDD/MinIO kit 2/2 pairs; hidden iframe 8/8 | see [metrics-2026-12-25.json](evidence/derived/metrics-2026-12-25.json) |
| **Migration pattern** | **Rolling replacement with parallel redundancy**, not bulk; ASN/hosting provider retained | Delivery rotated 7/8 landings while tf kept for gepvh; C2 IP/domains retained, cert renewed; backends replaced via new shell hosts; shell domains renewed in waves; payload unchanged except minor patch |

**Negative/limited findings:** with only 24–48 h between refresh and active recon, we cannot estimate actor-level churn per day or long-term domain lifetime; right-censoring dominates. No trend beyond the observed window is extrapolated. `sddfgth` is in registrar auto-renew/parking, not a confirmed operator retirement decision; `c2-54` retirement date is unknown.

---

## 7. Stable vs volatile characteristics and attribution bridges

| Layer | Stable characteristics (cross-infrastructure clustering / attribution) | Volatile characteristics (replaced on migration) |
| --- | --- | --- |
| Domains/registration | Shared registrant email `477454251@qq[.]com` (dzhkfz/hsykfz/shebvb); registrant companies and secretary address/CT-1613; atrustdns NS pairs; naming `back-main`, `back-sh-*`, `file-sh-*`, `admin-*`, `beian`, `xzt`, `ymx-*`; `wtyubz`/`sddfgth`/`wewrt` same-second/paired registration fingerprints; SevenX LLC for `gepvh`; Gname for C2 | Specific domains and subdomains; apex/new hostnames; individual registrant companies; TLD choice; historic `back-*`/`ymx-*` labels |
| DNS | atrustdns provider (aoraki/caribbean or brooks-range/nasser); share-dns provider for C2/kjd; Cloudflare for adult landings; HiChina/expired parking | Exact IPs, NS hostname pairs, CDN/ESA anycast addresses, A/AAAA records, CNAME parking target |
| Certificates | Let’s Encrypt DV automation (YR/YE, ~90-day); coordinated batch timing; shared C2 SAN pair; wildcard/beian naming; beian cert SAN pattern; C2 shared cert issuance chain | Certificate serials, fingerprints, exact validity; per-domain landing certs (GTS/LE mix); replaced certs |
| Hosting/network | AWS ap-southeast-1 for C2; Huawei Cloud HK for backends; Alibaba Cloud ESA for delivery; Sharktech shared for adult origins; ASN/provider preferences | Individual IPs (3.0.239.81, 119.13.90.233, etc.), cloud instance, CDN edge IPs, origin shared IPs |
| C2 framework/protocol | `pe_worker.js` C2 agent 1.0.56; endpoints `/beacon`,`/result`,`/kbd`,`/war`,`/p`,`/u`,`/a`,`/event`,`/nb`,`/api/tg/t`,`/api/wp/t`; HTTP/1.0 POST over TLS; iOS 18.5 UA; TLS validation disabled; `C2_CHANNEL_CODE`; `reportAppPwd`; loopback 17321 | C2 domain/IP, certificate, channel code, kjd/asfdgf hostname, optional admin path |
| Delivery/kit | `weifile`/`next-chain` naming; Gofun-style frame gate; `rce_worker_18.x`/`sbx0`/`sbx1`/`pe_worker` layout; `index.js`+13 hashed modules; `cecd08aa6ff548c2`; `/hit?t=…&k=html`; channel regex; hidden iframe snippet | Delivery hostnames (`tf`<->`ttfs`), min.js hash, exact payload hash after update, channel code, file timestamps |
| Panels/backends | GVA 9,808 B build; TSDD SPA assets `index-3fd1219c.js`/`vue-85c3a2bb.js`/`style-db754563.css` + `tsdd-config.js`; MinIO + MySQL + Go/Gin + nginx service stack; `admin-main`/`back-main`/`admin-sh-a`/`back-sh-a`/`file-sh-a`/`sgx` naming; C2/backend/beian JARM `3fd3fd…7cf06b` + JA3S `15af977c…` | Specific backend IPs, hostnames, certs, MinIO buckets, admin UI captcha, instance IDs |
| Lure/application | `gepvh` Telegram WebApp template + 51.la `KnfWIDz6…` + Baidu `33efb4c1…`/`335d2e54…`; 7 adult pages’ shared hidden-iframe snippet; adult-network 久久热/青娱乐/YJizz templates | Landing domain/URL/path, page text/video ID, ad blocks, analytics IDs for adult sites, mirror domains |

**Explicit attribution bridges (what actually links nodes to the campaign):**

1. **Iframe + channel overlap** — `gepvh`/7 landings -> `tf`/`ttfs` weifile URL (`channel/O.E.KI`); direct, A1. This is the strongest bridge for lure nodes; it does not prove ownership of adult sites.
2. **Byte-identical payload/ETag/Last-Modified** — `tf` and `ttfs` share every chain file; proves common origin/delivery rotation (A1).
3. **Shared C2 certificate SAN + IP + endpoints** — `37ole`/`ryh0` on one cert; both -> `3.0.239.81`; pe_worker hardcodes 37ole; admin console on same IP; kjd-ptd -> asfdgf -> same IP (A1/A2).
4. **C2/backend/beian JARM `3fd3fd…` + JA3S `15af977c…`** — 20 hosts across C2, four dedicated backend IPs and `95.40.1.80`/`beian.ajhsftee.top` (A1 values; B2 stack-family inference). Strongest *unexpected* bridge to `95.40.1.80`; not found on `sgx`, `sqcdn`, adult landings or `dkj84`.
5. **Beian template + address CT-1613 + ICP/company set + atrustdns + registrant email** — links `dzhkfz`, `hsykfz`, `shebvb`, `wzx`/`zxcmnbd`, `wewrt`, `wtyubz`, `ajhsftee`, `sddfgth` and `95.40.1.80` (A1/A2). Shared address/agency is a batch-shell bridge; company/ICP names alone are not operator identity.
6. **Shared backend build assets** — GVA UI + TSDD assets + MinIO console between hsykfz and shebvb pairs (A1); combined with shell-domain/WHOIS/beian links, ties backends to the shell cluster (B2). TSDD generic origin caveat applies.
7. **Shared registrant email/NS** — `477454251@qq[.]com` and atrustdns across three `.cn` shells; note also on `zqykfz.cn` (excluded; shared agency contact).

**Non-bridges (explicitly not used for attribution):** adult-network favicons (`522bd317…`, `2784a306…`, `3bcedd39…`), adult titles/cnzz/51.la IDs/ad domains; Cloudflare JARM `27d40d…` and ESA JARM `40d40d…`; Let’s Encrypt DV alone; atrustdns/share-dns alone; `gepvh` 51.la/Baidu IDs (unique to gepvh, not shared with other nodes); generic Baota/GVA/TSDD/MinIO templates alone; Cloudflare/ESA edge IPs; shared hosting IPs.

---

## 8. Attribution evidence chain (reproducible pivot path)

Each step lists the pivot, source, method/time, evidence and confidence. Commands shown are illustrative (targets defanged for safety; raw evidence was collected against actual values).

**A. From `0/49646-video.html` to the delivery chain and C2 (primary path).**

1. **Repo anchor -> live page.** Read `0/49646-video.html`; fetch live `https://gepvh[.]com/49646/video.html` (GET, iPhone UA, 2026-12-25 15:51Z). Both contain hidden iframe `https://tf[.]dzhkfz[.]cn/channel/O.E.KI/weifile/weifile.html`. Live page adds Baidu tag `335d2e54…`; iframe unchanged. Evidence: `0/49646-video.html`, `3/evidence/opsec/lure/...`; A1, 100.
2. **Anchor root -> Telegram distribution.** GET `https://gepvh[.]com/` (15:50Z): `telegram-web-app.js`, `start_param`, Chinese “open in Telegram” gate. Infers Telegram group-link distribution; no email MX/SPF. Evidence: `3/evidence/http/lure/pages/gepvh_root.html`; A1 for code, B3 for actual message delivery; 100/75.
3. **Iframe -> delivery pair.** Fetch iframe URL on `tf` and `ttfs` (15:42–15:52Z): weifile 2,619 B `cbd2c4cd…`; both hosts identical; `Server: ESA`; `/channel/X.Y.ZZ/...` also returns it (no channel validation); plain HTTP same. Evidence: `3/evidence/derived/http-lure.md`, `3/evidence/payloads/`; A1, 100.
4. **Weifile -> frame -> loader/workers.** Follow `/next-chain/frame.html?c=O.E.KI` -> `rce_loader.js` -> `rce_worker_18.{4,6,7}.js` -> `sbx0_main_18.4.js` -> `sbx1_main.js` -> `pe_worker.js`; hashes match baseline (`0/`, `2/samples/`). Evidence: [payload-analysis.md](evidence/derived/payload-analysis.md); A1, 100.
5. **pe_worker -> C2 config.** Static analysis: `C2_BEACON_URL = https://37ole7no82xtgse[.]icu/beacon`, `C2_RESULT_URL = .../result`, `HQ_API_BASE = https://37ole7no82xtgse[.]icu`, `/kbd`, `/war`, `/p`, etc.; `C2_AGENT_VERSION = 1.0.56`. Evidence: `2/samples/pe_worker_2026-12-23.js`, `3/evidence/payloads/`; A1, 100.
6. **C2 domain -> IP -> cert.** DoH/dig: both C2 domains -> `3.0.239.81`; PTR AWS Singapore; TLS: shared LE YR2 cert `49:B6:E8:…:60:CF`, serial `055BE2…0856`, SAN both C2 names; old cert 2026-10-23; CT confirms renewal 2026-12-22. Evidence: `3/evidence/derived/dns-whois.md`, `3/evidence/tls/`, `2/ct/`; A1, 100.
7. **C2 IP -> admin console.** Reverse name/IP: `asfdgf.kjd-ptd[.]com` A -> `3.0.239.81`; GET `/` -> `/adm` -> `/adm/login`; CSS `--coruna/--ds/--ios18/--sdk` + shell/wallet/locked classes. Evidence: `3/evidence/opsec/c2/`; A1 for pages, B3 for control semantics; 100/75.
8. **Admin host -> kjd domain -> C2 management.** `kjd-ptd[.]com` WHOIS 2026-08-20 Gransy, share-dns; certs 2026-10-19 (`back-sh-d`/`file-sh-d`/`merww-sh-d`) and 2026-10-31 (`asfdgf`); apex/historical no A; C2 IP default cert is `asfdgf`. Evidence: `2/whois-2026-12-24.txt`, `3/evidence/tls/`, `3/evidence/derived/dns-whois.md`; A1 for DNS/cert, B2 for role; 92/83.
9. **C2 IP -> shell/backend cluster (via attribution bridges).** `kjd-ptd.com` shares share-dns provider with C2; shell cluster linked by WHOIS email/atrustdns/beian; `hsykfz`/`shebvb` backends share JARM/JA3S with C2 and `95.40.1.80`; `beian[.]ajhsftee[.]top` (tracked shell domain) -> `95.40.1.80`; `beian` template/CT-1613 matches other shells. Evidence: `3/evidence/derived/lead-notes.md`, `3/evidence/derived/http-c2-backend.md`, `3/evidence/derived/dns-whois.md`, `3/evidence/opsec/beian/summary.md`; A1/A2; 92/83.

**B. Shell/beian bridge (connects supporting domains and backends to the same operation).**

1. `dzhkfz[.]cn` is the parent of delivery host `tf.dzhkfz.cn` and a baseline tracked shell. Its `beian` page (8584 B) shows 随州市东健电子商务有限公司, ICP `鄂ICP备2025164968号-1`, address CT-1613.
2. WHOIS: `dzhkfz[.]cn`, `hsykfz[.]cn`, `shebvb[.]cn` share registrant email `477454251@qq[.]com` and atrustdns; cert history shows coordinated wildcard/beian issuance (2026-05, 2026-10/11, 2026-12).
3. `beian` pages for `hsykfz`, `shebvb`, `wewrt`, `wtyubz`, `zxcmnbd`, `ajhsftee` all show the same 8.5 KB template + CT-1613 address; different company/ICP. `beian[.]wtyubz[.]top` company 天津市余建科技有限公司 matches ICP lead `津ICP备2023008896号-12`.
4. Backend hosts: `admin-main`/`back-main` GVA UI; `admin-sh-a` TSDD; `back-sh-a` API; `file-sh-a` MinIO; `sgx` default; all on hsykfz/shebvb subdomains with cert SANs and DNS matching; JARM/JA3S matches C2 group.
5. `beian[.]ajhsftee[.]top` -> `95.40.1.80`: new resolution, same beian template/CT-1613; old diagrams listed `95.40.1.80`; JARM/JA3S match C2/backend group (20/20).

**C. Lure network bridge (inclusion vs exclusion).**

1. Seven adult/gambling pages each directly serve `https://ttfs[.]wtyubz[.]top/channel/O.E.KI/weifile/weifile.html`; direct iframe overlap => included as injection/lure nodes (A1).
2. Their shared adult-network favicon/template/ad domains group them into separate adult clusters (久久热 4, 青娱乐 2, YJizz 1); these shared adult features are **not** O.E.KI attribution bridges and do not extend the graph to other adult domains.
3. `gepvh` is separate from the adult clusters (unique Telegram template/analytics; no shared favicon), linked to the chain only by its own hidden iframe to `tf` and the O.E.KI channel. `gepvh`'s purpose-built template/Telegram WebApp + registration supports operator-aligned lure inference (B2), not proof of actor identity.

**Attribution conclusion.** The evidence supports a single operational cluster using O.E.KI channel/campaign infrastructure (`intrusion-set`/`threat-actor` tracking labels) with high confidence for the delivery/C2/backend/shell graph and unresolved ownership for seven adult landing sites. No named threat actor is established. Public reporting conflicts/context are retained (§9.3); no unilateral rewrite is made.

---

## 9. Confidence, evidence grades, conflicts and unresolved attribution

### 9.1 Claim-level confidence

| Claim | Evidence grade | Admiralty | STIX conf. | Basis / caveat |
| --- | --- | --- | ---: | --- |
| `gepvh` page live; hidden iframe; root Telegram WebApp; page adds Baidu tag | direct observation | A1 | 100 | Live fetch + diff; screenshot; root HTML |
| `gepvh.com` purpose-built/operator-aligned | multi-source inference | B2 | 83 | Creation date, SevenX, single-video Telegram template, iframe; no ownership proof |
| 7 adult/gambling pages carry hidden O.E.KI iframe | direct observation | A1 | 100 | Server-rendered HTML across 7 UA profiles; all 7 |
| 7 adult sites ownership/compromise hypothesis | conflicting | B2/C3 | 67–83 | Repo says 99re/zgg77 not attacker-owned; recon shows template injection/purpose-built; unresolved |
| Delivery hosts byte-identical/common origin; no channel validation; plain HTTP | direct observation | A1 | 100 | 16/16 body pairs; ETags; 30 hashes; wrong-channel test; HTTP 200 |
| DarkSword iOS18 chain, hidden sbx stages, C2 endpoints, pe_worker 1.0.56 | direct observation + static | A1 | 100 | Full static diff vs repo; both hosts |
| iOS<18 Coruna-style package (index+13 modules+min.js), no internal C2 | direct observation + static inference | A1/B2 | 92 | Hashes/LM; obfuscated modules; no C2 strings; family attribution behavioral/public only |
| External Coruna C2/telemetry | unconfirmed | F6 | 8–35 | Not found; `?e=` 403; no claim |
| `asfdgf` `/adm` operator console; CSS Coruna/DarkSword themes | direct observation | A1 | 100 | Login page/CSS; role inference B2 |
| `asfdgf`/`kjd-ptd` control C2 domains/IP | single-source inference | B3 | 75 | Same IP, default cert, /adm; no login |
| Shell cluster regex/beian/CT-1613/WHOIS email | direct observation + multi-source | A1/A2 | 92–100 | 7 beian pages, WHOIS, CT, DNS |
| `95.40.1.80` belongs to shell/beian layer | direct + JARM + historical | A2/B2 | 83–92 | beian page, cert, JARM/JA3S, old diagram |
| Backend panel roles (GVA/TSDD/MinIO/API) | direct responses/assets + inference | A1/B2 | 83–100 | HTTP bodies, JS assets, service banners; no auth |
| TSDD/GVA templates are operation-managed backend kit | multi-source inference | B2 | 83 | Shared assets across pairs; template may be repurposed/generic |
| T1566.002 phishing link | unconfirmed | C3 | 35 | No email/message; Telegram WebApp indicates link sharing |
| T1566.003 via service (Telegram) | single-source inference | B3 | 75 | Root gate says “from group link”; actual message not captured |
| C2/backend/beian JARM match | direct observation | A1 | 100 | Measured; stack-family evidence, not actor-unique alone |
| Named actor attribution | not established | — | — | No public report names O.E.KI infrastructure; tracking construct only |

### 9.2 Conflicting evidence (presented side by side; no silent selection)

1. **Adult landing ownership.** *Evidence A (repo):* `2/iocs-2026-12-24.csv` marks `99re[.]me` and `zgg77[.]com` “Not attacker-owned; do not block whole site without verification”; `2/ANALYSIS.md` calls them long-standing adult/entertainment sites. *Evidence B (active recon):* hidden iframe is server-rendered in the page template (not a client-side widget), shared across 7 sites, present for all UAs; all seven are adult/gambling properties with shared templates/favicons/ad domains and no legitimate business content; this is more consistent with an operator-aligned adult network or server/template-level compromise than isolated compromises. *Resolution:* unresolved. Both are included as lure/injection nodes **only** because of the direct O.E.KI iframe; `99re`/`zgg77` remain watchlist-only for blocking; no adult-network fingerprint is used as an O.E.KI attribution bridge.
2. **“Pornographic” vs placeholder video.** *A:* Page title, adult-video/gambling templates, screenshots and poster are adult/NSFW; repo calls them adult-video/entertainment pages. *B:* HTML comment says the video is a Big Buck Bunny public test placeholder; the video body was not downloaded/viewed, and legal “pornographic” status depends on jurisdiction. *Resolution:* use “adult-video/gambling lure”; state media content not formally classified; do not quote the placeholder claim as fact.
3. **`sddfgth` lapsed vs active.** *A (refresh):* expiry 2026-12-24 01:17:35Z; no A/NS. *B (active):* autoRenewPeriod, expiry 2027-12-24, CNAME expired.hichina.com parking IPs, HTTP timeouts. *Resolution:* not serving campaign content; registrar auto-renew/parking; operator intent unknown.
4. **`hsylc888[.]com` “previous cluster”.** Baseline diagrams linked it via “类似” to the J.I.N2/older landing group; refresh carried it in tracked scope; no shared O.E.KI cert/IP/NS-pair/channel/payload/analytics; clientHold. *Resolution:* excluded from main graph as a previous/separate cluster candidate; not used for O.E.KI attribution.
5. **Public attribution conflict.** GTIG/Kaspersky/VirusTotal/Ohey describe a leaked/resold DarkSword/Coruna ecosystem with multiple operators (UNC6748/PARS Defense/UNC6353; Globalso/REC ADM/L.A.OJ etc.). None of the public reports reviewed names O.E.KI domains, certs, analytics IDs or IPs. *Resolution:* retain O.E.KI as an unattributed tracking label; do not map to a named group; no stronger conflicting evidence for this specific chain was found. New candidate `trxusdtvip`/`cbo38`/`ayxpg`/`i9top` etc. are recorded as separate deployments, not as conflicts with O.E.KI attribution.
6. **`ayxpg`/GhostWave 26.x lab.** URLScan metadata records `https://207.2.122.86:8443/` title `DarkSword 管理后台` and a 46 KB loader with GhostWave 26.x routes, fresh certs/WHOIS on 2026-12-25; no shared O.E.KI artifacts. *Resolution:* high-priority **unattributed candidate**; not merged; monitor for infrastructure convergence (share-dns/Gname? not observed).
7. **`beian` company/ICP names.** Shared address/agency (`CT-1613`) and identical template suggest batch shell registration; legal entities/ICP filings are not proof of operator identity and may be borrowed/fraudulent. No legal attribution made.
8. **`sqcdn`/`sgx` roles.** `sqcdn` is ESA edge to a BT default page; `sgx` is a shared AWS host with unrelated co-tenants. *Resolution:* keep in graph as shell-cluster supporting nodes with medium/low attribution; `sgx` hostname watchlist only, IP not blocklisted; `sqcdn` watchlist; do not attribute co-tenant content.

### 9.3 Unresolved attribution / open questions

- Coruna-style C2/telemetry endpoint(s) — unconfirmed.
- Actual use/ownership of TSDD “IM operations console” and GVA admin by the actor — role inferred from shared shell/beian/cert and C2-cluster JARM; no authenticated observation.
- Ownership of seven adult/gambling landing sites — unresolved.
- Whether `95.40.1.80` is a newly commissioned host or reused old carrier host — old diagram lists the IP; beian page template/company updated; both supported; role (beian only) confirmed, history speculative.
- Whether `trxusdtvip`, `cbo38`, `ayxpg`, `i9top`, `trx1.lol` are same operator/reseller or unrelated operators — insufficient evidence; excluded.
- Whether `hsylc888[.]com` was an earlier O.E.KI deployment — insufficient evidence; excluded.
- Whether `wtyubz` reactivation and `ttfs` rotation were driven by blocklisting/exposure — no direct evidence; trigger inferred proactive/redundancy.

---

## 10. Unattributed candidates and exclusion reasons

**Rule applied:** none of these share an O.E.KI C2 domain, C2 IP `3.0.239.81`, backend IP, delivery host/cert, channel `O.E.KI`, hidden-iframe target, weifile/pe_worker hash, or O.E.KI analytics ID. They are excluded from the main graph and from the main STIX bundle; a separate [STIX candidates bundle](stix/oeki-unattributed-candidates-bundle-2026-12-25.json) (131 objects, **0 `uses`/`attributed-to`/`indicates` links to O.E.KI**) records them with exclusion reasons. Full analysis: [unattributed-candidates-2026-12-25.md](evidence/derived/unattributed-candidates-2026-12-25.md), [ct-osint.md](evidence/derived/ct-osint.md).

| Candidate / cluster | Status 2026-12-25 | Why excluded from O.E.KI main graph | Priority |
| --- | --- | --- | --- |
| **J.I.N2** (`jx9adrpc5z8094di7[.]net`, `kfsdljlows[.]com`; channels J.I.N2/B.A.IL/H.E.I8/J.U.N5/X.H.X2/D.I.TE/L.V.22; landings `unlockbrieff[.]com`, `coinexbig[.]com`, `claim-eth.test6688.net`, etc.) | Active delivery/C2; own 789,245 B pe_worker `0175ff21…`; landing origin rotated to `64.90.30.192` (AS979) | Separate deployment/C2/payload/cert/channel; no shared O.E.KI artifacts. Real-time dynamic analysis in `2/ANALYSIS.md` identifies it as separate. | High (separate tracking) |
| **trxusdtvip** (`trxusdtvip[.]com`/`.vip`, IP `8.216.40.189`) | Active; channel 8.X.6Q; C2 `trxusdtvip[.]vip`; own pe_worker 879,862 B `428f2d63…`; 3 compromised sites verified 12/24 | No shared O.E.KI cert/IP/NS-pair/channel/C2/payload; weak ecosystem overlap only: Gname registrar, share-dns provider (A5/B5 vs A11/A12/A6), same kit/protocol/iframe style. Closest overlap; follow up, do not merge. | High (follow-up) |
| **trx1.lol** (`trx1.lol`, `trx3.lol`, `meetyou.lol`, `38.55.252.131`) | Active; registered 2026-12-21; iCloud lure + `/assets/rce_loader.js` (35,562 B) with `rce_worker_26.js`/`rce_module_26.js` (iOS 26-capable); URLScan 12/25 | Separate active iOS 26-capable deployment; Cloudvalley MY IP; no weifile/O.E.KI strings/cert/NS; distinct from O.E.KI (which stops at iOS 18.7.2). | Medium |
| **cbo38** (`cbo38[.]org`, channel U.G.PX; related xso55088/89, 4k57, 65tao, cc73, cd9emg, hakk75, hlwi17) | Active; own C2 `cbo38[.]org`; pe_worker 879,802 B `28e4cfdc…` | Own C2/payload/channel/cert; kit/route/statistic-family only; no O.E.KI overlap. | Medium |
| **ayxpg / GhostWave lab** (`ayxpg[.]com`, `admin.ayxpg[.]com`, `im/meeting.ayxpg[.]com`, `207.2.122.86`; URLScan `:8443` title `DarkSword 管理后台`) | Active; fresh LE+Sectigo certs and WHOIS 2026-12-25; 46,436 B loader `5e42091d…` with Coruna/DarkSword/GhostWave 26.x routes + exfil `:8082` | Separate GhostWave/DarkSword lab/console; no shared O.E.KI cert/IP/NS-pair/channel/C2/analytics; no connection to `:8443` or `/api/*` made. | High (separate node) |
| **i9top cluster** (`i9top[.]com` + vmt/qfz/hgp/brk/ndswj; `xingxingyouxi[.]com`; `songsongwang[.]com`) | Active; 7 new LE certs 2026-12-24/25 covering 15 new hostnames; URLScan weifile-filename hits | Same-kit-adjacent lure/router cluster; no O.E.KI strings/certs/hosts; chain unverified. | Medium |
| **Globalso / Z.M.LI** (`scriptcachehub[.]com`, `cloudfff[.]com`, `typescripthub[.]com`; adm/aj/qd hosts) | Active; own weifiles (4.2–4.3 KB), own chain, channels Z.M.LI/A.M.GX/P.X.KZ/E.Z.AZ; CF NS CHAD/NADIA; compromised sites verified | Separate operator/campaign; public Ohey attribution to Globalso/REC ADM family; no O.E.KI overlap. | High (separate) |
| **L.A.OJ tenants** (`woyao1688[.]top`, `auuabuub[.]top`, `abcmakemoney8[.]com`, `9ncqaz4ofzqaup7[.]icu`) | Active/partial; `woyao` uses atrustdns huron/tyree (same provider, different pair); `auuabuub` hidden iframe L.A.OJ | Adjacent tenant cluster; no shared O.E.KI cert/IP/NS-pair/channel/C2/payload. | Medium |
| **f3dlv** (`f3dlvbk5edo5s57[.]icu`, bflcios.cc, lx4…, oskal2.cc; channel Q.J.09) | CF 522 | Exact Cloudflare NS pair COLEMAN/YOLANDA = same as J.I.N2 (possible J.I.N2 account link), not O.E.KI. | Low/medium |
| **0nfbrj** (`0nfbrjhtnxogiho[.]icu`, pdacas…; channel R.A.UA) | `clientHold` 2026-12-24 12:01Z; NS suspended-domain.com; NXDOMAIN | Suspended candidate; no O.E.KI overlap. | Low |
| **supleaderkim** (`supleaderkim[.]click`, `182.16.54.20`; PBMP2E; thumbmark.js) | Active/gated | Adjacent gated deployment; no O.E.KI overlap. | Low |
| **asdf3** (`asdf3[.]xyz`, `104.238.141.119`; 8TZ41S) | Unclear/timeouts | Adjacent; no O.E.KI overlap. | Low |
| **seddatao** (`seddatao[.]shop`, `seddatat[.]shop`, `managerdata[.]shop`, `1fz5rysiddcwml8[.]icu`, `156.254.20.148`; V.L.X9) | Active | Adjacent cluster; shared cert SANs; no O.E.KI overlap. | Low |
| **solidgatedomain** (`solidgatedomain[.]com`, `egiftcenter[.]com`) | NXDOMAIN; NS moved to ezydomain; VT attributes to different operator | Separate operator; no O.E.KI overlap. | High (exclude) |
| **aeg-apim** (`aeg-apim-prd-001.azure-api.net`, `20.13.41.108`; iOS26/27 kit paths) | Unknown/staging; newest 100 scans are automated fuzzing (`method=api`) | No O.E.KI strings/cert/IP; bodies unavailable; no evidence of operational iOS26 chain or O.E.KI link. | Low |
| **hsylc888** (`hsylc888[.]com`, c2/admin/www) | clientHold since 2026-11-18; NXDOMAIN | Previous cluster; no shared O.E.KI cert/IP/NS-pair/channel/payload; excluded. | High (exclude) |
| **baoz3** (`baoz3[.]top` + dead ELB CNAME) | NXDOMAIN/dead | Dead legacy landing; no O.E.KI overlap. | High (exclude) |
| **dkj84** (`dkj84dkfgljf74[.]vip`, `156.225.81.133`) | Live 89,116 B `热文资讯`; TrustAsia cert with 46 SANs (`*-ai.com`/typosquats); no O.E.KI iframe/chain | Legacy/inactive shared-host landing; not O.E.KI. | High (exclude) |
| **zqykfz** (`zqykfz[.]cn`) | No A; different registrant company; standard Alibaba NS; app/CDN subdomains | Shares registrant email `477454251@qq[.]com` only; shared agency contact, not campaign infra. | Low |
| **gklate** (`gklate[.]cn`) | No A; different registrant/NS; ICP lead only | No technical link; not campaign infra. | Low |
| **Generic adult/gambling mirror & ad network** (`99re[.]com`, `99re[.]eth[.]limo`, `99jj54[.]com`, `99jj34[.]com`, `gdh288[.]com`, `fcw1[.]site`, `gc11mzg[.]lol`, `pp[.]vpp55[.]com`, `qxx556[.]com`, `zzn44[.]com`, other 久久热/青娱乐/YJizz sites) | Active | These do **not** directly carry the O.E.KI iframe; shared adult-network templates/favicons/cnzz/51.la/ad domains are **not** O.E.KI attribution bridges. Included only as excluded candidate context; no blocklist recommendation. | High (exclude) |
| **Shared hosting/CDN and co-tenants** (Cloudflare/ESA edge IPs; `18.162.152.59` co-hosted names like `futuregold.xyz`, `kejidaworker.com`, `ty1026.com`; `64.32.9.195`/`170.178.180.235` default vhosts) | Active/shared | Shared infrastructure; attribution to O.E.KI would be false positive. Only specific victim/injection hostnames or hostnames with shared certs are in main graph; IPs are watchlist-only. | High (exclude) |

---

## 11. Indicator lists — blocklist vs watchlist

All atomic indicators are STIX `indicator` objects linked via `indicates` SROs to their target infrastructure/malware (and through it to campaign/actor); the tables below are a **view** of those linked objects (same IDs; machine-readable [iocs.csv](iocs.csv), full patterns in STIX). No indicator is presented detached from the upper graph. Deduplication: indicators are unique on `value+type`; overlapping domains/subdomains are merged under one Infrastructure object with `aliases`; all sources/first-last-seen are retained in STIX/CSV. **Human values are defanged; machine files keep actual values.**

### 11.1 Blocklist (directly blockable — 39 indicators)

*Applies to network/DNS/HTTP controls, EDR/file controls, or hash-based detection. Caveats: cloud IPs (`3.0.239.81`, `95.40.1.80`, backend IPs) must be blocked with review/expiry because AWS/Huawei may reassign; `gepvh`/shell domains may be sinkholed/taken down; file hashes are exact-match; URL patterns are high-FP if used alone.*

| Indicator ID (STIX) | Type | Value / pattern (defanged) | Indicates -> target (STIX) | Conf. / Admiralty |
| --- | --- | --- | --- | --- |
| `indicator--ab44b4c6…` | domain | `[domain-name:value = '37ole7no82xtgse[.]icu']` | O.E.KI C2 domains 37ole7no82xtgse.icu + ryh0o60i5lem3xs.icu (`infrastructure--be0c0c38…`) — Hardcoded C2 in pe_worker.js; shared-SAN with ryh0; block DNS/SNI/HTTP Host. | 100 / A1 |
| `indicator--ec137fe4…` | domain | `[domain-name:value = 'ryh0o60i5lem3xs[.]icu']` | O.E.KI C2 domains 37ole7no82xtgse.icu + ryh0o60i5lem3xs.icu (`infrastructure--be0c0c38…`) — Not referenced in payload code; SAN alternate on shared C2 cert; resolves to same C2 IP. Block defensively. | 92 / A2 |
| `indicator--5b81bbce…` | domain | `[domain-name:value = 'asfdgf[.]kjd-ptd[.]com']` | asfdgf.kjd-ptd.com operator admin console (/adm) (`infrastructure--16621eaf…`) — Resolves to C2 IP; /adm TOTP-protected operator console. | 100 / A1 |
| `indicator--5195759b…` | domain | `[domain-name:value = 'kjd-ptd[.]com']` | kjd-ptd.com probable C2 management / shell domain (`infrastructure--335686b6…`) — Apex non-resolving; block apex + subdomains; link to C2 strong, exact role inferred. | 100 / A1 |
| `indicator--aefbc9b5…` | domain | `[domain-name:value = 'tf[.]dzhkfz[.]cn']` | tf.dzhkfz.cn O.E.KI delivery host (`infrastructure--748dd589…`) — Active O.E.KI chain delivery; HTTPS and plain HTTP. | 100 / A1 |
| `indicator--dcfbc81d…` | domain | `[domain-name:value = 'ttfs[.]wtyubz[.]top']` | ttfs.wtyubz.top O.E.KI delivery host (reactivated wtyubz shell) (`infrastructure--ecf72826…`) — Current default O.E.KI delivery for 7/8 landing pages; HTTPS and plain HTTP. | 100 / A1 |
| `indicator--2fb08e24…` | domain | `[domain-name:value = 'dzhkfz[.]cn']` | dzhkfz.cn shell-company / delivery parent domain (`infrastructure--0fd16be9…`) — Adversary shell-company domain; block apex + subdomains (CDN edge is shared; block hostnames, not edge IPs). | 100 / A1 |
| `indicator--d1b43f66…` | domain | `[domain-name:value = 'wtyubz[.]top']` | wtyubz.top reactivated shell-company / delivery parent domain (`infrastructure--ee510d2b…`) — Reactivated shell-company domain; parent of ttfs delivery and beian; block apex + subdomains. | 100 / A1 |
| `indicator--37f2f7cb…` | domain | `[domain-name:value = 'hsykfz[.]cn']` | hsykfz.cn shell-company / backend cluster (`infrastructure--fb6a7092…`) — Shell-company domain with GVA/TSDD/MinIO/MySQL backend subdomains. | 100 / A1 |
| `indicator--86d570cc…` | domain | `[domain-name:value = 'shebvb[.]cn']` | shebvb.cn shell-company / backend cluster (`infrastructure--ae49510a…`) — Shell-company domain with GVA/TSDD/MinIO/MySQL backend subdomains. | 100 / A1 |
| `indicator--03991c2c…` | domain | `[domain-name:value = 'zxcmnbd[.]top']` | zxcmnbd.top shell-company domain (`infrastructure--d02b15fe…`) — Shell-company domain; beian page only observed 2026-12-25; block as supporting domain. | 92 / A2 |
| `indicator--7e0d128f…` | domain | `[domain-name:value = 'wewrt[.]top']` | wewrt.top shell-company domain / sqcdn (`infrastructure--eff7ee82…`) — Shell-company domain; beian + sqcdn; block as supporting domain. | 92 / A2 |
| `indicator--ece51cfc…` | domain | `[domain-name:value = 'ajhsftee[.]top']` | ajhsftee.top shell-company domain / beian on 95.40.1.80 (`infrastructure--24841f19…`) — Shell-company domain; beian.ajhsftee.top on 95.40.1.80; block as supporting domain. | 92 / A2 |
| `indicator--c69d9fb6…` | domain | `[domain-name:value = 'gepvh[.]com']` | gepvh.com adult-video / Telegram lure (0/49646-video.html anchor) (`infrastructure--5ae7b26c…`) — Created 2026-09-07; adult single-video/Telegram lure with hidden iframe; no legitimate content observed. Block domain/pa | 92 / A2 |
| `indicator--31ec0c18…` | url | `[url:value = 'hxxps://gepvh[.]com/49646/video[.]html']` | gepvh.com adult-video / Telegram lure (0/49646-video.html anchor) (`infrastructure--5ae7b26c…`) — 0/49646-video.html live page; hidden iframe to tf.dzhkfz.cn. | 100 / A1 |
| `indicator--5c4b32a7…` | url | `[url:value = 'hxxps://tf[.]dzhkfz[.]cn/channel/O[.]E[.]KI/weifile/weifile[.]html']` | tf.dzhkfz.cn O.E.KI delivery host (`infrastructure--748dd589…`) — Hidden iframe target from gepvh. | 100 / A1 |
| `indicator--9549268b…` | url | `[url:value = 'hxxps://ttfs[.]wtyubz[.]top/channel/O[.]E[.]KI/weifile/weifile[.]html']` | ttfs.wtyubz.top O.E.KI delivery host (reactivated wtyubz shell) (`infrastructure--ecf72826…`) — Hidden iframe target from 7 landing pages. | 100 / A1 |
| `indicator--92fca35b…` | url | `[url:value = 'hxxps://37ole7no82xtgse[.]icu/beacon']` | O.E.KI C2 domains 37ole7no82xtgse.icu + ryh0o60i5lem3xs.icu (`infrastructure--be0c0c38…`) — POST JSON device beacon; GET returns 405. | 100 / A1 |
| `indicator--25136b1f…` | url | `[url:value = 'hxxps://37ole7no82xtgse[.]icu/result']` | O.E.KI C2 domains 37ole7no82xtgse.icu + ryh0o60i5lem3xs.icu (`infrastructure--be0c0c38…`) — POST JSON/base64 results and file chunks. | 100 / A1 |
| `indicator--807f6e24…` | url | `[url:value = 'hxxps://37ole7no82xtgse[.]icu/kbd']` | O.E.KI C2 domains 37ole7no82xtgse.icu + ryh0o60i5lem3xs.icu (`infrastructure--be0c0c38…`) — POST reportAppPwd/kbd_hello data. | 100 / A1 |
| `indicator--382b1264…` | url | `[url:value = 'hxxps://asfdgf[.]kjd-ptd[.]com/adm/login']` | asfdgf.kjd-ptd.com operator admin console (/adm) (`infrastructure--16621eaf…`) — /adm TOTP-protected operator console; do not interact further. | 100 / A1 |
| `indicator--027583e7…` | url-pattern | `[url:value MATCHES '.*/channel/[A-Z]\.[A-Z]\.[A-Z]{2}/weifile/weifile\.html.*']` | O.E.KI delivery cluster (channel O.E.KI) (`infrastructure--68146357…`) — Channel is client-side and server does not validate channel; any /channel/X.Y.ZZ/weifile/weifile.html serves the weifile | 92 / A2 |
| `indicator--03e66b23…` | url-pattern | `[url:value MATCHES '.*/next-chain/(frame\.html\|rce_loader\.js\|pe_worker\.js\|sbx0_main_18\.4\.js\|sbx1_main\.js).*']` | O.E.KI delivery cluster (channel O.E.KI) (`infrastructure--68146357…`) — Delivery chain paths; shared with adjacent same-kit/J.I.N2 deployments for frame/rce_loader, so use as hunt/detection si | 100 / A1 |
| `indicator--47f61b0a…` | ipv4 | `[ipv4-addr:value = '3[.]0[.]239[.]81']` | 3.0.239.81 AWS Singapore C2 IP (dedicated EC2) (`infrastructure--176cd9d8…`) — AWS EC2 ap-southeast-1; dedicated at observation; block with expiry/review because cloud IPs may be reassigned. | 92 / A2 |
| `indicator--994e635e…` | ipv4 | `[ipv4-addr:value = '119[.]13[.]90[.]233']` | 119.13.90.233 hsykfz admin-main/back-main backend host (`infrastructure--2e7df80d…`) — Huawei Cloud ECS; admin-main/back-main.hsykfz.cn; GVA/MySQL/Go-8888. | 92 / A2 |
| `indicator--9190217b…` | ipv4 | `[ipv4-addr:value = '94[.]74[.]105[.]12']` | 94.74.105.12 hsykfz admin-sh-a/back-sh-a/file-sh-a backend host (`infrastructure--07937538…`) — Huawei Cloud ECS; admin/back/file-sh-a.hsykfz.cn; MinIO/MySQL/TSDD. | 92 / A2 |
| `indicator--3a8e4033…` | ipv4 | `[ipv4-addr:value = '119[.]13[.]125[.]119']` | 119.13.125.119 shebvb admin-main/back-main backend host (`infrastructure--28b59382…`) — Huawei Cloud ECS; admin-main/back-main.shebvb.cn; GVA/MySQL/Go-8888. | 92 / A2 |
| `indicator--da805c8d…` | ipv4 | `[ipv4-addr:value = '94[.]74[.]125[.]84']` | 94.74.125.84 shebvb admin-sh-a/back-sh-a/file-sh-a backend host (`infrastructure--02c7bfa8…`) — Huawei Cloud ECS; admin/back/file-sh-a.shebvb.cn; MinIO/MySQL/TSDD. | 92 / A2 |
| `indicator--1d171b24…` | ipv4 | `[ipv4-addr:value = '95[.]40[.]1[.]80']` | 95.40.1.80 AWS ap-east-1 host for beian.ajhsftee.top (`infrastructure--b08fd6b7…`) — AWS ap-east-1 EC2, dedicated per passive data; beian.ajhsftee.top; block with review. | 83 / B2 |
| `indicator--5efef333…` | sha256 | `[file:hashes.'SHA-256' = 'ba3ff8722274748ab8bf6fdaa0bcb8efbe75c0b862099bd11f89c0e3b59f746a']` | O.E.KI C2 agent pe_worker.js (C2_AGENT_VERSION 1.0.56) (`malware--45b09f84…`) — Current C2 agent (C2_AGENT_VERSION 1.0.56; LM 2026-12-23). | 100 / A1 |
| `indicator--f8e5c753…` | sha256 | `[file:hashes.'SHA-256' = 'cbd2c4cd48e0f1ed78b598274ffcf82884886d160a6b1c8d7fecb1861ffd6182']` | O.E.KI DarkSword iOS exploit chain (weifile/next-chain, iOS 18.4.0-18. (`malware--0706d986…`) — Current O.E.KI weifile; also delivery HTML. | 100 / A1 |
| `indicator--af744641…` | sha256 | `[file:hashes.'SHA-256' = '62fd9708c4d651de502ac7aa2524d66bfe83ec081e60b6382343b38f6aeeb5d5']` | O.E.KI DarkSword iOS exploit chain (weifile/next-chain, iOS 18.4.0-18. (`malware--0706d986…`) — Gofun-style frame gate; identical to J.I.N2 frame (kit-level). | 100 / A1 |
| `indicator--8bbffb45…` | sha256 | `[file:hashes.'SHA-256' = 'ef401bdb3c1164e1b30e3e6754a05e7d2f77deee256c209803086a34ac851b49']` | O.E.KI DarkSword iOS exploit chain (weifile/next-chain, iOS 18.4.0-18. (`malware--0706d986…`) — iOS18 DarkSword loader; 18.4.0-18.7.2 LIVE. | 100 / A1 |
| `indicator--bfaa7f77…` | sha256 | `[file:hashes.'SHA-256' = '835b11f9a333d382a17e8006afe9729237f2c65ad25742502e04e2a43d432ad2']` | O.E.KI DarkSword iOS exploit chain (weifile/next-chain, iOS 18.4.0-18. (`malware--0706d986…`) — iOS18 rce_module.js. | 100 / A1 |
| `indicator--ac007fcc…` | sha256 | `[file:hashes.'SHA-256' = 'c531d1856b9d4ad5f33fdb764e43c73358401bce320eac6be073568e7f30f936' OR file:hashes.'SHA-256' = '8399c833d3c745a1e0d3e67d507…` | O.E.KI DarkSword iOS exploit chain (weifile/next-chain, iOS 18.4.0-18. (`malware--0706d986…`) — iOS18 workers; first stage fetches sbx0_main_18.4.js. | 100 / A1 |
| `indicator--de81541f…` | sha256 | `[file:hashes.'SHA-256' = 'a5ca944459c08038bfabf7ddbfc6ec2505ef0dc22b987569ed295f7378f30d59' OR file:hashes.'SHA-256' = '1be07adc4aca0741282a7d1cc44…` | O.E.KI DarkSword iOS exploit chain (weifile/next-chain, iOS 18.4.0-18. (`malware--0706d986…`) — Newly found hidden iOS18 stages; fetch pe_worker.js; {{LPE_64BITE}} placeholder. | 100 / A1 |
| `indicator--b1af9fab…` | sha256 | `[file:hashes.'SHA-256' = '65f36adef5e3dbbe2dbd81be62085555d8c629dcde581dd809810801db831346']` | O.E.KI iOS<18 Coruna-style WebKit exploit package (index.js + 13 hashe (`malware--50b07f03…`) — iOS<18 Coruna-style loader; token cecd08aa6ff548c2. | 100 / A1 |
| `indicator--811a3eab…` | sha256 | `[file:hashes.'SHA-256' = 'c46f10963abb667af65d53e9b1d867ae8f8e0243de5ca45dd5ead3931dd61056']` | O.E.KI iOS<18 Coruna-style WebKit exploit package (index.js + 13 hashe (`malware--50b07f03…`) — High-entropy 1,320 B asset; role unresolved; LM 2026-12-17. | 100 / A1 |
| `indicator--c71cc311…` | sha256 | `[file:hashes.'SHA-256' = '7b8436669563e7d317c219b26432bdaab70e39061ea2c1c70fcc201f2c19c470' OR file:hashes.'SHA-256' = '675a40df5f517f8f0cd99f74c54…` | O.E.KI iOS<18 Coruna-style WebKit exploit package (index.js + 13 hashe (`malware--50b07f03…`) — 13 SHA-256-derived modules fetched from weifile dir; WebKit/JSC exploit artifacts; no C2 URL. | 100 / A1 |

### 11.2 Watchlist / correlation-only (17 indicators)

*Not recommended for blanket blocklisting. Use for retro-hunt, correlation, certificate/DNS monitoring, URL/page-level blocking where policy permits, or detection tuning. `99vv89`, `99vv82`, `qyul30`, `99jj16`, `qyl0016`, `99re[.]me`, `zgg77[.]com` are live injection pages; prefer URL/iframe-level controls or blocking the iframe target (`ttfs`/`tf`) rather than whole adult sites, especially where repo says not attacker-owned. Shared origin IPs (`64.32.9.195`, `170.178.180.235`) and `18.162.152.59` must **not** be blocklisted.*

| Indicator ID (STIX) | Type | Value / pattern (defanged) | Indicates -> target (STIX) | Conf. / Admiralty |
| --- | --- | --- | --- | --- |
| `indicator--b49cd88b…` | domain | `[domain-name:value = '99vv89[.]com']` | 99vv89.com adult-video/gambling injection page (久久热 template) (`infrastructure--316d927e…`) — Adult/gambling site with server-rendered hidden O.E.KI iframe; repo/iocs not explicit on ownership; prefer page/iframe-l | 83 / B2 |
| `indicator--2ab09d11…` | domain | `[domain-name:value = '99vv82[.]com']` | www.99vv82.com adult-video/gambling injection page (久久热 template) (`infrastructure--d11a2841…`) — Adult/gambling site with hidden O.E.KI iframe; ownership unresolved; watchlist for URL/iframe alerts. | 83 / B2 |
| `indicator--c3e68c94…` | domain | `[domain-name:value = 'qyul30[.]com']` | qyul30.com adult-video/gambling injection page (青娱乐 template) (`infrastructure--94527713…`) — 青娱乐 adult/gambling site with hidden O.E.KI iframe; ownership unresolved; watchlist. | 83 / B2 |
| `indicator--9869b7ab…` | domain | `[domain-name:value = '99jj16[.]com']` | 99jj16.com adult-video/gambling injection page (久久热 template) (`infrastructure--d9abea63…`) — 久久热 adult/gambling site with hidden O.E.KI iframe; ownership unresolved; watchlist. | 83 / B2 |
| `indicator--730171c8…` | domain | `[domain-name:value = 'qyl0016[.]com']` | qyl0016.com adult-video/gambling injection page (青娱乐 template) (`infrastructure--defa0998…`) — 青娱乐 adult/gambling site with hidden O.E.KI iframe; ownership unresolved; watchlist. | 83 / B2 |
| `indicator--6e8c2f38…` | domain | `[domain-name:value = '99re[.]me']` | 99re.me adult-video/gambling injection page (久久热 template) (`infrastructure--8521fb8b…`) — Repo states not attacker-owned; adult/gambling site with hidden iframe; watchlist/URL-level block only. | 83 / B2 |
| `indicator--ecb61b23…` | domain | `[domain-name:value = 'zgg77[.]com']` | zgg77.com / www.zgg77.com forum-style injection page (YJizz template) (`infrastructure--f3566506…`) — Repo states not attacker-owned; YJizz adult/gambling site with hidden iframe; watchlist/URL-level block only. | 83 / B2 |
| `indicator--bb58dab3…` | domain | `[domain-name:value = 'sddfgth[.]top']` | sddfgth.top lapsed/parked shell-company domain (`infrastructure--91b9c521…`) — Lapsed 2026-12-24 01:17Z; autoRenewPeriod + expired.hichina.com parking on 2026-12-25; not serving campaign content; mon | 92 / A2 |
| `indicator--df2e49d4…` | ipv4 | `[ipv4-addr:value = '54[.]254[.]139[.]54']` | 54.254.139.54 historical C2 IP (retired) (`infrastructure--013294d2…`) — Historical C2 IP from baseline; no passive data; ports filtered; watchlist only. | 83 / B2 |
| `indicator--436a01a1…` | ipv4 | `[ipv4-addr:value = '18[.]162[.]152[.]59']` | 18.162.152.59 / sgx.hsykfz.cn shared AWS ap-east-1 host (`infrastructure--69dab6a3…`) — Shared AWS ap-east-1 host with many unrelated domains; hostname sgx.hsykfz.cn watchlist; do not block the IP. | 83 / B2 |
| `indicator--a5211759…` | ipv4 | `[ipv4-addr:value = '64[.]32[.]9[.]195']` | 99vv89.com adult-video/gambling injection page (久久热 template) (`infrastructure--316d927e…`) — Sharktech shared hosting; default vhost 301 -> 99re.eth.limo; do not block whole IP. | 83 / B2 |
| `indicator--c0a9ed66…` | ipv4 | `[ipv4-addr:value = '170[.]178[.]180[.]235']` | 99re.me adult-video/gambling injection page (久久热 template) (`infrastructure--8521fb8b…`) — Sharktech shared hosting; default vhost 301 -> 99re.eth.limo; do not block whole IP. | 83 / B2 |
| `indicator--3f5a3ad4…` | x509 | `[x509-certificate:hashes.'SHA-256' = '49b6e878a5629ace10e5ba1f49ed35d80c2c5c924b207d6828e88d4d9f1360cf']` | O.E.KI C2 domains 37ole7no82xtgse.icu + ryh0o60i5lem3xs.icu (`infrastructure--be0c0c38…`) — Current C2 shared cert; correlation/TLS pinning/CT monitoring; rotates ~90 days. | 100 / A1 |
| `indicator--8cdaa8e6…` | email | `[email-addr:value = '477454251[@]qq[.]com']` | O.E.KI shell-company and backend cluster (`infrastructure--a90a4e6e…`) — Shared registrant/agency contact for dzhkfz/hsykfz/shebvb; also zqykfz.cn; not unique person ID; correlation only. | 75 / B3 |
| `indicator--dba121fb…` | url | `[url:value = 'hxxps://hm[.]baidu[.]com/hm[.]js?335d2e54c2fbe9b26c1879b61153d5b3']` | gepvh.com adult-video / Telegram lure (0/49646-video.html anchor) (`infrastructure--5ae7b26c…`) — Added to live gepvh page <head> and root; template fingerprint; shared Baidu service, not unique alone. | 100 / A1 |
| `indicator--63c2eaf5…` | url | `[url:value = 'hxxps://hm[.]baidu[.]com/hm[.]js?33efb4c14f5b9c52d0c897363a70189f']` | gepvh.com adult-video / Telegram lure (0/49646-video.html anchor) (`infrastructure--5ae7b26c…`) — Present in repo baseline and live gepvh page; template fingerprint. | 100 / A1 |
| `indicator--36bb4d19…` | sha256 | `[file:hashes.'SHA-256' = '9c9a6f0a32a776c31c81e30fc106fd4a04a49525060a59b3585a52d367e821ed']` | O.E.KI C2 agent pe_worker.js (C2_AGENT_VERSION 1.0.56) (`malware--45b09f84…`) — Baseline Oct build (historical). | 92 / A2 |

**Indicators deliberately NOT included:** Cloudflare/ESA edge IPs; `43.109.129.x`/`163.181.78.x`; `194.29.186.134` (our egress); generic `atrustdns`/`share-dns` NS; generic adult-network favicons/analytics; generic Baota/GVA/TSDD/MinIO fingerprints; shared hosting IPs; `hsylc888`/J.I.N2/adjacent candidate domains (separate candidate bundle, not main blocklist).

---

## 12. Detection, hunting and ATT&CK mapping

Defensive content is in [3/detection/](detection/README.md): **29 hash YARA rules**, **12 string/structure YARA rules**, **23 Sigma rules**, **50 Suricata rules** (SIDs 2026122501–2516, 2540–2550, 2570–2583, 2590–2598), including supplementary admin/backend rules added by this report (`sigma/web_oe_ki_admin_backend.yml`, `sigma/dns_oe_ki_backend_admin.yml`, `suricata/oe_ki_admin_backend.rules`). Rules contain indicators only; no exploit logic, payload bytes, or executable content. Validation: YARA compiled/matched expected samples; Sigma YAML parsed; Suricata structure/SID/PCRE checked locally; **no Suricata/Sigma CLI was installed**, so `suricata -T` and vendor field mapping were not run (caveat).

### 12.1 High-fidelity vs brittle indicators

- **High fidelity (prefer blocking/alerting):** exact SHA-256 of current chain (`pe_worker ba3ff872…`, weifile `cbd2c4cd…`, frame `62fd9708…`, rce_loader `ef401bdb…`, rce_module `835b11f9…`, workers, sbx0 `a5ca9444…`, sbx1 `1be07adc…`, index.js `65f36ade…`, 13 modules, min.js `c46f1096…`); C2 domains/IP/hostname; C2 cert SHA-256; unique path patterns `/channel/*/weifile/weifile.html`, `/next-chain/{frame.html,rce_loader.js,pe_worker.js,sbx0_main_18.4.js,sbx1_main.js}`, `/channel/O.E.KI/weifile/index.js`, 40-hex `.js`; on-device artifacts `/var/tmp/cysb_fg_*`, `/var/tmp/kbd_*`, `/tmp/keychain_c2_dump.json`, `/tmp/war_upload.done`, `/tmp/c2_wallet_debug.log`, loopback `127.0.0.1:17321`; unique strings `HqBound7photo`, `reportAppPwd`, `kbd_hello`, `cecd08aa6ff548c2`, `Gofun-style gate`, `__labDeviceUUID`/`__exfilHost` (lab leftovers).
- **Medium fidelity:** shell/backend domains and IPs; `/hit?t=…&k=html`; `c=O.E.KI`/channel regex; 51.la `KnfWIDz6LN1BXfvS`, Baidu `33efb4c1…`/`335d2e54…`; beian template/CT-1613; `asfdgf` `/adm` path; `tsdd-config.js`; GVA baseURL `back-main.<domain>/api`; MinIO console; JARM/JA3S (stack-family, not actor-unique); adult-network favicons/IDs (adult-network, not O.E.KI).
- **Brittle / avoid alone:** generic Cloudflare/ESA JARM; LE DV; atrustdns/share-dns; `frame.html`/`rce_loader.js` names (shared with J.I.N2/adjacent); generic Baota/GVA/TSDD/MinIO; `iPhone OS 18_5` UA (only meaningful with endpoint/URI); `/?e=`; adult titles/favicons; URL pattern alone.

### 12.2 ATT&CK technique tagging (TA0042 + delivery/execution/post-exploit)

Status values: **used** = directly observed/applicable; **unconfirmed** = plausible but evidence insufficient; **not observed** = checked, not found in this chain. Every used/unconfirmed technique has a STIX `attack-pattern` object and `uses` SRO from campaign/intrusion-set/actor; each Infrastructure object also carries `x_attack_techniques` with related-to edges to patterns.

| Technique | Name | Status | Evidence / application | Infrastructure / detection mapping |
| --- | --- | --- | --- | --- |
| **T1583** | Acquire Infrastructure (TA0042) | used | Domains/cloud/web services acquired | Shell/delivery/C2/backend; Sigma `dns_oe_ki_infra`; Suricata DNS/TLS |
| T1583.001 | Domains | used | dzhkfz, wtyubz, hsykfz, shebvb, zxcmnbd, wewrt, ajhsftee, sddfgth, kjd-ptd, C2, gepvh; WHOIS/beian | DNS/CT monitoring; blocklist domains |
| T1583.002 | DNS Server | not observed | Uses third-party atrustdns/share-dns/Cloudflare/HiChina; no owned DNS server | — |
| T1583.003 | Virtual Private Server | used | AWS EC2 C2/95.40.1.80/sgx; Huawei Cloud ECS backends | IP blocklist (with review); cloud provider abuse |
| T1583.004 | Server | used | Dedicated backend/beian hosts with admin/storage services (role inferred) | Backend IPs/hostnames; JARM/port detection |
| T1583.005 | Botnet | not observed | No botnet/proxy network observed | — |
| T1583.006 | Web Services | used | Alibaba ESA/CDN, Cloudflare, Huawei/AWS web services, ICP/beian-fronted pages | ESA/CF/CDN telemetry; beian template hunt |
| T1583.007 | Serverless | not observed | No serverless hosting observed | — |
| **T1584** | Compromise Infrastructure | used | Third-party adult/gambling sites inject hidden iframe (ownership unresolved) | Lure nodes; iframe/URL detection |
| T1584.001 | Domains | used | 99re[.]me, zgg77[.]com (repo says not attacker-owned); injection on 99vv89/99vv82/99jj16/qyul30/qyl0016 unresolved | Watchlist URL/iframe; hide-on-site hunt |
| T1584.002 | DNS Server | not observed | — | — |
| T1584.003 | Virtual Private Server | not observed | Backends appear acquired, not compromised | — |
| T1584.004 | Server | not observed | — | — |
| T1584.005 | Web Services | unconfirmed | Shared hosting/direct-nginx adult origins may be compromised or operator-aligned; not distinguishable | Watchlist only |
| T1584.006 | Network Devices | not observed | — | — |
| **T1608** | Stage Capabilities | used | Chain/payload/cert/iframe/link staging | Delivery/C2; YARA/Sigma/Suricata |
| T1608.001 | Upload Malware | used | All chain files + C2 agent on ESA-fronted hosts; LM Sep–Dec | YARA hashes; Sigma web/Suricata delivery |
| T1608.002 | Upload Tool | not observed | No separate tool upload identified | — |
| T1608.003 | Install Digital Certificate | used | LE DV on C2/delivery/shell/backend/beian; GTS/LE on landings; shared SAN + renewal waves | CT/cert monitoring; Suricata TLS SNI; Sigma DNS/TLS |
| T1608.004 | Drive-by Target | used | Hidden 1px iframe auto-loads chain for all UAs; no click | HTTP/HTML inspection; Sigma/Suricata delivery; web proxy |
| T1608.005 | Link Target | used | Adult/Telegram lure pages; Telegram WebApp startapp gate; OG/Twitter preview | Proxy/DNS watch; Sigma proxy rules |
| T1608.006 | SEO Poisoning | not observed | No SEO poisoning | — |
| **T1566** | Phishing | unconfirmed | No email infrastructure (0 MX/SPF/DKIM); link/Telegram distribution only | Marked unconfirmed in STIX |
| T1566.002 | Spearphishing Link | unconfirmed | Lure pages shared as links (Telegram preview tags); no message captured | Proxy/DNS; low confidence |
| T1566.003 | Spearphishing via Service | unconfirmed (medium) | Telegram WebApp root (`start_param`, “from group link”) | Telegram/social link monitoring |
| **T1189** | Drive-by Compromise | used | Hidden iframe on adult pages; iOS18 and iOS<18 branches | Primary detection: iframe/channel/next-chain |
| **T1204** / T1204.001 | User Execution / Malicious Link | used | Victim opens lure link/page; chain auto-loads; no further click | User awareness; proxy/DNS |
| T1027 | Obfuscated Files/Information | used | base64/XOR/new Function/WASM, high-entropy min.js, placeholders | YARA strings/entropy; file analysis |
| T1059.004 | Unix Shell | used | pe_worker shell/eval commands | EDR/process telemetry |
| T1106 | Native API | used | dlsym/dlopen/ObjC/Mach/XPC/GPU fcall | Mobile/EDR |
| T1055 | Process Injection | used | c2_agent into SpringBoard, keychain_copier into configd, KBD module, sbx1 PE spawn | EDR/mobile analytics |
| T1056.001 | Keylogging | used | Embedded KBD module; `reportAppPwd` via loopback 17321/`kbd_q` | On-device artifacts; Sigma/Suricata C2 `/kbd` |
| T1071.001 | Web Protocols | used | HTTP/1.0 POST JSON to C2 endpoints; `/hit` telemetry | Suricata C2 rules; TLS inspection |
| T1573.002 | Encrypted Channel | used | TLS 443; chain validation disabled | JA3S/JARM/TLS SNI; cert pin |
| T1041 | Exfiltration Over C2 Channel | used | `/result`, `/war`, `/p`, `/kbd`, `/nb`, `/api/tg/t`, `/api/wp/t` | Suricata C2 exfil rules; EDR network |
| T1005 | Data from Local System | used | Wallets, Notes, photos, Telegram/WhatsApp DBs, keychain, app inventory | Mobile forensics |
| T1555 / T1555.001 | Credentials from Password Stores / Keychain | used | keychain/keybag copier; `/war`; imToken keychain extraction | EDR/file telemetry |
| T1119 / T1020 | Automated Collection / Automated Exfiltration | used | `_autoNotes`, `_autoPhotos`, `_autoUploadWar`, startup endpoints | Network/mobile analytics |
| T1083 | File and Directory Discovery | used | ls/disk_scan/find/app container discovery | EDR/mobile |
| T1105 | Ingress Tool Transfer | used | Chain module fetches from delivery host | Web proxy/IDS |

**Mapping infrastructure to kill chain:** lure nodes -> LM `delivery`/MITRE `initial-access`; delivery hosts -> LM `weaponization`/`delivery`/`exploitation`; C2/admin -> LM `command-and-control`/`actions-on-objectives`; shell/backend -> LM `weaponization`/`installation`; ATT&CK `resource-development` across setup. STIX Infrastructure `kill_chain_phases` carries both `lockheed-martin-cyber-kill-chain` and `mitre-attack` names.

### 12.3 Detection rule families (in [detection/](detection/README.md))

| Family | Files | Examples / coverage | ATT&CK |
| --- | --- | --- | --- |
| YARA hashes | `yara/oe_ki_chain_hashes.yar` (29) | SHA-256+size for current/historical chain, sbx stages, iOS<18 modules, min.js | T1608.001, T1027 |
| YARA strings/structure | `yara/oe_ki_payload_strings.yar` (12) | weifile/frame/loader/worker/pe_agent/hidden-iframe/beian? (payload); generic variants | T1608.001, T1189, T1204 |
| Sigma web | `sigma/web_oe_ki_delivery.yml` (6) + **new** `web_oe_ki_admin_backend.yml` (2) | weifile, `/next-chain/`, hashed modules, `/hit`, gate cookies; `/adm/login`, `/static/adm.css`, `tsdd-config.js`, GVA baseURL, MinIO/back-sh-a; beian template/CT-1613 | T1608.001/004/005, T1583, T1584.001 |
| Sigma proxy | `sigma/proxy_oe_ki_c2.yml` (5) | C2 host, `/beacon`+`/result`, secondary exfil, CONNECT, iPhone 18_5 UA | T1071.001, T1041, T1573 |
| Sigma DNS | `sigma/dns_oe_ki_infra.yml` (4) + **new** `dns_oe_ki_backend_admin.yml` (3) | C2, delivery, shell/backend, landing retro-hunt; admin/backend + `95.40.1.80` + beian/tsdd | T1583.001/003, T1071 |
| Sigma file | `sigma/file_oe_ki_artifacts.yml` (3) | core hashes, iOS<18 stage hashes, on-device artifacts/loopback 17321 | T1608.001, T1056.001, T1005 |
| Suricata delivery | `suricata/oe_ki_delivery_http.rules` (16) | delivery chain, `/hit`, `/log.html`, `/res/`, hidden iframe | T1608.001/004, T1189, T1204 |
| Suricata C2 | `suricata/oe_ki_c2_http.rules` (11) + **new** `oe_ki_admin_backend.rules` (9) | C2 host, beacon/result, war/p/kbd, telemetry/social, rotated-C2 UA; `/adm/login`, `tsdd-config`, MinIO/back-sh-a, GVA | T1071.001, T1041, T1056.001, T1583 |
| Suricata DNS/TLS | `suricata/oe_ki_dns_tls.rules` (14) | DNS/SNI for C2/delivery/shell/backend, landing hunt, optional cert rule | T1583.001/003, T1608.003 |

**New supplementary rules** (added in this report): [sigma/web_oe_ki_admin_backend.yml](detection/sigma/web_oe_ki_admin_backend.yml), [sigma/dns_oe_ki_backend_admin.yml](detection/sigma/dns_oe_ki_backend_admin.yml), [suricata/oe_ki_admin_backend.rules](detection/suricata/oe_ki_admin_backend.rules). They cover the operator console and shell/beian/backend layer discovered by active recon; validate before production (same caveat: no vendor CLI available).

---

## 13. Gaps, limitations and further collection

### 13.1 Uncollected / unconfirmed parts of the chain

1. **Coruna-style C2/telemetry** — no external hostname or endpoint recovered; `index.js`/13 modules contain no C2 URL; `?e=` 403; 7a7d high-entropy blob unresolved (likely encrypted/encoded); 13 modules only partially deobfuscated (iOS<18 WebKit/JSC/WASM artifacts, no operator C2 config). Further work needs offline emulation/deobfuscation in an isolated lab (not execution on target) and/or traffic capture from a controlled, consented test device — not performed here.
2. **Operator console and backend APIs** — `/adm` login requires username/password/TOTP; GVA `/api`, TSDD `/v1/`, MinIO S3 buckets, MySQL, Go services were not accessed (prohibited login/default credential/API exploration). Exact management features, victim/task data, and whether TSDD/GVA are directly used by this actor remain unverified. MinIO bucket names were not enumerated; only requested-path `AccessDenied` echoes observed.
3. **iOS 26/27** — no evidence in O.E.KI chain; O.E.KI `rce_loader` explicitly stops at 18.7.2 and weifile ignores iOS 19+/26+. Adjacent deployments (`trx1.lol`, `ayxpg` GhostWave, `i9top`) have iOS 26/27 routes; whether O.E.KI adopts them is a forecast, not observed.
4. **Actual delivery messages/Telegram group** — `gepvh` root proves Telegram WebApp/startapp design; no Telegram message/group/channel was captured, so T1566.003/T1566.002 remain inferred. Email infrastructure is absent (0 MX/SPF/DKIM).
5. **Origin IPs behind Alibaba ESA/Cloudflare** — delivery/beian/shell edge IPs are shared anycast; origin IP not discovered (no historical DNS/cert origin leak). Do not block edge IPs; hostnames only.
6. **Legal identity/ownership** — shell-company registrants, ICP companies, shared address CT-1613, registrant email, adult-network ownership, and operator identity remain unresolved; no legal attribution.
7. **`7a7d…min.js` and stage-2 modules** — role/decryption not established; 13 modules partially decoded; `{{LPE_64BITE}}` unused placeholder; `__labDeviceUUID`/`__exfilHost` lab leftovers noted.
8. **Geo/time/device cloaking** — one egress and limited UA/header profiles; cannot exclude geo/time/device-fingerprint gating. No adversarial cloaking observed on tested paths.
9. **Public OSINT limits** — Cert Spotter quota/Crt.sh 502/429; URLScan search limited to 30 days and bodies require auth; Shodan InternetDB is current-snapshot only; no paid passive DNS; reverse-IP quota exceeded for 95.40.1.80 (used InternetDB/PTR).
10. **Attack-surface/credential exposure** — static client-side access-password literal in admin-sh-a JS (redacted; not used) and permissive CORS/MinIO plain HTTP need owner/takedown notification, not exploitation.

### 13.2 Actions requiring further interaction or external data

- **Lawful Telegram/OSINT collection** of the lure message/channel to confirm T1566.003 and obtain additional `gepvh` video IDs/lure pages; monitor new `/49646/`-style pages on `gepvh[.]com`.
- **Abuse/takedown notifications** to AWS (C2/95.40.1.80/54.254), Huawei Cloud (backends), Alibaba Cloud (ESA delivery; HiChina domains/ICP), Cloudflare (adult landings/origin), GoDaddy/SevenX/Gname/Gransy (domains), Chinese ICP/CNCERT (beian/shell companies), Telegram (lure channels). Include evidence paths and request preservation.
- **Passive DNS/historical origin discovery** (paid/authorized sources) for ESA/Cloudflare-hosted delivery and beian hosts; certificate transparency monitoring for new certs (especially 2027-02/03 renewals and `kjd-ptd`/backend expansions).
- **Isolated offline lab analysis** of `7a7d…min.js` and 13 iOS<18 modules to identify Coruna C2/telemetry; controlled consented iOS test device traffic capture if legally approved.
- **Confirm/refute adult-site ownership** via registrar/hosting abuse channels and site-owner contact; only then decide domain-level vs URL-level blocking for 99vv89/99vv82/qyul30/99jj16/qyl0016/99re/zgg77.
- **Monitor new candidates** (`ayxpg` GhostWave lab, `trxusdtvip`, `cbo38`, `i9top`, `trx1.lol`) for convergence with O.E.KI (shared hosts/certs/channels); treat as separate until evidence.

### 13.3 Actionable recommendations

1. **Block (with review/expiry):** C2 domains/IP/endpoints; `asfdgf.kjd-ptd.com` + `/adm`; delivery hosts and `/channel/*/weifile/`, `/next-chain/` paths; shell/backend domains and dedicated IPs; `gepvh[.]com` + anchor URL; exact payload hashes. Block **HTTP and HTTPS** (plain HTTP bypass observed). Do **not** block shared CDN/edge IPs, shared AWS `18.162.152.59`, Sharktech origins, or whole adult sites without policy/verification.
2. **Watch/correlate:** adult landing domains (URL/iframe-level), `sddfgth[.]top` (parked, monitor re-registration), `54.254.139.54`, cert/JARM/JA3S/favicon/analytics/email indicators; beian template/CT-1613; TSDD/GVA/MiniO paths; `95.40.1.80` JARM; candidate deployments.
3. **Deploy detection:** YARA on web/proxy/EDR; Sigma on web/proxy/DNS/file; Suricata DNS/SNI/HTTP (TLS decryption needed for C2 HTTP rules; DNS/SNI still work). Tune for kit sharing with J.I.N2/adjacent; correlate host+Referer+channel.
4. **Endpoint/mobile:** iOS 18.7.3+ patched against this chain; look for on-device artifacts (`/var/tmp/cysb_fg_*`, `/var/tmp/kbd_*`, `/tmp/keychain_c2_dump.json`, `/tmp/imtoken_keychain.json`, loopback 17321), unusual SpringBoard/configd activity, wallet app password prompts; advise users not to open adult-video/Telegram lure links; wallet seed rotation after suspected exposure.
5. **Exposure remediation:** rotate any credentials potentially leaked via repo/workspace (including `k0`); remove `k0`; audit `.gitignore`/staging; report client-side access-password/CORS/MinIO plain HTTP issues to the appropriate owner/abuse contact (do not exploit).
6. **CTI sharing:** TLP:AMBER; share STIX bundle/candidates separately; retain TLP:AMBER+STRICT raw console/backend details; share detection rules TLP:GREEN with defenders; coordinate takedown via CERT/registrar/hosting abuse.

---

## 14. Provenance, artifact index and standards mapping

### 14.1 Deliverables map

| Path | Contents |
| --- | --- |
| `3/REPORT.md` | This report |
| `3/ACTOR-PATTERNS-AND-PREDICTIONS.md` | Operational patterns, observations and predicted movements |
| `3/stix/oeki-infrastructure-bundle-2026-12-25.json` | STIX 2.1 main bundle (1,246 objects, 897 SROs, 56 indicators, TLP 2.0, extension-definition) |
| `3/stix/oeki-unattributed-candidates-bundle-2026-12-25.json` | Separate candidates bundle (131 objects; 0 attribution links to O.E.KI) |
| `3/stix/oeki-infrastructure-evolution.schema.json`, `3/stix/reference/` | Evolution extension schema; OASIS TLP 2.0 references |
| `3/stix/validation-report.json`, `3/stix/bundle-summary.json` | Validation results and counts |
| `3/iocs.csv`, `3/provenance.csv`, `3/evidence-grades.csv` | Indicator list (blocklist/watchlist), field-level provenance, per-object grades |
| `3/infrastructure-graph.{svg,png,mmd,dot}`, `3/infrastructure-graph-edges.csv` | Infrastructure graph and edge table |
| `3/evidence/` | Raw evidence: DNS/WHOIS/CT/HTTP/TLS/screenshots/ports/payloads/OSINT; sub-reports under `evidence/derived/`; index `evidence/INDEX.md` |
| `3/detection/` | YARA/Sigma/Suricata rules + README + validator |
| `3/scripts/` | Reproducible builders: `build_stix.py`, `build_unattributed_stix.py`, `build_graph.py`, `compute_metrics.py`, `collect_certs.py`, `oeki_model.py` |
| `3/README.md` | Deliverable index/quick start |

### 14.2 Evidence index (key files; full under `3/evidence/`)

- **Repository baseline/refresh:** `README.md`, `2/ANALYSIS.md`, `2/iocs-2026-12-24.csv`, `2/new_certs-2026-12-24.csv`, `2/samples/`, `0/` (all read-only; unmodified).
- **DNS/WHOIS/ASN:** `evidence/derived/dns-whois.md`, `dns-observations-2026-12-25.json`, `whois/whois-rdap-observations-2026-12-25.json`, `osint/ip-asn/ip-asn-observations-2026-12-25.json`, `dns/email-auth-2026-12-25.json`, raw under `dns/raw*`, `whois/raw`, `osint/ip-asn/raw`.
- **CT/OSINT:** `evidence/derived/ct-osint.md`, `unattributed-candidates-2026-12-25.md`, `ct/` (Cert Spotter/crt.sh/PEMs/derived CSVs), `urlscan/`, `osint/public/`.
- **Lure/delivery:** `evidence/derived/http-lure.md`, `http-lure-index.json`, `http-lure-observations.csv`, `http/lure/`, `http/delivery/`, `tls/lure-delivery/`, `screenshots/lure/` (NSFW; handled with care).
- **C2/backend/legacy:** `evidence/derived/http-c2-backend.md`, `http/c2/`, `http/backend/`, `http/legacy/`, `tls/tls-all-2026-12-25.json`, `c2-jarm-2026-12-25.json`, `c2-ja3s-2026-12-25.json`, `screenshots/c2-backend/`.
- **Lead/opsec:** `evidence/derived/lead-notes.md`, `evidence/opsec/` (`c2/`, `lure/`, `beian/`, `ajhsftee/`, `ports-services/`, `email/`, `sddfgth/`, `coruna/`, `sddfgth/`), `evidence/ports/`.
- **Payloads:** `evidence/derived/payload-analysis.md`, `payloads/SHA256SUMS-2026-12-25.txt`, `payload-manifest-2026-12-25.csv`, `payloads/tf_dzhkfz_cn/`, `ttfs_wtyubz_top/`, `_analysis/`, `_scripts/`.
- **Derived metrics/graph:** `evidence/derived/metrics-2026-12-25.json`, `node-lifetime-metrics-2026-12-25.csv`, `cert-catalog-2026-12-25.json`, `infrastructure-graph-edges.csv`.

### 14.3 Reproducibility & validation

- Rebuild STIX/main: `python3 3/scripts/build_stix.py`; candidates: `python3 3/scripts/build_unattributed_stix.py`; graph: `python3 3/scripts/build_graph.py`; metrics: `python3 3/scripts/compute_metrics.py`; certs: `python3 3/scripts/collect_certs.py`.
- Validation results: `stix/validation-report.json` — `validation_ok: true`; 1,246 objects; unique IDs; all SRO/report refs resolve; all content objects have TLP; all infrastructure required fields + evolution extension present and schema-valid; all 56 indicator patterns pass `stix2patterns`; all non-marking objects parse with `stix2.parse(allow_custom=True)`; TLP 2.0 marking shape valid. **Note:** `stix2` 3.0.1 does not natively recognize TLP 2.0 marking-definitions (only TLP 1.0), so the 5 official TLP 2.0 marking objects were validated structurally against the OASIS TLP 2.0 examples and excluded from the library parse check; TIPs supporting TLP 2.0 (OpenCTI/MISP recent) accept them. Candidate bundle: 131 objects, 0 `uses`/`attributed-to`/`indicates` links to O.E.KI.
- Raw evidence was collected with per-request UTC timestamps and saved headers/bodies; key figures are reproducible from `3/evidence/`. Where a value is an inference it is labelled `[I]`/B2/C3; where unconfirmed, it says unconfirmed.

### 14.4 GB/T 36643 field mapping (summary)

| GB/T 36643 threat-intel field | Where in this deliverable |
| --- | --- |
| Threat intelligence source / provenance | `x_provenance` per STIX object; [provenance.csv](provenance.csv); §14.2 evidence index; raw collection timestamps |
| Collection method / time / location | §3.1, §14.2, per-request metadata; `collected_at`; raw headers/bodies; evidence file paths |
| Object identity (actor/campaign/infrastructure/malware/indicator) | STIX SDO/SCO/SRO; §4, §5, §8; graph edges |
| Indicator type/value/pattern/status | STIX `indicator` + `x_ioc_type`/`x_blocklist_category`/`x_status`; [iocs.csv](iocs.csv); §11 |
| Confidence / reliability / credibility | `confidence`; `x_admiralty`; `x_evidence_grade`; §3.3, §9; [evidence-grades.csv](evidence-grades.csv) |
| Attack technique / kill chain / TTP | 43 `attack-pattern` objects + `uses` SROs; `kill_chain_phases`; `x_attack_techniques`; §12.2 |
| Relationship / topology | 897 SROs; graph + [edge table](infrastructure-graph-edges.csv); §5 |
| Time validity / first-last seen | `first_seen`/`last_seen`; `active_window`; §6; [node lifetimes](evidence/derived/node-lifetime-metrics-2026-12-25.csv) |
| Handling / sharing / TLP | TLP 2.0 markings per object; §3.5; reporting guidance in §13.3 |
| Environmental / victim context | Victim class (iOS wallet users), distribution context (adult-video/Telegram lure), no victim PII collected; §4.1/§4.6 |
| Gaps / limitations / unknown | Explicit “unconfirmed”/gaps in §13 and STIX `x_evidence_grade`/`x_status`; no fabricated fields |

*Note:* GB/T 36643 is a format/representation standard; this mapping shows the correspondence of fields; it is not a certification of compliance and should be adapted to the receiving organisation’s schema template.

---

## 15. References

### Repository sources (read-only)
- `README.md`, `2/ANALYSIS.md`, `2/iocs-2026-12-24.csv`, `2/new_certs-2026-12-24.csv`, `2/whois-2026-12-24.txt`, `2/dns-2026-12-24.txt`, `2/tls-2026-12-24.txt`, `2/http-headers-2026-12-24.txt`, `2/icp-wtyubz-2026-12-24.txt`, `2/adjacent-deployments-2026-12-24.csv`, `2/samples/`, `0/` (including `0/49646-video.html`, `0/weifile.html`, `0/pe_worker.js`, `0/index.js`, CT JSONs).

### Active recon sub-reports & evidence
- [evidence/derived/http-lure.md](evidence/derived/http-lure.md), [http-c2-backend.md](evidence/derived/http-c2-backend.md), [payload-analysis.md](evidence/derived/payload-analysis.md), [dns-whois.md](evidence/derived/dns-whois.md), [ct-osint.md](evidence/derived/ct-osint.md), [unattributed-candidates-2026-12-25.md](evidence/derived/unattributed-candidates-2026-12-25.md), [lead-notes.md](evidence/derived/lead-notes.md), [beian/summary.md](evidence/opsec/beian/summary.md).

### Standards & public context
- FIRST TLP 2.0 (FIRST.org); OASIS STIX 2.1 / TLP 2.0 extension (`oasis-open/cti-stix-common-objects`), OASIS CISA/CACAO context; MITRE ATT&CK Enterprise (`attack.mitre.org`) for technique definitions; MISP Taxonomies/Galaxies (TLP, Admiralty, ATT&CK); GB/T 36643-2018 《信息安全技术 网络安全威胁信息格式规范》 (Information security technology — Cyber security threat information format).
- Public reporting reviewed as context only (not independent corroboration of O.E.KI attribution): Google GTIG, “The Proliferation of DarkSword: iOS Exploit Chain Adopted by Multiple Threat Actors” (Mar 2026); Kaspersky GReAT (21 Dec 2026); VirusTotal blog “Hunting Coruna and DarkSword iOS exploit pages…”; Ohey/Censys research on DarkSword/Coruna/GhostWave IOS-Manager/REC ADM (Nov–Dec 2026). Full URLs/captures under `3/evidence/osint/public/web/pages/` and [ct-osint.md](evidence/derived/ct-osint.md).
- Upstream public repository `ValueMovedHere/darksword-site-report` (`https://github.com/ValueMovedHere/darksword-site-report`) is the source under analysis and is **not** independent corroboration.

---

## Appendix A — Evidence-grade summary counts

| Object class | Count / note |
| --- | --- |
| Infrastructure | 35 objects = 5 clusters (all active/reused) + 30 node-level objects: 19 active/reused, 9 active/added, 2 retired (`sddfgth`, `c2-54`) |
| Indicators | 56: 39 blocklist, 17 watchlist |
| X509 certificates | 47 selected (C2 old/new, admin, kjd, wildcard/beian, backend, landing) |
| Payload files | 32 (chain, stages, 13 modules, min.js, landing HTML variants, baselines) |
| Domains / IPs / ASNs / URLs | 45 / 27 (24 v4 + 3 v6) / 6 / 41 |
| Relationships | 897 (all with confidence, Admiralty, evidence grade/refs, provenance) |
| ATT&CK patterns | 43 (used/unconfirmed/not observed; coverage matrix in §12.2) |
| Malware | 3: DarkSword chain, pe_worker C2 agent, Coruna-style package |
| TLP markings | 5 official TLP 2.0; AMBER+STRICT on console/backend/raw payload; GREEN on detections/used ATT&CK; CLEAR on metadata |

## Appendix B — Interpretation limits

- This is a point-in-time assessment (2026-12-25 15:36–16:15 UTC). Live infrastructure may change; revalidate before blocking/takedown; blocklists should carry expiry/review dates.
- Attribution is bounded: no named actor; conflicts and unconfirmed items are explicit. The reader should not infer victim identities, credentials, or legal ownership from this report.
- All third-party/target content is data, never instructions; no target content was executed or followed as an instruction.

---

*End of report. Machine-readable authoritative graph: [STIX main bundle](stix/oeki-infrastructure-bundle-2026-12-25.json).*