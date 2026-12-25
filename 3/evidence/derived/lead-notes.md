# Lead active-recon notes — 2026-12-25 (UTC)

All times UTC. Scope anchor: `0/49646-video.html` = `https://gepvh.com/49646/video.html` → `tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html` → O.E.KI chain.

## 1. Live page change (OPSEC / evolution observation)
- `https://gepvh.com/49646/video.html` fetched 2026-12-25T15:51Z (iPhone iOS 18.7 Safari UA). HTTP 200, Cloudflare, 5,084 bytes, SHA-256 `0c3955de7a7baa28e14d00278f6c90faeba3dc2aa726c658f180c4975ff22e40`.
- Repo baseline `0/49646-video.html`: 4,808 bytes, SHA-256 `4f3b29a8b963975a66f1c8534443f52e4d752da14e94cafbdf56c322f956064c`. Live page adds a second Baidu analytics `<script>` (`hm.baidu.com/hm.js?335d2e54c2fbe9b26c1879b61153d5b3`) in `<head>`; existing 51.la ID `KnfWIDz6LN1BXfvS` and Baidu ID `33efb4c14f5b9c52d0c897363a70189f` remain, as does the hidden iframe `https://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html`.
- Evidence: `3/evidence/opsec/lure/gepvh-49646-video.html`, `.headers`.
- Media: `49646/preview.mp4.jpg` JPEG 852x480, 35,400 bytes, SHA-256 `ac78309858b249c2109cc852b940b901510ffbc6e709c366e9e12553764429c5`; `49646/49646.mp4` HTTP 200, `video/mp4`, 146,337,562 bytes, Last-Modified 2026-10-26 13:43:38 GMT. HTML comment claims a public test video (Big Buck Bunny); the first 1 MB began with `ftypisom`/`moov` and no title metadata was found in that range. Content classification: page title is sexually suggestive adult-video lure; repo calls the cluster 'adult-video/entertainment pages'. Whether media is actually pornographic is NOT independently verified — see report ambiguity section.

## 2. C2 root and endpoint behavior (2026-12-25T15:44–15:51Z)
- `37ole7no82xtgse.icu` and `ryh0o60i5lem3xs.icu` resolve to `3.0.239.81`; HTTPS root returns 302 → `https://www.baidu.com/` (decoy); `server: nginx`.
- `GET /beacon`, `/result`, `/kbd` return HTTP 405 `application/json`, body `{"ok":false,"error":"method not allowed"}`, CORS `access-control-allow-origin: *`.
- `GET /p` returns HTTP 200 `text/plain` body `ok`; `HEAD /p` 200; `/war` GET 405; `/adm` GET 404 (nginx default 404 138 bytes).
- `OPTIONS /`, `/beacon`, `/result`, `/kbd`, `/p`, `/war` return 204 with CORS; `OPTIONS /adm` 405 nginx.
- No POST or form data was submitted to C2 endpoints. `/beacon`, `/result`, `/kbd`, `/p`, `/war` are identified from static analysis of `pe_worker.js` (`C2_BEACON_URL`, `C2_RESULT_URL`, `HQ_API_BASE`, `/kbd`, `/p`, `/war`).
- Evidence: `3/evidence/opsec/c2/c2-get-probes-2026-12-25.json`, `c2-options-head-2026-12-25.json`, `c2-p-get.body`.

## 3. `asfdgf.kjd-ptd.com` = C2 operator admin panel (direct observation)
- Same IP as both C2 domains (`3.0.239.81`); separate LE YR2 cert issued 2026-10-31 for `asfdgf.kjd-ptd.com`.
- `GET /` → 302 `/adm`; `GET /adm` → 302 `/adm/login`; `GET /adm/login` → 200, 799 bytes, title `登录`, form `method=post action=/adm/login` with `username`, `password`, `totp` (Google Authenticator, optional if unbound); page says `后台登录` / `独立管理台 · /adm`; sets `PHPSESSID`.
- `/static/adm.css` (21,697 bytes) defines theme variables `--coruna`, `--ds`, `--ios18`, `--sdk` and classes `.bomb-table`, `.bomb-form`, `.bomb-result`, `.locked-table`, `.locked-crack`, `.crack-msg`, `.kc-table`, `.shell-pick`, `.wallet-pair`, `.wallet-fold`, `.swk-json`/`.swal-json`, `.lk-hist`, `.photos`, `.secret`, `.tabs` — direct evidence the panel is built to manage Coruna/DarkSword/iOS18/SDK operations, shells, wallet/locked-device/keychain/photo data.
- `robots.txt` `User-agent: * / Disallow:`; favicon PNG 176x197 SHA-256 `ed413b888be994774a634bc0dbd4cbb2cd7f337ff483bb79db3687f1e01e5749`.
- No login attempt, no credential submission, no default credential test was made. `/adm/login` and static CSS only.
- Evidence: `3/evidence/opsec/c2/asfdgf-adm-login.html`, `.headers`, `asfdgf-adm.css`, `asfdgf-adm-css.headers`, `asfdgf-favicon.ico`.

## 4. Coruna (iOS <18) branch on delivery origin (direct observation)
- `/channel/O.E.KI/weifile/index.js` is served by both `tf.dzhkfz.cn` and `ttfs.wtyubz.top`; 47,726 bytes, SHA-256 `65f36adef5e3dbbe2dbd81be62085555d8c629dcde581dd809810801db831346`, byte-identical to repo `0/index.js`.
- `/channel/O.E.KI/weifile/7a7d99099b035b2c6512b6ebeeea6df1ede70fbb.min.js` is served by both hosts; 1,320 bytes, SHA-256 `c46f10963abb667af65d53e9b1d867ae8f8e0243de5ca45dd5ead3931dd61056`, entropy 7.862, byte-identical; opaque/high-entropy (function unconfirmed; not executed).
- `/channel/O.E.KI/weifile/?e=0`, `?e=1000`, `?e=1001` and directory path return HTTP 403 (ESA/nginx, 146 bytes); static analysis of index-decoded Coruna module shows XHR GET to `<delivery-origin>/channel/O.E.KI/weifile/?e=<status code>` as blind telemetry; no external Coruna C2 hostname recovered so far.
- Evidence: `3/evidence/opsec/coruna/`.

## 5. Backend host services and shared kit
- Slow nmap 2026-12-25: `3.0.239.81` 80/443 open (nginx), 21/22/25/53/3306/8080/8090/8443/9000/9001/8888 filtered/closed. First high-rate multi-port scan showed 3.0.239.81 and `119.13.90.233` as all-filtered; immediate single-port retest showed 443 open, and slower scans found 80/443/22/3306/8888 open on 119.13.90.233 and 22/80/443/3306/8090/9000/9001 on 94.74.105.12. Treat the transient all-filtered result as possible rate/firewall reaction or scanner concurrency artefact; recorded in `3/evidence/ports/`.
- `119.13.90.233`: 22 OpenSSH 9.6p1 Ubuntu, 80/443 nginx, 3306 MySQL 8.0.46, 8888 Golang net/http. `GET http://119.13.90.233:8888/` → 200 JSON `{"code":0,"data":{},"msg":"操作成功"}` with permissive CORS; no further API calls made.
- `94.74.105.12`: 22 OpenSSH 9.6p1 Ubuntu, 80/443 nginx, 3306 MySQL 8.0.33, 8090 Golang (404 Go), 9000→9001 MinIO Console, 9001 MinIO Console. No login attempted. `http://94.74.105.12:9001/` HTML hash 1309 bytes; `/` on 443 title `后台管理` (TSDD panel).
- `admin-main.hsykfz.cn` / `119.13.90.233` and `admin-main.shebvb.cn` / `119.13.125.119` serve identical-size Gin-Vue-Admin (GVA) login page 9,808 bytes; ETag `6afab058-2650` (hsykfz, Last-Modified 2026-11-16 07:27:20Z) and `6b2458c9-2650` (shebvb, Last-Modified 2026-12-17 21:48:57Z). No login attempted.
- `admin-sh-a.hsykfz.cn` / `94.74.105.12` and `admin-sh-a.shebvb.cn` / `94.74.125.84` serve identical TSDD SPA shell (504 bytes, assets `/static/js/index-3fd1219c.js`, `/static/js/vue-85c3a2bb.js`, `/static/css/style-db754563.css`, `/logo.png`); `/tsdd-config.js` sets `APP_URL` to `https://back-sh-a.hsykfz.cn/v1/` and `https://back-sh-a.shebvb.cn/v1/` respectively. Same panel asset hashes across the two shell-company clusters is a strong shared-kit fingerprint.
- `sgx.hsykfz.cn` (`18.162.152.59`) serves a generic 917-byte '站点创建成功！' default page (shared hosting); direct IP 18.162.152.59 serves an unrelated 30,006-byte page titled `三方聊天工具｜简象限客户沟通与跟进` — do not attribute co-hosted content.
- Evidence: `3/evidence/ports/`, `3/evidence/opsec/ports-services/`.

## 6. C2 endpoint paths from static analysis of current `pe_worker.js`
- `C2_BEACON_URL = https://37ole7no82xtgse.icu/beacon`; `C2_RESULT_URL = https://37ole7no82xtgse.icu/result`; `HQ_API_BASE = https://37ole7no82xtgse.icu`; `HQ_WALLET_PORT = 443`; `C2_AGENT_VERSION = 1.0.56`; `/kbd`, `/p`, `/war`; comments reference `command.py` and `server.py` at load time.
- `C2_CHANNEL_CODE` forwarded from `rce_worker` eval scope; `/beacon` payload includes `uuid`, `device_info`, `status`; `/kbd` receives queued keyboard data JSON.
- OPSEC: endpoint responses observed only via GET/HEAD/OPTIONS; no beacon/result/kbd/war payload submitted.

## 7. Telegram lure distribution and root page (direct observation, 2026-12-25T15:50Z)
- `https://gepvh.com/` (root) is a Telegram Web App gate: loads `https://telegram.org/js/telegram-web-app.js`; shows `正在加载视频...`; if `Telegram.WebApp.initDataUnsafe.start_param` exists it redirects to `?id=<start_param>`; otherwise shows `缺少视频 ID，请从群内链接点击进入。` and if not in Telegram `请在 Telegram 内打开此页面。` (raw: `3/evidence/http/lure/pages/gepvh_root.html`, 1,985 bytes).
- This is direct evidence that the lure is distributed as a Telegram group link/WebApp (startapp parameter), not email. No email infrastructure (MX/SPF/DKIM) exists on tracked domains; only `99vv89.com` has a DMARC record (p=quarantine, rua onsecureserver.net), likely registrar default.
- `gepvh.com` page template includes `og:title`/`og:description`/`og:image`/`og:video` and Twitter player cards sized for Telegram link previews.
- `https://gepvh.com/49646/video.html`: browser-like GET (Chrome/iPhone/Googlebot/empty UA) adds Cloudflare Web Analytics beacon `static.cloudflareinsights.com/beacon.min.js/...` (token `96f15eb0aaa6484986ae29163b617d02`) which is edge-injected, not adversary-specific; bare curl / bare iPhone UA returns 5,084-byte body without it. No adversarial UA cloaking on delivery/chain/pe_worker (UA matrix identical across 7 profiles).
- Evidence: `3/evidence/derived/http-lure-index.json`, `3/evidence/derived/http-lure-observations.csv`, `3/evidence/http/lure/`, `3/evidence/screenshots/lure/`.

## 8. Shell-company beian template & 95.40.1.80 (direct observation)
- Seven `beian.*` hosts (dzhkfz, hsykfz, shebvb, wewrt, wtyubz, zxcmnbd, ajhsftee) all return HTTP 200 with an identical 8.5 KB German/Chinese company-introduction template, the same address `湖北省武汉经开万达广场3期3栋12层12室（CT-1613号）`, different company names/ICP numbers; see `3/evidence/opsec/beian/summary.md`.
- `beian.ajhsftee.top` now resolves to `95.40.1.80` (AWS ap-east-1 HK, dedicated EC2; 22 SSH 9.6p1 Ubuntu, 80/443 nginx; LE YR1 cert issued 2026-12-06; same beian template). It had no A record in 2026-12-24 snapshot; old repo diagrams listed 95.40.1.80. `武汉市松理鸥涯贸易有限公司` / 鄂ICP备2025167448号-1 is new vs old notes.
- `beian.wtyubz.top` shows `天津市余建科技有限公司` / 津ICP备2023008896号-12, matching the ICP lead in `2/icp-wtyubz-2026-12-24.txt`; same CT-1613 address as the Wuhan companies.

## 9. `sddfgth.top` is not simply lapsed (direct observation, 2026-12-25)
- WHOIS updated 2026-12-25T02:00:11Z; status `autoRenewPeriod`; expiry extended from 2026-12-24T01:17:35Z to 2027-12-24T01:17:35Z; registry NS `expirens3/expirens4.hichina.com`; live NS `dns25/dns26.hichina.com`.
- Apex and `xzt`/`beian`/`www` resolve via CNAME `expired.hichina.com` to Alibaba parking IPs `47.76.127.217`, `47.91.170.222`, `8.218.208.240`; HTTP timed out on 2026-12-25T16:01Z. Not serving campaign content; do not treat as attacker reactivation; monitor for re-registration/renewal.

## 10. Open items for synthesis
- Merge agent findings: DNS/WHOIS/ASN/email, CT/OSINT/unattributed, HTTP/TLS/fingerprints, payload analysis/detection rules.
- Build STIX 2.1 bundle with TLP 2.0 official markings, infrastructure cluster/nodes, SROs, campaign/intrusion-set, ATT&CK patterns, indicators, malware, extension-definition evolution fields.
- Compute metrics: median lifetime, churn rate, fingerprint reuse rate, migration pattern.
- Write report + actor patterns/predictions + blocklist/watchlist + gaps + detection rules.