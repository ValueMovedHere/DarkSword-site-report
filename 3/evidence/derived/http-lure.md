# DarkSword / O.E.KI — HTTP, TLS and application fingerprinting of LURE and DELIVERY nodes

**Collection window (UTC):** 2026-12-25 15:46:57 – 16:03:07 (main automated sweep 15:50:16 – 16:02:04).
**Task:** task-3 (http-lure). **Operator:** agent `http-lure`, DarkSword site report refresh.
**Scope:** 8 landing domains (9 landing URLs, including `gepvh.com/`), `gepvh` media HEADs, delivery hosts `tf.dzhkfz.cn` and `ttfs.wtyubz.top`, UA/referer/HEAD/`/hit` behaviour tests, leaf TLS certificates, JA3S, JARM, favicon hashes and headless-Chromium screenshots.
**Machine-readable index:** `3/evidence/derived/http-lure-index.json` (plus `http-lure-observations.csv`); raw evidence under `3/evidence/http/lure/`, `3/evidence/http/delivery/`, `3/evidence/tls/lure-delivery/`, `3/evidence/screenshots/lure/`.

Admiralty grading used in this report: **A** = completely reliable source, **B** = usually reliable, **C** = fairly reliable, **D** = not usually reliable, **E** = unreliable, **F** = cannot be judged; **1** = confirmed by other sources, **2** = probably true, **3** = possibly true, **4** = doubtful, **5** = improbable, **6** = cannot be judged. `[F]` marks a directly observed fact, `[I]` an analytic inference or attribution judgement. All HTTP/TLS observations are first-party active captures with raw evidence preserved; exact per-request UTC timestamps are in the index and in each `meta/*.json`.

## 1. Method, scope and OPSEC

- **Read-only active collection only:** unauthenticated HTTP/HTTPS GET/HEAD/OPTIONS, TLS handshakes (`openssl s_client`), JARM/TLS ClientHello probes, favicon/page fetches, and headless Chromium page rendering. No payload JavaScript was executed; `rce_loader.js`, `pe_worker.js` and the relative `weifile/index.js` were retrieved only to record metadata/hashes (bodies not retained; task-5 owns payload analysis). No form submission, login, credential attempt, admin access, port scan, exploitation, or DoS was performed; the untracked `k0` file was not read or used.
- **Rate limiting:** HTTP requests were spaced ~1.15–1.60 s apart with jitter; JARM ~1 TLS probe/s; public IP-echo calls were two single requests. Exact timestamps are recorded per observation.
- **`/hit` OPSEC:** the bare `/hit` endpoint was fetched without `t` or `k` parameters (it returned a 1×1 GIF). No valid hit token was submitted to avoid writing victim-like telemetry to the adversary service. `/hit?t=...&k=html` with real/synthetic parameters was therefore **not** requested; valid-hit logging behaviour remains unverified (F6). The bare calls may themselves have created minimal access-log entries; this is disclosed.
- **Screenshots OPSEC:** Chromium headless rendered landing pages with delivery/C2/shell domains mapped to `~NOTFOUND` via `--host-resolver-rules`, so the hidden iframe chain was not fetched or executed during rendering. Landing-page analytics/ad scripts could still run as part of normal rendering.
- **JA3S limitation:** live packet capture was attempted but is not permitted for uid 1000 (`CAP_NET_RAW` missing; `/usr/bin/dumpcap` not executable). TShark 4.6.10 is installed and exposes `tls.handshake.ja3s`, but could not capture. JA3S was therefore computed per the Salesforce JA3S specification from the ServerHello parsed out of `openssl s_client -trace` (OpenSSL 3.6.5 ClientHello) — explicitly permitted by the task.
- **Cloaking test limits:** only the specified UAs, referers, methods and one egress IPv4 (194.29.186.134, Hong Kong-side Cloudflare/ESA edges; verified via `api.ipify.org` at 16:03:07Z) were tested. Geo/IP/time-based cloaking cannot be excluded.
- **Analyst-infrastructure note (internal):** the observer egress IPv4 above appears in raw evidence only as the `kt_ips` cookie value and in the egress check; it is **not** an adversary IOC and should be redacted before any public release of this evidence.
- **No blocking, WAF challenge, 403/429 or redirect change was observed** at any point; all responses were the expected 200/301/404.

## 2. Key findings

1. **[F, A1] All 8 landing pages carry a hidden iframe in server-rendered HTML, for every tested User-Agent including Googlebot and bare curl.** No click or JavaScript injection at the landing page is needed to load the chain. Seven pages point to `https://ttfs.wtyubz.top/channel/O.E.KI/weifile/weifile.html`; `gepvh.com/49646/video.html` points to `https://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html`. The iframe is 1 px/offscreen with `pointer-events:none`; exact attributes are in §3.
2. **[F, A2] The seven non-`gepvh` landing pages are adult-video/gambling properties in three template families (久久热 ×4, 青娱乐 ×2, 有基zz/YJizz ×1), not legitimate compromised sites; `gepvh` is a single-video page with a Telegram WebApp root.** The iframe sits inside the page template (same snippet across 7 sites; different style/placement at `gepvh`), and is identical for Googlebot and curl. **[I, B2]** this indicates operator-level or template/server-level injection rather than a client-side/single-page compromise; whether the site owner or a third party with server/template access added the iframe cannot be determined from HTTP alone (C3).
3. **[F, A1] Both delivery hosts serve byte-identical content from a common origin.** For every body-bearing path tested (`/`, weifile, frame, frame?c, rce_loader, pe_worker hashes, relative `index.js`, `/hit`, 404s, plain-HTTP responses) the decoded-body SHA-256 matches between `tf.dzhkfz.cn` and `ttfs.wtyubz.top`; the root default page, nginx 404 page, ETags and Last-Modified values are identical. Headers show Alibaba Cloud ESA (`Server: ESA`, `via: ens-cache*.l2hk*.hk24`, `EagleId`, `x-swift-*`) in front of an nginx origin.
4. **[F, A1] Server-side channel validation is absent on the static delivery paths.** `/channel/X.Y.ZZ/weifile/weifile.html` returns the exact same 2,619-byte weifile (`cbd2c4cd…`), and `/channel/X.Y.ZZ/weifile/index.js` HEAD returns the same ETag/Last-Modified as the O.E.KI path. Channel routing is client-side JS in the weifile. The root `/index.js` and `/log.html` are 404; the actual iOS<18 entry is the relative path `/channel/O.E.KI/weifile/index.js` (47,726 bytes, `65f36ade…`, not retained for analysis; it also matches on both hosts).
5. **[F, A1] `/hit` is a live 1×1 GIF pixel endpoint on both delivery hosts.** Bare `GET /hit` (and even `OPTIONS /hit`) returns `200`, `Content-Type: image/gif`, `Content-Length: 42`, GIF89a `ef1955ae…`, with `Cache-Control: no-cache`, CORS `*` and ESA cookies. In a cookie-jar sequence, weifile → bare `/hit` → weifile/frame/pe_worker produced identical chain bodies and no new cookies; no behaviour change was observed. Valid `t/k` hit logging was deliberately not submitted (F6).
6. **[F, A2] No adversarial UA, Referer or HEAD/GET cloaking was observed.** All seven UA profiles returned identical bytes for weifile, frame?c and pe_worker (single hash each). Referer tests (expected/wrong/absent) on weifile, frame, rce_loader and pe_worker all returned identical bytes. The only response-body difference seen was on `gepvh`: browser-like `Accept` headers cause a Cloudflare Insights beacon script (5,451 B) to be present; requests without browser `Accept` headers get 5,084 B without the beacon. The hidden iframe is present in **both** variants. No 403/429/WAF behaviour occurred. Landing-page bodies show minor request-to-request gambling-ad rotation, not UA cloaking.
7. **[F, A1] TLS is uniform TLS 1.3 / `TLS_AES_256_GCM_SHA384`.** Landing certificates are per-domain (~90-day; 5× Google Trust Services WE1, 3× Let's Encrypt YE1/YE2) with no SAN shared between landing and delivery hosts. Delivery certificates are the same Let's Encrypt YE2 wildcards recorded on 2026-12-24: `*.dzhkfz.cn` (2026-12-13→2027-03-13, SHA-256 `1B:F1:65:0E…`) and `*.wtyubz.top` (2026-12-17→2027-03-17, SHA-256 `6F:F4:AF:46…`). Two landing hosts (`99vv89.com`, `99re.me`) are not Cloudflare-fronted and present Let's Encrypt YE1/YE2 certs; the rest are Cloudflare (GTS WE1 except `qyul30.com` LE YE2).
8. **[F, A1] JARM and JA3S separate the edge stacks cleanly.** Cloudflare landing hosts (6) share JARM `27d40d40…d525c` and JA3S `907bf3ec…` (`771,4866,51-43`). `99vv89.com` and `99re.me` share JARM `1dd40d40…c08d` and JA3S `15af977c…` (`771,4866,43-51`), distinct from both Cloudflare and ESA. Both delivery hosts share JARM `40d40d40…536a3` and JA3S `907bf3ec…`; the JARM scanner was validated against the upstream Salesforce reference on `tf.dzhkfz.cn` (exact match).
9. **[F, A2] Favicon/template pivots tie the landing clusters together and separate `gepvh`.** 久久热 pages (99vv89, www.99vv82, 99jj16, 99re.me) share favicon `522bd317…` (mmh3 `-739665937`), cnzz ID `1281020458`, `main.min.js?v=8.5`, PHP/7.4.33 and `PHPSESSID`; 青娱乐 pages (qyul30, qyl0016) share favicon `2784a306…` (mmh3 `948962059`), 51.la ID `K0M7jJZ2aLak9nj3`, `main.min.js?v=5.3`; `zgg77`/`www.zgg77.com` favicon `3bcedd39…` (mmh3 `-439504895`), PHP/5.6.40, 51.la `K0MAVX1RpD0hvyX2`, generator YJizz. All 7 non-gepvh pages share ad domains `99re.com`, `fcw1.site`, `gc11mzg.lol`, `gdh288.com` and the same hidden-iframe snippet. `kt_ips=194.29.186.134` on qyul30/qyl0016/zgg77 is the observer's egress IPv4 (verified), **not** an adversary indicator.
10. **[F, A1] File timeline on the delivery origin:** default root page 2026-09-25 08:40:30 UTC; `frame.html` 08:47:05; relative `index.js` 08:47:55; `rce_loader.js` 2026-10-14 17:02:47 (SHA-256 `ef401bdb…` — exactly matches baseline `0/rce_loader.js`); `weifile.html` 2026-11-05 08:39:20 (SHA-256 `cbd2c4cd…`, `/hit?t=…&k=html` variant); `pe_worker.js` 2026-12-23 10:47:07 (878,811 B, SHA-256 `ba3ff872…`, matches `2/samples/pe_worker_2026-12-23.js`). Nothing changed during the session (verify re-fetch ~11 min later: identical hashes/ETags).

## 3. Landing / lure nodes (Part A)

### 3.1 Results table

All GETs used the iPhone iOS 18.7 Safari UA (unless noted), followed redirects (max 5), and decoded compressed bodies for hashing. Raw headers are in `3/evidence/http/lure/headers/<obs_id>.hdr`; bodies in `pages/` (or `ua/` for the UA/isolation tests); parsed features in `meta/<obs_id>.parsed.json`; exact times in `http-lure-index.json`.

| Obs ID (time UTC) | Final URL / hops | Edge / peer IPv4 | Decoded size / SHA-256 prefix | `<title>` | Hidden iframe target & style | Template cluster | Screenshot |
|---|---|---|---|---|---|---|---|
| `gepvh_49646_video` 15:50:16Z | `https://gepvh.com/49646/video.html` (200, 1 hop) | Cloudflare `104.21.81.200` | 5,451 B / `a57499a32cacd505` | 绝美身材的女御果然就是不一样 | `tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html`; **style B** | Gepvh single-video / Telegram | `gepvh_49646_video.png` |
| `gepvh_root` 15:50:17Z | `https://gepvh.com/` (200, 1 hop) | Cloudflare `104.21.81.200` | 1,985 B / `f2a147315ea0ff1d` | (empty; text “正在加载视频...”) | none | Gepvh Telegram WebApp loader | — |
| `99vv89_root` 15:50:19Z | `https://99vv89.com/` (200, 1 hop) | nginx `64.32.9.195` (no CF headers) | 89,240 B / `44075b2627c4529e` | 久久热视频/这里只有精品 | `ttfs.wtyubz.top/.../weifile.html`; **style A** | 久久热 | `99vv89_com.png` |
| `99vv82_root` 15:50:20Z | `https://www.99vv82.com/` (200, 1 hop) | Cloudflare `104.21.10.29` | 89,533 B / `04467604171f02b3` | 久久热视频/这里只有精品 | `ttfs.wtyubz.top/.../weifile.html`; **style A** | 久久热 | `99vv82_com.png` |
| `99jj16_root` 15:50:23Z | `https://99jj16.com/` (200, 1 hop) | Cloudflare `104.21.11.42` | 89,270 B / `40acf58781fd671f` | 久久热视频/这里只有精品 | `ttfs.wtyubz.top/.../weifile.html`; **style A** | 久久热 | `99jj16_com.png` |
| `99re_root` 15:50:27Z | `https://99re.me/` (200, 1 hop) | nginx `170.178.180.235` (no CF headers) | 88,897 B / `52760f1be3ef1e01` | 久久热视频/这里只有精品 | `ttfs.wtyubz.top/.../weifile.html`; **style A** | 久久热 | `99re_me.png` |
| `qyul30_root` 15:50:21Z | `https://qyul30.com/` (200, 1 hop) | Cloudflare `104.21.63.138` | 80,753 B / `9e52a9357cdee3c1` | 青娱乐主页 | `ttfs.wtyubz.top/.../weifile.html`; **style A** | 青娱乐 | `qyul30_com.png` |
| `qyl0016_root` 15:50:25Z | `https://qyl0016.com/` (200, 1 hop) | Cloudflare `104.21.47.156` | 81,096 B / `a09334a8de8cd209` | 青娱乐主页 | `ttfs.wtyubz.top/.../weifile.html`; **style A** | 青娱乐 | `qyl0016_com.png` |
| `zgg77_root` 15:50:29Z | `https://zgg77.com/` **301** → `https://www.zgg77.com/` (200, 2 hops) | Cloudflare `172.67.170.32` | hop0 529 B; final 80,550 B / `085205ae8f8abb8c` | 有基zz首页 | `ttfs.wtyubz.top/.../weifile.html`; **style A** | 有基zz / YJizz | `zgg77_com.png` |

Notes on the table: the `zgg77` 301 hop returns a small 529-byte body and `Location: https://www.zgg77.com/`; the apex TLS certificate already covers `*.zgg77.com`. Body hashes are the decoded HTML; compressed wire sizes differ. `99vv89`, `99vv82`, `99jj16`, `99re` body sizes vary slightly between requests because the homepage rotates ad/video blocks (e.g., 99vv89 89,240 B at 15:50:19Z vs 89,473 B at 15:53:47Z; the diff is a rotating “赞助商” spot). A full `diff` of `99vv89` initial vs a later fetch confirmed only that ad block difference. `zgg77`’s later 80,183 B `curl_default` response differed from the browser-header 80,550 B response only by the Cloudflare Insights `<script>` (same as `gepvh`).

### 3.2 Exact hidden-iframe attributes and placement

- **Style A — used on all seven non-gepvh landing pages (single iframe each):**
  ```html
  <iframe src="https://ttfs.wtyubz.top/channel/O.E.KI/weifile/weifile.html" style="position:absolute;width:1px;height:1px;opacity:0;pointer-events:none;top:-9999px;"></iframe>
  ```
  It appears in static server-rendered HTML: for the 久久热 pages directly after `<div class="container">` and before a `<style>` block; for 青娱乐/YJizz directly after the opening `<div class="content">`. No `width`/`height` HTML attributes, no `sandbox`, no `aria-hidden`, no `tabindex`, no `hidden` attribute; the hiding is inline CSS only.
- **Style B — `gepvh.com/49646/video.html` (single iframe):**
  ```html
  <iframe src="https://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html" style="position:fixed;top:0;left:-1000px;pointer-events:none;border:0"></iframe>
  ```
  It appears inside `<head>` immediately after `<title>` and before the Telegram/OG tags. `0/49646-video.html` (baseline) already contained the iframe; current page adds a Baidu hm script (and CF receives the beacon at edge).
- **`gepvh.com/` root has no iframe.** It is a Telegram mini-app loader: loads `telegram.org/js/telegram-web-app.js`, shows “正在加载视频...”; if inside Telegram with a `start_param` it runs `location.replace('?id=' + encodeURIComponent(startParam))`, otherwise it says “缺少视频 ID，请从群内链接点击进入。” / “请在 Telegram 内打开此页面。”. This is an important distribution clue: the `gepvh` video pages are designed for Telegram sharing (the video page carries `og:video` + Twitter player-card tags; comments in the HTML say Telegram/social preview thumbnails are the key, and claim the video source is “公共测试视频（Big Buck Bunny）”, while the served title/poster/31:03 video and screenshot are adult content — boilerplate/deceptive developer comments).

### 3.3 Application fingerprints and third-party resources

| Cluster / site | Server & PHP | Cookies | Scripts / analytics IDs | Forms | Shared external/ad domains (selection) |
|---|---|---|---|---|---|
| 久久热 (`99vv89`, `www.99vv82`, `99jj16`, `99re.me`) | CF or nginx; `X-Powered-By: PHP/7.4.33`; `Cache-Control: no-store, no-cache, must-revalidate`; `main.min.js?v=8.5` | `PHPSESSID=…; path=/; domain=.<site>; SameSite=Lax` | cnzz `z_stat.php?id=1281020458`; histats (`s10.histats.com`); CF Insights on CF-fronted `99vv82` (token `8df399e8…`) and `99jj16` (`853141b7…`); no CF beacon on direct-nginx `99vv89`/`99re` | 1 GET search form per page (`/search/`, input `q`), no password fields | `99re.com`, `99re.eth.limo`, `99jj54.com`, `gdh288.com`, `gdh8869.com`, `fcw1.site`, `gc11mzg.lol`, `1jj8.vip`, `img-game.com`, `img-123.com`, `s4.cnzz.com`, `s10.histats.com`, `sc01.alicdn.com`, plus rotating gambling/ad hosts (`*.top`, `*.hajbx.com`, `*.gxxpv.com`, etc.) |
| 青娱乐 (`qyul30`, `qyl0016`) | CF; no PHP version header; same no-store policy; `main.min.js?v=5.3` | `PHPSESSID=…; domain=.<site>` **and** `kt_ips=194.29.186.134` (= observer IPv4, verified) | 51.la `sdk.51.la/js-sdk-pro.min.js?id=K0M7jJZ2aLak9nj3` (shared); CF Insights token `31db9cd3…` on qyul30, `9e88d340…` on qyl0016 | 1 GET search form (`/search/`, input `q`), no password fields | `99jj34.com`, `pp.vpp55.com`, `qxx556.com`, `gdh288.com`, `fcw1.site`, `gc11mzg.lol`, `img30.360buyimg.com`, `sc01.alicdn.com` |
| 有基zz / YJizz (`zgg77`) | CF; `X-Powered-By: PHP/5.6.40`; generator `YJizz`; `main.min.js?v=5.0` | `PHPSESSID=…` **and** `kt_ips=194.29.186.134` (= observer IPv4) | 51.la `…?id=K0MAVX1RpD0hvyX2`; CF Insights `12c01fd0…` | 1 GET search form (`/search/`, input `q`), no password fields | `99re.com`, `99jj34.com`, `gdh288.com`, `fcw1.site`, `gc11mzg.lol`, `pp.vpp55.com`, `img30.360buyimg.com`, `img-123.com`, `zzn44.com` |
| Gepvh (`gepvh.com`, video page) | CF; no PHP header; CF cache `DYNAMIC`; no `Last-Modified`/`ETag` on HTML | none set | 51.la `KnfWIDz6LN1BXfvS`; Baidu hm `335d2e54c2fbe9b26c1879b61153d5b3` and `33efb4c14f5b9c52d0c897363a70189f`; CF Insights token `96f15eb0aaa6484986ae29163b617d02`; `og:*` + `twitter:player:*` video tags | none | `sdk.51.la`, `hm.baidu.com`, `static.cloudflareinsights.com`, `tf.dzhkfz.cn` |

- The 久久热 pages brand themselves “久久热视频/这里只有精品” with a logo whose image/link points at `www.99re.me`; `99re.com` and `99re.eth.limo` (ENS/IPFS gateway) appear in links. These are mirror/brand domains of an adult-video network, with gambling banners (e.g., “4446.gg”, “508.cc”, “PG”, “一竞技”). Screenshots show adult thumbnails, VIP/login links, search, gambling banners and some broken image slots.
- 青娱乐 pages are visually near-identical to each other (same logo, banner layout, video listings; screenshots `qyul30_com.png` / `qyl0016_com.png`). `zgg77` uses the YJizz template with the same `kt_ips` cookie-setting behaviour and overlapping ad domains, but a different favicon/template and PHP/5.6.40.
- No forum, no login form submission, no credential capture page, no fake software-update prompt was observed; the only forms are GET site-search forms. No phishing-style password inputs were found (`password_field_count = 0` on all 9 landing URLs).
- GA/gtag comment markers exist in the 久久热 template (`<!-- Global site tag (gtag.js) - Google Analytics -->`) but no Google Analytics ID/script was observed; 99vv89/99re have no CF beacon because they are directly nginx-served.

### 3.4 Purpose assessment (facts vs inference)

- **[F, A1]** The pages are genuine-looking adult-video/gambling destinations (Chinese adult tube templates, adult thumbnails/titles, VIP/register links, gambling ad banners), not blank redirect shells or error pages. `gepvh` is a single-video adult page plus a Telegram WebApp loader; its 31:03 MP4 is 146,337,562 bytes (HEAD metadata only, not downloaded; `Last-Modified` 2026-10-26 13:43:38 UTC) and preview JPEG `Last-Modified` 2026-10-26 13:38:07 UTC. Screenshots confirm content.
- **[I, B2] All are purpose-built / operator-aligned properties rather than compromised legitimate sites.** Supporting facts: consistent per-cluster favicons, templates, analytics IDs, shared ad networks and brand cross-links; iframe injected in static template placement with no surrounding legitimate third-party widget; no legitimate-brand/business content anywhere in the pages; `gepvh`’s Telegram-mini-app root and video-card metadata are custom-built for social distribution. The alternative — an adult site whose server/template was compromised to inject a hidden iframe — cannot be excluded (C3), but even then the host is not a legitimate non-adult site. `99vv89`/`99re` run direct nginx while sibling mirrors run behind Cloudflare; `qyul30`/`qyl0016` use a different CA (LE vs GTS) despite the same template — consistent with a mirror/monetisation network where each domain is provisioned independently.
- **[F, A1]** `gepvh` media metadata: `HEAD /49646/preview.mp4.jpg` → 200, `image/jpeg`, `Last-Modified` Mon, 26 Oct 2026 13:38:07 GMT, `Cache-Control: max-age=2592000`, compressed at edge (gzip), no Content-Length in HEAD; `HEAD /49646/49646.mp4` → 200, `video/mp4`, `Content-Length: 146337562`, `Last-Modified` Mon, 26 Oct 2026 13:43:38 GMT, `Cache-Control: max-age=14400`. No media body was downloaded.

## 4. Delivery hosts (Part B)

Both delivery hosts were requested over HTTPS with the iPhone iOS 18.7 Safari UA, with GET and HEAD, following redirects only where noted. `rce_loader.js`, `pe_worker.js` and relative `index.js` were hash-only (bodies not retained); all HTML/small endpoints were saved. Raw bodies: `3/evidence/http/delivery/chain/`, `pages/`, `errors/`; headers `headers/`; metadata `meta/`.

### 4.1 Endpoint matrix and byte parity

`tf` = `https://tf.dzhkfz.cn`, `ttfs` = `https://ttfs.wtyubz.top`. Sizes are decoded body bytes; SHA-256 prefixes shown for readability (full values in index/meta). Unless stated, both hosts returned the same status and body.

| Path / test | Status | Decoded size / SHA-256 prefix | ETag | Last-Modified (UTC) | Content-Type / encoding | Notes |
|---|---|---|---|---|---|---|
| `/` GET (also `http://` root) | 200 | 917 / `3b319a1e7740a5e3` | `"6ab6337e-395"` | Fri, 25 Sep 2026 08:40:30 GMT | text/html, plain | Default Chinese hosting page: “恭喜，站点创建成功！”; states default `index.html` generated by system, FTP root, panel backend > FTP. Byte-identical on tf/ttfs and plain HTTP; **no HTTP→HTTPS redirect**. |
| `/channel/O.E.KI/weifile/weifile.html` GET (and plain HTTP) | 200 | 2,619 / `cbd2c4cd48e0f1ed…` | `W/"6aec40b8-a3b"` (`"6aec40b8-a3b"` uncompressed, per 2/http-headers) | Thu, 05 Nov 2026 08:39:20 GMT | text/html, gzip, chunked | Identical on tf/ttfs; `Cache-Control: no-cache`, CORS `*`, HSTS, `x-site-cache-status: DYNAMIC`. Matches `2/samples/weifile_O.E.KI_2026-12-24.html`. |
| `/next-chain/frame.html` GET | 200 | 3,186 / `62fd9708c4d651de…` | `W/"6ab63509-c72"` | Fri, 25 Sep 2026 08:47:05 GMT | text/html, gzip, chunked | Identical on tf/ttfs. |
| `/next-chain/frame.html?c=O.E.KI` GET | 200 | 3,186 / `62fd9708c4d651de…` | `W/"6ab63509-c72"` | Fri, 25 Sep 2026 08:47:05 GMT | text/html, gzip, chunked | Byte-identical to no-query frame: query `c` is ignored by the static server and consumed client-side. |
| `/next-chain/rce_loader.js` HEAD + GET (hash only) | 200 | 15,698 / `ef401bdb3c1164e1…` | `W/"6acfb5b7-3d52"` | Wed, 14 Oct 2026 17:02:47 GMT | application/javascript, gzip | Identical hash on tf/ttfs; **exactly matches baseline `0/rce_loader.js`**. `x-site-cache-status: BYPASS`, `X-Swift-*` headers. HEAD edge variance: initial tf HEAD sent no CL while ttfs HEAD (and the later tf verify HEAD) sent `Content-Length: 5169` (gzip wire); GET chunked. |
| `/next-chain/pe_worker.js` HEAD + GET (hash only) | 200 | 878,811 / `ba3ff8722274748a…` | `W/"6b2ba6ab-d68db"` | Wed, 23 Dec 2026 10:47:07 GMT | application/javascript, gzip | Identical hash on tf/ttfs; matches `2/samples/pe_worker_2026-12-23.js`; differs from baseline `0/pe_worker.js` as documented. BYPASS. |
| `/channel/O.E.KI/weifile/index.js` HEAD + GET (relative; hash only) | 200 | 47,726 / `65f36adef5e3dbbe…` | `W/"6ab6353b-ba6e"` | Fri, 25 Sep 2026 08:47:55 GMT | application/javascript, gzip | The real iOS<18 branch entry referenced by weifile (`index.js?` relative to weifile path). Identical on tf/ttfs; not retained/analysed (task-5). |
| `/index.js` (root) GET | 404 | 138 / `301bd9f16f94feed…` | `"6ab6337e-8a"` | — | text/html | nginx default 404; identical to unknown-path 404. Root `/index.js` is **not** the chain entry. |
| `/log.html` GET | 404 | 138 / `301bd9f16f94feed…` | `"6ab6337e-8a"` | — | text/html | Legacy `/log.html` endpoint is gone on both hosts (current weifile uses `/hit`). |
| `/hit` GET (bare, no t/k) | 200 | 42 / `ef1955ae757c8b96…` | — | — | image/gif (GIF89a 1×1 transparent) | `Content-Length: 42`, `Cache-Control: no-cache`, CORS `*`, ESA cookies; identical on tf/ttfs. `OPTIONS /hit` also returns the same 200 GIF (42 B). **No `t`/`k` submitted** (see OPSEC). |
| `/channel/X.Y.ZZ/weifile/weifile.html` (wrong channel) | 200 | 2,619 / `cbd2c4cd48e0f1ed…` | `W/"6aec40b8-a3b"` | Thu, 05 Nov 2026 08:39:20 GMT | text/html, gzip | Byte-identical to real O.E.KI weifile; channel segment not validated server-side. Wrong-channel `/channel/X.Y.ZZ/weifile/index.js` HEAD returns the same ETag `W/"6ab6353b-ba6e"` as real path. |
| `/unknown-path-20261225-lurecheck` | 404 | 138 / `301bd9f16f94feed…` | `"6ab6337e-8a"` | — | text/html | Origin nginx 404 page: `<center><h1>404 Not Found</h1></center><hr><center>nginx</center>`; no custom/WAF page. |
| `/next-chain/does-not-exist-20261225.js` | 404 | 138 / `301bd9f16f94feed…` | `"6ab6337e-8a"` | — | text/html | Same 404 body/ETag; `x-site-cache-status: MISS` on this path. |
| `/favicon.ico` | 404 | 138 / `301bd9f16f94feed…` | `"6ab6337e-8a"` | — | text/html | No favicon served; same nginx 404 on both. |
| `http://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html` and `http://ttfs.wtyubz.top/...` | 200 | 2,619 / `cbd2c4cd…` | `W/"6aec40b8-a3b"` | Thu, 05 Nov 2026 08:39:20 GMT | text/html, gzip | Plain HTTP serves the same chain content directly; no redirect to HTTPS (tested at 16:02:29–16:02:32Z). `http://tf.../next-chain/frame.html?c=O.E.KI` likewise 200/3,186 B. |

**Byte-for-byte comparison:** 16 of 16 body-bearing endpoint pairs compared were identical between `tf.dzhkfz.cn` and `ttfs.wtyubz.top` (roots, weifile, frame, frame?c, rce_loader, pe_worker, `/hit`, `/log.html`, root `/index.js`, relative `index.js`, wrong-channel weifile, unknown path, missing asset, plain-HTTP root and weifile, and the 404 favicon body). The 3 HEAD pairs (pe_worker, rce_loader, relative index.js) were identical on status, ETag and Last-Modified; body was not applicable. Edge caching occasionally produced different `Content-Length` presence/values (e.g., ttfs `rce_loader` HEAD CL 5169 vs tf none) and different `via` chains, but no content difference.

### 4.2 Server / edge / error-page fingerprint

- **Edge:** `Server: ESA`, `EagleId`, `via: ens-cache*.l2sg8…, ens-cache*.l2hk7/11/12…, ens-cache*.hk24…`, `X-Site-Cache-Status` (`DYNAMIC` for weifile/frame/roots/`/hit`; `BYPASS` for rce_loader/pe_worker/index.js; `MISS` for some 404s), `X-Swift-*` / `Ali-Swift-Global-Savetime` on bypassed static JS. This is Alibaba Cloud ESA (Edge Security Acceleration) with Hong Kong/Singapore PoPs. Peer IPv4s observed: `tf` 163.181.78.189/193/223; `ttfs` 163.181.78.172/214 (DNS answers rotate within 163.181.78.0/24).
- **Origin:** nginx default 404 and default Chinese hosting root page; shared ETags `"6ab6337e-395"` (root, 917 B) and `"6ab6337e-8a"` (404, 138 B), shared Last-Modified for root (2026-09-25 08:40:30Z) across both hostnames → both hostnames are served from the same origin site directory behind ESA (A1). The root page text (“FTP根目录下的index.html … 面板系统后台 > FTP”) is a generic Chinese panel/hosting default page; it is not an application login page.
- **Cookies:** every HTTPS delivery response except reused-cookie-jar requests sets two ESA cookies: `acw_tc=<32hex>;path=/;HttpOnly;Max-Age=3600` and `cdn_sec_tc=<same value>;path=/;HttpOnly;Max-Age=3600`. No application/session cookies were set by the delivery hosts. `/hit` headers contain a duplicated `Strict-Transport-Security: max-age=31536000` line.
- **Application logic hints in frame.html (not payload analysis):** comments describe a “Gofun-style gate (simplified for single-page delivery)”, `MAX_TRIES = 5`, a 10-minute “PE lock” TTL after success, state in `localStorage` or a cookie “set when pe_worker.js is served”, and a `?force=1` reset that clears state. This is consistent with a single-page delivery gate that throttles retries and prevents repeat runs; deep analysis is left to task-5.
- **Cache/header nuance:** with browser `Accept-Encoding` the delivery edge returns `Content-Encoding: gzip`, `Transfer-Encoding: chunked` and a **weak** ETag `W/"<mtime-hex>-<size-hex>"`; with no `Accept-Encoding` (as in 2/http-headers) it returns the strong ETag `"<same>"` with `Content-Length`. The hex pair is an mtime/size style validator. This explains the strong-vs-weak ETag difference from the 2026-12-24 note; it is not a content change.

### 4.3 Changes vs baseline and 2026-12-24 evidence

- **[F, A1]** `gepvh.com/49646/video.html`: baseline `0/49646-video.html` = 4,808 B, SHA-256 `4f3b29a8…`; current = 5,451 B, `a57499a3…`. Diff: added inline Baidu hm script (`335d2e54…`) in `<head>` and CF Insights beacon at end of `<body>`; the hidden iframe, title, video tags and template were unchanged. The 5,084 B no-beacon variant corresponds to the baseline plus the Baidu snippet (5,451 − beacon) — i.e., the origin HTML gained Baidu analytics; Cloudflare adds its beacon for browser-like requests.
- **[F, A1]** `weifile.html`: baseline `0/weifile.html` = 2,571 B, `438a3ac4…`; current = 2,619 B, `cbd2c4cd…`. Diff is exactly the page-hit ping: baseline used `(new Image()).src = '/log.html?' + q` with `q='t='+Date.now()`; current uses `q = 't=' + Date.now() + '&k=html'`, optional `&c=<CHANNEL>`, and `(new Image()).src = '/hit?' + q`. This matches `2/ANALYSIS.md` and README; `/log.html` now 404, `/hit` live.
- **[F, A1]** `rce_loader.js`: current `ef401bdb…` equals `0/rce_loader.js` (unchanged). `pe_worker.js`: current `ba3ff872…` matches `2/samples/pe_worker_2026-12-23.js` and differs from `0/pe_worker.js` (`9c9a6f0a…`) as documented. `frame.html` current `62fd9708…`, 3,186 B, Last-Modified 2026-09-25 08:47:05 UTC (same file name/size as 2/http-headers and baseline J.I.N2-era frame size; O.E.KI frame not previously hashed in README).
- **[F, A1]** No content changes occurred during the 2026-12-25 session: verify re-fetches at 16:01:55–16:02:04Z returned identical weifile/frame/gepvh body hashes and identical ETags/Last-Modified on both hosts; `tf_http_*` plain-HTTP tests at 16:02:29–16:02:32Z confirmed same bodies.

## 5. Cloaking and decision-logic tests (Part C)

### 5.1 User-Agent matrix

Profiles: `iphone_18_7` (baseline), `iphone_17_0`, `iphone_19_0`, `desktop_chrome` (Chrome 131 Win), `googlebot`, `curl_default` (curl/8.24.0-rc2, no browser Accept headers), `empty_ua` (empty `User-Agent:` header, browser Accept headers). Browser profiles sent `Accept: text/html,…`, `Accept-Language: en-US,en;q=0.9`, `Accept-Encoding: gzip, deflate, br`; curl_default sent no custom headers and no compression request.

| Target | Baseline hash (iPhone 18.7) | Distinct body hashes across 7 UAs | Result |
|---|---|---|---|
| `gepvh.com/49646/video.html` | `a57499a32cacd505…` (5,451 B) | **2**: `a57499a3…` (5,451 B) and `0c3955de…` (5,084 B) | Six profiles incl. Googlebot and empty-UA got 5,451 B; only `curl_default` got 5,084 B. Diff = removal of the Cloudflare Insights `<script type="module" … cloudflareinsights.com/beacon.min.js … token 96f15eb0…>`; hidden iframe identical in both. |
| `tf.../channel/O.E.KI/weifile/weifile.html` | `cbd2c4cd…` (2,619 B) | **1** | All 7 UAs identical body; content-encoding gzip except curl_default none. |
| `tf.../next-chain/frame.html?c=O.E.KI` | `62fd9708…` (3,186 B) | **1** | All 7 UAs identical body. |
| `tf.../next-chain/pe_worker.js` (hash only) | `ba3ff872…` (878,811 B) | **1** | All 7 UAs identical body. |

**Isolation tests on `gepvh` (15:53:43–15:53:56Z):** `curl/8.24.0-rc2` UA **with** browser Accept headers → 5,451 B / `a57499a3…` (beacon present); iPhone Safari UA **without** browser Accept headers → 5,084 B / `0c3955de…` (beacon absent). Therefore the body difference is caused by browser-like `Accept` headers triggering Cloudflare’s automatic Insights beacon, **not** by adversarial UA cloaking. The hidden iframe and all page content are served identically to iPhone, desktop Chrome, Googlebot and empty-UA/curl requests (A1/A2).

**Additional landing UA checks (15:53:47–15:53:56Z):** `99vv89.com` and `99re.me` fetched with Googlebot and curl_default returned identical bodies to each other (89,473 B and 89,130 B respectively; differences from their 15:50Z iPhone captures are rotating homepage ad blocks, verified by diff). `zgg77.com` with Googlebot (80,550 B) and curl_default (80,183 B) differed only by the CF Insights beacon (token `12c01fd0…`); hidden iframe present in both. No Googlebot or curl cloaking was observed on the four targets or these landing samples.

### 5.2 Referer matrix

| File / test | Referer | Status | Body hash vs no-referer baseline |
|---|---|---|---|
| `tf.../next-chain/frame.html?c=O.E.KI` | absent (baseline) | 200 | `62fd9708…` |
| same | `https://gepvh.com/49646/video.html` | 200 | identical (`62fd9708…`) |
| same | `https://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html` | 200 | identical |
| same | `https://example.com/` (wrong) | 200 | identical |
| `tf.../next-chain/rce_loader.js` (hash only) | absent baseline / frame URL / wrong | 200 | identical (`ef401bdb…`) |
| `tf.../next-chain/pe_worker.js` (hash only) | absent baseline / frame URL / wrong | 200 | identical (`ba3ff872…`) |
| `tf.../channel/O.E.KI/weifile/weifile.html` | absent baseline / gepvh URL / wrong | 200 | identical (`cbd2c4cd…`) |

**No Referer-based access control, redirect, blocking or content variation was observed.** The referer used in the README example (`frame.html?c=O.E.KI` for `pe_worker.js`) is not required by the server.

### 5.3 HEAD vs GET

- All tested pairs returned status 200 for both methods; no method-based blocking. `gepvh` HEAD has the same headers as GET (text/html, br, no ETag/Last-Modified). Delivery weifile/frame HEAD carries the same weak ETag and Last-Modified as GET; `pe_worker`/`rce_loader` HEAD matches GET ETag/Last-Modified. `Content-Length` presence differs by edge/compression state (initial tf `rce_loader` HEAD had no CL; ttfs HEAD and the later tf verify HEAD sent `Content-Length: 5169`; GET chunked), not by method policy.
- Note on HEAD capture: `curl --head -o <file>` writes response headers into the `-o` target; these were discarded and HEAD pairs in the index are marked `body_equal: null` and compared via status/ETag/Last-Modified. (Earlier raw meta entries for HEAD were post-processed to remove the header-dump hash; no evidence was lost because headers are saved separately.)

### 5.4 `/hit` behaviour and cookie-jar sequence

- Bare `GET /hit`: 200, 42-byte GIF89a transparent pixel, `Content-Length: 42`, `Content-Type: image/gif`, `Cache-Control: no-cache`, CORS `*`; no ETag/Last-Modified. `OPTIONS /hit`: identical 200 GIF. Both hosts identical.
- Cookie-jar sequence at 15:52:55–15:53:01Z (`hitsq_*`):
  1. `GET weifile` → 200, `cbd2c4cd…`, sets 2 ESA cookies (`acw_tc`, `cdn_sec_tc`).
  2. `GET /hit` (bare, existing cookies sent) → 200 GIF `ef1955ae…`, **no new Set-Cookie**.
  3. `GET weifile` (same jar) → 200, `cbd2c4cd…` (identical), no new cookies.
  4. `GET frame?c=O.E.KI` (same jar) → 200, `62fd9708…` (identical).
  5. `HEAD pe_worker` (same jar) → 200, same ETag `W/"6b2ba6ab-d68db"`, no new cookies.
- **[F, A2]** No observable change in chain content, headers or cookies after a bare `/hit`; the pixel is a dynamic ESA-origin endpoint. **[F6]** Whether the server logs bare `/hit` calls (and what `/hit?t=…&k=html` returns for a valid token) was not tested, by design.

### 5.5 Session stability and OPSEC observations

- **No response changes during session:** verify fetches at 16:01:55–16:02:04Z matched initial values for gepvh (5,451 B, `a57499a3…`), tf/ttfs weifile (`cbd2c4cd…`, ETag `W/"6aec40b8-a3b"`), tf frame+c (`62fd9708…`, ETag `W/"6ab63509-c72"`), pe_worker HEAD (ETag `W/"6b2ba6ab-d68db"`) and rce_loader HEAD (ETag `W/"6acfb5b7-3d52"`).
- **No blocking/challenge:** no 403, 429, 5xx, CAPTCHA, JS challenge, connection reset or timeouts; all expected 200/301/404 responses. No redirect changes. Cloudflare `cf-ray` IDs and ESA peer IPs/PoPs varied naturally per request; dynamic landing ad rotation was the only landing-body churn. Delivery roots responded identically over plain HTTP (no forced HTTPS redirect), a noteworthy hardening gap rather than cloaking.
- **Screenshot rendering:** all 8 Chromium runs exited 0 after ~12.6 s (`--timeout=12000`), 390×844 PNGs 105–246 KB; note the landing pages keep pending resources/analytics, so the `--timeout` stop was required (virtual-time-budget alone hung). Page rendering confirmed the adult-video/gambling content and that the hidden iframe is not visible. Screenshots are sensitive/NSFW and should be handled accordingly.

## 6. TLS, JA3S, JARM, favicon and template fingerprints (Part D)

### 6.1 Leaf certificates

All handshakes negotiated TLS 1.3 with `TLS_AES_256_GCM_SHA384`; `Verify return code: 0 (ok)`. All leaf keys are ECDSA P-256. Full PEM chains and JSON details: `3/evidence/tls/lure-delivery/certs/<host>.json`, `*_leaf.pem`, `*_chain.pem`; raw `openssl s_client -showcerts -trace` output: `handshakes/<host>_showcerts_trace.txt`.

| Host | Peer IPv4(s) at handshake | Subject / Issuer | SANs | Serial (hex) | Validity (UTC) | Leaf SHA-256 | Chain |
|---|---|---|---|---|---|---|---|
| `gepvh.com` | 104.21.81.200, 172.67.146.65 | CN=gepvh.com / CN=WE1, O=Google Trust Services, C=US | gepvh.com, *.gepvh.com | `2606F55E933314E40E931EE65A3F2D26` | 2026-11-05T14:37:20Z → 2027-02-03T15:35:55Z | `72:F0:00:6C:34:3E:24:C5:CA:E6:A5:FE:E8:A1:40:A7:59:58:D6:ED:8B:0A:FE:BF:02:9E:B1:B8:84:A8:85:C0` | 3 (leaf→WE1→GTS Root R4→GlobalSign Root CA) |
| `99vv89.com` | 64.32.9.195 | CN=99vv89.com / CN=YE1, O=Let's Encrypt, C=US | 99vv89.com, www.99vv89.com | `55A20E597E033E84C8A38105253BD9CC5CC` | 2026-11-28T15:23:39Z → 2027-02-26T15:23:38Z | `45:BE:33:59:5F:8C:DF:01:AF:43:94:7D:96:87:4B:EA:A1:FB:2E:24:42:0D:08:C3:9E:4B:F6:D9:46:49:3F:83` | 4 (leaf→YE1→Root YE→ISRG Root X2→ISRG Root X1) |
| `www.99vv82.com` | 104.21.10.29, 172.67.189.222 | CN=99vv82.com / CN=WE1, GTS | 99vv82.com, *.99vv82.com | `474535FE09ED67FD131A4F1303D2AAFC` | 2026-12-12T03:22:28Z → 2027-02-10T02:21:03Z | `B5:1D:D8:88:58:73:FB:49:3F:7F:33:C7:73:B6:F7:DE:E3:23:E3:3D:98:B6:CC:E0:4F:6B:51:E3:10:A7:C8:7C` | 3 (GTS) |
| `qyul30.com` | 104.21.63.138, 172.67.146.16 | CN=qyul30.com / CN=YE2, Let's Encrypt | *.qyul30.com, qyul30.com | `619D41C3DDD6926BCDCC0B486C7269D6ABB` | 2026-11-11T14:21:15Z → 2027-02-09T14:21:14Z | `82:86:8B:09:BE:29:F0:79:86:4E:5D:11:73:0C:44:F4:B4:54:12:E0:AC:90:59:BD:C5:B0:4B:AA:4E:4E:23:ED` | 4 (LE) |
| `99jj16.com` | 104.21.11.42, 172.67.147.180 | CN=99jj16.com / CN=WE1, GTS | 99jj16.com, *.99jj16.com | `217ADA72FCE0D921365D5DEE03E52C6` | 2026-11-05T20:34:58Z → 2027-02-03T21:34:55Z | `54:BC:D8:2D:D8:51:3E:D2:DE:4A:10:DD:3B:B3:52:60:4A:E0:D7:A3:CF:DB:FD:F4:B1:D8:86:63:4B:12:49:7C` | 3 (GTS) |
| `qyl0016.com` | 172.67.148.222, 104.21.47.156 | CN=qyl0016.com / CN=WE1, GTS | qyl0016.com, *.qyl0016.com | `196BEDF0F072A2C913015D928C68DD2E` | 2026-11-19T10:06:57Z → 2027-02-17T11:06:38Z | `BC:F9:A5:44:47:6C:19:78:E6:A5:F3:4F:48:1A:32:E1:83:4E:37:0A:0A:70:B6:1F:79:64:33:D6:ED:2A:2D:94` | 3 (GTS) |
| `99re.me` | 170.178.180.235 | CN=99re.me / CN=YE2, Let's Encrypt | 99re.me, www.99re.me | `652966E68EE8A98DF8BF407BF5D9016FE37` | 2026-11-07T15:22:24Z → 2027-02-05T15:22:23Z | `DE:EE:FA:9F:A5:57:75:18:03:37:33:55:DB:33:75:BF:6C:0D:FD:59:97:F9:16:C1:E5:B9:88:3D:44:19:B6:E5` | 4 (LE) |
| `zgg77.com` | 104.21.28.7, 172.67.170.32 | CN=zgg77.com / CN=WE1, GTS | zgg77.com, *.zgg77.com | `1DA4514AB5B2611130959D93638EE4B` | 2026-10-28T14:27:44Z → 2027-01-26T15:26:24Z | `24:D0:99:93:50:F9:C5:49:D1:93:3E:C5:B1:9C:E3:F4:FF:BE:90:22:AB:A2:FC:8F:86:1B:58:2F:FE:CE:A1:A4` | 3 (GTS) |
| `www.zgg77.com` | 172.67.170.32, 104.21.28.7 | CN=zgg77.com / CN=WE1, GTS | zgg77.com, *.zgg77.com | `1DA4514AB5B2611130959D93638EE4B` | same as zgg77.com | same `24:D0:99:93…` | 3 (GTS) |
| `tf.dzhkfz.cn` | 163.181.78.189 | CN=*.dzhkfz.cn / CN=YE2, Let's Encrypt | *.dzhkfz.cn, dzhkfz.cn | `56D9983FA987DA153F7505D01B8033F1728` | 2026-12-13T09:34:40Z → 2027-03-13T09:34:39Z | `1B:F1:65:0E:5E:28:69:80:B7:BF:92:A2:75:CD:02:0D:17:94:F1:D4:04:0C:80:53:4C:B3:77:E5:B7:40:02:C3` | 4 (LE) |
| `ttfs.wtyubz.top` | 163.181.78.214 | CN=*.wtyubz.top / CN=YE2, Let's Encrypt | *.wtyubz.top, wtyubz.top | `55D4DFEE7A905E74F3A4A74A6C6F654867B` | 2026-12-17T06:55:10Z → 2027-03-17T06:55:09Z | `6F:F4:AF:46:73:20:E8:D2:CF:F3:A3:0F:DB:DB:E1:78:8A:41:EF:03:40:CC:B8:CE:F8:EB:C1:91:FE:1D:CB:AA` | 4 (LE) |

**SAN reuse and issuance patterns:**
- **[F, A1]** No certificate is shared between a landing host and a delivery host, and no two landing clusters share a leaf certificate. Each landing domain has a per-domain certificate (some include a wildcard for subdomains); the two delivery certs are wildcards scoped to their shell domains (`*.dzhkfz.cn`, `*.wtyubz.top`). `www.zgg77.com` and `zgg77.com` present the same cert.
- **[F, A1]** Delivery certs exactly match the 2026-12-24 TLS snapshot (`2/tls-2026-12-24.txt`): same SHA-256 fingerprints and validity; our integer-formatted serials drop a leading zero (`056D9983…` → `56D9983F…`, `055D4DFE…` → `55D4DFEE…`) because `cryptography` renders the integer. Landing certs are not in `2/tls`; they were issued 2026-10-28 → 2026-12-17 with ~90-day lifetimes, all still valid at collection (expiry 2027-01-26 → 2027-03-17). Issuance is spread over time, not a single burst; 5 of 8 use Google Trust Services WE1 (typical Cloudflare Universal SSL), 3 use Let's Encrypt YE1/YE2 (the two direct-nginx hosts plus `qyul30` behind CF).
- **[F, A1]** GTS chains terminate in GTS Root R4 cross-signed by GlobalSign Root CA (3 certs); LE chains use the 2025–2026 LE hierarchy `YE1`/`YE2` → `Root YE` → `ISRG Root X2` → `ISRG Root X1` (4 certs). No certificate transparency or revocation data was queried in this task (task-2 owns CT).

### 6.2 JA3S, JARM and edge grouping

**JA3S method:** computed from the ServerHello parsed from `openssl s_client -showcerts -trace` using OpenSSL 3.6.5’s default ClientHello (TLS 1.3, including X25519MLKEM768 key share). Formula: `md5(SSLVersion,Cipher,SSLExtensions)` (GREASE excluded). Live tshark capture was not permitted; see §1. `tls-ja3s-summary.json` records the method and per-host ServerHello fields.

**JARM method:** reference `jarm.py` was fetched unauthenticated from `raw.githubusercontent.com/salesforce/jarm/master/jarm.py` on 2026-12-25 (no token; retained as `jarm_ref.py`). `jarm_scan.py` is adapted from Salesforce JARM v1.0 (BSD-3-Clause), 10 probes per host, ~1 probe/s; validated on `tf.dzhkfz.cn` against `jarm_ref.py` — both produced `40d40d40d0000001dc42d43d00041d96b25fa87f7e8a2ebdf899bba8a536a3` (exact match; 2026-12-25 15:56:20–15:56:53Z).

| Host(s) | Edge evidence | JA3S MD5 | JA3S fullstr | JARM |
|---|---|---|---|---|
| `gepvh.com`, `www.99vv82.com`, `qyul30.com`, `99jj16.com`, `qyl0016.com`, `zgg77.com` | Cloudflare (`server: cloudflare`, `cf-ray *-HKG`, CF Insights on browser requests) | `907bf3ecef1c987c889946b737b43de8` | `771,4866,51-43` (key_share, supported_versions) | `27d40d40d00040d1dc42d43d00041d6183ff1bfae51ebd88d70384363d525c` |
| `99vv89.com`, `99re.me` | direct nginx (`server: nginx`, no CF headers), same JARM/JA3S; peer IPs 64.32.9.195 / 170.178.180.235 | `15af977ce25de452b96affa2addb1036` | `771,4866,43-51` (supported_versions, key_share) | `1dd40d40d00040d00042d43d000000e1ea2a807a629b496b664cf07ad7c08d` |
| `tf.dzhkfz.cn`, `ttfs.wtyubz.top` | Alibaba Cloud ESA (`server: ESA`, `via: ens-cache*`, `EagleId`, `*-Swift-*`) | `907bf3ecef1c987c889946b737b43de8` | `771,4866,51-43` | `40d40d40d0000001dc42d43d00041d96b25fa87f7e8a2ebdf899bba8a536a3` |

- **[F, A1]** JARM cleanly separates three edge/hosting stacks: Cloudflare (6 landing hosts), the common non-Cloudflare edge used by `99vv89.com` and `99re.me`, and Alibaba ESA (both delivery hosts). **[I, B2]** `99vv89.com` and `99re.me` sharing an identical, non-Cloudflare JARM/JA3S plus the same 久久热 template/favicon/PHP app indicates a shared hosting/CDN stack or shared origin infrastructure for those two mirrors; JARM is edge-level and does not by itself identify the origin ASN (task-1 DNS/ASN can confirm). **[F, A1]** The two delivery hosts have identical JARM and identical root/404/chain content; consistent with one ESA-fronted origin. JA3S alone does not separate ESA from Cloudflare (both return `51-43`), so JARM was needed.

### 6.3 Favicon hashes

SHA-256 is over raw bytes; MMH3 is the Shodan-style `mmh3.hash(base64.encodebytes(data))` signed 32-bit value. Raw icons: `3/evidence/http/lure/favicon/`, `3/evidence/http/delivery/favicon/`; hashes: `favicon-hashes.json`.

| URL | Status | Size | SHA-256 | MMH3 (signed) | Notes |
|---|---|---|---|---|---|
| `https://99vv89.com/favicon.ico` | 200 | 9,662 | `522bd3175fabb537a622733ddc5ced3e251ad3e9ab92902314c642c9fc26623a` | `-739665937` | 久久热 icon; shared by 99vv82/99jj16/99re |
| `https://www.99vv82.com/favicon.ico` | 200 | 9,662 | same `522bd317…` | `-739665937` | 久久热 |
| `https://99jj16.com/favicon.ico` | 200 | 9,662 | same `522bd317…` | `-739665937` | 久久热 |
| `https://99re.me/favicon.ico` | 200 | 9,662 | same `522bd317…` | `-739665937` | 久久热 |
| `https://qyul30.com/favicon.ico` | 200 | 16,958 | `2784a306b0a6fce09731ea11a44628df2ee5740fcc1efbd619736d5cb7e5ced5` | `948962059` | 青娱乐 icon; shared with qyl0016 |
| `https://qyl0016.com/favicon.ico` | 200 | 16,958 | same `2784a306…` | `948962059` | 青娱乐 |
| `https://zgg77.com/favicon.ico` | 301 | 162 | — | — | 301 → `https://www.zgg77.com/favicon.ico` |
| `https://www.zgg77.com/favicon.ico` | 200 | 3,126 | `3bcedd393ff933fb2278ebd25b1993b7174f4c5a0bedcaec9fa01d2693c2fcca` | `-439504895` | YJizz icon; `Last-Modified` 2018-03-01, CF cache HIT age ~4.3 d |
| `https://gepvh.com/favicon.ico` | 404 | 414 | `3b3e792c852d670701f3eb9364f6cab8d5263f985a4cfd0c0e01e97149acad2c` | `1113280842` | 404 HTML page (nginx + Baidu hm script); not a favicon |
| `https://tf.dzhkfz.cn/favicon.ico` | 404 | 138 | `301bd9f16f94feedfae7a946a14bac38cb73c43efe6117bc5586835af03d7d6f` | `-1484931741` | nginx 404 body; not a favicon |
| `https://ttfs.wtyubz.top/favicon.ico` | 404 | 138 | same `301bd9f1…` | `-1484931741` | nginx 404 body; not a favicon |

### 6.4 HTML/JS template fingerprints (pivot summary)

- **久久热 template:** title `久久热视频/这里只有精品`, `<meta viewport width=device-width, initial-scale=1>`, `/static/js/main.min.js?v=8.5`, cnzz `id=1281020458`, histats, logo/link to `www.99re.me`, external `99re.com`/`99re.eth.limo`, PHP/7.4.33, `PHPSESSID`. Present on `99vv89.com`, `www.99vv82.com`, `99jj16.com`, `99re.me` (A2; grouped B2).
- **青娱乐 template:** title `青娱乐主页`, `<meta name="generator" content="QYuLe">`, `main.min.js?v=5.3`, 51.la `K0M7jJZ2aLak9nj3`, external `99jj34.com`/`pp.vpp55.com`/`qxx556.com`, `PHPSESSID` + `kt_ips=<client-IP>`, no disclosed PHP version. Present on `qyul30.com`, `qyl0016.com`.
- **有基zz / YJizz template:** title `有基zz首页`, generator `YJizz`, `main.min.js?v=5.0`, 51.la `K0MAVX1RpD0hvyX2`, PHP/5.6.40, `PHPSESSID` + `kt_ips=<client-IP>`, external `zzn44.com` and the same `99jj34.com`/`pp.vpp55.com` set. Present on `zgg77.com` → `www.zgg77.com`.
- **Gepvh template:** single-video page (`<video controls playsinline poster=… src=…motion mp4>`), OG/Twitter video-card tags, Telegram/Chinese developer comments, 51.la `KnfWIDz6LN1BXfvS`, Baidu hm `335d2e54…`/`33efb4c1…`, CF Insights `96f15eb0…`, no forms, no favicon; root is Telegram WebApp loader using `telegram-web-app.js`. `gepvh` 404 page carries the Baidu hm `335d2e54…` snippet (origin 404 template), another gepvh-specific fingerprint.
- **Shared across all 7 non-gepvh pages:** identical hidden iframe snippet (style A) pointing at `ttfs.wtyubz.top`; shared ad/gambling domains `99re.com`, `fcw1.site`, `gc11mzg.lol`, `gdh288.com`; gambling banners in screenshots. **Shared across 青娱乐 + YJizz:** `kt_ips` cookie set to observed client IP; overlapping ad domains (`99jj34.com`, `pp.vpp55.com`, `img30.360buyimg.com`, etc.). **No shared favicon/analytics ID between `gepvh` and the other seven**; the only common infrastructure link is the O.E.KI chain (and generic CF Insights).

## 7. Facts vs inference, confidence and Admiralty grading

### 7.1 Graded assessment

| # | Statement | Kind | Evidence / method / time (UTC) | Admiralty | Confidence |
|---|---|---|---|---|---|
| 1 | All 8 landing pages carry a hidden iframe in server-rendered HTML; 7→`ttfs.wtyubz.top`, `gepvh`→`tf.dzhkfz.cn`; exact attributes in §3.2 | Fact | Direct GET 15:50:16–15:50:29Z; parsed HTML + saved bodies `lure/pages/`, `lure/meta/*.parsed.json`; unchanged in UA matrix 15:51:55Z and `0/49646-video.html` | A1 | High |
| 2 | Landing sites are adult-video/gambling properties in three template families (久久热×4, 青娱乐×2, YJizz×1) plus `gepvh` single-video/Telegram page; purpose-built/operator-aligned rather than legitimate compromised sites | Fact (content/templates) + Inference (purpose) | HTML, titles, favicons, scripts/analytics IDs, external ad domains, 8 screenshots; 15:50–16:01Z | A1 facts / B2 purpose | High / Medium-High |
| 3 | Both delivery hosts serve byte-identical content from one origin behind Alibaba Cloud ESA | Fact | 16/16 body-bearing pairs + 3 HEAD pairs (ETag/LM); identical root `3b319a1e…` and 404 `301bd9f1…`, ETags `6ab6337e-395`/`6ab6337e-8a`; JARM identical; 15:50:38–15:51:21Z + verify 16:01:55–16:02:04Z | A1 (parity) / B2 (ESA provider naming) | High |
| 4 | Static server ignores channel path; wrong-channel weifile/index.js match real O.E.KI files; channel routing is client-side JS | Fact | `tf_wrong_channel`/`ttfs_wrong_channel` body `cbd2c4cd…`; wrong-channel index.js HEAD ETag `W/6ab6353b-ba6e`; weifile JS; 15:50:55Z / 15:51:49Z | A1 | High |
| 5 | Actual iOS<18 entry is relative `/channel/O.E.KI/weifile/index.js` (47,726 B, `65f36ade…`, LM 2026-09-25 08:47:55Z); root `/index.js` and `/log.html` are 404 | Fact | Extra phase HEAD/GET 15:51:47–15:51:55Z on both hosts | A1 | High |
| 6 | `/hit` is a live 1×1 GIF endpoint (42 B); bare GET/OPTIONS 200; no observable chain/cookie change after bare `/hit` in a cookie-jar sequence | Fact | `tf_hit_bare`, `ttfs_hit_bare`, `hitsq_1..5` 15:50:49Z / 15:52:55–15:53:01Z | A2 | High |
| 7 | Whether `/hit` logs bare calls, or what a valid `t/k` hit returns, was not determined | Unknown | Valid tokens deliberately not submitted (OPSEC) | F6 | Unknown |
| 8 | No adversarial UA/Referer/HEAD-GET cloaking on the four tested chain targets; only body difference is CF Insights beacon for browser-like Accept headers on `gepvh`; hidden iframe in both variants | Fact | UA matrix 15:51:55–15:53:01Z, isolation 15:53:43–15:53:56Z, referer matrix 15:52:40–15:52:54Z, HEAD tests, diffs | A1/A2 | High for tested vectors; geo/time cloaking untested |
| 9 | Delivery chain files unchanged during session; `rce_loader.js` matches baseline, `pe_worker.js` matches 2026-12-23 sample, `weifile.html` matches `2/samples`; `/hit` change matches 2026-12-24 analysis | Fact | Verify 16:01:55–16:02:04Z; hashes vs `0/`, `2/samples/` | A1 | High |
| 10 | TLS is TLS 1.3/ECDSA P-256 on all 11 hostnames; landing certs are per-domain GTS WE1 / LE YE1-YE2 (~90 d); delivery certs are LE YE2 wildcards matching 2026-12-24; no SAN shared between landing and delivery | Fact | `openssl s_client -showcerts -trace` 15:54:59–15:55:14Z, 16:02:50Z; cert JSON/PEM | A1 | High |
| 11 | JARM groups: Cloudflare (6 landing), common non-CF edge for 99vv89+99re, Alibaba ESA (2 delivery); within-group identical JARM/JA3S | Fact (JARM values) + Inference (provider/common-edge meaning) | JARM scan 15:56:53–15:59:27Z validated vs Salesforce reference; JA3S from OpenSSL trace | A1 values / B2 interpretation | High / Medium-High |
| 12 | Landing clusters share favicons, analytics IDs, templates and ad domains; 久久热/青娱乐/YJizz form one ad/template ecosystem; `gepvh` is separate | Fact (hashes/IDs) + Inference (grouping) | Favicon collection 15:54:07–15:54:35Z; parsed HTML/template IDs; external-domain frequency | A2 facts / B2 grouping | Medium-High |
| 13 | Who owns/operates the landing sites and who injected the iframe (owner vs third party with server access) | Inference / attribution | Indirect: template placement, brand/purpose, shared ad ecosystem; no auth/admin access | C3 | Low-Medium |
| 14 | `kt_ips=194.29.186.134` is the observer's egress IPv4, not an adversary indicator | Fact | Cookie value on qyul30/qyl0016/zgg77; `api.ipify.org` at 16:03:07Z returned 194.29.186.134 | A1 | High |
| 15 | The landing-page body churn between 15:50Z and 15:53Z is ad/video rotation, not cloaking; `zgg77`/`gepvh` curl-vs-browser differences are CF Insights beacon only | Fact | Diffs `99vv89` initial vs `landingua_99vv89_root_googlebot`, `zgg77` googlebot vs curl_default, `gepvh` profiles | A2 | High |

### 7.2 Explicit inference boundaries

- **What is directly proven:** HTTP status/headers/bodies/hashes/redirects, server/TLS fingerprints, presence and exact attributes of the hidden iframe, HTML/JS URLs and analytics IDs, favicon bytes, byte-identical delivery content, JARM/JA3S values, and that none of the tested UA/Referer/method variations changed the chain or landing payload.
- **What is inferred (and not proven):** (a) edge provider labels beyond the literal headers (`Server: ESA` + `via: ens-cache*` + `EagleId` identified as Alibaba Cloud ESA; `Server: cloudflare` + `cf-ray` read as Cloudflare — both very strong, B2); (b) that `99vv89.com`/`99re.me` share an origin/hosting stack (identical JARM/JA3S/template is strong but JARM is edge-level; B2); (c) that the landing sites are purpose-built/operator-aligned rather than a legitimate site with a server compromise (B2); (d) that the same actor controls the landing clusters and the delivery infrastructure (the shared O.E.KI iframe is direct evidence of common traffic routing, not necessarily common ownership; B2/C3 depending on claim); (e) the precise role of `gepvh` (Telegram-centric lure site) vs the tube mirrors (lure/affiliate/monetised properties) — plausible, not proven (B3).
- **Not assessed here:** CT/WHOIS/ASN ownership (task-1/task-2), payload semantics/C2 protocols (task-5), behavioural cloaking by geography/time/device fingerprint (not testable with one egress and static HTTP), and the origin IP behind Cloudflare/ESA (not exposed by HTTP; no port scanning performed).

## 8. OPSEC observations, surprises and blockers

### 8.1 Adversary response / blocking changes

- **None observed.** During the full session (15:46–16:03Z) every target continued to respond with expected 200/301/404 statuses; no 403, 429, 5xx, CAPTCHA/JS challenge, connection reset, timeout, redirect change or content block appeared. Chain file hashes and headers were stable from 15:50Z through the 16:01Z verify pass.
- Cloudflare edge (`cf-ray *-HKG`) and ESA PoP/peer IPs rotated normally (163.181.78.189/.193/.223 for tf; .172/.214 for ttfs; different `via` cache chains); this is load-balancing/anycast, not blocking.
- Landing page ad blocks rotated request-to-request on 久久热 pages; that is dynamic ad content, not cloaking. `gepvh`/`zgg77` browser-vs-curl size deltas are Cloudflare's own Insights beacon injection.
- **`/hit` caveat:** three bare `GET /hit` requests (one on tf, one on ttfs, one inside the tf cookie-jar sequence) and two `OPTIONS /hit` were sent with no `t`/`k`. They returned the 1×1 GIF; if the endpoint logs all accesses, this created minimal access-log entries without victim data or valid tokens. No valid hit token was submitted.

### 8.2 Surprises / notable findings

1. **Root `/index.js` is 404; the real iOS<18 entry is relative `/channel/O.E.KI/weifile/index.js`** (47,726 B; task-5 should analyse it). Anyone blocking only `/index.js` or `/log.html` would miss the actual branch.
2. **Channel path is not enforced server-side:** `/channel/X.Y.ZZ/weifile/weifile.html` and wrong-channel `index.js` return the real files; channel is purely client-side data. The server behaves as a wildcard/alias for `/channel/*/weifile/`.
3. **Delivery hosts serve plain HTTP without redirect** (root/weifile/frame?c all 200 over `http://` with identical bodies), while sending HSTS on HTTPS responses; an HTTPS-only block would be bypassable over HTTP for these paths.
4. **Both delivery hosts expose the same generic Chinese hosting default root page and nginx 404 page**, with identical ETags/Last-Modified (`6ab6337e-395` / `6ab6337e-8a`), strongly indicating one origin/site directory behind ESA.
5. **`99vv89.com` and `99re.me` bypass Cloudflare** (direct nginx, LE certs, JARM `1dd40d40…`, JA3S `43-51`), unlike the other 久久热 mirrors; they still serve the same 久久热 template/favicon/cnzz ID. `qyul30` (LE YE2) vs `qyl0016` (GTS WE1) likewise show independent provisioning of the same 青娱乐 template.
6. **`kt_ips=194.29.186.134`** on 青娱乐/YJizz looked like a shared origin IP at first glance; egress verification showed it is the **observer's IPv4**, so it is a template/client-IP cookie, not an adversary IOC. Do not add it to blocklists.
7. **The `gepvh` page's hidden iframe is in `<head>` with a different hiding style** from all other seven pages (`position:fixed;top:0;left:-1000px` vs 1px/opacity 0 offscreen); geo/UA behaviour is otherwise identical. This could indicate a different injection template/operator or a different deployment date. `gepvh`'s baseline diff also shows a Baidu hm script added since the repo baseline.
8. **`gepvh` root is a Telegram WebApp loader**, and the video page comments/reference Telegram sharing; this is a Telegram-centric lure/distribution setup, unlike the tube mirrors.
9. **`frame.html` contains a 'Gofun-style gate'** with `MAX_TRIES=5`, 10-min PE lock cookie/localStorage, and `?force=1`; task-5 should incorporate this into payload analysis.
10. **ETag strength changes with Accept-Encoding** (strong `6aec40b8-a3b` uncompressed vs weak `W/6aec40b8-a3b` gzipped); this is why today's ETag looked weak vs `2/http-headers-2026-12-24.txt`. No content change.

### 8.3 Blockers / limitations

- **TShark live capture not permitted** (no CAP_NET_RAW for uid 1000; `/usr/bin/dumpcap` not executable). JA3S is computed from OpenSSL 3.6.5 trace ServerHello; it is valid per spec but client-dependent and not directly comparable to a tshark-captured browser JA3S. `tls-ja3s-summary.json` records this.
- **`/hit?t=…&k=html` valid-token behaviour not tested** per OPSEC. If the lead wants confirmation of logging/response for a synthetic token, that is a separate explicit decision; it would write an access-log entry to the adversary service.
- **No geo/time/device-fingerprint cloaking testing** (single egress IPv4; no residential proxies/other regions). Could not test whether a real iOS 18 device receives different content than our UA strings (e.g., TLS/JS fingerprint gating happens client-side in the chain, not the landing HTML).
- **Chromium screenshot timing:** pages keep analytics/ads pending; `--virtual-time-budget` hung and was replaced with `--timeout=12000`, so screenshots reflect state at ~12 s. Chain hosts were null-routed to avoid loading the exploit iframe; that is deliberate OPSEC, not a limitation of the HTTP evidence.
- **No access to origin/admin**; landing and delivery relationships are based on public HTTP/TLS only. `99vv89`/`99re` edge-provider identity beyond `nginx`/JARM is left to DNS/ASN task-1.

## 9. Evidence map, timeline and reproduction

### 9.1 Timeline (UTC, 2026-12-25)

| Window | Activity | Count |
|---|---|---|
| 15:50:16–15:50:34Z | Landing GET sweep + `gepvh` media HEADs | 11 HTTP |
| 15:50:38–15:51:21Z | Delivery endpoint sweep (tf, ttfs) | 32 HTTP |
| 15:51:47–15:51:55Z | Relative `weifile/index.js` + wrong-channel extra tests | 6 HTTP |
| 15:51:55–15:53:01Z | UA matrix (4 targets × 7 UAs), Referer matrix (9), HEAD/GET (3), `/hit` cookie-jar sequence (5) | 45 HTTP |
| 15:53:43–15:53:59Z | `gepvh` Accept-header isolation (2) + landing UA extras (6) | 8 HTTP |
| 15:54:07–15:54:35Z | Favicon collection (lure + delivery, www.zgg77 follow) | 11 HTTP |
| 15:54:59–15:55:14Z | Leaf certs + JA3S via OpenSSL trace, 10 hosts | 10 TLS |
| 15:56:20–15:56:53Z | JARM reference validation on tf + our tf run | 20 probes |
| 15:56:53–15:59:27Z | JARM scan 10 hosts (batch hit 120 s tool timeout after 9 hosts; ttfs completed 15:59:15–15:59:27Z) | 100 probes |
| 15:59:40–16:01:30Z | Headless Chromium screenshots (8 pages) | 8 renders |
| 16:01:55–16:02:04Z | End-of-session verify re-fetches | 7 HTTP |
| 16:02:29–16:02:32Z | Plain-HTTP delivery tests (tf/ttfs) | 3 HTTP |
| 16:02:50–16:02:51Z | TLS capture for `www.zgg77.com` | 1 TLS |
| 16:03:07Z | Egress IPv4 verification (api.ipify.org) | 1 public call |

Counts in the timeline are request counts: the 112 HTTP observations in the index are 11 landing + 32 delivery + 6 extra + 45 cloak + 8 isolation/landing-UA + 7 verify + 3 plain-HTTP = 112; the 11 favicon requests and 8 Chromium renders are tracked in their own records/files, and TLS/JARM counts are separate. All 112 HTTP observations (including manual/extra tests) have per-request UTC timestamps in `3/evidence/derived/http-lure-index.json` and `http-lure-observations.csv`; raw `meta/*.json` include start/end UTC for every hop. The 8 earlier manual glue checks before 15:50:16Z (initial gepvh test fetch, tshark/openssl capability probes) are superseded by the automated captures and their temporary test files were removed.

### 9.2 Evidence files

| Path | Contents |
|---|---|
| `3/evidence/derived/http-lure.md` | This summary |
| `3/evidence/derived/http-lure-index.json` | Machine-readable index: 112 HTTP observations, 9 landing-page feature records, 11 TLS hosts, 10 JARM records, 11 favicon records, 8 screenshots, all comparisons (delivery parity, UA/referer/HEAD/stability/hit), 452-file inventory with SHA-256, script inventory, OPSEC notes |
| `3/evidence/derived/http-lure-observations.csv` | One row per HTTP observation |
| `3/evidence/http/lure/` | `pages/` landing HTML (incl. zgg77 hop0), `headers/*.hdr`, `meta/*.json` + `*.parsed.json`, `ua/` UA/isolation bodies, `favicon/` icons + `favicon-hashes.json` |
| `3/evidence/http/delivery/` | `chain/` weifile/frame/index.js/plain-HTTP bodies; `pages/` roots, `/hit` GIF, `/log.html`, HTTP root; `errors/` wrong-channel/404 bodies; `headers/`, `meta/`, `ua/`, `favicon/` (`rce_loader.js`/`pe_worker.js`/relative `index.js` hash-only; originals not retained) |
| `3/evidence/tls/lure-delivery/` | `certs/<host>.json` + `_leaf.pem` + `_chain.pem`; `handshakes/<host>_showcerts_trace.txt`; `jarm/<host>.json`, `jarm-results.json`, `validate-our-tf.log`; `tls-ja3s-summary.json` |
| `3/evidence/screenshots/lure/` | 8 PNG screenshots (390×844) + `.chromium.log` + `screenshot-index.json` |
| `3/evidence/http/_scripts/http-lure/` | `common.py`, `collect_http.py`, `collect_tls.py`, `jarm_scan.py` (adapted BSD-3 JARM, attribution retained), `jarm_ref.py` (Salesforce reference), `make_screenshots.py`, `build_index.py`, per-phase logs, `observations.jsonl` |

### 9.3 Reproduction notes

- **Landing GET:** `curl -sS --compressed -4 -A '<iPhone iOS 18.7 UA>' -D hdr -o body URL`; bodies are decoded before SHA-256 hashing (index/meta record both decoded body size and wire download size). `collect_http.py lure` reproduces the sweep.
- **Delivery parity:** compare `body_sha256` across `tf_*` and `ttfs_*` in the index; the strong-vs-weak ETag difference is explained by `Accept-Encoding`.
- **JA3S:** `echo | openssl s_client -4 -connect HOST:443 -servername HOST -showcerts -trace`; parse ServerHello fields/extension order; hash `md5(Version,Cipher,Extensions)`.
- **JARM:** `python3 jarm_scan.py [hosts...]`; reference validation output (`40d40d40d0000001dc42d43d00041d96b25fa87f7e8a2ebdf899bba8a536a3`) was observed on stdout and recorded in `jarm/jarm-results.json`; our matching run is in `jarm/validate-our-tf.log`.
- **Screenshots:** `python3 make_screenshots.py` (Chromium 156.0.8078.149; `--headless --no-sandbox --timeout=12000`, 390×844, iPhone UA, chain/C2/shell hosts null-routed).

### 9.4 Small caveats on artifacts

- The attempted tee of the Salesforce reference validation run to `jarm/jarm-ref-validate-tf.txt` failed because the `jarm/` directory did not yet exist; the reference run still succeeded and its hash was captured on screen and copied into `jarm/jarm-results.json` (`validation`). Do not expect `jarm-ref-validate-tf.txt`.
- `jarm/run_jarm.log` shows the first 9 hosts from the batch run; the batch was interrupted by the 120 s tool limit before `ttfs.wtyubz.top`, which was then run separately (15:59:15–15:59:27Z) and the combined `jarm-results.json` was rebuilt from all 10 per-host JSON files. All 10 per-host JSONs are complete (`any_timeout: false`).
- Test-only files from initial capability checks (`test_tf_*`, `tshark.err`, test screenshots, temporary Chromium profiles) were removed; their findings are reflected in the final evidence and this report.
- In §6.1 serials are formatted as integers; leading zero hex digits in the 2026-12-24 snapshot are implicit (same certificates by SHA-256 fingerprint).

## 10. Suggested follow-ups for other tasks

- **Task-5 (payloads):** retrieve and statically analyse relative `/channel/O.E.KI/weifile/index.js` (47,726 B, `65f36ade…`, LM 2026-09-25 08:47:55Z); confirm `frame.html` Gofun-style gate constants and how `pe_worker.js` sets the PE-lock cookie; confirm `weifile` `/hit?t=…&k=html&c=…` beacon; confirm `pe_worker.js` current hash `ba3ff872…`. Note that `/hit` bare returns a GIF and valid-token behaviour remains untested.
- **Task-2 (CT/OSINT):** pivot on favicon hashes (`mmh3 -739665937`, `948962059`, `-439504895`), 51.la IDs (`KnfWIDz6LN1BXfvS`, `K0M7jJZ2aLak9nj3`, `K0MAVX1RpD0hvyX2`), cnzz `1281020458`, CF beacon tokens (`96f15eb0…`, `12c01fd0…`, `8df399e8…`, `853141b7…`, `31db9cd3…`, `9e88d340…`), and shared ad/brand domains (`99re.com`, `99re.eth.limo`, `99jj54.com`, `99jj34.com`, `gdh288.com`, `gdh8869.com`, `fcw1.site`, `gc11mzg.lol`, `pp.vpp55.com`, `qxx556.com`, `zzn44.com`, `1jj8.vip`, `img-game.com`, `img-123.com`); look for additional mirrors injecting `ttfs.wtyubz.top`/`tf.dzhkfz.cn`.
- **Task-1 (DNS/ASN):** ASN/ownership for peer IPs `64.32.9.195`, `170.178.180.235` (non-CF 99vv89/99re stack) and `163.181.78.0/24` (ESA); verify whether `99re.eth.limo` resolves to the same content via ENS/IPFS; do **not** treat `194.29.186.134` (observer egress) as an IOC.
- **Lead / detection:** path detections should cover `/channel/*/weifile/weifile.html` (wildcard channel accepted by server), relative `/channel/*/weifile/index.js`, `/next-chain/frame.html`, `/hit?t=…&k=html`, and plain-HTTP delivery as well as HTTPS. JARM `40d40d40…` is generic to the Alibaba ESA edge and not unique to this actor; pair with content hashes/paths and domain/certificate indicators. Treat screenshots as NSFW/sensitive.

**Bottom line:** the lure and delivery layer was stable and non-defensive during collection. Both delivery hostnames expose identical O.E.KI chain content from a shared origin behind Alibaba Cloud ESA, with weak server-side channel validation, a live `/hit` pixel, and no UA/Referer cloaking on the tested surfaces. The seven non-`gepvh` landing pages are adult/gambling mirror properties (久久热, 青娱乐, YJizz templates) carrying the hidden `ttfs.wtyubz.top` iframe; `gepvh.com` is a Telegram-oriented single-video setup carrying the `tf.dzhkfz.cn` iframe. No changes or blocking were observed during the session.
