# O.E.KI / DarkSword payload retrieval and static analysis - 2026-12-25

**Collection window:** 2026-12-25 15:42:51-15:53:42 UTC (HTTP GETs); TLS handshakes 15:54:23-15:54:33 UTC.
**Task:** task-5 (payload retrieval, static analysis, detection rule drafting). **Baseline:** `2/ANALYSIS.md` and `2/samples/` (2026-12-24); `0/` (2026-11-06 baseline).
**Scope:** active O.E.KI delivery hosts `tf.dzhkfz.cn` and `ttfs.wtyubz.top`; C2 roots; static analysis only. No JavaScript/HTML was executed, no payload was run, no POST/beacon/result/war/kbd/p data was submitted, no admin panel was accessed, no port scan was run, and `k0` was not read.
**Evidence root:** `3/evidence/payloads/`; **full hashes:** `3/evidence/payloads/SHA256SUMS-2026-12-25.txt`; **request manifest:** `3/evidence/payloads/payload-manifest-2026-12-25.csv`.

---

## 1. Bottom line

1. **No change since the 2026-12-24 refresh.** Every O.E.KI chain file served on 2026-12-25 is byte-identical to the saved baseline (`0/` or `2/samples/`), and both delivery hosts serve identical bytes. `pe_worker.js` still has `Last-Modified` 2026-12-23 10:47:07 GMT (SHA-256 `ba3ff872...f746a`, C2 agent `1.0.56`); weifile is still 2026-11-05; C2 certificate is unchanged. **(A1, direct raw retrieval + hashes.)**
2. **The chain has more stages than the repo previously mapped.** `rce_worker_18.{4,6,7}.js` fetch `/next-chain/sbx0_main_18.4.js`, which fetches `/next-chain/sbx1_main.js`, which fetches `pe_worker.js` and injects it into SpringBoard. Neither `sbx0_main_18.4.js` (425,856 bytes) nor `sbx1_main.js` (318,348 bytes) was in `0/` or `2/samples/`; both are live on both hosts, byte-identical, dated 2026-09-25 and 2026-10-02. **(A1 for files; B2 for role from static code.)**
3. **The iOS <18 branch is a live, multi-file, SHA-256-derived obfuscated chain, not a single `index.js`.** `/channel/O.E.KI/weifile/index.js` (identical to `0/index.js`, 47,726 bytes) derives 13 forty-hex `.js` filenames from token `cecd08aa6ff548c2` and fetches them from the same weifile directory. All 13 hashed modules, plus a 1,320-byte high-entropy `7a7d99099b035b2c6512b6ebeeea6df1ede70fbb.min.js`, were live and byte-identical on both hosts. All 13 JS files are dated 2026-09-25 08:47 UTC; the binary asset is dated 2026-12-17 08:34:14 UTC. **(A1 for retrieval; B2 for branch design from static decode.)**
4. **The iOS 18 branch remains the DarkSword chain (18.4.0-18.7.2), with no iOS 19/26 support.** The loader explicitly sets LIVE band `18.4.0-18.7.2`, marks 18.7.3+ patched/out of LIVE, and the weifile takes no action on iOS 19+/26+. No iOS 26/27 strings, files, or chain changes were observed. **(A1 for code; A2 for absence in retrieved files.)**
5. **C2 and exfiltration endpoints are unchanged and use TLS with certificate validation disabled.** `pe_worker.js` only embeds `https://37ole7no82xtgse.icu` (`/beacon`, `/result`, `/kbd`, `/war`, `/p`, `/u`, `/a`, `/event`, `/nb`, `/api/tg/t`, `/api/wp/t`). `ryh0o60i5lem3xs.icu` is not referenced in payload code; it exists as a shared-SAN C2 domain on the same certificate/IP. The agent uses HTTP/1.0 POST and a hard-coded iPhone iOS 18.5 Safari User-Agent, and explicitly sets `kCFStreamSSLValidatesCertificateChain=false`. **(A1 for strings/code; B2 for endpoint-role mapping.)**
6. **Wallet/credential targeting is broader than seed files.** `pe_worker.js` contains a keychain/keybag copier, 9 `WAR_SANDBOX_SPECS` wallet handlers (plus full-sandbox handlers for 5 more wallets), Telegram/WhatsApp/Notes/photo collection, and an embedded keyboard-capture module that polls foreground wallet apps and exfiltrates typed content as `reportAppPwd` to `/kbd` (via loopback 127.0.0.1:17321 or `/var/tmp/kbd_q`). **(A1 static code; B2 runtime use inferred.)**
7. **C2/infrastructure behavior:** both C2 roots returned HTTP 302 to `https://www.baidu.com/` (nginx, HTTP/2, 0-byte body). `asfdgf.kjd-ptd.com/` returned 302 to `/adm` with a `PHPSESSID` cookie; this was recorded and **not followed**. Both delivery hosts return a benign 917-byte Chinese hosting default page at `/`. Direct chain-file requests were identical for desktop Chrome UA/no-Referer, iOS 17 UA, and iOS 18.7 UA/no-Referer in the sampled cases; no blocking or payload cloaking was observed. **(A1 for observations; limited test scope.)**
8. **No new C2/alternate endpoint, campaign ID, or channel was found.** Channel `O.E.KI` is the only channel in the retrieved chain; the only C2 is `37ole7no82xtgse.icu` (plus shared-cert `ryh0o60i5lem3xs.icu` and probable management hostname `asfdgf.kjd-ptd.com`). **(A1/B2.)**

---

## 2. Method and evidence handling

- **HTTP GET only, rate-limited.** 73 HTTPS GETs over 10m51s (minimum gap between request starts 2.0 s; typical 2-3 s; `curl`, TLS 1.2+, `Accept-Encoding: identity`, 40 s timeout). iPhone iOS 18.7 Safari UA (`Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1`) and `Referer: https://tf.dzhkfz.cn/next-chain/frame.html?c=O.E.KI`; controlled cloaking checks used desktop/iOS 17/no-Referer variants.
- **Coverage:** 16 paths/404 probes per host (weifile, frame, frame?c, loader, module, 3 workers, 2 stub modules, pe_worker, root index/t, weifile index/t, next-chain index), plus `sbx0_main_18.4.js` and `sbx1_main.js`, plus 13 derived hashed modules and `7a7d...min.js` per host, plus 3 C2 roots and 6 cloaking checks. Result statuses: 62 x 200, 8 x 404, 3 x 302; 30 unique response-body SHA-256 values.
- **Raw evidence:** each response body and raw headers saved with UTC timestamps and curl metrics: `3/evidence/payloads/requests-2026-12-25.json` / `.jsonl`; `payload-manifest-2026-12-25.csv` (73 rows); `SHA256SUMS-2026-12-25.txt` (151 raw-evidence entries, verified with `sha256sum -c`). Bodies/headers are under `tf_dzhkfz_cn/`, `ttfs_wtyubz_top/`, `c2_roots/`, `cloaking-2026-12-25/`.
- **TLS:** 5 direct TLS handshakes to C2/domain hosts (`3/evidence/payloads/_analysis/tls/`, summary + PEM + s_client logs), all matching `2/tls-2026-12-24.txt`: C2 `49:B6:E8:...:60:CF` (LE YR2, 2026-12-22 to 2027-03-22), `tf.dzhkfz.cn` `1B:F1:...:02:C3`, `ttfs.wtyubz.top` `6F:F4:...:CB:AA`, `asfdgf.kjd-ptd.com` `64:EC:...:3F:3C`.
- **Static analysis only:** strings/regex, static base64/XOR decoding of obfuscation layers, JSON-escaped raw-loader module extraction, and dependency reconstruction. Decoded working copies are under `3/evidence/payloads/_analysis/decoded/` (malicious text; never executed). Whole-file hashes were computed on original raw bytes only.
- **Not done:** no JavaScript or HTML execution, no `node`/browser evaluation, no exploit testing, no POST to `/beacon`, `/result`, `/war`, `/kbd`, `/p` or any other endpoint, no login or `/adm` follow, no port scans, no brute force, no credential use, no `k0` access.

---

## 3. Retrieval results and baseline comparison

### 3.1 Core chain files (identical on both hosts)

| Path | Bytes | SHA-256 | Last-Modified (UTC) | Baseline comparison |
| --- | ---: | --- | --- | --- |
| `/channel/O.E.KI/weifile/weifile.html` | 2,619 | `cbd2c4cd48e0f1ed78b598274ffcf82884886d160a6b1c8d7fecb1861ffd6182` | 2026-11-05 08:39:20 | identical to `2/samples/weifile_O.E.KI_2026-12-24.html`; differs from `0/weifile.html` (telemetry) |
| `/next-chain/frame.html` | 3,186 | `62fd9708c4d651de502ac7aa2524d66bfe83ec081e60b6382343b38f6aeeb5d5` | 2026-09-25 08:47:05 | identical to `2/samples/jin2_frame_2026-09-11.html` (shared with J.I.N2) |
| `/next-chain/rce_loader.js` | 15,698 | `ef401bdb3c1164e1b30e3e6754a05e7d2f77deee256c209803086a34ac851b49` | 2026-10-14 17:02:47 | identical to `0/rce_loader.js` |
| `/next-chain/rce_module.js` | 467,374 | `835b11f9a333d382a17e8006afe9729237f2c65ad25742502e04e2a43d432ad2` | 2026-10-14 17:02:47 | identical to `0/rce_module.js` |
| `/next-chain/rce_worker_18.4.js` | 49,120 | `c531d1856b9d4ad5f33fdb764e43c73358401bce320eac6be073568e7f30f936` | 2026-10-10 21:37:32 | identical to `2/samples/rce_worker_18.4.js` |
| `/next-chain/rce_worker_18.6.js` | 612,104 | `8399c833d3c745a1e0d3e67d5078fa6487bf7bf354ecdbca6fe8ff1d5393d5e8` | 2026-10-10 21:22:36 | identical to `0/rce_worker_18.6.js` |
| `/next-chain/rce_worker_18.7.js` | 1,301,753 | `72a591326ddc5ed0d7726ad4daadf7a5928818a77287ff32f540fa39d25a884a` | 2026-10-10 21:22:36 | identical to `0/rce_worker_18.7.js` |
| `/next-chain/rce_module_18.6.js` | 85 | `37efaa4237a28a4be411d40de80b2935be5b8c4e6731ee1f858c609142a87445` | 2026-09-25 08:47:05 | identical to `2/samples/rce_module_18.6.js` |
| `/next-chain/rce_module_18.7.js` | 222 | `9e1f17786807560ff467367bd8f9cb0766351c80e2b40af6edfb888132285ef7` | 2026-09-25 08:47:03 | identical to `2/samples/rce_module_18.7.js` |
| `/next-chain/pe_worker.js` | 878,811 | `ba3ff8722274748ab8bf6fdaa0bcb8efbe75c0b862099bd11f89c0e3b59f746a` | 2026-12-23 10:47:07 | identical to `2/samples/pe_worker_2026-12-23.js`; differs from `0/pe_worker.js` (imToken record) |
| `/channel/O.E.KI/weifile/index.js` | 47,726 | `65f36adef5e3dbbe2dbd81be62085555d8c629dcde581dd809810801db831346` | 2026-09-25 08:47:55 | identical to `0/index.js` (served from weifile directory) |
| `/next-chain/sbx0_main_18.4.js` | 425,856 | `a5ca944459c08038bfabf7ddbfc6ec2505ef0dc22b987569ed295f7378f30d59` | 2026-09-25 08:47:04 | **NEW** (not in `0/` or `2/samples/`) |
| `/next-chain/sbx1_main.js` | 318,348 | `1be07adc4aca0741282a7d1cc442f28d6e7a693d09e42f3214bed81eaa1b2767` | 2026-10-02 18:03:10 | **NEW** (not in `0/` or `2/samples/`) |

### 3.2 404s and path semantics

- `GET /index.js`, `/t.js`, `/channel/O.E.KI/weifile/t.js`, and `/next-chain/index.js` on both hosts all returned **404** (same 138-byte nginx default page, SHA-256 `301bd9f1...d7d6f`). The actual iOS <18 loader is `/channel/O.E.KI/weifile/index.js`, because the weifile loads relative `index.js?<ts>` and the index uses its own directory as the base for hashed modules. O.E.KI does **not** serve `/t.js`; the `/t.js` Coruna channel/statistics script belongs to the separate J.I.N2 deployment. **(A1)**
- `GET /next-chain/frame.html` and `frame.html?c=O.E.KI` were byte-identical (3,186 bytes); the channel is read client-side by the loader from `location.search`. **(A1)**

### 3.3 iOS <18 hashed stage modules and binary asset (all 200, identical on both hosts)

All filenames below were derived statically from `index.js`: key list (13 forty-hex values) passed to `ZKvD0e`, filename = `sha256(cecd08aa6ff548c2 + key)[:40] + .js`; all were fetched from `/channel/O.E.KI/weifile/` and matched on both hosts. Full hashes are in `SHA256SUMS-2026-12-25.txt` and `yara/oe_ki_chain_hashes.yar`. **(A1)**

| File (weifile dir) | Bytes | SHA-256 (prefix) | Last-Modified |
| --- | ---: | --- | --- |
| `bef10a7c014b826e9dd645984e80baf313c1635f.js` | 28,405 | `feb9442c...23dc94f` | 2026-09-25 08:47:54 |
| `4a75f0551eba446b4fa35127024a84b71d9688d6.js` | 19,630 | `473f182b...43895a7` | 2026-09-25 08:47:58 |
| `3fd66b32c44150acff3dcb80f86c759574148ed5.js` | 14,587 | `329ae140...0a8784a` | 2026-09-25 08:47:57 |
| `17480ecc0120292fb6b8b19f2fa134385dcfd0fd.js` | 36,636 | `7b843666...2c19c470` | 2026-09-25 08:47:59 |
| `f6377d5d458183d41c5fd99661c5a306b42c6255.js` | 37,149 | `de1a07d8...d5a9e788` | 2026-09-25 08:47:55 |
| `3bc0f6865c0476c0a98a76cb9924d6b3972df591.js` | 36,143 | `675a40df...7b0105a9` | 2026-09-25 08:47:55 |
| `6beef463953ff422511395b79735ec990bed65f4.js` | 24,215 | `eaab0874...a1023dc9` | 2026-09-25 08:47:56 |
| `8c4451cf1258f9a8d6a8af27864f111fd69a0e99.js` | 24,310 | `2c4a5a49...b84ecd6d` | 2026-09-25 08:47:51 |
| `ff4f3cb4711fb364b52de5ab04a8f83140466f89.js` | 41,967 | `593548d7...1a534636` | 2026-09-25 08:47:54 |
| `46ecd515ac9e99ef0603063db39303a0fd849632.js` | 18,073 | `b0b29b61...53894abe` | 2026-09-25 08:47:55 |
| `5ff38f5342bb3c931bc504d6fa3523d0c8865b93.js` | 14,558 | `080da430...afaf0caf` | 2026-09-25 08:47:55 |
| `8835419f53fa3b270c8928d53f012d4c28b29ea4.js` | 136,710 | `2cfa14b2...d85248a52` | 2026-09-25 08:47:52 |
| `9af53c1bb40f0328841df6149f1ef94f5336ae11.js` | 164,440 | `ebcc76dc...c13c65a57` | 2026-09-25 08:47:55 |
| `7a7d99099b035b2c6512b6ebeeea6df1ede70fbb.min.js` | 1,320 | `c46f1096...dd61056` | **2026-12-17 08:34:14** |

The 1,320-byte `7a7d...min.js` is high-entropy binary data (Shannon 7.862 bits/byte; 255 distinct byte values; 36% printable; no magic; `Content-Type: application/javascript`), matching the relative path decoded from the path resolver in `index.js`. Its exact role is unresolved (likely encrypted/encoded stage asset); it was **not** executed. The 13 JS modules are heavily obfuscated (`obChTK` loader, `fgPoij`/`hPL3On`, XOR-encoded 40-hex module names, base64 bodies, embedded WebAssembly; decoded bodies reference `__ZN3JSC...`/`jitCagePtr`/`dyld_v1 arm64e` and iOS 13-18 version constants). No C2/URL/telemetry endpoints were found in any of the iOS <18 files. **(A1 for bytes/entropy; B2/C3 for role.)**

### 3.4 C2 roots and delivery host roots (OPSEC observations)

| URL | Result | Notes / raw evidence |
| --- | --- | --- |
| `https://37ole7no82xtgse.icu/` | HTTP/2 302, 0 bytes | `Location: https://www.baidu.com/`; `server: nginx`; `content-type: text/html; charset=UTF-8`; `cache-control: no-store`; HSTS 1 year; alt-svc h3 |
| `https://ryh0o60i5lem3xs.icu/` | HTTP/2 302, 0 bytes | identical headers and Location |
| `https://asfdgf.kjd-ptd.com/` | HTTP/2 302, 0 bytes | `Location: /adm`; `Set-Cookie: PHPSESSID=...`; `server: nginx`; not followed (admin panel; out of authorized scope) |
| `https://tf.dzhkfz.cn/` | HTTP 200, 917 bytes | benign Chinese hosting default page (`恭喜，站点创建成功！`, FTP/default index.html notice); `Last-Modified: Fri, 25 Sep 2026 08:40:30 GMT`; ESA |
| `https://ttfs.wtyubz.top/` | HTTP 200, 917 bytes | byte-identical default page (SHA-256 `3b319a1e...`), same headers |

The 302 to Baidu is consistent with a decoy/camouflage root for generic or direct visitors; C2 endpoints remain reachable over HTTPS. The `/adm` redirect on `asfdgf.kjd-ptd.com` supports its inferred role as an admin/C2-management front on C2 IP `3.0.239.81`; we did not access `/adm`. **(A1 for responses; B2 for role inference.)**

### 3.5 Cloaking / response-change checks

- Controlled GETs: desktop Chrome UA + no Referer to `weifile.html` and `pe_worker.js` returned byte-identical payloads to the iPhone/Referer baseline; iOS 17.6 UA to `weifile.html` was identical; iOS 18.7 UA with no Referer to `pe_worker.js` was identical. No UA/Referer gating or blocking was observed on these direct chain paths. **(A1, limited to tested paths and two hosts.)**
- No HTTP 403/429/5xx, CAPTCHA, or response-content changes occurred during the window. Both hosts stayed byte-identical for all 30 unique payload hashes. **(A1)**
- Landing pages and C2 methods were not dynamically tested; C2 root behavior is decoyed, and other tasks covered `/adm`/C2 HTTP behavior. Do not generalize the lack of cloaking on chain paths to all paths or future dates.

### 3.6 Deployment timeline from `Last-Modified`

| Time (UTC) | Artifacts |
| --- | --- |
| 2026-09-25 08:40-08:47 | delivery host root page; `frame.html`; `rce_module_18.6/18.7` stubs; `sbx0_main_18.4.js`; `index.js`; all 13 iOS<18 hashed modules |
| 2026-10-02 18:03 | `sbx1_main.js` |
| 2026-10-10 21:22-21:37 | `rce_worker_18.6.js`, `rce_worker_18.7.js`, `rce_worker_18.4.js` |
| 2026-10-14 17:02 | `rce_loader.js`, `rce_module.js` |
| 2026-11-05 08:39 | current `weifile.html` (telemetry switch to `/hit`) |
| 2026-12-17 08:34 | `7a7d...min.js` binary asset (same day as `*.wtyubz.top` wildcard cert issued) |
| 2026-12-23 10:47 | current `pe_worker.js` |
| 2026-12-24 to 2026-12-25 | no changes observed; all bytes identical to 2026-12-24 samples |

**Inference (B2):** the core chain was staged in late September-October; iOS<18 modules and `sbx0` share the 25 September upload batch; the operator updated the PE agent on 23 December and appears to have touched an iOS<18 binary asset on 17 December. File mtimes may reflect upload/mirroring rather than authoring.

---

## 4. Chain architecture, routing and roles

### 4.1 Current flow

```
Landing page (hidden iframe; e.g., gepvh.com/49646/video.html, 99vv89.com, 99re.me, zgg77.com)
  -> https://tf.dzhkfz.cn or https://ttfs.wtyubz.top /channel/O.E.KI/weifile/weifile.html
       |  /hit?t=<ms>&k=html&c=O.E.KI (page-hit telemetry; skipped if ?nolog=1)
       |
       +-- iOS < 18 (or no/unknown iOS version) --> relative index.js?<ts>
       |       -> base64/XOR loader (token cecd08aa6ff548c2; SHA-256-derived module filenames)
       |       -> 13 hashed .js modules + optional 7a7d...min.js from same weifile directory
       |       -> Safari-only; iOS >=13.0; >=16.0 branch; anti-headless checks; no C2/telemetry in branch
       |
       +-- iOS 18.x --> hidden 1x1 off-screen iframe /next-chain/frame.html?c=O.E.KI
       |       -> frame gate (MAX_TRIES=5, 10-min PE lock, ?force=1) -> rce_loader.js?<ts>
       |       -> rce_loader picks band and fetches rce_worker_18.{4,6,7}.js + rce_module*.js
       |       -> worker fetches /next-chain/sbx0_main_18.4.js
       |       -> sbx0 fetches /next-chain/sbx1_main.js
       |       -> sbx1 fetches pe_worker.js, prepends __CHANNEL_CODE__, spawns PE -> SpringBoard
       |       -> pe_worker injects c2_agent (SpringBoard), keychain_copier (configd), embedded kbd module
       |       -> C2 https://37ole7no82xtgse.icu/beacon, /result, /war, /p, /kbd, /u, /a, /event, /nb, /api/tg/t, /api/wp/t
       |
       +-- iOS 19+ / 26+ --> no action (weifile comment: iOS 19+ / 26+: no action.)
```

### 4.2 iOS version routing

| iOS version / condition | Weifile action | Loader/worker band | Notes |
| --- | --- | --- | --- |
| no iPhone OS and Version < 18 (non-iOS, or iOS < 18) | loads relative `index.js?` | iOS<18 branch; `index.js` requires iOS >=13.0 and Safari UA | `weifile` routes iOS <18 to `index.js`; `index.js` returns 1001 if version <13.0; >=16.0 triggers an extra branch. Public reporting attributes iOS 13-17 to Coruna. |
| iOS 18.0-18.3 (except 18.1.1) | hidden iframe `frame.html?c=...` | loader `pickLiveBand` returns null; logs `unsupported iOS ... (LIVE=18.4.0-18.7.2)` | No exploit band; `/hit` still fires. |
| iOS 18.1.1 | hidden iframe | historical special-case in loader -> `rce_worker_18.6.js` + `rce_module_18.6.js` (stage1_rce) | `pickLiveBand` explicitly retains 18.1.1 -> 18.6; unclear operational relevance. |
| iOS 18.4.0 / 18.4.1 / 18.5 | hidden iframe | `rce_worker_18.4.js` + `rce_module.js` (`stage1_rce:false`; uses `check_attempt`); builds 22E240/22E252/22F76 | 18.4.1 uses 22E252; 18.5 uses 22F76. |
| iOS 18.6.x (18.6, 18.6.1, 18.6.2) | hidden iframe | `rce_worker_18.6.js` + 85-byte stub `rce_module_18.6.js` (`stage1_rce:true`) | Worker self-contained; builds 22G86/22G90/22G100. |
| iOS 18.7.0-18.7.2 | hidden iframe | `rce_worker_18.7.js` + 222-byte stub `rce_module_18.7.js` (`stage1_rce:true`) | Worker adds 22G89/22G120/22G150/22G156/22G163 tables. |
| iOS 18.7.3+ | hidden iframe | loader returns null (`18.7.3+ patched / out of LIVE`) | Explicitly marked patched/out of range. |
| iOS 19+ / 26+ | no iframe, no chain | n/a | No iOS 26 chain observed. |

### 4.3 Channel routing

- Channel codes are 3 dot-separated components corresponding to `/channel/<X.Y.ZZ>/` (single alphanumeric X and Y, two alphanumeric Z; e.g., `O.E.KI`). Sources in order: `?c=` query, then `__CHANNEL_CODE__`, then `/channel/<code>/` path; uppercased.
- `weifile.html` forwards channel to `frame.html?c=...`; the loader reads `location.search`/`__CHANNEL_CODE__`/path, passes `channelCode` to the worker (`stage1_rce`) or `postStage1ToWorker`; `sbx1_main.js` prepends `var __CHANNEL_CODE__=...` to `pe_worker.js`; `pe_worker` forwards it into the embedded `c2_agent` and includes `channel_code` in `_beaconDevInfo` (C2 `/beacon`). **(A1 static.)**
- No other channels or campaign IDs were found in the O.E.KI payloads. **(A2.)**

### 4.4 File roles

- **`weifile.html` (2,619 B):** client-side iOS UA/version parser (iPhone OS/CPU OS/Version regex), page-hit telemetry to `/hit?t=<ms>&k=html[&c=...]`, `nolog=1` bypass, iOS<18 relative `index.js` loader, iOS18 hidden 1x1 off-screen iframe to `/next-chain/frame.html?c=...`; no action for iOS 19+/26+. **(A1)**
- **`frame.html` (3,186 B):** gate/retry bootstrapper; loads `rce_loader.js?<ts>`. `MAX_TRIES=5` per 10-min window (`_x_try`, `_x_try_ts`); PE lock `_x_pe_done` 10-min TTL read from localStorage or cookie and resynced; legacy `_x_ok` removed; `?force=1` clears state and strips itself from URL; comment `Gofun-style gate (simplified for single-page delivery)`. Byte-identical to J.I.N2 frame. **(A1)**
- **`rce_loader.js` (15,698 B):** selects and loads worker+module for iOS band; `SERVER_LOG=false`; `print()` only sends blocking `/log.html` GET on `reportError`; `markPeDone()` sets `_x_pe_done` localStorage+cookie on redirect / `pe_start` / `pe_spawned`; tracks PE lock; flips WebKit phone-parsing settings for iframe/non-Safari context; retries fetches; `getJS` sync XHR; channel propagation. **(A1)**
- **`rce_module.js` (467,374 B):** stage-1 WebKit exploit primitives for 18.4/18.5 (`check_attempt`, `rce_offsets` for 22E240/22E252/22F76/22G*); not loaded for 18.6/18.7 (stubs only). **(A1/B2)**
- **`rce_worker_18.4.js` (49,120 B):** worker wrapper for 18.4/18.5; receives `stage1` handoff with offsets; runs `check_attempt`; calls `getJS(/sbx0_main_18.4.js)` and evals; logs `/log.html`; 120 s PE-exfil grace loop; posts `redirect`. **(A1/B2)**
- **`rce_worker_18.6.js` (612,104 B):** self-contained stage-1 for 18.6.x with inlined offset/device tables and `stage1_rce` handler; adds `/res/{S}/{H}` AES-CTR L1 encrypted fetch capability (state only populated if loader passes `_enc_session`, which current loader does not); calls `sbx0_main_18.4.js`. **(A1/B2)**
- **`rce_worker_18.7.js` (1,301,753 B):** 18.7.0-18.7.2 variant; expanded offsets/device/build mappings (adds 22G89/22G120/22G150/22G156/22G163); `prefetch sbx0_main_18.4.js before RCE`; lab/exfil helper code (`__labDeviceUUID`, `X-Device-UUID`, `__exfilHost` ports 8882/8881, `applyExfilFromData`, comments `iosc2`, `External lab host rewrite removed`); sends async `/log.html` with deviceUUID. **(A1/B2)**
- **`rce_module_18.6.js` (85 B) / `rce_module_18.7.js` (222 B):** stubs; 18.7 comment: `Stub for iOS 18.7 - Stage1 RCE lives in rce_worker_18.7.js (self-contained). Do not ship full offsets here; page-side module is unused for stage1_rce bands.` **(A1)**
- **`sbx0_main_18.4.js` (425,856 B):** post-RCE sandbox/GPU read-write and PAC bypass stage; offsets for 26 device models / builds 22E240, 22E252, 22F76, 22G86, 22G90, 22G100; stage logs `[sbx0] stage1..stage7`; fetches and evals `/sbx1_main.js`; prints `sbx0 has key:` etc. **(A1/B2)**
- **`sbx1_main.js` (318,348 B):** sandbox escape / PE spawner; same 6 build/26-device offset sets; `{{LPE_64BITE}}` template placeholder in unused `peCode`; fetches `getJS(pe_worker.js)`, prepends `__CHANNEL_CODE__`, calls `spawn_pe()` / `[MPD] pe spawned`; `Sbx1 starting...`, `ALL DONE!`. **(A1/B2)**
- **`pe_worker.js` (878,811 B):** webpack bundle embedding `loader.js`, `c2_agent.js`, `keychain_copier.js`, `main.js`, and the embedded `__EMBED_KBD_INPUT__` keyboard module. Targets SpringBoard; checks xnu major 24 minor >=4 for `migbypass`; injects loader/`c2_agent` into SpringBoard and `keychain_copier` into configd; spawns embedded KBD module; runs C2 loop. **(A1/B2)**
- **`index.js` (47,726 B) + 13 hashed modules + `7a7d...min.js`:** iOS <18 branch (details in section 6). **(A1/B2)**

**Stage-1 coverage note (B2, static):** `rce_worker_18.7.js` contains offset/device tables for 18.7 builds 22G89/22G120/22G150/22G156/22G163 and maps them in `linkedit_to_device`; however the shared `sbx0_main_18.4.js` and `sbx1_main.js` (fetched by all workers) define only 6 build keys (22E240, 22E252, 22F76, 22G86, 22G90, 22G100) for their 26 device models. Whether 18.7-specific builds reuse 22G100 sbx offsets or fail at `sbx0 has key: false` is not determinable without execution; flagged as a possible coverage gap/operational limitation.

---

## 5. C2, exfiltration and capabilities

### 5.1 C2 configuration

- **Hardcoded URLs:** `https://37ole7no82xtgse.icu/beacon`, `https://37ole7no82xtgse.icu/result`, `HQ_API_BASE = https://37ole7no82xtgse.icu`, `HQ_WALLET_PORT = 443`, `KBD_REPORT_URL = https://37ole7no82xtgse.icu/kbd`. No other C2 host or alternate endpoint is embedded. **(A1)**
- **C2 agent version:** `C2_AGENT_VERSION = 1.0.56`; returned by `handleVersion`; beacon `_beaconDevInfo` carries `machine`, `c2_version`, optional `channel_code`, `sysname`, `nodename`, `release`, `version`, `arch`, `hostname`, `build_version`, `ios_version`, `kern_version`, and `status: idle`. **(A1)**
- **Transport:** custom raw-socket or CFStream HTTP/1.0 POST; `Content-Type: application/json`; hardcoded `User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1`; CFStream path disables TLS chain validation (`kCFStreamSSLValidatesCertificateChain=false`) and negotiates SSL. Photo upload uses `multipart/form-data` boundary `HqBound7photo`, fields `uuid`, `filename`, `seq`, `md5`, `file`, and compresses images to JPEG at 0.65 quality. **(A1)**
- **C2 infrastructure:** both C2 domains resolve to `3.0.239.81` (AWS Singapore; PTR `ec2-3-0-239-81.ap-southeast-1.compute.amazonaws.com`); `asfdgf.kjd-ptd.com` also resolves there; shared LE YR2 certificate SHA-256 `49:B6:E8:...:60:CF` valid 2026-12-22 to 2027-03-22 (SAN both C2 names). `kjd-ptd.com` is a probable management/shell domain; root 302 `/adm` + `PHPSESSID` observed 2026-12-25. **(A1 cert/DNS; B2 role.)**
- **C2 root:** 302 to `https://www.baidu.com/` (decoy); `/beacon`, `/result`, etc. were not contacted by this task. **(A1)**
- **JARM (from task-3 TLS evidence, `3/evidence/tls/lure-delivery/jarm/jarm-results.json`):** both delivery hosts `tf.dzhkfz.cn` and `ttfs.wtyubz.top` share JARM `40d40d40d0000001dc42d43d00041d96b25fa87f7e8a2ebdf899bba8a536a3`; landing sites split between `27d40d40d00040d1dc42d43d00041d6183ff1bfae51ebd88d70384363d525c` (gepvh.com, www.99vv82.com, qyul30.com, 99jj16.com, qyl0016.com, zgg77.com) and `1dd40d40d00040d00042d43d000000e1ea2a807a629b496b664cf07ad7c08d` (99vv89.com, 99re.me). C2 JARM was not present in the task-3 evidence; JA3 was not computed. **(A1 for task-3 values; B2 for correlation.)**

### 5.2 Endpoints observed in static code

| Endpoint | Method / body | Purpose (static inference) | ATT&CK |
| --- | --- | --- | --- |
| `/beacon` | POST JSON `{uuid, device_info, status:idle}` | Command polling; response may set `auto_photos`/`auto_notes` flags; dispatches command | T1071.001 |
| `/result` | POST JSON (base64 file chunks, JSON results) | Command results/file exfil | T1041, T1071.001 |
| `/war` | POST JSON `{device_uuid, uuid, keychain, sandbox}` | Keychain dump + wallet/social sandbox package upload (auto after keychain done) | T1041, T1555, T1005, T1020 |
| `/p` | POST multipart (`HqBound7photo`) | Photo exfil (up to 100 auto photos; JPEG compressed) | T1041 |
| `/kbd` | POST JSON `{protocol: reportAppPwd / kbd_hello / kbd_fail, app_package, app_pwd, uuid, source}` | Wallet app password/keyboard capture exfil; kbd handshake | T1056.001, T1041 |
| `/u` | POST JSON `{lhu, apps, count, source:c2_agent}` | Installed app inventory | T1005, T1083 |
| `/a` | POST JSON device info (`lhu`, `machine`, `ios_version`, `build_version`, `kern_version`, `ip`, ...) | Startup device telemetry | T1005 |
| `/event` | POST JSON `{lhu, type:status, source:c2_agent, ip?}` | ~60 s heartbeat | T1071.001 |
| `/nb` | POST JSON `{lhu, list, db_files, db_path, count}` | Notes list + `NoteStore.sqlite` (or legacy `notes.sqlite`) + WAL/SHM upload when `auto_notes` | T1005, T1041 |
| `/api/tg/t` | POST JSON (Telegram files) | Telegram `atomic-state`/`data.json` exfil | T1005, T1041 |
| `/api/wp/t` | POST JSON (WhatsApp DB files) | WhatsApp `ChatStorage.sqlite`/`Axolotl.sqlite`/`cck.dat`/plists (+WAL/SHM) exfil | T1005, T1041 |
| `/log.html` | GET `id=...&text=...` | Debug logging from loader/workers (only when SERVER_LOG or errors; current loader has SERVER_LOG=false) | T1071.001 |
| `/res/{S}/{H}` | GET | Encrypted L1 stage fetch capability in workers 18.6/18.7 (requires `_enc_session` from loader; current loader does not supply it) | T1608.001 |
| `/hit` | GET `t=<ms>&k=html[&c=CHANNEL]` | Weifile page-hit telemetry (client-side image beacon) | T1071.001 |

**No alternate C2 found.** `ryh0o60i5lem3xs.icu` is not present in any retrieved payload; it is a SAN alternate on the shared C2 certificate and resolves to the same IP. **(A1/A2)**

### 5.3 Post-exploitation capabilities (`c2_agent` + keychain/kbd modules)

- **Command dispatch types observed:** `execute_command`, `exec`, `ls`, `download`, `photos`, `apps`, `war`, `kbd`, `version`, `file_upload`, `basic_info`, `disk_scan`, `ios_app_data`, `wallet_extract`, `wallet_scan`, `test_keychain`, `test_keychain_full`, `test_sandbox`, `sb_metamask`, `sb_bitget`, `sb_coinbase`, `sb_tonhub`, `sb_okx`, `sb_tronlink`, `sb_token_pocket`, `sb_global`, `sb_trust`, `sb_imtoken`, `sb_full_bitpie`, `sb_full_coin98`, `sb_full_exodus`, `sb_full_phantom`, `sb_full_uniswap`, `memo_scan`, `telegram`, `whatsapp`, `photo_scan`, `sleep`, `exit`. **(A1)**
- **Arbitrary command execution:** `handleExecuteCommand` / `handleExec` / `_cmd*` implement shell commands (ls/cat/cp/mv/rm/find/grep/ps/memdump/ifconfig/netstats/connections/httpspy/etc.) and eval-like exec. **(A1)**
- **Wallet targets (18 unique):** Trust Wallet, TronLink, imToken, MetaMask, Coinbase Wallet, Bitget, OKX, Tonhub, TokenPocket (9 `WAR_SANDBOX_SPECS` handlers); Solflare, Tonkeeper, Ronin, MyTonWallet (additional `WALLET_SB_CMDS`); Bitpie, Coin98, Exodus, Phantom, Uniswap (full sandbox handlers). Key paths include `Documents/keystore/**/*` (Trust/TronLink), `Library/Preferences/com.bitkeep.os.plist` + `Documents/bitkeep.db` (Bitget), Coinbase preferences plist, `Documents/persistStore/persist-KeyringController` (MetaMask), imToken walletsV2/wallets/default.realm/RCTAsyncLocalStorage, OKX `Documents/wallet`, Tonhub `Documents/mmkv/mmkv.default`, TokenPocket `Documents/db/main.sqlite3` + `Documents/F4SeCyr/*`. **(A1)**
- **Keychain/keybag:** `keychain_copier.js` (embedded in `pe_worker.js`) runs under configd and copies `/private/var/Keychains/*` (`keychain-2.db` + WAL/SHM, `Backup.keybag`, `System.keybag`, `device.kb`, `persona.kb`, `usersession.kb`), `/private/var/keybags/*`, `/var/keybags/*` into `/tmp`; `c2_agent` collects `keychain_c2_dump.json` (including imToken keychain extraction) into `/war`. **(A1)**
- **Keyboard/wallet-password capture:** embedded KBD module (`__EMBED_KBD_INPUT__`, 17,728 decoded chars) watches `/var/tmp/cysb_fg_<bundle-id>` written by `c2_agent` from `SBSCopyFrontmostApplicationDisplayIdentifier`; for `im.token.app`, `com.global.wallet.ios`, `com.tronlink.hdwallet`, `io.metamask.MetaMask`, `com.okex.OKExAppstoreFull`, `com.okx.wallet`, it polls `TIKeyboardInputManagerLoader` `_activeInputManagers` `_inputString` (200 ms while target foreground, 1 s otherwise) and posts captured text when focus changes/clears as `reportAppPwd`. Transport: loopback TCP `127.0.0.1:17321` (`0x43 0xa9`) to the `c2_agent` listener, fallback `/var/tmp/kbd_q`; `c2_agent` forwards lines to `/kbd`. **(A1 static)**
- **Other data targets:** notes (`NoteStore.sqlite`/`notes.sqlite` + WAL/SHM), photos (query Photos paths, up to 100; JPEG-compress), Telegram (`atomic-state`, `data.json`), WhatsApp (`ChatStorage.sqlite`, `Axolotl.sqlite`, `cck.dat`, shared/private plists, WAL/SHM), installed apps, disk scan, files; keychain/keybag; social bundle tar streaming for full-sandbox wallets. **(A1)**

### 5.4 `pe_worker.js` diff vs `0/` baseline (unchanged from 2026-12-24)

Verified hash match to `2/samples/pe_worker_2026-12-23.js` (`ba3ff872...f746a`, 878,811 B) and `0/pe_worker.js` (`9c9a6f0a...e821ed`, 878,644 B). The only semantic diff remains the `WAR_SANDBOX_SPECS` imToken record: old `files: [Documents/walletsV2/*]`; current adds `Documents/wallets/*`, `Documents/default.realm`, `Documents/RCTAsyncLocalStorage_V1/*`, `Library/Application Support/im.token.app/RCTAsyncLocalStorage_V1/*`. `WALLET_BUNDLE_IDS` already covered broader imToken paths. **(A1)**

### 5.5 `weifile.html` diff vs `0/` baseline (unchanged from 2026-12-24)

Only the page-hit telemetry block changed: baseline sent `GET /log.html?t=<ms>[&c=<channel>]`; current normalizes channel to uppercase and sends `GET /hit?t=<ms>&k=html[&c=<channel>]`. iOS routing and hidden iframe code are unchanged. **(A1)**

---

## 6. iOS <18 branch: static analysis and Coruna relationship

- **Layer 1 (raw `index.js`):** `fqMaGkNL`/`fqMaGkN4`/`fqMaGkNg` helpers; `globalThis.obChTK = new Function(atob(<base64>))()` builds an obfuscated module loader (`MM` map with two embedded modules, `hPL3On`, `ZKvD0e`, `fgPoij`, `po3QmN`, `eW4__H`). `fqMaGkNg` decodes to `./7a7d99099b035b2c6512b6ebeeea6df1ede70fbb.min.js`; path resolver converts relative paths to `location.protocol + // + location.host + dirname(location.pathname) + name`, giving `/channel/O.E.KI/weifile/` for the current page. **(A1 static decode)**
- **Remote module derivation:** `ZKvD0e(M)` sets `IM(e.p + M).substring(0,40) + .js` where `IM` is a SHA-256 implementation (verified by reading the 64-round routine; `e.p = cecd08aa6ff548c2`); `e.$` is the weifile directory. The 13 unique 40-hex keys in `ZKvD0e` calls produce the 13 filenames in section 3.3; all returned 200. No additional ZKvD0e calls exist inside the 13 modules (they use local `576202...`/`14669...` or embedded `fgPoij` modules `ba712ef...`, `35fceec...`, `b513576...`). **(A1/B2)**
- **Module characteristics:** all 13 JS modules are obfuscated and largely self-contained; they decode base64 bodies (8-47 KB decoded) and XOR strings on the fly; decoded bodies reference WebKit/JSC internals (`__ZN3JSC...`, `jitCagePtr`, `__ZN3WTF...`, `dyld_v1 arm64e`, `WebAssembly`, `CFRunLoopObserverCreateWithHandler`, `xmlHashScanFull`), consistent with a WebKit exploit chain rather than a C2 agent. No C2/HTTP URL or telemetry endpoint was found in any iOS<18 file. **(A1 bytes; B2 role)**
- **Gates/anti-analysis:** `MM[14669...]` enforces Safari UA (`Version/` or `AppleWebKit/`; `F.dn` must be `safari`), parses `Version/` then `AppleStore/1.0` + `iOS/` then `iPhone OS`; returns 1001 if iOS <13.0 (`13e4 > xn`); takes an extra path when iOS >=16.0 (`16e4 <= xn`); performs `navigator.webdriver` check, IndexedDB/Blob or WebSQL/localStorage feature probes, and headless checks (`Hn`: checks for `mozRTCPeerConnection`/WebKit equivalents and missing WebGL/canvas). Raw `index.js` also sets a 120,000 ms `setInterval` attempting `window.parent.location.reload()`/`window.top.location.reload()`. **(A1 static)**
- **Coruna vs DarkSword:** public reporting attributes the iOS 13-17 branch to Coruna and the iOS 18.4-18.7 branch to DarkSword. In this chain, O.E.KI routes iOS<18 to an obfuscated WebKit/JIT exploit package, and iOS18 to the loader/workers whose comments explicitly say `DarkSword LIVE PE` and `DarkSword LIVE PE = pe_worker.js`. The iOS<18 branch has **no** `__CORUNA_CHANNEL__`, `__CORUNA_STAT_ORIGIN__`, `/statistic/t`, `/t.js`, `channel`/`weifile` references; O.E.KI does not serve `/t.js` (404). The J.I.N2 `t.js` (Coruna delivery kit) is different: it posts to `/statistic/t` and uses `__CORUNA_*` globals. Therefore: the O.E.KI iOS<18 package is functionally a Coruna-style WebKit chain and matches public reporting attribution to iOS 13-17, but the link is **not** established by hardcoded Coruna identifiers; it is a public-reporting/behavioral attribution. Confidence: **medium** (B2/C3). **(A1 for absent strings/404; B2 for functional match.)**
- **iOS 26:** no iOS 26/27 strings, files, or branches in any retrieved payload. The weifile explicitly does nothing for iOS 19+/26+, and the loader returns null for non-18 versions. No evidence of an iOS 26 chain on this infrastructure. **(A1/A2)**

---

## 7. OPSEC, anti-analysis and operator artifacts

- **Network OPSEC / evasion:** TLS certificate validation disabled in `c2_agent` (CFStream SSL settings set `kCFStreamSSLValidatesCertificateChain=false`); HTTP/1.0 raw requests; hardcoded iPhone 18.5 Safari UA even on iOS 18.6/18.7; C2 root 302 to Baidu decoy; asfdgf admin front redirects `/adm`; delivery hosts serve a benign hosting default page at `/`; `nolog=1` suppresses page-hit telemetry; `?force=1` resets gate; gate cookies `_x_pe_done`, `_x_try`, `_x_try_ts`; PE lock 10 min; no UA/Referer blocking observed on tested chain paths.
- **Lab/operator leftovers:** worker 18.7 `__labDeviceUUID`/`X-Device-UUID`/`__exfilHost` (ports 8882/8881) and comments `iosc2`, `External lab host rewrite removed`; `{{LPE_64BITE}}` placeholder in unused `peCode` in sbx1; comments `Gofun-style gate`, `DarkSword LIVE PE`, `P7 Debug Logger`, `migbypass` (xnu 24.4+); debug files `/tmp/p7_debug.log`, `/tmp/c2_wallet_debug.log`; `SERVER_LOG=false` to avoid blocking log XHRs (comment mentions 403-log retry loop).
- **Anti-debug/anti-analysis:** iOS<18 branch checks `navigator.webdriver`, IndexedDB/Blob, WebSQL/localStorage, WebGL/RTCPeerConnection and requires Safari `Version/` or `AppleWebKit/`; no Frida/Cydia/jailbreak/simulator checks were found in `pe_worker.js`, `sbx0_main_18.4.js`, `sbx1_main.js`, or the workers.
- **Not observed:** no bot/crawler UA blocking on chain files; no CAPTCHA; no IP/ASN block; no geo-redirect in our requests; no rate limiting.

---


## 8. Changes since 2026-12-24 and key surprises

**Changes observed:** none in existing files. All 30 unique payload hashes match the 2026-12-24 snapshot or baseline; C2 certificate is unchanged; C2 domains/IP unchanged; no new channel or C2 endpoint.

**New findings / surprises:**
1. `sbx0_main_18.4.js` and `sbx1_main.js` were missing from the repo; both are live and are the bridge from stage-1 workers to `pe_worker.js`.
2. The iOS<18 branch has 13 SHA-256-derived stage modules + 1 binary asset, all live and byte-identical on both hosts, none previously saved.
3. `7a7d...min.js` is dated 2026-12-17 08:34:14 UTC (newer than the Sep-25 iOS<18 module batch), same day as the `*.wtyubz.top` wildcard certificate; its content is high-entropy binary (entropy 7.862) and role remains unresolved.
4. `/channel/O.E.KI/weifile/index.js` is the iOS<18 loader; root `/index.js` and `/t.js` are 404 on O.E.KI, and O.E.KI does not serve the J.I.N2 Coruna `/t.js`/`/statistic/t` script.
5. `asfdgf.kjd-ptd.com/` 302s to `/adm` and sets `PHPSESSID` (admin/C2 management front; not accessed).
6. `pe_worker.js` includes wallet-password keyboard capture (`reportAppPwd` -> `/kbd`) and a loopback listener on `127.0.0.1:17321`, plus keychain/keybag copier and `/api/tg/t` / `/api/wp/t` social exfil.
7. `rce_worker_18.7.js` has 18.7 build tables (22G120/150/156/163) not present in the shared `sbx0`/`sbx1` stage; possible functional gap for those builds (inference).
8. Both delivery hosts serve identical bytes and a default hosting page at root; no chain-file cloaking or blocking was observed.

---

## 9. Confidence and Admiralty grading

Scale used: source reliability A (completely reliable) to F (cannot be judged); information credibility 1 (confirmed) to 6 (cannot be judged).

| Finding | Grade | Basis (source / method / time / evidence) |
| --- | --- | --- |
| Chain files, sizes, hashes and headers on both hosts | **A1** | Direct HTTPS GET raw bytes + headers, 2026-12-25 15:42-15:52 UTC; `payloads/{tf_dzhkfz_cn,ttfs_wtyubz_top}/`, `SHA256SUMS-2026-12-25.txt` |
| Byte-identical parity across hosts and vs 2/samples/0 baselines | **A1** | SHA-256 comparison, `payload-manifest-2026-12-25.csv`; baseline hashes from `2/samples/SHA256SUMS.txt`, `0/` |
| 404s on root `/index.js`, `/t.js`, `/next-chain/index.js` | **A1** | Direct GETs, 2026-12-25; 138-byte nginx body; manifest rows |
| C2 root 302 to Baidu; asfdgf root 302 `/adm`; delivery root default page | **A1** | Direct GETs without following redirects, 2026-12-25 15:44-15:53 UTC; `c2_roots/`, `cloaking-2026-12-25/` |
| C2 cert fingerprints and validity | **A1** | Direct TLS handshakes 15:54 UTC; `_analysis/tls/summary-2026-12-25.txt`; matches `2/tls-2026-12-24.txt` |
| No UA/Referer cloaking on tested direct chain requests | **A1** | 4 controlled comparison GETs (desktop/iOS17/no-Referer), 2026-12-25 15:53 UTC; hashes identical; limited to tested paths |
| iOS<18 loader design, SHA-256 filename derivation, 13 module keys, token, binary path | **A1/B2** | Raw + statically decoded `index.js` (`_analysis/decoded/index/`), all 14 derived files fetched and matched (200, both hosts); no JS executed |
| iOS<18 modules contain WebKit/JSC/WebAssembly exploit artifacts and no C2 URLs | **A1/B2** | Static decode of base64/XOR layers (`_analysis/decoded/ios_lt18/`); partial deobfuscation only |
| iOS<18 branch = Coruna-family (iOS 13-17) per public reporting; DarkSword iOS 18 branch | **B2/C3** | Functional/version/behavioral match + public reporting; no explicit Coruna identifiers in O.E.KI branch; see 2/ANALYSIS.md and README public refs |
| `sbx0 -> sbx1 -> pe_worker` stage roles | **B2** | Static reading of worker/sbx0/sbx1 code (`getJS(/sbx1_main.js)`, `getJS(pe_worker.js)`, `spawn_pe`, comments); not dynamically executed |
| C2 endpoint roles (`/beacon`, `/result`, `/war`, `/p`, `/kbd`, `/u`, `/a`, `/event`, `/nb`, `/api/tg/t`, `/api/wp/t`) | **A1/B2** | Static code in decoded `c2_agent.js` (function names, payloads, call sites); no submission to endpoints |
| Wallet/keychain/keyboard-capture targeting | **A1/B2** | Static code/tables in decoded `c2_agent.js`/`keychain_copier.js`/`kbd_input.js`; runtime prevalence unknown |
| `asfdgf.kjd-ptd.com` = probable admin/C2-management front | **B2** | Root 302 `/adm` + PHPSESSID (direct), C2 IP DNS, cert, Shodan hostname (repo); role inferred, `/adm` not accessed |
| 18.7 build keys missing from shared sbx0/sbx1 | **B2** | Static table comparison; runtime effect unknown |
| `7a7d...min.js` = encrypted/encoded stage asset | **C3** | High entropy/path reference; no format/decryption; role unresolved |
| No iOS 26 chain / no changes since 2026-12-24 | **A1/A2** | Absence in all retrieved files + byte-identical hashes vs 24 Dec; cannot prove no other paths exist on server |

---

## 10. Limitations and blockers

- **Static analysis only.** No JavaScript, WebAssembly or HTML was executed; exploit-stage behavior, runtime success of sbx0/sbx1, and actual exfil volume are inferred from code, not observed. Runtime effects and C2 command responses were not tested.
- **Obfuscated iOS<18 internals.** Base64/XOR decoding exposed module names/bodies and some strings, but the 13 modules were not fully deobfuscated; role names for individual hashed modules (`bef10a7c...`, `9af53c1b...`, etc.) are not mapped to specific exploit stages. `7a7d...min.js` could not be decoded (no magic; high entropy).
- **No admin access.** `/adm` on `asfdgf.kjd-ptd.com` was not followed; login/backend behavior is outside task-5 scope and not verified here. Other tasks HTTP/TLS/CT evidence should be used for C2 management-plane details.
- **JARM/JA3.** JARM for delivery hosts and landing sites is available from task-3 (`3/evidence/tls/lure-delivery/jarm/jarm-results.json`); C2 JARM was not present and JA3 was not computed. Certificate SHA-256, serial, SAN, and SNI are provided for TLS matching; JARM values are shared-hosting/CDN fingerprints and should be treated as corroborating, not primary.
- **Rule runtime validation.** YARA was compiled and tested against samples with `yara-python 4.5.4`; Sigma YAML and Suricata rules were structurally validated, but no Sigma CLI/Suricata binary was installed, so `suricata -T` and backend field mapping were not executed.
- **Encrypted C2.** Current C2 uses HTTPS; HTTP-based Sigma/Suricata C2 rules require TLS inspection/proxy visibility. DNS/SNI rules cover encrypted traffic without interception; DoH/ECH can reduce visibility.
- **C2 root decoy.** Root GET without following redirects returned 302 to Baidu; following redirects retrieves Baidu content and was not used for payload analysis. C2 host behavior for other UAs/paths was handled by other tasks.
- **Timestamp caveat.** `Last-Modified` values are server-provided and may reflect upload/cache/mirroring times, not authoring times.
- **No `k0`.** The untracked file `k0` was never read, copied, staged or used.

---

## 11. Evidence map

| Path | Contents |
| --- | --- |
| `3/evidence/payloads/tf_dzhkfz_cn/` | 18 chain/404 bodies + headers; `sbx0_main_18.4.js`, `sbx1_main.js`; `ios_lt18/` 14 files + headers; `.cookies.txt` (ESA anti-bot cookies) |
| `3/evidence/payloads/ttfs_wtyubz_top/` | Same set from the alternate delivery host; byte-identical payloads |
| `3/evidence/payloads/c2_roots/` | 3 C2 hostname root responses (headers + 0-byte bodies) |
| `3/evidence/payloads/cloaking-2026-12-25/` | 6 controlled UA/Referer/root comparison responses |
| `3/evidence/payloads/payload-manifest-2026-12-25.csv` | 73-row manifest: UTC time, URL, status, bytes, SHA-256, headers, baseline match |
| `3/evidence/payloads/SHA256SUMS-2026-12-25.txt` | 151 raw-evidence SHA-256 entries (`sha256sum -c` verified) |
| `3/evidence/payloads/requests-2026-12-25.json` / `.jsonl` | Full request/response metadata (UA, Referer, curl metrics, timestamps) |
| `3/evidence/payloads/_analysis/decoded/` | Static decoded layers: `index/` (outer loader, MM modules, XOR strings), `ios_lt18/` (module bodies), `c2_agent.js`, `keychain_copier.js`, `loader.js`, `kbd_input.js` (derived working copies; never executed) |
| `3/evidence/payloads/_analysis/tls/` | Current PEMs and s_client logs; `summary-2026-12-25.txt` |
| `3/evidence/payloads/_scripts/` | Reproducible collectors/decoders/manifest builder (`fetch_current.py`, `fetch_ios_lt18_ttfs.py`, `decode_rawloader.py`, `decode_ios_lt18.py`, `build_manifest.py`, `build_file_sigma.py`) |
| `3/detection/` | YARA, Sigma, Suricata rules, README mapping and `validate_rules.py` |
| `2/samples/`, `0/`, `2/tls-2026-12-24.txt`, `2/http-headers-2026-12-24.txt` | Baselines used for byte comparison |
| `3/evidence/tls/lure-delivery/jarm/jarm-results.json` | Task-3 JARM evidence for delivery/landing hosts (read-only reference) |
| `3/evidence/derived/payload-analysis.md` | This report |
