# Detection rules - DarkSword / O.E.KI chain (2026-12-25)

Defensive detection content derived from static analysis of payloads retrieved on 2026-12-25 from
`tf.dzhkfz.cn` and `ttfs.wtyubz.top` (channel `O.E.KI`). Rules contain indicators only; no exploit
logic, payloads, or executable content. Full analysis: [payload-analysis.md](../evidence/derived/payload-analysis.md).

## Contents

- `yara/oe_ki_chain_hashes.yar` - 29 hash rules: 27 current (14 core files including the 1,320-byte binary asset, plus 13 iOS<18 hashed JS modules) + 2 historical `0/` baseline files.
- `yara/oe_ki_payload_strings.yar` - 12 string/structure rules for weifile, frame gate, loader, workers, PE agent, sbx stage, iOS<18 loader/modules, and hidden-iframe landing pages.
- `sigma/web_oe_ki_delivery.yml` - 6 webserver rules (weifile, `/next-chain/`, hashed modules, `/hit`, gate cookies, `/log.html`).
- `sigma/web_oe_ki_admin_backend.yml` - 2 supplementary webserver rules (`/adm`, `adm.css`, `tsdd-config.js`, GVA API, MinIO, beian root).
- `sigma/proxy_oe_ki_c2.yml` - 5 proxy rules (C2 host, `/beacon`+`/result`, secondary exfil endpoints, CONNECT, iPhone 18_5 UA).
- `sigma/dns_oe_ki_infra.yml` - 4 DNS rules (C2, delivery, shell/backend, landing retro-hunt).
- `sigma/dns_oe_ki_backend_admin.yml` - 3 supplementary DNS rules (asfdgf/kjd, hsykfz/shebvb admin/back/file, beian.ajhsftee/sqcdn/sgx, 95.40.1.80).
- `sigma/file_oe_ki_artifacts.yml` - 3 file rules (core hashes, iOS<18 stage hashes, on-device artifacts).
- `suricata/oe_ki_delivery_http.rules` - 16 rules, SIDs 2026122501-2026122516 (delivery chain, `/hit`, `/log.html`, `/res/`).
- `suricata/oe_ki_admin_backend.rules` - 9 supplementary rules, SIDs 2026122590-2026122598 (operator `/adm`, adm.css, TSDD/GVA/back-sh-a/MinIO, SNI beian.ajhsftee/asfdgf).
- `suricata/oe_ki_c2_http.rules` - 11 rules, SIDs 2026122540-2026122550 (C2 host, beacon/result, war/p/kbd, telemetry/social, rotated-C2 UA patterns).
- `suricata/oe_ki_dns_tls.rules` - 14 rules, SIDs 2026122570-2026122583 (DNS queries and TLS SNI for C2/delivery/shell; landing hunting rule; optional cert rule commented).
- `validate_rules.py` - local structural validation (YARA compile + sample match, Sigma YAML, Suricata structure/SID/pcre).

## High-fidelity vs brittle indicators

### High fidelity (prefer for blocking/alerting; low false-positive risk)

- **File hashes** (SHA-256 in `yara/oe_ki_chain_hashes.yar`, `sigma/file_oe_ki_artifacts.yml`, and `../evidence/payloads/SHA256SUMS-2026-12-25.txt`): current `pe_worker.js` `ba3ff872...f746a`, `weifile.html` `cbd2c4cd...d6182`, `rce_loader.js` `ef401bdb...51b49`, workers/modules, `sbx0_main_18.4.js` `a5ca9444...30d59`, `sbx1_main.js` `1be07adc...2767`, `index.js` `65f36ade...31346`, 13 hashed iOS<18 stage modules and `7a7d...min.js`. Exact bytes only.
- **C2 domains / C2-IP hostname**: `37ole7no82xtgse.icu`, `ryh0o60i5lem3xs.icu`, `asfdgf.kjd-ptd.com` (Cert SAN, C2 traffic, DNS, TLS SNI). `ryh0o60i5lem3xs.icu` is not referenced in payload code; it is a shared-cert/SAN alternate and currently resolves to the same C2 IP.
- **C2 leaf certificate SHA-256**: `49:B6:E8:78:A5:62:9A:CE:10:E5:BA:1F:49:ED:35:D8:0C:2C:5C:92:4B:20:7D:68:28:E8:8D:4D:9F:13:60:CF` (serial `055BE2BCCAAFF56ED6DF82AC08FE4B570856`, SAN both C2 names, valid 2026-12-22 to 2027-03-22, issuer Let's Encrypt YR2). Rotation expected ~90 days (next ~2027-03-22).
- **Unique chain paths**: `/channel/O.E.KI/weifile/weifile.html`, `/next-chain/sbx0_main_18.4.js`, `/next-chain/sbx1_main.js`, `/next-chain/pe_worker.js`, `/next-chain/rce_worker_18.{4,6,7}.js`, and `/channel/<X.Y.ZZ>/weifile/<40-hex>.js` (derived from static code; filenames are `sha256('cecd08aa6ff548c2' + <40-hex key>)[:40] + '.js'`).
- **Unique strings**: `37ole7no82xtgse.icu/beacon`, `37ole7no82xtgse.icu/result`, `37ole7no82xtgse.icu/kbd`, `HqBound7photo`, `reportAppPwd` + `kbd_hello`, `/var/tmp/cysb_fg_`, `/var/tmp/kbd_q`, `/tmp/keychain_c2_dump.json`, `{{LPE_64BITE}}`, `/next-chain/sbx0_main_18.4.js` in workers, `Gofun-style gate`, `cecd08aa6ff548c2`, `/hit?` + `k=html` + `c=O.E.KI`.
- **On-device artifacts**: `/var/tmp/cysb_fg_*`, `/var/tmp/kbd_alive`, `/var/tmp/kbd_q`, `/var/tmp/kbd_q.1`, `/var/tmp/ds_kbd_arm`, `/var/tmp/ds_war_arm`, `/tmp/keychain_c2_dump.json` (and `.tmp`/`.done`), `/tmp/war_upload.done`, `/tmp/c2_wallet_debug.log`, `/tmp/p7_debug.log`, `/tmp/_hq_notestore*`, `/tmp/imtoken_keychain.json`; loopback TCP listener `127.0.0.1:17321` (in the C2 agent for kbd reports).

### Medium fidelity / context-dependent

- **Delivery hosts**: `tf.dzhkfz.cn`, `ttfs.wtyubz.top` (dedicated to channel O.E.KI at collection; fronted by Alibaba Cloud ESA). Certificates: `*.dzhkfz.cn` SHA-256 `1B:F1:...:02:C3` (valid to 2027-03-13); `*.wtyubz.top` SHA-256 `6F:F4:...:CB:AA` (valid to 2027-03-17). Subdomains and wildcard cert names may be shared/rotated; prefer path + host correlation. Shared JARM (task-3): `40d40d40d0000001dc42d43d00041d96b25fa87f7e8a2ebdf899bba8a536a3` (Alibaba ESA fingerprint; corroborating only).
- **Shell/backend domains and IPs** (`dzhkfz.cn`, `wtyubz.top`, `hsykfz.cn`, `shebvb.cn`, `zxcmnbd.top`, `wewrt.top`, `ajhsftee.top`, `sddfgth.top`, `kjd-ptd.com`; backend IPs `119.13.90.233`, `94.74.105.12`, `119.13.125.119`, `94.74.125.84`, `18.162.152.59`): linked by certificates/WHOIS/passive data; some are shared hosting or lapsed; do not block whole shared IPs (especially `18.162.152.59`).
- **C2 IP** `3.0.239.81` (AWS Singapore, PTR `ec2-3-0-239-81.ap-southeast-1.compute.amazonaws.com`): domain/host blocking preferred; AWS IP may be reassigned/shared.
- **Generic chain patterns**: `/next-chain/`, `/channel/<X.Y.ZZ>/weifile/`, `/res/{session}/{hash}`, `/log.html?id=&text=`, `iPhone OS 18_5` UA (pe_worker) / `iPhone OS 18_7` UA (delivery retrieval is client-controlled), `/hit?t=&k=html` (without `c=`). Same-kit adjacent deployments (see `2/adjacent-deployments-2026-12-24.csv`) can share file names, loader and even byte-identical `frame.html`/`rce_loader.js` with the separate J.I.N2 cluster.
- **Landing sites** (`gepvh.com`, `99vv89.com`, `99vv82.com`, `qyul30.com`, `99jj16.com`, `qyl0016.com`, `99re.me`, `zgg77.com`): compromised or purpose-registered entertainment sites; do not block without confirming injection; useful for victim retro-hunting only.

### Brittle / avoid as sole indicators

- UA strings alone; `weifile`, `channel`, `next-chain`, `.icu` alone; `/hit` alone; generic `iPhone` user-agents.
- IP-only blocking (C2 AWS IP; ESA CDN edges vary by resolver and are shared); landing-site blocking.
- C2 root 302 to `https://www.baidu.com/` - useful context, but also benign traffic can redirect to Baidu; not a detection rule.
- **JARM/JA3**: task-3 computed JARM for delivery/lure hosts (see below); C2 JARM is not in the evidence bundle and JA3 was not computed. JARM is a shared CDN/hosting fingerprint; use as corroboration, not a stand-alone block indicator. Delivery hosts `tf.dzhkfz.cn` and `ttfs.wtyubz.top` share `40d40d40d0000001dc42d43d00041d96b25fa87f7e8a2ebdf899bba8a536a3`; landing JARM values are in `../evidence/tls/lure-delivery/jarm/jarm-results.json`.
- `frame.html` and `rce_loader.js` hashes/rules also match the separate J.I.N2 / `kfsdljlows.com` deployment; treat those hits as kit-level, not actor attribution.

## ATT&CK mapping

| Technique | Observed behavior / payload evidence | Rules |
| --- | --- | --- |
| **T1583.001** Acquire Infrastructure: Domains | C2 domains, delivery hosts, shell/backend domains, newly registered `kjd-ptd.com` | Sigma `dns_oe_ki_infra.yml` all 4; Sigma `proxy_oe_ki_c2.yml` host rules; Suricata 2026122570-2576, 2578-2583; YARA hash/string rules for payloads hosted on delivery infra |
| **T1583.003** Acquire Infrastructure: Virtual Private Server | C2 on AWS Singapore `3.0.239.81`; backend nodes on Huawei/AWS | Context in analysis; DNS/proxy/TLS host rules; IP not in active rules (shared-cloud caution) |
| **T1584.001** Compromise Infrastructure: Domains | Compromised landing/injector sites and shell-company domains | Sigma `dns_oe_ki_infra.yml` (shell + landing); Suricata 2026122576-2577; YARA `DarkSword_OEKI_hidden_iframe_landing` |
| **T1608.001** Stage Capabilities: Upload Malware | Chain files hosted under `/channel/O.E.KI/weifile/` and `/next-chain/`; hashed iOS<18 modules | Sigma `web_oe_ki_delivery.yml`; Sigma `file_oe_ki_artifacts.yml`; Suricata 2026122501-2511; YARA hash/string rules; Sigma proxy delivery CONNECT |
| **T1608.003** Stage Capabilities: Install Digital Certificate | Let's Encrypt certs on C2/delivery/shell hosts; C2 shared SAN cert renewed 2026-12-22 | Cert fingerprints in this README; TLS SNI rules; optional commented cert rule in `oe_ki_dns_tls.rules`; CT monitoring recommended |
| **T1608.004** Stage Capabilities: Drive-by Target | Hidden off-screen iframe injected on landing pages (`0/49646-video.html`) | YARA `DarkSword_OEKI_hidden_iframe_landing`; Sigma web weifile rule; Sigma/Suricata landing DNS hunting rules; Sigma proxy delivery |
| **T1566** Phishing | **Not observed.** Delivery is drive-by via compromised pages and hidden iframes; no email/lure files or credential-phish infrastructure were observed in this chain. | No rule is mapped to T1566. If your program maps web drive-by to T1566, treat T1189 as the primary initial-access technique. |
| **T1189** Drive-by Compromise | Hidden iframe loads weifile; no click/install needed; iOS<18 branch also runs on unmatched/non-iOS UAs | Sigma web rules; YARA weifile/landing; Suricata 2026122501-2511; Sigma proxy delivery |
| **T1204** User Execution | Victim only visits the compromised page; iframe auto-loads chain; PE stage auto-spawns | Sigma web/Suricata delivery rules; YARA hash/string rules; Sigma file hash rules |
| **T1027** Obfuscated Files or Information | iOS<18 `index.js` + 13 hashed modules use base64/XOR/`new Function`/`WebAssembly`; `cecd08aa6ff548c2` token; high-entropy `7a7d...min.js` | YARA `DarkSword_OEKI_index_lt18_loader`, `DarkSword_OEKI_ios_lt18_module`; hash rules; Sigma file hash rules |
| **T1059.004** Command and Scripting Interpreter: Unix Shell | `execute_command`/`exec` handlers in `pe_worker.js`; `handleExecuteCommand` and `handleExec` run commands under SpringBoard | Detected indirectly via C2 traffic (Sigma proxy, Suricata C2 rules), beacon/result; no direct shell log signature in scope |
| **T1106** Native API | `pe_worker`/`sbx0`/`sbx1` use `dlsym`, `dlopen`, ObjC runtime, Mach/XPC, GPU fcall primitives | YARA hash/string rules (`sbx0_main_18.4.js`, `sbx1_main.js`, `pe_worker.js`); Sigma file hash rules |
| **T1055** Process Injection | `pe_worker` injects `c2_agent` into SpringBoard (and keychain_copier into configd; KBD input module); sbx1 spawns PE into SpringBoard | YARA `DarkSword_OEKI_sbx1_pe_spawner`, `DarkSword_OEKI_pe_worker_agent`; hash rules; Sigma file artifacts |
| **T1056.001** Input Capture: Keylogging | Embedded `__EMBED_KBD_INPUT__` polls foreground wallet apps and keyboard input; posts `reportAppPwd` with `app_package`/`app_pwd` to `/kbd`; `cysb_fg_` markers | Sigma proxy secondary endpoints; Sigma file artifacts; Suricata 2026122548, 2026122550; YARA `DarkSword_OEKI_pe_worker_agent` |
| **T1071.001** Application Layer Protocol: Web Protocols | `pe_worker` HTTP/1.0 POST `application/json` over TLS to C2 `/beacon`, `/result`, `/war`, `/p`, `/kbd`, `/u`, `/a`, `/event`, `/nb`, `/api/tg/t`, `/api/wp/t`; weifile `/hit`; worker `/log.html` | Sigma proxy + web rules; Suricata 2026122540-2550, 2026122501-2516; YARA pe_worker string rules |
| **T1573.002** Encrypted Channel: Asymmetric Cryptography | TLS 443 to C2; `_cfstreamPost` disables chain validation via `kCFStreamSSLValidatesCertificateChain=false` | Suricata TLS SNI 2026122578-2583; Sigma proxy C2 rules; cert SHA-256 in README; optional commented cert rule |
| **T1041** Exfiltration Over C2 Channel | `/result` (command results/file chunks), `/war` (keychain+wallet sandbox), `/p` (photos), `/kbd` (wallet passwords), `/api/tg/t`, `/api/wp/t`, `/nb` (notes) | Sigma proxy C2 rules; Sigma file artifacts; Suricata 2026122543-2550; YARA pe_worker rules |
| **T1005** Data from Local System | Wallet DB/keystore/realm files, Notes SQLite, photos, Telegram/WhatsApp databases, keychain/keybag copies, installed app inventory | Sigma file artifacts; Sigma proxy/Suricata C2 rules; YARA pe_worker descriptors |
| **T1555 / T1555.001** Credentials from Password Stores / Keychain | `keychain_copier` copies keychain/keybag files to `/tmp`; `WAR_SANDBOX_SPECS` targets wallet files; `/war` upload; keychain password extraction from imToken | Sigma file artifacts; Sigma proxy/Suricata C2 rules; YARA pe_worker rules |
| **T1119** Automated Collection | `_autoNotes`, `_autoPhotos`, `_autoUploadWar`; startup `/a`, `/u`, `/event`, `/nb`, `/p`, `/war` | Sigma proxy C2 rules; Suricata 2026122547-2550; Sigma file artifacts |
| **T1020** Automated Exfiltration | Auto photo list/upload, auto wallet package upload after keychain dump | Suricata 2026122547-2550; Sigma proxy C2 rules; on-device artifacts rule |
| **T1083** File and Directory Discovery | `ls`, `disk_scan`, `_cmdFind`, app container discovery; results via `/result` | C2 traffic detections (`/beacon`, `/result`); no direct filesystem signature |
| **T1105** Ingress Tool Transfer | Chain module fetches (`rce_worker_*`, `sbx0_main_18.4.js`, `sbx1_main.js`, `pe_worker.js`, hashed modules) | Sigma web; Suricata 2026122501-2511; Sigma proxy delivery CONNECT |

Note: `T1566` (Phishing) is intentionally not mapped to an active rule because the observed delivery mechanism is T1189 drive-by compromise on compromised websites. The tracked infrastructure was not observed sending email.

## Rule-to-technique quick map

### YARA

| File / rule(s) | Purpose | ATT&CK |
| --- | --- | --- |
| `oe_ki_chain_hashes.yar` (29 rules) | Exact SHA-256 + size for current/historical chain, sbx stages, iOS<18 modules/asset | T1608.001, T1204, T1071.001, T1041, T1027 |
| `DarkSword_OEKI_weifile_html`, `_weifile_generic` | Weifile HTML routing + hidden iframe + `/hit?k=html`; generic variant | T1608.001, T1189, T1204 |
| `DarkSword_OEKI_frame_gate` | Gofun-style gate, PE lock, retry state, ?force=1 | T1608.001, T1204 |
| `DarkSword_OEKI_rce_loader` | LIVE band 18.4.0-18.7.2, 18.7.3+ out, worker/module selection | T1608.001, T1204 |
| `DarkSword_OEKI_stage1_worker` | Stage-1 worker fetching `sbx0_main_18.4.js`; `pe_start` | T1608.001, T1204 |
| `DarkSword_OEKI_pe_worker_agent`, `_pe_worker_generic` | C2 agent, keychain/kbd/social/photo exfil strings; generic rotated-C2 variant | T1071.001, T1573.002, T1041, T1555, T1056.001, T1005 |
| `DarkSword_OEKI_sandbox_escape_stage`, `_sbx1_pe_spawner` | sbx0/sbx1 post-RCE stages and PE spawning | T1204, T1106, T1055 |
| `DarkSword_OEKI_index_lt18_loader`, `_ios_lt18_module` | Obfuscated iOS<18 loader/module family | T1027, T1608.001, T1189 |
| `DarkSword_OEKI_hidden_iframe_landing` | Hidden/off-screen iframe loading weifile | T1608.004, T1189 |

### Sigma

| File / rule | Level | ATT&CK |
| --- | --- | --- |
| `web_oe_ki_delivery.yml` - weifile delivery (exact/generic) | high | T1583.001, T1608.001, T1608.004, T1189, T1204 |
| `web_oe_ki_delivery.yml` - `/next-chain/` stage fetch | high | T1608.001, T1189, T1204 |
| `web_oe_ki_delivery.yml` - hashed iOS<18 stage module fetch | high | T1608.001, T1027, T1189 |
| `web_oe_ki_delivery.yml` - `/hit?k=html` telemetry | medium | T1071.001, T1583.001 |
| `web_oe_ki_delivery.yml` - frame gate cookies | medium | T1608.001 |
| `web_oe_ki_delivery.yml` - `/log.html` worker debug | medium | T1071.001 |
| `proxy_oe_ki_c2.yml` - beacon/result POST | critical | T1071.001, T1573.002, T1041, T1583.001 |
| `proxy_oe_ki_c2.yml` - secondary exfil endpoints | high | T1041, T1005, T1555, T1056.001, T1119 |
| `proxy_oe_ki_c2.yml` - C2 host HTTP/CONNECT | high | T1071.001, T1573.002, T1583.001 |
| `proxy_oe_ki_c2.yml` - iPhone 18_5 UA C2 pattern | high | T1071.001, T1573.002 |
| `proxy_oe_ki_c2.yml` - delivery host CONNECT/request | high | T1583.001, T1608.001, T1608.004 |
| `dns_oe_ki_infra.yml` - C2 DNS | critical | T1583.001, T1071.001 |
| `dns_oe_ki_infra.yml` - delivery host DNS | high | T1583.001, T1608.001, T1189 |
| `dns_oe_ki_infra.yml` - shell/backend DNS | medium | T1583.001, T1584.001, T1583.004 |
| `dns_oe_ki_infra.yml` - landing retro-hunt DNS | low | T1608.004, T1189 |
| `file_oe_ki_artifacts.yml` - core payload hashes | critical | T1608.001, T1204, T1071.001, T1027 |
| `file_oe_ki_artifacts.yml` - iOS<18 stage hashes | high | T1608.001, T1027, T1189 |
| `file_oe_ki_artifacts.yml` - on-device staging artifacts | high | T1005, T1056.001, T1119, T1555.001, T1020 |

### Suricata

| File / SIDs | Purpose | ATT&CK |
| --- | --- | --- |
| `oe_ki_delivery_http.rules` 2026122501-2026122511 | Weifile, `/next-chain/` stage files, hashed iOS<18 modules, `/res/` | T1583.001, T1608.001, T1189, T1204, T1105 |
| `oe_ki_delivery_http.rules` 2026122512-2026122516 | `/hit?k=html`, `/log.html` debug, delivery host chain request, `/res/` | T1071.001, T1608.001 |
| `oe_ki_c2_http.rules` 2026122540-2026122545 | Any HTTP to C2 domains; host-specific beacon/result POST | T1071.001, T1573.002, T1583.001, T1041 |
| `oe_ki_c2_http.rules` 2026122546-2026122550 | Generic iPhone 18_5 C2 agent patterns (beacon/result, war, kbd, p, telemetry/social) | T1071.001, T1041, T1555, T1056.001, T1119, T1020 |
| `oe_ki_dns_tls.rules` 2026122570-2026122573 | C2 DNS + C2-IP hostname/kjd-ptd | T1583.001, T1071.001 |
| `oe_ki_dns_tls.rules` 2026122574-2026122576 | Delivery + shell/backend DNS | T1583.001, T1608.001, T1584.001 |
| `oe_ki_dns_tls.rules` 2026122577 | Landing-site DNS retro-hunt | T1608.004, T1189 |
| `oe_ki_dns_tls.rules` 2026122578-2026122583 | TLS SNI for C2, delivery, shell domains | T1583.001, T1573.002 |

## False-positive notes and deployment caveats

1. **TLS makes most C2 endpoints invisible to HTTP rules.** `pe_worker` uses HTTPS on 443. Suricata HTTP rules fire only with TLS interception/decryption (or if an operator downgrades `HQ_API_BASE` to `http://`; both code paths exist). Without interception, use DNS + TLS SNI rules and proxy CONNECT rules. This is the primary detection gap for the current chain.
2. **Delivery is plaintext HTTP.** `tf.dzhkfz.cn` and `ttfs.wtyubz.top` serve weifile/frame/stage files over HTTP/TLS on 443; web server/proxy logs with URI visibility should see `/channel/.../weifile/` and `/next-chain/` requests.
3. **`frame.html` and `rce_loader.js` are shared kit artifacts.** Byte-identical `frame.html` is used by the separate J.I.N2 deployment (`kfsdljlows.com`), and the loader hash/rule matches J.I.N2 samples in `2/samples/`. A hit on `frame.html`/`rce_loader.js` proves the leaked kit, not the O.E.KI actor. The same applies to generic `/next-chain/` and `/channel/<X.Y.ZZ>/weifile/` patterns on adjacent deployments.
4. **Landing sites need ownership care.** `gepvh.com` is a purpose-built adult/Telegram lure; the seven other domains are adult-video/gambling properties with server-rendered hidden iframes whose ownership is unresolved (repo says `99re.me`/`zgg77.com` are not attacker-owned; active recon suggests purpose-built/operator-aligned or template compromise). DNS queries to these domains are not malicious by themselves; only the injected iframe/chain is. Use low-severity hunting rules for the seven adult sites; do not block whole adult sites without policy/verification. `gepvh.com` and the anchor URL are blocklist candidates.
5. **Shell domains and backend IPs.** `hsykfz.cn`, `shebvb.cn`, `wewrt.top`, `ajhsftee.top`, `zxcmnbd.top` are shared/CN shell-company domains; `18.162.152.59` (`sgx.hsykfz.cn`) is demonstrably shared hosting; `sddfgth.top` lapsed on 2026-12-24 and `hsylc888.com` is suspended (`clientHold`). Treat DNS/SNI shell rules as medium severity/hunting and review before blocking. `C2 IP 3.0.239.81` is AWS-hosted; prefer domain/host indicators.
6. **DoH/DoT and ECH.** DNS rules do not see DNS-over-HTTPS/DNS-over-TLS; DoH-only clients may bypass DNS logging. TLS SNI may be absent with ECH; certificate fingerprints (see above) are a fallback where your TLS telemetry records them.
7. **Pcre/Suricata compatibility.** Rules were syntax-checked structurally and their pcre patterns compiled locally; **no Suricata binary was installed in this environment**, so rules were not run through `suricata -T`. Test with `suricata -T -S <rule>` before deployment. `http.content_type`, `http.uri`, `http.user_agent`, `http.host`, `tls.sni`, `dns.query` require Suricata 5+/6+; the commented `tls.cert_fingerprint` rule depends on build support.
8. **Sigma field mapping.** Rules use common proxy/web/DNS/file fields (`cs-host`, `cs-uri-stem`, `cs-uri-query`, `cs-cookie`, `cs-user-agent`, `query`, `Hashes`, `TargetFilename`). Map them to your SIEM/schema. `Hashes|contains` follows Sysmon `Hashes` syntax; other products may use `hash.sha256`. The on-device artifact rule assumes iOS file-creation telemetry (MDM/EDR/forensic collection); most enterprises do not collect `/var/tmp` or `/tmp` on iOS.
9. **Hash rules and repositories.** Exact SHA-256 rules will match samples stored in incident-response/malware-analysis repositories, including this report's evidence directory (`3/evidence/payloads/`). Exclude analysis directories or scope hash alerts to endpoint file paths.
10. **Operational changes since 2026-12-24.** All O.E.KI chain files retrieved on 2026-12-25 are byte-identical to `2/samples/` / `0/` baselines; new files not previously saved are `sbx0_main_18.4.js`, `sbx1_main.js`, 13 hashed iOS<18 modules, and `7a7d...min.js`. Certificate and domain state unchanged; C2 root still returns 302 to Baidu; `asfdgf.kjd-ptd.com/` returns 302 to `/adm` with `PHPSESSID` (not followed; do not access admin panels). No UA/Referer cloaking was observed for direct chain-file requests; delivery host `/` serves a benign Chinese hosting default page.
11. **Attribution.** Rules identify O.E.KI-chain infrastructure/kit observables. They do not establish actor identity; public reporting describes a resold/leaked ecosystem with multiple operators and shared code.

## Validation

`python3 3/detection/validate_rules.py` (run 2026-12-25, `yara-python 4.5.4`, PyYAML) checks:

- YARA: both files compile (`oe_ki_chain_hashes.yar` 29 rules; `oe_ki_payload_strings.yar` 12 rules); hash + string rules match the expected current samples; string rules do not match `README.md`; landing rule matches `0/49646-video.html`.
- Sigma: 23 rules across 6 files parse as YAML; required fields present; condition selection names resolve.
- Suricata: 50 rules across 4 files (SIDs unique, balanced parentheses/quotes, required fields, pcre patterns compile in Python). No Suricata binary was available for `suricata -T`; recommend running it before production.

## Evidence

- Raw payloads and headers: `3/evidence/payloads/{tf_dzhkfz_cn,ttfs_wtyubz_top}/` (incl. `ios_lt18/`), `c2_roots/`, `cloaking-2026-12-25/`.
- Hashes: `3/evidence/payloads/SHA256SUMS-2026-12-25.txt`; request/response manifest: `3/evidence/payloads/payload-manifest-2026-12-25.csv`; raw request log: `3/evidence/payloads/requests-2026-12-25.jsonl`.
- Analysis: `3/evidence/derived/payload-analysis.md`; TLS summary: `3/evidence/payloads/_analysis/tls/summary-2026-12-25.txt`; decoded working copies: `3/evidence/payloads/_analysis/decoded/` (malicious text, not executed).


## Supplementary admin/backend rules (added 2026-12-25 by lead synthesis)

These nine Suricata + five Sigma rules cover the operator console and shell/beian/backend layer discovered by active recon: `asfdgf.kjd-ptd.com/adm` TOTP console, `adm.css` Coruna/DarkSword themes, TSDD IM-console `tsdd-config.js`, GVA `back-main` API, `back-sh-a/v1/`, MinIO console, `beian.ajhsftee.top`/`95.40.1.80` and backend DNS/SNI. They are TLP:GREEN, defensive-only, and should be tuned to exact host/domain lists in production; the beian-root Sigma rule is a hunting signal (many unrelated sites use `beian.*`), not standalone block evidence.
