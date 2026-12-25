# Evidence Index — 2026-12-25 active recon and repository intelligence

**TLP:** AMBER (raw console/backend/payload evidence AMBER+STRICT). **Note:** screenshots under `screenshots/` (ADULT/NSFW) are adult-video/gambling lure pages; handle accordingly. All raw files retain actual (non-defanged) values. No target was modified; no payload/JS executed on target; no login/POST performed. See REPORT.md §3 for OPSEC disclosures.

## Directory summary

| Directory | Files | Contents |
| --- | ---: | --- |
| `ct/` | 365 | Cert Spotter/crt.sh JSON, decoded PEMs, derived CT CSVs/JSON |
| `derived/` | 15 | Consolidated sub-agent reports and machine-readable summaries (http-lure.md, http-c2-backend.md, payload-analysis.md, dns-whois.md, ct-osint.md, unattributed-candidates-2026-12-25.md, lead-notes.md, metrics, cert catalog, http-lure-index, etc.) |
| `dns/` | 61 | Raw DNS (1.1.1.1 dig + Google/Cloudflare DoH), targets, email-auth JSON, passive CT tests |
| `http/` | 1015 | Raw HTTP request/response headers+bodies for lure/delivery/c2/backend/legacy; parsed metadata; scripts |
| `opsec/` | 42 | Lead OPSEC captures: C2 GET/OPTIONS probes, admin login/CSS, beian pages, 95.40.1.80, ports-services, email, sddfgth, coruna |
| `osint/` | 1471 | Public OSINT: Shodan/InternetDB, DNS, reverse-IP, RDAP/WHOIS, web pages/search, candidates |
| `payloads/` | 196 | Retrieved chain files, headers, manifests, SHA256SUMS, decoded working copies, TLS; scripts |
| `ports/` | 4 | nmap outputs for C2/backend/landing/legacy IPs |
| `screenshots/` | 81 | Headless Chromium screenshots (NSFW lure pages; C2/admin/backend/beian pages) + manifests |
| `tls/` | 272 | Leaf/chain PEMs, X.509 text, s_client transcripts, ServerHello traces, JA3S/JARM summaries |
| `urlscan/` | 232 | URLScan search metadata JSON + derived CSV/JSON |
| `whois/` | 138 | WHOIS/RDAP raw + parsed observations (58 domains) |

## Key evidence files (high value)

- `evidence/derived/http-lure.md` — 68,598 B, SHA-256 `4891c7678959c068ba4717dab06e2af96804815e9b203d0aca6451922eac3efc`
- `evidence/derived/http-lure-index.json` — 506,502 B, SHA-256 `18b72f41245b747c6e4700a6a84ef623639c7a46d284f3decdd2f27fef9d5a07`
- `evidence/derived/http-lure-observations.csv` — 55,026 B, SHA-256 `61f64806bda158e5a5ec89816ca9ca1ba8d11d9e8778b6fe0b6d0d282a915160`
- `evidence/derived/http-c2-backend.md` — 53,212 B, SHA-256 `0dd70de19585a82cfa6884d7e29ba35845d98e767692596975aefc8ceb4cddf4`
- `evidence/derived/payload-analysis.md` — 46,595 B, SHA-256 `35dc6b58de92aaaa4ae314632dee2e4726e3fd277dfdf138a2fa734891f79534`
- `evidence/derived/dns-whois.md` — 65,762 B, SHA-256 `0ea606cc2e1a527786815286368cce811e434baeaa51e80175abf1043ead9099`
- `evidence/derived/ct-osint.md` — 46,021 B, SHA-256 `182d395e24599912891f7d0bce77154c23164ffb855f28db61ce25ad87a7df87`
- `evidence/derived/unattributed-candidates-2026-12-25.md` — 34,047 B, SHA-256 `f28a3d00c7c6f668bf43792d1ffd3f85a28408519f1f30a4f1d5b3eb5527566f`
- `evidence/derived/lead-notes.md` — 11,221 B, SHA-256 `cb78b6fed8e7cd2e87d2061ed2fe8a87c22181d0e2201842073707fd0ad730eb`
- `evidence/derived/metrics-2026-12-25.json` — 19,036 B, SHA-256 `e694bff5c5662af4f96bfb305af6ceff7047d1d8bb29ea02c151e3e7c7da6e42`
- `evidence/derived/node-lifetime-metrics-2026-12-25.csv` — 5,161 B, SHA-256 `112bd36b3d8eec20062a3f27914f6e88af3376f01d8c21cf005a4fd66d2f7db0`
- `evidence/derived/cert-catalog-2026-12-25.json` — 43,538 B, SHA-256 `c75a47de312b4a216bd2a07b37ee36beb31936199e6259ebdb41af3db7071884`
- `evidence/derived/dns-observations-2026-12-25.json` — 918,925 B, SHA-256 `8aaef7cb919194030eee6cce11786635516d8fd6addf39ca4ab3bdd72eed8bd7`
- `evidence/opsec/c2/asfdgf-adm-login.html` — 799 B, SHA-256 `c6c8527aca7160752856b846b5b8ef818715f3e53f7a37a418798f5ccd4e695f`
- `evidence/opsec/c2/asfdgf-adm.css` — 21,697 B, SHA-256 `ca257995065d374cb59d0624502fae0eba6523a81d32a0f5311ec588244746d0`
- `evidence/opsec/c2/c2-get-probes-2026-12-25.json` — 26,796 B, SHA-256 `108042b63604b9356fc02d4c325b890971aff72328cc0f40b3d85aaccfaed74d`
- `evidence/opsec/beian/summary.md` — 3,165 B, SHA-256 `5586021c7eb0408ec9eb034739485a65ced04eff9789fda4ba964ae84f538604`
- `evidence/opsec/ajhsftee/beian-ajhsftee.body` — 8,584 B, SHA-256 `07d7117ed1eed404189e28a6bfa5b107045f1885c336b48dc03dc56821a765b3`
- `evidence/opsec/sddfgth/` (2 files)
- `evidence/opsec/ports-services/` (8 files)
- `evidence/payloads/SHA256SUMS-2026-12-25.txt` — 17,671 B, SHA-256 `6b1b56a0f17eda4f77fb399d14868c7a23c59141c6a4b084272a7ce89a005273`
- `evidence/payloads/payload-manifest-2026-12-25.csv` — 42,449 B, SHA-256 `46195d05470bc2f5d498a6e40b82acf0b7ff76ac756388cf56baabb032f827c1`
- `evidence/payloads/tf_dzhkfz_cn/` (65 files)
- `evidence/payloads/ttfs_wtyubz_top/` (65 files)
- `evidence/payloads/_analysis/tls/` (11 files)
- `evidence/screenshots/lure/gepvh_49646_video.png` — 105,289 B, SHA-256 `3ad1ee90ea9cbe5e3181334ad239099a706c42385b2b2c1adeb7cd29feda6f31`
- `evidence/screenshots/c2-backend/c2-asfdgf-login.png` — 21,091 B, SHA-256 `12f49f7f8bf857ce2187b012722d3ff64f38d622ec5c5f6c63b69a2f29dd5f83`
- `evidence/screenshots/c2-backend/backend-admin-main-hsykfz-unrestricted.png` — 289,691 B, SHA-256 `617fd0dbbe18d70171fceda722785cdd724de2d615a5e0859d0ef276499f0d80`
- `evidence/screenshots/c2-backend/backend-admin-sh-a-hsykfz.png` — 342,466 B, SHA-256 `8722d557bef124564241966e3a6c5d156935894eef9e4ed2aeb46e2009fd61fd`
- `evidence/screenshots/c2-backend/backend-file-sh-a-hsykfz-console.png` — 317,305 B, SHA-256 `5a0317680ae885245c36d3ad1e7af6dd4fd5404d4037f6e9d74664627a60bf24`
- `evidence/screenshots/c2-backend/legacy-beian-ajhsftee.png` — 450,635 B, SHA-256 `a59ca71d5214b4f8dcd7934401529201aacaefa81ea804c3ac50d504ed0ff2eb`
- `evidence/ports/nmap-c2-backend-2026-12-25.txt` — 8,029 B, SHA-256 `a4877f8d3c35fc1e974403934b1101e1eefab5e9caa247d808c28b8def3a57ca`
- `evidence/ports/nmap-remaining-2026-12-25.txt` — 4,625 B, SHA-256 `cd2496ca75ece08a257ee9c8475fdfef26d7884c69296718ecc197e111a2e271`
- `evidence/tls/tls-all-2026-12-25.json` — 51,644 B, SHA-256 `55dc1a252a2e31a36601292102e5d2f7444da0f02f9e74feea32583df1a606eb`
- `evidence/tls/c2-jarm-2026-12-25.json` — 30,710 B, SHA-256 `8099d0aaa93e390bd5e4235aa471f2d491310ec425c311e491baee36825c3855`
- `evidence/tls/c2-ja3s-2026-12-25.json` — 149,419 B, SHA-256 `429cf3240c9873b032347649f76d8f1bb2d0c3a5c2eacc807670f32c8f015f35`
- `evidence/tls/lure-delivery/tls-ja3s-summary.json` — 90,562 B, SHA-256 `d43c35bdad124fb188f2854ba54b117ffc8ebdeaea639374eb8d8979e1c62cf7`
- `evidence/dns/email-auth-2026-12-25.json` — 63,365 B, SHA-256 `d7b4be3bc817f5883f3629db31a538b25102cac42fff632471c44bf171246840`
- `evidence/whois/whois-rdap-observations-2026-12-25.json` — 155,144 B, SHA-256 `5595a467ca4215b793fc16b8078e2cc8aabcbb7420196fbf71543f7257bcbdd6`
- `evidence/osint/ip-asn/ip-asn-observations-2026-12-25.json` — 225,352 B, SHA-256 `d40eda24133450777b978408c44076701e0361c12c44cb3ab8d5595ecbcb1b0e`

## Raw evidence integrity

- Payload hashes: `evidence/payloads/SHA256SUMS-2026-12-25.txt` (151 raw evidence hashes; `sha256sum -c` verified by payload task).
- Per-request metadata/timestamps: `http-lure-index.json`, `http/c2|c2-http-manifest-2026-12-25.json`, `http/backend|legacy/*manifest*`, `payloads/payload-manifest-2026-12-25.csv`, `dns-observations-2026-12-25.json`, `whois/whois-rdap-observations-2026-12-25.json`, `tls/tls-all-2026-12-25.json`.
- Note: observer egress `194.29.186.134` appears in some adult-page responses as `kt_ips`; it is **not** an IOC and is redacted from indicators.
- `k0` is intentionally excluded/not listed; it was never read or copied.
