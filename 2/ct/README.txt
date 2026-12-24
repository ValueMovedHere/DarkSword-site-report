Certificate Transparency evidence collected 2026-12-24 (UTC)

Source: Cert Spotter / SSLMate CT Search API, e.g.:
  https://api.certspotter.com/v1/issuances?domain=<domain>&include_subdomains=true&expand=dns_names&expand=issuer
Some requests were also expanded with expand=cert; the files under 2/ct/ are unmodified API responses.

crt.sh returned HTTP 502 on every attempt during this collection (homepage and JSON queries), so no crt.sh data was added.
The Cert Spotter JSON schema differs from the crt.sh JSON files already stored under 0/ (Cert Spotter uses id, tbs_sha256, cert_sha256, not_before, not_after, dns_names and issuer).
The domain search quota is limited (10 per window). Final requests for woyao1688.top and ayxpg.com were rate-limited (HTTP 429) and their cert histories are not in this folder.

Files (one or more CT records per domain):
  37ole7no82xtgse.icu.json, ryh0o60i5lem3xs.icu.json   C2 domains (shared certs)
  99vv89.com.json                                      recorded phishing site
  ajhsftee.top.json, dzhkfz.cn.json, hsykfz.cn.json,
  sddfgth.top.json, shebvb.cn.json, wewrt.top.json,
  wtyubz.top.json, zxcmnbd.top.json                    tracked shell-company domains
  gepvh.com.json, hsylc888.com.json                    other recorded sites
  kjd-ptd.com.json                                     newly discovered probable shell domain
  scriptcachehub.com.json, solidgatedomain.com.json    adjacent/unattributed deployments

new_certs-2026-12-24.csv is a derived (deduplicated by cert_sha256) view of these records for certificates issued on/after 2026-10-12, plus all records for 99vv89.com (no prior CT history was stored) and for newly discovered/adjacent domains.
