#!/usr/bin/env bash
# Cert Spotter full-domain collection (include_subdomains=true), 2026-12-25
set -u
OUT=3/evidence/ct/certspotter
LOG=3/evidence/ct/certspotter/collection-log.txt
mkdir -p "$OUT"
DOMAINS="37ole7no82xtgse.icu ryh0o60i5lem3xs.icu kjd-ptd.com dzhkfz.cn wtyubz.top hsykfz.cn shebvb.cn zxcmnbd.top wewrt.top"
for d in $DOMAINS; do
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  code=$(curl -sS --max-time 40 -D "$OUT/$d.hdr.txt" -o "$OUT/$d.json" -w '%{http_code}' "https://api.certspotter.com/v1/issuances?domain=$d&include_subdomains=true&expand=dns_names&expand=issuer&expand=cert_der")
  rc=$?
  rem=$(grep -i '^x-ratelimit-remaining:' "$OUT/$d.hdr.txt" 2>/dev/null | tr -d '\r' | awk '{print $2}')
  sz=$(stat -c%s "$OUT/$d.json" 2>/dev/null || echo 0)
  echo "$ts $d http=$code curl_rc=$rc size=$sz x-ratelimit-remaining=$rem" | tee -a "$LOG"
  if [ "$code" = "429" ]; then echo "$ts RATE_LIMITED stopping" | tee -a "$LOG"; break; fi
  sleep 2.$((RANDOM % 9))
done
