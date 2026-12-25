#!/usr/bin/env bash
# crt.sh historical CT collector (IPv4 forced; crt.sh IPv6 / default route returns 502). 2026-12-25.
set -u
OUT=3/evidence/ct/crtsh
LOG=$OUT/collection-log.txt
mkdir -p "$OUT"
DOMAINS="ryh0o60i5lem3xs.icu kjd-ptd.com wtyubz.top hsykfz.cn shebvb.cn zxcmnbd.top wewrt.top ajhsftee.top sddfgth.top gepvh.com 99vv82.com qyul30.com 99jj16.com qyl0016.com 99re.me zgg77.com hsylc888.com 99vv89.com dkj84dkfgljf74.vip baoz3.top jx9adrpc5z8094di7.net kfsdljlows.com scriptcachehub.com solidgatedomain.com cloudfff.com typescripthub.com woyao1688.top auuabuub.top f3dlvbk5edo5s57.icu 0nfbrjhtnxogiho.icu supleaderkim.click asdf3.xyz trxusdtvip.com seddatao.shop 9ncqaz4ofzqaup7.icu zqykfz.cn gklate.cn ayxpg.com ymxim-shd.com aeg-apim-prd-001.azure-api.net"
for d in $DOMAINS; do
  f="$OUT/$d.json"
  if [ -s "$f" ] && python3 -c "import json,sys; json.load(open(sys.argv[1])); sys.exit(0)" "$f" 2>/dev/null; then
    echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $d SKIP valid existing" >> "$LOG"; continue
  fi
  for attempt in 1 2 3; do
    ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    code=$(curl -4 -sS --max-time 75 -D "$OUT/$d.hdr.txt" -o "$f" -w '%{http_code}' "https://crt.sh/?q=$d&output=json")
    rc=$?
    sz=$(stat -c%s "$f" 2>/dev/null || echo 0)
    valid=$(python3 -c "import json,sys; json.load(open(sys.argv[1])); print('json_ok')" "$f" 2>/dev/null || echo not_json)
    echo "$ts $d attempt=$attempt http=$code curl_rc=$rc size=$sz $valid" >> "$LOG"
    if [ "$code" = "200" ] && [ "$valid" = "json_ok" ]; then break; fi
    if [ "$code" = "429" ]; then echo "$ts $d RATE_LIMITED sleep 60" >> "$LOG"; sleep 60; else sleep 6; fi
  done
  sleep 2.$((RANDOM % 9))
done
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) DONE" >> "$LOG"
