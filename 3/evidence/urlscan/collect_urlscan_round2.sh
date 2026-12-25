#!/usr/bin/env bash
# URLScan round 2: new candidate hosts and pivots, 2026-12-25.
set -u
OUT=3/evidence/urlscan
LOG=$OUT/collection-log.txt
MAN=$OUT/queries-2026-12-25.tsv
queries=(
  "page-url-O.E.KI|page.url:O.E.KI"
  "weifile-O.E.KI|filename:weifile.html AND page.url:O.E.KI"
  "page-url-49646-video|page.url:49646/video"
  "domain-cbo38.org|domain:cbo38.org"
  "domain-abcmakemoney8.com|domain:abcmakemoney8.com"
  "domain-trx1.lol|domain:trx1.lol"
  "domain-admin.ayxpg.com|domain:admin.ayxpg.com"
  "domain-trxusdtvip.vip|domain:trxusdtvip.vip"
  "domain-i9top.com|domain:i9top.com"
  "domain-fdgdfgdgh.info|domain:fdgdfgdgh.info"
  "domain-hvnxxldmzj70xcu.icu|domain:hvnxxldmzj70xcu.icu"
  "domain-yjulcvyk6z60wsh.icu|domain:yjulcvyk6z60wsh.icu"
  "domain-jcimdkrj7hp1qv4.icu|domain:jcimdkrj7hp1qv4.icu"
  "domain-2zem3e5c3n8gr8h.icu|domain:2zem3e5c3n8gr8h.icu"
  "domain-555590kn90b4f44.icu|domain:555590kn90b4f44.icu"
  "domain-seddatat.shop|domain:seddatat.shop"
  "domain-managerdata.shop|domain:managerdata.shop"
  "domain-1fz5rysiddcwml8.icu|domain:1fz5rysiddcwml8.icu"
  "domain-admin.auuabuub.top|domain:admin.auuabuub.top"
  "domain-sub-marin.com|domain:sub-marin.com"
  "domain-tr.dinsenmetal.com|domain:tr.dinsenmetal.com"
  "domain-egiftcenter.com|domain:egiftcenter.com"
  "domain-prime.dingpinplay.com|domain:prime.dingpinplay.com"
  "domain-xingxingyouxi.com|domain:xingxingyouxi.com"
  "ip-204.115.202.44|ip:204.115.202.44"
  "ip-207.2.122.86|ip:207.2.122.86"
  "ip-38.14.248.181|ip:38.14.248.181"
  "ip-43.109.2.24|ip:43.109.2.24"
  "ip-103.112.97.9|ip:103.112.97.9"
)
for item in "${queries[@]}"; do
  slug="${item%%|*}"; q="${item#*|}"
  if [ -s "$OUT/$slug.json" ] && python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert 'results' in d" "$OUT/$slug.json" 2>/dev/null; then continue; fi
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  code=$(curl -sS -G --max-time 45 -D "$OUT/$slug.hdr.txt" -o "$OUT/$slug.json" -w "%{http_code}" "https://urlscan.io/api/v1/search/" --data-urlencode "q=$q" --data "size=100")
  rc=$?
  total=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(d.get(\"total\"), d.get(\"has_more\"), len(d.get(\"results\",[])))" "$OUT/$slug.json" 2>/dev/null || echo "parse_err")
  echo "$ts $slug http=$code rc=$rc total,has_more,n=$total q=$q" | tee -a "$LOG"
  printf "%s\t%s\t%s\t%s\n" "$slug" "$q" "$code" "$ts" >> "$MAN"
  if [ "$code" = "429" ]; then echo "$ts RATE_LIMITED sleep 20" | tee -a "$LOG"; sleep 20; fi
  sleep 1.$((RANDOM % 10))
done
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) DONE-ROUND2" >> "$LOG"