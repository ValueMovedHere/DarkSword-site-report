#!/usr/bin/env bash
set -u
OUT=3/evidence/urlscan
LOG=$OUT/collection-log.txt
MAN=$OUT/queries-2026-12-25.tsv
queries=(
  "ip-207.2.122.86|ip:207.2.122.86"
  "domain-egiftcenter.com|domain:egiftcenter.com"
  "domain-prime.dingpinplay.com|domain:prime.dingpinplay.com"
  "domain-xingxingyouxi.com|domain:xingxingyouxi.com"
  "domain-songsongwang.com|domain:songsongwang.com"
  "domain-hlwi17.com|domain:hlwi17.com"
  "domain-meetyou.lol|domain:meetyou.lol"
  "domain-trx3.lol|domain:trx3.lol"
  "domain-xso55088.org|domain:xso55088.org"
  "domain-capssk888.com|domain:capssk888.com"
  "page-url-prlmezza|page.url:prlmezza"
  "ip-204.115.202.44|ip:204.115.202.44"
  "ip-38.14.248.181|ip:38.14.248.181"
  "ip-43.109.2.24|ip:43.109.2.24"
  "ip-103.112.97.9|ip:103.112.97.9"
)
for item in "${queries[@]}"; do
  slug="${item%%|*}"; q="${item#*|}"
  if [ -s "$OUT/$slug.json" ] && python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert 'results' in d and d.get('total') is not None" "$OUT/$slug.json" 2>/dev/null; then continue; fi
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  code=$(curl -sS -G --max-time 45 -D "$OUT/$slug.hdr.txt" -o "$OUT/$slug.json" -w "%{http_code}" "https://urlscan.io/api/v1/search/" --data-urlencode "q=$q" --data "size=100")
  total=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(d.get(\"total\"), d.get(\"has_more\"), len(d.get(\"results\",[])))" "$OUT/$slug.json" 2>/dev/null || echo "parse_err")
  echo "$ts $slug http=$code total,has_more,n=$total q=$q" | tee -a "$LOG"
  printf "%s\t%s\t%s\t%s\n" "$slug" "$q" "$code" "$ts" >> "$MAN"
  if [ "$code" = "429" ]; then echo "$ts RATE_LIMITED sleep 25" | tee -a "$LOG"; sleep 25; fi
  sleep 2.$((RANDOM % 5))
done
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) DONE-ROUND3" >> "$LOG"