#!/usr/bin/env bash
# URLScan public search API collector, unauthenticated, 2026-12-25. 1 query per ~1.5-2.5s.
set -u
OUT=3/evidence/urlscan
LOG=$OUT/collection-log.txt
MAN=$OUT/queries-2026-12-25.tsv
mkdir -p "$OUT"
: > "$MAN"
queries=(
  "domain-tf.dzhkfz.cn|domain:tf.dzhkfz.cn"
  "domain-ttfs.wtyubz.top|domain:ttfs.wtyubz.top"
  "domain-dzhkfz.cn|domain:dzhkfz.cn"
  "domain-wtyubz.top|domain:wtyubz.top"
  "domain-gepvh.com|domain:gepvh.com"
  "domain-37ole7no82xtgse.icu|domain:37ole7no82xtgse.icu"
  "domain-ryh0o60i5lem3xs.icu|domain:ryh0o60i5lem3xs.icu"
  "domain-kjd-ptd.com|domain:kjd-ptd.com"
  "domain-asfdgf.kjd-ptd.com|domain:asfdgf.kjd-ptd.com"
  "filename-weifile.html|filename:weifile.html"
  "filename-pe_worker.js|filename:pe_worker.js"
  "filename-rce_loader.js|filename:rce_loader.js"
  "page-url-49646|page.url:49646"
  "quote-O.E.KI|\"O.E.KI\""
  "analytics-51la-KnfWIDz6LN1BXfvS|\"KnfWIDz6LN1BXfvS\""
  "analytics-baidu-33efb4c14f5b9c52d0c897363a70189f|\"33efb4c14f5b9c52d0c897363a70189f\""
  "channel-O.E.KI|\"channel/O.E.KI\""
  "weifile-channel-refresh|filename:weifile.html AND page.url:channel"
  "weifile-title-refresh|filename:weifile.html AND page.title:weifile"
  "page-title-zh|page.title:\"绝美身材的女御果然就是不一样\""
  "domain-hsykfz.cn|domain:hsykfz.cn"
  "domain-shebvb.cn|domain:shebvb.cn"
  "domain-wewrt.top|domain:wewrt.top"
  "domain-zxcmnbd.top|domain:zxcmnbd.top"
  "domain-ajhsftee.top|domain:ajhsftee.top"
  "domain-sddfgth.top|domain:sddfgth.top"
  "domain-hsylc888.com|domain:hsylc888.com"
  "domain-99vv89.com|domain:99vv89.com"
  "domain-99vv82.com|domain:99vv82.com"
  "domain-qyul30.com|domain:qyul30.com"
  "domain-99jj16.com|domain:99jj16.com"
  "domain-qyl0016.com|domain:qyl0016.com"
  "domain-99re.me|domain:99re.me"
  "domain-zgg77.com|domain:zgg77.com"
  "domain-dkj84dkfgljf74.vip|domain:dkj84dkfgljf74.vip"
  "domain-baoz3.top|domain:baoz3.top"
  "domain-jx9adrpc5z8094di7.net|domain:jx9adrpc5z8094di7.net"
  "domain-kfsdljlows.com|domain:kfsdljlows.com"
  "domain-scriptcachehub.com|domain:scriptcachehub.com"
  "domain-cloudfff.com|domain:cloudfff.com"
  "domain-typescripthub.com|domain:typescripthub.com"
  "domain-woyao1688.top|domain:woyao1688.top"
  "domain-auuabuub.top|domain:auuabuub.top"
  "domain-f3dlvbk5edo5s57.icu|domain:f3dlvbk5edo5s57.icu"
  "domain-0nfbrjhtnxogiho.icu|domain:0nfbrjhtnxogiho.icu"
  "domain-supleaderkim.click|domain:supleaderkim.click"
  "domain-asdf3.xyz|domain:asdf3.xyz"
  "domain-trxusdtvip.com|domain:trxusdtvip.com"
  "domain-seddatao.shop|domain:seddatao.shop"
  "domain-solidgatedomain.com|domain:solidgatedomain.com"
  "domain-9ncqaz4ofzqaup7.icu|domain:9ncqaz4ofzqaup7.icu"
  "domain-aeg-apim-prd-001.azure-api.net|domain:aeg-apim-prd-001.azure-api.net"
  "domain-zqykfz.cn|domain:zqykfz.cn"
  "domain-gklate.cn|domain:gklate.cn"
  "domain-ayxpg.com|domain:ayxpg.com"
  "domain-ymxim-shd.com|domain:ymxim-shd.com"
  "ip-3.0.239.81|ip:3.0.239.81"
  "ip-54.254.139.54|ip:54.254.139.54"
  "ip-94.74.105.12|ip:94.74.105.12"
  "ip-94.74.125.84|ip:94.74.125.84"
  "ip-119.13.90.233|ip:119.13.90.233"
  "ip-119.13.125.119|ip:119.13.125.119"
  "ip-18.162.152.59|ip:18.162.152.59"
  "ip-64.32.9.195|ip:64.32.9.195"
  "ip-170.178.180.235|ip:170.178.180.235"
  "ip-156.225.81.133|ip:156.225.81.133"
  "ip-103.112.97.105|ip:103.112.97.105"
  "ip-186.241.66.37|ip:186.241.66.37"
  "ip-182.16.54.20|ip:182.16.54.20"
  "ip-104.238.141.119|ip:104.238.141.119"
  "ip-8.216.40.189|ip:8.216.40.189"
  "ip-156.254.20.148|ip:156.254.20.148"
  "ip-20.13.41.108|ip:20.13.41.108"
  "ip-38.76.181.136|ip:38.76.181.136"
)
for item in "${queries[@]}"; do
  slug="${item%%|*}"; q="${item#*|}"
  if [ -s "$OUT/$slug.json" ] && python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert 'results' in d" "$OUT/$slug.json" 2>/dev/null; then
    continue
  fi
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  code=$(curl -sS -G --max-time 45 -D "$OUT/$slug.hdr.txt" -o "$OUT/$slug.json" -w "%{http_code}" "https://urlscan.io/api/v1/search/" --data-urlencode "q=$q" --data "size=100")
  rc=$?
  total=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(d.get(\"total\"), d.get(\"has_more\"), len(d.get(\"results\",[])))" "$OUT/$slug.json" 2>/dev/null || echo "parse_err")
  echo "$ts $slug http=$code rc=$rc total,has_more,n=$total q=$q" | tee -a "$LOG"
  printf "%s\t%s\t%s\t%s\n" "$slug" "$q" "$code" "$ts" >> "$MAN"
  if [ "$code" = "429" ]; then echo "$ts RATE_LIMITED sleep 20" | tee -a "$LOG"; sleep 20; fi
  sleep 1.$((RANDOM % 10))
done
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) DONE" >> "$LOG"