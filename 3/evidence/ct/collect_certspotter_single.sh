#!/usr/bin/env bash
# Cert Spotter single-hostname queries (include_subdomains=false), 100/hr bucket. 2026-12-25.
set -u
OUT=3/evidence/ct/certspotter-single
LOG=$OUT/collection-log.txt
mkdir -p "$OUT"
HOSTS="37ole7no82xtgse.icu ryh0o60i5lem3xs.icu kjd-ptd.com asfdgf.kjd-ptd.com dzhkfz.cn tf.dzhkfz.cn wtyubz.top ttfs.wtyubz.top hsykfz.cn admin-main.hsykfz.cn admin-sh-a.hsykfz.cn sgx.hsykfz.cn shebvb.cn admin-main.shebvb.cn admin-sh-a.shebvb.cn zxcmnbd.top wewrt.top sqcdn.wewrt.top ajhsftee.top sddfgth.top xzt.sddfgth.top hsylc888.com c2.hsylc888.com gepvh.com 99vv89.com 99vv82.com www.99vv82.com qyul30.com 99jj16.com qyl0016.com 99re.me zgg77.com dkj84dkfgljf74.vip baoz3.top jx9adrpc5z8094di7.net www.jx9adrpc5z8094di7.net kfsdljlows.com scriptcachehub.com qd.scriptcachehub.com aj.scriptcachehub.com adm.scriptcachehub.com cloudfff.com qd.cloudfff.com aj.cloudfff.com typescripthub.com qd.typescripthub.com adm.typescripthub.com woyao1688.top auuabuub.top admin.auuabuub.top f3dlvbk5edo5s57.icu 0nfbrjhtnxogiho.icu supleaderkim.click asdf3.xyz trxusdtvip.com trxusdtvip.vip seddatao.shop seddatat.shop managerdata.shop 1fz5rysiddcwml8.icu solidgatedomain.com zqykfz.cn gklate.cn ayxpg.com admin.ayxpg.com ymxim-shd.com cbo38.org abcmakemoney8.com admin.abcmakemoney8.com trx1.lol i9top.com vmt.i9top.com hgp.i9top.com qfz.i9top.com brk.i9top.com ndswj.i9top.com 9ncqaz4ofzqaup7.icu"
for h in $HOSTS; do
  f="$OUT/$h.json"
  if [ -s "$f" ] && python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$f" 2>/dev/null; then continue; fi
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  code=$(curl -sS --max-time 30 -D "$OUT/$h.hdr.txt" -o "$f" -w "%{http_code}" "https://api.certspotter.com/v1/issuances?domain=$h&include_subdomains=false&expand=dns_names&expand=issuer")
  rem=$(grep -i "^x-ratelimit-remaining:" "$OUT/$h.hdr.txt" 2>/dev/null | tr -d "\r" | awk "{print \$2}")
  sz=$(stat -c%s "$f" 2>/dev/null || echo 0)
  echo "$ts $h http=$code size=$sz x-ratelimit-remaining=$rem" >> "$LOG"
  if [ "$code" = "429" ]; then echo "$ts RATE_LIMITED stopping" >> "$LOG"; break; fi
  sleep 1.$((RANDOM % 10))
done
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) DONE-CS-SINGLE" >> "$LOG"