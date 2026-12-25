#!/usr/bin/env bash
# Current DNS snapshot via Google and Cloudflare DoH, 2026-12-25. Read-only.
set -u
OUT=3/evidence/osint/public/dns
LOG=$OUT/collection-log.txt
mkdir -p "$OUT"
DOMS="37ole7no82xtgse.icu ryh0o60i5lem3xs.icu kjd-ptd.com asfdgf.kjd-ptd.com dzhkfz.cn tf.dzhkfz.cn back-main.dzhkfz.cn beian.dzhkfz.cn wtyubz.top ttfs.wtyubz.top beian.wtyubz.top hsykfz.cn admin-main.hsykfz.cn admin-sh-a.hsykfz.cn file-sh-a.hsykfz.cn sgx.hsykfz.cn shebvb.cn admin-main.shebvb.cn admin-sh-a.shebvb.cn file-sh-a.shebvb.cn zxcmnbd.top wewrt.top sqcdn.wewrt.top ajhsftee.top sddfgth.top xzt.sddfgth.top hsylc888.com c2.hsylc888.com www.hsylc888.com gepvh.com 99vv89.com www.99vv82.com qyul30.com 99jj16.com qyl0016.com 99re.me zgg77.com dkj84dkfgljf74.vip baoz3.top jx9adrpc5z8094di7.net www.jx9adrpc5z8094di7.net kfsdljlows.com 9ncqaz4ofzqaup7.icu scriptcachehub.com qd.scriptcachehub.com aj.scriptcachehub.com adm.scriptcachehub.com cloudfff.com qd.cloudfff.com aj.cloudfff.com typescripthub.com qd.typescripthub.com adm.typescripthub.com woyao1688.top auuabuub.top admin.auuabuub.top f3dlvbk5edo5s57.icu 0nfbrjhtnxogiho.icu supleaderkim.click asdf3.xyz trxusdtvip.com trxusdtvip.vip seddatao.shop seddatat.shop managerdata.shop 1fz5rysiddcwml8.icu solidgatedomain.com aeg-apim-prd-001.azure-api.net aeg-apim-prd-001-westeurope-01.regional.azure-api.net zqykfz.cn gklate.cn ayxpg.com admin.ayxpg.com ymxim-shd.com cbo38.org abcmakemoney8.com trx1.lol i9top.com vmt.i9top.com qfz.i9top.com hgp.i9top.com brk.i9top.com ndswj.i9top.com prime.dingpinplay.com prime.xingxingyouxi.com prime.saya-ko.com prime.fsmto.com prime.longkingroup.com fdgdfgdgh.info hvnxxldmzj70xcu.icu yjulcvyk6z60wsh.icu jcimdkrj7hp1qv4.icu 2zem3e5c3n8gr8h.icu 555590kn90b4f44.icu 47wy5ngzul2dfjl.icu 2whcg8c7y2hnvty.icu 7fs6ykkmeetvzco.icu 20hk6kyjca7dg69.icu 6f17mdd8vzki5o8.icu 30krubju1dfpds9.icu"
CF="37ole7no82xtgse.icu ryh0o60i5lem3xs.icu kjd-ptd.com asfdgf.kjd-ptd.com dzhkfz.cn tf.dzhkfz.cn wtyubz.top ttfs.wtyubz.top hsykfz.cn shebvb.cn zxcmnbd.top wewrt.top ajhsftee.top sddfgth.top hsylc888.com gepvh.com 99vv89.com www.99vv82.com qyul30.com 99jj16.com qyl0016.com 99re.me zgg77.com dkj84dkfgljf74.vip baoz3.top jx9adrpc5z8094di7.net kfsdljlows.com scriptcachehub.com cloudfff.com typescripthub.com woyao1688.top auuabuub.top f3dlvbk5edo5s57.icu 0nfbrjhtnxogiho.icu supleaderkim.click asdf3.xyz trxusdtvip.com seddatao.shop solidgatedomain.com aeg-apim-prd-001.azure-api.net zqykfz.cn ayxpg.com admin.ayxpg.com cbo38.org abcmakemoney8.com trx1.lol soliddummy"
NS="37ole7no82xtgse.icu ryh0o60i5lem3xs.icu kjd-ptd.com dzhkfz.cn wtyubz.top hsykfz.cn shebvb.cn zxcmnbd.top wewrt.top ajhsftee.top sddfgth.top hsylc888.com kfsdljlows.com jx9adrpc5z8094di7.net scriptcachehub.com cloudfff.com typescripthub.com woyao1688.top auuabuub.top supleaderkim.click asdf3.xyz trxusdtvip.com seddatao.shop solidgatedomain.com ayxpg.com cbo38.org abcmakemoney8.com i9top.com trx1.lol 9ncqaz4ofzqaup7.icu f3dlvbk5edo5s57.icu 0nfbrjhtnxogiho.icu"
q() {
  local dom="$1"
  local type="$2"
  local prov="$3"
  local f="$OUT/$dom.$type.$prov.json"
  if [ -s "$f" ]; then return; fi
  local url
  if [ "$prov" = "google" ]; then url="https://dns.google/resolve?name=$dom&type=$type"; else url="https://cloudflare-dns.com/dns-query?name=$dom&type=$type"; fi
  local ts
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  local code
  if [ "$prov" = "google" ]; then
    code=$(curl -sS --max-time 15 -D "$f.hdr" -o "$f" -w "%{http_code}" "$url")
  else
    code=$(curl -sS --max-time 15 -H "accept: application/dns-json" -D "$f.hdr" -o "$f" -w "%{http_code}" "$url")
  fi
  local summ
  summ=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); ans=d.get(\"Answer\",[]); print(d.get(\"Status\"), \"|\".join(str(a.get(\"data\")) for a in ans)[:160])" "$f" 2>/dev/null || echo parse_err)
  echo "$ts $dom $type $prov http=$code $summ" >> "$LOG"
  sleep 1.$((RANDOM % 5))
}
for d in $DOMS; do q "$d" A google; done
for d in $CF; do [ "$d" = soliddummy ] && continue; q "$d" A cloudflare; done
for d in $NS; do q "$d" NS google; done
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) DONE-DNS" >> "$LOG"