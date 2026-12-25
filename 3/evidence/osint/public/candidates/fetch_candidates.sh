#!/usr/bin/env bash
# Low-interaction candidate verification GETs (static HTML/JS only; no execution). 2026-12-25.
set -u
OUT=3/evidence/osint/public/candidates/http
LOG=$OUT/fetch-log.txt
mkdir -p "$OUT"
UA="Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
get() {
  local slug="$1" url="$2"
  local ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  local code
  code=$(curl -sSL --max-time 20 --max-filesize 500000 -A "$UA" -D "$OUT/$slug.hdr.txt" -o "$OUT/$slug.body" -w "%{http_code}" "$url")
  local sz=$(stat -c%s "$OUT/$slug.body" 2>/dev/null || echo 0)
  local sha=$(sha256sum "$OUT/$slug.body" 2>/dev/null | awk "{print \$1}")
  echo "$ts $slug http=$code size=$sz sha256=$sha url=$url" >> "$LOG"
  sleep 1.$((RANDOM % 6))
}
get sub-marin "https://sub-marin.com/"
get tr-dinsenmetal "https://tr.dinsenmetal.com/"
get agclead "https://agclead.com/"
get milkandsugardesign "https://milkandsugardesign.com/"
get captivationphotography "https://captivationphotography.com/"
get kliadmin "https://kliadmin.com/"
get jetgoalsafety "https://www.jetgoalsafety.com/"
get hkszlife "https://hkszlife.com/"
get globalxtep "https://globalxtep.com/"
get ghanagas "https://ghanagas.com.gh/"
get elemro-solar "https://www.elemro-solar.com/"
get baijiasecurity "https://baijiasecurity.com/"
get brbcgame "https://brbcgame.com/"
get egiftcenter "https://egiftcenter.com/"
get admin-ayxpg "https://admin.ayxpg.com/"
get admin-ayxpg-rce-loader "https://admin.ayxpg.com/rce_loader.js"
get ayxpg-root "https://ayxpg.com/"
get cbo38-root "https://cbo38.org/"
get cbo38-weifile "https://cbo38.org/channel/U.G.PX/weifile/weifile.html"
get abcmakemoney8 "https://www.abcmakemoney8.com/"
get abcmakemoney8-weifile "https://abcmakemoney8.com/channel/L.A.OJ/weifile/weifile.html"
get trx1-root "https://trx1.lol/"
get trx1-rce-loader "https://trx1.lol/assets/rce_loader.js"
get solidgatedomain-root "https://solidgatedomain.com/"
get solidgatedomain-loader "https://solidgatedomain.com/assets/rce_loader.js?site=MYSITE"
get qd-scriptcachehub-weifile "https://qd.scriptcachehub.com/channel/Z.M.LI/weifile/weifile.html"
get qd-cloudfff-weifile "https://qd.cloudfff.com/channel/R.Q.AQ/weifile/weifile.html"
get qd-typescripthub-weifile "https://qd.typescripthub.com/channel/G.W.IR/weifile/weifile.html"
get auuabuub-root "https://auuabuub.top/"
get woyao1688-root "https://woyao1688.top/"
get trxusdtvip-root "https://trxusdtvip.com/"
get seddatao-weifile "https://seddatao.shop/channel/V.L.X9/weifile/weifile.html"
get supleaderkim-weifile "https://supleaderkim.click/channel/PBMP2E/weifile.html"
get asdf3-weifile "https://asdf3.xyz/channel/8TZ41S/weifile.html"
get i9top-vmt "https://vmt.i9top.com/prlmezza/"
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) DONE-CANDIDATE-HTTP" >> "$LOG"