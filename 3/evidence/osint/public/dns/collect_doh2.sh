#!/usr/bin/env bash
set -u
OUT=3/evidence/osint/public/dns
LOG=$OUT/collection-log.txt
DOMS="im.ayxpg.com meeting.ayxpg.com bnhwr.xingxingyouxi.com ftr.xingxingyouxi.com msk.xingxingyouxi.com qdz.xingxingyouxi.com vjp.xingxingyouxi.com dvm.songsongwang.com qbh.songsongwang.com rkt.songsongwang.com xngw.songsongwang.com zpf.songsongwang.com prime.xingxingyouxi.com prime.dingpinplay.com prime.saya-ko.com prime.fsmto.com prime.longkingroup.com hlwi17.com xso55088.org xso55089.org meetyou.lol trx3.lol tgym1688.top capssk888.com kusodhqadmin.xyz hjslqeqagent.xyz abcpskstatic.com mnskal.cc zydrlfynoptx9aw.icu 1whl5ukv-r46tz61y.cc 3llqm27abwpzmfd.icu bflcios.cc oskal2.cc lx4vb9ey1824rtl.icu 8bvme4wf56zvd7jdjb8xhw.net au3ygj3wbax6yb0nr-2wbcy.net rg1gg1piagmo.icu rg234vfd4iagmo.icu pdacas4zxgh8um5.icu fufod5swwp0stcs.icu a70oodftq5qxoet.icu pnhbw68qmt5616w.icu 4k57r3yvwvtr928.icu 65tao0ipkcm8k7f.icu cc73hh46mmtni92.icu cd9emg4g0bnskfx.icu hakk75ymdovuwo5.icu"
for d in $DOMS; do
  f="$OUT/$d.A.google.json"
  if [ -s "$f" ]; then continue; fi
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  code=$(curl -sS --max-time 15 -D "$f.hdr" -o "$f" -w "%{http_code}" "https://dns.google/resolve?name=$d&type=A")
  summ=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(d.get(\"Status\"), \"|\".join(str(a.get(\"data\")) for a in d.get(\"Answer\",[]))[:120])" "$f" 2>/dev/null || echo parse_err)
  echo "$ts $d A google http=$code $summ" >> "$LOG"
  sleep 1.$((RANDOM % 4))
done
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) DONE-DNS2" >> "$LOG"