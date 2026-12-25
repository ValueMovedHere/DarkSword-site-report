#!/usr/bin/env bash
# RDAP lookups for dead/reactivated/candidate domains, 2026-12-25. Read-only public RDAP.
set -u
OUT=3/evidence/osint/public/whois-rdap
LOG=$OUT/collection-log.txt
mkdir -p "$OUT"
DOMS="ayxpg.com cbo38.org trx1.lol abcmakemoney8.com sddfgth.top hsylc888.com solidgatedomain.com i9top.com woyao1688.top scriptcachehub.com cloudfff.com typescripthub.com trxusdtvip.com supleaderkim.click asdf3.xyz f3dlvbk5edo5s57.icu 0nfbrjhtnxogiho.icu 9ncqaz4ofzqaup7.icu zqykfz.cn gklate.cn kjd-ptd.com wtyubz.top"
for d in $DOMS; do
  f="$OUT/$d.json"
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  if [ -s "$f" ]; then continue; fi
  code=$(curl -sSL --max-time 25 -H "accept: application/rdap+json" -D "$OUT/$d.hdr.txt" -o "$f" -w "%{http_code}" "https://rdap.org/domain/$d")
  summ=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(\"status=\"+str(d.get(\"status\"))+\" events=\"+str([(e.get(\"eventAction\"), e.get(\"eventDate\")) for e in d.get(\"events\",[])]))" "$f" 2>/dev/null || head -c 100 "$f")
  echo "$ts $d http=$code $summ" >> "$LOG"
  sleep 1.$((RANDOM % 6))
done
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) DONE-RDAP" >> "$LOG"