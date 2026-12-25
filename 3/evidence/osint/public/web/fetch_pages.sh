#!/usr/bin/env bash
set -u
OUT=3/evidence/osint/public/web/pages
LOG=3/evidence/osint/public/web/pages-fetch-log.txt
mkdir -p "$OUT"
UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36"
fetch() {
  local slug="$1" url="$2"
  local ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  local code
  code=$(curl -sSL --max-time 45 -A "$UA" -D "$OUT/$slug.hdr.txt" -o "$OUT/$slug.html" -w "%{http_code}" "$url")
  local sz=$(stat -c%s "$OUT/$slug.html" 2>/dev/null || echo 0)
  echo "$ts $slug http=$code size=$sz url=$url" | tee -a "$LOG"
  sleep 2.$((RANDOM % 7))
}
fetch virustotal-blog "https://blog.virustotal.com/2026/12/CorunaDarkSwordiOSDec26_0733860851.html"
fetch scanmalware-weifile "https://scanmalware.com/result/4ec4d988-d925-418d-ac60-fa3c9425850e"
fetch kaspersky-pr "https://www.kaspersky.com/about/press-releases/kaspersky-uncovers-iphone-attacks-using-coruna-and-darksword-to-steal-cryptocurrency-and-hijack-instagram-and-telegram-accounts"
fetch gtig-darksword "https://cloud.google.com/blog/topics/threat-intelligence/darksword-ios-exploit-chain"
fetch github-valuemovedhere "https://github.com/ValueMovedHere/DarkSword-site-report"
fetch phishdestroy-kii "https://phishdestroy.io/domain/kii-airdrop.com/"
fetch gridinsoft-tf-dzhkfz "https://fr.gridinsoft.com/online-virus-scanner/url/tf-dzhkfz-cn"