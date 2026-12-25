#!/usr/bin/env bash
set -u
OUT=3/evidence/osint/public/web/pages
UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/141.0 Safari/537.36"
get() { local slug="$1" url="$2"; code=$(curl -sSL --max-time 45 -A "$UA" -D "$OUT/$slug.hdr.txt" -o "$OUT/$slug.html" -w "%{http_code}" "$url"); echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $slug http=$code size=$(stat -c%s $OUT/$slug.html 2>/dev/null) url=$url"; sleep 2.$((RANDOM % 6)); }
get ohey-globalso-zmli "https://ohey.ca/research/globalso-zmli-ios-exploit-breach/"
get ohey-darksword-router-ios26 "https://ohey.ca/research/darksword-router-ios-26-c10/"
get ohey-ios-manager-rec-adm "https://ohey.ca/research/ios-manager-rec-adm-coruna-darksword-consoles/"
get ohey-ghostwave "https://ohey.ca/threats/ios-exploits/ghostwave/"
get ohey-coruna "https://ohey.ca/threats/ios-exploits/coruna/"