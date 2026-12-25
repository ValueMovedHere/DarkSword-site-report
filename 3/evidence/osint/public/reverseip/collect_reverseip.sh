#!/usr/bin/env bash
# Reverse-IP / historical DNS via hackertarget reverseiplookup and rapiddns sameip, 2026-12-25. Passive only.
set -u
OUT=3/evidence/osint/public/reverseip
LOG=$OUT/collection-log.txt
mkdir -p "$OUT/hackertarget" "$OUT/rapiddns"
IPS="3.0.239.81 54.254.139.54 94.74.105.12 94.74.125.84 119.13.90.233 119.13.125.119 18.162.152.59 64.32.9.195 170.178.180.235 156.225.81.133 8.216.40.189 103.112.97.105 186.241.66.37 204.115.202.44 207.2.122.86 20.13.41.108 38.76.181.136 43.109.2.24 104.238.141.119 182.16.54.20 156.254.20.148"
for ip in $IPS; do
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  f="$OUT/hackertarget/$ip.txt"
  if [ ! -s "$f" ]; then
    code=$(curl -sS --max-time 20 -D "$OUT/hackertarget/$ip.hdr" -o "$f" -w "%{http_code}" "https://api.hackertarget.com/reverseiplookup/?q=$ip")
    echo "$ts hackertarget $ip http=$code lines=$(wc -l < "$f" 2>/dev/null) first=$(head -c 100 "$f" | tr "\n" ";")" >> "$LOG"
    sleep 2.$((RANDOM % 5))
  fi
  f2="$OUT/rapiddns/$ip.html"
  if [ ! -s "$f2" ]; then
    code2=$(curl -sS --max-time 30 -A "Mozilla/5.0" -o "$f2" -w "%{http_code}" "https://rapiddns.io/sameip/$ip?full=1")
    echo "$ts rapiddns $ip http=$code2 size=$(stat -c%s "$f2" 2>/dev/null)" >> "$LOG"
    sleep 2.$((RANDOM % 5))
  fi
done
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) DONE-REVERSEIP" >> "$LOG"