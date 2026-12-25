#!/usr/bin/env bash
set -u
OUT=3/evidence/osint/public/ip-info
LOG=$OUT/collection-log.txt
IPS="3.0.239.81 54.254.139.54 94.74.105.12 94.74.125.84 119.13.90.233 119.13.125.119 18.162.152.59 64.32.9.195 170.178.180.235 156.225.81.133 8.216.40.189 103.112.97.105 186.241.66.37 204.115.202.44 207.2.122.86 20.13.41.108 38.76.181.136 43.109.2.24 104.238.141.119 182.16.54.20 156.254.20.148 38.55.252.131 77.223.148.106 49.51.39.136 103.112.97.9 38.14.248.181"
for ip in $IPS; do
  f="$OUT/$ip.json"
  if [ -s "$f" ]; then continue; fi
  code=$(curl -sS --max-time 15 -D "$OUT/$ip.hdr" -o "$f" -w "%{http_code}" "https://ipinfo.io/$ip/json")
  summ=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(d.get(\"org\"),\"|\",d.get(\"country\"),\"|\",d.get(\"city\"),\"|\",d.get(\"hostname\"))" "$f" 2>/dev/null || head -c 80 "$f")
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $ip http=$code $summ" >> "$LOG"
  sleep 1.$((RANDOM % 5))
done
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) DONE-IPINFO" >> "$LOG"