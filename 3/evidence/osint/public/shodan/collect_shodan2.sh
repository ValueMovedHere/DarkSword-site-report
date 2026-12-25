#!/usr/bin/env bash
# Shodan InternetDB batch 2: new/candidate IPs, 2026-12-25. Passive only.
set -u
OUT=3/evidence/osint/public/shodan
LOG=$OUT/collection-log.txt
ips=(207.2.122.86 38.55.252.131 43.109.2.24 43.109.126.153 204.115.202.44 103.112.97.9 103.112.97.96 103.112.97.104 38.14.248.181 91.215.152.234 50.118.228.68 162.241.2.156 50.6.245.88 77.223.148.106 49.51.39.136 104.26.14.90 172.67.212.243 172.67.68.164)
for ip in "${ips[@]}"; do
  f="$OUT/$ip.json"
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  if [ -s "$f" ] && ! grep -q "Not Found" "$f" 2>/dev/null; then continue; fi
  code=$(curl -sS --max-time 20 -D "$OUT/$ip.hdr.txt" -o "$f" -w "%{http_code}" "https://internetdb.shodan.io/$ip")
  summary=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(\"hostnames=\"+\",\".join(d.get(\"hostnames\",[]))[:220]+\" ports=\"+str(d.get(\"ports\"))+\" cpes=\"+\",\".join(d.get(\"cpes\",[]))[:140]+\" vulns=\"+str(len(d.get(\"vulns\") or [])))" "$f" 2>/dev/null || head -c 80 "$f")
  echo "$ts $ip http=$code $summary" >> "$LOG"
  sleep 1.$((RANDOM % 5))
done
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) DONE-SHODAN2" >> "$LOG"