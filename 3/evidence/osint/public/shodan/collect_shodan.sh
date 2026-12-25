#!/usr/bin/env bash
# Shodan InternetDB passive IP data collector, 2026-12-25. Passive only; no service access.
set -u
OUT=3/evidence/osint/public/shodan
LOG=$OUT/collection-log.txt
mkdir -p "$OUT"
ips=(3.0.239.81 54.254.139.54 119.13.90.233 94.74.105.12 119.13.125.119 94.74.125.84 18.162.152.59 64.32.9.195 170.178.180.235 156.225.81.133 186.241.66.37 103.112.97.105 47.246.38.237 38.76.181.136 182.16.54.20 104.238.141.119 8.216.40.189 156.254.20.148 20.13.41.108 47.246.38.210 47.246.38.185 47.246.38.241 47.246.38.171 47.246.38.234 47.246.38.175 47.246.38.168 47.246.38.202 172.67.129.86 104.21.2.152 104.21.81.200 172.67.146.65 104.21.63.138 172.67.146.16 172.67.147.180 104.21.11.42 172.67.148.222 104.21.47.156 172.67.170.32 104.21.28.7 172.67.189.222 104.21.10.29 104.21.90.239 172.67.162.204 172.67.136.244 104.21.7.162 163.181.78.172 163.181.78.144 163.181.78.223 163.181.78.199)
for ip in "${ips[@]}"; do
  f="$OUT/$ip.json"
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  if [ -s "$f" ]; then continue; fi
  code=$(curl -sS --max-time 25 -D "$OUT/$ip.hdr.txt" -o "$f" -w "%{http_code}" "https://internetdb.shodan.io/$ip")
  rc=$?
  sz=$(stat -c%s "$f" 2>/dev/null || echo 0)
  summary=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(\"hostnames=\"+\",\".join(d.get(\"hostnames\",[]))[:200]+\" ports=\"+str(d.get(\"ports\"))+\" cpes=\"+\",\".join(d.get(\"cpes\",[]))[:150]+\" vulns=\"+str(d.get(\"vulns\")))" "$f" 2>/dev/null || head -c 120 "$f")
  echo "$ts $ip http=$code rc=$rc size=$sz $summary" | tee -a "$LOG"
  sleep 1.$((RANDOM % 6))
done
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) DONE" >> "$LOG"