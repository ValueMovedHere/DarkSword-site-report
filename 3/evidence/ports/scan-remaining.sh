#!/bin/bash
out=3/evidence/ports/nmap-remaining-2026-12-25.txt
: > "$out"
for ip in 119.13.125.119 94.74.125.84 18.162.152.59 64.32.9.195 170.178.180.235 156.225.81.133 54.254.139.54; do
  echo "===== $ip $(date -u +%FT%TZ)" >> "$out"
  nmap -sT -Pn -T2 --max-rate 6 --max-retries 1 -sV --version-light -p 21,22,25,53,80,443,3306,8080,8090,8443,9000,9001,8888 "$ip" 2>&1 | grep -E 'Nmap scan|Host is|^[0-9]+/tcp|Service Info|Nmap done' >> "$out"
  sleep 2
done
echo "ALL DONE $(date -u +%FT%TZ)" >> "$out"
