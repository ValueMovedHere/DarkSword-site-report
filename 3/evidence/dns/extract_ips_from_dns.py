#!/usr/bin/env python3
"""Extract all unique IP addresses observed in the DNS collection parsed JSONL."""
import json, glob, os, re, ipaddress, sys
BASE=os.path.dirname(os.path.abspath(__file__))
ips=set()
for f in glob.glob(os.path.join(BASE,'raw','*_parsed_2026-12-25.jsonl'))+glob.glob(os.path.join(BASE,'raw-supplement','*_parsed_supplement_2026-12-25.jsonl')):
    for line in open(f):
        try: r=json.loads(line)
        except: continue
        if r.get('qtype') not in ('A','AAAA'): continue
        for a in r.get('answer',[]):
            vals = a.get('records') if 'records' in a else [a.get('data')]
            for v in vals or []:
                if not isinstance(v,str): continue
                try:
                    ipaddress.ip_address(v.strip())
                    ips.add(v.strip())
                except Exception: pass
# also include CNAME targets seen as A answer entries? not IPs; skip
out=sorted(ips, key=lambda x:(0,int(ipaddress.ip_address(x))) if ':' not in x else (1,int(ipaddress.ip_address(x))))
json.dump(out, open(os.path.join(BASE,'resolved-ips-2026-12-25.json'),'w'), indent=1)
print('unique IPs:',len(out))
for x in out: print(x)
