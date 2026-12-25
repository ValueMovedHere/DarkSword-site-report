#!/usr/bin/env python3
import json, os, re, glob
ROOT='/home/kali/cybersec-test/darksword-site-report'
os.chdir(ROOT)
files=['3/evidence/derived/dns-observations-2026-12-25.json','3/evidence/whois/whois-rdap-observations-2026-12-25.json','3/evidence/whois/whois-rdap-parsed-2026-12-25.json','3/evidence/osint/ip-asn/ip-asn-observations-2026-12-25.json','3/evidence/dns/email-auth-2026-12-25.json','3/evidence/dns/targets-2026-12-25.json','3/evidence/dns/targets-supplement-2026-12-25.json','3/evidence/dns/targets-extra-2026-12-25.json','3/evidence/dns/dns-raw-observations-2026-12-25.json','3/evidence/osint/ip-asn/initial-known-ips-2026-12-25.json']
for f in files:
    try: json.load(open(f)); print('OK',f)
    except Exception as e: print('FAIL',f,e)
d=json.load(open('3/evidence/derived/dns-observations-2026-12-25.json'))
print('dns hosts',len(d['hosts']),'reverse_dns',len(d['reverse_dns']),'email roots',len(d['email_auth']['roots']) if d.get('email_auth') else None)
print('email notes',len(d['email_auth']['summary'].get('notes',[])))
w=json.load(open('3/evidence/whois/whois-rdap-observations-2026-12-25.json'))
print('whois domains',w['domain_count'],'deltas',len(w['delays_vs_2026_12_24_snapshot']),'ns clusters',len(w['ns_clusters_shared']))
ip=json.load(open('3/evidence/osint/ip-asn/ip-asn-observations-2026-12-25.json'))
print('ip v4',ip['ip_count'],'v6',ip['ipv6_observed']['count'])
for i in ['95.40.1.80','207.2.122.86','38.55.252.131','156.238.125.143','130.94.6.173','157.245.251.231','64.90.30.192','3.0.239.81','54.254.139.54']:
    print(i,'in ip obs:',i in ip['ips'])
md=open('3/evidence/derived/dns-whois.md').read()
print('report lines',md.count(chr(10)),'chars',len(md))
paths=set(re.findall(r'`(3/evidence/[A-Za-z0-9_./*-]+)`', md))
missing=[]
for p in sorted(paths):
    if '*' in p: continue
    q=p.rstrip('.,;')
    if not os.path.exists(q): missing.append(p)
print('concrete 3/evidence paths referenced:',len([p for p in paths if '*' not in p]),'missing:',missing)
# section headings
for line in md.splitlines():
    if line.startswith('## '): print(line)
