#!/usr/bin/env python3
"""Parse raw IP/ASN evidence into structured JSON and print a compact table."""
import json, os, re, glob, sys
BASE=os.path.dirname(os.path.abspath(__file__)); RAW=os.path.join(BASE,'raw')
def read(p):
    try: return open(p,encoding='utf-8',errors='replace').read()
    except: return ''
def parse_ptr(txt):
    m=re.findall(r'IN\s+PTR\s+([^\s]+)', txt)
    return [x.rstrip('.') for x in m]
ipapi={}
for f in glob.glob(os.path.join(RAW,'ip-api-batch-*.json')):
    raw=read(f)
    body=raw.split('\n',1)[1] if raw.startswith('#') and '\n' in raw else raw
    try:
        for row in json.loads(body): ipapi[row.get('query')]=row
    except Exception as e: pass
ips=sorted(set(re.match(r'^(\d+\.\d+\.\d+\.\d+)\.', os.path.basename(f)).group(1) for f in glob.glob(os.path.join(RAW,'*.cymru.txt')) if re.match(r'^(\d+\.\d+\.\d+\.\d+)\.', os.path.basename(f))), key=lambda s:[int(x) for x in s.split('.')])
out={}
for ip in ips:
    rec={'ip':ip}
    c=read(os.path.join(RAW,ip+'.cymru.txt'))
    lines=[l for l in c.splitlines() if '|' in l and not l.startswith('#')]
    if len(lines)>=2:
        p=[x.strip() for x in lines[1].split('|')]
        if len(p)>=7: rec['cymru']={'asn':'AS'+p[0],'bgp_prefix':p[2],'cc':p[3],'registry':p[4],'allocated':p[5],'as_name':p[6]}
    inf=read(os.path.join(RAW,ip+'.ipinfo.json'))
    try:
        j=json.loads(inf.split('\n',1)[1] if inf.startswith('#') else inf)
        rec['ipinfo']={k:j.get(k) for k in ['hostname','city','region','country','org','loc']}
    except Exception: rec['ipinfo']=None
    idb=read(os.path.join(RAW,ip+'.internetdb.json'))
    try:
        body=idb.split('\n',1)[1] if idb.startswith('#') else idb
        j=json.loads(body); rec['internetdb']={'http_status':200,'hostnames':j.get('hostnames',[]),'ports':j.get('ports',[]),'tags':j.get('tags',[]),'cpes':j.get('cpes',[]),'vulns':j.get('vulns',[])}
    except Exception:
        st=re.search(r'http_status=(\d+)',idb)
        rec['internetdb']={'http_status':int(st.group(1)) if st else None,'hostnames':[]}
    rec['ptr']=parse_ptr(read(os.path.join(RAW,ip+'.ptr.dig.txt')))
    rs=read(os.path.join(RAW,ip+'.ripestat.json'))
    try:
        j=json.loads(rs.split('\n',1)[1] if rs.startswith('#') else rs)
        d=j.get('data',{})
        rec['ripestat']={'prefix':d.get('resource'),'announced':d.get('announced'),'asns':[{'asn':a.get('asn'),'holder':a.get('holder')} for a in d.get('asns',[])],'related_prefixes':d.get('related_prefixes',[])}
    except Exception: rec['ripestat']=None
    rec['ip_api']=ipapi.get(ip)
    out[ip]=rec
json.dump({'generated_utc':'2026-12-25T15:50:00Z','ip_count':len(out),'ips':out}, open(os.path.join(BASE,'ip-asn-parsed-run1-2026-12-25.json'),'w'), indent=1, ensure_ascii=False)
for ip in ips:
    r=out[ip]; cy=r.get('cymru') or {}; rs=r.get('ripestat') or {}; idb=r.get('internetdb') or {}
    print(f"{ip:16s} {cy.get('asn',''):8s} {cy.get('bgp_prefix',''):18s} {cy.get('cc','')} {cy.get('as_name','')[:42]:42s} ptr={','.join(r['ptr']) or '-'} | idb={idb.get('http_status')} hosts={','.join(idb.get('hostnames',[]))[:60]} ports={idb.get('ports')}")
