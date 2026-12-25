#!/usr/bin/env python3
"""Build machine-readable DNS observations JSON from raw parsed JSONL evidence.
Merges main run, supplemental run, and email-auth run. 2026-12-25.
"""
import json, glob, os, re, ipaddress
BASE=os.path.dirname(os.path.abspath(__file__))
DNS=os.path.join(BASE,'..','dns')
OUT=os.path.join(BASE,'dns-observations-2026-12-25.json')
NUM2TYPE={1:'A',2:'NS',5:'CNAME',6:'SOA',12:'PTR',15:'MX',16:'TXT',28:'AAAA',257:'CAA',255:'ANY',46:'RRSIG',48:'DNSKEY'}
def type_name(t):
    if isinstance(t,int): return NUM2TYPE.get(t,str(t))
    return str(t).upper()
def norm_val(t, v):
    # v is a data/record string
    s=v.strip()
    if t in ('NS','CNAME','PTR'):
        return s.rstrip('.').lower()
    if t=='TXT':
        return s[1:-1] if len(s)>=2 and s[0]=='"' and s[-1]=='"' else s
    return s
def extract_records(rec):
    """Return list of (type, normalized_value) from answer and (optionally) authority records."""
    out=[]
    for sec in ('answer','authority'):
        for a in rec.get(sec,[]) or []:
            t=type_name(a.get('type'))
            vals=a.get('records') if 'records' in a else [a.get('data')]
            for v in vals or []:
                if isinstance(v,str):
                    out.append((t, norm_val(t,v)))
    return out
def load_jsonl(pattern):
    recs=[]
    for f in sorted(glob.glob(pattern)):
        for line in open(f,encoding='utf-8'):
            try: recs.append(json.loads(line))
            except Exception: pass
    return recs
files=[]
for pat in [os.path.join(DNS,'raw','*_parsed_2026-12-25.jsonl'), os.path.join(DNS,'raw-supplement','*_parsed_supplement_2026-12-25.jsonl'), os.path.join(DNS,'raw-extra','*_parsed_extra_2026-12-25.jsonl'), os.path.join(DNS,'raw-email','*_parsed_email_2026-12-25.jsonl')]:
    files += sorted(glob.glob(pat))
allrecs=[]
for f in files:
    for line in open(f,encoding='utf-8'):
        try: allrecs.append(json.loads(line))
        except Exception: pass
# index: (key,qtype) -> source -> rec
idx={}
for r in allrecs:
    idx.setdefault((r['key'],r['qtype']),{})[r['source']]=r
# target metadata
meta={}
for tf in [os.path.join(DNS,'targets-2026-12-25.json'), os.path.join(DNS,'targets-supplement-2026-12-25.json'), os.path.join(DNS,'targets-extra-2026-12-25.json'), os.path.join(DNS,'targets-email-2026-12-25.json')]:
    if os.path.exists(tf):
        try:
            t=json.load(open(tf))
            for h in t.get('hosts',[]): meta.setdefault(h['name'],{'group':h.get('group'),'inventory':os.path.basename(tf)})
        except Exception: pass

def by_source_summary(key, qtype, rtype):
    """Summarize records of requested rtype for (key,qtype) per source, plus cname chain."""
    out={}
    for src,rec in sorted(idx.get((key,qtype),{}).items()):
        pairs=extract_records(rec)
        matching=[v for t,v in pairs if t==rtype]
        cnames=[v for t,v in pairs if t=='CNAME']
        auth=[v for t,v in pairs if t in ('SOA','NS') and False]  # intentionally omitted
        out[src]={'rcode':rec.get('rcode'),'records':matching,'cname_chain':cnames,'queried_at_utc':rec.get('queried_at_utc'),'duration_ms':rec.get('duration_ms')}
        if rec.get('error'): out[src]['error']=rec.get('error')
    return out

def union_records(per_source, field):
    vals=set()
    for s,d in per_source.items():
        for v in d.get(field,[]): vals.add(v)
    return sorted(vals)

def consensus_rcode(per_source):
    rc=set(d.get('rcode') for d in per_source.values())
    return sorted(rc)[0] if len(rc)==1 else sorted(rc)

# host groups and order
order=[h['name'] for h in json.load(open(os.path.join(DNS,'targets-2026-12-25.json')))['hosts']]
supp_order=[]
sp=os.path.join(DNS,'targets-supplement-2026-12-25.json')
if os.path.exists(sp): supp_order=[h['name'] for h in json.load(open(sp))['hosts']]
extra_order=[]
xp=os.path.join(DNS,'targets-extra-2026-12-25.json')
if os.path.exists(xp): extra_order=[h['name'] for h in json.load(open(xp))['hosts']]
email_roots=[]
ep=os.path.join(DNS,'targets-email-2026-12-25.json')
if os.path.exists(ep): email_roots=[h['name'] for h in json.load(open(ep))['hosts']]

hosts={}
for k in order+supp_order+extra_order:
    if any(k==x for x in hosts): continue
    rec={'group':(meta.get(k) or {}).get('group')}
    for qtype,rtype in [('A','A'),('AAAA','AAAA'),('CNAME','CNAME'),('NS','NS'),('MX','MX'),('TXT','TXT'),('SOA','SOA'),('CAA','CAA'),('PTR','PTR')]:
        if (k,qtype) not in idx: continue
        ps=by_source_summary(k,qtype,rtype)
        if not ps: continue
        fieldname = 'PTR' if rtype=='PTR' else rtype
        rec[fieldname]={'records':union_records(ps,'records'),
                        'rcodes':{s:d.get('rcode') for s,d in ps.items()},
                        'by_source':{s:{'records':d['records'],'rcode':d.get('rcode'),'queried_at_utc':d.get('queried_at_utc')} for s,d in ps.items()}}
        # include CNAME chain observed in A/AAAA query if any
        if any(d.get('cname_chain') for d in ps.values()):
            rec[fieldname]['cname_chain']=union_records(ps,'cname_chain')
        # mark source disagreement in normalized records
        sets=set(tuple(sorted(d['records'])) for d in ps.values())
        if len(sets)>1: rec[fieldname]['sources_differ']=True
    # CNAME chain from A query even if CNAME qtype absent
    psA=by_source_summary(k,'A','A')
    if any(d.get('cname_chain') for d in psA.values()):
        rec.setdefault('CNAME',{'records':[],'rcodes':{},'by_source':{}})
        rec['CNAME']['cname_chain_from_A']=union_records(psA,'cname_chain')
    hosts[k]=rec

# reverse DNS section from IP recon raw + PTR tasks
rev={}
ipdir=os.path.join(BASE,'..','osint','ip-asn','raw')
ptrfiles=sorted(glob.glob(os.path.join(ipdir,'*.ptr.dig.txt')))
for f in ptrfiles:
    ip=os.path.basename(f).replace('.ptr.dig.txt','')
    txt=open(f,encoding='utf-8',errors='replace').read()
    m=re.search(r'queried_at_utc=([^ ]+)',txt)
    ptrs=[x.rstrip('.').lower() for x in re.findall(r'IN\s+PTR\s+([^\s]+)', txt)]
    rev[ip]={'ptr':ptrs,'source':'dig@1.1.1.1','raw_file':'3/evidence/osint/ip-asn/raw/'+os.path.basename(f),'queried_at_utc':m.group(1) if m else None}
# augment with PTR tasks from 3-resolver DNS run
for ip in ['3.0.239.81','54.254.139.54']:
    if (ip,'PTR') in idx:
        ps=by_source_summary(ip,'PTR','PTR')
        rev.setdefault(ip,{})['multi_resolver']={'records':union_records(ps,'records'),'by_source':{s:{'records':d['records'],'rcode':d.get('rcode'),'queried_at_utc':d.get('queried_at_utc')} for s,d in ps.items()}}

# collect observed IPs
observed_ips=set()
for k,r in hosts.items():
    for t in ('A','AAAA'):
        for v in r.get(t,{}).get('records',[]):
            observed_ips.add(v)
json.dump({
 'report':'DarkSword site report 2026-12-25 - DNS observations',
 'generated_utc':__import__('datetime').datetime.now(__import__('datetime').timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
 'resolvers':[
   {'id':'dig_1.1.1.1','method':'direct UDP DNS to 1.1.1.1:53 (dnspython), TCP fallback','note':'direct UDP to 8.8.8.8, 1.0.0.1, 9.9.9.9 etc. was network-unreachable from collection host; Google independence covered via DoH'},
   {'id':'doh_google','method':'Google DoH JSON https://dns.google/resolve'},
   {'id':'doh_cloudflare','method':'Cloudflare DoH JSON https://cloudflare-dns.com/dns-query'}
 ],
 'caveats':[
   'CDN-backed hosts (Alibaba Cloud ESA, Cloudflare) return resolver- and time-dependent anycast edge addresses; sources_differ=true marks such cases and the edge IPs are shared infrastructure, not actor-dedicated.',
   'All observations are a snapshot of 2026-12-25 ~15:46-16:15 UTC; TTLs and load-balanced addresses vary.',
   'sddfgth.top and xzt.sddfgth.top were renewed by registrar into autoRenewPeriod and delegated to expired.hichina.com parking during the collection window; see analysis.',
   'Empty records with rcode NXDOMAIN mean the queried name did not exist in that resolver view at query time.'
 ],
 'collection_files':{'dns_raw_dir':'3/evidence/dns/raw/','supplement_raw_dir':'3/evidence/dns/raw-supplement/','email_raw_dir':'3/evidence/dns/raw-email/','targets':['3/evidence/dns/targets-2026-12-25.json','3/evidence/dns/targets-supplement-2026-12-25.json','3/evidence/dns/targets-extra-2026-12-25.json','3/evidence/dns/email-roots-2026-12-25.json','3/evidence/dns/email-selector-roots-2026-12-25.json']},
 'reverse_dns':rev,
 'hosts':hosts,
 'email_auth': json.load(open(os.path.join(DNS,'email-auth-2026-12-25.json'))) if os.path.exists(os.path.join(DNS,'email-auth-2026-12-25.json')) else None,
}, open(OUT,'w'), indent=1, ensure_ascii=False)
print('wrote',OUT,'hosts',len(hosts),'observed_ips',len(observed_ips))
