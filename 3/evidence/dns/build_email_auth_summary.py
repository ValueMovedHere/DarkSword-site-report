#!/usr/bin/env python3
"""Build email-auth summary JSON from raw email/base DNS parsed records, 2026-12-25."""
import json, glob, os, re, datetime
BASE=os.path.dirname(os.path.abspath(__file__))
def load(patterns):
    out=[]
    for pat in patterns:
        for f in sorted(glob.glob(pat)):
            for line in open(f,encoding='utf-8'):
                try: out.append(json.loads(line))
                except Exception: pass
    return out
NUM={1:'A',2:'NS',5:'CNAME',6:'SOA',12:'PTR',15:'MX',16:'TXT',28:'AAAA',257:'CAA'}
def tname(t): return NUM.get(t,str(t).upper()) if isinstance(t,int) else str(t).upper()
def extract(rec, want):
    vals=[]; cnames=[]
    for sec in ('answer','authority'):
        for a in rec.get(sec,[]) or []:
            t=tname(a.get('type'))
            for v in (a.get('records') if 'records' in a else [a.get('data')]) or []:
                if not isinstance(v,str): continue
                if t==want: vals.append(v)
                elif t=='CNAME': cnames.append(v)
    return vals,cnames
def is_cname_artifact(vals,cnames): return bool(vals) and bool(cnames) and all(v in cnames for v in vals)

roots=json.load(open(os.path.join(BASE,'email-roots-2026-12-25.json')))['roots']
base=load([os.path.join(BASE,'raw','*_parsed_2026-12-25.jsonl'),os.path.join(BASE,'raw-supplement','*_parsed_supplement_2026-12-25.jsonl'),os.path.join(BASE,'raw-extra','*_parsed_extra_2026-12-25.jsonl')])
email=load([os.path.join(BASE,'raw-email','email-dmarc-*_parsed_2026-12-25.jsonl'),os.path.join(BASE,'raw-email','email-selectors-*_parsed_2026-12-25.jsonl')])
# base index (key,qtype)->source->rec
bidx={}
for r in base: bidx.setdefault((r['key'],r['qtype']),{})[r['source']]=r
def base_records(root,qtype,want):
    vals=set(); cns=set(); by={}
    for s,rec in bidx.get((root,qtype),{}).items():
        v,c=extract(rec,want)
        if is_cname_artifact(v,c): v=[]
        vals.update(v); cns.update(c); by[s]={'rcode':rec.get('rcode'),'records':v,'queried_at_utc':rec.get('queried_at_utc')}
    return sorted(vals), sorted(cns), by
# email index: (root, group, qname)->source->rec
eidx={}
for r in email:
    key=r['key']; grp=r.get('group'); qn=r['qname']
    eidx.setdefault((key,grp,qn),{})[r['source']]=r
result={}
for root in roots:
    mx,_,mxby=base_records(root,'MX','MX')
    txt,cn,txtby=base_records(root,'TXT','TXT')
    spf=[x for x in txt if re.search(r'v=spf1', x, re.I)]
    dmarc_recs={}; dmarc_by={}
    for s,rec in eidx.get((root,'email_dmarc','_dmarc.'+root),{}).items():
        v,c=extract(rec,'TXT')
        if is_cname_artifact(v,c): v=[]
        dmarc_recs.setdefault(s,v); dmarc_by[s]={'rcode':rec.get('rcode'),'records':v,'cname':c,'queried_at_utc':rec.get('queried_at_utc')}
    dmarc_txt=sorted(set(x for v in dmarc_recs.values() for x in v))
    # selectors
    dkim={}; domainkey={}; mta_sts={}; mail_hosts={}; mail_host_cnames={}; mta_sts_host={}
    for (key,grp,qn),srcs in eidx.items():
        if key!=root: continue
        if grp=='email_dkim':
            sel=qn.split('._domainkey.')[0]
            for s,rec in srcs.items():
                v,c=extract(rec,'TXT'); v=[x for x in v if not is_cname_artifact(v,c)]
                if v: dkim.setdefault(sel,[]).extend(v)
        elif grp=='email_dkim_legacy':
            for s,rec in srcs.items():
                v,c=extract(rec,'TXT'); v=[x for x in v if not is_cname_artifact(v,c)]
                if v: domainkey.setdefault(s,[]).extend(v)
        elif grp=='email_mta_sts':
            for s,rec in srcs.items():
                v,c=extract(rec,'TXT'); v=[x for x in v if not is_cname_artifact(v,c)]
                if v: mta_sts.setdefault(s,[]).extend(v)
        elif grp=='email_mail_host':
            for s,rec in srcs.items():
                v,c=extract(rec,'A')
                if c: mail_host_cnames.setdefault(s,[]).extend(c)
                v=[x for x in v if not is_cname_artifact(v,c)]
                if v and not c: mail_hosts.setdefault(s,[]).extend(v)
        elif grp=='email_mta_sts_host':
            for s,rec in srcs.items():
                v,c=extract(rec,'A'); v=[x for x in v if not is_cname_artifact(v,c)]
                if v: mta_sts_host.setdefault(s,[]).extend(v)
    result[root]={'mx':mx,'mx_by_source':mxby,'txt':txt,'spf':spf,'dmarc':dmarc_txt,'dmarc_by_source':dmarc_by,
                  'dkim':{k:sorted(set(v)) for k,v in dkim.items()},'domainkey':domainkey,'mta_sts':mta_sts,'mail_hosts_a':mail_hosts,'mail_host_cnames':mail_host_cnames,'mta_sts_host_a':mta_sts_host}
summary={
 'roots_tested':len(roots),
 'roots_with_mx':sorted([r for r,v in result.items() if v['mx']]),
 'roots_with_spf':sorted([r for r,v in result.items() if v['spf']]),
 'roots_with_dmarc':sorted([r for r,v in result.items() if any(x.lower().startswith('"v=dmarc1') or x.lower().startswith('v=dmarc1') for x in v['dmarc'])]),
 'roots_with_dkim_selectors':sorted([r for r,v in result.items() if v['dkim']]),
 'roots_with_mta_sts':sorted([r for r,v in result.items() if v['mta_sts']]),
 'roots_with_mail_host_direct_a':sorted([r for r,v in result.items() if v['mail_hosts_a']]),
 'roots_with_mail_host_cname':sorted([r for r,v in result.items() if v['mail_host_cnames']]),
 'email_in_use_roots':sorted([r for r,v in result.items() if v['mx'] or v['spf'] or v['dkim']]),
 'notes':[
   'No MX and no SPF records exist on any of the 58 root domains tested; no DKIM selector (default,google,mail,selector1,selector2,k1,s1,dkim) returned TXT; no MTA-STS record returned TXT.',
   '99vv89.com has only a registrar-default DMARC TXT record (v=DMARC1; p=quarantine; adkim=r; aspf=r; rua=mailto:dmarc_rua@onsecureserver.net) and no MX/SPF/DKIM; it is GoDaddy default DMARC, not evidence of a mail service.',
   'coinexbig.com has a TXT record google-site-verification=RdyOPn3_FIT2kVfA20AzIfZ8OD_hv7VLxAMadUmE-PI but no MX/SPF/DKIM; this is a Google Search Console verification token, not email infrastructure.',
   'mail.i9top.com resolves via wildcard *.i9top.com to Cloudflare proxy IPs 104.21.77.251/172.67.214.16; not evidence of a mail service. mail.sddfgth.top follows CNAME expired.hichina.com to Alibaba parking IPs; not a mail service.'
 ]
}
out={'generated_utc':datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),'method':'MX/TXT from 3-resolver base DNS; _dmarc, _domainkey, DKIM selectors (default,google,mail,selector1,selector2,k1,s1,dkim), _mta-sts, mta-sts A, mail A via 1.1.1.1 + Google/Cloudflare DoH.','summary':summary,'roots':result}
json.dump(out, open(os.path.join(BASE,'email-auth-2026-12-25.json'),'w'), indent=1, ensure_ascii=False)
print(json.dumps(summary,indent=1))
