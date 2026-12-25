#!/usr/bin/env python3
"""Email-auth DNS probes (DMARC / DKIM selectors / MTA-STS / mail hosts), 2026-12-25.
Usage: collect_email_auth_2026-12-25.py dmarc|selectors
3 sources: 1.1.1.1 direct, Google DoH, Cloudflare DoH; ~1/s/source with jitter.
"""
import json, os, random, sys, threading, time, datetime
import dns.message, dns.query, dns.rcode, requests
BASE=os.path.dirname(os.path.abspath(__file__)); RAW=os.path.join(BASE,'raw-email'); os.makedirs(RAW,exist_ok=True)
MODE=sys.argv[1] if len(sys.argv)>1 else 'dmarc'
ROOTS=json.load(open(os.path.join(BASE,'email-roots-2026-12-25.json')))['roots']
SELECTORS=['default','google','mail','selector1','selector2','k1','s1','dkim']
tasks=[]
if MODE=='dmarc':
    for r in ROOTS: tasks.append({'host':'_dmarc.'+r,'qtype':'TXT','key':r,'group':'email_dmarc'})
elif MODE=='selectors':
    sel_roots=json.load(open(os.path.join(BASE,'email-selector-roots-2026-12-25.json')))['roots']
    for r in sel_roots:
        tasks.append({'host':'_domainkey.'+r,'qtype':'TXT','key':r,'group':'email_dkim_legacy'})
        tasks.append({'host':'_mta-sts.'+r,'qtype':'TXT','key':r,'group':'email_mta_sts'})
        tasks.append({'host':'mta-sts.'+r,'qtype':'A','key':r,'group':'email_mta_sts_host'})
        tasks.append({'host':'mail.'+r,'qtype':'A','key':r,'group':'email_mail_host'})
        for s in SELECTORS:
            tasks.append({'host':s+'._domainkey.'+r,'qtype':'TXT','key':r,'group':'email_dkim'})
if MODE=='selected_mail':
    sel_roots=json.load(open(os.path.join(BASE,'email-selector-roots-2026-12-25.json')))['roots']
    for r in sel_roots:
        tasks.append({'host':'mail.'+r,'qtype':'A','key':r,'group':'email_mail_host'})
        tasks.append({'host':'_mta-sts.'+r,'qtype':'TXT','key':r,'group':'email_mta_sts'})
        tasks.append({'host':'mta-sts.'+r,'qtype':'A','key':r,'group':'email_mta_sts_host'})
def now(): return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
def pace(t0): time.sleep(max(0.0, 0.9+random.uniform(0,0.3)-(time.time()-t0)))
def parse_rrset(rs): return {'name':rs.name.to_text(),'type':dns.rdatatype.to_text(rs.rdtype),'ttl':rs.ttl,'records':[r.to_text() for r in rs]}
def query_dig(t):
    t0=time.time(); ts=now(); out={'source':'dig_1.1.1.1','key':t['key'],'qname':t['host'],'qtype':t['qtype'],'group':t['group'],'queried_at_utc':ts}; raw=''
    try:
        q=dns.message.make_query(t['host'],t['qtype'],use_edns=True)
        try: resp=dns.query.udp(q,'1.1.1.1',timeout=6)
        except Exception: resp=dns.query.tcp(q,'1.1.1.1',timeout=6)
        raw=resp.to_text(); out.update({'rcode':dns.rcode.to_text(resp.rcode()),'flags':list(resp.flags),'answer':[parse_rrset(r) for r in resp.answer],'authority':[parse_rrset(r) for r in resp.authority],'truncated':bool(resp.flags & dns.flags.TC)})
    except Exception as e: out.update({'rcode':'ERROR','error':f'{type(e).__name__}: {e}'}); raw=f'ERROR {type(e).__name__}: {e}'
    out['duration_ms']=int((time.time()-t0)*1000)
    with open(os.path.join(RAW,'1.1.1.1_email_'+MODE+'_2026-12-25.txt'),'a') as f: f.write(f'===== {ts} | {t["host"]} {t["qtype"]} | @1.1.1.1 =====\n{raw}\n')
    return out
def query_doh(t,source,endpoint,headers):
    t0=time.time(); ts=now(); out={'source':source,'key':t['key'],'qname':t['host'],'qtype':t['qtype'],'group':t['group'],'queried_at_utc':ts}; raw=''
    try:
        r=requests.get(endpoint,params={'name':t['host'],'type':t['qtype']},headers=headers,timeout=15); raw=r.text; out['http_status']=r.status_code
        try:
            j=r.json(); out['rcode']={0:'NOERROR',1:'FORMERR',2:'SERVFAIL',3:'NXDOMAIN',4:'NOTIMP',5:'REFUSED'}.get(j.get('Status'),str(j.get('Status'))); out['flags']={k:j.get(k) for k in ('TC','RD','RA','AD','CD')}; out['answer']=j.get('Answer',[]); out['authority']=j.get('Authority',[]); out['truncated']=bool(j.get('TC'))
        except Exception as e: out['parse_error']=str(e)
    except Exception as e: out.update({'rcode':'ERROR','error':f'{type(e).__name__}: {e}'}); raw=f'ERROR {type(e).__name__}: {e}'
    out['duration_ms']=int((time.time()-t0)*1000)
    with open(os.path.join(RAW,source+'_raw_email_'+MODE+'_2026-12-25.jsonl'),'a') as f: f.write(json.dumps({'ts_utc':ts,'name':t['host'],'type':t['qtype'],'http_status':out.get('http_status'),'raw_body':raw},ensure_ascii=False)+'\n')
    return out
def worker(source, fn, pf):
    with open(pf,'a') as fh:
        for i,t in enumerate(tasks,1):
            t0=time.time()
            try: out=fn(t)
            except Exception as e: out={'source':source,'key':t['key'],'qname':t['host'],'qtype':t['qtype'],'group':t['group'],'queried_at_utc':now(),'rcode':'ERROR','error':f'{type(e).__name__}: {e}'}
            fh.write(json.dumps(out,ensure_ascii=False)+'\n'); fh.flush()
            if i%25==0 or i==len(tasks):
                with open(os.path.join(BASE,'collection-email.log'),'a') as lf: lf.write(f'{now()} {MODE} {source}: {i}/{len(tasks)} last={t["host"]}\n')
            pace(t0)
def main():
    open(os.path.join(BASE,'collection-email.log'),'a').write(f'=== email {MODE} start {now()} tasks_per_source={len(tasks)} roots={len(ROOTS)} ===\n')
    hdrs={'accept':'application/dns-json','user-agent':'darksword-osint-dns/1.0 (low-rate research)'}
    pf_prefix=os.path.join(RAW, 'email-'+MODE+'-')
    ths=[threading.Thread(target=worker,args=('dig_1.1.1.1',query_dig,pf_prefix+'dig_1.1.1.1_parsed_2026-12-25.jsonl')),
         threading.Thread(target=worker,args=('doh_google',lambda t: query_doh(t,'doh_google','https://dns.google/resolve',hdrs),pf_prefix+'doh_google_parsed_2026-12-25.jsonl')),
         threading.Thread(target=worker,args=('doh_cloudflare',lambda t: query_doh(t,'doh_cloudflare','https://cloudflare-dns.com/dns-query',hdrs),pf_prefix+'doh_cloudflare_parsed_2026-12-25.jsonl'))]
    for th in ths: th.start()
    for th in ths: th.join()
    open(os.path.join(BASE,'collection-email.log'),'a').write(f'=== email {MODE} done {now()} ===\n')
if __name__=='__main__': main()
