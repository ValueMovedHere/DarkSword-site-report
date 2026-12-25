#!/usr/bin/env python3
"""Supplemental DNS collection for candidate names discovered during 2026-12-25 collection.
Sources: 1.1.1.1 direct, Google DoH, Cloudflare DoH; ~1 query/sec/source with jitter.
"""
import json, os, random, threading, time, datetime
import dns.message, dns.query, dns.rcode, requests
BASE=os.path.dirname(os.path.abspath(__file__)); RAW=os.path.join(BASE,'raw-supplement'); os.makedirs(RAW,exist_ok=True)
TARGETS=json.load(open(os.path.join(BASE,'targets-supplement-2026-12-25.json')))
TYPES=['A','AAAA','CNAME','NS','MX','TXT','SOA','CAA']
tasks=[{'host':h['name'],'group':h['group'],'key':h['name'],'type':t} for h in TARGETS['hosts'] for t in TYPES]
def now(): return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
def sleep_pace(t0, base=0.9): time.sleep(max(0.0, base+random.uniform(0,0.3)-(time.time()-t0)))
def parse_rrset(rrset): return {'name':rrset.name.to_text(),'type':dns.rdatatype.to_text(rrset.rdtype),'ttl':rrset.ttl,'records':[r.to_text() for r in rrset]}
def query_dig(task):
    name,rtype=task['host'],task['type']; t0=time.time(); ts=now()
    out={'source':'dig_1.1.1.1','key':task['key'],'qname':name,'qtype':rtype,'group':task['group'],'queried_at_utc':ts}
    raw=''
    try:
        q=dns.message.make_query(name,rtype,use_edns=True)
        try: resp=dns.query.udp(q,'1.1.1.1',timeout=6)
        except Exception: resp=dns.query.tcp(q,'1.1.1.1',timeout=6)
        raw=resp.to_text()
        out.update({'rcode':dns.rcode.to_text(resp.rcode()),'flags':list(resp.flags),'answer':[parse_rrset(r) for r in resp.answer],'authority':[parse_rrset(r) for r in resp.authority],'additional_count':len(resp.additional),'truncated':bool(resp.flags & dns.flags.TC)})
    except Exception as e:
        out.update({'rcode':'ERROR','error':f'{type(e).__name__}: {e}'}); raw=f'ERROR {type(e).__name__}: {e}'
    out['duration_ms']=int((time.time()-t0)*1000)
    with open(os.path.join(RAW,'1.1.1.1_supplement_2026-12-25.txt'),'a') as f: f.write(f'===== {ts} | {name} {rtype} | @1.1.1.1 =====\n{raw}\n')
    return out
def query_doh(task, source, endpoint, headers):
    name,rtype=task['host'],task['type']; t0=time.time(); ts=now()
    out={'source':source,'key':task['key'],'qname':name,'qtype':rtype,'group':task['group'],'queried_at_utc':ts}
    raw=''
    try:
        r=requests.get(endpoint,params={'name':name,'type':rtype},headers=headers,timeout=15); raw=r.text; out['http_status']=r.status_code
        try:
            j=r.json(); out['rcode']={0:'NOERROR',1:'FORMERR',2:'SERVFAIL',3:'NXDOMAIN',4:'NOTIMP',5:'REFUSED'}.get(j.get('Status'),str(j.get('Status')))
            out['flags']={k:j.get(k) for k in ('TC','RD','RA','AD','CD')}; out['answer']=j.get('Answer',[]); out['authority']=j.get('Authority',[]); out['comment']=j.get('Comment'); out['truncated']=bool(j.get('TC'))
        except Exception as e: out['parse_error']=f'{type(e).__name__}: {e}'
    except Exception as e:
        out.update({'rcode':'ERROR','error':f'{type(e).__name__}: {e}'}); raw=f'ERROR {type(e).__name__}: {e}'
    out['duration_ms']=int((time.time()-t0)*1000)
    with open(os.path.join(RAW,source+'_raw_supplement_2026-12-25.jsonl'),'a') as f: f.write(json.dumps({'ts_utc':ts,'name':name,'type':rtype,'http_status':out.get('http_status'),'raw_body':raw},ensure_ascii=False)+'\n')
    return out
def worker(source, fn, parsed_file):
    with open(parsed_file,'a') as pf:
        for i,task in enumerate(tasks,1):
            t0=time.time()
            try: out=fn(task)
            except Exception as e: out={'source':source,'key':task['key'],'qname':task['host'],'qtype':task['type'],'group':task['group'],'queried_at_utc':now(),'rcode':'ERROR','error':f'{type(e).__name__}: {e}'}
            pf.write(json.dumps(out,ensure_ascii=False)+'\n'); pf.flush()
            if i%50==0 or i==len(tasks):
                with open(os.path.join(BASE,'collection-supplement.log'),'a') as lf: lf.write(f'{now()} {source}: {i}/{len(tasks)} last={task["host"]} {task["type"]} rcode={out.get("rcode")}\n')
            sleep_pace(t0)
def main():
    open(os.path.join(BASE,'collection-supplement.log'),'a').write(f'=== supplement start {now()} tasks_per_source={len(tasks)} ===\n')
    hdrs={'accept':'application/dns-json','user-agent':'darksword-osint-dns/1.0 (low-rate research)'}
    ths=[threading.Thread(target=worker,args=('dig_1.1.1.1',query_dig,os.path.join(RAW,'dig_1.1.1.1_parsed_supplement_2026-12-25.jsonl'))),
         threading.Thread(target=worker,args=('doh_google',lambda t: query_doh(t,'doh_google','https://dns.google/resolve',hdrs),os.path.join(RAW,'doh_google_parsed_supplement_2026-12-25.jsonl'))),
         threading.Thread(target=worker,args=('doh_cloudflare',lambda t: query_doh(t,'doh_cloudflare','https://cloudflare-dns.com/dns-query',hdrs),os.path.join(RAW,'doh_cloudflare_parsed_supplement_2026-12-25.jsonl')))]
    for th in ths: th.start()
    for th in ths: th.join()
    open(os.path.join(BASE,'collection-supplement.log'),'a').write(f'=== supplement done {now()} ===\n')
if __name__=='__main__': main()
