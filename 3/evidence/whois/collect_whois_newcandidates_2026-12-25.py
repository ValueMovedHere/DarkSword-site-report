#!/usr/bin/env python3
"""Supplemental WHOIS + RDAP for new candidate roots discovered 2026-12-25."""
import json, os, re, subprocess, time, random, datetime, requests
BASE=os.path.dirname(os.path.abspath(__file__)); RAW=os.path.join(BASE,'raw'); os.makedirs(RAW,exist_ok=True)
ROOTS=['i9top.com','trx1.lol','trxusdtvip.vip','seddatat.shop','managerdata.shop','fdgdfgdgh.info','hvnxxldmzj70xcu.icu','ymxim-shd.com']
TLD2RDAP={'com':'https://rdap.verisign.com/com/v1/domain/','lol':'https://rdap.centralnic.com/lol/domain/','vip':'https://rdap.nic.vip/domain/','shop':'https://rdap.gmoregistry.net/rdap/domain/','info':'https://rdap.identitydigital.services/rdap/domain/','icu':'https://rdap.centralnic.com/icu/domain/'}
def now(): return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
def log(m):
    with open(os.path.join(BASE,'collection.log'),'a') as f: f.write(f'{now()} {m}\n')
log(f'=== new-candidates start {now()} ===')
for i,d in enumerate(ROOTS,1):
    t0=time.time(); ts=now(); rc='?'; out=''; err=''
    try:
        p=subprocess.run(['whois','--no-recursion',d], capture_output=True, text=True, timeout=15)
        rc=p.returncode; out=p.stdout; err=p.stderr
    except Exception as e:
        rc='ERR'; err=f'{type(e).__name__}: {e}'
    with open(os.path.join(RAW,d+'.whois-norec.txt'),'w') as f:
        f.write(f'# queried_at_utc={ts} domain={d} cmd=whois --no-recursion {d} rc={rc} duration_ms={int((time.time()-t0)*1000)}\n'+out+('\n--- STDERR ---\n'+err if err.strip() else ''))
    log(f'new-whois {i}/{len(ROOTS)} {d} rc={rc} dur={int((time.time()-t0)*1000)}ms len={len(out)}')
    time.sleep(max(0.0,1.0+random.uniform(0,0.35)-(time.time()-t0)))
    tld=d.rsplit('.',1)[-1]; ep=TLD2RDAP.get(tld)
    if not ep: continue
    t0=time.time(); ts=now(); url=ep+d
    try:
        r=requests.get(url, headers={'accept':'application/rdap+json, application/json','user-agent':'Mozilla/5.0 darksword-osint'}, timeout=15)
        with open(os.path.join(RAW,d+'.rdap.json'),'w') as f:
            f.write(json.dumps({'queried_at_utc':ts,'domain':d,'url':url,'http_status':r.status_code,'final_url':r.url,'body':r.text},ensure_ascii=False))
        log(f'new-rdap {i}/{len(ROOTS)} {d} http={r.status_code} dur={int((time.time()-t0)*1000)}ms')
    except Exception as e:
        log(f'new-rdap {i}/{len(ROOTS)} {d} ERROR {type(e).__name__}: {e}')
    time.sleep(max(0.0,1.0+random.uniform(0,0.35)-(time.time()-t0)))
log(f'=== new-candidates done {now()} ===')
