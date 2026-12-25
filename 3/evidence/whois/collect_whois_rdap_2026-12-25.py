#!/usr/bin/env python3
"""WHOIS (port 43) + RDAP collection for DarkSword site report, 2026-12-25.
Rate limit ~1 request/sec per service with small jitter.
Raw evidence: 3/evidence/whois/raw/<domain>.whois.txt and .rdap.json
"""
import json, os, random, subprocess, threading, time, datetime
import requests

BASE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(BASE, 'raw'); os.makedirs(RAW, exist_ok=True)
ROOTS = {
 'tracked_main': ['37ole7no82xtgse.icu','ryh0o60i5lem3xs.icu','kjd-ptd.com','dzhkfz.cn','hsykfz.cn','shebvb.cn','zxcmnbd.top','wewrt.top','ajhsftee.top','sddfgth.top','wtyubz.top','hsylc888.com','baoz3.top','dkj84dkfgljf74.vip','gepvh.com','99vv89.com','99vv82.com','qyul30.com','99jj16.com','qyl0016.com','99re.me','zgg77.com'],
 'jin2': ['jx9adrpc5z8094di7.net','kfsdljlows.com','unlockbrieff.com','coinexbig.com','kklinkedin.com','linkedin5.com','test6688.net','mncs01.com','sfdflkjjsklfjskdf.icu','walletc.me'],
 'adjacent': ['scriptcachehub.com','cloudfff.com','typescripthub.com','woyao1688.top','auuabuub.top','9ncqaz4ofzqaup7.icu','f3dlvbk5edo5s57.icu','0nfbrjhtnxogiho.icu','supleaderkim.click','asdf3.xyz','trxusdtvip.com','seddatao.shop','solidgatedomain.com','abcmakemoney8.com','cbo38.org','ayxpg.com'],
 'context': ['zqykfz.cn','gklate.cn'],
}
TLD2RDAP = {
 'com':'https://rdap.verisign.com/com/v1/domain/',
 'net':'https://rdap.verisign.com/net/v1/domain/',
 'icu':'https://rdap.centralnic.com/icu/domain/',
 'xyz':'https://rdap.centralnic.com/xyz/domain/',
 'top':'https://rdap.zdnsgtld.com/top/domain/',
 'vip':'https://rdap.nic.vip/domain/',
 'click':'https://rdap.registry.click/rdap/domain/',
 'shop':'https://rdap.gmoregistry.net/rdap/domain/',
 'me':'https://rdap.identitydigital.services/rdap/domain/',
 'org':'https://rdap.publicinterestregistry.org/rdap/domain/',
}
def now(): return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
def log(msg):
    with open(os.path.join(BASE,'collection.log'),'a') as f: f.write(f'{now()} {msg}\n')

def whois_worker(domains):
    for i,d in enumerate(domains,1):
        t0=time.time(); ts=now()
        try:
            p=subprocess.run(['whois', d], capture_output=True, text=True, timeout=25)
            raw=p.stdout + ('\n--- STDERR ---\n'+p.stderr if p.stderr.strip() else '')
            rc=p.returncode
        except Exception as e:
            raw=f'ERROR {type(e).__name__}: {e}'; rc='ERR'
        with open(os.path.join(RAW, d+'.whois.txt'),'w') as f:
            f.write(f'# queried_at_utc={ts} domain={d} cmd=whois {d} rc={rc} duration_ms={int((time.time()-t0)*1000)}\n'+raw)
        log(f'whois {i}/{len(domains)} {d} rc={rc} dur={int((time.time()-t0)*1000)}ms')
        time.sleep(max(0.0, 1.0+random.uniform(0,0.4)-(time.time()-t0)))

def rdap_worker(domains):
    hdrs={'accept':'application/rdap+json, application/json','user-agent':'darksword-osint-whois/1.0 (low-rate research)'}
    for i,d in enumerate(domains,1):
        tld=d.rsplit('.',1)[-1]
        ep=TLD2RDAP.get(tld)
        t0=time.time(); ts=now()
        if not ep:
            with open(os.path.join(RAW, d+'.rdap.json'),'w') as f:
                json.dump({'queried_at_utc':ts,'domain':d,'note':'no RDAP endpoint mapped (registry uses port-43 WHOIS only, e.g. .cn)'},f,indent=1)
            log(f'rdap {i}/{len(domains)} {d} skipped-no-endpoint')
            time.sleep(max(0.0, 1.0+random.uniform(0,0.4)-(time.time()-t0)))
            continue
        url=ep+d
        try:
            r=requests.get(url, headers=hdrs, timeout=18, allow_redirects=True)
            body=r.text
            with open(os.path.join(RAW, d+'.rdap.json'),'w') as f:
                f.write(json.dumps({'queried_at_utc':ts,'domain':d,'url':url,'http_status':r.status_code,'final_url':r.url,'body':body},ensure_ascii=False))
            log(f'rdap {i}/{len(domains)} {d} http={r.status_code} dur={int((time.time()-t0)*1000)}ms')
        except Exception as e:
            with open(os.path.join(RAW, d+'.rdap.json'),'w') as f:
                json.dump({'queried_at_utc':ts,'domain':d,'url':url,'error':f'{type(e).__name__}: {e}'},f,indent=1)
            log(f'rdap {i}/{len(domains)} {d} ERROR {type(e).__name__}')
        time.sleep(max(0.0, 1.0+random.uniform(0,0.4)-(time.time()-t0)))

def main():
    domains=[]; groupmap={}
    for g,ds in ROOTS.items():
        for d in ds:
            if d not in groupmap:
                domains.append(d); groupmap[d]=g
    json.dump({'generated_utc':now(),'domains':[{'domain':d,'group':groupmap[d]} for d in domains],'rdap_endpoints':TLD2RDAP}, open(os.path.join(BASE,'whois-targets-2026-12-25.json'),'w'), indent=1)
    log(f'=== start {now()} domains={len(domains)} whois+rdap ===')
    # fetch IANA bootstrap for provenance
    try:
        r=requests.get('https://data.iana.org/rdap/dns.json', timeout=15, headers={'user-agent':'darksword-osint-whois/1.0'})
        open(os.path.join(BASE,'iana-rdap-bootstrap-2026-12-25.json'),'wb').write(r.content)
    except Exception as e:
        log(f'iana bootstrap error {e}')
    tw=threading.Thread(target=whois_worker,args=(domains,)); tr=threading.Thread(target=rdap_worker,args=(domains,))
    tw.start(); tr.start(); tw.join(); tr.join()
    log(f'=== done {now()} ===')

if __name__=='__main__': main()
