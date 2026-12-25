#!/usr/bin/env python3
"""IP / ASN / reverse-IP recon for DarkSword report, 2026-12-25.
Sources: Team Cymru whois, ipinfo.io, ip-api.com batch, Shodan InternetDB, RIPEstat, reverse DNS (1.1.1.1 direct).
Rate ~1 request/sec per source with small jitter.
"""
import json, os, random, re, subprocess, sys, threading, time, datetime
import requests

BASE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(BASE, 'raw'); os.makedirs(RAW, exist_ok=True)
IPS_FILE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(BASE, 'initial-known-ips-2026-12-25.json')
IPS = json.load(open(IPS_FILE))
RUN_TAG = sys.argv[2] if len(sys.argv) > 2 else 'run1'

def now(): return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
def log(msg):
    with open(os.path.join(BASE,'collection.log'),'a') as f: f.write(f'{now()} {msg}\n')
def pace(t0, base=0.9):
    time.sleep(max(0.0, base + random.uniform(0,0.3) - (time.time()-t0)))

HDRS = {'user-agent':'darksword-osint-ip/1.0 (low-rate research)'}

def run_cmd(cmd, timeout=20):
    t0=time.time()
    try:
        p=subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr, int((time.time()-t0)*1000)
    except Exception as e:
        return 'ERR', '', f'{type(e).__name__}: {e}', int((time.time()-t0)*1000)

def worker_cymru_ptr():
    for i,ip in enumerate(IPS,1):
        t0=time.time(); ts=now()
        rc,out,err,dur=run_cmd(['whois','-h','whois.cymru.com',f' -v {ip}'])
        with open(os.path.join(RAW, ip+'.cymru.txt'),'w') as f:
            f.write(f'# queried_at_utc={ts} cmd=whois -h whois.cymru.com " -v {ip}" rc={rc} duration_ms={dur}\n{out}\n{err}')
        log(f'cymru {i}/{len(IPS)} {ip} rc={rc} dur={dur}ms')
        pace(t0)
        t0=time.time(); ts=now()
        rc,out,err,dur=run_cmd(['dig','+time=3','+tries=1','@1.1.1.1','-x',ip,'+noall','+answer','+authority','+comments'])
        with open(os.path.join(RAW, ip+'.ptr.dig.txt'),'w') as f:
            f.write(f'# queried_at_utc={ts} cmd=dig @1.1.1.1 -x {ip}\n{out}\n{err}')
        log(f'ptr {i}/{len(IPS)} {ip} rc={rc} dur={dur}ms')
        pace(t0)

def worker_http(name, url_fn, fname_fn, method='json'):
    for i,ip in enumerate(IPS,1):
        t0=time.time(); ts=now()
        url=url_fn(ip)
        try:
            r=requests.get(url, headers=HDRS, timeout=15)
            body=r.text
            with open(os.path.join(RAW, fname_fn(ip)),'w') as f:
                f.write(f'# queried_at_utc={ts} url={url} http_status={r.status_code}\n{body}')
            log(f'{name} {i}/{len(IPS)} {ip} http={r.status_code}')
        except Exception as e:
            with open(os.path.join(RAW, fname_fn(ip)),'w') as f:
                f.write(f'# queried_at_utc={ts} url={url} error={type(e).__name__}: {e}\n')
            log(f'{name} {i}/{len(IPS)} {ip} ERROR {type(e).__name__}')
        pace(t0)

def main():
    log(f'=== start {now()} {RUN_TAG} ips={len(IPS)} ===')
    json.dump({'generated_utc':now(),'run':RUN_TAG,'source_file':IPS_FILE,'ips':IPS}, open(os.path.join(BASE,f'ip-targets-{RUN_TAG}-2026-12-25.json'),'w'), indent=1)
    threads=[
      threading.Thread(target=worker_cymru_ptr),
      threading.Thread(target=worker_http,args=('ipinfo', lambda ip: f'https://ipinfo.io/{ip}/json', lambda ip: ip+'.ipinfo.json')),
      threading.Thread(target=worker_http,args=('internetdb', lambda ip: f'https://internetdb.shodan.io/{ip}', lambda ip: ip+'.internetdb.json')),
      threading.Thread(target=worker_http,args=('ripestat', lambda ip: f'https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}', lambda ip: ip+'.ripestat.json')),
    ]
    for th in threads: th.start()
    for th in threads: th.join()
    # ip-api batch (one request)
    ts=now()
    try:
        r=requests.post('http://ip-api.com/batch?fields=status,message,query,country,regionName,city,isp,org,as,asname,reverse,mobile,proxy,hosting', json=IPS, headers=HDRS, timeout=25)
        with open(os.path.join(RAW, f'ip-api-batch-{RUN_TAG}.json'),'w') as f:
            f.write(f'# queried_at_utc={ts} url=http://ip-api.com/batch http_status={r.status_code}\n{r.text}')
        log(f'ip-api batch http={r.status_code} len={len(r.text)}')
    except Exception as e:
        log(f'ip-api batch ERROR {type(e).__name__}: {e}')
    log(f'=== done {now()} {RUN_TAG} ===')

if __name__=='__main__': main()
