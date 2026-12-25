#!/usr/bin/env python3
"""Supplemental port-43 WHOIS (registry, --no-recursion) for 2026-12-25.
Covers domains whose recursive whois timed out or were not reached before the first run was stopped.
"""
import json, os, subprocess, time, random, datetime
BASE=os.path.dirname(os.path.abspath(__file__)); RAW=os.path.join(BASE,'raw')
t=json.load(open(os.path.join(BASE,'whois-targets-2026-12-25.json')))
targets=[]
for d in t['domains']:
    nm=d['domain']; p=os.path.join(RAW,nm+'.whois.txt')
    bad = (not os.path.exists(p)) or ('ERROR' in open(p).read()) or ('Interrupted' in open(p).read())
    if bad: targets.append(nm)
def now(): return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
def log(m):
    with open(os.path.join(BASE,'collection.log'),'a') as f: f.write(f'{now()} {m}\n')
log(f'=== supplement start {now()} targets={len(targets)} ===')
for i,d in enumerate(targets,1):
    t0=time.time(); ts=now(); rc='?'; out=''; err=''
    try:
        p=subprocess.run(['whois','--no-recursion',d], capture_output=True, text=True, timeout=15)
        rc=p.returncode; out=p.stdout; err=p.stderr
    except Exception as e:
        rc='ERR'; err=f'{type(e).__name__}: {e}'
    with open(os.path.join(RAW,d+'.whois-norec.txt'),'w') as f:
        f.write(f'# queried_at_utc={ts} domain={d} cmd=whois --no-recursion {d} rc={rc} duration_ms={int((time.time()-t0)*1000)}\n'+out+('\n--- STDERR ---\n'+err if err.strip() else ''))
    log(f'supp-whois {i}/{len(targets)} {d} rc={rc} dur={int((time.time()-t0)*1000)}ms len={len(out)}')
    time.sleep(max(0.0, 1.0+random.uniform(0,0.35)-(time.time()-t0)))
log(f'=== supplement done {now()} ===')
