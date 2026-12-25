#!/usr/bin/env python3
"""DNS collection for DarkSword site report (2026-12-25).
Sources: direct UDP DNS to 1.1.1.1, Google DoH JSON, Cloudflare DoH JSON.
Rate limit: ~1 query/sec per source with small jitter (0.9-1.2s spacing).
Writes raw evidence and parsed JSONL incrementally; combines at end.
"""
import json, os, random, sys, threading, time, datetime
import dns.message, dns.query, dns.rcode
import requests

BASE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(BASE, 'raw')
os.makedirs(RAW, exist_ok=True)
TARGETS = json.load(open(os.path.join(BASE, 'targets-2026-12-25.json')))
TYPES = ['A', 'AAAA', 'CNAME', 'NS', 'MX', 'TXT', 'SOA', 'CAA']

tasks = []
for h in TARGETS['hosts']:
    for t in TYPES:
        tasks.append({'host': h['name'], 'group': h['group'], 'type': t, 'key': h['name']})
for ip, ptr in [('3.0.239.81', '81.239.0.3.in-addr.arpa'), ('54.254.139.54', '54.139.254.54.in-addr.arpa')]:
    tasks.append({'host': ptr, 'group': 'c2_infra_ptr', 'type': 'PTR', 'key': ip})

def now_utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

def sleep_pace(t0, base=0.9):
    elapsed = time.time() - t0
    time.sleep(max(0.0, base + random.uniform(0.0, 0.3) - elapsed))

def parse_rrset(rrset):
    return {
        'name': rrset.name.to_text(),
        'type': dns.rdatatype.to_text(rrset.rdtype),
        'ttl': rrset.ttl,
        'records': [r.to_text() for r in rrset],
    }

def query_dig(task):
    name, rtype = task['host'], task['type']
    t0 = time.time()
    ts = now_utc()
    out = {'source': 'dig_1.1.1.1', 'key': task['key'], 'qname': name, 'qtype': rtype,
           'group': task['group'], 'queried_at_utc': ts}
    raw_text = ''
    try:
        q = dns.message.make_query(name, rtype, use_edns=True)
        try:
            resp = dns.query.udp(q, '1.1.1.1', timeout=6)
        except Exception:
            resp = dns.query.tcp(q, '1.1.1.1', timeout=6)
        raw_text = resp.to_text()
        out.update({
            'rcode': dns.rcode.to_text(resp.rcode()),
            'flags': list(resp.flags),
            'answer': [parse_rrset(r) for r in resp.answer],
            'authority': [parse_rrset(r) for r in resp.authority],
            'additional_count': len(resp.additional),
            'truncated': bool(resp.flags & dns.flags.TC),
        })
    except Exception as e:
        out.update({'rcode': 'ERROR', 'error': f'{type(e).__name__}: {e}'})
        raw_text = f'ERROR {type(e).__name__}: {e}'
    out['duration_ms'] = int((time.time() - t0) * 1000)
    raw = f'===== {ts} | {name} {rtype} | @1.1.1.1 =====\n{raw_text}\n'
    with open(os.path.join(RAW, '1.1.1.1_2026-12-25.txt'), 'a') as f:
        f.write(raw)
    return out

def query_doh(task, source, endpoint, headers):
    name, rtype = task['host'], task['type']
    t0 = time.time()
    ts = now_utc()
    out = {'source': source, 'key': task['key'], 'qname': name, 'qtype': rtype,
           'group': task['group'], 'queried_at_utc': ts}
    raw = ''
    try:
        r = requests.get(endpoint, params={'name': name, 'type': rtype}, headers=headers, timeout=15)
        raw = r.text
        out['http_status'] = r.status_code
        try:
            j = r.json()
            out['rcode'] = {0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED'}.get(j.get('Status'), str(j.get('Status')))
            out['flags'] = {k: j.get(k) for k in ('TC', 'RD', 'RA', 'AD', 'CD')}
            out['answer'] = j.get('Answer', [])
            out['authority'] = j.get('Authority', [])
            out['comment'] = j.get('Comment')
            out['truncated'] = bool(j.get('TC'))
        except Exception as e:
            out['parse_error'] = f'{type(e).__name__}: {e}'
    except Exception as e:
        out.update({'rcode': 'ERROR', 'error': f'{type(e).__name__}: {e}'})
        raw = f'ERROR {type(e).__name__}: {e}'
    out['duration_ms'] = int((time.time() - t0) * 1000)
    with open(os.path.join(RAW, source + '_raw_2026-12-25.jsonl'), 'a') as f:
        f.write(json.dumps({'ts_utc': ts, 'name': name, 'type': rtype, 'http_status': out.get('http_status'), 'raw_body': raw}, ensure_ascii=False) + '\n')
    return out

def worker(source, fn, parsed_file):
    log = open(os.path.join(BASE, 'collection.log'), 'a')
    with open(parsed_file, 'a') as pf:
        for i, task in enumerate(tasks, 1):
            t0 = time.time()
            try:
                out = fn(task)
            except Exception as e:
                out = {'source': source, 'key': task['key'], 'qname': task['host'], 'qtype': task['type'],
                       'group': task['group'], 'queried_at_utc': now_utc(), 'rcode': 'ERROR', 'error': f'{type(e).__name__}: {e}'}
            pf.write(json.dumps(out, ensure_ascii=False) + '\n')
            pf.flush()
            if i % 50 == 0 or i == len(tasks):
                msg = f'{now_utc()} {source}: {i}/{len(tasks)} last={task["host"]} {task["type"]} rcode={out.get("rcode")}\n'
                log.write(msg); log.flush()
            sleep_pace(t0)
    log.close()

def main():
    open(os.path.join(BASE, 'collection.log'), 'a').write(f'=== start {now_utc()} tasks_per_source={len(tasks)} sources=3 ===\n')
    hdrs = {'accept': 'application/dns-json', 'user-agent': 'darksword-osint-dns/1.0 (low-rate research)'}
    threads = [
        threading.Thread(target=worker, args=('dig_1.1.1.1', query_dig, os.path.join(RAW, 'dig_1.1.1.1_parsed_2026-12-25.jsonl'))),
        threading.Thread(target=worker, args=('doh_google', lambda t: query_doh(t, 'doh_google', 'https://dns.google/resolve', hdrs), os.path.join(RAW, 'doh_google_parsed_2026-12-25.jsonl'))),
        threading.Thread(target=worker, args=('doh_cloudflare', lambda t: query_doh(t, 'doh_cloudflare', 'https://cloudflare-dns.com/dns-query', hdrs), os.path.join(RAW, 'doh_cloudflare_parsed_2026-12-25.jsonl'))),
    ]
    for th in threads: th.start()
    for th in threads: th.join()
    # combine
    combined = {}
    for src_file in ['dig_1.1.1.1_parsed_2026-12-25.jsonl', 'doh_google_parsed_2026-12-25.jsonl', 'doh_cloudflare_parsed_2026-12-25.jsonl']:
        p = os.path.join(RAW, src_file)
        if not os.path.exists(p): continue
        for line in open(p):
            try: rec = json.loads(line)
            except Exception: continue
            key = rec['key']; qt = rec['qtype']; src = rec['source']
            combined.setdefault(key, {'qtype': qt, 'group': rec['group'], 'sources': {}})[ 'sources' ][src] = rec
    outpath = os.path.join(BASE, 'dns-raw-observations-2026-12-25.json')
    json.dump({'generated_utc': now_utc(), 'tasks_per_source': len(tasks), 'records': combined}, open(outpath, 'w'), indent=1, ensure_ascii=False)
    open(os.path.join(BASE, 'collection.log'), 'a').write(f'=== done {now_utc()} combined={len(combined)} ===\n')

if __name__ == '__main__':
    main()
