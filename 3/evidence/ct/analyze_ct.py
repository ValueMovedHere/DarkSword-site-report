#!/usr/bin/env python3
# CT analysis for DarkSword 2026-12-25 collection. Reads 2/ct, 3/evidence/ct/*; writes derived JSON/CSV.
import json, glob, os, re, csv, base64, hashlib, subprocess
from collections import defaultdict

SNAP = '2026-12-24T05:45:00Z'
BASE = '3/evidence/ct'
OUT = os.path.join(BASE, 'derived')
os.makedirs(OUT, exist_ok=True)

def load(f):
    try:
        d = json.load(open(f))
        return d if isinstance(d, list) else None
    except Exception:
        return None

def apex_of(name):
    name = name.lower().lstrip('*.')
    parts = name.split('.')
    if len(parts) >= 3 and parts[-2] in ('com','net','org','gov','edu','co') and len(parts[-1]) == 2:
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:]) if len(parts) >= 2 else name

# --- baseline ---
base_ct = {}
base_names = set()
base_domains = set()
for f in sorted(glob.glob('2/ct/*.json')):
    d = load(f)
    if d is None: continue
    dom = os.path.basename(f)[:-5]
    base_domains.add(dom)
    base_ct[dom] = {x.get('id') for x in d}
    for x in d:
        for n in (x.get('dns_names') or []): base_names.add(n.lower())
# 0/ historical crt.sh JSON
for f in glob.glob('0/*.json'):
    d = load(f)
    if d is None: continue
    for x in d:
        for n in (x.get('name_value') or '').split('\n'):
            if n.strip(): base_names.add(n.strip().lower())
# iocs / adjacent / dns / delivery text files: harvest host-like tokens
known_text_domains = set()
for f in ['2/iocs-2026-12-24.csv','2/adjacent-deployments-2026-12-24.csv','2/delivery-mapping-2026-12-24.txt','2/new_certs-2026-12-24.csv','2/dns-2026-12-24.txt','2/whois-2026-12-24.txt']:
    if not os.path.exists(f): continue
    txt = open(f, errors='ignore').read()
    for m in re.findall(r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|icu|cc|shop|top|vip|xyz|cn|me|bet|ca|io|info|online|live|app|club|site|pro|lol|cfd|store|link|click|ml|gd|dk|ke|gh|ie|lu|lv|my|cz|pl|ru|su|biz|co|dev|cloud|space|website|host|press|world|today|life|fun|pw|tk|ga|gq)\b', txt, re.I):
        known_text_domains.add(m.lower())
known_names = base_names | known_text_domains

# --- new full-domain Cert Spotter ---
new_full = {}
all_new_certs = []  # (domain, cert dict, source)
for f in sorted(glob.glob('3/evidence/ct/certspotter/*.json')):
    b = os.path.basename(f)
    if b.startswith('test'): continue
    d = load(f)
    if d is None: continue
    dom = b[:-5]
    new_full[dom] = d
    for x in d: all_new_certs.append((dom, x, 'certspotter_full'))

# --- new single-hostname Cert Spotter ---
new_single = defaultdict(dict)  # domain -> id->cert
for f in sorted(glob.glob('3/evidence/ct/certspotter-single/*.json')):
    b = os.path.basename(f)
    if b.startswith('test'): continue
    d = load(f)
    if d is None: continue
    if b.endswith('.certder.json'): dom = b[:-len('.certder.json')]
    else: dom = b[:-5]
    for x in d:
        new_single[dom][x['id']] = x
        all_new_certs.append((dom, x, 'certspotter_single'))

# --- crt.sh historical ---
crt = {}
for f in sorted(glob.glob('3/evidence/ct/crtsh/*.json')):
    b = os.path.basename(f)
    if b.startswith('test'): continue
    d = load(f)
    if d is None: continue
    dom = b[:-5]
    crt[dom] = d

# --- per-domain analysis ---
domains = sorted(set(new_full) | set(new_single) | {d for d in crt})
domain_rows = []
for dom in domains:
    certs = {}  # cert_sha256 -> cert dict (prefer certder version)
    for x in new_full.get(dom, []):
        certs[x['cert_sha256']] = x
    for mid, x in new_single.get(dom, {}).items():
        if x.get('cert_der'): certs[x['cert_sha256']] = x
        else: certs.setdefault(x['cert_sha256'], x)
    # if arpx domain queried via single host that is subdomain (e.g. admin.ayxpg.com), merge into apex group? keep separate but also aggregate
    if not certs and dom not in crt: continue
    cs = sorted(certs.values(), key=lambda x: x.get('not_before',''))
    newc = [x for x in cs if x.get('not_before','') >= SNAP]
    names = sorted({n.lower() for x in cs for n in (x.get('dns_names') or [])})
    new_names = sorted(n for n in names if n not in known_names)
    issuers = sorted({(x.get('issuer') or {}).get('name','') for x in cs})
    cr = crt.get(dom, [])
    crt_names = sorted({n.strip().lower() for r in cr for n in (r.get('name_value') or '').split('\n') if n.strip()})
    crt_new_names = [n for n in crt_names if n not in known_names and n not in names]
    crt_unique = {}
    for r in cr: crt_unique.setdefault(r.get('serial_number'), r)
    crt_before = sorted(r.get('not_before','') for r in cr if r.get('not_before'))
    row = {
        'domain': dom,
        'in_2ct_baseline': dom in base_domains,
        'certspotter_count': len(cs),
        'certspotter_new_since_snapshot': len(newc),
        'certspotter_earliest_not_before': cs[0].get('not_before') if cs else None,
        'certspotter_latest_not_before': cs[-1].get('not_before') if cs else None,
        'certspotter_issuers': issuers,
        'certspotter_sans': names,
        'new_names_not_in_baseline': new_names,
        'crt_rows': len(cr),
        'crt_unique_serials': len(crt_unique),
        'crt_earliest': crt_before[0] if crt_before else None,
        'crt_latest': crt_before[-1] if crt_before else None,
        'crt_names': crt_names,
        'crt_names_not_in_certspotter_or_baseline': crt_new_names,
        'new_certs': [{'id': x['id'], 'cert_sha256': x['cert_sha256'], 'not_before': x.get('not_before'), 'not_after': x.get('not_after'), 'issuer': (x.get('issuer') or {}).get('name'), 'dns_names': x.get('dns_names')} for x in newc],
        'all_sans_with_id': names,
    }
    domain_rows.append(row)

# --- global new names not in baseline (from all Certs + crt) ---
all_names = set()
name_meta = defaultdict(lambda: {'sources': set(), 'certs': set()})
for dom, x, src in all_new_certs:
    for n in (x.get('dns_names') or []):
        n = n.lower(); all_names.add(n); name_meta[n]['sources'].add(src); name_meta[n]['certs'].add(x.get('cert_sha256'))
for dom, d in crt.items():
    for r in d:
        for n in (r.get('name_value') or '').split('\n'):
            n = n.strip().lower()
            if n: all_names.add(n); name_meta[n]['sources'].add('crtsh')
unknown_names = sorted(n for n in all_names if n not in known_names)

# --- cross-domain cert clusters ---
by_sha = defaultdict(lambda: {'domains': set(), 'sans': set(), 'not_before': None, 'issuer': None, 'ids': set(), 'source': set()})
for dom, x, src in all_new_certs:
    s = x.get('cert_sha256'); e = by_sha[s]
    e['domains'].add(dom); e['sans'].update(n.lower() for n in (x.get('dns_names') or [])); e['not_before'] = x.get('not_before'); e['issuer'] = (x.get('issuer') or {}).get('name'); e['ids'].add(x.get('id')); e['source'].add(src)
clusters = []
for s, e in by_sha.items():
    aps = sorted({apex_of(n) for n in e['sans']})
    if len(aps) > 1:
        clusters.append({'cert_sha256': s, 'not_before': e['not_before'], 'issuer': e['issuer'], 'apexes': aps, 'sans': sorted(e['sans']), 'ids': sorted(e['ids']), 'sources': sorted(e['source'])})
clusters.sort(key=lambda c: (c['not_before'] or '', c['cert_sha256']))

# --- new certs since snapshot ---
new_certs = []
seen = set()
for dom, x, src in all_new_certs:
    if x.get('not_before','') >= SNAP and (dom, x.get('cert_sha256')) not in seen:
        seen.add((dom, x.get('cert_sha256')))
        new_certs.append({'queried_domain': dom, 'source': src, 'id': x.get('id'), 'cert_sha256': x.get('cert_sha256'), 'not_before': x.get('not_before'), 'not_after': x.get('not_after'), 'issuer': (x.get('issuer') or {}).get('name'), 'dns_names': x.get('dns_names')})
new_certs.sort(key=lambda r: (r['not_before'], r['cert_sha256']))

json.dump({'generated_at_utc': '2026-12-25T16:0xZ', 'snapshot_cut': SNAP, 'domain_rows': domain_rows, 'new_certs_since_snapshot': new_certs, 'cross_domain_certs': clusters, 'unknown_names': unknown_names}, open(os.path.join(OUT,'ct-all-2026-12-25.json'),'w'), indent=2)
with open(os.path.join(OUT,'new_certs_since_2026-12-24T0545Z.csv'),'w',newline='') as fh:
    w = csv.writer(fh); w.writerow(['queried_domain','not_before_utc','not_after_utc','issuer','dns_names','certspotter_id','cert_sha256','source'])
    for r in new_certs: w.writerow([r['queried_domain'], r['not_before'], r['not_after'], r['issuer'], ';'.join(r['dns_names'] or []), r['id'], r['cert_sha256'], r['source']])
with open(os.path.join(OUT,'new_names_not_in_baseline.csv'),'w',newline='') as fh:
    w = csv.writer(fh); w.writerow(['name','sources','n_certs'])
    for n in unknown_names: w.writerow([n, ';'.join(sorted(name_meta[n]['sources'])), len(name_meta[n]['certs'])])
with open(os.path.join(OUT,'cross_domain_certs.csv'),'w',newline='') as fh:
    w = csv.writer(fh); w.writerow(['not_before_utc','issuer','apexes','san_names','cert_sha256','certspotter_ids'])
    for c in clusters: w.writerow([c['not_before'], c['issuer'], ';'.join(c['apexes']), ';'.join(c['sans']), c['cert_sha256'], ';'.join(str(i) for i in c['ids'])])

print('domain rows:', len(domain_rows))
print('new certs since snapshot:', len(new_certs))
for r in new_certs: print('  NEW', r['queried_domain'], r['not_before'], r['not_after'], r['issuer'], r['dns_names'], r['id'], r['cert_sha256'][:16])
print('unknown names not in baseline:', len(unknown_names))
for n in unknown_names: print('  NAME', n, sorted(name_meta[n]['sources']), len(name_meta[n]['certs']))
print('cross-domain cert clusters:', len(clusters))
for c in clusters: print('  CLUSTER', c['not_before'], c['issuer'], '|', ';'.join(c['apexes']), '|', ';'.join(c['sans'])[:200])

# crt.sh staleness summary
late = [(d, max((r.get('not_before','') for r in rows), default='')) for d, rows in crt.items() if rows]
late.sort(key=lambda x: x[1], reverse=True)
print('crt.sh latest not_before by domain (top 12):', late[:12])
print('crt.sh domains empty/absent:', sorted(set(domains)-set(d for d in crt if crt[d])))