#!/usr/bin/env python3
"""Build consolidated request log, payload manifest CSV and SHA256SUMS for task-5.
Uses only locally saved evidence; no network."""
import csv, glob, hashlib, json, os, re
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE = os.path.dirname(os.path.dirname(os.path.dirname(ROOT)))
def sha256(path):
    h = hashlib.sha256()
    with open(path,'rb') as f:
        for c in iter(lambda: f.read(1<<20), b''): h.update(c)
    return h.hexdigest()
def rel(p): return os.path.relpath(p, ROOT)
records = json.load(open(os.path.join(ROOT,'requests-2026-12-25.json')))
records.sort(key=lambda r: r['timestamp_start_utc'])
# canonical JSONL
with open(os.path.join(ROOT,'requests-2026-12-25.jsonl'),'w') as f:
    for r in records: f.write(json.dumps(r, sort_keys=True)+'\n')
# baseline map: body relative path suffix -> (baseline file, status note)
BASE = {
 'weifile.html': ('2/samples/weifile_O.E.KI_2026-12-24.html', 'matches 2/samples current; differs from 0/weifile.html (telemetry /log.html -> /hit?k=html&#c=)'),
 'frame.html': ('2/samples/jin2_frame_2026-09-11.html', 'shared frame.html; identical to 2/samples/jin2_frame (also used by J.I.N2)'),
 'frame_c_O.E.KI.html': ('2/samples/jin2_frame_2026-09-11.html', 'frame.html with ?c=O.E.KI; byte-identical to plain frame.html'),
 'rce_loader.js': ('0/rce_loader.js', 'unchanged vs 0 baseline'),
 'rce_module.js': ('0/rce_module.js', 'unchanged vs 0 baseline'),
 'rce_worker_18.4.js': ('2/samples/rce_worker_18.4.js', 'unchanged vs 2/samples (new in 2026-12-24 refresh)'),
 'rce_worker_18.6.js': ('0/rce_worker_18.6.js', 'unchanged vs 0 baseline'),
 'rce_worker_18.7.js': ('0/rce_worker_18.7.js', 'unchanged vs 0 baseline'),
 'rce_module_18.6.js': ('2/samples/rce_module_18.6.js', 'unchanged stub vs 2/samples'),
 'rce_module_18.7.js': ('2/samples/rce_module_18.7.js', 'unchanged stub vs 2/samples'),
 'pe_worker.js': ('2/samples/pe_worker_2026-12-23.js', 'matches 2/samples current (2026-12-23 build); differs from 0/pe_worker.js by one imToken WAR_SANDBOX_SPECS record'),
 'weifile_index.js': ('0/index.js', 'unchanged vs 0/index.js; served under /channel/O.E.KI/weifile/index.js'),
 'sbx0_main_18.4.js': ('', 'NEW: not present in 0/ or 2/samples; referenced by rce_worker_18.4/18.6/18.7 getJS(/sbx0_main_18.4.js)'),
 'sbx1_main.js': ('', 'NEW: not present in 0/ or 2/samples; referenced by sbx0_main_18.4.js getJS(/sbx1_main.js)'),
 'index_root.js': ('', 'HTTP 404 (nginx default body); root /index.js not served'),
 't_root.js': ('', 'HTTP 404; root /t.js not served'),
 'weifile_t.js': ('', 'HTTP 404; /channel/O.E.KI/weifile/t.js not served'),
 'nextchain_index.js': ('', 'HTTP 404; /next-chain/index.js not served'),
}
rows = []
for r in records:
    body = os.path.join(ROOT, r.get('response_body_file','')) if r.get('response_body_file') else ''
    hdr = os.path.join(ROOT, r.get('response_headers_file','')) if r.get('response_headers_file') else ''
    m = r.get('curl_metrics', {})
    lm = etag = server = loc = ''
    if hdr and os.path.exists(hdr):
        hs = open(hdr, errors='replace').read()
        lm = (re.search(r'^Last-Modified:\s*(.+)$', hs, re.I|re.M) or [None,''])[1].strip()
        etag = (re.search(r'^ETag:\s*(.+)$', hs, re.I|re.M) or [None,''])[1].strip()
        server = (re.search(r'^Server:\s*(.+)$', hs, re.I|re.M) or [None,''])[1].strip()
        loc = (re.search(r'^Location:\s*(.+)$', hs, re.I|re.M) or [None,''])[1].strip()
    basekey = os.path.basename(body) if body else ''
    bfile, bnote = BASE.get(basekey, ('', ''))
    bmatch = ''
    if bfile:
        bp = os.path.join(WORKSPACE, bfile)
        bmatch = 'identical' if (os.path.exists(bp) and body and sha256(bp)==r.get('body_sha256')) else 'different'
    relbody = rel(body) if body else ''
    relhdr = rel(hdr) if hdr else ''
    if relbody.startswith('ios_lt18/'):
        bnote = 'NEW: iOS<18 hashed module/binary derived statically from /channel/O.E.KI/weifile/index.js; not in baseline'
    rows.append({
        'timestamp_utc': r['timestamp_start_utc'], 'tag': r.get('tag',''), 'url': r['url'],
        'http_status': m.get('http_code',''), 'bytes': r.get('body_bytes',''), 'sha256': r.get('body_sha256',''),
        'content_type': m.get('content_type',''), 'last_modified': lm, 'etag': etag, 'server': server, 'location': loc,
        'baseline_file': bfile, 'baseline_match': bmatch, 'baseline_note': bnote,
        'evidence_body': relbody, 'evidence_headers': relhdr,
        'request_ua': r.get('request',{}).get('user_agent',''), 'request_referer': r.get('request',{}).get('referer') or '',
        'curl_exit': r.get('curl_exit','')
    })
csvp = os.path.join(ROOT, 'payload-manifest-2026-12-25.csv')
with open(csvp,'w',newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    w.writeheader(); w.writerows(rows)
# SHA256SUMS over raw evidence files (exclude scripts/analysis/checksum file/dotfiles)
sums = []
for p in sorted(glob.glob(os.path.join(ROOT,'**','*'), recursive=True)):
    if not os.path.isfile(p): continue
    rp = rel(p)
    if rp.startswith('_analysis/') or rp.startswith('_scripts/'): continue
    if rp.startswith('.') or '/.' in rp: continue
    if rp == 'SHA256SUMS-2026-12-25.txt': continue
    sums.append('%s  %s' % (sha256(p), rp))
open(os.path.join(ROOT,'SHA256SUMS-2026-12-25.txt'),'w').write('\n'.join(sums)+'\n')
print('records', len(records), 'manifest rows', len(rows), 'checksum entries', len(sums))
