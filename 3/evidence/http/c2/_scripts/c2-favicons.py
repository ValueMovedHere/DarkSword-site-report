"""Hash every fetched favicon body; compute SHA-256/MD5/Shodan-style mmh3 and identify type."""
import base64, glob, hashlib, json, os, sys
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, '..', '..', '..', '..', '..'))
sys.path.insert(0, os.path.join(SCRIPT_DIR, 'pylibs'))
import mmh3

def detect_type(data, fallback_hint=''):
    if data.startswith(b'\x89PNG\r\n\x1a\n'): return 'image/png'
    if data.startswith(b'\x00\x00\x01\x00'): return 'image/x-icon'
    if data.startswith(b'\x00\x00\x02\x00'): return 'image/x-icon(cur)'
    if data.startswith(b'GIF8'): return 'image/gif'
    if data.startswith(b'<svg') or b'<svg' in data[:200]: return 'image/svg+xml'
    if data.startswith(b'RIFF') and b'WEBP' in data[:16]: return 'image/webp'
    s = data[:400].decode('utf-8', 'ignore').lower()
    if '<html' in s or '<!doctype' in s: return 'text/html'
    if fallback_hint: return fallback_hint
    return 'application/octet-stream'

out_all = {}
for grp in ['c2', 'backend', 'legacy']:
    files = sorted(glob.glob(os.path.join(ROOT, '3', 'evidence', 'http', grp, f'{grp}-*favicon*.body')))
    rows = []
    for f in files:
        data = open(f, 'rb').read()
        base = os.path.basename(f)
        b64 = base64.encodebytes(data)
        row = {'file': os.path.relpath(f, ROOT), 'bytes': len(data),
               'type_magic': detect_type(data),
               'sha256': hashlib.sha256(data).hexdigest(), 'md5': hashlib.md5(data).hexdigest(),
               'shodan_mmh3': mmh3.hash(b64), 'raw_mmh3': mmh3.hash(data)}
        rows.append(row)
    out_all[grp] = rows
    p = os.path.join(ROOT, '3', 'evidence', 'http', grp, f'{grp}-favicon-hashes-2026-12-25.json')
    json.dump({'method': 'SHA-256/MD5 of raw bytes; shodan_mmh3 = mmh3.hash(base64.encodebytes(data)); raw_mmh3 = mmh3.hash(data)', 'favicons': rows}, open(p, 'w'), indent=1)
    print('==', grp, len(rows))
    for r in rows:
        print(r['file'], r['bytes'], r['type_magic'], 'sha256=' + r['sha256'][:16], 'mmh3=' + str(r['shodan_mmh3']))
