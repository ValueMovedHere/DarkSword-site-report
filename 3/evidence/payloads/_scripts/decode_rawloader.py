#!/usr/bin/env python3
"""Statically decode JSON-escaped raw-loader module strings inside pe_worker.js.
Reads bytes only; never evaluates JS."""
import json, os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = os.path.join(ROOT, 'tf_dzhkfz_cn', 'pe_worker.js')
outdir = os.path.join(ROOT, '_analysis', 'decoded')
os.makedirs(outdir, exist_ok=True)
s = open(src, 'r', encoding='utf-8', errors='replace').read()
markers = ['!./src/loader.js', '!./src/c2_agent.js', '!./src/keychain_copier.js']
for mk in markers:
    pos = s.find(mk)
    if pos < 0:
        print('marker not found', mk); continue
    m = re.search(r'const __WEBPACK_DEFAULT_EXPORT__ = \(', s[pos:pos+2000])
    if not m:
        print('export not found', mk); continue
    start = pos + m.end()
    while s[start] in ' \t\r\n': start += 1
    assert s[start] == '"', repr(s[start:start+20])
    i = start + 1; out = []
    while i < len(s):
        c = s[i]
        if c == '\\':
            out.append(c); out.append(s[i+1]); i += 2; continue
        if c == '"': break
        out.append(c); i += 1
    raw = '"' + ''.join(out) + '"'
    dec = json.loads(raw)
    name = mk.split('!./src/')[1].replace('/', '_') + '.decoded.txt'
    fn = os.path.join(outdir, name)
    open(fn, 'w', encoding='utf-8').write(dec)
    print(name, 'rawlen', len(raw), 'declen', len(dec), '->', os.path.relpath(fn, ROOT))
