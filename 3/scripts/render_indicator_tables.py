#!/usr/bin/env python3
import csv, re
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
rows = list(csv.DictReader(open(ROOT/'3'/'iocs.csv')))
def defang(s):
    return s.replace('http://','hxxp://').replace('https://','hxxps://')
def disp(r):
    t = r['indicator_type']; v = r['value_or_pattern']
    if t in ('domain','ipv4','url','email'):
        v = defang(v)
        if t in ('domain','ipv4','url'):
            v = v.replace('.', '[.]')
        if t == 'email':
            v = v.replace('@','[@]').replace('.', '[.]')
    return v
def table(cat):
    out = ['| Indicator ID (STIX) | Type | Value / pattern (defanged) | Indicates -> target (STIX) | Conf. / Admiralty |', '| --- | --- | --- | --- | --- |']
    for r in rows:
        if r['category'] != cat: continue
        iid = r['indicator_id']; short = iid.split('--')[0] + '--' + iid.split('--')[1][:8] + '…'
        tgt = r['target_infrastructure_ref']; tshort = (tgt.split('--')[0] + '--' + tgt.split('--')[1][:8] + '…') if '--' in tgt else tgt
        val = disp(r).replace('|','\\|')
        if len(val) > 150: val = val[:147] + '…'
        note = r['note'].replace('|','\\|')
        out.append(f"| `{short}` | {r['indicator_type']} | `{val}` | {r['target_name'][:70]} (`{tshort}`) — {note[:120]} | {r['confidence']} / {r['admiralty']} |")
    return '\n'.join(out)
p = ROOT/'3'/'REPORT.md'
s = p.read_text()
s = s.replace('{{IND_BLOCKLIST}}', table('blocklist')).replace('{{IND_WATCHLIST}}', table('watchlist'))
p.write_text(s)
print('replaced; remaining placeholders:', re.findall(r'\{\{[A-Z_]+\}\}', s))
print('report bytes', len(s), 'lines', s.count(chr(10))+1)