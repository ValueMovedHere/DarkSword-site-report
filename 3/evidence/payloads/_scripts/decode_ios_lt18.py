#!/usr/bin/env python3
"""Static decoder for iOS<18 hashed modules (obfuscated Coruna-style stage).
Extracts XOR-encoded strings and base64 bodies; never executes JS."""
import base64, glob, json, os, re
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = os.path.join(ROOT, 'tf_dzhkfz_cn', 'ios_lt18')
out = os.path.join(ROOT, '_analysis', 'decoded', 'ios_lt18')
os.makedirs(out, exist_ok=True)
xpat = re.compile(r'\[((?:\s*\d+\s*,){2,}\s*\d+)\s*\]\.map\(\s*(?:x|V)\s*=>\s*(?:\{\s*return\s+)?String\.fromCharCode\((?:x|V)\s*\^\s*(\d+)\)', re.S)
def xorstr(nums, k): return ''.join(chr(k ^ int(n)) for n in nums)
def find_xors(s):
    res = []
    for m in xpat.finditer(s):
        nums = [int(x) for x in re.findall(r'\d+', m.group(1))]
        res.append((m.start(), int(m.group(2)), xorstr(nums, int(m.group(2)))))
    return res
index = {}
for p in sorted(glob.glob(os.path.join(src, '*.js'))):
    fn = os.path.basename(p); raw = open(p,'rb').read(); short = fn.split('.')[0][:12]
    if b'\x00' in raw[:100] and b'fgPoij' not in raw:
        print('BINARY', fn, len(raw), raw[:16].hex()); index[fn] = {'binary': True, 'size': len(raw)}; continue
    s = raw.decode('utf-8','replace')
    xors = find_xors(s)
    b64s = []
    for m in re.finditer(r'"([A-Za-z0-9+/=]{120,})"', s):
        try:
            body = base64.b64decode(m.group(1)).decode('utf-8','replace')
        except Exception as e:
            body = 'DECODE_ERR '+str(e)
        b64s.append((m.start(), len(m.group(1)), body))
    print('\n==== %s bytes=%d xors=%d b64=%d' % (fn, len(raw), len(xors), len(b64s)))
    print('  XOR:', [t for _,_,t in xors][:16])
    for i,(pos,blen,body) in enumerate(b64s):
        bfn = os.path.join(out, short + '__b64_%d.txt' % i)
        open(bfn,'w',encoding='utf-8').write(body)
        print('  b64[%d] off=%d blen=%d declen=%d head=%r' % (i,pos,blen,len(body),body[:120]))
    index[fn] = {'xor': [t for _,_,t in xors], 'b64': [{'off':pos,'blen':blen,'declen':len(body),'file':short+'__b64_%d.txt'%i} for i,(pos,blen,body) in enumerate(b64s)]}
json.dump(index, open(os.path.join(out,'index.json'),'w'), indent=2, sort_keys=True)
