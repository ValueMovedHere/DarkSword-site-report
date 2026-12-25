"""JA3S via OpenSSL s_client -msg ServerHello parsing (OpenSSL default ClientHello; supports TLS1.2/1.3)."""
import datetime, hashlib, json, os, random, re, subprocess, time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, '..', '..', '..', '..', '..'))
OUTDIR = os.path.join(ROOT, '3', 'evidence', 'tls')

TARGETS = [
    ('c2-37ole', '37ole7no82xtgse.icu', '37ole7no82xtgse.icu'),
    ('c2-ryh0', 'ryh0o60i5lem3xs.icu', 'ryh0o60i5lem3xs.icu'),
    ('c2-asfdgf', 'asfdgf.kjd-ptd.com', 'asfdgf.kjd-ptd.com'),
    ('c2-kjd-back-sh-d-at-c2ip', 'back-sh-d.kjd-ptd.com', '3.0.239.81'),
    ('c2-kjd-file-sh-d-at-c2ip', 'file-sh-d.kjd-ptd.com', '3.0.239.81'),
    ('c2-kjd-merww-sh-d-at-c2ip', 'merww-sh-d.kjd-ptd.com', '3.0.239.81'),
    ('c2-ip-3.0.239.81-default', None, '3.0.239.81'),
    ('backend-admin-main-hsykfz', 'admin-main.hsykfz.cn', 'admin-main.hsykfz.cn'),
    ('backend-back-main-hsykfz', 'back-main.hsykfz.cn', 'back-main.hsykfz.cn'),
    ('backend-admin-sh-a-hsykfz', 'admin-sh-a.hsykfz.cn', 'admin-sh-a.hsykfz.cn'),
    ('backend-back-sh-a-hsykfz', 'back-sh-a.hsykfz.cn', 'back-sh-a.hsykfz.cn'),
    ('backend-file-sh-a-hsykfz', 'file-sh-a.hsykfz.cn', 'file-sh-a.hsykfz.cn'),
    ('backend-sgx-hsykfz', 'sgx.hsykfz.cn', 'sgx.hsykfz.cn'),
    ('backend-admin-main-shebvb', 'admin-main.shebvb.cn', 'admin-main.shebvb.cn'),
    ('backend-back-main-shebvb', 'back-main.shebvb.cn', 'back-main.shebvb.cn'),
    ('backend-admin-sh-a-shebvb', 'admin-sh-a.shebvb.cn', 'admin-sh-a.shebvb.cn'),
    ('backend-back-sh-a-shebvb', 'back-sh-a.shebvb.cn', 'back-sh-a.shebvb.cn'),
    ('backend-file-sh-a-shebvb', 'file-sh-a.shebvb.cn', 'file-sh-a.shebvb.cn'),
    ('backend-sqcdn-wewrt', 'sqcdn.wewrt.top', 'sqcdn.wewrt.top'),
    ('backend-ip-119.13.90.233-default', None, '119.13.90.233'),
    ('backend-ip-94.74.105.12-default', None, '94.74.105.12'),
    ('backend-ip-119.13.125.119-default', None, '119.13.125.119'),
    ('backend-ip-94.74.125.84-default', None, '94.74.125.84'),
    ('backend-ip-18.162.152.59-default', None, '18.162.152.59'),
    ('legacy-dkj84', 'dkj84dkfgljf74.vip', 'dkj84dkfgljf74.vip'),
    ('legacy-99vv89', '99vv89.com', '99vv89.com'),
    ('legacy-99re', '99re.me', '99re.me'),
    ('legacy-ip-156.225.81.133-default', None, '156.225.81.133'),
    ('legacy-ip-64.32.9.195-default', None, '64.32.9.195'),
    ('legacy-ip-170.178.180.235-default', None, '170.178.180.235'),
    ('legacy-beian-ajhsftee', 'beian.ajhsftee.top', 'beian.ajhsftee.top'),
    ('legacy-ip-95.40.1.80-default', None, '95.40.1.80'),
]

def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')

def parse_server_hello(stdout):
    s = stdout.decode('utf-8', 'replace')
    m = re.search(r'<<< (TLS [0-9.]+), Handshake \[length ([0-9a-f]+)\], ServerHello\n', s)
    if not m:
        return {'error': 'server_hello_header_not_found', 'tail': s[-400:]}
    neg = m.group(1)
    rest = s[m.end():]
    hexbytes = bytearray()
    for line in rest.splitlines():
        if not line.strip():
            if hexbytes:
                break
            continue
        tokens = line.strip().split()
        if not tokens or not all(re.fullmatch(r'[0-9a-fA-F]{2}', t) for t in tokens[:1]):
            break
        got = 0
        for t in tokens:
            if re.fullmatch(r'[0-9a-fA-F]{2}', t):
                hexbytes.append(int(t, 16)); got += 1
            else:
                break
        if got == 0:
            break
    data = bytes(hexbytes)
    if len(data) < 4 or data[0] != 2:
        return {'error': 'not_server_hello', 'hex_prefix': data[:32].hex()}
    hs_len = int.from_bytes(data[1:4], 'big')
    body = data[4:4 + hs_len]
    p = 0
    version = int.from_bytes(body[p:p+2], 'big'); p += 2
    random_ = body[p:p+32]; p += 32
    sid_len = body[p]; p += 1
    sid = body[p:p+sid_len]; p += sid_len
    cipher = int.from_bytes(body[p:p+2], 'big'); p += 2
    comp = body[p]; p += 1
    exts = []
    if p + 2 <= len(body):
        ext_total = int.from_bytes(body[p:p+2], 'big'); p += 2
        end = min(len(body), p + ext_total)
        while p + 4 <= end:
            et = int.from_bytes(body[p:p+2], 'big')
            el = int.from_bytes(body[p+2:p+4], 'big')
            ed = body[p+4:p+4+el]
            exts.append({'type': et, 'len': el, 'hex': ed.hex()})
            p += 4 + el
    ja3s_str = f'{version},{cipher},' + '-'.join(str(e['type']) for e in exts)
    return {'negotiated': neg, 'server_version': version, 'cipher': cipher, 'cipher_hex': f'{cipher:04x}',
            'extensions': [e['type'] for e in exts], 'extensions_detail': exts,
            'ja3s_string': ja3s_str, 'ja3s_md5': hashlib.md5(ja3s_str.encode()).hexdigest(),
            'server_random_hex': random_.hex(), 'session_id_len': sid_len, 'raw_hex': data[:4+hs_len].hex(),
            'server_hello_hs_len': hs_len}

out = {'collected_start_utc': utcnow(), 'method': 'openssl s_client -msg default ClientHello (OpenSSL 3.6.5); ServerHello handshake bytes parsed from <<< TLS ..., ServerHello block; JA3S = MD5(legacy_version,cipher,ext_types-joined-by-dash). For TLS 1.3, legacy_version and all ServerHello extensions (including 43 supported_versions and 51 key_share) are used per JA3 spec.', 'results': []}

for alias, sni, connect in TARGETS:
    time.sleep(0.8 + random.random() * 0.5)
    started = utcnow()
    cmd = ['timeout', '10', 'openssl', 's_client', '-connect', f'{connect}:443', '-msg']
    if sni:
        cmd += ['-servername', sni]
    p = subprocess.run(cmd, capture_output=True, input=b'', timeout=16)
    parsed = parse_server_hello(p.stdout)
    rec = {'alias': alias, 'sni': sni, 'connect': connect, 'started_utc': started, 'openssl_rc': p.returncode}
    rec.update(parsed)
    if 'ja3s_md5' in rec:
        hx = os.path.join(OUTDIR, alias + '-serverhello.hex')
        open(hx, 'w').write(rec['raw_hex'] + '\n')
        rec['raw_hex_path'] = os.path.join('3/evidence/tls', alias + '-serverhello.hex')
    out['results'].append(rec)
    print(alias, rec.get('negotiated'), rec.get('ja3s_md5'), rec.get('ja3s_string') or rec.get('error'), flush=True)

out['collected_end_utc'] = utcnow()
with open(os.path.join(OUTDIR, 'c2-ja3s-2026-12-25.json'), 'w') as f:
    json.dump(out, f, indent=1)
print('DONE')
