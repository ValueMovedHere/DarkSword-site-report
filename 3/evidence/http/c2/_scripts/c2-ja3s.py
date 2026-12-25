"""Compute a JA3S fingerprint per reachable host using one fixed TLS 1.2 ClientHello.

JA3S is MD5(SSLVersion,Cipher,Extensions) of the ServerHello.  Because the
ServerHello depends on what the client offers, the probe is fixed and recorded
here; values are only comparable to other scans using the same ClientHello.
"""
import datetime, hashlib, json, os, random, socket, struct, sys, time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..', '..', '..'))
OUTDIR = os.path.join(ROOT, '3', 'evidence', 'tls')

TARGETS = [
    # (alias, sni or None, connect host)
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
    ('legacy-sddfgth', 'sddfgth.top', 'sddfgth.top'),
    ('legacy-xzt-sddfgth', 'xzt.sddfgth.top', 'xzt.sddfgth.top'),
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

def build_client_hello(sni):
    # Fixed TLS 1.2 ClientHello (recorded in output).
    ciphers = [0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035]
    exts = b''
    if sni:
        name = sni.encode('ascii')
        sni_list = struct.pack('>H', len(name) + 3) + b'\x00' + struct.pack('>H', len(name)) + name
        exts += struct.pack('>HH', 0x0000, len(sni_list)) + sni_list
    exts += struct.pack('>HH', 0x000b, 2) + b'\x01\x00'  # ec_point_formats
    exts += struct.pack('>HH', 0x000a, 6) + b'\x00\x04\x00\x1d\x00\x17'  # groups x25519, secp256r1
    sigalgs = bytes.fromhex('0401050104030503080402010203')
    exts += struct.pack('>HH', 0x000d, len(sigalgs)) + sigalgs
    alpn = b'\x02h2\x08http/1.1'
    exts += struct.pack('>HH', 0x0010, len(alpn)) + alpn
    exts += struct.pack('>HH', 0x0023, 0)  # session_ticket
    exts += struct.pack('>HH', 0x0017, 0)  # extended_master_secret
    exts += struct.pack('>HH', 0xff01, 1) + b'\x00'  # renegotiation_info
    exts += struct.pack('>HH', 0x0016, 0)  # encrypt_then_mac
    cs = b''.join(struct.pack('>H', x) for x in ciphers)
    body = struct.pack('>H', 0x0303) + os.urandom(32) + b'\x00' + struct.pack('>H', len(cs)) + cs + b'\x01\x00'
    body += struct.pack('>H', len(exts)) + exts
    hs = b'\x01' + struct.pack('>I', len(body))[1:] + body
    rec = b'\x16\x03\x01' + struct.pack('>H', len(hs)) + hs
    return rec, ciphers

def parse_server_hello(data):
    if len(data) < 5:
        return {'error': 'short_record'}
    if data[0] != 22:
        return {'error': f'not_handshake_record_type_{data[0]}', 'raw_hex': data[:64].hex()}
    rec_len = int.from_bytes(data[3:5], 'big')
    hs = data[5:5 + rec_len]
    if len(hs) < 4 or hs[0] != 2:
        return {'error': 'not_server_hello', 'raw_hex': data[:64].hex()}
    p = 4
    version = int.from_bytes(hs[p:p+2], 'big'); p += 2
    random_ = hs[p:p+32]; p += 32
    sid_len = hs[p]; p += 1
    sid = hs[p:p+sid_len]; p += sid_len
    cipher = int.from_bytes(hs[p:p+2], 'big'); p += 2
    comp = hs[p]; p += 1
    exts = []
    if p + 2 <= len(hs):
        ext_total = int.from_bytes(hs[p:p+2], 'big'); p += 2
        end = min(len(hs), p + ext_total)
        while p + 4 <= end:
            et = int.from_bytes(hs[p:p+2], 'big')
            el = int.from_bytes(hs[p+2:p+4], 'big')
            ed = hs[p+4:p+4+el]
            exts.append((et, el, ed.hex()))
            p += 4 + el
    ja3s_str = f'{version},{cipher},' + '-'.join(str(e[0]) for e in exts)
    return {'server_version': version, 'cipher': cipher, 'cipher_hex': f'{cipher:04x}', 'extensions': [{'type': e[0], 'len': e[1], 'hex': e[2]} for e in exts],
            'ja3s_string': ja3s_str, 'ja3s_md5': hashlib.md5(ja3s_str.encode()).hexdigest(), 'raw_hex': data[:rec_len+5].hex(),
            'legacy_session_id_len': sid_len, 'server_random_hex': random_.hex()}

out = {'collected_start_utc': utcnow(), 'probe': 'fixed TLS1.2 ClientHello; ciphers=0xc02f,0xc030,0xc02b,0xc02c,0xcca8,0xcca9,0xc013,0xc014,0x009c,0x009d,0x002f,0x0035; extensions order SNI,0x000b,0x000a,0x000d,0x0010,0x0023,0x0017,0xff01,0x0016; ALPN=h2,http/1.1; supported_versions omitted', 'results': []}

for alias, sni, connect in TARGETS:
    time.sleep(0.8 + random.random() * 0.5)
    started = utcnow()
    rec = {'alias': alias, 'sni': sni, 'connect': connect, 'started_utc': started, 'ja3s_md5': None, 'error': None}
    try:
        ch, ciphers = build_client_hello(sni)
        with socket.create_connection((connect, 443), timeout=8) as s:
            s.settimeout(6)
            s.sendall(ch)
            data = s.recv(4096)
        parsed = parse_server_hello(data)
        if 'error' in parsed:
            rec['error'] = parsed['error']
            rec['raw_hex'] = parsed.get('raw_hex')
        else:
            rec.update(parsed)
            hexpath = os.path.join(OUTDIR, f'{alias}-serverhello.hex')
            open(hexpath, 'w').write(parsed['raw_hex'] + '\n')
            rec['raw_hex_path'] = os.path.join('3/evidence/tls', f'{alias}-serverhello.hex')
    except Exception as e:
        rec['error'] = f'{type(e).__name__}: {e}'
    rec['ended_utc'] = utcnow()
    out['results'].append(rec)
    print(alias, rec.get('ja3s_md5'), rec.get('ja3s_string') or rec.get('error'), flush=True)

out['collected_end_utc'] = utcnow()
path = os.path.join(OUTDIR, 'c2-ja3s-2026-12-25.json')
with open(path, 'w') as f:
    json.dump(out, f, indent=1)
print('DONE', path)
