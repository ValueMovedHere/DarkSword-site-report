"""Capture live leaf certificates + TLS handshake metadata for reachable C2/backend/legacy hosts."""
import datetime, hashlib, json, os, random, re, subprocess, sys, time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..', '..', '..'))
OUTDIR = os.path.join(ROOT, '3', 'evidence', 'tls')
os.makedirs(OUTDIR, exist_ok=True)

GROUPS = {
    'c2': [
        ('c2-37ole', '37ole7no82xtgse.icu', '37ole7no82xtgse.icu'),
        ('c2-ryh0', 'ryh0o60i5lem3xs.icu', 'ryh0o60i5lem3xs.icu'),
        ('c2-asfdgf', 'asfdgf.kjd-ptd.com', 'asfdgf.kjd-ptd.com'),
        ('c2-kjd-back-sh-d-at-c2ip', 'back-sh-d.kjd-ptd.com', '3.0.239.81'),
        ('c2-kjd-file-sh-d-at-c2ip', 'file-sh-d.kjd-ptd.com', '3.0.239.81'),
        ('c2-kjd-merww-sh-d-at-c2ip', 'merww-sh-d.kjd-ptd.com', '3.0.239.81'),
        ('c2-ip-3.0.239.81-default', None, '3.0.239.81'),
        ('c2-kjd-apex', 'kjd-ptd.com', 'kjd-ptd.com'),
        ('c2-ip54-default', None, '54.254.139.54'),
        ('c2-ip54-37ole-sni', '37ole7no82xtgse.icu', '54.254.139.54'),
        ('c2-ip54-asfdgf-sni', 'asfdgf.kjd-ptd.com', '54.254.139.54'),
    ],
    'backend': [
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
    ],
    'legacy': [
        ('legacy-hsylc888', 'hsylc888.com', 'hsylc888.com'),
        ('legacy-c2-hsylc888', 'c2.hsylc888.com', 'c2.hsylc888.com'),
        ('legacy-admin-hsylc888', 'admin.hsylc888.com', 'admin.hsylc888.com'),
        ('legacy-www-hsylc888', 'www.hsylc888.com', 'www.hsylc888.com'),
        ('legacy-sddfgth', 'sddfgth.top', 'sddfgth.top'),
        ('legacy-xzt-sddfgth', 'xzt.sddfgth.top', 'xzt.sddfgth.top'),
        ('legacy-baoz3', 'baoz3.top', 'baoz3.top'),
        ('legacy-dkj84', 'dkj84dkfgljf74.vip', 'dkj84dkfgljf74.vip'),
        ('legacy-99vv89', '99vv89.com', '99vv89.com'),
        ('legacy-99re', '99re.me', '99re.me'),
        ('legacy-ip-156.225.81.133-default', None, '156.225.81.133'),
        ('legacy-ip-64.32.9.195-default', None, '64.32.9.195'),
        ('legacy-ip-170.178.180.235-default', None, '170.178.180.235'),
    ],
}

def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')

def run(cmd, timeout=15):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, input=b'')
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        return 'timeout', e.stdout or b'', e.stderr or b''

def parse_sclient(out):
    s = out.decode('utf-8', 'replace')
    res = {}
    m = re.search(r'Protocol\s*:\s*(\S+)', s)
    if m: res['protocol'] = m.group(1)
    m = re.search(r'Cipher\s*:\s*(\S+)', s)
    if m: res['cipher'] = m.group(1)
    m = re.search(r'New, (TLSv[0-9.]+), Cipher is (\S+)', s)
    if m: res['protocol'] = res.get('protocol') or m.group(1); res['cipher'] = res.get('cipher') or m.group(2)
    m = re.search(r'ALPN protocol:\s*(\S+)', s)
    if m: res['alpn'] = m.group(1)
    m = re.search(r'Server Temp Key:\s*(.+)', s)
    if m: res['server_temp_key'] = m.group(1).strip()
    m = re.search(r'Verify return code:\s*(.+)', s)
    if m: res['verify_return_code'] = m.group(1).strip()
    return res

summary_path = os.path.join(OUTDIR, 'tls-all-2026-12-25.json')
allres = {'collected_start_utc': utcnow(), 'tool': 'openssl s_client / x509 (OpenSSL 3.6.5)', 'notes': 'No SNI for *-default IP probes; SNI otherwise. HTTP used -k; chain verification recorded separately via openssl verify.', 'results': []}

for group, items in GROUPS.items():
    for alias, sni, connect in items:
        time.sleep(0.75 + random.random() * 0.5)
        started = utcnow()
        cmd = ['openssl', 's_client', '-connect', f'{connect}:443', '-showcerts', '-alpn', 'h2,http/1.1']
        if sni:
            cmd += ['-servername', sni]
        rc, out, err = run(cmd, timeout=14)
        transcript = out.decode('utf-8', 'replace') + '\n--- STDERR ---\n' + err.decode('utf-8', 'replace')
        with open(os.path.join(OUTDIR, f'{alias}-sclient.txt'), 'w') as f:
            f.write(f'# started_utc={started} alias={alias} sni={sni} connect={connect} rc={rc}\n')
            f.write(transcript)
        pems = re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', transcript, re.S)
        rec = {'alias': alias, 'group': group, 'sni': sni, 'connect': connect, 'started_utc': started, 'openssl_rc': rc,
               'cert_count_in_chain': len(pems), 'dns_or_connect_error': None, 'leaf': None, 'verify': None, 'handshake': parse_sclient(out)}
        if not pems:
            el = err.decode('utf-8', 'replace').strip().splitlines()
            rec['dns_or_connect_error'] = ' | '.join(el[-4:])[:400]
            rec['transcript_path'] = os.path.join('3/evidence/tls', f'{alias}-sclient.txt')
            allres['results'].append(rec)
            print(alias, 'NO_CERT', rec['dns_or_connect_error'][:120], flush=True)
            continue
        leaf = pems[0] + '\n'
        chain = '\n'.join(pems) + '\n'
        leaf_path = os.path.join(OUTDIR, f'{alias}.pem')
        chain_path = os.path.join(OUTDIR, f'{alias}-chain.pem')
        open(leaf_path, 'w').write(leaf)
        open(chain_path, 'w').write(chain)
        # x509 metadata
        rc1, o1, e1 = run(['openssl', 'x509', '-in', leaf_path, '-noout', '-subject', '-issuer', '-serial', '-startdate', '-enddate', '-fingerprint', '-sha256', '-ext', 'subjectAltName'])
        rc2, o2, e2 = run(['openssl', 'x509', '-in', leaf_path, '-noout', '-text'])
        x509txt = o1.decode('utf-8', 'replace') + '\n' + o2.decode('utf-8', 'replace')
        open(os.path.join(OUTDIR, f'{alias}-x509.txt'), 'w').write(x509txt)
        md = {}
        for line in o1.decode('utf-8', 'replace').splitlines():
            for key in ['subject=', 'issuer=', 'serial=', 'notBefore=', 'notAfter=', 'sha256 Fingerprint=']:
                if line.startswith(key):
                    md[key.rstrip('=')] = line.split('=', 1)[1].strip()
            if line.strip().startswith('DNS:') or line.strip().startswith('IP Address:'):
                md.setdefault('san', []).extend([x.strip() for x in line.strip().split(',')])
        fp = hashlib.sha256(open(leaf_path, 'rb').read()).hexdigest()
        md['pem_sha256'] = fp
        # verify chain against system trust store (without hostname check); include intermediates
        if len(pems) > 1:
            inter_path = os.path.join(OUTDIR, f'{alias}-intermediates.pem')
            open(inter_path, 'w').write('\n'.join(pems[1:]) + '\n')
            rc3, o3, e3 = run(['openssl', 'verify', '-untrusted', inter_path, leaf_path])
        else:
            rc3, o3, e3 = run(['openssl', 'verify', leaf_path])
        rec['leaf'] = md
        rec['leaf_pem_path'] = os.path.join('3/evidence/tls', f'{alias}.pem')
        rec['chain_pem_path'] = os.path.join('3/evidence/tls', f'{alias}-chain.pem')
        rec['x509_text_path'] = os.path.join('3/evidence/tls', f'{alias}-x509.txt')
        rec['verify'] = {'command_rc': rc3, 'output': (o3 + e3).decode('utf-8', 'replace').strip()}
        rec['transcript_path'] = os.path.join('3/evidence/tls', f'{alias}-sclient.txt')
        allres['results'].append(rec)
        print(alias, 'OK', md.get('subject'), '|', md.get('notBefore'), '->', md.get('notAfter'), '| fp', (md.get('sha256 Fingerprint') or '')[:30], '| chain', len(pems), '| verify', rec['verify']['output'].splitlines()[-1][:60], flush=True)
        with open(summary_path, 'w') as f:
            json.dump(allres, f, indent=1)

allres['collected_end_utc'] = utcnow()
with open(summary_path, 'w') as f:
    json.dump(allres, f, indent=1)
print('DONE', allres['collected_end_utc'])
