"""Follow-up requested by lead: beian.ajhsftee.top / 95.40.1.80 benign fingerprinting."""
import datetime, hashlib, json, os, re, subprocess, sys, time, random, urllib.parse, requests
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from legacy_httpcol import Collector, CHROME_UA, IPHONE_UA

OUT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
ROOT = os.path.abspath(os.path.join(OUT, '..', '..', '..', '..'))
TLS = os.path.join(ROOT, '3', 'evidence', 'tls')
os.makedirs(TLS, exist_ok=True)

def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')

# 1) DNS preflight (DoH Google + Cloudflare)
dns = {'collected_start_utc': utcnow(), 'source': 'https://dns.google/resolve + https://cloudflare-dns.com/dns-query', 'queries': {}}
def doh(prov, name, rtype):
    if prov == 'google':
        return requests.get('https://dns.google/resolve?name=' + urllib.parse.quote(name) + '&type=' + rtype, timeout=12, headers={'User-Agent': 'darksword-report-2026-12-25/1.0'}).json()
    return requests.get('https://cloudflare-dns.com/dns-query?name=' + urllib.parse.quote(name) + '&type=' + rtype, timeout=12, headers={'accept': 'application/dns-json', 'User-Agent': 'darksword-report-2026-12-25/1.0'}).json()

for name, types in [('beian.ajhsftee.top', ['A', 'AAAA', 'CNAME']), ('ajhsftee.top', ['A', 'NS']), ('80.1.40.95.in-addr.arpa', ['PTR'])]:
    for t in types:
        for prov in ['google', 'cloudflare']:
            try:
                j = doh(prov, name, t)
                dns['queries'][f'{prov}|{name}|{t}'] = {'Status': j.get('Status'), 'Answer': j.get('Answer', []), 'Authority': j.get('Authority', [])}
            except Exception as e:
                dns['queries'][f'{prov}|{name}|{t}'] = {'error': str(e)}
            time.sleep(0.45 + random.random() * 0.2)
dns['collected_end_utc'] = utcnow()
json.dump(dns, open(os.path.join(OUT, 'legacy-beian-dns-2026-12-25.json'), 'w'), indent=1)
for k, v in dns['queries'].items():
    print('DNS', k, 'status=', v.get('Status'), 'answers=', [(a.get('type'), a.get('data')) for a in v.get('Answer', [])], flush=True)

# 2) Passive OSINT for 95.40.1.80
osint = {'collected_start_utc': utcnow(), 'internetdb': {}, 'hackertarget_reverseip': {}}
for key, url in [('internetdb', 'https://internetdb.shodan.io/95.40.1.80'), ('hackertarget_reverseip', 'https://api.hackertarget.com/reverseiplookup/?q=95.40.1.80')]:
    try:
        r = requests.get(url, timeout=15, headers={'User-Agent': 'darksword-report-2026-12-25/1.0'})
        osint[key] = {'http_status': r.status_code, 'body': r.json() if key == 'internetdb' and r.text.strip().startswith('{') else r.text.strip()}
    except Exception as e:
        osint[key] = {'error': str(e)}
    time.sleep(1.2 + random.random() * 0.4)
osint['collected_end_utc'] = utcnow()
json.dump(osint, open(os.path.join(OUT, 'legacy-beian-osint-2026-12-25.json'), 'w'), indent=1)
print('OSINT', json.dumps(osint)[:800], flush=True)

# 3) HTTP GET/HEAD (no login, no submission)
c = Collector(OUT, 'legacy', resume=True)
def R(name, url, **kw):
    print('REQ', name, url, kw.get('method', 'GET'), flush=True)
    rec = c.request(name, url, **kw)
    for h in rec['hops']:
        print('  hop', h['hop'], h['status'], h['remote_ip'], h['size'], h['location'], h['stderr'][:100], flush=True)
    return rec

R('beian-ajhsftee-root', 'https://beian.ajhsftee.top/', follow=True, max_hops=4)
R('beian-ajhsftee-head', 'https://beian.ajhsftee.top/', method='HEAD')
R('beian-ajhsftee-root-http', 'http://beian.ajhsftee.top/', follow=True, max_hops=4)
R('beian-ajhsftee-resolve-root', 'https://beian.ajhsftee.top/', resolve=['beian.ajhsftee.top:443:95.40.1.80'], follow=False)
R('beian-ajhsftee-robots', 'https://beian.ajhsftee.top/robots.txt', follow=False)
R('beian-ajhsftee-favicon', 'https://beian.ajhsftee.top/favicon.ico', follow=False)
R('beian-ajhsftee-root-iphone', 'https://beian.ajhsftee.top/', ua=IPHONE_UA, follow=False)
R('beian-ajhsftee-root-refchain', 'https://beian.ajhsftee.top/', referer='https://tf.dzhkfz.cn/next-chain/frame.html?c=O.E.KI', follow=False)
R('ip-95.40.1.80-default-https', 'https://95.40.1.80/', follow=True, max_hops=2, timeout=14, connect_timeout=7)
R('ip-95.40.1.80-default-head', 'https://95.40.1.80/', method='HEAD', follow=False, timeout=14, connect_timeout=7)
R('ip-95.40.1.80-default-http', 'http://95.40.1.80/', follow=True, max_hops=2, timeout=14, connect_timeout=7)
c.close()

# 4) TLS certificate capture for beian host and IP default
def run(cmd, timeout=16):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, input=b'')
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        return 'timeout', e.stdout or b'', e.stderr or b''

tlsres = []
for alias, sni, connect in [('legacy-beian-ajhsftee', 'beian.ajhsftee.top', 'beian.ajhsftee.top'),
                            ('legacy-ip-95.40.1.80-default', None, '95.40.1.80'),
                            ('legacy-ip-95.40.1.80-sni-beian', 'beian.ajhsftee.top', '95.40.1.80')]:
    time.sleep(0.8 + random.random() * 0.4)
    started = utcnow()
    cmd = ['openssl', 's_client', '-connect', f'{connect}:443', '-showcerts', '-alpn', 'h2,http/1.1']
    if sni:
        cmd += ['-servername', sni]
    rc, out, err = run(cmd)
    text = out.decode('utf-8', 'replace') + '\n--- STDERR ---\n' + err.decode('utf-8', 'replace')
    open(os.path.join(TLS, alias + '-sclient.txt'), 'w').write(f'# started_utc={started} sni={sni} connect={connect} rc={rc}\n' + text)
    pems = re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', text, re.S)
    rec = {'alias': alias, 'sni': sni, 'connect': connect, 'started_utc': started, 'openssl_rc': rc, 'cert_count_in_chain': len(pems)}
    if pems:
        leaf = pems[0] + '\n'
        open(os.path.join(TLS, alias + '.pem'), 'w').write(leaf)
        open(os.path.join(TLS, alias + '-chain.pem'), 'w').write('\n'.join(pems) + '\n')
        rc1, o1, e1 = run(['openssl', 'x509', '-in', os.path.join(TLS, alias + '.pem'), '-noout', '-subject', '-issuer', '-serial', '-startdate', '-enddate', '-fingerprint', '-sha256', '-ext', 'subjectAltName'])
        rc2, o2, e2 = run(['openssl', 'x509', '-in', os.path.join(TLS, alias + '.pem'), '-noout', '-text'])
        open(os.path.join(TLS, alias + '-x509.txt'), 'w').write(o1.decode('utf-8', 'replace') + '\n' + o2.decode('utf-8', 'replace'))
        rec['x509_summary'] = o1.decode('utf-8', 'replace')
        rec['leaf_pem_path'] = os.path.join('3/evidence/tls', alias + '.pem')
        if len(pems) > 1:
            inter = os.path.join(TLS, alias + '-intermediates.pem')
            open(inter, 'w').write('\n'.join(pems[1:]) + '\n')
            rcv, ov, ev = run(['openssl', 'verify', '-untrusted', inter, os.path.join(TLS, alias + '.pem')])
        else:
            rcv, ov, ev = run(['openssl', 'verify', os.path.join(TLS, alias + '.pem')])
        rec['verify'] = (ov + ev).decode('utf-8', 'replace').strip()
    else:
        rec['error'] = err.decode('utf-8', 'replace')[-300:]
    tlsres.append(rec)
    print('TLS', alias, rec.get('x509_summary', rec.get('error')), 'verify=', rec.get('verify'), flush=True)

# merge into tls-all summary if present
sp = os.path.join(TLS, 'tls-all-2026-12-25.json')
if os.path.exists(sp):
    d = json.load(open(sp))
    d['beian_followup'] = {'collected_start_utc': utcnow(), 'results': tlsres}
    json.dump(d, open(sp, 'w'), indent=1)
json.dump({'collected_utc': utcnow(), 'results': tlsres}, open(os.path.join(TLS, 'legacy-beian-tls-2026-12-25.json'), 'w'), indent=1)
print('DONE', utcnow())
