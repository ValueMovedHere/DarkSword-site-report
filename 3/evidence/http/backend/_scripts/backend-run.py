import sys, os, json, random, string
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from backend_httpcol import Collector, CHROME_UA

OUT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
c = Collector(OUT, 'backend')

HOSTS = [
    ('admin-main-hsykfz', 'admin-main.hsykfz.cn', '119.13.90.233'),
    ('back-main-hsykfz', 'back-main.hsykfz.cn', '119.13.90.233'),
    ('admin-sh-a-hsykfz', 'admin-sh-a.hsykfz.cn', '94.74.105.12'),
    ('back-sh-a-hsykfz', 'back-sh-a.hsykfz.cn', '94.74.105.12'),
    ('file-sh-a-hsykfz', 'file-sh-a.hsykfz.cn', '94.74.105.12'),
    ('sgx-hsykfz', 'sgx.hsykfz.cn', '18.162.152.59'),
    ('admin-main-shebvb', 'admin-main.shebvb.cn', '119.13.125.119'),
    ('back-main-shebvb', 'back-main.shebvb.cn', '119.13.125.119'),
    ('admin-sh-a-shebvb', 'admin-sh-a.shebvb.cn', '94.74.125.84'),
    ('back-sh-a-shebvb', 'back-sh-a.shebvb.cn', '94.74.125.84'),
    ('file-sh-a-shebvb', 'file-sh-a.shebvb.cn', '94.74.125.84'),
    ('sqcdn-wewrt', 'sqcdn.wewrt.top', '163.181.78.164'),
]

def run(name, url, **kw):
    print('REQ', name, kw.get('method','GET'), url, kw.get('resolve',''), flush=True)
    rec = c.request(name, url, **kw)
    for h in rec['hops']:
        print('  hop', h['hop'], h['status'], h['remote_ip'], h['size'], h['location'], h['stderr'][:100], flush=True)
    return rec

def ok(rec):
    return any(h['status'] is not None for h in rec['hops'])

for alias, host, ip in HOSTS:
    root = run(f'{alias}-root', f'https://{host}/', follow=True, max_hops=4)
    scheme = 'https'
    if not ok(root):
        scheme = 'http'
        run(f'{alias}-root-http-fallback', f'http://{host}/', follow=True, max_hops=4)
    run(f'{alias}-login', f'{scheme}://{host}/login', follow=True, max_hops=2)
    run(f'{alias}-robots', f'{scheme}://{host}/robots.txt', follow=False)
    run(f'{alias}-favicon', f'{scheme}://{host}/favicon.ico', follow=False)
    rnd = ''.join(random.choice(string.ascii_lowercase + string.digits) for _ in range(8))
    run(f'{alias}-notfound', f'{scheme}://{host}/nonexistent-{rnd}.html', follow=False)
    port = 443 if scheme == 'https' else 80
    run(f'{alias}-ipresolve-root', f'{scheme}://{host}/', resolve=[f'{host}:{port}:{ip}'], follow=True, max_hops=2)

# Direct-IP default vhost probes (no hostname SNI/Host)
for ip in ['119.13.90.233', '94.74.105.12', '119.13.125.119', '94.74.125.84', '18.162.152.59']:
    tag = ip.replace('.', '-')
    run(f'ip-{tag}-default-https', f'https://{ip}/', follow=True, max_hops=2, timeout=12, connect_timeout=6)
    run(f'ip-{tag}-default-http', f'http://{ip}/', follow=True, max_hops=2, timeout=12, connect_timeout=6)

c.close()
print('DONE', c.utcnow(), 'requests=', c.seq)
