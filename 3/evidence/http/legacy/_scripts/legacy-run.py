import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from legacy_httpcol import Collector

OUT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
c = Collector(OUT, 'legacy')

def run(name, url, **kw):
    print('REQ', name, kw.get('method','GET'), url, kw.get('resolve',''), flush=True)
    rec = c.request(name, url, **kw)
    for h in rec['hops']:
        print('  hop', h['hop'], h['status'], h['remote_ip'], h['size'], h['location'], h['stderr'][:120], flush=True)
    return rec

def ok(rec):
    return any(h['status'] is not None for h in rec['hops'])

# --- Expected-dead / suspended: hsylc888.com + subdomains ---
for alias, host in [('hsylc', 'hsylc888.com'), ('hsylc-c2', 'c2.hsylc888.com'), ('hsylc-admin', 'admin.hsylc888.com'), ('hsylc-www', 'www.hsylc888.com')]:
    run(f'{alias}-https', f'https://{host}/', follow=False, timeout=10, connect_timeout=5)
    run(f'{alias}-http', f'http://{host}/', follow=False, timeout=10, connect_timeout=5)

# --- sddfgth.top and xzt: now CNAME to expired.hichina.com parking ---
for alias, host in [('sddfgth-apex', 'sddfgth.top'), ('sddfgth-xzt', 'xzt.sddfgth.top')]:
    r = run(f'{alias}-https', f'https://{host}/', follow=True, max_hops=4)
    run(f'{alias}-http', f'http://{host}/', follow=True, max_hops=4)
    if ok(r):
        run(f'{alias}-favicon', f'https://{host}/favicon.ico', follow=False)

# --- baoz3.top: CNAME to dead AWS ELB ---
run('baoz3-https', 'https://baoz3.top/', follow=False, timeout=10, connect_timeout=5)
run('baoz3-http', 'http://baoz3.top/', follow=False, timeout=10, connect_timeout=5)

# --- dkj84dkfgljf74.vip (156.225.81.133) ---
r = run('dkj84-root', 'https://dkj84dkfgljf74.vip/', follow=True, max_hops=4)
run('dkj84-http', 'http://dkj84dkfgljf74.vip/', follow=True, max_hops=4)
if ok(r):
    run('dkj84-robots', 'https://dkj84dkfgljf74.vip/robots.txt', follow=False)
    run('dkj84-favicon', 'https://dkj84dkfgljf74.vip/favicon.ico', follow=False)

# --- Direct IPs with correct Host/SNI (+ default IP behavior) ---
# 156.225.81.133 -> dkj84dkfgljf74.vip
run('ip-156-225-81-133-default-https', 'https://156.225.81.133/', follow=True, max_hops=2, timeout=12, connect_timeout=6)
run('ip-156-225-81-133-default-http', 'http://156.225.81.133/', follow=True, max_hops=2, timeout=12, connect_timeout=6)
run('ip-156-225-81-133-dkj84-resolve-https', 'https://dkj84dkfgljf74.vip/', resolve=['dkj84dkfgljf74.vip:443:156.225.81.133'], follow=True, max_hops=2)
run('ip-156-225-81-133-dkj84-resolve-http', 'http://dkj84dkfgljf74.vip/', resolve=['dkj84dkfgljf74.vip:80:156.225.81.133'], follow=True, max_hops=2)

# 64.32.9.195 -> 99vv89.com (landing site baseline IP)
run('ip-64-32-9-195-default-https', 'https://64.32.9.195/', follow=True, max_hops=2, timeout=12, connect_timeout=6)
run('ip-64-32-9-195-default-http', 'http://64.32.9.195/', follow=True, max_hops=2, timeout=12, connect_timeout=6)
r = run('ip-64-32-9-195-99vv89-resolve-https', 'https://99vv89.com/', resolve=['99vv89.com:443:64.32.9.195'], follow=True, max_hops=3)
run('ip-64-32-9-195-99vv89-resolve-http', 'http://99vv89.com/', resolve=['99vv89.com:80:64.32.9.195'], follow=True, max_hops=3)
if ok(r):
    run('ip-64-32-9-195-99vv89-favicon', 'https://99vv89.com/favicon.ico', resolve=['99vv89.com:443:64.32.9.195'], follow=False)

# 170.178.180.235 -> 99re.me (landing site baseline IP)
run('ip-170-178-180-235-default-https', 'https://170.178.180.235/', follow=True, max_hops=2, timeout=12, connect_timeout=6)
run('ip-170-178-180-235-default-http', 'http://170.178.180.235/', follow=True, max_hops=2, timeout=12, connect_timeout=6)
r = run('ip-170-178-180-235-99re-resolve-https', 'https://99re.me/', resolve=['99re.me:443:170.178.180.235'], follow=True, max_hops=3)
run('ip-170-178-180-235-99re-resolve-http', 'http://99re.me/', resolve=['99re.me:80:170.178.180.235'], follow=True, max_hops=3)
if ok(r):
    run('ip-170-178-180-235-99re-favicon', 'https://99re.me/favicon.ico', resolve=['99re.me:443:170.178.180.235'], follow=False)

c.close()
print('DONE', c.utcnow(), 'requests=', c.seq)
