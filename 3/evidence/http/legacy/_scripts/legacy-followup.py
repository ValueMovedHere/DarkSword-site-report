import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from legacy_httpcol import Collector

OUT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
c = Collector(OUT, 'legacy', resume=True)

def R(name, url, **kw):
    rec = c.request(name, url, **kw)
    for h in rec['hops']:
        print(name, 'hop', h['hop'], h['status'], h['remote_ip'], h['size'], h['location'], h['stderr'][:110], flush=True)
    return rec

# sddfgth.top now CNAMEs to expired.hichina.com which resolves to three IPs.
# Probe each resolved parking IP explicitly over 80/443 with Host/SNI sddfgth.top.
for ip in ['47.76.127.217', '47.91.170.222', '8.218.208.240']:
    tag = ip.replace('.', '-')
    T = dict(follow=False, timeout=7, connect_timeout=4, resolve=[f'sddfgth.top:443:{ip}'])
    R(f'sddfgth-ip-{tag}-https', 'https://sddfgth.top/', **T)
    R(f'sddfgth-ip-{tag}-http', 'http://sddfgth.top/', follow=False, timeout=7, connect_timeout=4, resolve=[f'sddfgth.top:80:{ip}'])

R('sddfgth-xzt-ip-47.91.170.222-https', 'https://xzt.sddfgth.top/', follow=False, timeout=7, connect_timeout=4, resolve=['xzt.sddfgth.top:443:47.91.170.222'])
R('sddfgth-xzt-ip-47.91.170.222-http', 'http://xzt.sddfgth.top/', follow=False, timeout=7, connect_timeout=4, resolve=['xzt.sddfgth.top:80:47.91.170.222'])

c.close()
print('DONE', c.utcnow(), 'total_requests=', c.seq)
