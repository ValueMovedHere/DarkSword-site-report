import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from c2_httpcol import Collector, CHROME_UA

OUT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
c = Collector(OUT, 'c2', resume=True)

def R(name, url, **kw):
    print('REQ', name, url, kw.get('method','GET'), kw.get('resolve',''), flush=True)
    rec = c.request(name, url, **kw)
    for h in rec['hops']:
        print('  hop', h['hop'], h['status'], h['remote_ip'], h['size'], h['location'], h['stderr'][:120], flush=True)
    return rec

T = dict(timeout=9, connect_timeout=5, follow=False)
R('ip54-default-https', 'https://54.254.139.54/', **T)
R('ip54-default-http', 'http://54.254.139.54/', **T)
R('ip54-37ole-https-resolve', 'https://37ole7no82xtgse.icu/', resolve=['37ole7no82xtgse.icu:443:54.254.139.54'], **T)
R('ip54-asfdgf-https-resolve', 'https://asfdgf.kjd-ptd.com/', resolve=['asfdgf.kjd-ptd.com:443:54.254.139.54'], **T)
R('ip54-37ole-http-resolve', 'http://37ole7no82xtgse.icu/', resolve=['37ole7no82xtgse.icu:80:54.254.139.54'], **T)
R('kjd-apex-https', 'https://kjd-ptd.com/')
R('kjd-apex-http', 'http://kjd-ptd.com/')

# Retry kjd-ptd CT sibling names at C2 IP over HTTP/1.1 (HTTP/2 stream reset observed on first attempt)
for sub in ['back-sh-d', 'file-sh-d', 'merww-sh-d']:
    h = f'{sub}.kjd-ptd.com'
    R(f'ip-c2-kjd-{sub}-resolve-h11', f'https://{h}/', resolve=[f'{h}:443:3.0.239.81'], extra=['--http1.1'], follow=False)

c.close()
print('DONE', c.utcnow(), 'total_requests=', c.seq)
