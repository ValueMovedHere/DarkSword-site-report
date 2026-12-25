import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from c2_httpcol import Collector, CHROME_UA, IPHONE_UA, CURL_UA, GOOGLEBOT_UA

OUT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
c = Collector(OUT, 'c2')
CH = 'https://tf.dzhkfz.cn/next-chain/frame.html?c=O.E.KI'

def R(name, url, **kw):
    print('REQ', name, url, kw.get('method','GET'), kw.get('ua','chrome')[:20], flush=True)
    rec = c.request(name, url, **kw)
    for h in rec['hops']:
        print('  hop', h['hop'], h['status'], h['remote_ip'], h['size'], h['location'], h['stderr'][:80], flush=True)
    return rec

# ---- C2 hostnames: baseline Chrome desktop UA ----
for alias, host in [('37ole','37ole7no82xtgse.icu'), ('ryh0','ryh0o60i5lem3xs.icu'), ('asfdgf','asfdgf.kjd-ptd.com')]:
    R(f'{alias}-root', f'https://{host}/')
    R(f'{alias}-adm', f'https://{host}/adm')
    R(f'{alias}-adm-slash', f'https://{host}/adm/')
    R(f'{alias}-robots', f'https://{host}/robots.txt')
    R(f'{alias}-favicon', f'https://{host}/favicon.ico')
    R(f'{alias}-beacon-get', f'https://{host}/beacon')
    R(f'{alias}-result-get', f'https://{host}/result')
    R(f'{alias}-head-root', f'https://{host}/', method='HEAD')

R('37ole-health', 'https://37ole7no82xtgse.icu/health')
R('37ole-api', 'https://37ole7no82xtgse.icu/api')
R('37ole-api-status', 'https://37ole7no82xtgse.icu/api/status')
R('asfdgf-health', 'https://asfdgf.kjd-ptd.com/health')

# ---- UA / Referer variants (OPSEC cloaking checks) ----
R('37ole-root-iphone', 'https://37ole7no82xtgse.icu/', ua=IPHONE_UA)
R('37ole-root-curl', 'https://37ole7no82xtgse.icu/', ua=CURL_UA)
R('37ole-root-googlebot', 'https://37ole7no82xtgse.icu/', ua=GOOGLEBOT_UA)
R('37ole-root-refchain', 'https://37ole7no82xtgse.icu/', referer=CH)
R('37ole-root-refchain-iphone', 'https://37ole7no82xtgse.icu/', referer=CH, ua=IPHONE_UA)
R('asfdgf-root-iphone', 'https://asfdgf.kjd-ptd.com/', ua=IPHONE_UA)
R('asfdgf-root-curl', 'https://asfdgf.kjd-ptd.com/', ua=CURL_UA)
R('asfdgf-root-googlebot', 'https://asfdgf.kjd-ptd.com/', ua=GOOGLEBOT_UA)
R('asfdgf-root-refchain', 'https://asfdgf.kjd-ptd.com/', referer=CH)
R('asfdgf-adm-iphone', 'https://asfdgf.kjd-ptd.com/adm', ua=IPHONE_UA)
R('asfdgf-adm-refchain', 'https://asfdgf.kjd-ptd.com/adm', referer=CH)
R('asfdgf-adm-slash-iphone', 'https://asfdgf.kjd-ptd.com/adm/', ua=IPHONE_UA)
R('asfdgf-adm-slash-refchain', 'https://asfdgf.kjd-ptd.com/adm/', referer=CH)
R('ryh0-root-iphone', 'https://ryh0o60i5lem3xs.icu/', ua=IPHONE_UA)
R('ryh0-root-refchain', 'https://ryh0o60i5lem3xs.icu/', referer=CH)

# ---- Direct IP 3.0.239.81: default vhost + Host/SNI variants ----
R('ip-c2-default-https', 'https://3.0.239.81/')
R('ip-c2-default-http', 'http://3.0.239.81/')
R('ip-c2-host37ole-sniip', 'https://3.0.239.81/', host_header='37ole7no82xtgse.icu')
R('ip-c2-hostasfdgf-sniip', 'https://3.0.239.81/', host_header='asfdgf.kjd-ptd.com')
for alias, host in [('37ole','37ole7no82xtgse.icu'), ('ryh0','ryh0o60i5lem3xs.icu'), ('asfdgf','asfdgf.kjd-ptd.com')]:
    R(f'ip-c2-{alias}-https-resolve', f'https://{host}/', resolve=[f'{host}:443:3.0.239.81'])
    R(f'ip-c2-{alias}-http-resolve', f'http://{host}/', resolve=[f'{host}:80:3.0.239.81'])

# ---- kjd-ptd.com CT sibling names tested at C2 IP (SNI/Host, GET / only) ----
for sub in ['back-sh-d', 'file-sh-d', 'merww-sh-d']:
    h = f'{sub}.kjd-ptd.com'
    R(f'ip-c2-kjd-{sub}-resolve', f'https://{h}/', resolve=[f'{h}:443:3.0.239.81'])

# ---- historical C2 IP 54.254.139.54 ----
T = dict(timeout=9, connect_timeout=5, follow=False)
R('ip54-default-https', 'https://54.254.139.54/', **T)
R('ip54-default-http', 'http://54.254.139.54/', **T)
R('ip54-37ole-https-resolve', 'https://37ole7no82xtgse.icu/', resolve=['37ole7no82xtgse.icu:443:54.254.139.54'], **T)
R('ip54-asfdgf-https-resolve', 'https://asfdgf.kjd-ptd.com/', resolve=['asfdgf.kjd-ptd.com:443:54.254.139.54'], **T)
R('ip54-37ole-http-resolve', 'http://37ole7no82xtgse.icu/', resolve=['37ole7no82xtgse.icu:80:54.254.139.54'], **T)

# ---- kjd-ptd.com apex (no A expected) ----
R('kjd-apex-https', 'https://kjd-ptd.com/')
R('kjd-apex-http', 'http://kjd-ptd.com/')

c.close()
print('DONE', c.utcnow(), 'requests=', c.seq)
