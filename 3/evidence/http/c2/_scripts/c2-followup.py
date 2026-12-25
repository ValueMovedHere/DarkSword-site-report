import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from c2_httpcol import Collector, CHROME_UA, IPHONE_UA, CURL_UA, GOOGLEBOT_UA

OUT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
c = Collector(OUT, 'c2', resume=True)
CH = 'https://tf.dzhkfz.cn/next-chain/frame.html?c=O.E.KI'

def R(name, url, **kw):
    print('REQ', name, url, kw.get('method','GET'), kw.get('ua','chrome')[:24], flush=True)
    rec = c.request(name, url, **kw)
    for h in rec['hops']:
        print('  hop', h['hop'], h['status'], h['remote_ip'], h['size'], h['location'], h['stderr'][:120], flush=True)
    return rec

# Direct login page GETs + UA/referer cloaking checks (no submission)
R('asfdgf-login', 'https://asfdgf.kjd-ptd.com/adm/login', follow=False)
R('asfdgf-login-head', 'https://asfdgf.kjd-ptd.com/adm/login', method='HEAD')
R('asfdgf-login-iphone', 'https://asfdgf.kjd-ptd.com/adm/login', ua=IPHONE_UA, follow=False)
R('asfdgf-login-curl', 'https://asfdgf.kjd-ptd.com/adm/login', ua=CURL_UA, follow=False)
R('asfdgf-login-googlebot', 'https://asfdgf.kjd-ptd.com/adm/login', ua=GOOGLEBOT_UA, follow=False)
R('asfdgf-login-refchain', 'https://asfdgf.kjd-ptd.com/adm/login', referer=CH, follow=False)
R('asfdgf-static-adm-css', 'https://asfdgf.kjd-ptd.com/static/adm.css', follow=False)

# Confirm admin path is not on the decoy C2 vhosts
R('37ole-adm-login', 'https://37ole7no82xtgse.icu/adm/login', follow=False)
R('ryh0-adm-login', 'https://ryh0o60i5lem3xs.icu/adm/login', follow=False)

# Default/unknown Host over HTTP/1.1 (HTTP/2 probe got PROTOCOL_ERROR)
R('ip-c2-default-https-h11', 'https://3.0.239.81/', extra=['--http1.1'], follow=False, timeout=12, connect_timeout=6)
R('ip-c2-unknownhost-https-h11', 'https://3.0.239.81/', host_header='unknown.invalid', extra=['--http1.1'], follow=False, timeout=12, connect_timeout=6)
R('ip-c2-unknownhost-http-h11', 'http://3.0.239.81/', host_header='unknown.invalid', extra=['--http1.1'], follow=False, timeout=12, connect_timeout=6)

c.close()
print('DONE', c.utcnow(), 'total_requests=', c.seq)
