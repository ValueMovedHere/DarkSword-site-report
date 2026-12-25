#!/usr/bin/env python3
"""Low-interaction static retrieval for DarkSword O.E.KI chain files.
GET only; never executes retrieved content. Rate-limited ~1 req / 1.2-2.0 s."""
import hashlib, json, os, random, subprocess, sys, time
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UA = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1'
REFERER = 'https://tf.dzhkfz.cn/next-chain/frame.html?c=O.E.KI'

HOSTS = [
    ('tf.dzhkfz.cn', 'tf_dzhkfz_cn'),
    ('ttfs.wtyubz.top', 'ttfs_wtyubz_top'),
]
PATHS = [
    ('/channel/O.E.KI/weifile/weifile.html', 'weifile.html'),
    ('/next-chain/frame.html', 'frame.html'),
    ('/next-chain/frame.html?c=O.E.KI', 'frame_c_O.E.KI.html'),
    ('/next-chain/rce_loader.js', 'rce_loader.js'),
    ('/next-chain/rce_module.js', 'rce_module.js'),
    ('/next-chain/rce_worker_18.4.js', 'rce_worker_18.4.js'),
    ('/next-chain/rce_worker_18.6.js', 'rce_worker_18.6.js'),
    ('/next-chain/rce_worker_18.7.js', 'rce_worker_18.7.js'),
    ('/next-chain/rce_module_18.6.js', 'rce_module_18.6.js'),
    ('/next-chain/rce_module_18.7.js', 'rce_module_18.7.js'),
    ('/next-chain/pe_worker.js', 'pe_worker.js'),
    ('/index.js', 'index_root.js'),
    ('/t.js', 't_root.js'),
    ('/channel/O.E.KI/weifile/index.js', 'weifile_index.js'),
    ('/channel/O.E.KI/weifile/t.js', 'weifile_t.js'),
    ('/next-chain/index.js', 'nextchain_index.js'),
]
ROOTS = [
    ('https://37ole7no82xtgse.icu/', '37ole7no82xtgse_icu_root'),
    ('https://ryh0o60i5lem3xs.icu/', 'ryh0o60i5lem3xs_icu_root'),
    ('https://asfdgf.kjd-ptd.com/', 'asfdgf_kjd_ptd_com_root'),
]

def utcnow():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def one(url, out_body, out_headers, cookie_jar, referer=REFERER, ua=UA, tag=''):
    os.makedirs(os.path.dirname(out_body), exist_ok=True)
    t0 = utcnow()
    cmd = [
        'curl', '-sS', '--max-time', '40', '--connect-timeout', '12',
        '--tlsv1.2', '-H', 'Accept-Encoding: identity',
        '-A', ua,
    ]
    if referer:
        cmd += ['-e', referer]
    if cookie_jar:
        cmd += ['-c', cookie_jar, '-b', cookie_jar]
    cmd += ['-D', out_headers, '-o', out_body,
            '-w', '%{json}', url]
    p = subprocess.run(cmd, capture_output=True, text=True)
    t1 = utcnow()
    meta = {
        'timestamp_start_utc': t0, 'timestamp_end_utc': t1, 'url': url, 'tag': tag,
        'request': {'method': 'GET', 'user_agent': ua, 'referer': referer, 'accept_encoding': 'identity'},
        'curl_exit': p.returncode, 'curl_stderr': p.stderr.strip(),
        'response_body_file': os.path.relpath(out_body, ROOT),
        'response_headers_file': os.path.relpath(out_headers, ROOT),
    }
    try:
        meta['curl_metrics'] = json.loads(p.stdout.strip() or '{}')
    except Exception:
        meta['curl_metrics_raw'] = p.stdout
    if os.path.exists(out_body):
        meta['body_bytes'] = os.path.getsize(out_body)
        meta['body_sha256'] = sha256_file(out_body)
    else:
        meta['body_bytes'] = None
        meta['body_sha256'] = None
    return meta

def main():
    run_id = '2026-12-25'
    records = []
    log_path = os.path.join(ROOT, 'requests-%s.jsonl' % run_id)
    delay_base = 1.25
    for host, slug in HOSTS:
        hdir = os.path.join(ROOT, slug)
        os.makedirs(hdir, exist_ok=True)
        jar = os.path.join(hdir, '.cookies.txt')
        for path, fname in PATHS:
            url = 'https://' + host + path
            out_body = os.path.join(hdir, fname)
            out_headers = os.path.join(hdir, fname + '.headers.txt')
            m = one(url, out_body, out_headers, jar, tag='chain')
            records.append(m)
            with open(log_path, 'a') as f:
                f.write(json.dumps(m, sort_keys=True) + '\n')
            print(m['timestamp_start_utc'], url, m['curl_exit'], m.get('curl_metrics', {}).get('http_code'), m['body_bytes'], m['body_sha256'], flush=True)
            time.sleep(delay_base + random.uniform(0.0, 0.8))
        # pause slightly longer between hosts
        time.sleep(1.0 + random.uniform(0.0, 0.7))
    cdir = os.path.join(ROOT, 'c2_roots')
    os.makedirs(cdir, exist_ok=True)
    for url, fname in ROOTS:
        out_body = os.path.join(cdir, fname + '.body')
        out_headers = os.path.join(cdir, fname + '.headers.txt')
        m = one(url, out_body, out_headers, None, tag='c2_root')
        records.append(m)
        with open(log_path, 'a') as f:
            f.write(json.dumps(m, sort_keys=True) + '\n')
        print(m['timestamp_start_utc'], url, m['curl_exit'], m.get('curl_metrics', {}).get('http_code'), m['body_bytes'], m['body_sha256'], flush=True)
        time.sleep(delay_base + random.uniform(0.0, 0.8))
    with open(os.path.join(ROOT, 'requests-%s.json' % run_id), 'w') as f:
        json.dump(records, f, indent=2, sort_keys=True)
    print('TOTAL', len(records))

if __name__ == '__main__':
    main()
