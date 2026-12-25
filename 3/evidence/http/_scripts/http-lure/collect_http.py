#!/usr/bin/env python3
"""HTTP collection for lure/landing and O.E.KI delivery nodes (task-3).

Phases: lure | delivery | cloak | verify | favicon | all
Read-only GET/HEAD/OPTIONS with ~1 request/sec pacing. No form submission,
no login, no payload execution, no port scanning.
"""
import json
import os
import random
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urljoin, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as C

LIMITER = C.RateLimiter(min_delay=1.15, jitter=0.45)

LURE_TARGETS = [
    ('gepvh_49646_video', 'https://gepvh.com/49646/video.html', 'gepvh.com', 'gepvh 49646 video page'),
    ('gepvh_root', 'https://gepvh.com/', 'gepvh.com', 'gepvh root'),
    ('99vv89_root', 'https://99vv89.com/', '99vv89.com', 'landing root'),
    ('99vv82_root', 'https://www.99vv82.com/', 'www.99vv82.com', 'landing root'),
    ('qyul30_root', 'https://qyul30.com/', 'qyul30.com', 'landing root'),
    ('99jj16_root', 'https://99jj16.com/', '99jj16.com', 'landing root'),
    ('qyl0016_root', 'https://qyl0016.com/', 'qyl0016.com', 'landing root'),
    ('99re_root', 'https://99re.me/', '99re.me', 'landing root'),
    ('zgg77_root', 'https://zgg77.com/', 'zgg77.com', 'landing root'),
]

GEPVH_HEAD_TARGETS = [
    ('gepvh_49646_preview_jpg_head', 'https://gepvh.com/49646/preview.mp4.jpg', 'HEAD metadata for og:image preview'),
    ('gepvh_49646_mp4_head', 'https://gepvh.com/49646/49646.mp4', 'HEAD metadata for og:video mp4'),
]

DELIVERY_HOSTS = [
    ('tf', 'tf.dzhkfz.cn'),
    ('ttfs', 'ttfs.wtyubz.top'),
]


def parse_body_and_save(meta, base_url, phase):
    final = meta.get('final') or {}
    body_file = final.get('body_file')
    if not body_file:
        return None
    p = C.ROOT / body_file
    if not p.exists():
        return None
    ct = final.get('content_type') or ''
    raw = p.read_bytes()
    is_html = ('html' in ct.lower()) or p.suffix in ('.html', '.htm') or raw[:512].lstrip().lower().startswith(b'<!doctype html')
    if not is_html:
        return None
    text, enc = C.decode_html(raw, ct)
    feats = C.parse_html_features(text, base_url)
    feats['decoded_encoding'] = enc
    feats['body_file'] = body_file
    out = C.ROOT / '3/evidence/http' / ('lure' if phase == 'lure' else 'delivery') / 'meta' / (meta['obs_id'] + '.parsed.json')
    C.jwrite(out, feats)
    return str(out.relative_to(C.ROOT)), feats


def phase_lure():
    print('=== PHASE lure start', C.utc_now())
    for obs_id, url, host, desc in LURE_TARGETS:
        meta = C.fetch(url, obs_id, 'lure', profile='iphone_18_7', follow=True,
                       save_body=True, body_subdir='pages', rate_limiter=LIMITER,
                       notes=desc)
        final = meta['final'] or {}
        parsed = parse_body_and_save(meta, meta['final_url'], 'lure')
        if parsed:
            meta['parsed_file'] = parsed[0]
            C.jwrite(C.LURE / 'meta' / (obs_id + '.json'), meta)
            f = parsed[1]
            print(f"{obs_id}: {final.get('status')} hops={len(meta['hops'])} final={meta['final_url']} size={final.get('body_size')} title={f['title']!r} iframes={len(f['iframes'])} hidden={f['hidden_iframe_present']}")
        else:
            print(f"{obs_id}: {final.get('status')} hops={len(meta['hops'])} final={meta['final_url']} size={final.get('body_size')} ct={final.get('content_type')} (non-html)")
    for obs_id, url, desc in GEPVH_HEAD_TARGETS:
        meta = C.fetch(url, obs_id, 'lure', profile='iphone_18_7', method='HEAD', follow=False,
                       save_body=False, rate_limiter=LIMITER, notes=desc)
        final = meta['final'] or {}
        print(f"{obs_id}: HEAD status={final.get('status')} ct={final.get('content_type')} len={C.hget(final, 'content-length')} last-mod={final.get('last_modified')}")
    print('=== PHASE lure done', C.utc_now())


def phase_delivery():
    print('=== PHASE delivery start', C.utc_now())
    for prefix, host in DELIVERY_HOSTS:
        base = f'https://{host}'
        # root
        m = C.fetch(base + '/', f'{prefix}_root', 'delivery', follow=True, save_body=True,
                    body_subdir='pages', rate_limiter=LIMITER, notes='delivery root GET')
        f = m['final'] or {}
        parse_body_and_save(m, m['final_url'], 'delivery')
        print(f"{prefix}_root: {f.get('status')} final={m['final_url']} size={f.get('body_size')} ct={f.get('content_type')}")
        # weifile
        m = C.fetch(base + '/channel/O.E.KI/weifile/weifile.html', f'{prefix}_weifile', 'delivery',
                    follow=False, save_body=True, body_subdir='chain', body_name=f'{prefix}_weifile.html',
                    rate_limiter=LIMITER, notes='O.E.KI weifile')
        f = m['final'] or {}
        parsed = parse_body_and_save(m, base + '/channel/O.E.KI/weifile/weifile.html', 'delivery')
        if parsed:
            m['parsed_file'] = parsed[0]; C.jwrite(C.DELIV / 'meta' / (f'{prefix}_weifile.json'), m)
        print(f"{prefix}_weifile: {f.get('status')} size={f.get('body_size')} sha={f.get('body_sha256')} etag={f.get('etag')} lastmod={f.get('last_modified')}")
        # frame (no query) and frame?c=O.E.KI
        for tag, path in [('frame', '/next-chain/frame.html'), ('frame_c', '/next-chain/frame.html?c=O.E.KI')]:
            m = C.fetch(base + path, f'{prefix}_{tag}', 'delivery', follow=False, save_body=True,
                        body_subdir='chain', body_name=f'{prefix}_{tag}.html', rate_limiter=LIMITER,
                        notes=f'{tag} GET')
            f = m['final'] or {}
            parse_body_and_save(m, base + path, 'delivery')
            print(f"{prefix}_{tag}: {f.get('status')} size={f.get('body_size')} sha={f.get('body_sha256')} etag={f.get('etag')} lastmod={f.get('last_modified')}")
        # rce_loader HEAD+GET hash only
        m = C.fetch(base + '/next-chain/rce_loader.js', f'{prefix}_rce_loader_head', 'delivery',
                    method='HEAD', follow=False, save_body=False, rate_limiter=LIMITER,
                    notes='rce_loader HEAD')
        f = m['final'] or {}
        print(f"{prefix}_rce_loader_head: {f.get('status')} len={C.hget(f, 'content-length')} etag={f.get('etag')} lastmod={f.get('last_modified')}")
        m = C.fetch(base + '/next-chain/rce_loader.js', f'{prefix}_rce_loader_get', 'delivery',
                    follow=False, save_body=False, rate_limiter=LIMITER,
                    notes='rce_loader GET hash only (task-5 analyses payloads)')
        f = m['final'] or {}
        print(f"{prefix}_rce_loader_get: {f.get('status')} size={f.get('body_size')} sha={f.get('body_sha256')} etag={f.get('etag')}")
        # pe_worker HEAD+GET hash only
        m = C.fetch(base + '/next-chain/pe_worker.js', f'{prefix}_pe_worker_head', 'delivery',
                    method='HEAD', follow=False, save_body=False, rate_limiter=LIMITER,
                    notes='pe_worker HEAD')
        f = m['final'] or {}
        print(f"{prefix}_pe_worker_head: {f.get('status')} len={C.hget(f, 'content-length')} etag={f.get('etag')} lastmod={f.get('last_modified')}")
        m = C.fetch(base + '/next-chain/pe_worker.js', f'{prefix}_pe_worker_get', 'delivery',
                    follow=False, save_body=False, rate_limiter=LIMITER,
                    notes='pe_worker GET hash only (task-5 analyses payloads)')
        f = m['final'] or {}
        print(f"{prefix}_pe_worker_get: {f.get('status')} size={f.get('body_size')} sha={f.get('body_sha256')} etag={f.get('etag')}")
        # /hit bare GET (no t/k params; do not submit telemetry data) and OPTIONS
        m = C.fetch(base + '/hit', f'{prefix}_hit_bare', 'delivery', follow=False, save_body=True,
                    body_subdir='pages', rate_limiter=LIMITER,
                    notes='bare /hit GET without t/k parameters; intentionally did not submit hit params')
        f = m['final'] or {}
        print(f"{prefix}_hit_bare: {f.get('status')} ct={f.get('content_type')} size={f.get('body_size')} set-cookie={f.get('set_cookie')}")
        m = C.fetch(base + '/hit', f'{prefix}_hit_options', 'delivery', method='OPTIONS', follow=False,
                    save_body=False, rate_limiter=LIMITER, notes='OPTIONS /hit')
        f = m['final'] or {}
        print(f"{prefix}_hit_options: {f.get('status')} allow={C.hget(f, 'allow')}")
        # log.html, index.js, wrong channel, unknown path, missing asset, http root
        for obs, path, subdir, save, note in [
            ('log_html', '/log.html', 'pages', True, 'legacy hit endpoint'),
            ('index_js', '/index.js', 'chain', True, 'iOS<18 branch entry (fetched per task; not analysed)'),
            ('wrong_channel', '/channel/X.Y.ZZ/weifile/weifile.html', 'errors', True, 'wrong channel error-handling test'),
            ('unknown_path', '/unknown-path-20261225-lurecheck', 'errors', True, 'unknown path error-page fingerprint'),
            ('missing_asset', '/next-chain/does-not-exist-20261225.js', 'errors', True, 'missing chain asset error-page fingerprint'),
        ]:
            body_name = None
            if obs == 'index_js':
                body_name = f'{prefix}_index.js'
            m = C.fetch(base + path, f'{prefix}_{obs}', 'delivery', follow=False, save_body=save,
                        body_subdir=subdir, body_name=body_name, rate_limiter=LIMITER, notes=note)
            f = m['final'] or {}
            print(f"{prefix}_{obs}: {f.get('status')} ct={f.get('content_type')} size={f.get('body_size')} sha={f.get('body_sha256')} server={f.get('server')}")
        # http root redirect behaviour
        m = C.fetch(f'http://{host}/', f'{prefix}_http_root', 'delivery', follow=True, save_body=True,
                    body_subdir='pages', rate_limiter=LIMITER, notes='plain HTTP root redirect test')
        f = m['final'] or {}
        print(f"{prefix}_http_root: {f.get('status')} hops={len(m['hops'])} final={m['final_url']}")
    print('=== PHASE delivery done', C.utc_now())


def phase_cloak():
    print('=== PHASE cloak start', C.utc_now())
    ua_targets = [
        ('gepvh_video', 'https://gepvh.com/49646/video.html', 'lure', 'ua', True),
        ('tf_weifile', 'https://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html', 'delivery', 'ua', True),
        ('tf_frame_c', 'https://tf.dzhkfz.cn/next-chain/frame.html?c=O.E.KI', 'delivery', 'ua', True),
        ('tf_pe_worker', 'https://tf.dzhkfz.cn/next-chain/pe_worker.js', 'delivery', 'ua', False),
    ]
    profile_order = ['iphone_18_7', 'iphone_17_0', 'iphone_19_0', 'desktop_chrome', 'googlebot', 'curl_default', 'empty_ua']
    for tag, url, phase, subdir, save in ua_targets:
        for prof in profile_order:
            obs_id = f'ua_{tag}_{prof}'
            m = C.fetch(url, obs_id, phase, profile=prof, follow=False, save_body=save,
                        body_subdir=subdir, rate_limiter=LIMITER,
                        notes=f'UA cloaking matrix: {tag} / {prof}')
            f = m['final'] or {}
            if f.get('body_saved'):
                parse_body_and_save(m, url, phase)
            print(f"{obs_id}: {f.get('status')} size={f.get('body_size')} sha={(f.get('body_sha256') or '')[:16]} ct={f.get('content_type')} ce={C.hget(f, 'content-encoding')}")
    # Referer matrix
    frame_url = 'https://tf.dzhkfz.cn/next-chain/frame.html?c=O.E.KI'
    ref_tests = [
        ('ref_frame_gepvh', frame_url, 'https://gepvh.com/49646/video.html', 'delivery', True, 'frame+c with gepvh referer'),
        ('ref_frame_weifile', frame_url, 'https://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html', 'delivery', True, 'frame+c with weifile referer'),
        ('ref_frame_wrong', frame_url, 'https://example.com/', 'delivery', True, 'frame+c with wrong referer'),
        ('ref_rce_loader_correct', 'https://tf.dzhkfz.cn/next-chain/rce_loader.js', frame_url, 'delivery', False, 'rce_loader with frame referer'),
        ('ref_rce_loader_wrong', 'https://tf.dzhkfz.cn/next-chain/rce_loader.js', 'https://example.com/', 'delivery', False, 'rce_loader with wrong referer'),
        ('ref_pe_worker_correct', 'https://tf.dzhkfz.cn/next-chain/pe_worker.js', frame_url, 'delivery', False, 'pe_worker with frame referer'),
        ('ref_pe_worker_wrong', 'https://tf.dzhkfz.cn/next-chain/pe_worker.js', 'https://example.com/', 'delivery', False, 'pe_worker with wrong referer'),
        ('ref_weifile_gepvh', 'https://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html', 'https://gepvh.com/49646/video.html', 'delivery', True, 'weifile with gepvh referer'),
        ('ref_weifile_wrong', 'https://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html', 'https://example.com/', 'delivery', True, 'weifile with wrong referer'),
    ]
    for obs_id, url, ref, phase, save, note in ref_tests:
        m = C.fetch(url, obs_id, phase, profile='iphone_18_7', referer=ref, follow=False,
                    save_body=save, body_subdir='ua', rate_limiter=LIMITER, notes=note)
        f = m['final'] or {}
        print(f"{obs_id}: {f.get('status')} size={f.get('body_size')} sha={(f.get('body_sha256') or '')[:16]}")
    # HEAD vs GET
    head_tests = [
        ('head_gepvh_49646_video', 'https://gepvh.com/49646/video.html', 'lure'),
        ('head_tf_weifile', 'https://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html', 'delivery'),
        ('head_tf_frame_c', 'https://tf.dzhkfz.cn/next-chain/frame.html?c=O.E.KI', 'delivery'),
    ]
    for obs_id, url, phase in head_tests:
        m = C.fetch(url, obs_id, phase, profile='iphone_18_7', method='HEAD', follow=False,
                    save_body=False, rate_limiter=LIMITER, notes='HEAD vs GET comparison')
        f = m['final'] or {}
        print(f"{obs_id}: {f.get('status')} ct={f.get('content_type')} len={C.hget(f, 'content-length')} etag={f.get('etag')} lastmod={f.get('last_modified')}")
    # /hit behaviour with a cookie jar: weifile -> /hit -> weifile -> pe_worker HEAD
    print('--- /hit cookie-jar behaviour sequence', C.utc_now())
    jar = C.WORK / 'tmp' / 'tf_hit_cookiejar.txt'
    for p in (jar,):
        if p.exists(): p.unlink()
    seq = [
        ('hitsq_1_weifile_before', 'GET', 'https://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html', 'pages', True),
        ('hitsq_2_hit_bare', 'GET', 'https://tf.dzhkfz.cn/hit', 'pages', True),
        ('hitsq_3_weifile_after', 'GET', 'https://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html', 'pages', True),
        ('hitsq_4_frame_after', 'GET', frame_url, 'pages', True),
        ('hitsq_5_pe_worker_head_after', 'HEAD', 'https://tf.dzhkfz.cn/next-chain/pe_worker.js', 'pages', False),
    ]
    for obs_id, method, url, subdir, save in seq:
        LIMITER.wait()
        hdr = C.DELIV / 'headers' / f'{obs_id}.hdr'
        body = C.WORK / 'tmp' / f'{obs_id}.body'
        if body.exists(): body.unlink()
        cmd = ['curl', '-sS', '-4', '--globoff', '--max-time', '30', '--connect-timeout', '10',
               '-D', str(hdr), '-o', str(body), '-c', str(jar), '-b', str(jar)]
        if method == 'HEAD':
            cmd += ['--head']
        else:
            cmd += ['--compressed']
        prof = C.UA_PROFILES['iphone_18_7']
        cmd += ['-A', prof['ua']]
        for k, v in C.BROWSER_HEADERS.items():
            cmd += ['-H', f'{k}: {v}']
        cmd += ['-w', C.CURL_WF, url]
        t0 = C.utc_now()
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
        t1 = C.utc_now()
        hdr_text = hdr.read_text(errors='replace') if hdr.exists() else ''
        blocks = C.parse_headers_text(hdr_text)
        block = blocks[-1] if blocks else None
        body_saved = False
        body_path_final = None
        body_sha = None
        if method == 'HEAD' and body.exists():
            body.unlink()
        body_size = body.stat().st_size if body.exists() else 0
        if save and body.exists() and body_size > 0:
            body_path_final = C.DELIV / subdir / f'{obs_id}.body'
            os.replace(body, body_path_final)
            body_saved = True
            body_sha = C.sha256_file(body_path_final)
        elif body.exists():
            body_sha = C.sha256_file(body)
            body.unlink()
        meta = {
            'obs_id': obs_id, 'phase': 'cloak', 'timestamp_utc': t0, 'timestamp_utc_end': t1,
            'request': {'method': method, 'url': url, 'ua_profile': 'iphone_18_7', 'cookie_jar': True,
                        'notes': '/hit behaviour sequence with persistent cookie jar' + (' (HEAD)' if method == 'HEAD' else '')},
            'hops': [{'hop': 0, 'request_url': url, 'method': method,
                      'status': (block or {}).get('status'), 'status_line': (block or {}).get('status_line'),
                      'headers_file': str(hdr.relative_to(C.ROOT)), 'headers': (block or {}).get('headers', {}),
                      'set_cookie': C.hgetall(block, 'set-cookie') if block else [],
                      'body_file': str(body_path_final.relative_to(C.ROOT)) if body_saved else None,
                      'body_saved': body_saved, 'body_size': body_size if body_saved else None,
                      'body_sha256': body_sha,
                      'etag': C.hget(block, 'etag') if block else None,
                      'last_modified': C.hget(block, 'last-modified') if block else None,
                      'content_type': C.hget(block, 'content-type') if block else None,
                      'curl_rc': p.returncode, 'curl_stderr': (p.stderr or '').strip()}],
            'final': None, 'final_url': url,
        }
        meta['final'] = meta['hops'][0]
        C.jwrite(C.DELIV / 'meta' / f'{obs_id}.json', meta)
        with open(C.WORK / 'observations.jsonl', 'a', encoding='utf-8') as lf:
            lf.write(json.dumps({'obs_id': obs_id, 'phase': 'cloak', 'timestamp_utc': t0, 'method': method,
                                 'url': url, 'final_url': url, 'status': (block or {}).get('status'),
                                 'body_sha256': body_sha, 'body_size': body_size if body_saved else None,
                                 'body_file': meta['hops'][0]['body_file'],
                                 'meta_file': str((C.DELIV / 'meta' / f'{obs_id}.json').relative_to(C.ROOT))},
                                 ensure_ascii=False) + '\n')
        print(f"{obs_id}: {meta['hops'][0]['status']} sha={(body_sha or '')[:16]} set-cookie={len(meta['hops'][0]['set_cookie'])}")
    print('=== PHASE cloak done', C.utc_now())


def phase_extra():
    print('=== PHASE extra start', C.utc_now())  # relative weifile/index.js branch + channel variations
    for prefix, host in DELIVERY_HOSTS:
        base = f'https://{host}'
        for tag, path, method, save in [
            ('rel_index_js_head', '/channel/O.E.KI/weifile/index.js', 'HEAD', False),
            ('rel_index_js_get', '/channel/O.E.KI/weifile/index.js', 'GET', False),
            ('rel_index_js_wrong_channel_head', '/channel/X.Y.ZZ/weifile/index.js', 'HEAD', False),
        ]:
            m = C.fetch(base + path, f'{prefix}_{tag}', 'delivery', method=method, follow=False,
                        save_body=save, rate_limiter=LIMITER,
                        notes=f'relative weifile index.js branch check ({method})')
            f = m['final'] or {}
            print(f"{prefix}_{tag}: {f.get('status')} ct={f.get('content_type')} size={C.hget(f, 'content-length') or f.get('body_size')} sha={(f.get('body_sha256') or '')[:16]} lastmod={f.get('last_modified')}")
    print('=== PHASE extra done', C.utc_now())


def phase_iso():
    print('=== PHASE iso start', C.utc_now())
    # Isolate what caused the gepvh curl_default body difference (CF Insights beacon): UA vs Accept headers.
    C.UA_PROFILES['curl_ua_browser_hdrs'] = {'ua': 'curl/8.24.0-rc2', 'browser': True, 'desc': 'curl UA with browser Accept headers'}
    C.UA_PROFILES['iphone_ua_bare_hdrs'] = {'ua': C.IPHONE_18_7, 'browser': False, 'desc': 'iPhone Safari UA with no browser Accept headers'}
    for tag, prof in [('curl_ua_browser_hdrs', 'curl_ua_browser_hdrs'), ('iphone_ua_bare_hdrs', 'iphone_ua_bare_hdrs')]:
        m = C.fetch('https://gepvh.com/49646/video.html', f'iso_gepvh_{tag}', 'lure', profile=prof,
                    follow=False, save_body=True, body_subdir='ua', rate_limiter=LIMITER,
                    notes=f'isolation test for gepvh response difference ({prof})')
        f = m['final'] or {}
        print(f"iso_gepvh_{tag}: {f.get('status')} size={f.get('body_size')} sha={(f.get('body_sha256') or '')[:16]} ce={C.hget(f, 'content-encoding')}")
    # Extra landing-site UA cloak samples (compare with iPhone baseline)
    landing_ua = [
        ('99vv89_root', 'https://99vv89.com/', 'googlebot'),
        ('99vv89_root', 'https://99vv89.com/', 'curl_default'),
        ('99re_root', 'https://99re.me/', 'googlebot'),
        ('99re_root', 'https://99re.me/', 'curl_default'),
        ('zgg77_root', 'https://zgg77.com/', 'googlebot'),
        ('zgg77_root', 'https://zgg77.com/', 'curl_default'),
    ]
    for tag, url, prof in landing_ua:
        obs_id = f'landingua_{tag}_{prof}'
        m = C.fetch(url, obs_id, 'lure', profile=prof, follow=True, save_body=True,
                    body_subdir='ua', rate_limiter=LIMITER, notes=f'landing extra UA check {tag} {prof}')
        f = m['final'] or {}
        print(f"{obs_id}: {f.get('status')} hops={len(m['hops'])} final={m['final_url']} size={f.get('body_size')} sha={(f.get('body_sha256') or '')[:16]}")
    print('=== PHASE iso done', C.utc_now())


def phase_verify():
    print('=== PHASE verify start', C.utc_now())
    checks = [
        ('verify_gepvh_video', 'https://gepvh.com/49646/video.html', 'lure', 'GET', False),
        ('verify_tf_weifile', 'https://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html', 'delivery', 'GET', False),
        ('verify_tf_frame_c', 'https://tf.dzhkfz.cn/next-chain/frame.html?c=O.E.KI', 'delivery', 'GET', False),
        ('verify_ttfs_weifile', 'https://ttfs.wtyubz.top/channel/O.E.KI/weifile/weifile.html', 'delivery', 'GET', False),
        ('verify_tf_pe_worker_head', 'https://tf.dzhkfz.cn/next-chain/pe_worker.js', 'delivery', 'HEAD', False),
        ('verify_tf_rce_loader_head', 'https://tf.dzhkfz.cn/next-chain/rce_loader.js', 'delivery', 'HEAD', False),
        ('verify_ttfs_pe_worker_head', 'https://ttfs.wtyubz.top/next-chain/pe_worker.js', 'delivery', 'HEAD', False),
    ]
    for obs_id, url, phase, method, save in checks:
        m = C.fetch(url, obs_id, phase, method=method, follow=False, save_body=save,
                    rate_limiter=LIMITER, notes='end-of-session stability re-check')
        f = m['final'] or {}
        print(f"{obs_id}: {f.get('status')} size={C.hget(f, 'content-length') or f.get('body_size')} sha={(f.get('body_sha256') or '')[:16]} etag={f.get('etag')} lastmod={f.get('last_modified')}")
    print('=== PHASE verify done', C.utc_now())


def _fetch_favicon(url, obs_id, base_dir, host_tag, notes=''):
    LIMITER.wait()
    fd = base_dir / 'favicon'
    hd = base_dir / 'headers'
    md = base_dir / 'meta'
    for d in (fd, hd, md):
        d.mkdir(parents=True, exist_ok=True)
    hdr = hd / f'{obs_id}.hdr'
    body = fd / f'{obs_id}.bin'
    if body.exists(): body.unlink()
    cmd = ['curl', '-sS', '-4', '--globoff', '--compressed', '--max-time', '25', '--connect-timeout', '10',
           '-D', str(hdr), '-o', str(body), '-A', C.IPHONE_18_7,
           '-H', 'Accept: image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8',
           '-H', 'Accept-Language: en-US,en;q=0.9', '-e', f'https://{host_tag}/',
           '-w', C.CURL_WF, url]
    t0 = C.utc_now()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
    t1 = C.utc_now()
    hdr_text = hdr.read_text(errors='replace') if hdr.exists() else ''
    blocks = C.parse_headers_text(hdr_text)
    block = blocks[-1] if blocks else None
    data = body.read_bytes() if body.exists() else b''
    hashes = C.favicon_hashes(data) if data else None
    # rename ext by content type
    ct = (C.hget(block, 'content-type') if block else '') or ''
    ext = '.ico'
    if 'png' in ct: ext = '.png'
    elif 'svg' in ct: ext = '.svg'
    elif 'jpeg' in ct or 'jpg' in ct: ext = '.jpg'
    elif 'gif' in ct: ext = '.gif'
    elif 'html' in ct: ext = '.html'
    final_body = fd / f'{obs_id}{ext}'
    if body.exists() and body != final_body:
        os.replace(body, final_body)
    elif body.exists():
        final_body = body
    rec = {
        'obs_id': obs_id, 'timestamp_utc': t0, 'timestamp_utc_end': t1, 'url': url,
        'status': (block or {}).get('status'), 'headers': (block or {}).get('headers', {}),
        'headers_file': str(hdr.relative_to(C.ROOT)),
        'body_file': str(final_body.relative_to(C.ROOT)) if data else None,
        'content_type': ct, 'size': len(data), 'hashes': hashes,
        'curl_rc': p.returncode, 'curl_stderr': (p.stderr or '').strip(), 'notes': notes,
    }
    C.jwrite(md / f'{obs_id}.json', rec)
    return rec


def phase_favicon():
    print('=== PHASE favicon start', C.utc_now())
    results = {'lure': [], 'delivery': []}
    # landing hosts
    lure_hosts = [('gepvh.com', 'gepvh.com'), ('99vv89.com', '99vv89.com'), ('www.99vv82.com', 'www.99vv82.com'),
                  ('qyul30.com', 'qyul30.com'), ('99jj16.com', '99jj16.com'), ('qyl0016.com', 'qyl0016.com'),
                  ('99re.me', '99re.me'), ('zgg77.com', 'zgg77.com')]
    for host, tag in lure_hosts:
        obs_id = f'favicon_{host.replace(".", "_")}'
        rec = _fetch_favicon(f'https://{host}/favicon.ico', obs_id, C.LURE, host, notes='default /favicon.ico')
        results['lure'].append(rec)
        print(f"{obs_id}: {rec['status']} ct={rec['content_type']} size={rec['size']} mmh3={rec['hashes']['mmh3_shodan'] if rec['hashes'] else None}")
    # discovered icon links from parsed landing pages
    seen = set(r['url'] for r in results['lure'])
    for parsed_file in sorted((C.LURE / 'meta').glob('*.parsed.json')):
        try:
            feats = json.loads(parsed_file.read_text())
        except Exception:
            continue
        base_url = feats.get('_base_url')
        # recover base url from corresponding meta
        meta_file = C.LURE / 'meta' / (parsed_file.name.replace('.parsed.json', '.json'))
        if meta_file.exists():
            try:
                base_url = json.loads(meta_file.read_text()).get('final_url')
            except Exception:
                base_url = None
        if not base_url:
            continue
        for il in feats.get('icon_links') or []:
            href = il.get('href')
            if not href:
                continue
            u = urljoin(base_url, href)
            if not u.startswith('http') or u in seen:
                continue
            seen.add(u)
            host = urlparse(u).hostname or 'unknown'
            tag = host.replace('.', '_') + '_' + str(len(results['lure']))
            rec = _fetch_favicon(u, f'favicon_link_{tag}', C.LURE, host, notes=f'icon link from {base_url} rel={il.get("rel")}')
            results['lure'].append(rec)
            print(f"iconlink {u}: {rec['status']} ct={rec['content_type']} size={rec['size']} mmh3={rec['hashes']['mmh3_shodan'] if rec['hashes'] else None}")
    # delivery hosts
    for prefix, host in DELIVERY_HOSTS:
        rec = _fetch_favicon(f'https://{host}/favicon.ico', f'favicon_{host.replace(".", "_")}', C.DELIV, host, notes='default /favicon.ico')
        results['delivery'].append(rec)
        print(f"favicon_{host}: {rec['status']} ct={rec['content_type']} size={rec['size']} mmh3={rec['hashes']['mmh3_shodan'] if rec['hashes'] else None}")
    C.jwrite(C.LURE / 'favicon' / 'favicon-hashes.json', {'collected_utc': C.utc_now(), 'records': results['lure']})
    C.jwrite(C.DELIV / 'favicon' / 'favicon-hashes.json', {'collected_utc': C.utc_now(), 'records': results['delivery']})
    print('=== PHASE favicon done', C.utc_now())


def main():
    C.ensure_dirs()
    phase = sys.argv[1] if len(sys.argv) > 1 else 'all'
    if phase in ('lure', 'all'): phase_lure()
    if phase in ('delivery', 'all'): phase_delivery()
    if phase in ('cloak', 'all'): phase_cloak()
    if phase in ('extra', 'all'): phase_extra()
    if phase in ('iso', 'all'): phase_iso()
    if phase in ('favicon', 'all'): phase_favicon()
    if phase in ('verify', 'all'): phase_verify()


if __name__ == '__main__':
    main()
