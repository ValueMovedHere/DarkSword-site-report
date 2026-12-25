#!/usr/bin/env python3
"""Build machine-readable evidence index for task-3 (http-lure)."""
import csv
import hashlib
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as C

EVID = C.EVID


def rel(p):
    return str(Path(p).relative_to(C.ROOT))


def load_json(p, default=None):
    try:
        return json.loads(Path(p).read_text(encoding='utf-8'))
    except Exception:
        return default


def obs_row(meta, meta_path):
    req = meta.get('request') or {}
    hops = meta.get('hops') or []
    fin = meta.get('final') or (hops[-1] if hops else {})
    hdrs = fin.get('headers') or {}
    first = hops[0] if hops else {}
    row = {
        'obs_id': meta.get('obs_id'), 'phase': meta.get('phase'),
        'timestamp_utc': meta.get('timestamp_utc') or first.get('timestamp_utc_start'),
        'method': req.get('method') or first.get('method'),
        'url': req.get('url') or first.get('request_url'),
        'final_url': meta.get('final_url'),
        'redirect_chain_len': len(hops),
        'redirect_chain': meta.get('redirect_chain') or [h.get('request_url') for h in hops],
        'status': fin.get('status'),
        'status_line': fin.get('status_line'),
        'ua_profile': req.get('user_agent_profile'),
        'referer': req.get('referer'),
        'remote_ip': fin.get('remote_ip'),
        'http_version': fin.get('http_version'),
        'ssl_verify_result': fin.get('ssl_verify_result'),
        'content_type': fin.get('content_type') or C.hget(fin, 'content-type'),
        'content_encoding': C.hget(fin, 'content-encoding'),
        'server': fin.get('server') or C.hget(fin, 'server'),
        'via': fin.get('via') or C.hget(fin, 'via'),
        'etag': fin.get('etag') or C.hget(fin, 'etag'),
        'last_modified': fin.get('last_modified') or C.hget(fin, 'last-modified'),
        'content_length': C.hget(fin, 'content-length'),
        'transfer_encoding': C.hget(fin, 'transfer-encoding'),
        'set_cookie': C.hgetall(fin, 'set-cookie'),
        'body_sha256': fin.get('body_sha256'),
        'body_size': fin.get('body_size'),
        'body_saved': fin.get('body_saved'),
        'body_file': fin.get('body_file'),
        'headers_file': fin.get('headers_file'),
        'meta_file': rel(meta_path),
        'parsed_file': meta.get('parsed_file'),
        'notes': req.get('notes'),
    }
    return row


def main():
    observations = []
    landing_pages = []
    for phase_dir, phase in [(C.LURE, 'lure'), (C.DELIV, 'delivery')]:
        for p in sorted((phase_dir / 'meta').glob('*.json')):
            if p.name.endswith('.parsed.json'):
                continue
            if p.name.startswith('favicon_'):
                continue
            d = load_json(p)
            if not d or 'hops' not in d:
                continue
            row = obs_row(d, p)
            if phase == 'lure' and not row['obs_id'].startswith(('ua_', 'iso_', 'landingua_', 'head_')):
                pf = phase_dir / 'meta' / (p.stem + '.parsed.json')
                pf = C.LURE / 'meta' / (p.stem + '.parsed.json')
                if pf.exists():
                    landing_pages.append({'obs_id': row['obs_id'], 'url': row['url'], 'final_url': row['final_url'],
                                          'parsed_file': rel(pf), 'title': load_json(pf, {}).get('title')})
            observations.append(row)
    # landing pages parsed features
    landing_features = []
    for p in sorted((C.LURE / 'meta').glob('*.parsed.json')):
        if p.name.startswith(('ua_', 'iso_', 'landingua_')):
            continue
        d = load_json(p, {})
        oid = p.name.replace('.parsed.json', '')
        meta_file = C.LURE / 'meta' / (oid + '.json')
        base_url = (load_json(meta_file, {}) or {}).get('final_url')
        html_path = None
        if base_url is not None:
            try:
                raw = (C.ROOT / (load_json(meta_file, {}).get('final') or {}).get('body_file', '')).read_text(encoding='utf-8', errors='replace')
                html_path = rel(C.ROOT / (load_json(meta_file, {}).get('final') or {}).get('body_file', ''))
            except Exception:
                raw = ''
        else:
            raw = ''
        landing_features.append({
            'obs_id': oid, 'url': base_url, 'parsed_file': rel(p), 'html_file': html_path,
            'title': d.get('title'), 'language': d.get('language'), 'generator': d.get('generator'),
            'viewport': d.get('viewport'), 'iframes': d.get('iframes'),
            'hidden_iframe_present': d.get('hidden_iframe_present'),
            'frames': d.get('frames'), 'script_srcs': d.get('script_srcs'),
            'inline_script_count': d.get('inline_script_count'),
            'analytics_hits': d.get('analytics_hits'), 'external_domains': d.get('external_domains'),
            'forms': d.get('forms'), 'form_count': d.get('form_count'),
            'password_field_count': d.get('password_field_count'),
            'og': d.get('og'), 'twitter': d.get('twitter'),
            'meta_refresh': d.get('meta_refresh'), 'icon_links': d.get('icon_links'),
            'text_summary': d.get('text_summary'), 'keyword_hits': d.get('keyword_hits'),
            'suspicious_snippets': d.get('suspicious_snippets'),
            'template_ids': {
                'cf_beacon_tokens': sorted(set(re.findall(r'"token":"([0-9a-f]+)"', raw))),
                '51la_ids': sorted(set(re.findall(r'LA\.init\(\{id:"([^"]+)"', raw) + re.findall(r'51\.la/js-sdk-pro\.min\.js\?id=([^&"\']+)', raw))),
                'cnzz_ids': sorted(set(re.findall(r'cnzz\.com/z_stat\.php\?id=(\d+)', raw))),
                'baidu_hm_ids': sorted(set(re.findall(r'hm\.baidu\.com/hm\.js\?([0-9a-f]+)', raw))),
            },
        })
    # TLS
    tls_raw = load_json(C.TLS_DIR / 'tls-ja3s-summary.json', {})
    tls = []
    for h in tls_raw.get('hosts', []):
        certs = h.get('certificates') or []
        leaf = certs[0] if certs else {}
        sh = h.get('server_hello') or {}
        tls.append({
            'host': h['host'], 'timestamp_utc': h.get('timestamp_utc'), 'timestamp_utc_end': h.get('timestamp_utc_end'),
            'peer_ipv4_resolved': h.get('peer_ipv4_resolved'),
            'protocol': (h.get('handshake_summary') or {}).get('protocol'),
            'cipher': (h.get('handshake_summary') or {}).get('cipher_is'),
            'verify_return_code': (h.get('handshake_summary') or {}).get('verify_return_code'),
            'subject': leaf.get('subject'), 'issuer': leaf.get('issuer'), 'serial_hex': leaf.get('serial_hex'),
            'not_before_utc': leaf.get('not_before_utc'), 'not_after_utc': leaf.get('not_after_utc'),
            'sans': leaf.get('sans'), 'sha256_fingerprint': leaf.get('sha256_fingerprint'),
            'signature_algorithm': leaf.get('signature_algorithm'), 'public_key': f"{leaf.get('public_key_type')} {leaf.get('public_key_bits')}",
            'chain_length': len(certs),
            'chain_subjects': [c.get('subject') for c in certs],
            'ja3s': sh.get('ja3s'), 'ja3s_full': sh.get('ja3s_full'),
            'server_hello_extension_names': sh.get('extension_names'),
            'leaf_pem_file': h.get('leaf_pem_file'), 'chain_pem_file': h.get('chain_pem_file'),
            'cert_json_file': h.get('cert_json_file'), 'handshake_trace_file': h.get('handshake_trace_file'),
        })
    # JARM
    jarm_raw = load_json(C.TLS_DIR / 'jarm' / 'jarm-results.json', {})
    jarm = []
    for h in jarm_raw.get('hosts', []):
        jarm.append({'host': h['host'], 'peer_ip': h.get('peer_ip'), 'jarm': h.get('jarm'),
                     'jarm_raw': h.get('jarm_raw'), 'any_timeout': h.get('any_timeout'),
                     'per_host_file': rel(C.TLS_DIR / 'jarm' / (h['host'] + '.json'))})
    # Favicons
    favicons = []
    for phase_dir, label in [(C.LURE, 'lure'), (C.DELIV, 'delivery')]:
        fp = phase_dir / 'favicon' / 'favicon-hashes.json'
        d = load_json(fp, {})
        for r in d.get('records', []):
            h = r.get('hashes') or {}
            favicons.append({'scope': label, 'obs_id': r.get('obs_id'), 'timestamp_utc': r.get('timestamp_utc'),
                             'url': r.get('url'), 'status': r.get('status'), 'content_type': r.get('content_type'),
                             'size': r.get('size'), 'sha256': h.get('sha256'), 'md5': h.get('md5'),
                             'mmh3_shodan': h.get('mmh3_shodan'), 'mmh3_shodan_unsigned': h.get('mmh3_shodan_unsigned'),
                             'body_file': r.get('body_file'), 'headers_file': r.get('headers_file'), 'notes': r.get('notes')})
    zf = load_json(C.LURE / 'meta' / 'favicon_www_zgg77_com.json')
    if zf and not any(f.get('obs_id') == zf.get('obs_id') for f in favicons):
        h = zf.get('hashes') or {}
        favicons.append({'scope': 'lure', 'obs_id': zf.get('obs_id'), 'timestamp_utc': zf.get('timestamp_utc'),
                         'url': zf.get('url'), 'status': zf.get('status'), 'content_type': zf.get('content_type'),
                         'size': zf.get('size'), 'sha256': h.get('sha256'), 'md5': h.get('md5'),
                         'mmh3_shodan': h.get('mmh3_shodan'), 'mmh3_shodan_unsigned': h.get('mmh3_shodan_unsigned'),
                         'body_file': zf.get('body_file'), 'headers_file': zf.get('headers_file'), 'notes': zf.get('notes')})
    # Screenshots
    screenshots = load_json(C.SHOTS / 'screenshot-index.json', {}).get('records', [])
    # Comparisons
    by_id = {o['obs_id']: o for o in observations}

    def cmp_pair(a, b):
        oa, ob = by_id.get(a), by_id.get(b)
        if not oa or not ob:
            return {'a': a, 'b': b, 'available': False}
        if oa['body_sha256'] is None or ob['body_sha256'] is None:
            body_equal = None  # HEAD / body-not-retrieved: compare status + ETag + Last-Modified instead
            body_eq_note = 'not_applicable (HEAD or body not retrieved/hashed)'
        else:
            body_equal = oa['body_sha256'] == ob['body_sha256']
            body_eq_note = 'decoded body sha256 comparison'
        return {'a': a, 'b': b, 'available': True, 'a_status': oa['status'], 'b_status': ob['status'],
                'a_method': oa['method'], 'b_method': ob['method'],
                'a_sha256': oa['body_sha256'], 'b_sha256': ob['body_sha256'],
                'a_size': oa['body_size'], 'b_size': ob['body_size'],
                'a_etag': oa['etag'], 'b_etag': ob['etag'],
                'a_last_modified': oa['last_modified'], 'b_last_modified': ob['last_modified'],
                'a_content_type': oa['content_type'], 'b_content_type': ob['content_type'],
                'body_equal': body_equal, 'body_equal_note': body_eq_note,
                'etag_equal': (oa['etag'] is not None and oa['etag'] == ob['etag']),
                'last_modified_equal': (oa['last_modified'] is not None and oa['last_modified'] == ob['last_modified']),
                'status_equal': oa['status'] == ob['status']}

    delivery_pairs = [
        ('GET /', 'tf_root', 'ttfs_root'),
        ('GET /channel/O.E.KI/weifile/weifile.html', 'tf_weifile', 'ttfs_weifile'),
        ('GET /next-chain/frame.html', 'tf_frame', 'ttfs_frame'),
        ('GET /next-chain/frame.html?c=O.E.KI', 'tf_frame_c', 'ttfs_frame_c'),
        ('GET /next-chain/rce_loader.js (hash only)', 'tf_rce_loader_get', 'ttfs_rce_loader_get'),
        ('GET /next-chain/pe_worker.js (hash only)', 'tf_pe_worker_get', 'ttfs_pe_worker_get'),
        ('GET /hit (bare)', 'tf_hit_bare', 'ttfs_hit_bare'),
        ('OPTIONS /hit', 'tf_hit_options', 'ttfs_hit_options'),
        ('GET /log.html', 'tf_log_html', 'ttfs_log_html'),
        ('GET /index.js (root)', 'tf_index_js', 'ttfs_index_js'),
        ('GET /channel/O.E.KI/weifile/index.js (relative, hash only)', 'tf_rel_index_js_get', 'ttfs_rel_index_js_get'),
        ('GET /channel/X.Y.ZZ/weifile/weifile.html (wrong channel)', 'tf_wrong_channel', 'ttfs_wrong_channel'),
        ('GET /unknown-path (404)', 'tf_unknown_path', 'ttfs_unknown_path'),
        ('GET /next-chain/does-not-exist (404)', 'tf_missing_asset', 'ttfs_missing_asset'),
        ('GET http://host/ (plain HTTP root)', 'tf_http_root', 'ttfs_http_root'),
        ('GET http://host/channel/O.E.KI/weifile/weifile.html (plain HTTP)', 'tf_http_weifile', 'ttfs_http_weifile'),
        ('HEAD /next-chain/pe_worker.js', 'tf_pe_worker_head', 'ttfs_pe_worker_head'),
        ('HEAD /next-chain/rce_loader.js', 'tf_rce_loader_head', 'ttfs_rce_loader_head'),
        ('HEAD /channel/O.E.KI/weifile/index.js', 'tf_rel_index_js_head', 'ttfs_rel_index_js_head'),
    ]
    delivery_parity = [{'path': p, **cmp_pair(a, b)} for p, a, b in delivery_pairs]

    # UA matrix
    ua_targets = ['gepvh_video', 'tf_weifile', 'tf_frame_c', 'tf_pe_worker']
    profiles = ['iphone_18_7', 'iphone_17_0', 'iphone_19_0', 'desktop_chrome', 'googlebot', 'curl_default', 'empty_ua']
    ua_matrix = []
    for tag in ua_targets:
        rows = []
        for prof in profiles:
            oid = f'ua_{tag}_{prof}'
            o = by_id.get(oid)
            rows.append({'profile': prof, 'obs_id': oid, 'status': o['status'] if o else None,
                         'body_sha256': o['body_sha256'] if o else None, 'body_size': o['body_size'] if o else None,
                         'content_encoding': o['content_encoding'] if o else None,
                         'server': o['server'] if o else None})
        hashes = sorted(set(r['body_sha256'] for r in rows if r['body_sha256']))
        ua_matrix.append({'target': tag, 'profiles': rows, 'distinct_body_hashes': len(hashes),
                          'all_body_hashes': hashes, 'identical_bodies': len(hashes) == 1})
    iso = {'curl_ua_browser_hdrs': by_id.get('iso_gepvh_curl_ua_browser_hdrs'),
           'iphone_ua_bare_hdrs': by_id.get('iso_gepvh_iphone_ua_bare_hdrs'),
           'curl_default': by_id.get('ua_gepvh_video_curl_default'),
           'iphone_18_7': by_id.get('ua_gepvh_video_iphone_18_7')}
    iso_simple = {k: ({'status': v['status'], 'body_sha256': v['body_sha256'], 'body_size': v['body_size'],
                       'content_encoding': v['content_encoding'], 'status_line': v['status_line']} if v else None)
                  for k, v in iso.items()}
    # Referer matrix
    ref_pairs = [
        ('frame.html?c=O.E.KI baseline (no referer)', 'tf_frame_c', 'ref_frame_gepvh'),
        ('frame.html?c=O.E.KI + gepvh referer', 'tf_frame_c', 'ref_frame_gepvh'),
        ('frame.html?c=O.E.KI + weifile referer', 'tf_frame_c', 'ref_frame_weifile'),
        ('frame.html?c=O.E.KI + wrong referer', 'tf_frame_c', 'ref_frame_wrong'),
        ('rce_loader.js + frame referer', 'tf_rce_loader_get', 'ref_rce_loader_correct'),
        ('rce_loader.js + wrong referer', 'tf_rce_loader_get', 'ref_rce_loader_wrong'),
        ('pe_worker.js + frame referer', 'tf_pe_worker_get', 'ref_pe_worker_correct'),
        ('pe_worker.js + wrong referer', 'tf_pe_worker_get', 'ref_pe_worker_wrong'),
        ('weifile.html + gepvh referer', 'tf_weifile', 'ref_weifile_gepvh'),
        ('weifile.html + wrong referer', 'tf_weifile', 'ref_weifile_wrong'),
    ]
    referer_matrix = []
    for label, base, test in ref_pairs:
        c = cmp_pair(base, test)
        c['label'] = label
        referer_matrix.append(c)
    # HEAD vs GET
    head_pairs = [
        ('gepvh 49646 video', 'gepvh_49646_video', 'head_gepvh_49646_video'),
        ('tf weifile', 'tf_weifile', 'head_tf_weifile'),
        ('tf frame+c', 'tf_frame_c', 'head_tf_frame_c'),
        ('tf pe_worker', 'tf_pe_worker_get', 'tf_pe_worker_head'),
        ('ttfs pe_worker', 'ttfs_pe_worker_get', 'ttfs_pe_worker_head'),
        ('tf rce_loader', 'tf_rce_loader_get', 'tf_rce_loader_head'),
        ('ttfs rce_loader', 'ttfs_rce_loader_get', 'ttfs_rce_loader_head'),
    ]
    head_vs_get = [{'target': t, **cmp_pair(g, h)} for t, g, h in head_pairs]
    # Session stability
    stability_pairs = [
        ('gepvh 49646 video', 'gepvh_49646_video', 'verify_gepvh_video'),
        ('tf weifile', 'tf_weifile', 'verify_tf_weifile'),
        ('ttfs weifile', 'ttfs_weifile', 'verify_ttfs_weifile'),
        ('tf frame+c', 'tf_frame_c', 'verify_tf_frame_c'),
        ('tf pe_worker HEAD', 'tf_pe_worker_head', 'verify_tf_pe_worker_head'),
        ('tf rce_loader HEAD', 'tf_rce_loader_head', 'verify_tf_rce_loader_head'),
        ('ttfs pe_worker HEAD', 'ttfs_pe_worker_head', 'verify_ttfs_pe_worker_head'),
    ]
    session_stability = [{'target': t, **cmp_pair(a, b)} for t, a, b in stability_pairs]
    hit_seq = [
        ('hitsq_1_weifile_before [cookie jar]', 'tf_weifile', 'hitsq_1_weifile_before'),
        ('hitsq_2_hit_bare [cookie jar]', 'tf_hit_bare', 'hitsq_2_hit_bare'),
        ('hitsq_3_weifile_after [same jar]', 'tf_weifile', 'hitsq_3_weifile_after'),
        ('hitsq_4_frame_after [same jar]', 'tf_frame_c', 'hitsq_4_frame_after'),
        ('hitsq_5_pe_worker_head_after [same jar]', 'tf_pe_worker_head', 'hitsq_5_pe_worker_head_after'),
    ]
    hit_sequence = [{'label': l, **cmp_pair(a, b)} for l, a, b in hit_seq]
    # URL coverage / requested paths per delivery host
    delivery_coverage = []
    for prefix, host in [('tf', 'tf.dzhkfz.cn'), ('ttfs', 'ttfs.wtyubz.top')]:
        rows = []
        for o in observations:
            if o['obs_id'].startswith(prefix + '_') or (o['obs_id'].startswith(('ua_tf_', 'ref_', 'head_tf_', 'hitsq_')) and prefix == 'tf'):
                rows.append({'obs_id': o['obs_id'], 'method': o['method'], 'url': o['url'], 'final_url': o['final_url'],
                             'ua_profile': o['ua_profile'], 'referer': o['referer'], 'status': o['status'],
                             'body_sha256': o['body_sha256'], 'body_size': o['body_size'],
                             'etag': o['etag'], 'last_modified': o['last_modified'],
                             'server': o['server'], 'via': o['via'],
                             'content_type': o['content_type'], 'content_encoding': o['content_encoding'],
                             'set_cookie_count': len(o['set_cookie'] or []), 'timestamp_utc': o['timestamp_utc']})
        delivery_coverage.append({'prefix': prefix, 'host': host, 'observations': rows})
    # Clean observations for index (avoid huge duplicate headers; full headers remain in meta)
    obs_index = []
    for o in sorted(observations, key=lambda x: (x['phase'] or '', x['timestamp_utc'] or '', x['obs_id'] or '')):
        o2 = dict(o)
        o2['headers_meta_file'] = o2.get('meta_file')
        obs_index.append(o2)
    # Evidence file inventory
    inv = []
    roots = [C.LURE, C.DELIV, C.TLS_DIR, C.SHOTS]
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in ('__pycache__', 'tmp', 'chrome-home')]
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                if fn.endswith('.tmp'):
                    continue
                inv.append({'path': rel(p), 'size': p.stat().st_size, 'sha256': C.sha256_file(p)})
    scripts_inv = []
    for p in sorted(C.WORK.iterdir()):
        if p.is_file():
            scripts_inv.append({'path': rel(p), 'size': p.stat().st_size, 'sha256': C.sha256_file(p)})
    index = {
        'generated_utc': C.utc_now(),
        'task': 'task-3 HTTP/TLS/application fingerprinting for LURE and DELIVERY nodes (O.E.KI chain)',
        'collection_window_utc': {'start': '2026-12-25T15:46:57Z', 'end': '2026-12-25T16:03:07Z',
                                  'note': 'Main automated sweep 15:50:16Z-16:02:04Z; manual checks/verification continued to ~16:03:07Z.'},
        'operator_egress_ip': '194.29.186.134 (IPv4; verified 2026-12-25T16:03:07Z via api.ipify.org; used to interpret kt_ips cookie, not an adversary IOC)',
        'opsec': {
            'rate_limit': '~1 HTTP request per 1.15-1.60 s with jitter; JARM ~1 TLS probe/s; non-target public IP-echo calls were single requests.',
            'prohibited_actions_not_performed': ['no port scanning (nmap/masscan/connect-scan)', 'no exploitation', 'no payload JS execution', 'no form submission', 'no login/admin access', 'no credential attempts', 'no /hit t/k victim or synthetic token submission (bare /hit only)', 'no k0 credential access', 'no git commit/stage of existing files'],
            'screenshots_opsec': 'Chromium rendered landing pages with chain/C2/shell hosts null-routed via --host-resolver-rules; hidden iframe chain was not fetched or executed.',
            'tshark_limitation': 'No CAP_NET_RAW for uid 1000; /usr/bin/dumpcap lacks execute permission. Live capture unavailable; JA3S computed from OpenSSL trace ServerHello.',
        },
        'observations': obs_index,
        'landing_pages': landing_features,
        'tls': tls,
        'ja3s_method': tls_raw.get('method_note'),
        'jarm': {'method': jarm_raw.get('note'), 'validation': jarm_raw.get('validation'), 'hosts': jarm},
        'favicons': favicons,
        'screenshots': screenshots,
        'comparisons': {
            'delivery_host_parity': delivery_parity,
            'ua_matrix': ua_matrix,
            'gepvh_isolation': iso_simple,
            'referer_matrix': referer_matrix,
            'head_vs_get': head_vs_get,
            'session_stability': session_stability,
            'hit_behavior_sequence': hit_sequence,
            'delivery_coverage': delivery_coverage,
        },
        'evidence_files': inv,
        'script_files': scripts_inv,
    }
    out = C.DERIVED / 'http-lure-index.json'
    C.jwrite(out, index)
    # CSV of observations
    csv_path = C.DERIVED / 'http-lure-observations.csv'
    cols = ['obs_id', 'phase', 'timestamp_utc', 'method', 'url', 'final_url', 'redirect_chain_len', 'status', 'ua_profile', 'referer', 'remote_ip', 'http_version', 'content_type', 'content_encoding', 'server', 'etag', 'last_modified', 'body_size', 'body_sha256', 'body_saved', 'body_file', 'headers_file', 'meta_file', 'notes']
    with open(csv_path, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction='ignore')
        w.writeheader()
        for o in obs_index:
            w.writerow(o)
    print('wrote', rel(out), 'observations:', len(obs_index), 'landing_features:', len(landing_features), 'tls:', len(tls), 'jarm:', len(jarm), 'favicons:', len(favicons), 'screenshots:', len(screenshots), 'files:', len(inv))
    print('\n=== delivery parity non-equal cases ===')
    for x in delivery_parity:
        if not x.get('available') or not x.get('body_equal'):
            print(' ', x['path'], '| equal:', x.get('body_equal'), '| a:', (x.get('a_sha256') or '')[:12], x.get('a_size'), '| b:', (x.get('b_sha256') or '')[:12], x.get('b_size'))
    print('\n=== UA matrix ===')
    for m in ua_matrix:
        print(' ', m['target'], 'distinct_hashes:', m['distinct_body_hashes'], 'identical:', m['identical_bodies'], m['all_body_hashes'])
    print('\n=== referer matrix all_equal? ===')
    for x in referer_matrix:
        print(' ', x['label'], '| equal:', x.get('body_equal'), '| sha:', (x.get('b_sha256') or '')[:12])
    print('\n=== head vs get ===')
    for x in head_vs_get:
        print(' ', x['target'], '| GET sha:', (x.get('a_sha256') or '')[:12], '| HEAD status:', x.get('b_status'), '| b_etag:', x.get('b_etag'), '| b_sha:', x.get('b_sha256'))
    print('\n=== session stability ===')
    for x in session_stability:
        print(' ', x['target'], '| equal:', x.get('body_equal'), '| a:', (x.get('a_sha256') or '')[:12], '| b:', (x.get('b_sha256') or '')[:12], '| etags:', x.get('a_etag'), x.get('b_etag'))
    print('\n=== hit sequence ===')
    for x in hit_sequence:
        print(' ', x['label'], '| equal:', x.get('body_equal'), '| a:', (x.get('a_sha256') or '')[:12], '| b:', (x.get('b_sha256') or '')[:12], '| b_status:', x.get('b_status'))


if __name__ == '__main__':
    main()
