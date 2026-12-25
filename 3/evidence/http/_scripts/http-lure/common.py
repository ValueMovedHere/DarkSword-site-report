#!/usr/bin/env python3
"""Common helpers for http-lure evidence collection (task-3).

Read-only HTTP observation only; no payload execution, no form submission,
no login, no port scanning. All timestamps UTC.
"""
import base64
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlparse

ROOT = Path(__file__).resolve().parents[5]
EVID = ROOT / "3" / "evidence"
LURE = EVID / "http" / "lure"
DELIV = EVID / "http" / "delivery"
TLS_DIR = EVID / "tls" / "lure-delivery"
SHOTS = EVID / "screenshots" / "lure"
DERIVED = EVID / "derived"
WORK = EVID / "http" / "_scripts" / "http-lure"
TMP = WORK / "tmp"

IPHONE_18_7 = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1'
IPHONE_17_0 = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1'
IPHONE_19_0 = 'Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1'
DESKTOP_CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'

UA_PROFILES = {
    'iphone_18_7': {'ua': IPHONE_18_7, 'browser': True, 'desc': 'iPhone iOS 18.7 Safari (baseline; matches README UA)'},
    'iphone_17_0': {'ua': IPHONE_17_0, 'browser': True, 'desc': 'iPhone iOS 17.0 Safari'},
    'iphone_19_0': {'ua': IPHONE_19_0, 'browser': True, 'desc': 'iPhone iOS 19.0 Safari'},
    'desktop_chrome': {'ua': DESKTOP_CHROME, 'browser': True, 'desc': 'Desktop Windows Chrome 131'},
    'googlebot': {'ua': GOOGLEBOT, 'browser': True, 'desc': 'Googlebot 2.1'},
    'curl_default': {'ua': None, 'browser': False, 'desc': 'curl default User-Agent (curl/8.24.0-rc2), no browser headers'},
    'empty_ua': {'ua': '', 'browser': True, 'desc': 'empty User-Agent header, browser Accept headers'},
}

BROWSER_HEADERS = {
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
    'Accept-Encoding': 'gzip, deflate, br',
}


def utc_now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def jwrite(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + '.tmp')
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.write('\n')
    os.replace(tmp, path)


def ensure_dirs(phase=None):
    dirs = [LURE, DELIV, TLS_DIR, SHOTS, DERIVED, WORK, TMP]
    for base in (LURE, DELIV):
        for sub in ('pages', 'headers', 'meta', 'favicon', 'ua'):
            dirs.append(base / sub)
    dirs += [DELIV / 'chain', DELIV / 'errors']
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)


class RateLimiter:
    def __init__(self, min_delay=1.15, jitter=0.45):
        self.min_delay = min_delay
        self.jitter = jitter
        self.last = 0.0

    def wait(self):
        if self.last:
            target = self.last + self.min_delay + random.uniform(0, self.jitter)
            now = time.monotonic()
            if target > now:
                time.sleep(target - now)
        self.last = time.monotonic()


def parse_headers_text(text):
    """Parse raw HTTP header text (possibly multiple blocks). Returns list of blocks."""
    blocks = []
    norm = text.replace('\r\n', '\n')
    raw_blocks = re.split(r'\n\n+', norm.strip())
    for raw in raw_blocks:
        lines = raw.split('\n')
        if not lines:
            continue
        status_line = lines[0].strip()
        m = re.match(r'^(HTTP/\S+)\s+(\d{3})(?:\s+(.*))?$', status_line)
        if not m:
            continue
        version, status, reason = m.group(1), int(m.group(2)), (m.group(3) or '')
        headers = {}
        ordered = []
        for ln in lines[1:]:
            if not ln or ':' not in ln:
                continue
            k, v = ln.split(':', 1)
            k = k.strip()
            v = v.strip()
            headers.setdefault(k.lower(), []).append(v)
            ordered.append((k, v))
        blocks.append({'status_line': status_line, 'http_version': version, 'status': status,
                       'reason': reason, 'headers': headers, 'headers_ordered': ordered,
                       'raw': raw})
    return blocks


def hget(block, name, default=None):
    vals = block.get('headers', {}).get(name.lower())
    if not vals:
        return default
    return vals[-1]


def hgetall(block, name):
    return block.get('headers', {}).get(name.lower(), [])


CURL_WF = ('%{http_code}\t%{remote_ip}\t%{remote_port}\t%{http_version}\t'
           '%{size_download}\t%{time_total}\t%{url_effective}\t%{content_type}\t'
           '%{num_redirects}\t%{ssl_verify_result}\t%{scheme}\t%{method}')


def run_curl(url, profile='iphone_18_7', method='GET', referer=None,
             extra_headers=None, compressed=True, hdr_path=None, body_path=None,
             timeout=30, connect_timeout=10, rate_limiter=None):
    """Run one curl request (no redirect following). Returns dict with raw metadata."""
    if rate_limiter is not None:
        rate_limiter.wait()
    prof = UA_PROFILES[profile]
    cmd = ['curl', '-sS', '-4', '--globoff', '--max-time', str(timeout),
           '--connect-timeout', str(connect_timeout)]
    if compressed and method != 'HEAD':
        cmd.append('--compressed')
    if method == 'HEAD':
        cmd.append('--head')
    cmd += ['-D', str(hdr_path), '-o', str(body_path)]
    sent_headers = {}
    if prof['browser']:
        for k, v in BROWSER_HEADERS.items():
            cmd += ['-H', f'{k}: {v}']
            sent_headers[k] = v
    if profile == 'empty_ua':
        cmd += ['-H', 'User-Agent;']  # curl syntax: send empty User-Agent header
        sent_headers['User-Agent'] = ''
    elif prof['ua'] is not None:
        cmd += ['-A', prof['ua']]
        sent_headers['User-Agent'] = prof['ua']
    else:
        sent_headers['User-Agent'] = '(curl default)'
    if referer:
        cmd += ['-e', referer]
        sent_headers['Referer'] = referer
    if extra_headers:
        for k, v in extra_headers.items():
            cmd += ['-H', f'{k}: {v}']
            sent_headers[k] = v
    cmd += ['-w', CURL_WF, url]
    t0 = utc_now()
    tmono = time.monotonic()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 15)
    elapsed = round(time.monotonic() - tmono, 3)
    t1 = utc_now()
    out = p.stdout or ''
    fields = out.rstrip('\n').split('\t') if out else []
    metrics = {}
    names = ['http_code', 'remote_ip', 'remote_port', 'http_version', 'size_download',
             'time_total', 'url_effective', 'content_type', 'num_redirects',
             'ssl_verify_result', 'scheme', 'method']
    for i, n in enumerate(names):
        metrics[n] = fields[i] if i < len(fields) else None
    return {
        't_start_utc': t0, 't_end_utc': t1, 'elapsed_s': elapsed,
        'curl_rc': p.returncode, 'curl_stderr': (p.stderr or '').strip(),
        'curl_stdout_tail': out[-500:], 'metrics': metrics,
        'method': method, 'url': url, 'sent_headers': sent_headers,
        'ua_profile': profile, 'referer': referer,
        'url_effective_metric': metrics.get('url_effective'),
    }


def _ext_for(content_type, body_bytes=None, default='.bin'):
    ct = (content_type or '').lower()
    if 'html' in ct or 'xhtml' in ct:
        return '.html'
    if 'javascript' in ct or 'ecmascript' in ct:
        return '.js'
    if 'json' in ct:
        return '.json'
    if 'image/' in ct:
        return '.img'
    if body_bytes is not None and body_bytes[:64].lstrip().lower().startswith(b'<!doctype html'):
        return '.html'
    return default


def fetch(url, obs_id, phase, profile='iphone_18_7', method='GET', referer=None,
          follow=True, save_body=True, body_subdir=None, body_name=None,
          extra_headers=None, rate_limiter=None, notes='', timeout=30,
          max_hops=5, record=True):
    """Fetch URL (manual redirect chain), save headers/body, write meta JSON. Returns meta."""
    ensure_dirs()
    base = LURE if phase == 'lure' else DELIV
    hdr_dir = base / 'headers'
    meta_dir = base / 'meta'
    if body_subdir is None:
        body_subdir = 'pages' if phase == 'lure' else 'pages'
    body_dir = base / body_subdir
    body_dir.mkdir(parents=True, exist_ok=True)
    hdr_dir.mkdir(parents=True, exist_ok=True)
    meta_dir.mkdir(parents=True, exist_ok=True)
    TMP.mkdir(parents=True, exist_ok=True)
    hops = []
    cur_url = url
    cur_method = method
    final_meta = None
    meta = {
        'obs_id': obs_id, 'phase': phase, 'timestamp_utc': utc_now(),
        'request': {'method': method, 'url': url, 'follow_redirects': follow,
                    'user_agent_profile': profile, 'referer': referer,
                    'notes': notes},
        'hops': [], 'final': None,
    }
    for hop in range(max_hops + 1):
        is_final_possible = True
        hdr_path = hdr_dir / (f'{obs_id}.hdr' if hop == 0 else f'{obs_id}_hop{hop}.hdr')
        tmp_body = TMP / f'{obs_id}_hop{hop}.body'
        if tmp_body.exists():
            tmp_body.unlink()
        res = run_curl(cur_url, profile=profile, method=cur_method, referer=referer,
                       extra_headers=extra_headers, compressed=(profile != 'curl_default'),
                       hdr_path=hdr_path, body_path=tmp_body, timeout=timeout,
                       rate_limiter=rate_limiter)
        hdr_text = hdr_path.read_text(errors='replace') if hdr_path.exists() else ''
        blocks = parse_headers_text(hdr_text)
        block = blocks[-1] if blocks else None
        if cur_method == 'HEAD':
            # curl --head with -o writes response headers to the -o target; discard it.
            if tmp_body.exists():
                tmp_body.unlink()
            body_bytes_size = 0
            body_sha = None
        else:
            body_bytes_size = tmp_body.stat().st_size if tmp_body.exists() else 0
            body_sha = sha256_file(tmp_body) if tmp_body.exists() else None
        hop_rec = {
            'hop': hop, 'timestamp_utc_start': res['t_start_utc'], 'timestamp_utc_end': res['t_end_utc'],
            'request_url': cur_url, 'method': cur_method,
            'status': (block or {}).get('status'), 'status_line': (block or {}).get('status_line'),
            'headers_file': str(hdr_path.relative_to(ROOT)),
            'headers': (block or {}).get('headers', {}),
            'http_version': res['metrics'].get('http_version'), 'remote_ip': res['metrics'].get('remote_ip'),
            'remote_port': res['metrics'].get('remote_port'), 'ssl_verify_result': res['metrics'].get('ssl_verify_result'),
            'wire_size_download': res['metrics'].get('size_download'),
            'body_wire_or_tmp_size': body_bytes_size, 'body_size': body_bytes_size, 'body_sha256': body_sha,
            'content_type': res['metrics'].get('content_type') or hget(block, 'content-type') if block else None,
            'location': hget(block, 'location') if block else None,
            'etag': hget(block, 'etag') if block else None,
            'last_modified': hget(block, 'last-modified') if block else None,
            'server': hget(block, 'server') if block else None,
            'via': hget(block, 'via') if block else None,
            'set_cookie': hgetall(block, 'set-cookie') if block else [],
            'curl': {k: res[k] for k in ('curl_rc', 'curl_stderr', 'elapsed_s', 'method', 'sent_headers')},
            'body_file': None, 'body_saved': False,
        }
        status = hop_rec['status']
        loc = hop_rec['location']
        will_redirect = follow and status in (301, 302, 303, 307, 308) and bool(loc) and hop < max_hops
        # Save body if requested and this is the final hop; intermediate hop bodies saved if small.
        if tmp_body.exists() and body_bytes_size > 0:
            if will_redirect:
                if body_bytes_size <= 200000:
                    p = body_dir / f'{obs_id}_hop{hop}.body'
                    os.replace(tmp_body, p)
                    hop_rec['body_file'] = str(p.relative_to(ROOT))
                    hop_rec['body_saved'] = True
                else:
                    tmp_body.unlink()
            elif save_body:
                ext = _ext_for(hop_rec['content_type'], tmp_body.read_bytes()[:512])
                if body_name:
                    p = body_dir / body_name
                else:
                    p = body_dir / (obs_id + ext)
                os.replace(tmp_body, p)
                hop_rec['body_file'] = str(p.relative_to(ROOT))
                hop_rec['body_saved'] = True
                hop_rec['body_size'] = p.stat().st_size
                hop_rec['body_sha256'] = sha256_file(p)
                hop_rec['body_name'] = p.name
            else:
                tmp_body.unlink()
        elif tmp_body.exists():
            tmp_body.unlink()
        hops.append(hop_rec)
        if will_redirect:
            nxt = urljoin(cur_url, loc)
            if cur_method == 'HEAD':
                # keep HEAD; rare
                pass
            cur_url = nxt
            continue
        final_meta = hop_rec
        break
    meta['hops'] = hops
    meta['final'] = final_meta
    meta['redirect_chain'] = [h['request_url'] for h in hops]
    meta['final_url'] = hops[-1]['request_url'] if hops else url
    meta['timestamp_utc'] = hops[0]['timestamp_utc_start'] if hops else utc_now()
    if record:
        meta_path = meta_dir / f'{obs_id}.json'
        jwrite(meta_path, meta)
        meta['_meta_path'] = str(meta_path.relative_to(ROOT))
        # append to obs log
        logp = WORK / 'observations.jsonl'
        with open(logp, 'a', encoding='utf-8') as f:
            f.write(json.dumps({'obs_id': obs_id, 'phase': phase, 'timestamp_utc': meta['timestamp_utc'],
                                'method': method, 'url': url, 'final_url': meta['final_url'],
                                'status': (final_meta or {}).get('status'),
                                'body_sha256': (final_meta or {}).get('body_sha256'),
                                'body_size': (final_meta or {}).get('body_size'),
                                'body_file': (final_meta or {}).get('body_file'),
                                'meta_file': meta['_meta_path']}, ensure_ascii=False) + '\n')
    return meta


# ----------------------------- HTML feature parser -----------------------------
class FeatureParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.meta = []
        self.title = ''
        self._in_title = False
        self.iframes = []
        self.frames = []
        self.scripts = []
        self.inline_scripts = []
        self._in_script = False
        self._script_buf = []
        self._script_attrs = None
        self.forms = []
        self._cur_form = None
        self.links = []
        self.images = []
        self.videos = []
        self.sources = []
        self._text_parts = []
        self._skip_depth = 0
        self._cur_link = None
        self.base_href = None
        self.html_attrs = {}
        self.body_attrs = {}
        self.feed_errors = []

    def handle_starttag(self, tag, attrs):
        ad = dict(attrs)
        t = tag.lower()
        if t == 'html':
            self.html_attrs.update(ad)
        elif t == 'body':
            self.body_attrs.update(ad)
        elif t == 'meta':
            self.meta.append(ad)
        elif t == 'title':
            self._in_title = True
        elif t == 'iframe':
            self.iframes.append({'attrs': attrs, 'attr_dict': ad})
        elif t == 'frame':
            self.frames.append({'attrs': attrs, 'attr_dict': ad})
        elif t == 'script':
            self.scripts.append(ad)
            if not ad.get('src'):
                self._in_script = True
                self._script_buf = []
                self._script_attrs = ad
            else:
                self.inline_scripts.append({'attrs': ad, 'text': ''})
        elif t == 'form':
            self._cur_form = {'attrs': ad, 'inputs': [], 'buttons': []}
            self.forms.append(self._cur_form)
        elif t in ('input', 'select', 'textarea') and self._cur_form is not None:
            self._cur_form['inputs'].append({'tag': t, 'attrs': ad})
        elif t == 'button' and self._cur_form is not None:
            self._cur_form['buttons'].append(ad)
        elif t == 'a':
            self.links.append(ad)
        elif t == 'img':
            self.images.append(ad)
        elif t == 'video':
            self.videos.append(ad)
        elif t in ('source', 'track'):
            self.sources.append({'tag': t, 'attrs': ad})
        elif t == 'base':
            self.base_href = ad.get('href')
        if t in ('script', 'style', 'noscript'):
            self._skip_depth += 1

    def handle_endtag(self, tag):
        t = tag.lower()
        if t == 'title':
            self._in_title = False
        elif t == 'script' and self._in_script:
            self.inline_scripts.append({'attrs': self._script_attrs or {}, 'text': ''.join(self._script_buf)})
            self._in_script = False
            self._script_buf = []
        elif t == 'form':
            self._cur_form = None
        if t in ('script', 'style', 'noscript') and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        if self._in_script:
            self._script_buf.append(data)
        if self._skip_depth == 0:
            self._text_parts.append(data)

    def text(self):
        s = ' '.join(self._text_parts)
        s = re.sub(r'\s+', ' ', s).strip()
        return s


def decode_html(body_bytes, content_type=None):
    charset = None
    if content_type:
        m = re.search(r'charset=([A-Za-z0-9_\-]+)', content_type, re.I)
        if m:
            charset = m.group(1)
    head = body_bytes[:8192].decode('latin-1', errors='ignore')
    if not charset:
        m = re.search(r'<meta[^>]+charset=["\']?([A-Za-z0-9_\-]+)', head, re.I)
        if m:
            charset = m.group(1)
    tried = []
    candidates = []
    if charset:
        candidates.append(charset)
        if charset.lower() in ('gb2312', 'gbk'):
            candidates.append('gb18030')
    candidates += ['utf-8', 'gb18030', 'big5']
    for enc in candidates:
        try:
            return body_bytes.decode(enc), enc
        except Exception:
            tried.append(enc)
    return body_bytes.decode('utf-8', errors='replace'), 'utf-8-replace'


ANALYTICS_PATTERNS = [
    ('51.la', r'51\.la'), ('cloudflare-insights', r'cloudflareinsights\.com'),
    ('baidu-tongji', r'hm\.baidu\.com'), ('cnzz', r'cnzz\.com|umeng\.com'),
    ('google-analytics', r'google-analytics\.com|googletagmanager\.com|gtag\('),
    ('facebook-pixel', r'connect\.facebook\.net'), ('matomo', r'matomo'),
    ('tiktok-pixel', r'analytics\.tiktok\.com'), ('yandex', r'mc\.yandex\.ru'),
    ('adskeeper', r'adskeeper|mgid\.com'), ('exoclick', r'exoclick|exosrv'),
    ('juicyads', r'juicyads'), ('trafficjunky', r'trafficjunky'),
    ('propellerads', r'propellerads|onclickads'), ('popads', r'popads\.net'),
    ('histats', r'histats\.com'), ('statcounter', r'statcounter\.com'),
]


def parse_html_features(html_text, base_url):
    p = FeatureParser()
    try:
        p.feed(html_text)
        p.close()
    except Exception as e:
        p.feed_errors.append(str(e))
    text = p.text()
    title = re.sub(r'\s+', ' ', p.title).strip()
    host = urlparse(base_url).hostname or ''
    ext_domains = set()
    for m in re.finditer(r'(?:https?:)?//([A-Za-z0-9.-]+\.[A-Za-z]{2,})', html_text):
        d = m.group(1).lower().strip('.')
        if d and d != host and not d.endswith('.' + host):
            ext_domains.add(d)
    script_srcs = [s.get('src') for s in p.scripts if s.get('src')]
    inline_hits = {}
    for kw in ('weifile', 'next-chain', 'dzhkfz', 'wtyubz', 'iframe', 'location.href', 'location.replace',
               'window.open', 'document.write', 'atob(', 'eval(', 'unescape(', 'fromCharCode', 'navigator.userAgent'):
        cnt = html_text.count(kw)
        if cnt:
            inline_hits[kw] = cnt
    # hidden iframe heuristics
    hidden_style_re = re.compile(r'(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|left\s*:\s*-\d|top\s*:\s*-\d|width\s*:\s*[01]px|height\s*:\s*[01]px|pointer-events\s*:\s*none|position\s*:\s*(?:fixed|absolute))', re.I)
    iframe_info = []
    for fr in p.iframes:
        style = fr['attr_dict'].get('style', '') or ''
        h = {
            'attrs': fr['attrs'], 'attr_dict': fr['attr_dict'],
            'src': fr['attr_dict'].get('src'),
            'hidden_style_matches': sorted(set(m.lower() for m in hidden_style_re.findall(style))),
            'looks_hidden': bool(hidden_style_re.search(style)) or fr['attr_dict'].get('hidden') is not None,
        }
        iframe_info.append(h)
    forms = []
    for f in p.forms:
        forms.append({
            'action': f['attrs'].get('action'), 'method': f['attrs'].get('method'),
            'inputs': [{'tag': i['tag'], 'type': i['attrs'].get('type'), 'name': i['attrs'].get('name'),
                        'placeholder': i['attrs'].get('placeholder'), 'id': i['attrs'].get('id')} for i in f['inputs']],
            'buttons': f['buttons'],
        })
    og = {}
    twitter = {}
    other_meta = []
    generator = None
    refresh = None
    for m in p.meta:
        prop = (m.get('property') or '').lower()
        name = (m.get('name') or '').lower()
        content = m.get('content')
        if prop.startswith('og:'):
            og[prop] = content
        elif prop.startswith('twitter:') or name.startswith('twitter:'):
            twitter[prop or name] = content
        if name == 'generator':
            generator = content
        if (m.get('http-equiv') or '').lower() == 'refresh':
            refresh = content
        if not prop.startswith('og:') and not name.startswith('twitter:') and name not in ('viewport', 'description', 'keywords'):
            other_meta.append(m)
    analytics_hits = []
    for label, pat in ANALYTICS_PATTERNS:
        if re.search(pat, html_text, re.I):
            analytics_hits.append(label)
    icon_links = []
    for l in p.links:
        rel = (l.get('rel') or '').lower()
        if 'icon' in rel or 'apple-touch' in rel:
            icon_links.append({'rel': l.get('rel'), 'href': l.get('href'), 'sizes': l.get('sizes'), 'type': l.get('type')})
    cjk = len(re.findall(r'[\u4e00-\u9fff]', title + ' ' + text[:2000]))
    nonws = len(re.sub(r'\s', '', title + ' ' + text[:2000])) or 1
    suspicious_snippets = []
    for m in re.finditer(r'(.{0,120}(?:weifile|next-chain|dzhkfz|wtyubz|iframe).{0,160})', html_text, re.I | re.S):
        s = re.sub(r'\s+', ' ', m.group(1)).strip()
        if s not in suspicious_snippets:
            suspicious_snippets.append(s)
        if len(suspicious_snippets) >= 12:
            break
    return {
        'parser': 'FeatureParser (stdlib html.parser)',
        'title': title,
        'language': p.html_attrs.get('lang'),
        'html_attrs': p.html_attrs, 'body_attrs': p.body_attrs,
        'base_href': p.base_href,
        'viewport': next((m.get('content') for m in p.meta if (m.get('name') or '').lower() == 'viewport'), None),
        'description': next((m.get('content') for m in p.meta if (m.get('name') or '').lower() == 'description'), None),
        'generator': generator, 'meta_refresh': refresh,
        'og': og, 'twitter': twitter, 'other_meta': other_meta,
        'iframes': iframe_info, 'frames': [{'attrs': f['attrs']} for f in p.frames],
        'hidden_iframe_present': any(i['looks_hidden'] for i in iframe_info),
        'script_srcs': script_srcs,
        'inline_script_count': len([s for s in p.inline_scripts if s.get('text') or not s['attrs'].get('src')]),
        'inline_scripts': [{'attrs': s['attrs'], 'length': len(s.get('text') or ''), 'text': (s.get('text') or '')[:6000]} for s in p.inline_scripts if not s['attrs'].get('src')],
        'analytics_hits': analytics_hits,
        'external_domains': sorted(ext_domains),
        'forms': forms, 'form_count': len(forms),
        'password_field_count': sum(1 for f in forms for i in f['inputs'] if (i.get('type') or '').lower() == 'password'),
        'link_count': len(p.links), 'image_count': len(p.images),
        'image_srcs_sample': [i.get('src') or i.get('data-src') or i.get('data-original') for i in p.images[:20]],
        'video_count': len(p.videos), 'videos': p.videos,
        'sources': p.sources[:20],
        'icon_links': icon_links,
        'text_length': len(text), 'text_summary': text[:1600],
        'cjk_char_ratio_sample': round(cjk / nonws, 3),
        'keyword_hits': inline_hits,
        'suspicious_snippets': suspicious_snippets,
        'parse_errors': p.feed_errors,
    }


# ----------------------------- mmh3 (MurmurHash3 x86_32) -----------------------------
def _rotl32(x, r):
    return ((x << r) | (x >> (32 - r))) & 0xffffffff


def murmur3_32(data, seed=0):
    """MurmurHash3 x86_32, returns unsigned 32-bit int. Test: b'' -> 0; b'hello' -> 613153351 signed."""
    c1 = 0xcc9e2d51
    c2 = 0x1b873593
    length = len(data)
    h1 = seed & 0xffffffff
    nblocks = length // 4
    for i in range(nblocks):
        k1 = int.from_bytes(data[i * 4:i * 4 + 4], 'little')
        k1 = (k1 * c1) & 0xffffffff
        k1 = _rotl32(k1, 15)
        k1 = (k1 * c2) & 0xffffffff
        h1 ^= k1
        h1 = _rotl32(h1, 13)
        h1 = (h1 * 5 + 0xe6546b64) & 0xffffffff
    tail = data[nblocks * 4:]
    k1 = 0
    if len(tail) >= 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xffffffff
        k1 = _rotl32(k1, 15)
        k1 = (k1 * c2) & 0xffffffff
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85ebca6b) & 0xffffffff
    h1 ^= h1 >> 13
    h1 = (h1 * 0xc2b2ae35) & 0xffffffff
    h1 ^= h1 >> 16
    return h1


def murmur3_32_signed(data, seed=0):
    v = murmur3_32(data, seed)
    return v - 0x100000000 if v >= 0x80000000 else v


def favicon_hashes(data):
    b64 = base64.encodebytes(data)
    return {
        'sha256': sha256_bytes(data),
        'md5': hashlib.md5(data).hexdigest(),
        'size': len(data),
        'mmh3_shodan': murmur3_32_signed(b64),
        'mmh3_shodan_unsigned': murmur3_32(b64),
        'b64_len': len(b64),
    }


if __name__ == '__main__':
    # sanity tests
    assert murmur3_32(b'') == 0
    assert murmur3_32_signed(b'hello') == 613153351, murmur3_32_signed(b'hello')
    assert murmur3_32_signed(b'foo') == -156908512, murmur3_32_signed(b'foo')
    print('common.py self-test OK', utc_now())
